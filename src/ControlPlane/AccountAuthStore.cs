using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;

namespace GettingThingsMarkdown.ControlPlane;

/// <summary>One auth flow. The preview adapter is removed when all business
/// operations are Git-only; the two adapters never run together.</summary>
public sealed record AuthAccountRecord(Account Account, long? Version = null, string? Digest = null)
{
    public override string ToString() => "AuthAccountRecord [redacted]";
}

public interface IAccountAuthStore
{
    Task<AuthAccountRecord?> FindByEmailAsync(string email, CancellationToken ct);
    Task<AuthAccountRecord?> FindByIdAsync(Guid id, CancellationToken ct);
    Task<AuthAccountRecord?> FindForReauthenticationAsync(Guid id, CancellationToken ct);
    Task ChangePasswordAsync(AuthAccountRecord record, CancellationToken ct);
    Task<bool> CreateAsync(Account account, CancellationToken ct);
    Task SaveAsync(AuthAccountRecord record, CancellationToken ct);
}

public sealed class PreviewAccountAuthStore(AppDb db) : IAccountAuthStore
{
    public async Task<AuthAccountRecord?> FindByEmailAsync(string email, CancellationToken ct)
    {
        var account = await db.Accounts.SingleOrDefaultAsync(a => a.Email == email, ct);
        return account is null ? null : new(account);
    }

    public async Task<AuthAccountRecord?> FindByIdAsync(Guid id, CancellationToken ct)
    {
        var account = await db.Accounts.FindAsync([id], ct);
        return account is null ? null : new(account);
    }

    public async Task<bool> CreateAsync(Account account, CancellationToken ct)
    {
        db.Accounts.Add(account);
        try { await db.SaveChangesAsync(ct); return true; }
        catch (DbUpdateException) { return false; }
    }

    public Task<AuthAccountRecord?> FindForReauthenticationAsync(Guid id, CancellationToken ct) => FindByIdAsync(id, ct);
    public Task ChangePasswordAsync(AuthAccountRecord record, CancellationToken ct) => SaveAsync(record, ct);

    public async Task SaveAsync(AuthAccountRecord record, CancellationToken ct) =>
        await db.SaveChangesAsync(ct);
}

// Exact signed-generation ciphertext history usage; never a reservation
// or assertion that Syncthing admission is enforced.
public sealed record HistoryAccountingReading(long Generation, long AsOfUnix,
    long LogicalHistoryBytes, long BlobCount, long ObjectCount, string Representation);

public sealed class AccountStoreUnavailableException() : Exception("account_store_unavailable") { }
public sealed class AccountRateLimitedException() : Exception("account_rate_limited") { }

/// <summary>One-shot private coordinator, no account cache or second store.
/// Account mutations remain pre-writer; the first live vault uses the existing signed dual Git CAS.
/// Logical history reads compare the same signed generation on both hosts.
/// The HTTP caller cannot choose paths, hosts, credentials or command arguments.</summary>
public sealed class GitAccountAuthStore(IConfiguration configuration,
    ILogger<GitAccountAuthStore> logger, IHttpContextAccessor httpContext) : IAccountAuthStore
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private static readonly SemaphoreSlim Gate = new(1, 1);
    private static readonly Regex DigestPattern = new("^[a-f0-9]{64}$", RegexOptions.CultureInvariant);
    private static readonly Regex ReasonPattern = new("^[a-z][a-z0-9_]{0,100}$", RegexOptions.CultureInvariant);
    private const int MaxResponse = 64 * 1024;
    private const string Coordinator = "/opt/gtmd-account/account_coordinator.py";

    private sealed record Reply(string State, string? Tenant, long? Version, string? RecordDigest,
        AccountGitSnapshot? Account, string? Reason, string? Ciphertext, bool? Replicated,
        HistoryAccountingReading? HistoryAccounting);

    // Do not trust X-Forwarded-For from an unauthenticated caller. The
    // current Development deployment uses the direct peer, conservatively
    // grouping shared proxies; production ingress identity is a separate gate.
    private string Peer()
    {
        var address = httpContext.HttpContext?.Connection.RemoteIpAddress;
        return address is null ? "unknown" :
            new System.Net.IPAddress(address.GetAddressBytes()).ToString();
    }

    public async Task<AuthAccountRecord?> FindByEmailAsync(string email, CancellationToken ct)
    {
        var reply = await CallAsync(new { action = "lookup-email", email, source = Peer() }, ct);
        if (reply.State == "missing") return null;
        var record = Restore(reply);
        if (record.Account.Email != email) throw new AccountStoreUnavailableException();
        return record;
    }

    public Task<AuthAccountRecord?> FindByIdAsync(Guid id, CancellationToken ct) => FindIdAsync(id, false, ct);
    public Task<AuthAccountRecord?> FindForReauthenticationAsync(Guid id, CancellationToken ct) => FindIdAsync(id, true, ct);

    private async Task<AuthAccountRecord?> FindIdAsync(Guid id, bool reauthenticate, CancellationToken ct)
    {
        var reply = reauthenticate
            ? await CallAsync(new { action = "lookup-id-for-auth", tenant = Tenant(id), source = Peer() }, ct)
            : await CallAsync(new { action = "lookup-id", tenant = Tenant(id) }, ct);
        if (reply.State == "missing") return null;
        var record = Restore(reply);
        if (record.Account.Id != id) throw new AccountStoreUnavailableException();
        return record;
    }

    public async Task<bool> CreateAsync(Account account, CancellationToken ct)
    {
        var snapshot = AccountGitSnapshot.Capture(account);
        var reply = await CallAsync(new { action = "create", tenant = Tenant(account.Id), account = snapshot, source = Peer() }, ct);
        if (reply.State == "conflict") return false;
        Confirm(reply, account.Id, 1, snapshot);
        return true;
    }

    public Task SaveAsync(AuthAccountRecord record, CancellationToken ct) => SaveAsync(record, "update", ct);
    public Task ChangePasswordAsync(AuthAccountRecord record, CancellationToken ct) => SaveAsync(record, "change-password", ct);

    private async Task SaveAsync(AuthAccountRecord record, string action, CancellationToken ct)
    {
        if (record.Version is not { } version || version < 1 || version == long.MaxValue ||
            record.Digest is not { } digest || !DigestPattern.IsMatch(digest))
            throw new AccountStoreUnavailableException();
        var account = AccountGitSnapshot.Capture(record.Account);
        var reply = await CallAsync(new { action, tenant = Tenant(record.Account.Id),
            expectedVersion = version, previousDigest = digest, account }, ct);
        Confirm(reply, record.Account.Id, version + 1, account);
    }

    public async Task<(int Status, string? Ciphertext)> VaultAsync(AuthAccountRecord record,
        string? ciphertext, CancellationToken ct)
    {
        if (record.Version is not { } version || version < 1 ||
            record.Digest is not { } digest || !DigestPattern.IsMatch(digest))
            throw new AccountStoreUnavailableException();
        var tenant = Tenant(record.Account.Id);
        var reply = ciphertext is null
            ? await CallAsync(new { action = "vault-read", tenant, expectedVersion = version,
                previousDigest = digest }, ct, vault: true)
            : await CallAsync(new { action = "vault-create", tenant, expectedVersion = version,
                previousDigest = digest, ciphertext }, ct, vault: true);
        if (reply.State == "vault_found")
        {
            if (reply.Replicated != true || !ValidVault(reply.Ciphertext) ||
                (ciphertext is not null && reply.Ciphertext != ciphertext))
                throw new AccountStoreUnavailableException();
            return (200, reply.Ciphertext);
        }
        if (reply.Ciphertext is not null || reply.Replicated is not null)
            throw new AccountStoreUnavailableException();
        return reply.State switch
        {
            "vault_missing" when ciphertext is null => (404, null),
            "vault_not_ready" or "vault_conflict" => (409, null),
            "vault_forbidden" => (403, null),
            _ => throw new AccountStoreUnavailableException()
        };
    }

    public async Task<(int Status, HistoryAccountingReading? Reading)> HistoryAccountingAsync(
        AuthAccountRecord record, CancellationToken ct)
    {
        if (record.Version is not { } version || version < 1 ||
            record.Digest is not { } digest || !DigestPattern.IsMatch(digest))
            throw new AccountStoreUnavailableException();
        var tenant = Tenant(record.Account.Id);
        var reply = await CallAsync(new { action = "history-accounting", tenant,
            expectedVersion = version, previousDigest = digest }, ct, historyAccounting: true);
        if (reply.State == "history_accounting_verified")
        {
            if (reply.Tenant != tenant || reply.Version != version || reply.RecordDigest != digest ||
                reply.HistoryAccounting is not { } value || value.Generation < 1 ||
                value.AsOfUnix < 1 || value.AsOfUnix > DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 5 ||
                value.LogicalHistoryBytes < 0 || value.BlobCount < 0 ||
                value.ObjectCount < 1 || value.ObjectCount < value.BlobCount ||
                value.Representation != "git-ciphertext-blob-bytes")
                throw new AccountStoreUnavailableException();
            return (200, value);
        }
        if (reply.HistoryAccounting is not null)
            throw new AccountStoreUnavailableException();
        return reply.State switch
        {
            "history_accounting_not_ready" => (409, null),
            "history_accounting_forbidden" => (403, null),
            _ => throw new AccountStoreUnavailableException()
        };
    }

    internal static bool ValidVault(string? ciphertext)
    {
        if (ciphertext is not { Length: 188 }) return false;
        try
        {
            var bytes = Convert.FromBase64String(ciphertext);
            return bytes.Length == 141 && bytes.AsSpan(0, 5).SequenceEqual("GTMV\u0001"u8)
                && Convert.ToBase64String(bytes) == ciphertext;
        }
        catch (FormatException) { return false; }
    }

    private static string Tenant(Guid id) => "gtm-" + id.ToString("N");

    private static AuthAccountRecord Restore(Reply reply)
    {
        if (reply.State != "found" || reply.Tenant is not { Length: 36 } tenant ||
            !tenant.StartsWith("gtm-", StringComparison.Ordinal) ||
            !Guid.TryParseExact(tenant[4..], "N", out var id) || id == Guid.Empty || Tenant(id) != tenant ||
            reply.Version is not { } version || version < 1 ||
            reply.RecordDigest is not { } digest || !DigestPattern.IsMatch(digest) ||
            reply.Account is null)
            throw new AccountStoreUnavailableException();
        try { return new(reply.Account.Restore(id), version, digest); }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException)
        { throw new AccountStoreUnavailableException(); }
    }

    private static void Confirm(Reply reply, Guid id, long version, AccountGitSnapshot expected)
    {
        var record = Restore(reply);
        if (record.Account.Id != id || record.Version != version || reply.Account != expected)
            throw new AccountStoreUnavailableException();
    }

    private static async Task<string> ReadBoundedAsync(StreamReader reader, CancellationToken ct)
    {
        var buffer = new char[4096];
        var result = new StringBuilder();
        int n;
        while ((n = await reader.ReadAsync(buffer.AsMemory(), ct)) != 0)
        {
            if (result.Length + n > MaxResponse) throw new AccountStoreUnavailableException();
            result.Append(buffer, 0, n);
        }
        return result.ToString();
    }

    private async Task<Reply> CallAsync(object request, CancellationToken ct, bool vault = false, bool historyAccounting = false)
    {
        var configPath = configuration["GTM_GIT_ACCOUNT_CONFIG"];
        if (string.IsNullOrWhiteSpace(configPath) || !Path.IsPathFullyQualified(configPath))
            throw new AccountStoreUnavailableException();
        // Bound local concurrency in the isolated test mode. This is not a
        // substitute for cross-cloud registration abuse/cost admission.
        if (!await Gate.WaitAsync(0, ct)) throw new AccountStoreUnavailableException();
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromMinutes(8));
            var token = timeout.Token;
            var start = new ProcessStartInfo("/usr/bin/python3")
            {
                RedirectStandardInput = true, RedirectStandardOutput = true,
                RedirectStandardError = true, UseShellExecute = false,
                WorkingDirectory = "/opt/gtmd-account",
                StandardInputEncoding = new UTF8Encoding(false),
                StandardOutputEncoding = new UTF8Encoding(false, true)
            };
            foreach (var arg in new[] { "-B", Coordinator, "--api-config", configPath })
                start.ArgumentList.Add(arg);
            start.Environment.Clear();
            start.Environment["PATH"] = "/usr/bin:/bin";
            start.Environment["LC_ALL"] = "C";
            using var process = new Process { StartInfo = start };
            var started = false;
            try
            {
                started = process.Start();
                if (!started) throw new AccountStoreUnavailableException();
                var output = ReadBoundedAsync(process.StandardOutput, token);
                var errors = process.StandardError.BaseStream.CopyToAsync(Stream.Null, token);
                await process.StandardInput.WriteAsync(JsonSerializer.Serialize(request, Json).AsMemory(), token);
                process.StandardInput.Close();
                // Await bounded stdout before waiting for exit: an excessive
                // response must not leave the child blocked writing the pipe.
                var raw = await output;
                await process.WaitForExitAsync(token);
                await errors;
                var reply = JsonSerializer.Deserialize<Reply>(raw, Json)
                    ?? throw new AccountStoreUnavailableException();
                if (process.ExitCode == 0 && reply.State == "rate_limited")
                    throw new AccountRateLimitedException();
                var accepted = historyAccounting
                    ? reply.State is "history_accounting_verified" or "history_accounting_not_ready" or "history_accounting_forbidden"
                    : vault
                    ? reply.State is "vault_found" or "vault_missing" or "vault_conflict" or "vault_not_ready" or "vault_forbidden"
                    : reply.State is "found" or "missing" or "conflict";
                if (process.ExitCode != 0 || !accepted)
                {
                    logger.LogWarning("Account coordinator blocked: {Reason}",
                        reply.Reason is { } reason && ReasonPattern.IsMatch(reason) ? reason : "account_api_blocked");
                    throw new AccountStoreUnavailableException();
                }
                return reply;
            }
            catch (Exception ex) when (ex is IOException or Win32Exception or JsonException or
                OperationCanceledException or DecoderFallbackException or InvalidOperationException)
            {
                logger.LogWarning("Account coordinator unavailable.");
                throw new AccountStoreUnavailableException();
            }
            finally
            {
                if (started && !process.HasExited)
                {
                    try
                    {
                        process.Kill(entireProcessTree: true);
                        using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                        await process.WaitForExitAsync(cleanup.Token);
                    }
                    catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or OperationCanceledException)
                    { logger.LogWarning("Account coordinator termination uncertain."); }
                }
            }
        }
        finally { Gate.Release(); }
    }
}
