using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace GettingThingsMarkdown.Client.Shared;

public record AccountInfo(Guid Id, string Email, string Plan, long QuotaBytes,
    DateTimeOffset TrialUntilUtc, DateTimeOffset? PaidUntilUtc,
    string PaymentStatus, bool CanWrite, string Entitlement, bool EmailVerified,
    long BaseQuotaBytes, long GiftQuotaBytes, DateTimeOffset? GiftQuotaExpiresUtc);
public record LoginResult(string AccessToken, AccountInfo Account);
public record CheckoutUrl(string Url);
public record RegisterPayload(string Email, string Password, string Plan);
public record ResendVerificationPayload(string Email);
public record LoginPayload(string Email, string Password);
public record CheckoutPayload(string Plan, string BillingInterval = "month");
public record PairDevicePayload(string DeviceId, string Name);
public record VaultCreatePayload(string Ciphertext);
public record VaultEnvelope(string Ciphertext, bool Replicated);
public record StorageInfo(long LiveBytes, long HistoryBytes, long QuotaBytes, long HistoryBudgetBytes,
    long FreeBytes, long ReserveBytes, bool Blocked, string[] Reasons);
public record TenantStatusInfo(string Status, string? ServerDeviceId, string? Detail,
    string FolderId, string? LocalSyncAddress);
public record GitMailPageInfo(string? Revision, string[] Digests, bool HasMore);
public record MailInboxInfo(bool Enabled, string Address, int Pending, bool PublicKeyRegistered);
public record RegisterMailInboxPayload(string PublicKeyBase64, string? Password = null);
public record RotateMailAddressPayload(string Password);
public record MailEnvelopeInfo(Guid Id, string WrappedKey, string Nonce,
    string Tag, string Ciphertext, DateTimeOffset ReceivedUtc);
public record MailMessagePayload(string Subject, string From, string Body, DateTimeOffset ReceivedUtc, string? RawMimeBase64 = null);

// WASM trimming and future iOS AOT: all API JSON shapes must be source-generated.
[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(AccountInfo))]
[JsonSerializable(typeof(LoginResult))]
[JsonSerializable(typeof(CheckoutUrl))]
[JsonSerializable(typeof(RegisterPayload))]
[JsonSerializable(typeof(ResendVerificationPayload))]
[JsonSerializable(typeof(LoginPayload))]
[JsonSerializable(typeof(CheckoutPayload))]
[JsonSerializable(typeof(PairDevicePayload))]
[JsonSerializable(typeof(VaultCreatePayload))]
[JsonSerializable(typeof(VaultEnvelope))]
[JsonSerializable(typeof(TenantStatusInfo))]
[JsonSerializable(typeof(StorageInfo))]
[JsonSerializable(typeof(MailInboxInfo))]
[JsonSerializable(typeof(GitMailPageInfo))]
[JsonSerializable(typeof(RegisterMailInboxPayload))]
[JsonSerializable(typeof(RotateMailAddressPayload))]
[JsonSerializable(typeof(MailEnvelopeInfo[]))]
[JsonSerializable(typeof(MailEnvelopeInfo))]
[JsonSerializable(typeof(byte[][]))]
[JsonSerializable(typeof(MailMessagePayload))]
[JsonSerializable(typeof(ServerPairing))]
[JsonSerializable(typeof(string[]))]
public partial class AccountJsonContext : JsonSerializerContext { }

public sealed class AccountApi : IDisposable
{
    private readonly HttpClient _http = new() { BaseAddress = ApiConfiguration.BaseAddress };
    public Guid? AccountId { get; private set; }

    private async Task<T> RequestAsync<T>(HttpMethod method, string path,
        HttpContent? payload, JsonTypeInfo<T> responseType)
    {
        using var request = new HttpRequestMessage(method, path) { Content = payload };
        using var response = await _http.SendAsync(request);
        if (!response.IsSuccessStatusCode)
            throw new HttpRequestException($"HTTP {(int)response.StatusCode}: {await response.Content.ReadAsStringAsync()}");
        return await response.Content.ReadFromJsonAsync(responseType)
            ?? throw new InvalidOperationException("Empty response.");
    }

    public async Task<AccountInfo> RegisterAsync(string email, string password, string plan)
    {
        using var payload = JsonContent.Create(
            new RegisterPayload(email, password, plan), AccountJsonContext.Default.RegisterPayload);
        var result = await RequestAsync(HttpMethod.Post, "api/auth/register",
            payload, AccountJsonContext.Default.LoginResult);
        SetToken(result.AccessToken);
        AccountId = result.Account.Id;
        return result.Account;
    }

    public async Task<AccountInfo> LoginAsync(string email, string password)
    {
        using var payload = JsonContent.Create(
            new LoginPayload(email, password), AccountJsonContext.Default.LoginPayload);
        var result = await RequestAsync(HttpMethod.Post, "api/auth/login",
            payload, AccountJsonContext.Default.LoginResult);
        SetToken(result.AccessToken);
        AccountId = result.Account.Id;
        return result.Account;
    }

    private void SetToken(string token) =>
        _http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

    public async Task ResendVerificationAsync(string email)
    {
        using var payload = JsonContent.Create(
            new ResendVerificationPayload(email), AccountJsonContext.Default.ResendVerificationPayload);
        using var response = await _http.PostAsync("api/auth/resend-verification", payload);
        response.EnsureSuccessStatusCode();
    }

    public Task<AccountInfo> CurrentAsync() =>
        RequestAsync(HttpMethod.Get, "api/account", null, AccountJsonContext.Default.AccountInfo);

    public async Task<Uri> CheckoutAsync(string plan, string billingInterval = "month")
    {
        using var payload = JsonContent.Create(new CheckoutPayload(plan, billingInterval),
            AccountJsonContext.Default.CheckoutPayload);
        var result = await RequestAsync(HttpMethod.Post, "api/billing/checkout",
            payload, AccountJsonContext.Default.CheckoutUrl);
        return new Uri(result.Url);
    }

    public async Task<Uri> PortalAsync()
    {
        var result = await RequestAsync(HttpMethod.Post, "api/billing/portal",
            null, AccountJsonContext.Default.CheckoutUrl);
        return new Uri(result.Url);
    }

    public async Task<VaultEnvelope?> GetVaultAsync(CancellationToken ct = default)
    {
        using var response = await _http.GetAsync("api/vault", ct);
        if (response.StatusCode == System.Net.HttpStatusCode.NotFound) return null;
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync(AccountJsonContext.Default.VaultEnvelope, ct)
            ?? throw new InvalidOperationException("Missing encrypted vault.");
    }

    public async Task CreateVaultAsync(string ciphertext, CancellationToken ct = default)
    {
        var bytes = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(
            new VaultCreatePayload(ciphertext), AccountJsonContext.Default.VaultCreatePayload);
        using var body = new ByteArrayContent(bytes);
        body.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json");
        using var response = await _http.PostAsync("api/vault", body, ct);
        response.EnsureSuccessStatusCode();
        var result = await response.Content.ReadFromJsonAsync(AccountJsonContext.Default.VaultEnvelope, ct);
        if (result is null || !result.Replicated || result.Ciphertext != ciphertext)
            throw new InvalidOperationException("Encrypted vault replication not confirmed.");
    }

    public Task<StorageInfo> StorageAsync() =>
        RequestAsync(HttpMethod.Get, "api/storage", null, AccountJsonContext.Default.StorageInfo);
    public Task<TenantStatusInfo> TenantAsync() =>
        RequestAsync(HttpMethod.Get, "api/tenant", null, AccountJsonContext.Default.TenantStatusInfo);

    public async Task<ServerPairing> PairDeviceAsync(string deviceId, string name)
    {
        using var payload = JsonContent.Create(new PairDevicePayload(deviceId, name),
            AccountJsonContext.Default.PairDevicePayload);
        return await RequestAsync(HttpMethod.Post, "api/devices",
            payload, AccountJsonContext.Default.ServerPairing);
    }

    public Task<string[]> DevicesAsync() =>
        RequestAsync(HttpMethod.Get, "api/devices", null, AccountJsonContext.Default.StringArray);

    public async Task RevokeDeviceAsync(string deviceId)
    {
        using var result = await _http.DeleteAsync("api/devices/" + Uri.EscapeDataString(deviceId));
        result.EnsureSuccessStatusCode();
    }

    public async Task<string> EncryptedHistoryJsonAsync(string path, CancellationToken ct = default)
    {
        if (path != "commits" && !(path.StartsWith("tree/", StringComparison.Ordinal) ||
                                   path.StartsWith("blob/", StringComparison.Ordinal)))
            throw new ArgumentException("Invalid history resource.");
        using var response = await _http.GetAsync("api/history/" + path, ct);
        response.EnsureSuccessStatusCode();
        // Deliberately return raw encrypted JSON; don't deserialize arbitrary remote
        // Git payloads into runtime-reflection-bound object graphs (iOS/WASM AOT).
        return await response.Content.ReadAsStringAsync(ct);
    }

    public Task<MailInboxInfo> MailInboxAsync(CancellationToken ct = default) =>
        RequestAsync(HttpMethod.Get, "api/mail/inbox", null,
            AccountJsonContext.Default.MailInboxInfo);

    public async Task<MailInboxInfo> RegisterMailInboxAsync(
        string publicKey, string? password = null, CancellationToken ct = default)
    {
        using var body = JsonContent.Create(new RegisterMailInboxPayload(publicKey, password),
            AccountJsonContext.Default.RegisterMailInboxPayload);
        return await RequestAsync(HttpMethod.Post, "api/mail/inbox", body,
            AccountJsonContext.Default.MailInboxInfo);
    }

    public async Task<GitMailPageInfo> GitMailPageAsync(int page, string? revision,
        CancellationToken ct = default)
    {
        using var response = await _http.GetAsync("api/history/mail?page=" + page +
            (revision is null ? "" : "&revision=" + Uri.EscapeDataString(revision)), ct);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync(AccountJsonContext.Default.GitMailPageInfo, ct)
            ?? throw new InvalidOperationException("Missing Git mail listing.");
    }

    public async Task<MailEnvelopeInfo> GitMailFileAsync(string revision, string digest,
        CancellationToken ct = default)
    {
        using var response = await _http.GetAsync("api/history/mail/" + Uri.EscapeDataString(digest) +
            "?revision=" + Uri.EscapeDataString(revision), HttpCompletionOption.ResponseHeadersRead, ct);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync(AccountJsonContext.Default.MailEnvelopeInfo, ct)
            ?? throw new InvalidOperationException("Missing Git mail file.");
    }

    public Task<MailEnvelopeInfo[]> MailMessagesAsync(int skip = 0, CancellationToken ct = default) =>
        RequestAsync(HttpMethod.Get, "api/mail/messages?skip=" + skip, null,
            AccountJsonContext.Default.MailEnvelopeInfoArray);

    public Task<MailEnvelopeInfo[]> MailArchivedMessagesAsync(int skip = 0,
        CancellationToken ct = default) =>
        RequestAsync(HttpMethod.Get, "api/mail/messages/archived?skip=" + skip,
            null, AccountJsonContext.Default.MailEnvelopeInfoArray);

    public async Task AckMailAsync(Guid messageId, CancellationToken ct = default)
    {
        using var response = await _http.DeleteAsync(
            "api/mail/messages/" + messageId.ToString("D"), ct);
        response.EnsureSuccessStatusCode();
    }

    public async Task<MailInboxInfo> RotateMailAliasAsync(string password,
        CancellationToken ct = default)
    {
        using var body = JsonContent.Create(new RotateMailAddressPayload(password),
            AccountJsonContext.Default.RotateMailAddressPayload);
        return await RequestAsync(HttpMethod.Post, "api/mail/inbox/rotate-address", body,
            AccountJsonContext.Default.MailInboxInfo);
    }

    public void Dispose() => _http.Dispose();
}
