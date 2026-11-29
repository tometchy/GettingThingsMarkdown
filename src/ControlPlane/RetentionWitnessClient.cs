using System.Net;
using System.Net.Http.Json;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace GettingThingsMarkdown.ControlPlane;

// Opt-in bridge from authenticated account operations to the existing witness.
// Its dedicated mTLS certificate must be scoped to retention-only actions.
// It never publishes a Git candidate, grants a writer permit or enables purge.
public sealed class RetentionWitnessClient : IDisposable
{
    private readonly HttpClient? http;
    private readonly X509Certificate2? clientCertificate;
    private readonly X509Certificate2? rootCertificate;
    public bool Enabled => http is not null;

    public RetentionWitnessClient(IConfiguration configuration)
    {
        var endpoint = configuration["GTM_RETENTION_WITNESS_URL"];
        if (string.IsNullOrWhiteSpace(endpoint)) return;
        if (!Uri.TryCreate(endpoint, UriKind.Absolute, out var uri) ||
            uri.Scheme != Uri.UriSchemeHttps || uri.UserInfo.Length != 0 ||
            uri.Query.Length != 0 || uri.Fragment.Length != 0 ||
            uri.AbsolutePath != "/v1/recovery")
            throw new InvalidOperationException("Invalid retention witness HTTPS endpoint.");
        string Required(string name) => configuration[name] is { Length: > 0 } value
            ? value : throw new InvalidOperationException("Missing retention witness credential configuration.");
        clientCertificate = X509Certificate2.CreateFromPemFile(
            Required("GTM_RETENTION_CLIENT_CERT"), Required("GTM_RETENTION_CLIENT_KEY"));
        rootCertificate = X509Certificate2.CreateFromPemFile(Required("GTM_RETENTION_WITNESS_CA"));
        var handler = new HttpClientHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,
            ClientCertificateOptions = ClientCertificateOption.Manual
        };
        handler.ClientCertificates.Add(clientCertificate);
        handler.ServerCertificateCustomValidationCallback = (_, certificate, _, errors) =>
        {
            if (certificate is null ||
                (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) != SslPolicyErrors.None)
                return false;
            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(rootCertificate);
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
            return chain.Build(certificate);
        };
        http = new HttpClient(handler) { BaseAddress = uri, Timeout = TimeSpan.FromSeconds(12) };
    }

    public static string Tenant(Guid accountId) => "gtm-" + accountId.ToString("N");
    public static string PathDigest(string path) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(path)));
    // Existing SQLite intent is still a prototype. A restarted canceled
    // request must have a new attempt ID, never reopen its old witness hold.
    public static string HoldId(HistoryDeletionIntent intent) =>
        PathDigest(intent.Id.ToString("N") + ":" +
            intent.RequestedUtc.UtcTicks.ToString(System.Globalization.CultureInfo.InvariantCulture))[..32];

    public Task<bool> OpenAsync(HistoryDeletionIntent intent, CancellationToken ct) =>
        SendAsync(new { action = "retention-intent-open", tenant = Tenant(intent.AccountId),
            holdId = HoldId(intent), pathDigest = PathDigest(intent.OpaquePath) }, ct);

    public Task<bool> CancelAsync(HistoryDeletionIntent intent, CancellationToken ct) =>
        SendAsync(new { action = "retention-intent-cancel", tenant = Tenant(intent.AccountId),
            holdId = HoldId(intent), pathDigest = PathDigest(intent.OpaquePath) }, ct);

    public Task<bool> ExtendAsync(Guid accountId, DateTimeOffset until, CancellationToken ct) =>
        SendAsync(new { action = "retention-incident-extend", tenant = Tenant(accountId),
            untilUnix = (until.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks +
                TimeSpan.TicksPerSecond - 1) / TimeSpan.TicksPerSecond }, ct);

    private async Task<bool> SendAsync(object body, CancellationToken ct)
    {
        if (http is null) return true; // legacy intent-only development path
        try
        {
            using var response = await http.PostAsJsonAsync("", body, ct);
            if (response.StatusCode != HttpStatusCode.OK) return false;
            // No successful response from this interface authorizes erasure.
            using var json = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct));
            return json.RootElement.TryGetProperty("purgeAllowed", out var allowed)
                && allowed.ValueKind == JsonValueKind.False;
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or JsonException)
        { return false; }
    }

    public void Dispose()
    {
        http?.Dispose();
        clientCertificate?.Dispose();
        rootCertificate?.Dispose();
    }
}
