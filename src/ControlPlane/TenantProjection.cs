using System.Collections.Concurrent;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;

namespace GettingThingsMarkdown.ControlPlane;

/// <summary>Operational readiness is a projection of live resources, not a
/// second account database. Never grant device access from stale cached state.
/// The account store is still preview-only until signed dual Git is integrated.</summary>
public sealed class TenantProjection(AppDb accounts, IConfiguration config)
{
    private bool Enabled => config.GetValue<bool>("GTM_KUBE_ENABLED") && KubeApi.Available;

    public async Task<TenantState?> FindAsync(Guid id, CancellationToken ct, bool historyOnly = false)
    {
        if (!Enabled) return null;
        var account = await accounts.Accounts.AsNoTracking().SingleOrDefaultAsync(a => a.Id == id, ct);
        if (account?.EmailVerifiedUtc is null) return null;
        return await ObserveAsync(account, historyOnly, ct);
    }

    // Admin preview: bound concurrent network calls; do not share an EF
    // context between them. The future fleet metrics must not scan accounts.
    public async Task<IReadOnlyList<TenantState>> ReadAllAsync(CancellationToken ct)
    {
        if (!Enabled) return [];
        var verified = await accounts.Accounts.AsNoTracking()
            .Where(a => a.EmailVerifiedUtc != null).ToListAsync(ct);
        var observations = new ConcurrentBag<TenantState>();
        await Parallel.ForEachAsync(verified,
            new ParallelOptions { MaxDegreeOfParallelism = 4, CancellationToken = ct },
            async (account, token) => observations.Add(await ObserveAsync(account, false, token)));
        return observations.ToArray();
    }

    public static string SyncStatus(bool canWrite, bool? folderPaused) =>
        canWrite ? (folderPaused == true ? "Provisioning" : "Ready")
                 : (folderPaused == false ? "Provisioning" : "Suspended");

    private static async Task<TenantState> ObserveAsync(Account account, bool historyOnly,
        CancellationToken ct)
    {
        var ns = TenantNames.Namespace(account.Id);
        bool canWrite = PlanCatalog.View(account, DateTimeOffset.UtcNow).CanWrite;
        TenantState State(string status, string? id = null, string? reason = null) =>
            new(account.Id, ns, status, id, reason);
        try
        {
            using var kube = new KubeApi();
            if (!await kube.StatefulSetReadyAsync(ns, "history", ct))
                return State("Pending");
            var creds = await kube.SecretAsync(ns, "gtm-credentials", ct);
            if (creds is null || !creds.TryGetValue("reader-pass", out var reader))
                return State("Failed", reason: "tenant_credentials_missing");
            if (!await GiteaTenantApi.RepositoryReadyAsync(ns,
                    await kube.SecretAsync(ns, "history-ca", ct), reader, ct))
                return State("Provisioning");
            // Reading already archived ciphertext doesn't require Sync online.
            if (historyOnly) return State(canWrite ? "Ready" : "Suspended");
            if (!await kube.StatefulSetReadyAsync(ns, "sync", ct))
                return State("Provisioning");
            if (!creds.TryGetValue("sync-api-key", out var syncKey))
                return State("Failed", reason: "tenant_credentials_missing");
            using var sync = new SyncthingTenantApi(ns, syncKey);
            var deviceId = await sync.DeviceIdAsync(ct);
            var paused = await sync.FolderPausedAsync(ct);
            canWrite = PlanCatalog.View(account, DateTimeOffset.UtcNow).CanWrite;
            return State(SyncStatus(canWrite, paused), deviceId);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested &&
            ex is (HttpRequestException or TaskCanceledException or InvalidOperationException
                or JsonException or KeyNotFoundException or FormatException
                or System.Security.Cryptography.CryptographicException or IOException))
        {
            return State("Failed", reason: "tenant_observation_failed");
        }
    }
}
