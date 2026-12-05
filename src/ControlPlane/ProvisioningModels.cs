namespace GettingThingsMarkdown.ControlPlane;

// Read-only observation, never persisted as a separate registry.
public sealed record TenantState(Guid AccountId, string Namespace, string Status,
    string? ServerDeviceId = null, string? LastError = null);

public record TenantStatusView(string Status, string? ServerDeviceId, string? Detail,
    string FolderId, string? LocalSyncAddress);

public record AddDeviceRequest(string DeviceId, string? Name);

public static class TenantNames
{
    public static string Namespace(Guid accountId) => "gtm-" + accountId.ToString("N");
    public static string FolderId => "notes";
}
