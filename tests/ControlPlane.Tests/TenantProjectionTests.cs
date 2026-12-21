using GettingThingsMarkdown.ControlPlane;

namespace ControlPlane.Tests;

public sealed class TenantProjectionTests
{
    [Theory]
    [InlineData(true, null, "Ready")]
    [InlineData(true, false, "Ready")]
    [InlineData(true, true, "Provisioning")]
    [InlineData(false, null, "Suspended")]
    [InlineData(false, true, "Suspended")]
    [InlineData(false, false, "Provisioning")]
    public void ReadinessRequiresActualPauseState(bool canWrite, bool? paused, string expected)
        => Assert.Equal(expected, TenantProjection.SyncStatus(canWrite, paused));
}
