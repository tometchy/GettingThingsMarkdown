using GettingThingsMarkdown.ControlPlane;

namespace ControlPlane.Tests;

public sealed class SyncthingTenantApiTests
{
    [Fact]
    public void DeviceIdRequiresExactAsciiGroupsWithoutRegexTimeout()
    {
        var valid = string.Join("-", Enumerable.Repeat("AZ23457", 8));
        Assert.True(SyncthingTenantApi.ValidId(valid));
        Assert.False(SyncthingTenantApi.ValidId(null));
        Assert.False(SyncthingTenantApi.ValidId(""));
        Assert.False(SyncthingTenantApi.ValidId(valid + "\n"));
        Assert.False(SyncthingTenantApi.ValidId(valid + "\r\n"));
        Assert.False(SyncthingTenantApi.ValidId(valid[..^1]));
        Assert.False(SyncthingTenantApi.ValidId(new string('A', 100_000)));
        Assert.False(SyncthingTenantApi.ValidId(valid.ToLowerInvariant()));
        for (int i = 0; i < valid.Length; i++)
        {
            foreach (char invalid in i % 8 == 7 ? "A_ " : "0189-aąＡ\n")
            {
                var changed = valid.ToCharArray();
                changed[i] = invalid;
                Assert.False(SyncthingTenantApi.ValidId(new string(changed)));
            }
        }
        Assert.True(SyncthingTenantApi.ValidId(string.Join("-", Enumerable.Repeat("BCDEFG6", 8))));
    }
}
