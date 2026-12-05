using GettingThingsMarkdown.Client.Desktop;

namespace GettingThingsMarkdown.Tests;

public sealed class FolderRecoveryStoreTests
{
    [Fact]
    public async Task NewKeyRequiresConfirmationAndCleanProfileCanRecover()
    {
        var root = Path.Combine(Path.GetTempPath(), "gtm-recovery-" + Guid.NewGuid().ToString("N"));
        var a = Directory.CreateDirectory(Path.Combine(root, "a")).FullName;
        var b = Directory.CreateDirectory(Path.Combine(root, "b")).FullName;
        var c = Directory.CreateDirectory(Path.Combine(root, "c")).FullName;
        try
        {
            var first = new FolderRecoveryStore(a);
            await Assert.ThrowsAsync<InvalidOperationException>(() => first.RequireConfirmedAsync("notes"));
            await first.GenerateAsync("notes");
            var key = (await first.ReadAsync("notes"))!;
            Assert.Equal(32, Convert.FromBase64String(key).Length);
            if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite,
                    File.GetUnixFileMode(Path.Combine(a, "notes.txt")));
            await Assert.ThrowsAsync<InvalidOperationException>(() => first.RequireConfirmedAsync("notes"));
            await Assert.ThrowsAsync<InvalidOperationException>(() => first.GenerateAsync("notes"));
            await first.ImportAndConfirmAsync("notes", key);
            Assert.Equal(key, await first.RequireConfirmedAsync("notes"));
            var recovered = new FolderRecoveryStore(b);
            await recovered.ImportAndConfirmAsync("notes", key);
            Assert.Equal(key, await recovered.RequireConfirmedAsync("notes"));
            var other = new FolderRecoveryStore(c);
            await other.GenerateAsync("notes");
            var different = (await other.ReadAsync("notes"))!;
            Assert.NotEqual(key, different);
            await Assert.ThrowsAsync<InvalidOperationException>(() => recovered.ImportAndConfirmAsync("notes", different));
            Assert.Equal(key, await recovered.ReadAsync("notes"));
            await Assert.ThrowsAsync<ArgumentException>(() => recovered.ImportAndConfirmAsync("notes", "invalid"));
            await Assert.ThrowsAsync<ArgumentException>(() => recovered.ReadAsync("../notes"));
            var restarted = new FolderRecoveryStore(a);
            await Assert.ThrowsAsync<InvalidOperationException>(() => restarted.RequireConfirmedAsync("notes"));
            await restarted.ImportAndConfirmAsync("notes", key);
            Assert.Equal(key, await restarted.RequireConfirmedAsync("notes"));
        }
        finally { Directory.Delete(root, recursive: true); }
    }
}
