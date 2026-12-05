using GettingThingsMarkdown.Automations;

namespace GettingThingsMarkdown.Tests;

public sealed class MarkdownWorkspaceTests
{
    [Fact]
    public async Task SaveOpenListAndRejectTraversal()
    {
        var root = Path.Combine(Path.GetTempPath(), "gtm-md-" + Guid.NewGuid());
        Directory.CreateDirectory(root);
        try
        {
            var notes = new MarkdownWorkspace(root);
            await notes.SaveAsync("Notes/hello.md", "# Hello\nTest");
            Assert.Equal("# Hello\nTest", await notes.ReadAsync("Notes/hello.md"));
            Assert.Equal(new[] { "Notes/hello.md" }, notes.List());
            await notes.SaveAsync("Notes/hello.md", "# Changed");
            Assert.Equal("# Changed", await notes.ReadAsync("Notes/hello.md"));
            Assert.Throws<ArgumentException>(() => notes.Resolve("../secret.md"));
            Assert.Throws<ArgumentException>(() => notes.Resolve("/tmp/outside.md"));
            Assert.Throws<ArgumentException>(() => notes.Resolve("image.png"));
            Assert.Throws<ArgumentException>(() => notes.Resolve("Notes/../secret.md"));
            await notes.SaveIfUnchangedAsync("Notes/new.md", "First", null);
            await Assert.ThrowsAsync<IOException>(() => notes.SaveIfUnchangedAsync("Notes/new.md", "Overwrite", null));
            Assert.Equal("First", await notes.ReadAsync("Notes/new.md"));
            await notes.SaveAsync("Notes/new.md", "Remote change");
            await Assert.ThrowsAsync<IOException>(() => notes.SaveIfUnchangedAsync("Notes/new.md", "My edit", "First"));
            Assert.Equal("Remote change", await notes.ReadAsync("Notes/new.md"));
            await notes.SaveIfUnchangedAsync("Notes/new.md", "Accepted", "Remote change");
            Assert.Equal("Accepted", await notes.ReadAsync("Notes/new.md"));
            if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
            {
                var outside = Directory.CreateDirectory(Path.Combine(root, "external"));
                await File.WriteAllTextAsync(Path.Combine(outside.FullName, "outside.md"), "Outside");
                Directory.CreateSymbolicLink(Path.Combine(root, "alias"), outside.FullName);
                Assert.DoesNotContain("alias/outside.md", notes.List());
            }
        }
        finally { Directory.Delete(root, recursive: true); }
    }
}
