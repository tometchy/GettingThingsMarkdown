using System.Security.Cryptography;

namespace GettingThingsMarkdown.Client.Desktop;

/// <summary>Local account-scoped folder key. No network or silent key replacement.
/// Confirmation is intentionally session-local in the engineering preview.</summary>
public sealed class FolderRecoveryStore
{
    private readonly string _directory;
    private string? _confirmed;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public FolderRecoveryStore(string directory) => _directory = Path.GetFullPath(directory);

    private string KeyPath(string folderId) => folderId == "notes"
        ? Path.Combine(_directory, "notes.txt")
        : throw new ArgumentException("Unsupported folder ID.");

    private static string Normalize(string key)
    {
        byte[] raw;
        try { raw = Convert.FromBase64String(key.Trim()); }
        catch (FormatException) { throw new ArgumentException("Invalid recovery secret."); }
        try
        {
            if (raw.Length != 32) throw new ArgumentException("Recovery secret must decode to 32 bytes.");
            return Convert.ToBase64String(raw);
        }
        finally { CryptographicOperations.ZeroMemory(raw); }
    }

    private static bool Equal(string a, string b) => CryptographicOperations.FixedTimeEquals(
        System.Text.Encoding.UTF8.GetBytes(a), System.Text.Encoding.UTF8.GetBytes(b));

    public async Task<string?> ReadAsync(string folderId, CancellationToken ct = default)
    {
        var path = KeyPath(folderId);
        if (!File.Exists(path)) return null;
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Recovery key must not be a symbolic link.");
        return Normalize(await File.ReadAllTextAsync(path, ct));
    }

    private async Task CreateAsync(string folderId, string key, CancellationToken ct)
    {
        // Write privately in the same directory and publish without overwrite.
        var path = KeyPath(folderId);
        var temp = Path.Combine(_directory, ".key-" + Guid.NewGuid().ToString("N"));
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write,
            Share = FileShare.None, Options = FileOptions.Asynchronous };
        if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        try
        {
            await using (var stream = new FileStream(temp, options))
            {
                await stream.WriteAsync(System.Text.Encoding.ASCII.GetBytes(key), ct);
                stream.Flush(flushToDisk: true);
            }
            File.Move(temp, path, overwrite: false);
        }
        finally { if (File.Exists(temp)) File.Delete(temp); }
    }

    public async Task GenerateAsync(string folderId, CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct);
        try
        {
            if (await ReadAsync(folderId, ct) is not null)
                throw new InvalidOperationException("A recovery key already exists. Export or confirm it; never replace it.");
            var raw = RandomNumberGenerator.GetBytes(32);
            try { await CreateAsync(folderId, Convert.ToBase64String(raw), ct); }
            finally { CryptographicOperations.ZeroMemory(raw); }
            _confirmed = null;
        }
        finally { _gate.Release(); }
    }

    public async Task ImportAndConfirmAsync(string folderId, string key, CancellationToken ct = default)
    {
        var normalized = Normalize(key);
        await _gate.WaitAsync(ct);
        try
        {
            var existing = await ReadAsync(folderId, ct);
            if (existing is null) await CreateAsync(folderId, normalized, ct);
            else if (!Equal(existing, normalized))
                throw new InvalidOperationException("Different folder key. Refusing replacement.");
            _confirmed = normalized;
        }
        finally { _gate.Release(); }
    }

    public async Task<string> RequireConfirmedAsync(string folderId, CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct);
        try
        {
            var existing = await ReadAsync(folderId, ct);
            if (existing is null || _confirmed is null || !Equal(existing, _confirmed))
                throw new InvalidOperationException("Confirm the recovery key from your independent backup first.");
            return existing;
        }
        finally { _gate.Release(); }
    }
}
