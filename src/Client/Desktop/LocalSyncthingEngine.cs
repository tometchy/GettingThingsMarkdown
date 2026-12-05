using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using GettingThingsMarkdown.Client.Shared;
using GettingThingsMarkdown.Automations;

namespace GettingThingsMarkdown.Client.Desktop;

/// <summary>A packaged, native Syncthing child process. Its identity and folder
/// encryption secrets live exclusively under the client's local profile.</summary>
public sealed class LocalSyncthingEngine : IEmbeddedSyncEngine
{
    private readonly string _profileRoot;
    private string? _profile;
    private Guid? _accountId;
    private FolderRecoveryStore? _recovery;
    private string? _pendingCode;
    private string? _pendingVault;
    private string _home => Path.Combine(_profile ?? throw new InvalidOperationException("Sign in first."), "syncthing");
    private string _keys => Path.Combine(_profile ?? throw new InvalidOperationException("Sign in first."), "keys");
    private FolderRecoveryStore Recovery => _recovery ?? throw new InvalidOperationException("Sign in first.");
    private HttpClient? _api;
    private Process? _process;
    private Process? _previewForward;
    private string? _previewAddress;
    private string? _apiKey;
    private FileSystemWatcher? _watcher;
    private string? _workspaceRoot;
    private readonly SemaphoreSlim _automationGate = new(1, 1);
    private readonly SemaphoreSlim _mailImportGate = new(1, 1);

    public LocalSyncthingEngine(string? profileRoot = null)
    {
        _profileRoot = profileRoot ?? Path.Combine(Environment.GetFolderPath(
            Environment.SpecialFolder.LocalApplicationData), "GettingThingsMarkdown");
    }

    public void BindAccount(Guid accountId)
    {
        if (accountId == Guid.Empty) throw new ArgumentException("Invalid account.");
        if (_accountId == accountId) return;
        if (_accountId.HasValue)
            throw new InvalidOperationException("Restart the application to use another account.");
        _profile = Path.Combine(_profileRoot, "accounts", accountId.ToString("N"));
        Directory.CreateDirectory(_home);
        Directory.CreateDirectory(_keys);
        RestrictPermissions(_profile, true);
        RestrictPermissions(_home, true);
        RestrictPermissions(_keys, true);
        _recovery = new FolderRecoveryStore(_keys);
        _accountId = accountId;
    }

    public async Task StartAsync(CancellationToken ct = default)
    {
        if (_api is not null && _process is { HasExited: false }) return;
        await StopProcessAsync();
        int port;
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        _apiKey = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
        var binary = GetBinary();
        var start = new ProcessStartInfo(binary)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = false,
            RedirectStandardError = false
        };
        start.ArgumentList.Add("serve");
        start.ArgumentList.Add("--home=" + _home);
        start.ArgumentList.Add("--no-browser");
        start.ArgumentList.Add("--gui-address=127.0.0.1:" + port);
        start.ArgumentList.Add("--gui-apikey=" + _apiKey);
        _process = Process.Start(start) ?? throw new InvalidOperationException(
            "Unable to launch embedded Syncthing.");
        _api = new HttpClient { BaseAddress = new Uri($"http://127.0.0.1:{port}/"),
            Timeout = TimeSpan.FromSeconds(10) };
        _api.DefaultRequestHeaders.Add("X-API-Key", _apiKey);
        try
        {
            for (int n = 0; n < 60; n++)
            {
                ct.ThrowIfCancellationRequested();
                if (_process.HasExited)
                    throw new InvalidOperationException("Embedded Syncthing exited unexpectedly.");
                try
                {
                    using var response = await _api.GetAsync("rest/system/status", ct);
                    if (response.IsSuccessStatusCode) return;
                }
                catch (HttpRequestException) { }
                await Task.Delay(300, ct);
            }
            throw new TimeoutException("Embedded Syncthing did not start.");
        }
        catch
        {
            await StopProcessAsync();
            throw;
        }
    }

    private static string GetBinary()
    {
        var overridePath = Environment.GetEnvironmentVariable("GTM_SYNCTHING_BINARY");
        if (!string.IsNullOrWhiteSpace(overridePath) && File.Exists(overridePath))
            return Path.GetFullPath(overridePath);
        var binary = RuntimeInformation.IsOSPlatform(OSPlatform.Windows) ? "syncthing.exe" : "syncthing";
        var bundled = Path.Combine(AppContext.BaseDirectory, "native",
            RuntimeInformation.RuntimeIdentifier, binary);
        if (!File.Exists(bundled))
            throw new FileNotFoundException(
                "Bundled Syncthing is missing. Run packaging/linux/bundle-syncthing.sh before launching desktop.",
                bundled);
        return bundled;
    }

    public async Task<string> DeviceIdAsync(CancellationToken ct = default)
    {
        var api = _api ?? throw new InvalidOperationException("Syncthing not started.");
        using var data = await api.GetAsync("rest/system/status", ct);
        data.EnsureSuccessStatusCode();
        using var json = JsonDocument.Parse(await data.Content.ReadAsStringAsync(ct));
        return json.RootElement.GetProperty("myID").GetString()!;
    }

    public async Task ConfigureFolderAsync(string path, string folderId,
        string remoteId, string remoteAddress, CancellationToken ct = default)
    {
        var api = _api ?? throw new InvalidOperationException("Syncthing not started.");
        path = Path.GetFullPath(path);
        if (!Directory.Exists(path) || path == Path.GetPathRoot(path))
            throw new ArgumentException("Select an existing non-root directory.");
        // No server configuration changes before the local key is confirmed.
        var key = await Recovery.RequireConfirmedAsync(folderId, ct);
        if (Environment.GetEnvironmentVariable("GTM_LOCAL_KIND_PREVIEW") == "1")
            remoteAddress = await LocalPreviewAddressAsync(ct);
        if (string.IsNullOrWhiteSpace(remoteAddress) ||
            !remoteAddress.StartsWith("tcp://", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("A reachable tcp:// address is required. On local kind use ./dev.sh expose-sync.");

        var deviceEndpoint = "rest/config/devices/" + Uri.EscapeDataString(remoteId);
        using var currentDevice = await api.GetAsync(deviceEndpoint, ct);
        JsonObject device;
        if (currentDevice.IsSuccessStatusCode)
            device = JsonNode.Parse(await currentDevice.Content.ReadAsStringAsync(ct))?.AsObject()
                ?? throw new InvalidOperationException("Missing existing device configuration.");
        else if (currentDevice.StatusCode == HttpStatusCode.NotFound)
            device = await api.GetFromJsonAsync<JsonObject>("rest/config/defaults/device", ct)
                ?? throw new InvalidOperationException("Missing Syncthing default device config.");
        else
            throw new HttpRequestException("Cannot inspect existing device.", null, currentDevice.StatusCode);
        device["deviceID"] = remoteId;
        device["name"] = "GTMD encrypted server";
        device["untrusted"] = true;
        device["addresses"] = new JsonArray(remoteAddress);
        using (var response = await api.PutAsJsonAsync(deviceEndpoint, device, ct))
            response.EnsureSuccessStatusCode();

        // A retry must retain the existing folder configuration. Never
        // change its path behind Syncthing's back: that can propagate deletions.
        using var currentFolder = await api.GetAsync("rest/config/folders/" + Uri.EscapeDataString(folderId), ct);
        JsonObject folder;
        if (currentFolder.IsSuccessStatusCode)
        {
            folder = JsonNode.Parse(await currentFolder.Content.ReadAsStringAsync(ct))?.AsObject()
                ?? throw new InvalidOperationException("Missing existing Syncthing folder config.");
            var oldPath = folder["path"]?.GetValue<string>() ?? "";
            var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            if (string.IsNullOrWhiteSpace(oldPath) ||
                !Path.TrimEndingDirectorySeparator(Path.GetFullPath(oldPath)).Equals(
                    Path.TrimEndingDirectorySeparator(path), comparison))
                throw new InvalidOperationException("Existing sync folder has a different path. Select the original folder.");
            if (folder["type"]?.GetValue<string>() != "sendreceive")
                throw new InvalidOperationException("Unexpected existing folder type.");
        }
        else if (currentFolder.StatusCode == HttpStatusCode.NotFound)
            folder = await api.GetFromJsonAsync<JsonObject>("rest/config/defaults/folder", ct)
                ?? throw new InvalidOperationException("Missing Syncthing default folder config.");
        else
            throw new HttpRequestException("Cannot inspect existing folder.", null, currentFolder.StatusCode);
        folder["id"] = folderId;
        folder["label"] = "GettingThingsMarkdown";
        folder["path"] = path;
        folder["type"] = "sendreceive";
        var devices = folder["devices"] as JsonArray ?? new JsonArray();
        var myId = await DeviceIdAsync(ct);
        if (!devices.Any(d => d?["deviceID"]?.ToString() == myId))
            devices.Add(new JsonObject { ["deviceID"] = myId });
        // Explicitly set the encryption password even if the defaults
        // already contain this peer.
        var remoteDevice = devices.FirstOrDefault(d => d?["deviceID"]?.ToString() == remoteId);
        if (remoteDevice is null)
            devices.Add(new JsonObject { ["deviceID"] = remoteId, ["encryptionPassword"] = key });
        else
            remoteDevice["encryptionPassword"] = key;
        if (folder["devices"] is null) folder["devices"] = devices;
        using var result = await api.PutAsJsonAsync("rest/config/folders/" + Uri.EscapeDataString(folderId),
            folder, ct);
        result.EnsureSuccessStatusCode();
        await StartAutomationWatcherAsync(path, ct);
    }

    private async Task StartAutomationWatcherAsync(string workspace, CancellationToken ct)
    {
        _watcher?.Dispose();
        _workspaceRoot = workspace;
        var todo = Path.Combine(workspace, "ToDo");
        Directory.CreateDirectory(todo);
        if ((File.GetAttributes(todo) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("ToDo must not be a symbolic link.");
        foreach (var path in Directory.EnumerateFiles(todo, "*.md", new EnumerationOptions {
            RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint }))
            await ProcessAutomationAsync(path, ct);
        _watcher = new FileSystemWatcher(todo, "*.md")
        {
            IncludeSubdirectories = true,
            NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite |
                           NotifyFilters.CreationTime,
            EnableRaisingEvents = true
        };
        _watcher.Created += (_, e) => _ = ProcessAutomationAsync(e.FullPath, CancellationToken.None);
        _watcher.Changed += (_, e) => _ = ProcessAutomationAsync(e.FullPath, CancellationToken.None);
        _watcher.Renamed += (_, e) => _ = ProcessAutomationAsync(e.FullPath, CancellationToken.None);
    }

    private async Task ProcessAutomationAsync(string path, CancellationToken ct)
    {
        if (_workspaceRoot is null) return;
        await _automationGate.WaitAsync(ct);
        try { await ArchiveCompletedTasks.ApplyAsync(_workspaceRoot, path, ct); }
        catch (IOException) { /* File may be in transit; next watcher event retries. */ }
        finally { _automationGate.Release(); }
    }

    public async Task<string> StatusAsync(string folderId, CancellationToken ct = default)
    {
        var api = _api ?? throw new InvalidOperationException("Syncthing not started.");
        using var r = await api.GetAsync(
            "rest/db/status?folder=" + Uri.EscapeDataString(folderId), ct);
        r.EnsureSuccessStatusCode();
        using var json = JsonDocument.Parse(await r.Content.ReadAsStringAsync(ct));
        return json.RootElement.TryGetProperty("state", out var state)
            ? state.GetString() ?? "unknown" : "unknown";
    }

    private Guid RecoveryAccount(AccountApi api, string folderId)
    {
        if (folderId != "notes" || _accountId is not Guid account || api.AccountId != account)
            throw new InvalidOperationException("Recovery requires the signed-in account and notes folder.");
        return account;
    }

    public Task<string?> ExportRecoverySecretAsync(string folderId, CancellationToken ct = default)
    {
        if (folderId != "notes" || _accountId is null) throw new InvalidOperationException("Sign in first.");
        return Task.FromResult(_pendingCode);
    }

    public async Task GenerateRecoverySecretAsync(AccountApi api, string folderId, CancellationToken ct = default)
    {
        var account = RecoveryAccount(api, folderId);
        if (_pendingVault is not null)
            throw new InvalidOperationException("Recovery code pending. Export and confirm it.");
        if (await Recovery.ReadAsync(folderId, ct) is not null || await api.GetVaultAsync(ct) is not null)
            throw new InvalidOperationException("Vault or local key exists. Use the original recovery code.");
        var created = RecoveryVault.Create(account);
        _pendingCode = created.Code;
        _pendingVault = created.Ciphertext;
    }

    public async Task ImportRecoverySecretAsync(AccountApi api, string folderId, string code,
        CancellationToken ct = default)
    {
        var account = RecoveryAccount(api, folderId);
        var envelope = _pendingVault is not null
            ? new VaultEnvelope(_pendingVault, false)
            : await api.GetVaultAsync(ct) ?? throw new InvalidOperationException("No recovery vault exists.");
        var folderKey = RecoveryVault.Unlock(account, envelope.Ciphertext, code);
        var existing = await Recovery.ReadAsync(folderId, ct);
        if (existing is not null && !CryptographicOperations.FixedTimeEquals(
            System.Text.Encoding.ASCII.GetBytes(existing), System.Text.Encoding.ASCII.GetBytes(folderKey)))
            throw new InvalidOperationException("Different folder key. Refusing replacement.");
        if (!envelope.Replicated) await api.CreateVaultAsync(envelope.Ciphertext, ct);
        await Recovery.ImportAndConfirmAsync(folderId, folderKey, ct);
        _pendingCode = null;
        _pendingVault = null;
    }

    public async Task RequireConfirmedRecoveryAsync(string folderId, CancellationToken ct = default)
        => _ = await Recovery.RequireConfirmedAsync(folderId, ct);

    private static void RestrictPermissions(string path, bool directory)
    {
        if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
            File.SetUnixFileMode(path, directory
                ? UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
                : UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }

    /// <summary>Restore a bounded encrypted Git snapshot entirely on a trusted
    /// desktop. The API returns ciphertext and no decryption secret.</summary>
    public async Task<string> RestoreSnapshotAsync(AccountApi api, string revisionSha,
        string destinationParent, CancellationToken ct = default)
    {
        if (!(revisionSha.Length is 40 or 64) ||
            revisionSha.Any(ch => !Uri.IsHexDigit(ch) || char.IsUpper(ch)))
            throw new ArgumentException("Invalid Git revision.");
        if (!Directory.Exists(destinationParent))
            throw new DirectoryNotFoundException(destinationParent);
        var secret = await Recovery.ReadAsync("notes", ct);
        if (string.IsNullOrWhiteSpace(secret))
            throw new InvalidOperationException("Import the local E2EE recovery secret before restoring.");

        var root = Path.Combine(Path.GetTempPath(), "gtm-encrypted-" + Guid.NewGuid().ToString("N"));
        var outDir = Path.Combine(Path.GetFullPath(destinationParent),
            "GTMD-restored-" + revisionSha[..8] + "-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(root);
        RestrictPermissions(root, true);
        bool complete = false;
        try
        {
            using var tree = JsonDocument.Parse(await api.EncryptedHistoryJsonAsync(
                "tree/" + revisionSha, ct));
            var json = tree.RootElement;
            if (json.TryGetProperty("truncated", out var truncated) &&
                truncated.ValueKind == JsonValueKind.True)
                throw new InvalidOperationException("Historical tree is truncated.");
            var entries = json.GetProperty("tree").EnumerateArray()
                .Where(x => x.GetProperty("type").GetString() == "blob").ToArray();
            if (entries.Length == 0 || entries.Length > 4096)
                throw new InvalidOperationException("Unsupported history size (file count).");
            long transferred = 0;
            foreach (var entry in entries)
            {
                ct.ThrowIfCancellationRequested();
                string relative = entry.GetProperty("path").GetString() ??
                    throw new InvalidOperationException("Missing encrypted filename.");
                if (!ValidEncryptedRelativePath(relative))
                    throw new InvalidOperationException("Unsafe filename in encrypted Git history.");
                string blobSha = entry.GetProperty("sha").GetString() ??
                    throw new InvalidOperationException("Missing Git object ID.");
                if (!(blobSha.Length is 40 or 64) || blobSha.Any(ch => !Uri.IsHexDigit(ch)))
                    throw new InvalidOperationException("Invalid Git blob SHA.");
                using var data = JsonDocument.Parse(await api.EncryptedHistoryJsonAsync(
                    "blob/" + blobSha, ct));
                string content = data.RootElement.GetProperty("content").GetString() ??
                    throw new InvalidOperationException("Missing encrypted blob content.");
                var bytes = Convert.FromBase64String(content);
                var header = System.Text.Encoding.ASCII.GetBytes("blob " + bytes.Length + "\0");
                using var hash = IncrementalHash.CreateHash(blobSha.Length == 40
                    ? HashAlgorithmName.SHA1 : HashAlgorithmName.SHA256);
                hash.AppendData(header);
                hash.AppendData(bytes);
                if (!Convert.ToHexString(hash.GetHashAndReset()).Equals(blobSha, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("Encrypted Git blob hash mismatch.");
                transferred += bytes.Length;
                if (transferred > 128L * 1024 * 1024)
                    throw new InvalidOperationException("History restore is limited to 128 MiB of ciphertext.");
                string path = Path.GetFullPath(Path.Combine(root, relative));
                if (!path.StartsWith(root + Path.DirectorySeparatorChar,
                    StringComparison.Ordinal))
                    throw new InvalidOperationException("Encrypted history path traversal.");
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                await using var target = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                await target.WriteAsync(bytes, ct);
            }

            Directory.CreateDirectory(outDir);
            RestrictPermissions(outDir, true);
            var psi = new ProcessStartInfo(GetBinary())
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardError = true,
                RedirectStandardOutput = true
            };
            // Avoid exposing the secret in process arguments, logs, Git or URLs.
            psi.Environment["FOLDER_PASSWORD"] = secret.Trim();
            psi.ArgumentList.Add("decrypt");
            psi.ArgumentList.Add("--folder-id=notes");
            psi.ArgumentList.Add("--to=" + outDir);
            psi.ArgumentList.Add(root);
            using var process = Process.Start(psi) ??
                throw new InvalidOperationException("Cannot start bundled Syncthing decrypt.");
            var stderr = process.StandardError.ReadToEndAsync();
            var stdout = process.StandardOutput.ReadToEndAsync();
            try { await process.WaitForExitAsync(ct); }
            catch (OperationCanceledException)
            {
                if (!process.HasExited) process.Kill(entireProcessTree: true);
                await process.WaitForExitAsync();
                await Task.WhenAll(stderr, stdout);
                throw;
            }
            await Task.WhenAll(stderr, stdout);
            if (process.ExitCode != 0)
                throw new InvalidOperationException("Encrypted history decryption failed (exit " + process.ExitCode + ").");
            complete = true;
            return outDir;
        }
        finally
        {
            if (Directory.Exists(root)) Directory.Delete(root, recursive: true);
            if (!complete && Directory.Exists(outDir))
                Directory.Delete(outDir, recursive: true);
        }
    }

    private static bool ValidEncryptedRelativePath(string path) =>
        !string.IsNullOrWhiteSpace(path) &&
        !Path.IsPathRooted(path) &&
        !path.Contains('\\') &&
        !path.Any(char.IsControl) &&
        path.Split('/').All(part => part.Length > 0 && part is not "." and not ".." and not ".git");

    // The mailbox RSA secret is separate from the Syncthing symmetric folder
    // secret. No server can derive one from the other.
    public Task<string> EnsureMailPublicKeyAsync(Guid accountId, CancellationToken ct = default) =>
        TrustedMailImporter.EnsurePublicKeyAsync(_keys, accountId, ct);

    public Task<int> ImportMailTasksAsync(AccountApi api, Guid accountId,
        string workspaceRoot, CancellationToken ct = default) =>
        ImportMailSeriallyAsync(api, accountId, workspaceRoot, archive: false, ct);

    public Task<int> RestoreArchivedMailTasksAsync(AccountApi api, Guid accountId,
        string workspaceRoot, CancellationToken ct = default) =>
        ImportMailSeriallyAsync(api, accountId, workspaceRoot, archive: true, ct);

    private async Task<int> ImportMailSeriallyAsync(AccountApi api, Guid accountId,
        string workspaceRoot, bool archive, CancellationToken ct)
    {
        await _mailImportGate.WaitAsync(ct);
        try
        {
            return archive
                ? await TrustedMailImporter.RestoreArchiveAsync(_keys, accountId,
                    api, workspaceRoot, ct)
                : await TrustedMailImporter.ImportAsync(_keys, accountId,
                    api, workspaceRoot, ct);
        }
        finally { _mailImportGate.Release(); }
    }

    public Task<string?> ExportMailPrivateKeyAsync(Guid accountId,
        CancellationToken ct = default) =>
        TrustedMailImporter.ExportPrivateKeyAsync(_keys, accountId, ct);

    public Task ImportMailPrivateKeyAsync(Guid accountId, string privateKeyPem,
        CancellationToken ct = default) =>
        TrustedMailImporter.ImportPrivateKeyAsync(_keys, accountId, privateKeyPem, ct);

    // Development launcher only. Never take a cluster/context or namespace
    // from a remote response. Production clients do not need kubectl.
    private async Task<string> LocalPreviewAddressAsync(CancellationToken ct)
    {
        if (ApiConfiguration.BaseAddress != new Uri("http://127.0.0.1:5080/") || _accountId is null)
            throw new InvalidOperationException("Local preview requires the explicit loopback development API.");
        if (_previewForward is { HasExited: false } && _previewAddress is not null)
            return _previewAddress;
        await StopPreviewForwardAsync();
        var info = new ProcessStartInfo("kubectl") { UseShellExecute = false,
            RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
        foreach (var arg in new[] { "--context", "kind-gtm", "-n", "gtm-" + _accountId.Value.ToString("N"),
            "port-forward", "--address", "127.0.0.1", "svc/sync", ":22000" })
            info.ArgumentList.Add(arg);
        var process = Process.Start(info) ?? throw new InvalidOperationException("Local preview forwarding failed to start.");
        _previewForward = process;
        _ = process.StandardError.ReadToEndAsync();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(25));
        try
        {
            while (await process.StandardOutput.ReadLineAsync(deadline.Token) is { } line)
            {
                const string prefix = "Forwarding from 127.0.0.1:";
                const string suffix = " -> 22000";
                if (line.StartsWith(prefix, StringComparison.Ordinal) &&
                    line.EndsWith(suffix, StringComparison.Ordinal) &&
                    int.TryParse(line[prefix.Length..^suffix.Length], out var port) &&
                    port is > 0 and <= 65535)
                {
                    _ = process.StandardOutput.ReadToEndAsync();
                    _previewAddress = "tcp://127.0.0.1:" + port;
                    return _previewAddress;
                }
            }
            throw new InvalidOperationException("Local preview port-forward exited; check dev.sh status.");
        }
        catch
        {
            await StopPreviewForwardAsync();
            throw;
        }
    }

    private async Task StopPreviewForwardAsync()
    {
        var process = _previewForward;
        _previewForward = null;
        _previewAddress = null;
        if (process is null) return;
        try
        {
            if (!process.HasExited) process.Kill(entireProcessTree: true);
            await process.WaitForExitAsync();
        }
        finally { process.Dispose(); }
    }

    private async Task StopProcessAsync()
    {
        var process = _process;
        var api = _api;
        _process = null;
        _api = null;
        try
        {
            if (process is null || process.HasExited) return;
            if (api is not null)
            {
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                try
                {
                    using var response = await api.PostAsync("rest/system/shutdown", null, timeout.Token);
                    if (response.IsSuccessStatusCode) await process.WaitForExitAsync(timeout.Token);
                }
                catch (HttpRequestException) { }
                catch (OperationCanceledException) { }
            }
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
                await process.WaitForExitAsync();
            }
        }
        finally
        {
            api?.Dispose();
            process?.Dispose();
        }
    }

    public async ValueTask DisposeAsync()
    {
        _watcher?.Dispose();
        try { await StopProcessAsync(); }
        finally { await StopPreviewForwardAsync(); }
    }
}
