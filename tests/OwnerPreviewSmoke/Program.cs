using System.Diagnostics;
using System.Net.Sockets;
using System.Text.Json;
using GettingThingsMarkdown.Automations;
using GettingThingsMarkdown.Client.Desktop;
using GettingThingsMarkdown.Client.Shared;

// Disposable GitHub Actions kind fixture, never a real account.
if (Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true")
    throw new InvalidOperationException("owner_preview_smoke_ci_only");
ApiConfiguration.BaseAddress = new Uri("http://127.0.0.1:5080/");
using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(8));
var ct = timeout.Token;
var root = Directory.CreateTempSubdirectory("gtmd-owner-preview-").FullName;
try
{
    var workspace = new MarkdownWorkspace(Directory.CreateDirectory(Path.Combine(root, "notes")).FullName);
    var email = "owner-preview-" + Guid.NewGuid().ToString("N") + "@example.invalid";
    var password = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(24));
    using var api = new AccountApi();
    var created = await api.RegisterAsync(email, password, "basic");
    var account = await api.LoginAsync(email, password);
    Check(created.Id == account.Id && account.EmailVerified && account.CanWrite, "registration_login");
    var ns = "gtm-" + account.Id.ToString("N");
    await UntilAsync(async () => (await api.TenantAsync()).Status == "Ready", "tenant_ready", ct);
    Console.WriteLine("PASS: actual account registration, login and provisioned tenant");

    string key, first, second;
    const string relative = "ToDo/preview.md";
    const string original = "---\nstatus: doing\n---\n# Owner preview\nPRIVATE_OWNER_PREVIEW_01\n";
    const string changed = "---\nstatus: doing\n---\n# Edited\nPRIVATE_OWNER_PREVIEW_02\n";
    using (var forward = Launch("kubectl", "--context", "kind-gtm", "-n", ns,
               "port-forward", "--address", "127.0.0.1", "svc/sync", "22002:22000"))
    {
        try
        {
            await UntilAsync(async () =>
            {
                if (forward.HasExited) throw new InvalidOperationException("sync_port_forward_exited");
                using var socket = new TcpClient();
                try { await socket.ConnectAsync("127.0.0.1", 22002, ct); return true; }
                catch (SocketException) { return false; }
            }, "sync_port_forward", ct);
            await using var client = new LocalSyncthingEngine(Path.Combine(root, "profile-first"));
            client.BindAccount(account.Id);
            await client.GenerateRecoverySecretAsync("notes", ct);
            key = await client.ExportRecoverySecretAsync("notes", ct)
                ?? throw new InvalidOperationException("recovery_key_missing");
            await client.ImportRecoverySecretAsync("notes", key, ct);
            await client.StartAsync(ct);
            var id = await client.DeviceIdAsync(ct);
            var pair = await api.PairDeviceAsync(id, "owner-preview-ci");
            Check(pair.EncryptionMode.Contains("Untrusted Device Encryption", StringComparison.Ordinal),
                "server_encryption_mode");
            await client.ConfigureFolderAsync(workspace.Root, pair.FolderId, pair.ServerDeviceId,
                "tcp://127.0.0.1:22002", ct);

            await workspace.SaveAsync(relative, original, ct);
            Check(workspace.List().Contains(relative) && await workspace.ReadAsync(relative, ct) == original,
                "markdown_create");
            first = await DualHeadAsync(ns, null, ct);
            await workspace.SaveAsync(relative, changed, ct);
            Check(await workspace.ReadAsync(relative, ct) == changed, "markdown_edit");
            second = await DualHeadAsync(ns, first, ct);
            foreach (var role in new[] { "sync", "history" })
            {
                var repo = role == "sync" ? "/data/git" : "/var/lib/gitea/git/repositories/archive/history.git";
                foreach (var sha in new[] { first, second })
                {
                    var names = await KubeAsync(ns, role, ["git", "--git-dir=" + repo,
                        "ls-tree", "-r", "--name-only", sha], ct);
                    Check(!names.Contains("preview.md", StringComparison.Ordinal), "encrypted_git_names");
                    await KubeAsync(ns, role, ["sh", "-ec",
                        "if git --git-dir=\"$1\" grep -q -F PRIVATE_OWNER_PREVIEW \"$2\" --; then exit 7; else test \"$?\" -eq 1; fi",
                        "check", repo, sha], ct);
                }
            }
            Console.WriteLine("PASS: actual desktop native sync, Markdown create/edit and two matching encrypted Git revisions");
        }
        finally
        {
            if (!forward.HasExited) forward.Kill(entireProcessTree: true);
            await forward.WaitForExitAsync();
        }
    }

    using var freshApi = new AccountApi();
    var recovered = await freshApi.LoginAsync(email, password);
    await using var clean = new LocalSyncthingEngine(Path.Combine(root, "profile-clean"));
    clean.BindAccount(recovered.Id);
    Check(await clean.ExportRecoverySecretAsync("notes", ct) is null, "clean_profile");
    await clean.ImportRecoverySecretAsync("notes", key, ct);
    using var history = JsonDocument.Parse(await freshApi.EncryptedHistoryJsonAsync("commits", ct));
    var revisions = history.RootElement.EnumerateArray().Select(x => x.GetProperty("sha").GetString()).ToArray();
    Check(revisions.Contains(first) && revisions.Contains(second), "history_api_revisions");
    var destination = Directory.CreateDirectory(Path.Combine(root, "restore")).FullName;
    var oldCopy = await clean.RestoreSnapshotAsync(freshApi, first, destination, ct);
    var newCopy = await clean.RestoreSnapshotAsync(freshApi, second, destination, ct);
    Check(await File.ReadAllTextAsync(Path.Combine(oldCopy, relative), ct) == original, "restore_old_exact");
    Check(await File.ReadAllTextAsync(Path.Combine(newCopy, relative), ct) == changed, "restore_new_exact");
    Check(await workspace.ReadAsync(relative, ct) == changed && oldCopy != newCopy, "source_preserved");
    Console.WriteLine("PASS: actual history API and native offline decrypt in clean account profile; both exact versions; source preserved");
}
finally { Directory.Delete(root, recursive: true); }

static void Check(bool condition, string phase)
{
    if (!condition) throw new InvalidOperationException("owner_preview_failed_" + phase);
}

static Process Launch(string binary, params string[] args)
{
    var info = new ProcessStartInfo(binary) { UseShellExecute = false };
    foreach (var arg in args) info.ArgumentList.Add(arg);
    return Process.Start(info) ?? throw new InvalidOperationException("process_start_failed");
}

static async Task<string> KubeAsync(string ns, string role, string[] command, CancellationToken ct)
{
    var info = new ProcessStartInfo("kubectl") { UseShellExecute = false,
        RedirectStandardOutput = true, RedirectStandardError = true };
    foreach (var arg in new[] { "--context", "kind-gtm", "-n", ns, "exec", role + "-0", "--" }.Concat(command))
        info.ArgumentList.Add(arg);
    using var process = Process.Start(info) ?? throw new InvalidOperationException("kubectl_start_failed");
    var stdout = process.StandardOutput.ReadToEndAsync();
    var stderr = process.StandardError.ReadToEndAsync();
    try { await process.WaitForExitAsync(ct); }
    catch (OperationCanceledException)
    {
        if (!process.HasExited) process.Kill(entireProcessTree: true);
        await process.WaitForExitAsync();
        throw;
    }
    await Task.WhenAll(stdout, stderr);
    if (process.ExitCode != 0) throw new IOException("fixture_git_command_failed_" + role + "_" + process.ExitCode);
    return (await stdout).Trim();
}

static async Task UntilAsync(Func<Task<bool>> condition, string phase, CancellationToken ct)
{
    for (int n = 0; n < 90; n++)
    {
        ct.ThrowIfCancellationRequested();
        if (await condition()) return;
        await Task.Delay(TimeSpan.FromSeconds(2), ct);
    }
    throw new TimeoutException("owner_preview_timeout_" + phase);
}

static async Task<string> DualHeadAsync(string ns, string? previous, CancellationToken ct)
{
    string? matched = null;
    await UntilAsync(async () =>
    {
        try
        {
            const string a = "/data/git";
            const string b = "/var/lib/gitea/git/repositories/archive/history.git";
            var left = await KubeAsync(ns, "sync", ["git", "--git-dir=" + a, "rev-parse", "main"], ct);
            var right = await KubeAsync(ns, "history", ["git", "--git-dir=" + b, "rev-parse", "main"], ct);
            if (left != right || left == previous || left.Length is not (40 or 64)) return false;
            var files = await KubeAsync(ns, "sync", ["git", "--git-dir=" + a, "ls-tree", "-r", "--name-only", left], ct);
            if (string.IsNullOrEmpty(files)) return false;
            matched = left;
            return true;
        }
        catch (IOException) { return false; }
    }, "dual_git_head", ct);
    return matched!;
}
