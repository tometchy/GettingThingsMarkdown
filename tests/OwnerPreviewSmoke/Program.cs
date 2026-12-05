using System.Diagnostics;
using System.Text.Json;
using GettingThingsMarkdown.Automations;
using GettingThingsMarkdown.Client.Desktop;
using GettingThingsMarkdown.Client.Shared;

// Disposable GitHub Actions kind fixture, never a real account.
if (Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true")
    throw new InvalidOperationException("owner_preview_smoke_ci_only");
ApiConfiguration.BaseAddress = new Uri("http://127.0.0.1:5080/");
if (args.Contains("--gui"))
{
    GuiSmoke.Run();
    return;
}
Environment.SetEnvironmentVariable("GTM_LOCAL_KIND_PREVIEW", "1");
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
    var entitlement = await api.CurrentAsync();
    Check(entitlement.Id == account.Id && entitlement.Plan == "basic" &&
        entitlement.Entitlement == "trial" && entitlement.CanWrite &&
        entitlement.TrialUntilUtc > DateTimeOffset.UtcNow.AddYears(90), "development_trial");
    try
    {
        await api.CheckoutAsync("plus");
        throw new InvalidOperationException("preview_payment_not_blocked");
    }
    catch (HttpRequestException ex) when (ex.Message.Contains("HTTP 409", StringComparison.Ordinal)) { }
    Console.WriteLine("PASS: actual account and development trial; preview API blocks payments");
    var ns = "gtm-" + account.Id.ToString("N");
    await UntilAsync(async () => (await api.TenantAsync()).Status == "Ready", "tenant_ready", ct);
    Console.WriteLine("PASS: actual account registration, login and provisioned tenant");

    string key, first, second;
    const string relative = "ToDo/preview.md";
    const string original = "---\nstatus: doing\n---\n# Owner preview\nPRIVATE_OWNER_PREVIEW_01\n";
    const string changed = "---\nstatus: doing\n---\n# Edited\nPRIVATE_OWNER_PREVIEW_02\n";
    {
    await using var client = new LocalSyncthingEngine(Path.Combine(root, "profile-first"));
    client.BindAccount(account.Id);
    await client.GenerateRecoverySecretAsync(api, "notes", ct);
    key = await client.ExportRecoverySecretAsync("notes", ct)
        ?? throw new InvalidOperationException("recovery_key_missing");
    await client.ImportRecoverySecretAsync(api, "notes", key, ct);
    var vault = await api.GetVaultAsync(ct);
    Check(vault is { Replicated: true }, "vault_dual_git");
    var vaultA = await KubeAsync(ns, "sync", ["git", "--git-dir=/data/git", "rev-parse", "gtm-vault"], ct);
    var vaultB = await KubeAsync(ns, "history", ["git", "--git-dir=/var/lib/gitea/git/repositories/archive/history.git", "rev-parse", "gtm-vault"], ct);
    Check(vaultA == vaultB && (vaultA.Length is 40 or 64), "vault_ref_match");
    using (var anonymous = new HttpClient { BaseAddress = ApiConfiguration.BaseAddress })
    using (var rejected = await anonymous.GetAsync("api/vault", ct))
        Check(rejected.StatusCode == System.Net.HttpStatusCode.Unauthorized, "vault_requires_account");
    Console.WriteLine("PASS: independent recovery code and encrypted vault in both Git replicas");
    await client.StartAsync(ct);
    var id = await client.DeviceIdAsync(ct);
    var pair = await api.PairDeviceAsync(id, "owner-preview-ci");
    Check(pair.EncryptionMode.Contains("Untrusted Device Encryption", StringComparison.Ordinal),
        "server_encryption_mode");
    await client.ConfigureFolderAsync(workspace.Root, pair.FolderId, pair.ServerDeviceId,
        pair.Address, ct);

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
    const string completed = "---\nstatus: done\n---\n# Completed synthetic task\n";
    await workspace.SaveAsync("ToDo/completed.md", completed, ct);
    await UntilAsync(() => Task.FromResult(File.Exists(Path.Combine(workspace.Root, "Archive", "completed.md")) &&
        !File.Exists(Path.Combine(workspace.Root, "ToDo", "completed.md"))), "archive_automation", ct);
    Check(await workspace.ReadAsync("Archive/completed.md", ct) == completed, "archive_exact");
    Console.WriteLine("PASS: native desktop workspace automation archives completed task");
    }

    using var freshApi = new AccountApi();
    var recovered = await freshApi.LoginAsync(email, password);
    await using var clean = new LocalSyncthingEngine(Path.Combine(root, "profile-clean"));
    clean.BindAccount(recovered.Id);
    Check(await clean.ExportRecoverySecretAsync("notes", ct) is null, "clean_profile");
    try
    {
        await clean.ImportRecoverySecretAsync(freshApi, "notes",
            Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)), ct);
        throw new InvalidOperationException("wrong_recovery_code_accepted");
    }
    catch (System.Security.Cryptography.CryptographicException) { }
    await clean.ImportRecoverySecretAsync(freshApi, "notes", key, ct);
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
