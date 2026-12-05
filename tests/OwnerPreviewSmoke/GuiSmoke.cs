using System.Globalization;
using System.Security.Cryptography;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Input.Platform;
using Avalonia.Interactivity;
using Avalonia.Themes.Fluent;
using Avalonia.VisualTree;
using GettingThingsMarkdown.Client.Desktop;
using GettingThingsMarkdown.Client.Shared;

// Uses the actual shared AccountView in a real Linux X11 window (Xvfb).
// Routed clicks exercise its event handlers, not a second view model or mocked API.
// The file picker is not automated; the normal path fields are used.
public static class GuiSmoke
{
    internal static Exception? Failure;
    internal static string Root = "";
    internal static bool StartupOnly;

    public static void Run()
    {
        CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en-US");
        Environment.SetEnvironmentVariable("GTM_LOCAL_KIND_PREVIEW", "1");
        Root = Directory.CreateTempSubdirectory("gtmd-gui-").FullName;
        StartupOnly = Environment.GetEnvironmentVariable("GTM_GUI_STARTUP_ONLY") == "1";
        ClientRuntime.EmbeddedSyncEngineFactory = () =>
            new LocalSyncthingEngine(Path.Combine(Root, Guid.NewGuid().ToString("N")));
        try
        {
            AppBuilder.Configure<GuiSmokeApp>().UsePlatformDetect()
                .StartWithClassicDesktopLifetime([]);
            if (Failure is not null) throw new InvalidOperationException("owner_preview_gui_failed", Failure);
        }
        finally { Directory.Delete(Root, recursive: true); }
    }

    internal static async Task<T> Find<T>(AccountView view, string name) where T : Control
    {
        for (int i = 0; i < 100; i++)
        {
            var item = view.GetVisualDescendants().OfType<T>().FirstOrDefault(c => c.Name == name);
            if (item is not null) return item;
            await Task.Delay(50);
        }
        throw new InvalidOperationException("gui_control_missing_" + name);
    }

    internal static void Check(bool condition, string stage)
    {
        if (!condition) throw new InvalidOperationException("gui_failed_" + stage);
    }

    internal static async Task Click(AccountView view, string name, bool error = false)
    {
        var button = await Find<Button>(view, name);
        Check(button.IsEnabled, name + "_enabled");
        button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        for (int i = 0; i < 2400 && !view.CanClose; i++) await Task.Delay(100);
        Check(view.CanClose, name + "_timeout");
        var status = (await Find<TextBlock>(view, "status")).Text ?? "";
        // Do not emit raw status, which might contain local paths or server details.
        Check(error ? status.StartsWith("Error:", StringComparison.Ordinal) :
            status == "Completed.", name + "_result");
    }

    internal static async Task Select(AccountView view, int index)
    {
        var tabs = await Find<TabControl>(view, "tabs");
        tabs.SelectedIndex = index;
        await Task.Delay(100);
        Check(tabs.SelectedIndex == index, "tab_selection");
    }

    internal static async Task Fill(AccountView view, string name, string text)
        => (await Find<TextBox>(view, name)).Text = text;

    internal static async Task<string> Revision(AccountView view)
    {
        await Select(view, 3);
        for (int i = 0; i < 60; i++)
        {
            await Click(view, "loadHistory");
            var list = await Find<ListBox>(view, "historyItems");
            // Bootstrap is empty. A new encrypted snapshot must have arrived.
            if (list.Items.Count >= 2 && list.Items[0] is string newest)
                return newest;
            await Task.Delay(2000);
        }
        throw new TimeoutException("gui_history_timeout");
    }

    internal static async Task RunScenario(Window window, AccountView first, Action<AccountView> replace)
    {
        var workspace = Directory.CreateDirectory(Path.Combine(Root, "workspace")).FullName;
        var output = Directory.CreateDirectory(Path.Combine(Root, "restored")).FullName;
        var mail = "gui-" + Guid.NewGuid().ToString("N") + "@example.invalid";
        var password = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
        await Find<TextBox>(first, "email");
        Check(!(await Find<Button>(first, "checkout")).IsEnabled, "no_live_checkout");
        if (StartupOnly)
        {
            Console.WriteLine("PASS: actual Avalonia window and preview payment guard");
            return;
        }

        await Fill(first, "email", mail);
        await Fill(first, "password", password);
        await Click(first, "register");
        await Select(first, 1);
        for (int i = 0; ; i++)
        {
            await Click(first, "tenantRefresh");
            if ((await Find<TextBlock>(first, "tenantState")).Text?.Contains("Ready", StringComparison.Ordinal) == true)
                break;
            Check(i < 90, "tenant_ready");
            await Task.Delay(2000);
        }
        Check(!(await Find<Button>(first, "pair")).IsEnabled, "vault_gate");
        await Fill(first, "folderPath", workspace);
        (await Find<CheckBox>(first, "newKeyAcknowledged")).IsChecked = true;
        await Click(first, "generateRecovery");
        await Click(first, "recovery");
        var clipboard = window.Clipboard ?? throw new InvalidOperationException("gui_clipboard_missing");
        var code = await clipboard.TryGetTextAsync() ?? throw new InvalidOperationException("gui_code_missing");
        Check(Convert.FromBase64String(code).Length == 32, "recovery_export");
        await clipboard.SetTextAsync("");
        await Fill(first, "recoveryImport", Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)));
        await Click(first, "importRecovery", error: true);
        Check(!(await Find<Button>(first, "pair")).IsEnabled, "wrong_code_gate");
        await Fill(first, "recoveryImport", code);
        await Click(first, "importRecovery");
        await Click(first, "pair");
        await Select(first, 2);
        var note = "ToDo/gui.md";
        const string text = "# GUI acceptance\nSynthetic file.\n";
        await Fill(first, "newDocument", note);
        await Fill(first, "editor", text);
        await Click(first, "saveDocument");
        Check(await File.ReadAllTextAsync(Path.Combine(workspace, note)) == text, "save");
        var documents = await Find<ListBox>(first, "documents");
        documents.SelectedItem = note;
        await Click(first, "openDocument");
        Check((await Find<TextBox>(first, "editor")).Text == text, "open");
        (await Find<Button>(first, "previewDocument")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Check((await Find<ContentControl>(first, "previewContent")).Content is not null, "preview");
        var revision = await Revision(first);
        await first.ShutdownAsync();

        // New AccountView, API session, and native profile; no original local key.
        var second = new AccountView();
        replace(second);
        await Fill(second, "email", mail);
        await Fill(second, "password", password);
        await Click(second, "login");
        await Select(second, 1);
        await Fill(second, "recoveryImport", code);
        await Click(second, "importRecovery");
        await Select(second, 3);
        await Click(second, "loadHistory");
        (await Find<ListBox>(second, "historyItems")).SelectedItem = revision;
        await Fill(second, "restoreDestination", output);
        await Click(second, "restoreHistory");
        var restored = Directory.GetDirectories(output).Single();
        Check(await File.ReadAllTextAsync(Path.Combine(restored, note)) == text, "clean_profile_restore");
        Check(await File.ReadAllTextAsync(Path.Combine(workspace, note)) == text, "original_preserved");
        Console.WriteLine("PASS: actual Avalonia window, registration, recovery clipboard, wrong code gate, pairing, note editor/preview, fresh login and local history restore");
    }
}

public sealed class GuiSmokeApp : Application
{
    public override void Initialize() => Styles.Add(new FluentTheme());

    public override void OnFrameworkInitializationCompleted()
    {
        var desktop = (IClassicDesktopStyleApplicationLifetime)ApplicationLifetime!;
        var view = new AccountView();
        var window = new Window { Width = 820, Height = 760, Content = view };
        desktop.MainWindow = window;
        window.Opened += async (_, _) =>
        {
            try
            {
                await GuiSmoke.RunScenario(window, view, next => { view = next; window.Content = next; });
            }
            catch (Exception ex) { GuiSmoke.Failure = ex; }
            finally
            {
                try { await view.ShutdownAsync(); }
                catch (Exception ex) { GuiSmoke.Failure ??= ex; }
                desktop.Shutdown(GuiSmoke.Failure is null ? 0 : 1);
            }
        };
        base.OnFrameworkInitializationCompleted();
    }
}
