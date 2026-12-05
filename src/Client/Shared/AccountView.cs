using System.Globalization;
using System.Text.Json;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Platform.Storage;
using GettingThingsMarkdown.Automations;
using Avalonia.Input.Platform;
using Avalonia.Threading;

namespace GettingThingsMarkdown.Client.Shared;

// Exactly the same Avalonia controls and API client are used by the Linux/Windows
// desktop host and the browser/WASM host.
public sealed class AccountView : UserControl
{
    private readonly AccountApi _api = new();
    private readonly TabControl _tabs = new() { Name = "tabs" };
    private readonly TabItem _accountTab = new() { Name = "accountTab" };
    private readonly TabItem _syncTab = new() { Name = "syncTab" };
    private readonly TabItem _notesTab = new() { Name = "notesTab" };
    private readonly TabItem _historyTab = new() { Name = "historyTab" };
    private readonly TabItem _mailTab = new();
    private readonly Button _newNote = new() { Name = "newNote" };
    private readonly TextBlock _title = new() { FontSize = 27, FontWeight = Avalonia.Media.FontWeight.Bold };
    private readonly TextBlock _description = new() { TextWrapping = Avalonia.Media.TextWrapping.Wrap };
    private readonly TextBlock _status = new() { Name = "status", TextWrapping = Avalonia.Media.TextWrapping.Wrap };
    private readonly TextBlock _account = new() { Name = "account", TextWrapping = Avalonia.Media.TextWrapping.Wrap };
    private readonly TextBox _email = new() { Name = "email", PlaceholderText = "E-mail" };
    private readonly TextBox _password = new() { Name = "password", PasswordChar = '●' };
    private readonly ComboBox _plan = new() { SelectedIndex = 0 };
    private readonly ComboBox _billingInterval = new() { SelectedIndex = 0 };
    private readonly Button _register = new() { Name = "register" };
    private readonly Button _login = new() { Name = "login" };
    private readonly Button _resendVerification = new();
    private readonly Button _checkout = new() { Name = "checkout" };
    private readonly Button _portal = new() { Name = "portal" };
    private readonly Button _refresh = new();
    private readonly Button _language = new();
    private readonly Button _openLink = new();
    private readonly IEmbeddedSyncEngine? _sync = ClientRuntime.EmbeddedSyncEngineFactory?.Invoke();
    private readonly TextBlock _tenantState = new() { Name = "tenantState", TextWrapping = Avalonia.Media.TextWrapping.Wrap };
    private readonly TextBlock _storageState = new() { TextWrapping = Avalonia.Media.TextWrapping.Wrap };
    private readonly TextBlock _syncState = new() { TextWrapping = Avalonia.Media.TextWrapping.Wrap };
    private readonly TextBox _folderPath = new() { Name = "folderPath", PlaceholderText = "Path to notes folder" };
    private readonly TextBox _syncAddress = new() { PlaceholderText = "tcp://127.0.0.1:22000",
        Text = "tcp://127.0.0.1:22000" };
    private readonly Button _browse = new();
    private readonly Button _pair = new() { Name = "pair" };
    private readonly Button _refreshSync = new();
    private string? _pairedPath;
    private bool _vaultConfirmed;
    private bool LocalPreview => _sync is not null &&
        Environment.GetEnvironmentVariable("GTM_LOCAL_KIND_PREVIEW") == "1";
    private readonly Button _generateRecovery = new() { Name = "generateRecovery" };
    private readonly CheckBox _newKeyAcknowledged = new() { Name = "newKeyAcknowledged" };
    private readonly Button _recovery = new() { Name = "recovery" };
    private readonly TextBox _recoveryImport = new() { Name = "recoveryImport", PasswordChar = '●',
        PlaceholderText = "Paste recovery code from independent backup" };
    private readonly Button _importRecovery = new() { Name = "importRecovery" };
    private readonly Button _tenantRefresh = new() { Name = "tenantRefresh" };
    private readonly ListBox _devices = new() { MaxHeight = 160 };
    private readonly Button _refreshDevices = new();
    private readonly Button _revokeDevice = new();
    private readonly TextBox _newDocument = new() { Name = "newDocument", PlaceholderText = "Notes/new.md" };
    private readonly ListBox _documents = new() { Name = "documents", MaxHeight = 240 };
    private readonly ListBox _historyItems = new() { Name = "historyItems", MaxHeight = 160 };
    private readonly TextBlock _historyStatus = new() { Name = "historyStatus", TextWrapping = Avalonia.Media.TextWrapping.Wrap };
    private readonly Button _loadHistory = new() { Name = "loadHistory" };
    private readonly Button _restoreHistory = new() { Name = "restoreHistory" };
    private readonly TextBox _restoreDestination = new() { Name = "restoreDestination" };
    private readonly Button _browseRestoreDestination = new();
    private readonly TextBox _editor = new() { Name = "editor", AcceptsReturn = true, TextWrapping = Avalonia.Media.TextWrapping.Wrap,
        MinHeight = 180, MaxHeight = 500 };
    private readonly Button _listDocuments = new();
    private readonly Button _openDocument = new() { Name = "openDocument" };
    private readonly Button _saveDocument = new() { Name = "saveDocument" };
    private readonly Button _previewDocument = new() { Name = "previewDocument" };
    private readonly ContentControl _previewContent = new() { Name = "previewContent" };
    private readonly TextBlock _mailStatus = new() { TextWrapping = Avalonia.Media.TextWrapping.Wrap };
    private readonly Button _createMail = new();
    private readonly Button _refreshMail = new();
    private readonly Button _importMail = new();
    private readonly Button _restoreMailArchive = new();
    private readonly Button _rotateMail = new();
    private readonly TextBox _mailPassword = new() { PasswordChar = '●', PlaceholderText = "Password to add device or rotate inbox address" };
    private readonly Button _exportMailKey = new();
    private readonly TextBox _importMailKey = new() {
        AcceptsReturn = true, TextWrapping = Avalonia.Media.TextWrapping.Wrap,
        MinHeight = 70, MaxHeight = 110, PlaceholderText = "Paste RSA private key PEM from a trusted device"
    };
    private readonly Button _restoreMailKey = new();
    private readonly DispatcherTimer _mailTimer = new() { Interval = TimeSpan.FromSeconds(60) };
    private bool _mailImporting;
    private bool _busy;
    private MarkdownWorkspace? _workspace;
    private string? _openedDocument;
    private string? _openedText;
    private Uri? _pendingUrl;
    private AccountInfo? _current;
    private bool _polish = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "pl";

    public AccountView()
    {
        _plan.ItemsSource = new[] {
            "Mini · 10 GiB · $1.99/mo",
            "Plus · 75 GiB · $5.99/mo",
            "Pro · 500 GiB · $24.99/mo"
        };
        _billingInterval.ItemsSource = new[] { "Miesięcznie · Monthly", "Rocznie · Annual (-17–25%)" };
        _billingInterval.SelectedIndex = 0;
        _plan.SelectedIndex = 0;

        _register.Click += async (_, _) => await ExecuteAsync(async () =>
        {
            if (_current is not null) throw new InvalidOperationException("Restart to switch accounts.");
            var account = await _api.RegisterAsync(_email.Text ?? "", _password.Text ?? "", Plan);
            _sync?.BindAccount(account.Id);
            _current = account;
            _password.Text = "";
            Render();
            if (_sync is not null) _tabs.SelectedItem = _syncTab;
        });
        _login.Click += async (_, _) => await ExecuteAsync(async () =>
        {
            if (_current is not null) throw new InvalidOperationException("Restart to switch accounts.");
            var account = await _api.LoginAsync(_email.Text ?? "", _password.Text ?? "");
            _sync?.BindAccount(account.Id);
            _current = account;
            _password.Text = "";
            _plan.SelectedIndex = _current.Plan switch { "plus" => 1, "pro" => 2, _ => 0 };
            Render();
            if (_sync is not null) _tabs.SelectedItem = _syncTab;
        });
        _checkout.Click += async (_, _) => await ExecuteAsync(async () =>
        {
            _pendingUrl = await _api.CheckoutAsync(Plan, BillingInterval);
            Render();
        });
        _refresh.Click += async (_, _) => await ExecuteAsync(async () =>
        {
            _current = await _api.CurrentAsync();
            Render();
        });
        _portal.Click += async (_, _) => await ExecuteAsync(async () =>
        {
            _pendingUrl = await _api.PortalAsync();
            Render();
        });
        _resendVerification.Click += async (_, _) => await ExecuteAsync(async () =>
        {
            await _api.ResendVerificationAsync(_email.Text ?? "");
            _status.Text = T("Sprawdź skrzynkę e-mail (również spam).",
                "Check your inbox, including spam.");
        });
        _language.Click += (_, _) => { _polish = !_polish; Render(); };
        _billingInterval.SelectionChanged += (_, _) =>
        {
            var current = _plan.SelectedIndex;
            _plan.ItemsSource = BillingInterval == "year"
                ? new[] {
                    "Mini · 10 GiB · $17.88/year",
                    "Plus · 75 GiB · $59.88/year",
                    "Pro · 500 GiB · $239.88/year"
                }
                : new[] {
                    "Mini · 10 GiB · $1.99/mo",
                    "Plus · 75 GiB · $5.99/mo",
                    "Pro · 500 GiB · $24.99/mo"
                };
            _plan.SelectedIndex = current < 0 ? 0 : current;
        };
        _tenantRefresh.Click += async (_, _) => await ExecuteAsync(async () =>
        {
            var tenant = await _api.TenantAsync();
            try
            {
                var usage = await _api.StorageAsync();
                const double gib = 1024.0 * 1024 * 1024;
                _storageState.Text = T("Pliki: ", "Files: ") +
                    $"{usage.LiveBytes/gib:0.##}/{usage.QuotaBytes/gib:0.##} GiB; " +
                    T("Historia: ", "History: ") +
                    $"{usage.HistoryBytes/gib:0.##}/{usage.HistoryBudgetBytes/gib:0.##} GiB" +
                    (usage.Blocked ? T(" — limit przestrzeni; nowe dane mogą nie zostać zapisane", " — storage limit; new writes may fail") : "");
            }
            catch (HttpRequestException) { _storageState.Text = T("Pomiar przestrzeni niedostępny", "Storage usage unavailable"); }
            _tenantState.Text = T("Serwer: ", "Server: ") + tenant.Status +
                (tenant.ServerDeviceId is null ? "" : "\nSyncthing: " + tenant.ServerDeviceId) +
                (tenant.Detail is null ? "" : "\n" + tenant.Detail);
            if (!string.IsNullOrWhiteSpace(tenant.LocalSyncAddress))
                _syncAddress.Text = tenant.LocalSyncAddress;
        });
        _browse.Click += async (_, _) => await ExecuteAsync(async () =>
        {
            var top = TopLevel.GetTopLevel(this) ??
                throw new InvalidOperationException("No window available.");
            var choices = await top.StorageProvider.OpenFolderPickerAsync(
                new FolderPickerOpenOptions { Title = "GettingThingsMarkdown",
                    AllowMultiple = false });
            var localPath = choices.FirstOrDefault()?.TryGetLocalPath();
            if (!string.IsNullOrEmpty(localPath)) _folderPath.Text = localPath;
        });
        _pair.Click += async (_, _) => await ExecuteAsync(async () =>
        {
            if (_current is null || _sync is null)
                throw new InvalidOperationException("Sign in first.");
            if (string.IsNullOrWhiteSpace(_folderPath.Text))
                throw new InvalidOperationException(T("Wybierz istniejący folder testowy.", "Choose an existing test folder."));
            var path = Path.GetFullPath(_folderPath.Text);
            if (!Directory.Exists(path) || path == Path.GetPathRoot(path))
                throw new InvalidOperationException(T("Wybierz istniejący folder testowy.", "Choose an existing test folder."));
            if (!_vaultConfirmed) throw new InvalidOperationException(T("Najpierw odblokuj sejf.", "Unlock the vault first."));
            await _sync.RequireConfirmedRecoveryAsync("notes");
            await _sync.StartAsync();
            var id = await _sync.DeviceIdAsync();
            var remote = await _api.PairDeviceAsync(id, Environment.MachineName);
            var address = !string.IsNullOrWhiteSpace(remote.Address)
                ? remote.Address : _syncAddress.Text ?? "";
            await _sync.ConfigureFolderAsync(path, remote.FolderId,
                remote.ServerDeviceId, address);
            _syncState.Text = T("Urządzenie połączone: ", "Device paired: ") + id +
                "\n" + await _sync.StatusAsync(remote.FolderId);
            _pairedPath = path;
            _folderPath.Text = path;
            _workspace = new MarkdownWorkspace(path);
            _documents.ItemsSource = _workspace.List();
            Render();
            ResetEditor();
            _tabs.SelectedItem = _notesTab;
        });
        _refreshSync.Click += async (_, _) => await ExecuteAsync(async () =>
        {
            if (_sync is null || _pairedPath is null) throw new InvalidOperationException("Pair the folder first.");
            _syncState.Text = T("Lokalny stan Syncthing: ", "Local Syncthing state: ") + await _sync.StatusAsync("notes")
                + T("\nStan idle nie potwierdza jeszcze zapisu w obu Git. Sprawdź Historię.", "\nIdle is not proof of both Git copies. Check History.");
        });
        _generateRecovery.Click += async (_, _) => await ExecuteAsync(async () =>
        {
            if (_current is null || _sync is null || _newKeyAcknowledged.IsChecked != true)
                throw new InvalidOperationException(T("Potwierdź, że to nowy folder bez wcześniejszych danych.", "Confirm this is a new folder without existing data."));
            await _sync.GenerateRecoverySecretAsync(_api, "notes");
            _newKeyAcknowledged.IsChecked = false;
            _syncState.Text = T("Skopiuj klucz do niezależnego sejfu lub na papier. Następnie wklej go z kopii i potwierdź przed synchronizacją.",
                "Copy the key to an independent password vault or paper. Then paste it from that backup and confirm before syncing.");
        });
        _importRecovery.Click += async (_, _) => await ExecuteAsync(async () =>
        {
            if (_current is null || _sync is null) throw new InvalidOperationException("Sign in first.");
            await _sync.ImportRecoverySecretAsync(_api, "notes", _recoveryImport.Text ?? "");
            _recoveryImport.Text = "";
            _vaultConfirmed = true;
            Render();
            _syncState.Text = T("Sejf odblokowany lokalnie; zapis w obu Git potwierdzony. Zachowaj niezależną kopię kodu.",
                "Vault unlocked locally; both Git copies confirmed. Keep the independent code backup.");
        });
        _recovery.Click += async (_, _) => await ExecuteAsync(async () =>
        {
            if (_sync is null) return;
            var key = await _sync.ExportRecoverySecretAsync("notes");
            if (string.IsNullOrEmpty(key))
                throw new InvalidOperationException(T("Kod dostępny tylko podczas generowania. Po potwierdzeniu użyj niezależnej kopii.", "Code available only during setup. After confirmation use your independent backup."));
            var clipboard = TopLevel.GetTopLevel(this)?.Clipboard ??
                throw new InvalidOperationException("Clipboard unavailable.");
            await clipboard.SetTextAsync(key);
            _syncState.Text = T("Klucz odzyskiwania skopiowano. Chroń go.",
                "Recovery key copied. Protect it.");
        });
        _createMail.Click += async (_, _) => await ExecuteAsync(async () =>
        {
            if (_current is null || _sync is null) throw new InvalidOperationException("Sign in on a trusted client.");
            var publicKey = await _sync.EnsureMailPublicKeyAsync(_current.Id);
            var inbox = await _api.RegisterMailInboxAsync(publicKey, _mailPassword.Text);
            _mailPassword.Text = "";
            _mailStatus.Text = T("Przekieruj NOWE wiadomości na: ",
                "Forward NEW messages to: ") + inbox.Address +
                T("\nW Gmailu potwierdź przekierowanie, a następnie importuj wiadomość weryfikacyjną.",
                  "\nVerify the forwarding address in Gmail, then import its confirmation email.");
        });
        _refreshMail.Click += async (_, _) => await ExecuteAsync(async () =>
        {
            var state = await _api.MailInboxAsync();
            _mailStatus.Text = state.PublicKeyRegistered ?
                state.Address + T(" | zaszyfrowane oczekujące: ", " | encrypted pending: ") + state.Pending :
                T("Nie utworzono jeszcze skrzynki SMTP.", "Encrypted mail inbox not created yet.");
        });
        _importMail.Click += async (_, _) => await ExecuteAsync(async () =>
        {
            if (_current is null || _sync is null) throw new InvalidOperationException("Sign in first.");
            int imported = await _sync.ImportMailTasksAsync(_api, _current.Id, _folderPath.Text ?? "");
            _mailStatus.Text = T("Zaimportowano do lokalnego ToDo/: ",
                "Imported into local ToDo/: ") + imported;
        });
        _restoreMailArchive.Click += async (_, _) => await ExecuteAsync(async () =>
        {
            if (_current is null || _sync is null)
                throw new InvalidOperationException("Sign in on the trusted client first.");
            var count = await _sync.RestoreArchivedMailTasksAsync(
                _api, _current.Id, _folderPath.Text ?? "");
            _mailStatus.Text = T("Odzyskano wiadomości z zaszyfrowanego archiwum: ",
                "Recovered encrypted archived messages: ") + count;
        });
        _rotateMail.Click += async (_, _) => await ExecuteAsync(async () =>
        {
            if (string.IsNullOrWhiteSpace(_mailPassword.Text))
                throw new InvalidOperationException("Enter account password again.");
            var inbox = await _api.RotateMailAliasAsync(_mailPassword.Text);
            _mailPassword.Text = "";
            _mailStatus.Text = T("Stary adres wyłączony. Nowy: ",
                "Old address disabled. New address: ") + inbox.Address;
        });
        _exportMailKey.Click += async (_, _) => await ExecuteAsync(async () =>
        {
            if (_current is null || _sync is null) throw new InvalidOperationException("Sign in first.");
            var pem = await _sync.ExportMailPrivateKeyAsync(_current.Id);
            if (string.IsNullOrEmpty(pem))
                throw new InvalidOperationException("No local email private key to export.");
            var clip = TopLevel.GetTopLevel(this)?.Clipboard ??
                throw new InvalidOperationException("Clipboard not available.");
            await clip.SetTextAsync(pem);
            _mailStatus.Text = T("Klucz prywatny skopiowano. Przechowuj poza serwerem.",
                "Private key copied. Keep it off the server.");
        });
        _restoreMailKey.Click += async (_, _) => await ExecuteAsync(async () =>
        {
            if (_current is null || _sync is null) throw new InvalidOperationException("Sign in first.");
            await _sync.ImportMailPrivateKeyAsync(_current.Id, _importMailKey.Text ?? "");
            _importMailKey.Text = "";
            _mailStatus.Text = T("Klucz prywatny zaimportowany na urządzenie.",
                "Private key imported to this device.");
        });
        _mailTimer.Tick += async (_, _) =>
        {
            if (_busy || _mailImporting || _sync is null || _current is not { CanWrite: true } ||
                _current.Plan is not ("plus" or "pro") || _pairedPath is null || !Directory.Exists(_pairedPath))
                return;
            _mailImporting = true;
            try
            {
                // Poll only on trusted clients with an explicitly selected local folder.
                var count = await _sync.ImportMailTasksAsync(_api, _current.Id, _folderPath.Text!);
                if (count > 0)
                    _mailStatus.Text = T("Automatycznie zaimportowano z poczty: ",
                        "Automatically imported mail: ") + count;
            }
            catch (Exception ex)
            {
                // The encrypted queue is not acknowledged if local import fails.
                _mailStatus.Text = T("Import poczty odroczony: ",
                    "Mail import deferred: ") + ex.Message;
            }
            finally { _mailImporting = false; }
        };
        if (_sync is not null) _mailTimer.Start();

        _refreshDevices.Click += async (_, _) => await ExecuteAsync(async () =>
        {
            _devices.ItemsSource = await _api.DevicesAsync();
        });
        _revokeDevice.Click += async (_, _) => await ExecuteAsync(async () =>
        {
            var selected = _devices.SelectedItem as string;
            if (selected is null) throw new InvalidOperationException("Select a device.");
            await _api.RevokeDeviceAsync(selected);
            _devices.ItemsSource = await _api.DevicesAsync();
        });
        _loadHistory.Click += async (_, _) => await ExecuteAsync(async () =>
        {
            using var history = JsonDocument.Parse(await _api.EncryptedHistoryJsonAsync("commits"));
            var items = new List<string>();
            foreach (var item in history.RootElement.EnumerateArray().Take(20))
            {
                string sha = item.GetProperty("sha").GetString() ?? "";
                if (sha.Length is not (40 or 64)) continue;
                var message = item.GetProperty("commit").GetProperty("message").GetString() ?? "";
                items.Add(sha + " | " + message.Replace("\n", " ", StringComparison.Ordinal)[..Math.Min(message.Length, 80)]);
            }
            _historyItems.ItemsSource = items;
        });
        _browseRestoreDestination.Click += async (_, _) => await ExecuteAsync(async () =>
        {
            var top = TopLevel.GetTopLevel(this) ?? throw new InvalidOperationException("No desktop window.");
            var selection = await top.StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions {
                Title = T("Folder do odzyskania historii", "Choose restoration directory"),
                AllowMultiple = false
            });
            var path = selection.FirstOrDefault()?.TryGetLocalPath();
            if (!string.IsNullOrEmpty(path)) _restoreDestination.Text = path;
        });
        _restoreHistory.Click += async (_, _) => await ExecuteAsync(async () =>
        {
            if (_sync is null) return;
            string value = _historyItems.SelectedItem as string ??
                throw new InvalidOperationException("Select a historical Git revision.");
            string sha = value.Split(" | ", 2, StringSplitOptions.None)[0];
            if (string.IsNullOrWhiteSpace(_restoreDestination.Text))
                throw new InvalidOperationException(T("Wybierz osobny folder odzyskiwania.", "Choose a separate restoration directory."));
            var dir = Path.GetFullPath(_restoreDestination.Text);
            var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            if (_pairedPath is not null &&
                (Path.TrimEndingDirectorySeparator(dir).Equals(Path.TrimEndingDirectorySeparator(_pairedPath), comparison) ||
                dir.StartsWith(Path.TrimEndingDirectorySeparator(_pairedPath) + Path.DirectorySeparatorChar, comparison)))
                throw new InvalidOperationException(T("Odzyskaj poza synchronizowanym folderem.", "Restore outside the synchronized folder."));
            string restored = await _sync.RestoreSnapshotAsync(_api, sha, dir);
            _historyStatus.Text = T("Odzyskano zaszyfrowaną historię do: ",
                "History decrypted locally into: ") + restored;
        });
        _listDocuments.Click += async (_, _) => await ExecuteAsync(async () =>
        {
            if (string.IsNullOrWhiteSpace(_folderPath.Text))
                throw new InvalidOperationException(T("Najpierw wybierz folder w zakładce Synchronizacja.", "First choose a folder in the Sync tab."));
            if (_pairedPath is null)
                throw new InvalidOperationException(T("Najpierw połącz folder w zakładce Synchronizacja.", "Pair the folder in the Sync tab first."));
            var workspace = new MarkdownWorkspace(_pairedPath);
            if (_workspace?.Root != workspace.Root) ResetEditor();
            _workspace = workspace;
            _documents.ItemsSource = workspace.List();
            await Task.CompletedTask;
        });
        _openDocument.Click += async (_, _) => await ExecuteAsync(async () =>
        {
            if (_workspace is null) throw new InvalidOperationException("Select and list a workspace folder.");
            _openedDocument = _documents.SelectedItem as string
                ?? throw new InvalidOperationException("Choose a Markdown file.");
            _openedText = await _workspace.ReadAsync(_openedDocument);
            _editor.Text = _openedText;
            _newDocument.Text = _openedDocument;
        });
        _saveDocument.Click += async (_, _) => await ExecuteAsync(async () =>
        {
            if (_workspace is null) throw new InvalidOperationException("Select and list a workspace folder.");
            var path = (_newDocument.Text ?? _openedDocument ?? "").Trim();
            if (string.IsNullOrWhiteSpace(path)) throw new InvalidOperationException("Enter a Markdown file path.");
            var content = _editor.Text ?? "";
            await _workspace.SaveIfUnchangedAsync(path, content, path == _openedDocument ? _openedText : null);
            _openedDocument = path;
            _openedText = content;
            _documents.ItemsSource = _workspace.List();
        });
        _newNote.Click += (_, _) => ResetEditor();
        _previewDocument.Click += (_, _) =>
            _previewContent.Content = MarkdownPreview.Create(_editor.Text ?? "", _workspace, _openedDocument);
        _openLink.Click += async (_, _) =>
        {
            if (_pendingUrl is not null) await OpenAsync(_pendingUrl);
        };

        _accountTab.Content = Panel(_description, _email, _password, _plan,
            _billingInterval, _register, _login, _resendVerification, _account,
            _refresh, _checkout, _portal, _openLink);
        _tabs.Items.Add(_accountTab);
        if (_sync is not null)
        {
            _syncTab.Content = Panel(_tenantRefresh, _tenantState, _storageState,
                _folderPath, _browse, _syncAddress, _newKeyAcknowledged, _generateRecovery,
                _recovery, _recoveryImport, _importRecovery, _pair, _refreshSync, _syncState,
                _refreshDevices, _devices, _revokeDevice);
            _notesTab.Content = Panel(_listDocuments, _documents, _openDocument, _newNote,
                _newDocument, _editor, _saveDocument, _previewDocument, _previewContent);
            _historyTab.Content = Panel(_loadHistory, _historyItems, _restoreDestination,
                _browseRestoreDestination, _restoreHistory, _historyStatus);
            _mailTab.Content = Panel(new TextBlock { Text =
                "SMTP briefly sees plaintext before encrypting to the trusted device. Keep your private key backup.",
                TextWrapping = Avalonia.Media.TextWrapping.Wrap },
                _createMail, _refreshMail, _mailStatus, _importMail, _restoreMailArchive,
                _mailPassword, _rotateMail, _exportMailKey, _importMailKey, _restoreMailKey);
            foreach (var tab in new[] { _syncTab, _notesTab, _historyTab, _mailTab })
                _tabs.Items.Add(tab);
        }
        var header = new StackPanel { Spacing = 6, Children = { _title, _language } };
        var layout = new DockPanel { LastChildFill = true };
        DockPanel.SetDock(header, Dock.Top);
        DockPanel.SetDock(_status, Dock.Bottom);
        layout.Children.Add(header);
        layout.Children.Add(_status);
        layout.Children.Add(_tabs);
        Content = new Border { Padding = new Thickness(20), Child = layout };
        Render();
    }

    private static ScrollViewer Panel(params Control[] controls)
    {
        var stack = new StackPanel { Spacing = 10, Margin = new Thickness(4, 12) };
        foreach (var control in controls) stack.Children.Add(control);
        return new ScrollViewer { Content = stack };
    }

    private void ResetEditor()
    {
        _openedDocument = null;
        _openedText = null;
        _newDocument.Text = "";
        _editor.Text = "";
        _previewContent.Content = null;
    }

    public bool CanClose => !_busy && !_mailImporting;
    public async Task ShutdownAsync()
    {
        _mailTimer.Stop();
        if (_sync is not null) await _sync.DisposeAsync();
        _api.Dispose();
    }

    private string Plan => _plan.SelectedIndex switch { 1 => "plus", 2 => "pro", _ => "basic" };
    private string BillingInterval => _billingInterval.SelectedIndex == 1 ? "year" : "month";
    private string T(string pl, string en) => _polish ? pl : en;

    private void Render()
    {
        _title.Text = "GettingThingsMarkdown";
        _accountTab.Header = T("Konto", "Account");
        _syncTab.Header = T("Synchronizacja", "Sync");
        _notesTab.Header = T("Notatki", "Notes");
        _historyTab.Header = T("Historia", "History");
        _mailTab.Header = T("Poczta", "Mail");
        _newNote.Content = T("Nowa notatka", "New note");
        _language.Content = _polish ? "English" : "Polski";
        _description.Text = T("Konto i abonament · jeden interfejs w WWW i aplikacji. Miesiąc bezpłatnie, bez karty.",
            "Account and subscription · same interface on web and desktop. One month free, no card.");
        _password.PlaceholderText = T("Hasło (min. 12 znaków)", "Password (min. 12 characters)");
        _register.Content = T("Załóż konto · trial", "Create account · trial");
        _login.Content = T("Zaloguj się", "Sign in");
        _resendVerification.Content = T("Wyślij ponownie link weryfikacyjny", "Resend verification link");
        _checkout.Content = T("Przejdź do płatności Stripe", "Continue to Stripe Checkout");
        _billingInterval.IsEnabled = _current is not null;
        _portal.Content = T("Zarządzaj subskrypcją", "Manage subscription");
        _refresh.Content = T("Odśwież stan abonamentu", "Refresh subscription status");
        _tenantRefresh.Content = T("Sprawdź stan serwera", "Check tenant server");
        _refreshDevices.Content = T("Wyświetl sparowane urządzenia", "List paired devices");
        _revokeDevice.Content = T("Cofnij dostęp wybranemu urządzeniu", "Revoke selected device");
        _refreshDevices.IsEnabled = _current is not null;
        _revokeDevice.IsEnabled = _current is not null;
        _browse.Content = T("Wybierz folder", "Choose folder");
        _pair.Content = T("Połącz folder z szyfrowanym serwerem", "Pair encrypted folder");
        _syncAddress.IsVisible = !LocalPreview;
        _refreshSync.Content = T("Odśwież stan synchronizacji", "Refresh synchronization state");
        _refreshSync.IsEnabled = _pairedPath is not null;
        _folderPath.IsEnabled = _pairedPath is null;
        _browse.IsEnabled = _pairedPath is null;
        _notesTab.IsEnabled = _pairedPath is not null;
        _newKeyAcknowledged.Content = T("To nowy folder bez wcześniejszych danych. Rozumiem, że utrata wszystkich kopii kodu może oznaczać utratę danych. Kod przechowam poza GTMD i urządzeniem; nikomu go nie udostępnię.",
            "New folder without existing data. I understand losing all copies of the code may mean losing my data. I will keep it outside GTMD and this device and never share it.");
        _generateRecovery.Content = T("Wygeneruj niezależny kod odzyskiwania", "Generate independent recovery code");
        _generateRecovery.IsEnabled = _current is { CanWrite: true } && !_vaultConfirmed;
        _newKeyAcknowledged.IsEnabled = _current is not null;
        _recovery.IsEnabled = _current is not null;
        _importRecovery.IsEnabled = _current is not null;
        _register.IsEnabled = _current is null;
        _login.IsEnabled = _current is null;
        _recovery.Content = T("Skopiuj kod odzyskiwania", "Copy recovery code");
        _importRecovery.Content = T("Odblokuj / potwierdź sejf kodem z niezależnej kopii", "Unlock / confirm vault using code from independent backup");
        _loadHistory.Content = T("Pokaż zapisane wersje Git", "List historical revisions");
        _restoreHistory.Content = T("Odszyfruj wybraną wersję lokalnie", "Restore selected version locally");
        _restoreDestination.PlaceholderText = T("Osobny folder odzyskiwania", "Separate restoration directory");
        _browseRestoreDestination.Content = T("Wybierz folder odzyskiwania", "Choose restoration directory");
        _createMail.Content = T("Utwórz adres lub dodaj klucz tego urządzenia",
            "Create forwarding address or add this device's key");
        _refreshMail.Content = T("Sprawdź adres i kolejkę wiadomości", "Check address and pending mail");
        _importMail.Content = T("Importuj wiadomości do ToDo teraz",
            "Import pending mail to local ToDo");
        _restoreMailArchive.Content = T("Przywróć e-maile z archiwum",
            "Restore encrypted inbox archive");
        _rotateMail.Content = T("Zmień adres przekierowania (stary wyłączy się)",
            "Rotate forwarding address (disable old)");
        _exportMailKey.Content = T("Skopiuj prywatny klucz poczty do bezpiecznej kopii",
            "Copy mail private key for trusted-device backup");
        _restoreMailKey.Content = T("Importuj prywatny klucz z innego urządzenia",
            "Import mail private key from a trusted device");
        bool mailEligible = _sync is not null &&
            _current is { CanWrite: true } && _current.Plan is ("plus" or "pro") && _pairedPath is not null;
        foreach (var button in new[] { _createMail, _refreshMail, _importMail,
            _restoreMailArchive, _rotateMail, _exportMailKey, _restoreMailKey })
            button.IsEnabled = mailEligible;
        _loadHistory.IsEnabled = _current is not null;
        _restoreHistory.IsEnabled = _current is not null && _vaultConfirmed;
        _listDocuments.Content = T("Wyświetl pliki Markdown", "List Markdown files");
        _openDocument.Content = T("Otwórz zaznaczony plik", "Open selected file");
        _saveDocument.Content = T("Zapisz plik", "Save Markdown file");
        _previewDocument.Content = T("Podgląd Markdown", "Markdown preview");
        _tenantRefresh.IsEnabled = _current is not null;
        _pair.IsEnabled = _current is { EmailVerified: true, CanWrite: true } && _vaultConfirmed;
        _refresh.IsEnabled = _current is not null;
        _openLink.Content = T("Otwórz bezpieczną stronę Stripe", "Open secure Stripe page");
        _openLink.IsVisible = _pendingUrl is not null;
        _checkout.IsEnabled = !LocalPreview && _current?.EmailVerified == true;
        _portal.IsEnabled = !LocalPreview && _current is not null;
        if (LocalPreview)
            _description.Text = T("Lokalna wersja testowa. Trial deweloperski; płatności wyłączone. Tylko dane testowe.",
                "Local engineering preview. Development trial; payments disabled. Synthetic data only.");
        _account.Text = _current is null
            ? T("Zaloguj się lub utwórz konto.", "Sign in or create an account.")
            : $"{_current.Email}\n{T("Plan", "Plan")}: {_current.Plan}\n" +
              $"{T("Uprawnienia", "Entitlement")}: {_current.Entitlement}\n" +
              $"{T("Limit", "Quota")}: {_current.QuotaBytes / (1024.0 * 1024 * 1024):0.#} GiB\n" +
              (_current.GiftQuotaBytes > 0 ?
                  $"{T("Dodatkowy limit od administratora", "Admin bonus quota")}: {_current.GiftQuotaBytes / (1024.0 * 1024 * 1024):0.#} GiB {T("do", "until")} {_current.GiftQuotaExpiresUtc?.ToLocalTime():yyyy-MM-dd}\n" : "") +
              T("Jeżeli usunięty plik zajmuje miejsce w historii, skontaktuj się z pomocą — administrator może czasowo zwiększyć limit bez opłat.\n",
                "If a deleted file still uses history space, contact support for a temporary free storage allowance.\n") +
              (_current.EmailVerified ? $"{T("Trial do", "Trial ends")}: {_current.TrialUntilUtc.ToLocalTime():yyyy-MM-dd}\n" : T("Potwierdź e-mail przed rozpoczęciem triala.\n", "Verify your email to start the trial.\n")) +
              $"{T("Dostęp do zapisu", "Write access")}: {_current.CanWrite}\n" +
              $"{T("E-mail potwierdzony", "Email verified")}: {_current.EmailVerified}";
    }

    private async Task ExecuteAsync(Func<Task> action)
    {
        if (_busy || _mailImporting) return;
        _busy = true;
        _status.Text = T("Wykonywanie operacji…", "Working…");
        try
        {
            await action();
            _status.Text = T("Operacja zakończona.", "Completed.");
        }
        catch (Exception ex)
        {
            _status.Text = T("Błąd: ", "Error: ") + ex.Message;
        }
        finally { _busy = false; }
    }

    private async Task OpenAsync(Uri url)
    {
        var top = TopLevel.GetTopLevel(this);
        if (top is null || !await top.Launcher.LaunchUriAsync(url))
            _status.Text = T("Otwórz ręcznie: ", "Open manually: ") + url.AbsoluteUri;
    }
}
