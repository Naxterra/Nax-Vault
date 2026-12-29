using System.Diagnostics;
using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Microsoft.Win32;
using NaxVault.App.Security;
using NaxVault.App.Services;
using NaxVault.App.Windows;
using NaxVault.Core.Crypto;
using NaxVault.Core.Import;
using NaxVault.Core.Models;
using NaxVault.Core.Security;
using QRCoder;

namespace NaxVault.App;

public partial class MainWindow : Window
{
    private VaultDatabase? _db;
    private string? _masterPassword;
    private bool _isDirty;
    private bool _isEditing;
    private VaultEntry? _selectedEntry;

    private string _activeFilterType = "all"; // all, passkeys, totps, attachments, archive, vault, category, tag
    private string _activeFilterValue = "";
    private string _activeSort = "title_asc";

    private readonly AppPreferences _prefs;
    private readonly ClipboardGuard _clipboard;
    private readonly TrayIconService _trayIcon;
    private IntPtr _cachedHwnd;
    private bool _isExiting;
    private readonly SemaphoreSlim _saveLock = new(1, 1);
    private int _saveGeneration;
    private readonly DispatcherTimer _totpTimer;
    private readonly DispatcherTimer _toastTimer;
    private readonly List<(string OtpUri, TextBlock CodeText, ProgressBar Bar, TextBlock SecText)> _liveTotps = [];

    private static readonly FontFamily IconFont = new("Segoe Fluent Icons, Segoe MDL2 Assets");

    private sealed class EntryListItem
    {
        public required VaultEntry Entry { get; init; }
        public string Title => Entry.Title;
        public string Subtitle => !string.IsNullOrWhiteSpace(Entry.Username)
            ? Entry.Username
            : (!string.IsNullOrWhiteSpace(Entry.GetPrimaryEmailField()?.Value)
                ? Entry.GetPrimaryEmailField()!.Value
                : (!string.IsNullOrWhiteSpace(Entry.Url) ? Entry.Url : Loc.CategoryDisplayName(Entry.CategoryName)));
        public string CategoryGlyph => GetCategoryGlyph(Entry.CategoryName);
        public Visibility PasskeyBadgeVisibility => Entry.HasPasskey ? Visibility.Visible : Visibility.Collapsed;
        public Visibility TotpBadgeVisibility => Entry.HasTotp ? Visibility.Visible : Visibility.Collapsed;
        public Visibility AttachmentBadgeVisibility => Entry.HasAttachments ? Visibility.Visible : Visibility.Collapsed;
    }

    public MainWindow()
    {
        _prefs = PreferencesStore.Load();
        Loc.Language = _prefs.Language;
        _clipboard = new ClipboardGuard(_prefs.ClipboardClearSeconds);

        InitializeComponent();
        App.EnableDarkTitleBar(this);
        ApplyLocalization();

        _trayIcon = new TrayIconService(
            this,
            onRestore: RestoreFromTray,
            onLock: () =>
            {
                if (_db is not null) OnLockVault(this, new RoutedEventArgs());
                RestoreFromTray();
            },
            onExit: () =>
            {
                _isExiting = true;
                Close();
            });
        SourceInitialized += (_, _) =>
        {
            _cachedHwnd = new WindowInteropHelper(this).Handle;
            _trayIcon.Initialize();
        };
        StateChanged += (_, _) =>
        {
            if (_prefs.MinimizeToTray && WindowState == WindowState.Minimized)
            {
                Hide();
            }
        };

        WindowsPasskeyProvider.ConfigureCallbacks(
            () => (_db, _masterPassword, _cachedHwnd),
            () => Dispatcher.BeginInvoke(() =>
            {
                if (_db is null) return;
                RebuildSidebar();
                RefreshEntryList();
                ShowToast(Loc.T("ToastPasskeySaved"));
            }),
            _saveLock);

        _totpTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _totpTimer.Tick += (_, _) => RefreshLiveTotps();
        _totpTimer.Start();

        _toastTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(4) };
        _toastTimer.Tick += (_, _) =>
        {
            _toastTimer.Stop();
            ToastText.Text = "";
        };

        string? lastPath = WindowsHelloUnlock.GetLastVaultPath();
        if (!string.IsNullOrWhiteSpace(lastPath) && File.Exists(lastPath))
        {
            VaultPathBox.Text = lastPath;
        }
        else
        {
            string defaultCandidate = Path.Combine(AppContext.BaseDirectory, "NaxVault.kdbx");
            if (File.Exists(defaultCandidate))
            {
                VaultPathBox.Text = defaultCandidate;
            }
        }
        UpdateHelloButtonVisibility();
    }

    private void ApplyLocalization()
    {
        UnlockSubtitleText.Text = Loc.T("AppSubtitle");
        VaultFileLabelHeader.Text = Loc.T("VaultFile");
        BrowseVaultBtn.Content = Loc.T("Browse");
        MasterPwLabelHeader.Text = Loc.T("MasterPassword");
        RememberHelloCheck.Content = Loc.T("EnableHello");
        UnlockBtn.Content = Loc.T("UnlockVault");
        HelloUnlockBtn.Content = Loc.T("UnlockHello");
        UnlockCreateBtn.Content = Loc.T("CreateNewVault");

        NewItemBtn.Content = Loc.T("NewItem");
        GeneratorTopBtn.Content = Loc.T("Generator");
        SettingsTopBtn.Content = Loc.T("Settings");
        LockTopBtn.Content = Loc.T("Lock");
        SearchBox.ToolTip = Loc.T("SearchTip");

        SortTitleAscItem.Content = Loc.T("SortTitleAsc");
        SortTitleDescItem.Content = Loc.T("SortTitleDesc");
        SortModDescItem.Content = Loc.T("SortModDesc");
        SortCreatedDescItem.Content = Loc.T("SortCreatedDesc");
        SortCatAscItem.Content = Loc.T("SortCatAsc");
        SortUserAscItem.Content = Loc.T("SortUserAsc");

        CtxCopyUser.Header = Loc.T("CtxCopyUser");
        CtxCopyPass.Header = Loc.T("CtxCopyPass");
        CtxCopyOtp.Header = Loc.T("CtxCopyOtp");
        CtxArchive.Header = Loc.T("CtxArchive");
        CtxDelete.Header = Loc.T("CtxDelete");

        if (_db is not null)
        {
            RebuildSidebar();
            RenderDetail();
        }
    }

    private sealed record CategoryChoice(string Canonical, string Display)
    {
        public override string ToString() => Display;
    }

    private List<CategoryChoice> BuildCategoryChoices(string? ensureIncluded = null)
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string p in Loc.PredefinedCategories) names.Add(p);
        if (_db is not null)
        {
            foreach (var e in _db.AllEntries()) names.Add(e.CategoryName);
            foreach (var v in _db.RootGroup.Subgroups)
            {
                foreach (var c in v.Subgroups) names.Add(c.Name);
            }
        }
        if (!string.IsNullOrWhiteSpace(ensureIncluded)) names.Add(ensureIncluded);
        return names
            .Select(n => new CategoryChoice(n, Loc.CategoryDisplayName(n)))
            .OrderBy(c => c.Display, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static string GetCategoryGlyph(string category)
    {
        if (category.Contains("Router", StringComparison.OrdinalIgnoreCase) || category.Contains("Wi-Fi", StringComparison.OrdinalIgnoreCase)) return "\uE701";
        if (category.Contains("Credit", StringComparison.OrdinalIgnoreCase)) return "\uE8C7";
        if (category.Contains("Bank", StringComparison.OrdinalIgnoreCase)) return "\uE825";
        if (category.Contains("Note", StringComparison.OrdinalIgnoreCase)) return "\uE70B";
        if (category.Contains("Software", StringComparison.OrdinalIgnoreCase) || category.Contains("License", StringComparison.OrdinalIgnoreCase)) return "\uE74C";
        if (category.Contains("SSH", StringComparison.OrdinalIgnoreCase) || category.Contains("Server", StringComparison.OrdinalIgnoreCase)) return "\uE756";
        if (category.Contains("Passport", StringComparison.OrdinalIgnoreCase) || category.Contains("Driver", StringComparison.OrdinalIgnoreCase)) return "\uE774";
        if (category.Contains("Identit", StringComparison.OrdinalIgnoreCase)) return "\uE77B";
        if (category.Contains("Document", StringComparison.OrdinalIgnoreCase)) return "\uE8A5";
        if (category.Contains("Database", StringComparison.OrdinalIgnoreCase)) return "\uE968";
        if (category.Contains("API", StringComparison.OrdinalIgnoreCase)) return "\uE943";
        if (category.Contains("Email", StringComparison.OrdinalIgnoreCase)) return "\uE715";
        if (category.Contains("Crypto", StringComparison.OrdinalIgnoreCase)) return "\uE8C7";
        if (category.Contains("Medical", StringComparison.OrdinalIgnoreCase)) return "\uE95E";
        if (category.Contains("Member", StringComparison.OrdinalIgnoreCase) || category.Contains("Reward", StringComparison.OrdinalIgnoreCase)) return "\uE734";
        return "\uE8D7"; // Key / Login
    }

    private void ShowToast(string message)
    {
        ToastText.Text = message;
        _toastTimer.Stop();
        _toastTimer.Start();
    }

    private void SetDirty(bool dirty)
    {
        _isDirty = dirty;
    }

    private void MarkChanged(string toastMessage)
    {
        SetDirty(true);
        ShowToast(toastMessage);
        QueueBackgroundSave();
    }

    private void QueueBackgroundSave()
    {
        if (_db is null || _masterPassword is null || string.IsNullOrWhiteSpace(_db.FilePath)) return;
        int targetGen = Interlocked.Increment(ref _saveGeneration);
        // Take an immutable deep snapshot on the UI thread so background serialization never races with UI edits
        var dbSnap = _db.CreateSnapshot();
        string pathSnap = _db.FilePath;
        string pwSnap = _masterPassword;
        bool cloudAuto = _prefs.CloudAutoBackupOnSave;
        string cloudFolder = _prefs.CloudBackupFolder;

        _ = Task.Run(async () =>
        {
            await _saveLock.WaitAsync();
            try
            {
                if (Volatile.Read(ref _saveGeneration) != targetGen) return;
                Kdbx4Format.Save(dbSnap, pathSnap, pwSnap, createBackup: true);
                if (Volatile.Read(ref _saveGeneration) == targetGen)
                {
                    _ = Dispatcher.BeginInvoke(() => SetDirty(false));
                }
                if (cloudAuto && !string.IsNullOrWhiteSpace(cloudFolder))
                {
                    CloudBackupService.PerformEncryptedBackup(dbSnap, pwSnap, cloudFolder);
                }
                if (WindowsPasskeyProvider.GetStatus() == WindowsPasskeyProviderStatus.RegisteredEnabled)
                {
                    WindowsPasskeyProvider.SyncPasskeyMetadata(dbSnap);
                }
            }
            catch (Exception ex)
            {
                _ = Dispatcher.BeginInvoke(() =>
                    DarkDialog.Show(this, string.Format(Loc.T("DlgSaveFailed"), ex.Message), "Nax-Vault", MessageBoxButton.OK, MessageBoxImage.Error));
            }
            finally
            {
                _saveLock.Release();
            }
        });
    }

    private static void SafeSetClipboardText(string text)
    {
        for (int attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                Clipboard.SetText(text);
                return;
            }
            catch (System.Runtime.InteropServices.COMException)
            {
                Thread.Sleep(25);
            }
        }
    }

    private void OnVaultPathChanged(object sender, TextChangedEventArgs e) => UpdateHelloButtonVisibility();

    private void UpdateHelloButtonVisibility()
    {
        if (VaultPathBox is null || HelloUnlockBtn is null || RememberHelloCheck is null || SecurityKeyUnlockBtn is null) return;
        string path = VaultPathBox.Text.Trim();
        bool exists = File.Exists(path);
        var secRec = exists ? SecurityKeyUnlock.GetRecord(path) : null;
        bool hasHello = exists && WindowsHelloUnlock.HasQuickUnlock(path);

        if (secRec is not null)
        {
            // When a FIDO2 security key is enrolled, hardware 2FA supersedes standalone DPAPI Hello unlock
            HelloUnlockBtn.Visibility = Visibility.Collapsed;
            SecurityKeyUnlockBtn.Visibility = Visibility.Visible;
            SecurityKeyUnlockBtn.Content = secRec.RequireWindowsHello ? Loc.T("UnlockHelloKey") : Loc.T("UnlockKeyOnly");
            UnlockBtn.Content = secRec.RequireWithMasterPassword ? Loc.T("UnlockVault2FA") : Loc.T("UnlockVault");
        }
        else
        {
            SecurityKeyUnlockBtn.Visibility = Visibility.Collapsed;
            HelloUnlockBtn.Visibility = hasHello ? Visibility.Visible : Visibility.Collapsed;
            UnlockBtn.Content = Loc.T("UnlockVault");
        }
        RememberHelloCheck.IsChecked = hasHello;
    }

    private void OnBrowseVault(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog { Filter = "KeePass KDBX 4 (*.kdbx)|*.kdbx|All Files (*.*)|*.*" };
        if (dlg.ShowDialog(this) == true)
        {
            VaultPathBox.Text = dlg.FileName;
            MasterPasswordBox.Focus();
        }
    }

    private void OnMasterPasswordKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter) OnUnlockClick(sender, e);
    }

    private async void OnUnlockClick(object sender, RoutedEventArgs e)
    {
        string path = VaultPathBox.Text.Trim();
        string pw = MasterPasswordBox.Password;
        if (!File.Exists(path))
        {
            UnlockErrorText.Text = Loc.T("UnlockSelectVault");
            return;
        }
        if (string.IsNullOrEmpty(pw))
        {
            UnlockErrorText.Text = Loc.T("UnlockEnterMaster");
            return;
        }

        var secRec = SecurityKeyUnlock.GetRecord(path);
        if (secRec is not null && secRec.RequireWithMasterPassword)
        {
            UnlockBtn.IsEnabled = false;
            SecurityKeyUnlockBtn.IsEnabled = false;
            UnlockErrorText.Text = Loc.T("UnlockTouchSecKey");
            try
            {
                IntPtr hwnd = new WindowInteropHelper(this).Handle;
                bool ok = await SecurityKeyUnlock.VerifySecurityKeyMatchesPasswordAsync(hwnd, path, pw);
                if (!ok)
                {
                    UnlockErrorText.Text = Loc.T("UnlockSecKeyMismatch");
                    UnlockBtn.IsEnabled = true;
                    SecurityKeyUnlockBtn.IsEnabled = true;
                    return;
                }
            }
            catch (Exception ex)
            {
                UnlockErrorText.Text = string.Format(Loc.T("UnlockSecKeyError"), ex.Message);
                UnlockBtn.IsEnabled = true;
                SecurityKeyUnlockBtn.IsEnabled = true;
                return;
            }
        }

        await OpenVaultAsync(path, pw, updateHelloPreference: true, enableHello: RememberHelloCheck.IsChecked == true);
    }

    private async void OnSecurityKeyUnlockClick(object sender, RoutedEventArgs e)
    {
        string path = VaultPathBox.Text.Trim();
        if (!File.Exists(path)) return;

        UnlockBtn.IsEnabled = false;
        SecurityKeyUnlockBtn.IsEnabled = false;
        UnlockErrorText.Text = Loc.T("UnlockVerifyingHelloKey");
        try
        {
            IntPtr hwnd = new WindowInteropHelper(this).Handle;
            string? pw = await SecurityKeyUnlock.TryUnlockWithSecurityKeyAsync(hwnd, path);
            if (string.IsNullOrEmpty(pw))
            {
                UnlockErrorText.Text = Loc.T("UnlockHelloKeyFailed");
                UnlockBtn.IsEnabled = true;
                SecurityKeyUnlockBtn.IsEnabled = true;
                return;
            }
            await OpenVaultAsync(path, pw, updateHelloPreference: false, enableHello: false);
        }
        catch (Exception ex)
        {
            UnlockErrorText.Text = string.Format(Loc.T("UnlockSecKeyError"), ex.Message);
            UnlockBtn.IsEnabled = true;
            SecurityKeyUnlockBtn.IsEnabled = true;
        }
    }

    private async void OnHelloUnlockClick(object sender, RoutedEventArgs e)
    {
        string path = VaultPathBox.Text.Trim();
        if (!File.Exists(path)) return;

        string? pw = await WindowsHelloUnlock.TryUnlockWithWindowsHelloAsync(path);
        if (string.IsNullOrEmpty(pw))
        {
            UnlockErrorText.Text = Loc.T("UnlockHelloFailed");
            return;
        }
        await OpenVaultAsync(path, pw, updateHelloPreference: false, enableHello: true);
    }

    private async Task OpenVaultAsync(string path, string password, bool updateHelloPreference, bool enableHello)
    {
        UnlockBtn.IsEnabled = false;
        HelloUnlockBtn.IsEnabled = false;
        UnlockErrorText.Text = Loc.T("UnlockDecrypting");

        try
        {
            var db = await Task.Run(() => Kdbx4Format.Load(path, password));
            int normalizedFields = VaultImporter.NormalizeLegacyStructuredFields(db);
            if (normalizedFields > 0)
            {
                await Task.Run(() => Kdbx4Format.Save(db, path, password, createBackup: true));
            }
            _db = db;
            _masterPassword = password;
            SetDirty(false);
            _isEditing = false;

            WindowsHelloUnlock.SetLastVaultPath(path);
            if (updateHelloPreference)
            {
                if (enableHello) WindowsHelloUnlock.SaveQuickUnlock(path, password);
                else WindowsHelloUnlock.RemoveQuickUnlock(path);
            }

            MasterPasswordBox.Clear();
            UnlockErrorText.Text = "";
            VaultFileLabel.Text = Path.GetFileName(path);

            UnlockOverlay.Visibility = Visibility.Collapsed;
            WorkspaceGrid.Visibility = Visibility.Visible;

            RebuildSidebar();
            RefreshEntryList();
            ShowToast(string.Format(Loc.T("ToastUnlocked"), _db.AllEntries().Count()));
            if (WindowsPasskeyProvider.GetStatus() == WindowsPasskeyProviderStatus.RegisteredEnabled)
            {
                var unlockedDb = _db;
                _ = Task.Run(() => WindowsPasskeyProvider.SyncPasskeyMetadata(unlockedDb));
            }
            if (_prefs.SshAgentAutoLoadOnUnlock)
            {
                var sshKeys = _db.AllEntries()
                    .Where(en => !en.IsArchived)
                    .Select(en => en.GetSshKey()?.PrivateKey)
                    .Where(k => !string.IsNullOrWhiteSpace(k))
                    .Cast<string>()
                    .ToList();
                if (sshKeys.Count > 0)
                {
                    _ = Task.Run(() =>
                    {
                        foreach (string priv in sshKeys) SshKeyService.LoadKeyIntoWindowsAgent(priv);
                    });
                }
            }
        }
        catch (Exception ex)
        {
            UnlockErrorText.Text = string.Format(Loc.T("UnlockFailed"), ex.Message);
        }
        finally
        {
            UnlockBtn.IsEnabled = true;
            HelloUnlockBtn.IsEnabled = true;
            SecurityKeyUnlockBtn.IsEnabled = true;
        }
    }

    private void OnCreateNewVault(object sender, RoutedEventArgs e)
    {
        var dlg = new SaveFileDialog { Filter = "KeePass KDBX 4 (*.kdbx)|*.kdbx", FileName = "NaxVault.kdbx" };
        if (dlg.ShowDialog(this) != true) return;

        string pw = MasterPasswordBox.Password;
        if (string.IsNullOrEmpty(pw))
        {
            UnlockErrorText.Text = Loc.T("UnlockTypePwCreate");
            return;
        }

        try
        {
            var db = new VaultDatabase { DatabaseName = "Nax-Vault" };
            db.GetOrCreateGroupPath("Personal", "Logins");
            Kdbx4Format.Save(db, dlg.FileName, pw, createBackup: false);
            VaultPathBox.Text = dlg.FileName;
            _ = OpenVaultAsync(dlg.FileName, pw, updateHelloPreference: true, enableHello: RememberHelloCheck.IsChecked == true);
        }
        catch (Exception ex)
        {
            UnlockErrorText.Text = string.Format(Loc.T("UnlockCreateFailed"), ex.Message);
        }
    }

    private void OnOpenImport(object sender, RoutedEventArgs e)
    {
        var win = new ImportWindow(_db) { Owner = this };
        if (win.ShowDialog() == true)
        {
            if (win.MergedIntoActiveVault && _db is not null)
            {
                RebuildSidebar();
                RefreshEntryList();
                string msg = win.Report is not null
                    ? $"Imported {win.Report.PuxItems} items, {win.Report.PasskeysTotal} passkeys, {win.Report.AttachmentsEmbedded} attachments."
                    : "Import complete.";
                MarkChanged(msg);
            }
            else if (win.CreatedVaultPath is not null && win.CreatedMasterPassword is not null)
            {
                VaultPathBox.Text = win.CreatedVaultPath;
                _ = OpenVaultAsync(win.CreatedVaultPath, win.CreatedMasterPassword, updateHelloPreference: false, enableHello: false);
                if (win.Report is not null)
                {
                    ShowToast($"Imported {win.Report.PuxItems} items, {win.Report.PasskeysTotal} passkeys, {win.Report.AttachmentsEmbedded} attachments.");
                }
            }
        }
    }

    private void OnOpenExport(object sender, RoutedEventArgs e)
    {
        if (_db is null || _masterPassword is null) return;
        var win = new ExportWindow(_db, _masterPassword) { Owner = this };
        win.ShowDialog();
    }

    private void OnOpenGenerator(object sender, RoutedEventArgs e)
    {
        var win = new GeneratorWindow(allowUse: false) { Owner = this };
        win.ShowDialog();
    }

    private void OnSwitchVault(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog { Filter = "KeePass KDBX 4 (*.kdbx)|*.kdbx|All Files (*.*)|*.*" };
        if (dlg.ShowDialog(this) != true) return;

        if (_isDirty)
        {
            var res = DarkDialog.Show(this, Loc.T("DlgUnsavedSwitch"), "Nax-Vault", MessageBoxButton.YesNoCancel, MessageBoxImage.Warning);
            if (res == MessageBoxResult.Cancel) return;
            if (res == MessageBoxResult.Yes && !SaveVaultSync()) return;
        }

        _clipboard.ClearNow();
        if (_prefs.SshAgentAutoLoadOnUnlock && _prefs.SshAgentClearOnLock)
        {
            _ = Task.Run(SshKeyService.ClearWindowsAgent);
        }
        _db = null;
        _masterPassword = null;
        _selectedEntry = null;
        _isEditing = false;
        _liveTotps.Clear();
        DetailPanel.Children.Clear();
        EntryListBox.ItemsSource = null;
        SidebarPanel.Children.Clear();
        WorkspaceGrid.Visibility = Visibility.Collapsed;
        UnlockOverlay.Visibility = Visibility.Visible;
        VaultPathBox.Text = dlg.FileName;
        UpdateHelloButtonVisibility();
        MasterPasswordBox.Focus();
    }

    private void OnOpenSettings(object sender, RoutedEventArgs e)
    {
        var win = new SettingsWindow(_prefs, _db, _masterPassword) { Owner = this };
        if (win.ShowDialog() == true)
        {
            if (win.RequestedVaultAction == "open")
            {
                OnSwitchVault(sender, e);
                return;
            }
            if (win.RequestedVaultAction == "import")
            {
                OnOpenImport(sender, e);
                return;
            }
            if (win.RequestedVaultAction == "export")
            {
                OnOpenExport(sender, e);
                return;
            }
            Loc.Language = _prefs.Language;
            _clipboard.SetClearTimeout(_prefs.ClipboardClearSeconds);
            ApplyLocalization();
            ShowToast(Loc.T("SaveSettings") + " OK");
        }
    }

    private void OnLockVault(object sender, RoutedEventArgs e)
    {
        if (_isDirty)
        {
            var res = DarkDialog.Show(this, Loc.T("DlgUnsavedLock"), "Nax-Vault", MessageBoxButton.YesNoCancel, MessageBoxImage.Warning);
            if (res == MessageBoxResult.Cancel) return;
            if (res == MessageBoxResult.Yes && !SaveVaultSync()) return;
        }

        _clipboard.ClearNow();
        if (_prefs.SshAgentAutoLoadOnUnlock && _prefs.SshAgentClearOnLock)
        {
            _ = Task.Run(SshKeyService.ClearWindowsAgent);
        }
        _db = null;
        _masterPassword = null;
        _selectedEntry = null;
        _isEditing = false;
        _liveTotps.Clear();
        DetailPanel.Children.Clear();
        EntryListBox.ItemsSource = null;
        SidebarPanel.Children.Clear();
        WorkspaceGrid.Visibility = Visibility.Collapsed;
        UnlockOverlay.Visibility = Visibility.Visible;
        UpdateHelloButtonVisibility();
        MasterPasswordBox.Focus();
    }

    private void OnSaveVault(object sender, RoutedEventArgs e) => _ = SaveVaultSync();

    private bool SaveVaultSync(bool silentToast = false)
    {
        if (_db is null || _masterPassword is null || string.IsNullOrWhiteSpace(_db.FilePath)) return false;
        var snap = _db.CreateSnapshot();
        string pathSnap = _db.FilePath;
        string pwSnap = _masterPassword;
        _saveLock.Wait();
        try
        {
            Kdbx4Format.Save(snap, pathSnap, pwSnap, createBackup: true);
            SetDirty(false);
            if (!silentToast)
            {
                ShowToast(string.Format(Loc.T("ToastSaved"), snap.AllEntries().Count()));
            }
            if (_prefs.CloudAutoBackupOnSave && !string.IsNullOrWhiteSpace(_prefs.CloudBackupFolder))
            {
                string folderSnap = _prefs.CloudBackupFolder;
                _ = Task.Run(() => CloudBackupService.PerformEncryptedBackup(snap, pwSnap, folderSnap));
            }
            if (WindowsPasskeyProvider.GetStatus() == WindowsPasskeyProviderStatus.RegisteredEnabled)
            {
                _ = Task.Run(() => WindowsPasskeyProvider.SyncPasskeyMetadata(snap));
            }
            return true;
        }
        catch (Exception ex)
        {
            DarkDialog.Show(this, string.Format(Loc.T("DlgSaveFailed"), ex.Message), "Nax-Vault", MessageBoxButton.OK, MessageBoxImage.Error);
            return false;
        }
        finally
        {
            _saveLock.Release();
        }
    }

    private static void ApplyCategoryTemplateFields(VaultEntry entry, string category)
    {
        if (string.Equals(category, "Credit Cards", StringComparison.OrdinalIgnoreCase))
        {
            entry.SetCustomField("Cardholder Name", "", false);
            entry.SetCustomField("Card Number", "", true);
            entry.SetCustomField("Expiration", "", false);
            entry.SetCustomField("Security Code", "", true);
        }
        else if (string.Equals(category, "Bank Accounts", StringComparison.OrdinalIgnoreCase))
        {
            entry.SetCustomField("Bank Name", "", false);
            entry.SetCustomField("IBAN", "", false);
            entry.SetCustomField("BIC / SWIFT", "", false);
            entry.SetCustomField("PIN", "", true);
        }
        else if (string.Equals(category, "Wireless Routers", StringComparison.OrdinalIgnoreCase))
        {
            entry.SetCustomField("Network Name (SSID)", "", false);
            entry.SetCustomField("Wireless Network Password", "", true);
            entry.SetCustomField("Security", "WPA2/WPA3", false);
        }
        else if (string.Equals(category, "Software Licenses", StringComparison.OrdinalIgnoreCase))
        {
            entry.SetCustomField("License Key", "", true);
            entry.SetCustomField("Version", "", false);
        }
        else if (string.Equals(category, "API Credentials", StringComparison.OrdinalIgnoreCase))
        {
            entry.SetCustomField("API Key", "", true);
            entry.SetCustomField("API Secret", "", true);
        }
        else if (string.Equals(category, "SSH Keys", StringComparison.OrdinalIgnoreCase))
        {
            var generated = SshKeyService.GenerateEd25519KeyPair("nax-vault");
            entry.SetCustomField("SSH Private Key", generated.PrivateKeyOpenSsh, true);
            entry.SetCustomField("SSH Public Key", generated.PublicKeyAuthorized, false);
        }
        else if (string.Equals(category, "Databases", StringComparison.OrdinalIgnoreCase)
                 || string.Equals(category, "Servers", StringComparison.OrdinalIgnoreCase))
        {
            entry.SetCustomField("Host / Server", "", false);
            entry.SetCustomField("Port", "", false);
        }
    }

    private void OnNewItem(object sender, RoutedEventArgs e)
    {
        if (_db is null) return;
        string targetVault = _activeFilterType == "vault" && !string.IsNullOrWhiteSpace(_activeFilterValue)
            ? _activeFilterValue
            : (_db.RootGroup.Subgroups.FirstOrDefault()?.Name ?? "Personal");
        string targetCat = _activeFilterType == "category" && !string.IsNullOrWhiteSpace(_activeFilterValue) ? _activeFilterValue : "Logins";
        var grp = _db.GetOrCreateGroupPath(targetVault, targetCat);
        var entry = new VaultEntry
        {
            Group = grp,
            Title = string.Equals(targetCat, "Logins", StringComparison.OrdinalIgnoreCase)
                ? Loc.T("NewLoginTitle")
                : Loc.CategoryDisplayName(targetCat),
            CreatedUtc = DateTimeOffset.UtcNow,
            ModifiedUtc = DateTimeOffset.UtcNow,
        };
        ApplyCategoryTemplateFields(entry, targetCat);
        grp.Entries.Add(entry);
        MarkChanged(entry.Title);
        if (_activeFilterType != "category")
        {
            _activeFilterType = "all";
            _activeFilterValue = "";
        }
        RebuildSidebar();
        RefreshEntryList(selectEntry: entry);
        _isEditing = true;
        RenderDetail();
    }

    private void RebuildSidebar()
    {
        SidebarPanel.Children.Clear();
        if (_db is null) return;

        var allEntries = _db.AllEntries().ToList();
        var active = allEntries.Where(e => !e.IsArchived).ToList();
        var archived = allEntries.Where(e => e.IsArchived).ToList();

        AddSidebarHeader(Loc.T("SmartFilters"));
        AddSidebarButton(Loc.T("AllItems"), "\uE8FD", active.Count, "all", "");
        AddSidebarButton(Loc.T("Passkeys"), "\uE8D7", active.Count(e => e.HasPasskey), "passkeys", "");
        AddSidebarButton(Loc.T("Totps"), "\uE823", active.Count(e => e.HasTotp), "totps", "");
        AddSidebarButton(Loc.T("Attachments"), "\uE723", active.Count(e => e.HasAttachments), "attachments", "");
        AddSidebarButton(Loc.T("Archive"), "\uE7B8", archived.Count, "archive", "");

        var vaults = active.GroupBy(e => e.VaultName).OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase).ToList();
        if (vaults.Count > 0)
        {
            AddSidebarHeader(Loc.T("Vaults"));
            foreach (var v in vaults)
            {
                AddSidebarButton(v.Key, "\uE8B7", v.Count(), "vault", v.Key);
            }
        }

        var catCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var v in _db.RootGroup.Subgroups)
        {
            foreach (var c in v.Subgroups)
            {
                if (!catCounts.ContainsKey(c.Name)) catCounts[c.Name] = 0;
            }
        }
        foreach (var e in active)
        {
            catCounts[e.CategoryName] = catCounts.TryGetValue(e.CategoryName, out int cur) ? cur + 1 : 1;
        }

        var cats = _prefs.CategorySortMode == "alpha"
            ? catCounts.OrderBy(kv => Loc.CategoryDisplayName(kv.Key), StringComparer.OrdinalIgnoreCase).ToList()
            : catCounts.OrderByDescending(kv => kv.Value).ThenBy(kv => Loc.CategoryDisplayName(kv.Key), StringComparer.OrdinalIgnoreCase).ToList();

        AddSidebarHeaderWithSort(
            Loc.T("Categories"),
            _prefs.CategorySortMode,
            () =>
            {
                _prefs.CategorySortMode = _prefs.CategorySortMode == "alpha" ? "count" : "alpha";
                PreferencesStore.Save(_prefs);
                RebuildSidebar();
            },
            onAddButton: addBtn => ShowAddCategoryMenu(addBtn, catCounts.Keys));

        foreach (var c in cats)
        {
            var btn = AddSidebarButton(Loc.CategoryDisplayName(c.Key), GetCategoryGlyph(c.Key), c.Value, "category", c.Key);
            btn.ContextMenu = BuildCategoryContextMenu(c.Key);
        }

        var tagGroups = active.SelectMany(e => e.Tags).GroupBy(t => t, StringComparer.OrdinalIgnoreCase);
        var tags = _prefs.TagSortMode == "alpha"
            ? tagGroups.OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase).ToList()
            : tagGroups.OrderByDescending(g => g.Count()).ThenBy(g => g.Key, StringComparer.OrdinalIgnoreCase).ToList();

        if (tags.Count > 0)
        {
            AddSidebarHeaderWithSort(Loc.T("Tags"), _prefs.TagSortMode, () =>
            {
                _prefs.TagSortMode = _prefs.TagSortMode == "alpha" ? "count" : "alpha";
                PreferencesStore.Save(_prefs);
                RebuildSidebar();
            });
            foreach (var t in tags)
            {
                var btn = AddSidebarButton("#" + t.Key, "\uE8EC", t.Count(), "tag", t.Key);
                btn.ContextMenu = BuildTagContextMenu(t.Key);
            }
        }
    }

    private ContextMenu BuildCategoryContextMenu(string categoryName)
    {
        var menu = new ContextMenu();
        var renameItem = new MenuItem { Header = Loc.T("CtxRenameCat") };
        renameItem.Click += (_, _) =>
        {
            if (_db is null) return;
            var dlg = new PromptWindow(Loc.T("CtxRenameCat"), Loc.T("Category"), categoryName) { Owner = this };
            if (dlg.ShowDialog() == true && !string.IsNullOrWhiteSpace(dlg.ResultText))
            {
                int n = _db.RenameCategory(categoryName, dlg.ResultText);
                if (n > 0)
                {
                    if (_activeFilterType == "category" && string.Equals(_activeFilterValue, categoryName, StringComparison.OrdinalIgnoreCase))
                    {
                        _activeFilterValue = dlg.ResultText;
                    }
                    MarkChanged($"Renamed category to \"{dlg.ResultText}\" ({n} items).");
                    RebuildSidebar();
                    RefreshEntryList();
                }
            }
        };

        var delItem = new MenuItem
        {
            Header = Loc.T("CtxDeleteCat"),
            IsEnabled = !string.Equals(categoryName, "Logins", StringComparison.OrdinalIgnoreCase),
        };
        delItem.Click += (_, _) =>
        {
            if (_db is null) return;
            if (DarkDialog.Show(this, string.Format(Loc.T("DlgDeleteCat"), Loc.CategoryDisplayName(categoryName)), "Nax-Vault", MessageBoxButton.YesNo, MessageBoxImage.Question, dangerPrimary: true) != MessageBoxResult.Yes)
            {
                return;
            }
            int n = _db.DeleteCategory(categoryName, "Logins");
            if (n > 0)
            {
                if (_activeFilterType == "category" && string.Equals(_activeFilterValue, categoryName, StringComparison.OrdinalIgnoreCase))
                {
                    _activeFilterType = "all";
                    _activeFilterValue = "";
                }
                MarkChanged($"Removed category \"{categoryName}\" ({n} items moved to Logins).");
                RebuildSidebar();
                RefreshEntryList();
            }
        };

        menu.Items.Add(renameItem);
        menu.Items.Add(delItem);
        return menu;
    }

    private ContextMenu BuildTagContextMenu(string tagName)
    {
        var menu = new ContextMenu();
        var renameItem = new MenuItem { Header = Loc.T("CtxRenameTag") };
        renameItem.Click += (_, _) =>
        {
            if (_db is null) return;
            var dlg = new PromptWindow(Loc.T("CtxRenameTag"), "Tag", tagName) { Owner = this };
            if (dlg.ShowDialog() == true && !string.IsNullOrWhiteSpace(dlg.ResultText))
            {
                int n = _db.RenameTag(tagName, dlg.ResultText);
                if (n > 0)
                {
                    if (_activeFilterType == "tag" && string.Equals(_activeFilterValue, tagName, StringComparison.OrdinalIgnoreCase))
                    {
                        _activeFilterValue = dlg.ResultText.TrimStart('#');
                    }
                    MarkChanged($"Renamed tag #{tagName} -> #{dlg.ResultText.TrimStart('#')} ({n} items).");
                    RebuildSidebar();
                    RefreshEntryList();
                }
            }
        };

        var delItem = new MenuItem { Header = Loc.T("CtxDeleteTag") };
        delItem.Click += (_, _) =>
        {
            if (_db is null) return;
            if (DarkDialog.Show(this, string.Format(Loc.T("DlgDeleteTag"), tagName), "Nax-Vault", MessageBoxButton.YesNo, MessageBoxImage.Warning, dangerPrimary: true) != MessageBoxResult.Yes)
            {
                return;
            }
            int n = _db.DeleteTag(tagName);
            if (n > 0)
            {
                if (_activeFilterType == "tag" && string.Equals(_activeFilterValue, tagName, StringComparison.OrdinalIgnoreCase))
                {
                    _activeFilterType = "all";
                    _activeFilterValue = "";
                }
                MarkChanged($"Deleted tag #{tagName} from {n} items.");
                RebuildSidebar();
                RefreshEntryList();
            }
        };

        menu.Items.Add(renameItem);
        menu.Items.Add(delItem);
        return menu;
    }

    private void AddSidebarHeader(string text)
    {
        SidebarPanel.Children.Add(new TextBlock
        {
            Text = text,
            FontSize = 10.5,
            FontWeight = FontWeights.SemiBold,
            Foreground = (Brush)FindResource("TextMuted"),
            Margin = new Thickness(8, 14, 8, 4),
        });
    }

    private void ShowAddCategoryMenu(Button anchor, IEnumerable<string> existingCategories)
    {
        if (_db is null) return;
        var existingSet = new HashSet<string>(existingCategories, StringComparer.OrdinalIgnoreCase);
        var menu = new ContextMenu();

        void AddCategoryToVault(string canonicalName)
        {
            if (_db is null || string.IsNullOrWhiteSpace(canonicalName)) return;
            string defaultVault = _activeFilterType == "vault" && !string.IsNullOrWhiteSpace(_activeFilterValue)
                ? _activeFilterValue
                : (_db.RootGroup.Subgroups.FirstOrDefault()?.Name ?? "Personal");
            _db.GetOrCreateGroupPath(defaultVault, canonicalName.Trim());
            _activeFilterType = "category";
            _activeFilterValue = canonicalName.Trim();
            RebuildSidebar();
            RefreshEntryList();
            MarkChanged(string.Format(Loc.T("CategoryAddedToast"), Loc.CategoryDisplayName(canonicalName.Trim())));
        }

        var availablePredefined = Loc.PredefinedCategories
            .Where(c => !existingSet.Contains(c))
            .OrderBy(c => Loc.CategoryDisplayName(c), StringComparer.OrdinalIgnoreCase)
            .ToList();

        foreach (string cat in availablePredefined)
        {
            string captured = cat;
            var mi = new MenuItem
            {
                Header = Loc.CategoryDisplayName(cat),
                Icon = new TextBlock
                {
                    Text = GetCategoryGlyph(cat),
                    FontFamily = IconFont,
                    FontSize = 13,
                    Foreground = (Brush)FindResource("TextMuted"),
                    VerticalAlignment = VerticalAlignment.Center,
                },
            };
            mi.Click += (_, _) => AddCategoryToVault(captured);
            menu.Items.Add(mi);
        }

        if (availablePredefined.Count > 0)
        {
            menu.Items.Add(new Separator());
        }

        var customItem = new MenuItem { Header = Loc.T("AddCustomCategory") };
        customItem.Click += (_, _) =>
        {
            var dlg = new PromptWindow(Loc.T("CustomCategoryTitle"), Loc.T("Category"), "") { Owner = this };
            if (dlg.ShowDialog() == true && !string.IsNullOrWhiteSpace(dlg.ResultText))
            {
                AddCategoryToVault(dlg.ResultText);
            }
        };
        menu.Items.Add(customItem);

        menu.PlacementTarget = anchor;
        menu.IsOpen = true;
    }

    private void AddSidebarHeaderWithSort(string text, string currentMode, Action onToggle, Action<Button>? onAddButton = null)
    {
        var dock = new DockPanel { Margin = new Thickness(8, 14, 4, 4) };
        var sortBtn = new Button
        {
            Content = currentMode == "alpha" ? Loc.T("SortAlpha") : Loc.T("SortCount"),
            ToolTip = currentMode == "alpha" ? "Sorted A-Z (click to sort by count)" : "Sorted by count (click to sort A-Z)",
            Style = (Style)FindResource("DarkButton"),
            Padding = new Thickness(6, 1, 6, 1),
            FontSize = 10,
            Foreground = (Brush)FindResource("TextMuted"),
        };
        sortBtn.Click += (_, _) => onToggle();
        DockPanel.SetDock(sortBtn, Dock.Right);
        dock.Children.Add(sortBtn);

        if (onAddButton is not null)
        {
            var addBtn = new Button
            {
                Content = "+",
                ToolTip = Loc.T("AddCategoryTip"),
                Style = (Style)FindResource("DarkButton"),
                Padding = new Thickness(6, 0, 6, 1),
                Margin = new Thickness(0, 0, 4, 0),
                FontSize = 12,
                FontWeight = FontWeights.Bold,
                Foreground = (Brush)FindResource("TextPrimary"),
            };
            addBtn.Click += (_, _) => onAddButton(addBtn);
            DockPanel.SetDock(addBtn, Dock.Right);
            dock.Children.Add(addBtn);
        }

        dock.Children.Add(new TextBlock
        {
            Text = text,
            FontSize = 10.5,
            FontWeight = FontWeights.SemiBold,
            Foreground = (Brush)FindResource("TextMuted"),
            VerticalAlignment = VerticalAlignment.Center,
        });
        SidebarPanel.Children.Add(dock);
    }

    private Button AddSidebarButton(string label, string glyph, int count, string filterType, string filterValue)
    {
        bool active = _activeFilterType == filterType && string.Equals(_activeFilterValue, filterValue, StringComparison.OrdinalIgnoreCase);
        var dock = new DockPanel { LastChildFill = true };

        var iconText = new TextBlock
        {
            Text = glyph,
            FontFamily = IconFont,
            FontSize = 13,
            Foreground = active ? (Brush)FindResource("AccentBrush") : (Brush)FindResource("TextMuted"),
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 9, 0),
        };
        DockPanel.SetDock(iconText, Dock.Left);

        var countText = new TextBlock
        {
            Text = count.ToString(),
            FontSize = 11.5,
            Foreground = (Brush)FindResource("TextMuted"),
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(8, 0, 0, 0),
        };
        DockPanel.SetDock(countText, Dock.Right);

        dock.Children.Add(iconText);
        dock.Children.Add(countText);
        dock.Children.Add(new TextBlock
        {
            Text = label,
            FontSize = 13,
            TextTrimming = TextTrimming.CharacterEllipsis,
            Foreground = (Brush)FindResource("TextPrimary"),
            VerticalAlignment = VerticalAlignment.Center,
        });

        var btn = new Button
        {
            Style = (Style)FindResource("DarkButton"),
            Content = dock,
            HorizontalContentAlignment = HorizontalAlignment.Stretch,
            Background = active ? new SolidColorBrush(Color.FromRgb(30, 43, 69)) : Brushes.Transparent,
            BorderBrush = active ? (Brush)FindResource("AccentBrush") : Brushes.Transparent,
            BorderThickness = new Thickness(1),
            Padding = new Thickness(10, 6, 10, 6),
            Margin = new Thickness(0, 1, 0, 1),
            Cursor = Cursors.Hand,
        };
        btn.Click += (_, _) =>
        {
            _activeFilterType = filterType;
            _activeFilterValue = filterValue;
            RebuildSidebar();
            RefreshEntryList();
        };
        SidebarPanel.Children.Add(btn);
        return btn;
    }

    private void OnSearchChanged(object sender, TextChangedEventArgs e) => RefreshEntryList();

    private void OnSortChanged(object sender, SelectionChangedEventArgs e)
    {
        if (SortComboBox?.SelectedItem is ComboBoxItem cbi && cbi.Tag is string tag)
        {
            _activeSort = tag;
            RefreshEntryList();
        }
    }

    private void RefreshEntryList(VaultEntry? selectEntry = null)
    {
        if (_db is null) return;
        string q = SearchBox.Text.Trim();
        IEnumerable<VaultEntry> items = _db.AllEntries();

        items = _activeFilterType switch
        {
            "archive" => items.Where(e => e.IsArchived),
            "passkeys" => items.Where(e => !e.IsArchived && e.HasPasskey),
            "totps" => items.Where(e => !e.IsArchived && e.HasTotp),
            "attachments" => items.Where(e => !e.IsArchived && e.HasAttachments),
            "vault" => items.Where(e => !e.IsArchived && string.Equals(e.VaultName, _activeFilterValue, StringComparison.OrdinalIgnoreCase)),
            "category" => items.Where(e => !e.IsArchived && string.Equals(e.CategoryName, _activeFilterValue, StringComparison.OrdinalIgnoreCase)),
            "tag" => items.Where(e => !e.IsArchived && e.Tags.Any(t => string.Equals(t, _activeFilterValue, StringComparison.OrdinalIgnoreCase))),
            _ => items.Where(e => !e.IsArchived),
        };

        if (!string.IsNullOrEmpty(q))
        {
            items = items.Where(e => MatchesQuery(e, q));
        }

        items = _activeSort switch
        {
            "title_desc" => items.OrderByDescending(e => e.Title, StringComparer.OrdinalIgnoreCase),
            "mod_desc" => items.OrderByDescending(e => e.ModifiedUtc).ThenBy(e => e.Title, StringComparer.OrdinalIgnoreCase),
            "created_desc" => items.OrderByDescending(e => e.CreatedUtc).ThenBy(e => e.Title, StringComparer.OrdinalIgnoreCase),
            "cat_asc" => items.OrderBy(e => Loc.CategoryDisplayName(e.CategoryName), StringComparer.OrdinalIgnoreCase).ThenBy(e => e.Title, StringComparer.OrdinalIgnoreCase),
            "user_asc" => items.OrderBy(e => string.IsNullOrEmpty(e.Username) ? 1 : 0).ThenBy(e => e.Username, StringComparer.OrdinalIgnoreCase).ThenBy(e => e.Title, StringComparer.OrdinalIgnoreCase),
            _ => items.OrderBy(e => e.Title, StringComparer.OrdinalIgnoreCase),
        };

        var list = items.Select(e => new EntryListItem { Entry = e }).ToList();

        EntryListBox.ItemsSource = list;
        UpdateListCountLabel();

        if (selectEntry is not null)
        {
            var match = list.FirstOrDefault(i => ReferenceEquals(i.Entry, selectEntry));
            if (match is not null)
            {
                EntryListBox.SelectedItems.Clear();
                EntryListBox.SelectedItem = match;
                EntryListBox.ScrollIntoView(match);
            }
        }
        else if (list.Count > 0 && (_selectedEntry is null || !list.Any(i => ReferenceEquals(i.Entry, _selectedEntry))))
        {
            EntryListBox.SelectedIndex = 0;
        }
        else if (list.Count == 0)
        {
            _selectedEntry = null;
            RenderDetail();
        }
    }

    private void UpdateListCountLabel()
    {
        int total = EntryListBox.Items.Count;
        int sel = EntryListBox.SelectedItems.Count;
        ListCountLabel.Text = sel > 1
            ? $"{sel} / {total}"
            : $"{total}";
    }

    private static bool MatchesQuery(VaultEntry e, string q)
    {
        if (e.Title.Contains(q, StringComparison.OrdinalIgnoreCase)) return true;
        if (e.Username.Contains(q, StringComparison.OrdinalIgnoreCase)) return true;
        if (e.Url.Contains(q, StringComparison.OrdinalIgnoreCase)) return true;
        if (e.Notes.Contains(q, StringComparison.OrdinalIgnoreCase)) return true;
        if (e.Tags.Any(t => t.Contains(q, StringComparison.OrdinalIgnoreCase))) return true;
        if (e.CustomFields.Any(f =>
            !f.IsProtected &&
            !f.Key.Equals("NAX_SCHEMA_V1", StringComparison.Ordinal) &&
            (f.Key.Contains(q, StringComparison.OrdinalIgnoreCase) || f.Value.Contains(q, StringComparison.OrdinalIgnoreCase))))
        {
            return true;
        }
        return false;
    }

    private void OnEntrySelected(object sender, SelectionChangedEventArgs e)
    {
        UpdateListCountLabel();
        int count = EntryListBox.SelectedItems.Count;
        if (count > 1)
        {
            _selectedEntry = null;
            _isEditing = false;
            var selected = EntryListBox.SelectedItems.Cast<EntryListItem>().Select(i => i.Entry).ToList();
            RenderMultiSelectView(selected);
        }
        else if (count == 1 && EntryListBox.SelectedItem is EntryListItem item)
        {
            _selectedEntry = item.Entry;
            _isEditing = false;
            RenderDetail();
        }
        else
        {
            _selectedEntry = null;
            _isEditing = false;
            RenderDetail();
        }
    }

    private void OnEntryListContextMenuOpening(object sender, ContextMenuEventArgs e)
    {
        int count = EntryListBox.SelectedItems.Count;
        if (count == 0)
        {
            e.Handled = true;
            return;
        }
        var selected = EntryListBox.SelectedItems.Cast<EntryListItem>().Select(i => i.Entry).ToList();
        var single = selected.Count == 1 ? selected[0] : null;

        CtxCopyUser.IsEnabled = single is not null && !string.IsNullOrEmpty(single.Username);
        CtxCopyPass.IsEnabled = single is not null && !string.IsNullOrEmpty(single.Password);
        CtxCopyOtp.IsEnabled = single is not null && single.HasTotp;

        bool allArchived = selected.All(x => x.IsArchived);
        CtxArchive.Header = allArchived ? Loc.T("CtxUnarchive") : Loc.T("CtxArchive");
        CtxDelete.Header = selected.Count > 1 ? $"{Loc.T("CtxDelete")} ({selected.Count})" : Loc.T("CtxDelete");
    }

    private void OnCtxCopyUsername(object sender, RoutedEventArgs e)
    {
        if (EntryListBox.SelectedItem is EntryListItem item && !string.IsNullOrEmpty(item.Entry.Username))
        {
            SafeSetClipboardText(item.Entry.Username);
            ShowToast(Loc.T("ToastCopiedUser"));
        }
    }

    private void OnCtxCopyPassword(object sender, RoutedEventArgs e)
    {
        if (EntryListBox.SelectedItem is EntryListItem item && !string.IsNullOrEmpty(item.Entry.Password))
        {
            _clipboard.CopySecret(item.Entry.Password);
            ShowToast(string.Format(Loc.T("ToastCopiedPass"), _clipboard.ClearAfterSeconds));
        }
    }

    private void OnCtxCopyOtp(object sender, RoutedEventArgs e)
    {
        if (EntryListBox.SelectedItem is EntryListItem item)
        {
            string? otpUri = !string.IsNullOrWhiteSpace(item.Entry.Otp)
                ? item.Entry.Otp
                : item.Entry.CustomFields.FirstOrDefault(f => f.Key.StartsWith("otp_", StringComparison.OrdinalIgnoreCase))?.Value;
            if (!string.IsNullOrWhiteSpace(otpUri))
            {
                var res = TotpGenerator.Compute(otpUri);
                if (res is not null)
                {
                    _clipboard.CopySecret(res.Value.Code);
                    ShowToast(string.Format(Loc.T("ToastCopiedOtp"), res.Value.Code, _clipboard.ClearAfterSeconds));
                }
            }
        }
    }

    private void OnCtxArchiveToggle(object sender, RoutedEventArgs e)
    {
        var selected = EntryListBox.SelectedItems.Cast<EntryListItem>().Select(i => i.Entry).ToList();
        if (selected.Count == 0) return;
        bool restore = selected.All(x => x.IsArchived);
        foreach (var entry in selected)
        {
            entry.IsArchived = !restore;
            entry.ModifiedUtc = DateTimeOffset.UtcNow;
        }
        RebuildSidebar();
        RefreshEntryList();
        MarkChanged(restore ? $"Restored {selected.Count} item(s) from Archive." : $"Archived {selected.Count} item(s).");
    }

    private void OnCtxDelete(object sender, RoutedEventArgs e)
    {
        var selected = EntryListBox.SelectedItems.Cast<EntryListItem>().Select(i => i.Entry).ToList();
        if (selected.Count == 1) DeleteEntry(selected[0]);
        else if (selected.Count > 1) DeleteEntries(selected);
    }

    private void OnEntryListKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Delete && EntryListBox.SelectedItems.Count > 0)
        {
            OnCtxDelete(sender, e);
            e.Handled = true;
        }
    }

    private void RenderMultiSelectView(List<VaultEntry> selected)
    {
        DetailPanel.Children.Clear();
        _liveTotps.Clear();

        DetailPanel.Children.Add(new TextBlock
        {
            Text = $"{selected.Count} {Loc.T("ItemsSelected")}",
            FontSize = 24,
            FontWeight = FontWeights.Bold,
            Margin = new Thickness(0, 0, 0, 6),
        });
        DetailPanel.Children.Add(new TextBlock
        {
            Text = $"{selected.Count(e => e.HasPasskey)} passkeys  |  {selected.Count(e => e.HasTotp)} TOTPs  |  {selected.Count(e => e.HasAttachments)} with attachments",
            FontSize = 13,
            Foreground = (Brush)FindResource("TextMuted"),
            Margin = new Thickness(0, 0, 0, 18),
        });

        // Bulk Tag Card
        var tagRow = new DockPanel();
        var tagBox = new TextBox { Style = (Style)FindResource("DarkTextBox") };
        var addTagBtn = new Button { Content = Loc.T("AddTagSelected"), Style = (Style)FindResource("PrimaryButton"), Margin = new Thickness(10, 0, 0, 0) };
        addTagBtn.Click += (_, _) =>
        {
            string tag = tagBox.Text.Trim().TrimStart('#');
            if (string.IsNullOrEmpty(tag)) return;
            foreach (var entry in selected)
            {
                if (!entry.Tags.Any(t => string.Equals(t, tag, StringComparison.OrdinalIgnoreCase)))
                {
                    entry.Tags.Add(tag);
                    entry.ModifiedUtc = DateTimeOffset.UtcNow;
                }
            }
            RebuildSidebar();
            MarkChanged($"Added tag #{tag} to {selected.Count} items.");
            tagBox.Clear();
        };
        DockPanel.SetDock(addTagBtn, Dock.Right);
        tagRow.Children.Add(addTagBtn);
        tagRow.Children.Add(tagBox);
        DetailPanel.Children.Add(MakeSectionCard(Loc.T("BulkTag"), tagRow));

        // Bulk Move Card
        if (_db is not null)
        {
            var existingVaults = _db.AllEntries().Select(e => e.VaultName).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(v => v).ToList();
            if (existingVaults.Count == 0) existingVaults.Add("Personal");
            var existingCats = BuildCategoryChoices();

            var moveGrid = new Grid();
            moveGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            moveGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
            moveGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            moveGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
            moveGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var vaultCombo = new ComboBox { Style = (Style)FindResource("DarkComboBox"), ItemsSource = existingVaults, SelectedIndex = 0 };
            var catCombo = new ComboBox { Style = (Style)FindResource("DarkComboBox"), ItemsSource = existingCats, SelectedIndex = 0 };
            var moveBtn = new Button { Content = Loc.T("MoveSelected"), Style = (Style)FindResource("DarkButton") };
            moveBtn.Click += (_, _) =>
            {
                string targetVault = vaultCombo.SelectedItem?.ToString() ?? "Personal";
                string targetCat = (catCombo.SelectedItem as CategoryChoice)?.Canonical ?? "Logins";
                var targetGroup = _db.GetOrCreateGroupPath(targetVault, targetCat);
                foreach (var entry in selected)
                {
                    entry.Group?.Entries.Remove(entry);
                    entry.Group = targetGroup;
                    targetGroup.Entries.Add(entry);
                    var schema = entry.GetNaxSchema();
                    if (schema is not null)
                    {
                        schema.VaultName = targetVault;
                        schema.CategoryName = targetCat;
                        entry.SetCustomField("NAX_SCHEMA_V1", JsonSerializer.Serialize(schema), true);
                    }
                    entry.ModifiedUtc = DateTimeOffset.UtcNow;
                }
                RebuildSidebar();
                RefreshEntryList();
                MarkChanged($"Moved {selected.Count} items to {targetVault} / {targetCat}.");
            };

            Grid.SetColumn(vaultCombo, 0);
            Grid.SetColumn(catCombo, 2);
            Grid.SetColumn(moveBtn, 4);
            moveGrid.Children.Add(vaultCombo);
            moveGrid.Children.Add(catCombo);
            moveGrid.Children.Add(moveBtn);
            DetailPanel.Children.Add(MakeSectionCard(Loc.T("MoveVaultCat"), moveGrid));
        }

        // Danger / Archive / Clear actions
        var actionRow = new StackPanel { Orientation = Orientation.Horizontal };
        bool allArchived = selected.All(x => x.IsArchived);
        var archBtn = new Button
        {
            Content = allArchived ? Loc.T("CtxUnarchive") : Loc.T("CtxArchive"),
            Style = (Style)FindResource("DarkButton"),
            Margin = new Thickness(0, 0, 10, 0),
        };
        archBtn.Click += OnCtxArchiveToggle;
        var delBtn = new Button { Content = $"{Loc.T("Delete")} ({selected.Count})", Style = (Style)FindResource("DangerButton"), Margin = new Thickness(0, 0, 10, 0) };
        delBtn.Click += (_, _) => DeleteEntries(selected);
        var clearBtn = new Button { Content = Loc.T("ClearSelection"), Style = (Style)FindResource("DarkButton") };
        clearBtn.Click += (_, _) => EntryListBox.SelectedItems.Clear();
        actionRow.Children.Add(archBtn);
        actionRow.Children.Add(delBtn);
        actionRow.Children.Add(clearBtn);
        DetailPanel.Children.Add(MakeSectionCard(Loc.T("BulkActions"), actionRow));
    }

    private void RenderDetail()
    {
        DetailPanel.Children.Clear();
        _liveTotps.Clear();

        if (_selectedEntry is null)
        {
            DetailPanel.Children.Add(new TextBlock
            {
                Text = Loc.T("SelectItemPrompt"),
                Foreground = (Brush)FindResource("TextMuted"),
                FontSize = 14,
                Margin = new Thickness(0, 40, 0, 0),
            });
            return;
        }

        if (_isEditing) RenderEditView(_selectedEntry);
        else RenderReadView(_selectedEntry);
    }

    private void RenderReadView(VaultEntry entry)
    {
        // Header
        var headerDock = new DockPanel { Margin = new Thickness(0, 0, 0, 16) };
        var actions = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Top };
        var editBtn = new Button { Content = Loc.T("Edit"), Style = (Style)FindResource("PrimaryButton"), Margin = new Thickness(0, 0, 8, 0) };
        editBtn.Click += (_, _) => { _isEditing = true; RenderDetail(); };
        var archBtn = new Button
        {
            Content = entry.IsArchived ? Loc.T("CtxUnarchive") : Loc.T("CtxArchive"),
            Style = (Style)FindResource("DarkButton"),
            Margin = new Thickness(0, 0, 8, 0),
        };
        archBtn.Click += (_, _) =>
        {
            entry.IsArchived = !entry.IsArchived;
            entry.ModifiedUtc = DateTimeOffset.UtcNow;
            RebuildSidebar();
            RefreshEntryList();
            MarkChanged(entry.IsArchived ? "Archived item." : "Restored item from Archive.");
        };
        var delBtn = new Button { Content = Loc.T("Delete"), Style = (Style)FindResource("DarkButton") };
        delBtn.Click += (_, _) => DeleteEntry(entry);
        actions.Children.Add(editBtn);
        actions.Children.Add(archBtn);
        actions.Children.Add(delBtn);
        DockPanel.SetDock(actions, Dock.Right);
        headerDock.Children.Add(actions);

        var titleStack = new StackPanel();
        var titleRow = new StackPanel { Orientation = Orientation.Horizontal };
        titleRow.Children.Add(new TextBlock
        {
            Text = GetCategoryGlyph(entry.CategoryName),
            FontFamily = IconFont,
            FontSize = 22,
            Foreground = (Brush)FindResource("AccentBrush"),
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 10, 0),
        });
        titleRow.Children.Add(new TextBlock { Text = entry.Title, FontSize = 24, FontWeight = FontWeights.Bold, TextWrapping = TextWrapping.Wrap });
        titleStack.Children.Add(titleRow);

        titleStack.Children.Add(new TextBlock
        {
            Text = $"{entry.VaultName}  /  {Loc.CategoryDisplayName(entry.CategoryName)}" + (entry.IsArchived ? $"  ({Loc.T("Archive")})" : ""),
            FontSize = 12.5,
            Foreground = (Brush)FindResource("TextMuted"),
            Margin = new Thickness(0, 4, 0, 0),
        });
        if (entry.Tags.Count > 0)
        {
            var tagWrap = new WrapPanel { Margin = new Thickness(0, 8, 0, 0) };
            foreach (var tag in entry.Tags)
            {
                tagWrap.Children.Add(new Border
                {
                    Background = (Brush)FindResource("BgCard"),
                    BorderBrush = (Brush)FindResource("BorderSubtle"),
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(10),
                    Padding = new Thickness(8, 2, 8, 2),
                    Margin = new Thickness(0, 0, 6, 4),
                    Child = new TextBlock { Text = "#" + tag, FontSize = 11.5, Foreground = (Brush)FindResource("TextMuted") },
                });
            }
            titleStack.Children.Add(tagWrap);
        }
        headerDock.Children.Add(titleStack);
        DetailPanel.Children.Add(headerDock);

        // Primary Credentials Card
        var renderedKeys = new HashSet<string>(StringComparer.Ordinal) { "NAX_SCHEMA_V1", "NAX_ARCHIVED" };
        var credRows = new StackPanel();
        var primaryEmailField = entry.GetPrimaryEmailField();
        string primaryEmail = primaryEmailField?.Value.Trim() ?? "";
        string primaryUser = entry.Username.Trim();

        if (primaryEmailField is not null)
        {
            renderedKeys.Add(primaryEmailField.Key);
        }

        if (!string.IsNullOrEmpty(primaryEmail) && !string.IsNullOrEmpty(primaryUser))
        {
            if (string.Equals(primaryEmail, primaryUser, StringComparison.OrdinalIgnoreCase))
            {
                credRows.Children.Add(MakeFieldRow(Loc.T("EmailAddress"), primaryEmail, isSecret: false));
            }
            else
            {
                credRows.Children.Add(MakeFieldRow(Loc.T("EmailAddress"), primaryEmail, isSecret: false));
                credRows.Children.Add(MakeFieldRow(Loc.T("Username"), primaryUser, isSecret: false));
            }
        }
        else if (!string.IsNullOrEmpty(primaryEmail))
        {
            credRows.Children.Add(MakeFieldRow(Loc.T("EmailAddress"), primaryEmail, isSecret: false));
        }
        else if (!string.IsNullOrEmpty(primaryUser))
        {
            string userLabel = VaultEntry.LooksLikeEmail(primaryUser) ? Loc.T("EmailAddress") : Loc.T("Username");
            credRows.Children.Add(MakeFieldRow(userLabel, primaryUser, isSecret: false));
        }
        if (!string.IsNullOrEmpty(entry.Password))
        {
            credRows.Children.Add(MakeFieldRow(Loc.T("Password"), entry.Password, isSecret: true, monospace: true));
        }
        if (!string.IsNullOrEmpty(entry.Url))
        {
            credRows.Children.Add(MakeUrlRow(Loc.T("Website"), entry.Url));
        }

        foreach (var uf in entry.CustomFields.Where(f => f.Key.StartsWith("KP2A_URL_", StringComparison.Ordinal)))
        {
            renderedKeys.Add(uf.Key);
            credRows.Children.Add(MakeUrlRow(Loc.T("AdditionalUrl"), uf.Value));
        }

        var schema = entry.GetNaxSchema();
        if (schema is not null)
        {
            foreach (var extra in schema.ExtraLoginFields)
            {
                var cf = entry.CustomFields.FirstOrDefault(f => f.Key == extra.AttrKey);
                if (cf is not null)
                {
                    renderedKeys.Add(cf.Key);
                    credRows.Children.Add(MakeFieldRow(extra.Label, cf.Value, cf.IsProtected));
                }
            }
        }

        if (credRows.Children.Count > 0)
        {
            DetailPanel.Children.Add(MakeSectionCard(Loc.T("Credentials"), credRows));
        }

        // Wi-Fi / Router QR Code Card
        var wifi = entry.GetWifiCredentials();
        if (wifi is not null && !string.IsNullOrWhiteSpace(wifi.Value.Ssid))
        {
            DetailPanel.Children.Add(MakeWifiQrCard(wifi.Value.Ssid, wifi.Value.Password, wifi.Value.AuthType));
        }

        // Live TOTP Card(s)
        var totpList = new List<(string Label, string Uri)>();
        if (!string.IsNullOrWhiteSpace(entry.Otp))
        {
            totpList.Add((Loc.T("OneTimePassword"), entry.Otp));
        }
        foreach (var cf in entry.CustomFields.Where(f => f.Key.StartsWith("otp_", StringComparison.OrdinalIgnoreCase)))
        {
            renderedKeys.Add(cf.Key);
            totpList.Add(($"{Loc.T("OneTimePassword")} ({cf.Key})", cf.Value));
        }
        if (totpList.Count > 0)
        {
            var totpPanel = new StackPanel();
            foreach (var (lbl, uri) in totpList)
            {
                totpPanel.Children.Add(MakeLiveTotpRow(lbl, uri));
            }
            DetailPanel.Children.Add(MakeSectionCard(Loc.T("AuthenticatorTotp"), totpPanel));
            RefreshLiveTotps();
        }

        // Passkey Card
        var pk = entry.GetPasskey();
        if (pk is not null)
        {
            foreach (var k in entry.CustomFields.Where(f => f.Key.StartsWith("KPEX_PASSKEY_", StringComparison.Ordinal)).Select(f => f.Key))
            {
                renderedKeys.Add(k);
            }
            var pkPanel = new StackPanel();
            pkPanel.Children.Add(MakeFieldRow(Loc.T("RelyingParty"), pk.RelyingParty, false));
            pkPanel.Children.Add(MakeFieldRow(Loc.T("PasskeyUser"), pk.Username, false));
            pkPanel.Children.Add(MakeFieldRow(Loc.T("CredentialId"), pk.CredentialId, false, monospace: true));
            pkPanel.Children.Add(MakeFieldRow(Loc.T("BackupFlags"), $"BE={pk.BackupEligible}, BS={pk.BackupState}", false));
            pkPanel.Children.Add(MakeFieldRow(Loc.T("PrivateKeyPem"), pk.PrivateKeyPem, isSecret: true, monospace: true));
            DetailPanel.Children.Add(MakeSectionCard(Loc.T("PasskeySection"), pkPanel, accentBorder: (Brush)FindResource("SuccessBrush")));
        }

        // SSH Key Card (OpenSSH / PowerShell Integration)
        var ssh = entry.GetSshKey();
        if (ssh is not null)
        {
            if (!string.IsNullOrEmpty(ssh.PrivateKeyAttrKey)) renderedKeys.Add(ssh.PrivateKeyAttrKey);
            if (!string.IsNullOrEmpty(ssh.PublicKeyAttrKey)) renderedKeys.Add(ssh.PublicKeyAttrKey);

            var sshPanel = new StackPanel();
            string keyType = SshKeyService.DetectKeyType(ssh.PublicKey, ssh.PrivateKey);
            string fp = SshKeyService.ComputeSha256Fingerprint(ssh.PublicKey);

            sshPanel.Children.Add(MakeFieldRow(Loc.T("SshKeyType"), keyType, false));
            if (!string.IsNullOrEmpty(fp))
            {
                sshPanel.Children.Add(MakeFieldRow(Loc.T("SshFingerprint"), fp, false, monospace: true));
            }
            if (!string.IsNullOrWhiteSpace(ssh.PublicKey))
            {
                sshPanel.Children.Add(MakeFieldRow(Loc.T("SshPublicKey"), ssh.PublicKey, false, monospace: true));
            }
            sshPanel.Children.Add(MakeFieldRow(Loc.T("SshPrivateKey"), ssh.PrivateKey, isSecret: true, monospace: true));

            var sshActions = new WrapPanel { Margin = new Thickness(0, 10, 0, 0) };
            var loadAgentBtn = new Button
            {
                Content = Loc.T("SshLoadAgent"),
                Style = (Style)FindResource("PrimaryButton"),
                Margin = new Thickness(0, 0, 8, 4),
            };
            loadAgentBtn.Click += async (_, _) =>
            {
                loadAgentBtn.IsEnabled = false;
                try
                {
                    var (running, _) = await Task.Run(SshKeyService.GetWindowsSshAgentStatus);
                    if (!running)
                    {
                        var proc = Process.Start(new ProcessStartInfo(
                            "powershell.exe",
                            "-NoProfile -Command \"Set-Service ssh-agent -StartupType Automatic; Start-Service ssh-agent\"")
                        {
                            UseShellExecute = true,
                            Verb = "runas",
                        });
                        if (proc is not null) await Task.Run(() => proc.WaitForExit(10000));
                    }

                    var (ok, output) = await Task.Run(() => SshKeyService.LoadKeyIntoWindowsAgent(ssh.PrivateKey));
                    ShowToast(ok
                        ? Loc.T("SshAgentLoadedOk")
                        : string.Format(Loc.T("SshAgentLoadFailed"), output));
                }
                catch (Exception ex)
                {
                    ShowToast(string.Format(Loc.T("SshAgentLoadFailed"), ex.Message));
                }
                finally
                {
                    loadAgentBtn.IsEnabled = true;
                }
            };
            sshActions.Children.Add(loadAgentBtn);

            var genKeyBtn = new Button
            {
                Content = Loc.T("SshGenerateEd25519"),
                Style = (Style)FindResource("DarkButton"),
                Margin = new Thickness(0, 0, 0, 4),
            };
            genKeyBtn.Click += (_, _) =>
            {
                var generated = SshKeyService.GenerateEd25519KeyPair(entry.Title);
                string privKeyName = string.IsNullOrEmpty(ssh.PrivateKeyAttrKey) ? "SSH Private Key" : ssh.PrivateKeyAttrKey;
                string pubKeyName = string.IsNullOrEmpty(ssh.PublicKeyAttrKey) ? "SSH Public Key" : ssh.PublicKeyAttrKey;
                entry.SetCustomField(privKeyName, generated.PrivateKeyOpenSsh, true);
                entry.SetCustomField(pubKeyName, generated.PublicKeyAuthorized, false);
                entry.ModifiedUtc = DateTimeOffset.UtcNow;
                RenderDetail();
                MarkChanged(Loc.T("SshGenerateEd25519"));
            };
            sshActions.Children.Add(genKeyBtn);

            sshPanel.Children.Add(sshActions);
            DetailPanel.Children.Add(MakeSectionCard(Loc.T("SshKeySection"), sshPanel, accentBorder: (Brush)FindResource("AccentBrush")));
        }

        // 1Password Custom Sections from NAX_SCHEMA_V1
        if (schema is not null)
        {
            foreach (var sec in schema.Sections)
            {
                var secPanel = new StackPanel();
                foreach (var sf in sec.Fields)
                {
                    if (sf.Type is "totp" or "file") continue;
                    if (!string.IsNullOrEmpty(sf.AttrKey))
                    {
                        if (renderedKeys.Contains(sf.AttrKey)) continue;
                        var cf = entry.CustomFields.FirstOrDefault(f => f.Key == sf.AttrKey);
                        if (cf is not null)
                        {
                            renderedKeys.Add(cf.Key);
                            secPanel.Children.Add(MakeFieldRow(sf.Title, cf.Value, cf.IsProtected, monospace: sf.Type == "sshKey"));
                        }
                    }
                    if (!string.IsNullOrEmpty(sf.PubAttrKey))
                    {
                        var pubCf = entry.CustomFields.FirstOrDefault(f => f.Key == sf.PubAttrKey);
                        if (pubCf is not null)
                        {
                            renderedKeys.Add(pubCf.Key);
                            secPanel.Children.Add(MakeFieldRow($"{sf.Title} (Public Key)", pubCf.Value, false, monospace: true));
                        }
                    }
                }
                if (secPanel.Children.Count > 0)
                {
                    DetailPanel.Children.Add(MakeSectionCard(string.IsNullOrWhiteSpace(sec.Title) ? Loc.T("AdditionalFields") : sec.Title, secPanel));
                }
            }
        }

        // Remaining unmapped custom fields
        var remaining = entry.CustomFields.Where(f => !renderedKeys.Contains(f.Key)).ToList();
        if (remaining.Count > 0)
        {
            var remPanel = new StackPanel();
            foreach (var cf in remaining)
            {
                remPanel.Children.Add(MakeFieldRow(cf.Key, cf.Value, cf.IsProtected));
            }
            DetailPanel.Children.Add(MakeSectionCard(Loc.T("CustomFields"), remPanel));
        }

        // Attachments
        if (entry.Attachments.Count > 0)
        {
            var attPanel = new StackPanel();
            foreach (var att in entry.Attachments)
            {
                var row = new DockPanel { Margin = new Thickness(0, 4, 0, 4) };
                var saveBtn = new Button { Content = Loc.T("SaveAs"), Style = (Style)FindResource("DarkButton") };
                saveBtn.Click += (_, _) =>
                {
                    var dlg = new SaveFileDialog { FileName = att.FileName };
                    if (dlg.ShowDialog(this) == true)
                    {
                        File.WriteAllBytes(dlg.FileName, att.Data);
                        ShowToast(string.Format(Loc.T("ToastSavedAttachment"), att.FileName));
                    }
                };
                DockPanel.SetDock(saveBtn, Dock.Right);
                row.Children.Add(saveBtn);
                row.Children.Add(new TextBlock
                {
                    Text = $"{att.FileName}  ({FormatSize(att.Data.Length)})",
                    VerticalAlignment = VerticalAlignment.Center,
                    Foreground = (Brush)FindResource("TextPrimary"),
                    FontSize = 13,
                });
                attPanel.Children.Add(row);
            }
            DetailPanel.Children.Add(MakeSectionCard($"{Loc.T("Attachments")} ({entry.Attachments.Count})", attPanel));
        }

        // Notes
        if (!string.IsNullOrWhiteSpace(entry.Notes))
        {
            var notesBox = new TextBox
            {
                Text = entry.Notes,
                IsReadOnly = true,
                Background = Brushes.Transparent,
                BorderThickness = new Thickness(0),
                Foreground = (Brush)FindResource("TextPrimary"),
                TextWrapping = TextWrapping.Wrap,
                FontSize = 13,
            };
            DetailPanel.Children.Add(MakeSectionCard(Loc.T("Notes"), notesBox));
        }
    }

    private Border MakeWifiQrCard(string ssid, string password, string authType)
    {
        string payload = VaultEntry.BuildWifiQrPayload(ssid, password, authType);
        using var qrGen = new QRCodeGenerator();
        using var qrData = qrGen.CreateQrCode(payload, QRCodeGenerator.ECCLevel.M);
        using var pngQr = new PngByteQRCode(qrData);
        byte[] pngBytes = pngQr.GetGraphic(8);

        var bmp = new BitmapImage();
        using (var ms = new MemoryStream(pngBytes))
        {
            bmp.BeginInit();
            bmp.CacheOption = BitmapCacheOption.OnLoad;
            bmp.StreamSource = ms;
            bmp.EndInit();
            bmp.Freeze();
        }

        var dock = new DockPanel();
        var qrFrame = new Border
        {
            Background = Brushes.White,
            CornerRadius = new CornerRadius(8),
            Padding = new Thickness(10),
            Margin = new Thickness(0, 0, 18, 0),
            VerticalAlignment = VerticalAlignment.Top,
            Child = new Image { Source = bmp, Width = 156, Height = 156, Stretch = Stretch.Uniform },
        };
        DockPanel.SetDock(qrFrame, Dock.Left);
        dock.Children.Add(qrFrame);

        var info = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        info.Children.Add(new TextBlock { Text = $"SSID: {ssid}", FontSize = 14, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 0, 0, 4) });
        info.Children.Add(new TextBlock { Text = $"{Loc.T("WifiSecurity")}: {authType}", FontSize = 12.5, Foreground = (Brush)FindResource("TextMuted"), Margin = new Thickness(0, 0, 0, 12) });
        var saveQrBtn = new Button { Content = Loc.T("SaveQrPng"), Style = (Style)FindResource("DarkButton"), HorizontalAlignment = HorizontalAlignment.Left };
        saveQrBtn.Click += (_, _) =>
        {
            var dlg = new SaveFileDialog { Filter = "PNG Image (*.png)|*.png", FileName = $"{ssid}-wifi-qr.png" };
            if (dlg.ShowDialog(this) == true)
            {
                File.WriteAllBytes(dlg.FileName, pngBytes);
                ShowToast(Loc.T("ToastSavedWifiQr"));
            }
        };
        info.Children.Add(saveQrBtn);
        dock.Children.Add(info);

        return MakeSectionCard(Loc.T("WifiQrSection"), dock, accentBorder: (Brush)FindResource("AccentBrush"));
    }

    private void RenderEditView(VaultEntry entry)
    {
        var titleBox = new TextBox { Text = entry.Title, Style = (Style)FindResource("DarkTextBox"), Margin = new Thickness(0, 0, 0, 10) };

        var existingVaults = _db?.AllEntries().Select(e => e.VaultName).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(v => v).ToList() ?? ["Personal"];
        if (!existingVaults.Contains(entry.VaultName, StringComparer.OrdinalIgnoreCase)) existingVaults.Insert(0, entry.VaultName);
        var existingCats = BuildCategoryChoices(entry.CategoryName);

        var vaultCombo = new ComboBox
        {
            Style = (Style)FindResource("DarkComboBox"),
            ItemsSource = existingVaults,
            SelectedItem = existingVaults.FirstOrDefault(v => string.Equals(v, entry.VaultName, StringComparison.OrdinalIgnoreCase)) ?? existingVaults[0],
            Height = 34,
        };
        var catCombo = new ComboBox
        {
            Style = (Style)FindResource("DarkComboBox"),
            ItemsSource = existingCats,
            SelectedItem = existingCats.FirstOrDefault(c => string.Equals(c.Canonical, entry.CategoryName, StringComparison.OrdinalIgnoreCase)) ?? existingCats[0],
            Height = 34,
        };

        var existingEmailField = entry.GetPrimaryEmailField();
        string initialEmail = existingEmailField?.Value.Trim() ?? "";
        string initialUser = entry.Username.Trim();
        bool isSplitIdentity = !string.IsNullOrEmpty(initialEmail)
            && !string.IsNullOrEmpty(initialUser)
            && !string.Equals(initialEmail, initialUser, StringComparison.OrdinalIgnoreCase);

        var combinedIdBox = new TextBox
        {
            Text = !string.IsNullOrEmpty(initialUser) ? initialUser : initialEmail,
            Style = (Style)FindResource("DarkTextBox"),
        };
        var emailBox = new TextBox
        {
            Text = isSplitIdentity ? initialEmail : (VaultEntry.LooksLikeEmail(initialUser) ? initialUser : initialEmail),
            Style = (Style)FindResource("DarkTextBox"),
            Margin = new Thickness(0, 0, 0, 10),
        };
        var userBox = new TextBox
        {
            Text = isSplitIdentity ? initialUser : (VaultEntry.LooksLikeEmail(initialUser) ? "" : initialUser),
            Style = (Style)FindResource("DarkTextBox"),
            Margin = new Thickness(0, 0, 0, 10),
        };
        var passBox = new TextBox { Text = entry.Password, Style = (Style)FindResource("DarkTextBox"), FontFamily = new FontFamily("Consolas") };
        var urlBox = new TextBox { Text = entry.Url, Style = (Style)FindResource("DarkTextBox"), Margin = new Thickness(0, 0, 0, 10) };
        var otpBox = new TextBox { Text = entry.Otp, Style = (Style)FindResource("DarkTextBox"), FontFamily = new FontFamily("Consolas"), Margin = new Thickness(0, 0, 0, 10) };
        var tagsBox = new TextBox { Text = string.Join(", ", entry.Tags), Style = (Style)FindResource("DarkTextBox"), Margin = new Thickness(0, 0, 0, 10) };
        var notesBox = new TextBox
        {
            Text = entry.Notes,
            Style = (Style)FindResource("DarkTextBox"),
            AcceptsReturn = true,
            TextWrapping = TextWrapping.Wrap,
            MinHeight = 90,
            VerticalContentAlignment = VerticalAlignment.Top,
            Margin = new Thickness(0, 0, 0, 10),
        };

        var header = new DockPanel { Margin = new Thickness(0, 0, 0, 16) };
        var btns = new StackPanel { Orientation = Orientation.Horizontal };
        var cancelBtn = new Button { Content = Loc.T("Cancel"), Style = (Style)FindResource("DarkButton"), Margin = new Thickness(0, 0, 8, 0) };
        cancelBtn.Click += (_, _) => { _isEditing = false; RenderDetail(); };
        var saveBtn = new Button { Content = Loc.T("ApplyChanges"), Style = (Style)FindResource("PrimaryButton") };
        btns.Children.Add(cancelBtn);
        btns.Children.Add(saveBtn);
        DockPanel.SetDock(btns, Dock.Right);
        header.Children.Add(btns);
        header.Children.Add(new TextBlock { Text = Loc.T("EditItem"), FontSize = 22, FontWeight = FontWeights.Bold });
        DetailPanel.Children.Add(header);

        var form = new StackPanel();
        form.Children.Add(MakeEditLabel(Loc.T("Title")));
        form.Children.Add(titleBox);

        var vcGrid = new Grid { Margin = new Thickness(0, 0, 0, 10) };
        vcGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        vcGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
        vcGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        var vStack = new StackPanel();
        vStack.Children.Add(MakeEditLabel(Loc.T("Vault")));
        vStack.Children.Add(vaultCombo);
        var cStack = new StackPanel();
        cStack.Children.Add(MakeEditLabel(Loc.T("Category")));
        cStack.Children.Add(catCombo);

        Grid.SetColumn(vStack, 0);
        Grid.SetColumn(cStack, 2);
        vcGrid.Children.Add(vStack);
        vcGrid.Children.Add(cStack);
        form.Children.Add(vcGrid);

        string GetWebsiteHint() => !string.IsNullOrWhiteSpace(urlBox.Text) ? urlBox.Text.Trim() : titleBox.Text.Trim();

        var combinedIdentityPanel = new StackPanel { Margin = new Thickness(0, 0, 0, 10) };
        combinedIdentityPanel.Children.Add(MakeEditLabel(Loc.T("EmailOrUsername")));
        var combinedRow = new DockPanel();
        var splitBtn = new Button
        {
            Content = Loc.T("SplitEmailUser"),
            ToolTip = Loc.T("SplitEmailUserTip"),
            Style = (Style)FindResource("DarkButton"),
            Margin = new Thickness(8, 0, 0, 0),
        };
        var combinedGenBtn = new Button
        {
            Content = Loc.T("Generator") + "...",
            Style = (Style)FindResource("DarkButton"),
            Margin = new Thickness(8, 0, 0, 0),
        };
        combinedGenBtn.Click += (_, _) =>
        {
            var g = new GeneratorWindow(allowUse: true, initialMode: GeneratorMode.Username, initialWebsite: GetWebsiteHint()) { Owner = this };
            if (g.ShowDialog() == true && !string.IsNullOrEmpty(g.SelectedValue))
            {
                combinedIdBox.Text = g.SelectedValue;
            }
        };
        DockPanel.SetDock(splitBtn, Dock.Right);
        DockPanel.SetDock(combinedGenBtn, Dock.Right);
        combinedRow.Children.Add(splitBtn);
        combinedRow.Children.Add(combinedGenBtn);
        combinedRow.Children.Add(combinedIdBox);
        combinedIdentityPanel.Children.Add(combinedRow);

        var splitIdentityPanel = new StackPanel();
        var emailLabelRow = new DockPanel();
        var combineBtn = new Button
        {
            Content = Loc.T("CombineEmailUser"),
            Style = (Style)FindResource("DarkButton"),
            Padding = new Thickness(8, 2, 8, 2),
            FontSize = 11,
            Margin = new Thickness(8, 0, 0, 4),
        };
        DockPanel.SetDock(combineBtn, Dock.Right);
        emailLabelRow.Children.Add(combineBtn);
        emailLabelRow.Children.Add(MakeEditLabel(Loc.T("EmailAddress")));
        splitIdentityPanel.Children.Add(emailLabelRow);
        splitIdentityPanel.Children.Add(emailBox);
        splitIdentityPanel.Children.Add(MakeEditLabel(Loc.T("Username")));
        var userRow = new DockPanel { Margin = new Thickness(0, 0, 0, 10) };
        var userGenBtn = new Button
        {
            Content = Loc.T("Generator") + "...",
            Style = (Style)FindResource("DarkButton"),
            Margin = new Thickness(8, 0, 0, 0),
        };
        userGenBtn.Click += (_, _) =>
        {
            var g = new GeneratorWindow(allowUse: true, initialMode: GeneratorMode.Username, initialWebsite: GetWebsiteHint()) { Owner = this };
            if (g.ShowDialog() == true && !string.IsNullOrEmpty(g.SelectedValue))
            {
                userBox.Text = g.SelectedValue;
            }
        };
        userBox.Margin = new Thickness(0);
        DockPanel.SetDock(userGenBtn, Dock.Right);
        userRow.Children.Add(userGenBtn);
        userRow.Children.Add(userBox);
        splitIdentityPanel.Children.Add(userRow);

        void SyncIdentityModeUi()
        {
            combinedIdentityPanel.Visibility = isSplitIdentity ? Visibility.Collapsed : Visibility.Visible;
            splitIdentityPanel.Visibility = isSplitIdentity ? Visibility.Visible : Visibility.Collapsed;
        }
        SyncIdentityModeUi();

        splitBtn.Click += (_, _) =>
        {
            string current = combinedIdBox.Text.Trim();
            if (VaultEntry.LooksLikeEmail(current))
            {
                emailBox.Text = current;
                userBox.Text = "";
            }
            else
            {
                userBox.Text = current;
                emailBox.Text = "";
            }
            isSplitIdentity = true;
            SyncIdentityModeUi();
            (VaultEntry.LooksLikeEmail(current) ? userBox : emailBox).Focus();
        };

        combineBtn.Click += (_, _) =>
        {
            string em = emailBox.Text.Trim();
            string un = userBox.Text.Trim();
            combinedIdBox.Text = !string.IsNullOrEmpty(un) ? un : em;
            isSplitIdentity = false;
            SyncIdentityModeUi();
            combinedIdBox.Focus();
        };

        form.Children.Add(combinedIdentityPanel);
        form.Children.Add(splitIdentityPanel);
        form.Children.Add(MakeEditLabel(Loc.T("Password")));

        var passRow = new DockPanel { Margin = new Thickness(0, 0, 0, 10) };
        var genBtn = new Button { Content = Loc.T("Generator") + "...", Style = (Style)FindResource("DarkButton"), Margin = new Thickness(8, 0, 0, 0) };
        genBtn.Click += (_, _) =>
        {
            var g = new GeneratorWindow(allowUse: true, initialMode: GeneratorMode.RandomPassword, initialWebsite: GetWebsiteHint()) { Owner = this };
            if (g.ShowDialog() == true && !string.IsNullOrEmpty(g.SelectedPassword))
            {
                passBox.Text = g.SelectedPassword;
            }
        };
        DockPanel.SetDock(genBtn, Dock.Right);
        passRow.Children.Add(genBtn);
        passRow.Children.Add(passBox);
        form.Children.Add(passRow);

        form.Children.Add(MakeEditLabel(Loc.T("PrimaryUrl")));
        form.Children.Add(urlBox);
        form.Children.Add(MakeEditLabel(Loc.T("TotpLabel")));
        form.Children.Add(otpBox);
        form.Children.Add(MakeEditLabel(Loc.T("TagsLabel")));
        form.Children.Add(tagsBox);
        form.Children.Add(MakeEditLabel(Loc.T("Notes")));
        form.Children.Add(notesBox);

        DetailPanel.Children.Add(MakeSectionCard(Loc.T("ItemDetails"), form));

        string? promotedEmailKey = existingEmailField?.Key;
        var editableCustom = entry.CustomFields
            .Where(f => !f.Key.Equals("NAX_SCHEMA_V1", StringComparison.Ordinal)
                     && !f.Key.Equals("NAX_ARCHIVED", StringComparison.Ordinal)
                     && !f.Key.StartsWith("KPEX_PASSKEY_", StringComparison.Ordinal)
                     && (promotedEmailKey is null || !f.Key.Equals(promotedEmailKey, StringComparison.Ordinal)))
            .Select(f => (KeyBox: new TextBox { Text = f.Key, Style = (Style)FindResource("DarkTextBox"), Width = 220 },
                          ValBox: new TextBox { Text = f.Value, Style = (Style)FindResource("DarkTextBox") },
                          ProtCheck: new CheckBox { Content = Loc.T("SecretCheck"), IsChecked = f.IsProtected, Foreground = (Brush)FindResource("TextMuted"), VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(8, 0, 0, 0) }))
            .ToList();

        var customPanel = new StackPanel();
        void AddCustomRow((TextBox KeyBox, TextBox ValBox, CheckBox ProtCheck) rowTuple)
        {
            var row = new DockPanel { Margin = new Thickness(0, 0, 0, 8) };
            DockPanel.SetDock(rowTuple.KeyBox, Dock.Left);
            rowTuple.KeyBox.Margin = new Thickness(0, 0, 8, 0);
            DockPanel.SetDock(rowTuple.ProtCheck, Dock.Right);
            row.Children.Add(rowTuple.KeyBox);
            row.Children.Add(rowTuple.ProtCheck);
            row.Children.Add(rowTuple.ValBox);
            customPanel.Children.Add(row);
        }
        foreach (var r in editableCustom) AddCustomRow(r);

        var addFieldBtn = new Button { Content = Loc.T("AddCustomField"), Style = (Style)FindResource("DarkButton"), HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(0, 4, 0, 0) };
        addFieldBtn.Click += (_, _) =>
        {
            var r = (new TextBox { Text = "New Field", Style = (Style)FindResource("DarkTextBox"), Width = 220 },
                     new TextBox { Text = "", Style = (Style)FindResource("DarkTextBox") },
                     new CheckBox { Content = Loc.T("SecretCheck"), Foreground = (Brush)FindResource("TextMuted"), VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(8, 0, 0, 0) });
            editableCustom.Add(r);
            AddCustomRow(r);
        };
        var customOuter = new StackPanel();
        customOuter.Children.Add(customPanel);
        customOuter.Children.Add(addFieldBtn);
        DetailPanel.Children.Add(MakeSectionCard(Loc.T("CustomFields"), customOuter));

        var stagedAttachments = new List<VaultAttachment>();
        var attOuter = new StackPanel();
        var attCountText = new TextBlock
        {
            Text = $"Existing: {entry.Attachments.Count}, Staged: 0",
            Foreground = (Brush)FindResource("TextMuted"),
            FontSize = 12,
            Margin = new Thickness(0, 0, 0, 8),
        };
        var attachBtn = new Button { Content = Loc.T("AttachFile"), Style = (Style)FindResource("DarkButton"), HorizontalAlignment = HorizontalAlignment.Left };
        attachBtn.Click += (_, _) =>
        {
            var dlg = new OpenFileDialog();
            if (dlg.ShowDialog(this) == true)
            {
                stagedAttachments.Add(new VaultAttachment { FileName = Path.GetFileName(dlg.FileName), Data = File.ReadAllBytes(dlg.FileName) });
                attCountText.Text = $"Existing: {entry.Attachments.Count}, Staged: {stagedAttachments.Count}";
                ShowToast(string.Format(Loc.T("ToastStagedFile"), Path.GetFileName(dlg.FileName)));
            }
        };
        attOuter.Children.Add(attCountText);
        attOuter.Children.Add(attachBtn);
        DetailPanel.Children.Add(MakeSectionCard(Loc.T("Attachments"), attOuter));

        saveBtn.Click += (_, _) =>
        {
            var seenKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var r in editableCustom)
            {
                string k = r.KeyBox.Text.Trim();
                if (string.IsNullOrEmpty(k)) continue;
                if (k is "Title" or "UserName" or "Password" or "URL" or "Notes" or "otp" or "NAX_SCHEMA_V1" or "NAX_ARCHIVED"
                    || k.StartsWith("KPEX_PASSKEY_", StringComparison.OrdinalIgnoreCase))
                {
                    DarkDialog.Show(this, string.Format(Loc.T("DlgReservedFieldMsg"), k), Loc.T("DlgReservedFieldTitle"), MessageBoxButton.OK, MessageBoxImage.Warning);
                    return;
                }
                if (!seenKeys.Add(k))
                {
                    DarkDialog.Show(this, string.Format(Loc.T("DlgDupFieldMsg"), k), Loc.T("DlgDupFieldTitle"), MessageBoxButton.OK, MessageBoxImage.Warning);
                    return;
                }
            }

            entry.Title = string.IsNullOrWhiteSpace(titleBox.Text) ? "Untitled" : titleBox.Text.Trim();
            string? emailToPersist = null;
            if (isSplitIdentity)
            {
                string em = emailBox.Text.Trim();
                string un = userBox.Text.Trim();
                if (!string.IsNullOrEmpty(em) && !string.IsNullOrEmpty(un) && !string.Equals(em, un, StringComparison.OrdinalIgnoreCase))
                {
                    entry.Username = un;
                    emailToPersist = em;
                }
                else
                {
                    entry.Username = !string.IsNullOrEmpty(un) ? un : em;
                }
            }
            else
            {
                entry.Username = combinedIdBox.Text.Trim();
            }
            entry.Password = passBox.Text;
            entry.Url = urlBox.Text.Trim();
            entry.Otp = otpBox.Text.Trim();
            entry.Notes = notesBox.Text;
            entry.Tags.Clear();
            foreach (var t in tagsBox.Text.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                entry.Tags.Add(t.TrimStart('#'));
            }

            string newVault = vaultCombo.SelectedItem?.ToString() ?? entry.VaultName;
            string newCat = (catCombo.SelectedItem as CategoryChoice)?.Canonical ?? entry.CategoryName;
            if (_db is not null && (!string.Equals(newVault, entry.VaultName, StringComparison.OrdinalIgnoreCase)
                || !string.Equals(newCat, entry.CategoryName, StringComparison.OrdinalIgnoreCase)))
            {
                var newGroup = _db.GetOrCreateGroupPath(newVault, newCat);
                entry.Group?.Entries.Remove(entry);
                entry.Group = newGroup;
                newGroup.Entries.Add(entry);
                var schema = entry.GetNaxSchema();
                if (schema is not null)
                {
                    schema.VaultName = newVault;
                    schema.CategoryName = newCat;
                    entry.SetCustomField("NAX_SCHEMA_V1", JsonSerializer.Serialize(schema), true);
                }
            }

            var preservedInternal = entry.CustomFields
                .Where(f => f.Key.Equals("NAX_SCHEMA_V1", StringComparison.Ordinal)
                         || f.Key.Equals("NAX_ARCHIVED", StringComparison.Ordinal)
                         || f.Key.StartsWith("KPEX_PASSKEY_", StringComparison.Ordinal))
                .ToList();
            entry.CustomFields.Clear();
            entry.CustomFields.AddRange(preservedInternal);
            foreach (var r in editableCustom)
            {
                string k = r.KeyBox.Text.Trim();
                if (!string.IsNullOrEmpty(k))
                {
                    entry.SetCustomField(k, r.ValBox.Text, r.ProtCheck.IsChecked == true);
                }
            }
            if (!string.IsNullOrEmpty(emailToPersist))
            {
                string emailKey = promotedEmailKey ?? "E-Mail";
                entry.SetCustomField(emailKey, emailToPersist, false);
            }

            foreach (var att in stagedAttachments)
            {
                string fname = att.FileName;
                if (entry.Attachments.Any(a => string.Equals(a.FileName, fname, StringComparison.OrdinalIgnoreCase)))
                {
                    string stem = Path.GetFileNameWithoutExtension(fname);
                    string ext = Path.GetExtension(fname);
                    int idx = 2;
                    while (entry.Attachments.Any(a => string.Equals(a.FileName, $"{stem}_{idx}{ext}", StringComparison.OrdinalIgnoreCase))) idx++;
                    fname = $"{stem}_{idx}{ext}";
                }
                entry.Attachments.Add(new VaultAttachment { FileName = fname, Data = att.Data });
            }

            entry.ModifiedUtc = DateTimeOffset.UtcNow;
            _isEditing = false;
            RebuildSidebar();
            RefreshEntryList(selectEntry: entry);
            RenderDetail();
            MarkChanged("Item updated.");
        };
    }

    private void DeleteEntry(VaultEntry entry)
    {
        if (DarkDialog.Show(this, string.Format(Loc.T("DlgDeleteItem"), entry.Title), Loc.T("DlgConfirmDeleteTitle"), MessageBoxButton.YesNo, MessageBoxImage.Warning, dangerPrimary: true) != MessageBoxResult.Yes)
        {
            return;
        }
        entry.Group?.Entries.Remove(entry);
        _selectedEntry = null;
        RebuildSidebar();
        RefreshEntryList();
        RenderDetail();
        MarkChanged("Item deleted.");
    }

    private void DeleteEntries(List<VaultEntry> entries)
    {
        if (DarkDialog.Show(this, string.Format(Loc.T("DlgDeleteItems"), entries.Count), Loc.T("DlgConfirmDeleteTitle"), MessageBoxButton.YesNo, MessageBoxImage.Warning, dangerPrimary: true) != MessageBoxResult.Yes)
        {
            return;
        }
        foreach (var entry in entries)
        {
            entry.Group?.Entries.Remove(entry);
        }
        _selectedEntry = null;
        RebuildSidebar();
        RefreshEntryList();
        RenderDetail();
        MarkChanged($"Deleted {entries.Count} items.");
    }

    private Border MakeSectionCard(string heading, UIElement content, Brush? accentBorder = null)
    {
        var stack = new StackPanel();
        stack.Children.Add(new TextBlock
        {
            Text = heading.ToUpperInvariant(),
            FontSize = 11,
            FontWeight = FontWeights.SemiBold,
            Foreground = accentBorder ?? (Brush)FindResource("TextMuted"),
            Margin = new Thickness(0, 0, 0, 10),
        });
        stack.Children.Add(content);

        return new Border
        {
            Background = (Brush)FindResource("BgSurface"),
            BorderBrush = accentBorder ?? (Brush)FindResource("BorderSubtle"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(10),
            Padding = new Thickness(16, 14, 16, 14),
            Margin = new Thickness(0, 0, 0, 14),
            Child = stack,
        };
    }

    private UIElement MakeFieldRow(string label, string value, bool isSecret, bool monospace = false)
    {
        var container = new StackPanel { Margin = new Thickness(0, 0, 0, 10) };
        container.Children.Add(new TextBlock
        {
            Text = label,
            FontSize = 11.5,
            Foreground = (Brush)FindResource("TextMuted"),
            Margin = new Thickness(0, 0, 0, 3),
        });

        var dock = new DockPanel();
        var copyBtn = new Button { Content = Loc.T("Copy"), Style = (Style)FindResource("DarkButton"), Padding = new Thickness(10, 4, 10, 4), Margin = new Thickness(8, 0, 0, 0) };
        copyBtn.Click += (_, _) =>
        {
            if (isSecret)
            {
                _clipboard.CopySecret(value);
                ShowToast(string.Format(Loc.T("ToastCopiedFieldSecret"), label, _clipboard.ClearAfterSeconds));
            }
            else
            {
                SafeSetClipboardText(value);
                ShowToast(string.Format(Loc.T("ToastCopiedField"), label));
            }
        };
        DockPanel.SetDock(copyBtn, Dock.Right);
        dock.Children.Add(copyBtn);

        bool revealed = !isSecret;
        var valBox = new TextBox
        {
            Text = revealed ? value : new string('\u2022', Math.Min(20, Math.Max(8, value.Length))),
            IsReadOnly = true,
            Background = Brushes.Transparent,
            BorderThickness = new Thickness(0),
            Foreground = (Brush)FindResource("TextPrimary"),
            FontFamily = monospace ? new FontFamily("Consolas") : FontFamily,
            FontSize = 13.5,
            TextWrapping = TextWrapping.Wrap,
            VerticalAlignment = VerticalAlignment.Center,
        };

        if (isSecret)
        {
            var revBtn = new Button { Content = Loc.T("Show"), Style = (Style)FindResource("DarkButton"), Padding = new Thickness(10, 4, 10, 4), Margin = new Thickness(8, 0, 0, 0) };
            revBtn.Click += (_, _) =>
            {
                revealed = !revealed;
                valBox.Text = revealed ? value : new string('\u2022', Math.Min(20, Math.Max(8, value.Length)));
                revBtn.Content = revealed ? Loc.T("Hide") : Loc.T("Show");
            };
            DockPanel.SetDock(revBtn, Dock.Right);
            dock.Children.Add(revBtn);
        }

        dock.Children.Add(valBox);
        container.Children.Add(dock);
        return container;
    }

    private UIElement MakeUrlRow(string label, string url)
    {
        var container = new StackPanel { Margin = new Thickness(0, 0, 0, 10) };
        container.Children.Add(new TextBlock { Text = label, FontSize = 11.5, Foreground = (Brush)FindResource("TextMuted"), Margin = new Thickness(0, 0, 0, 3) });

        var dock = new DockPanel();
        var openBtn = new Button { Content = Loc.T("Open"), Style = (Style)FindResource("DarkButton"), Padding = new Thickness(10, 4, 10, 4), Margin = new Thickness(8, 0, 0, 0) };
        openBtn.Click += (_, _) =>
        {
            string target = url.Contains("://") ? url.Trim() : "https://" + url.Trim();
            if (Uri.TryCreate(target, UriKind.Absolute, out var uri) &&
                (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps))
            {
                try { Process.Start(new ProcessStartInfo(uri.AbsoluteUri) { UseShellExecute = true }); } catch { }
            }
            else
            {
                ShowToast(Loc.T("ToastBlockedUrl"));
            }
        };
        var copyBtn = new Button { Content = Loc.T("Copy"), Style = (Style)FindResource("DarkButton"), Padding = new Thickness(10, 4, 10, 4), Margin = new Thickness(8, 0, 0, 0) };
        copyBtn.Click += (_, _) => { SafeSetClipboardText(url); ShowToast(Loc.T("ToastCopiedUrl")); };

        DockPanel.SetDock(openBtn, Dock.Right);
        DockPanel.SetDock(copyBtn, Dock.Right);
        dock.Children.Add(openBtn);
        dock.Children.Add(copyBtn);
        dock.Children.Add(new TextBox
        {
            Text = url,
            IsReadOnly = true,
            Background = Brushes.Transparent,
            BorderThickness = new Thickness(0),
            Foreground = (Brush)FindResource("AccentBrush"),
            FontSize = 13.5,
            VerticalAlignment = VerticalAlignment.Center,
        });
        container.Children.Add(dock);
        return container;
    }

    private UIElement MakeLiveTotpRow(string label, string otpUri)
    {
        var stack = new StackPanel { Margin = new Thickness(0, 0, 0, 8) };
        stack.Children.Add(new TextBlock { Text = label, FontSize = 11.5, Foreground = (Brush)FindResource("TextMuted"), Margin = new Thickness(0, 0, 0, 4) });

        var dock = new DockPanel();
        var codeText = new TextBlock
        {
            Text = "--- ---",
            FontFamily = new FontFamily("Consolas"),
            FontSize = 24,
            FontWeight = FontWeights.Bold,
            Foreground = (Brush)FindResource("TextPrimary"),
            VerticalAlignment = VerticalAlignment.Center,
        };
        var secText = new TextBlock
        {
            Text = "30s",
            FontSize = 12,
            Foreground = (Brush)FindResource("TextMuted"),
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(12, 0, 12, 0),
        };
        var copyBtn = new Button { Content = Loc.T("CopyCode"), Style = (Style)FindResource("PrimaryButton"), Padding = new Thickness(12, 5, 12, 5) };
        copyBtn.Click += (_, _) =>
        {
            var res = TotpGenerator.Compute(otpUri);
            if (res is not null)
            {
                _clipboard.CopySecret(res.Value.Code);
                ShowToast(string.Format(Loc.T("ToastCopiedTotp"), _clipboard.ClearAfterSeconds));
            }
        };

        DockPanel.SetDock(copyBtn, Dock.Right);
        DockPanel.SetDock(secText, Dock.Right);
        dock.Children.Add(copyBtn);
        dock.Children.Add(secText);
        dock.Children.Add(codeText);
        stack.Children.Add(dock);

        var bar = new ProgressBar
        {
            Height = 4,
            Minimum = 0,
            Maximum = 30,
            Value = 30,
            Margin = new Thickness(0, 8, 0, 0),
            Background = (Brush)FindResource("BgCard"),
            Foreground = (Brush)FindResource("AccentBrush"),
            BorderThickness = new Thickness(0),
        };
        stack.Children.Add(bar);

        _liveTotps.Add((otpUri, codeText, bar, secText));
        return stack;
    }

    private void RefreshLiveTotps()
    {
        foreach (var (uri, codeText, bar, secText) in _liveTotps)
        {
            var res = TotpGenerator.Compute(uri);
            if (res is null)
            {
                codeText.Text = "Invalid TOTP";
                secText.Text = "";
                continue;
            }
            string raw = res.Value.Code;
            codeText.Text = raw.Length == 6 ? $"{raw[..3]} {raw[3..]}" : raw;
            bar.Maximum = res.Value.Period;
            bar.Value = res.Value.SecondsRemaining;
            bar.Foreground = res.Value.SecondsRemaining <= 5 ? (Brush)FindResource("WarningBrush") : (Brush)FindResource("AccentBrush");
            secText.Text = $"{res.Value.SecondsRemaining}s";
        }
    }

    private TextBlock MakeEditLabel(string text) => new()
    {
        Text = text,
        FontSize = 11.5,
        Foreground = (Brush)FindResource("TextMuted"),
        Margin = new Thickness(0, 0, 0, 4),
    };

    private static string FormatSize(int bytes)
    {
        if (bytes < 1024) return $"{bytes} B";
        if (bytes < 1024 * 1024) return $"{bytes / 1024.0:F1} KB";
        return $"{bytes / (1024.0 * 1024.0):F2} MB";
    }

    private void OnWindowKeyDown(object sender, KeyEventArgs e)
    {
        if (_db is null) return;
        if (Keyboard.Modifiers == ModifierKeys.Control)
        {
            if (e.Key == Key.F)
            {
                SearchBox.Focus();
                SearchBox.SelectAll();
                e.Handled = true;
            }
            else if (e.Key == Key.S)
            {
                _ = SaveVaultSync();
                e.Handled = true;
            }
            else if (e.Key == Key.L)
            {
                OnLockVault(sender, e);
                e.Handled = true;
            }
            else if (e.Key == Key.A && Keyboard.FocusedElement is not TextBox && Keyboard.FocusedElement is not PasswordBox)
            {
                EntryListBox.SelectAll();
                e.Handled = true;
            }
        }
    }

    private void RestoreFromTray()
    {
        Show();
        if (WindowState == WindowState.Minimized)
        {
            WindowState = WindowState.Normal;
        }
        Activate();
    }

    private void OnWindowClosing(object? sender, System.ComponentModel.CancelEventArgs e)
    {
        if (_prefs.MinimizeToTray && !_isExiting)
        {
            e.Cancel = true;
            Hide();
            return;
        }

        if (_isDirty)
        {
            var res = DarkDialog.Show(this, Loc.T("DlgUnsavedClose"), "Nax-Vault", MessageBoxButton.YesNoCancel, MessageBoxImage.Warning);
            if (res == MessageBoxResult.Cancel)
            {
                _isExiting = false;
                e.Cancel = true;
                return;
            }
            if (res == MessageBoxResult.Yes && !SaveVaultSync())
            {
                _isExiting = false;
                e.Cancel = true;
                return;
            }
        }
        // Drain any in-flight background save before exiting
        _saveLock.Wait();
        _saveLock.Release();
        _clipboard.ClearNow();
        _trayIcon.Dispose();
    }
}
