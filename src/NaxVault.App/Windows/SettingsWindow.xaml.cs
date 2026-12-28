using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using NaxVault.App.Security;
using NaxVault.App.Services;
using NaxVault.Core.Models;
using NaxVault.Core.Security;

namespace NaxVault.App.Windows;

public partial class SettingsWindow : Window
{
    private readonly AppPreferences _prefs;
    private readonly VaultDatabase? _db;
    private readonly string? _currentVaultPath;
    private readonly string? _currentMasterPassword;
    private UpdateCheckResult? _latestUpdate;
    public string? RequestedVaultAction { get; private set; } // "open", "import", "export"

    public SettingsWindow(AppPreferences prefs, VaultDatabase? db, string? currentMasterPassword)
    {
        InitializeComponent();
        App.EnableDarkTitleBar(this);
        _prefs = prefs;
        _db = db;
        _currentVaultPath = db?.FilePath;
        _currentMasterPassword = currentMasterPassword;

        Title = Loc.T("SettingsTitle");
        TitleText.Text = Loc.T("SettingsTitle");
        LangLabel.Text = Loc.T("LanguageLabel");
        ClipLabel.Text = Loc.T("ClipboardLabel");
        MinimizeToTrayText.Text = Loc.T("TrayMinimizeSetting");
        MinimizeToTrayCheck.IsChecked = prefs.MinimizeToTray;
        VaultMgmtHeader.Text = Loc.T("VaultMgmtSection");
        OpenVaultBtn.Content = Loc.T("OpenVaultShort");
        ImportVaultBtn.Content = Loc.T("ImportVaultBtn");
        ExportVaultBtn.Content = Loc.T("ExportVaultBtn");
        HelloHeader.Text = Loc.T("HelloSection");
        SecKeyHeader.Text = Loc.T("SecKeySection");
        SecKeyReqHelloCheck.Content = Loc.T("SecKeyReqHello");
        SecKeyReqMasterCheck.Content = Loc.T("SecKeyReqMaster");
        SecKeyEnrollBtn.Content = Loc.T("SecKeyEnroll");
        SecKeyRemoveBtn.Content = Loc.T("SecKeyRemove");
        CloudBackupHeader.Text = Loc.T("CloudBackupSection");
        CloudBrowseBtn.Content = Loc.T("Browse");
        CloudAutoBackupText.Text = Loc.T("CloudBackupAuto");
        CloudBackupNowBtn.Content = Loc.T("CloudBackupNow");
        WinPasskeyHeader.Text = Loc.T("WinPasskeySection");
        WinPasskeyRegisterBtn.Content = Loc.T("WinPasskeyRegister");
        WinPasskeySyncBtn.Content = Loc.T("WinPasskeySync");
        WinPasskeyOpenSettingsBtn.Content = Loc.T("WinPasskeyOpenSettings");
        WinPasskeyUnregisterBtn.Content = Loc.T("WinPasskeyUnregister");
        SshAgentHeader.Text = Loc.T("SshAgentSection");
        SshAgentAutoLoadText.Text = Loc.T("SshAgentAutoLoad");
        SshEnableAgentBtn.Content = Loc.T("SshEnableAgent");
        SshLoadAllBtn.Content = Loc.T("SshAgentLoadAll");
        SshClearAgentBtn.Content = Loc.T("SshAgentClear");
        UpdatesHeader.Text = Loc.T("UpdatesSection");
        CheckUpdateBtn.Content = Loc.T("CheckUpdates");
        InstallUpdateBtn.Content = Loc.T("DownloadInstall");
        CancelBtn.Content = Loc.T("Cancel");
        SaveBtn.Content = Loc.T("SaveSettings");
        VersionText.Text = $"v{UpdateService.CurrentVersion}";

        LangCombo.SelectedIndex = string.Equals(prefs.Language, "de", StringComparison.OrdinalIgnoreCase) ? 1 : 0;

        int clipIdx = prefs.ClipboardClearSeconds switch { 15 => 0, 45 => 2, 60 => 3, _ => 1 };
        ClipCombo.SelectedIndex = clipIdx;

        RefreshHelloButton();
        RefreshSecurityKeyUi();
        InitializeCloudBackupUi();
        RefreshWindowsPasskeyUi();
        RefreshSshAgentUi();
    }

    private void RefreshSshAgentUi()
    {
        SshAgentAutoLoadCheck.IsChecked = _prefs.SshAgentAutoLoadOnUnlock;
        var (running, status) = SshKeyService.GetWindowsSshAgentStatus();
        if (running)
        {
            int count = SshKeyService.ListLoadedAgentFingerprints().Count;
            SshAgentStatusText.Text = string.Format(Loc.T("SshAgentStatusRunning"), count);
            SshEnableAgentBtn.Visibility = Visibility.Collapsed;
            SshLoadAllBtn.Visibility = Visibility.Visible;
            SshLoadAllBtn.IsEnabled = _db is not null;
            SshClearAgentBtn.Visibility = Visibility.Visible;
        }
        else
        {
            SshAgentStatusText.Text = string.Format(Loc.T("SshAgentStatusStopped"), status);
            SshEnableAgentBtn.Visibility = Visibility.Visible;
            SshLoadAllBtn.Visibility = Visibility.Collapsed;
            SshClearAgentBtn.Visibility = Visibility.Collapsed;
        }
    }

    private void OnSshEnableAgent(object sender, RoutedEventArgs e)
    {
        try
        {
            var proc = Process.Start(new ProcessStartInfo(
                "powershell.exe",
                "-NoProfile -Command \"Set-Service ssh-agent -StartupType Automatic; Start-Service ssh-agent\"")
            {
                UseShellExecute = true,
                Verb = "runas",
            });
            proc?.WaitForExit(10000);
            RefreshSshAgentUi();
        }
        catch (Exception ex)
        {
            UpdateStatusText.Text = string.Format(Loc.T("SshAgentLoadFailed"), ex.Message);
        }
    }

    private async void OnSshLoadAll(object sender, RoutedEventArgs e)
    {
        if (_db is null) return;
        SshLoadAllBtn.IsEnabled = false;
        try
        {
            var keys = _db.AllEntries()
                .Where(en => !en.IsArchived)
                .Select(en => en.GetSshKey())
                .Where(k => k is not null)
                .Select(k => k!.PrivateKey)
                .ToList();

            int loaded = 0;
            string lastErr = "";
            await Task.Run(() =>
            {
                foreach (string priv in keys)
                {
                    var (ok, msg) = SshKeyService.LoadKeyIntoWindowsAgent(priv);
                    if (ok) loaded++;
                    else lastErr = msg;
                }
            });

            UpdateStatusText.Text = loaded > 0
                ? string.Format(Loc.T("SshAgentLoadedMulti"), loaded)
                : string.Format(Loc.T("SshAgentLoadFailed"), string.IsNullOrEmpty(lastErr) ? "0 SSH keys found" : lastErr);
            RefreshSshAgentUi();
        }
        finally
        {
            SshLoadAllBtn.IsEnabled = true;
        }
    }

    private async void OnSshClearAgent(object sender, RoutedEventArgs e)
    {
        SshClearAgentBtn.IsEnabled = false;
        try
        {
            var (ok, msg) = await Task.Run(SshKeyService.ClearWindowsAgent);
            UpdateStatusText.Text = ok ? Loc.T("SshAgentCleared") : string.Format(Loc.T("SshAgentLoadFailed"), msg);
            RefreshSshAgentUi();
        }
        finally
        {
            SshClearAgentBtn.IsEnabled = true;
        }
    }

    private void InitializeCloudBackupUi()
    {
        var providers = CloudBackupService.DetectCloudProviders();
        CloudProviderCombo.Items.Clear();
        if (providers.Count == 0)
        {
            CloudProviderCombo.Items.Add(Loc.T("CloudBackupNoneDetected"));
            CloudProviderCombo.SelectedIndex = 0;
            CloudProviderCombo.IsEnabled = false;
        }
        else
        {
            foreach (var p in providers)
            {
                CloudProviderCombo.Items.Add(p);
            }
            int matchIdx = -1;
            if (!string.IsNullOrWhiteSpace(_prefs.CloudBackupFolder))
            {
                matchIdx = providers.FindIndex(p => string.Equals(p.BackupFolder, _prefs.CloudBackupFolder, StringComparison.OrdinalIgnoreCase));
            }
            CloudProviderCombo.SelectedIndex = matchIdx >= 0 ? matchIdx : 0;
        }

        CloudFolderBox.Text = !string.IsNullOrWhiteSpace(_prefs.CloudBackupFolder)
            ? _prefs.CloudBackupFolder
            : (providers.Count > 0 ? providers[0].BackupFolder : "");
        CloudAutoBackupCheck.IsChecked = _prefs.CloudAutoBackupOnSave;
        CloudBackupNowBtn.IsEnabled = _db is not null && !string.IsNullOrEmpty(_currentMasterPassword);
    }

    private void OnCloudProviderChanged(object sender, SelectionChangedEventArgs e)
    {
        if (CloudProviderCombo.SelectedItem is CloudProviderOption opt && CloudFolderBox is not null)
        {
            CloudFolderBox.Text = opt.BackupFolder;
        }
    }

    private void OnCloudBrowse(object sender, RoutedEventArgs e)
    {
        var dlg = new Microsoft.Win32.OpenFolderDialog
        {
            Title = Loc.T("CloudBackupSection"),
        };
        if (!string.IsNullOrWhiteSpace(CloudFolderBox.Text) && Directory.Exists(CloudFolderBox.Text))
        {
            dlg.InitialDirectory = CloudFolderBox.Text;
        }
        if (dlg.ShowDialog(this) == true && !string.IsNullOrWhiteSpace(dlg.FolderName))
        {
            CloudFolderBox.Text = dlg.FolderName;
        }
    }

    private async void OnCloudBackupNow(object sender, RoutedEventArgs e)
    {
        if (_db is null || string.IsNullOrEmpty(_currentMasterPassword)) return;
        string folder = CloudFolderBox.Text.Trim();
        if (string.IsNullOrEmpty(folder))
        {
            UpdateStatusText.Text = Loc.T("CloudBackupNoFolder");
            return;
        }

        CloudBackupNowBtn.IsEnabled = false;
        try
        {
            var dbSnap = _db.CreateSnapshot();
            string pwSnap = _currentMasterPassword;
            var (_, _, msg) = await Task.Run(() => CloudBackupService.PerformEncryptedBackup(dbSnap, pwSnap, folder));
            UpdateStatusText.Text = msg;
        }
        finally
        {
            CloudBackupNowBtn.IsEnabled = true;
        }
    }

    private void RefreshWindowsPasskeyUi()
    {
        var st = WindowsPasskeyProvider.GetStatus();
        switch (st)
        {
            case WindowsPasskeyProviderStatus.RegisteredEnabled:
                WinPasskeyStatusText.Text = Loc.T("WinPasskeyStatusEnabled");
                WinPasskeyRegisterBtn.Visibility = Visibility.Collapsed;
                WinPasskeySyncBtn.Visibility = Visibility.Visible;
                WinPasskeySyncBtn.IsEnabled = _db is not null;
                WinPasskeyUnregisterBtn.Visibility = Visibility.Visible;
                break;
            case WindowsPasskeyProviderStatus.RegisteredDisabled:
                WinPasskeyStatusText.Text = Loc.T("WinPasskeyStatusDisabled");
                WinPasskeyRegisterBtn.Visibility = Visibility.Collapsed;
                WinPasskeySyncBtn.Visibility = Visibility.Visible;
                WinPasskeySyncBtn.IsEnabled = _db is not null;
                WinPasskeyUnregisterBtn.Visibility = Visibility.Visible;
                break;
            case WindowsPasskeyProviderStatus.NotRegistered:
                WinPasskeyStatusText.Text = Loc.T("WinPasskeyStatusReady");
                WinPasskeyRegisterBtn.Visibility = Visibility.Visible;
                WinPasskeySyncBtn.Visibility = Visibility.Collapsed;
                WinPasskeyUnregisterBtn.Visibility = Visibility.Collapsed;
                break;
            case WindowsPasskeyProviderStatus.NoPackageIdentity:
                WinPasskeyStatusText.Text = Loc.T("WinPasskeyStatusNoId");
                WinPasskeyRegisterBtn.Visibility = Visibility.Visible;
                WinPasskeySyncBtn.Visibility = Visibility.Collapsed;
                WinPasskeyUnregisterBtn.Visibility = Visibility.Collapsed;
                break;
            default:
                WinPasskeyStatusText.Text = Loc.T("WinPasskeyStatusUnsupported");
                WinPasskeyRegisterBtn.IsEnabled = false;
                WinPasskeySyncBtn.Visibility = Visibility.Collapsed;
                WinPasskeyUnregisterBtn.Visibility = Visibility.Collapsed;
                break;
        }
    }

    private void OnWinPasskeyRegister(object sender, RoutedEventArgs e)
    {
        if (!WindowsPasskeyProvider.HasPackageIdentity())
        {
            string scriptPath = Path.Combine(AppContext.BaseDirectory, "Register-WindowsPasskeyProvider.ps1");
            if (File.Exists(scriptPath))
            {
                try
                {
                    Process.Start(new ProcessStartInfo("powershell.exe", $"-ExecutionPolicy Bypass -File \"{scriptPath}\" -InstallDir \"{AppContext.BaseDirectory.TrimEnd('\\')}\"")
                    {
                        UseShellExecute = true,
                        Verb = "runas",
                    });
                    UpdateStatusText.Text = "Launched Sparse MSIX identity setup. Restart Nax-Vault after it completes.";
                }
                catch (Exception ex)
                {
                    UpdateStatusText.Text = $"Could not launch setup script: {ex.Message}";
                }
            }
            else
            {
                UpdateStatusText.Text = "Register-WindowsPasskeyProvider.ps1 not found in installation folder.";
            }
            return;
        }

        var (ok, msg) = WindowsPasskeyProvider.RegisterAuthenticator();
        if (ok && _db is not null)
        {
            var (_, count, syncMsg) = WindowsPasskeyProvider.SyncPasskeyMetadata(_db);
            UpdateStatusText.Text = $"{msg} {syncMsg}";
        }
        else
        {
            UpdateStatusText.Text = msg;
        }
        RefreshWindowsPasskeyUi();
    }

    private void OnWinPasskeySync(object sender, RoutedEventArgs e)
    {
        if (_db is null) return;
        var (_, _, msg) = WindowsPasskeyProvider.SyncPasskeyMetadata(_db);
        UpdateStatusText.Text = msg;
        RefreshWindowsPasskeyUi();
    }

    private void OnWinPasskeyOpenSettings(object sender, RoutedEventArgs e)
    {
        try
        {
            Process.Start(new ProcessStartInfo("ms-settings:savedpasskeys") { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            UpdateStatusText.Text = $"Could not open Windows Settings: {ex.Message}";
        }
    }

    private void OnWinPasskeyUnregister(object sender, RoutedEventArgs e)
    {
        var (_, msg) = WindowsPasskeyProvider.UnregisterAuthenticator();
        UpdateStatusText.Text = msg;
        RefreshWindowsPasskeyUi();
    }

    private void RefreshHelloButton()
    {
        if (string.IsNullOrWhiteSpace(_currentVaultPath))
        {
            DisableHelloBtn.IsEnabled = false;
            DisableHelloBtn.Content = Loc.T("EnableHelloVault");
            return;
        }
        bool enabled = WindowsHelloUnlock.HasQuickUnlock(_currentVaultPath);
        DisableHelloBtn.IsEnabled = enabled || !string.IsNullOrEmpty(_currentMasterPassword);
        DisableHelloBtn.Content = enabled ? Loc.T("DisableHello") : Loc.T("EnableHelloVault");
    }

    private void RefreshSecurityKeyUi()
    {
        var rec = SecurityKeyUnlock.GetRecord(_currentVaultPath);
        bool hasVault = !string.IsNullOrWhiteSpace(_currentVaultPath) && !string.IsNullOrEmpty(_currentMasterPassword);
        SecKeyEnrollBtn.IsEnabled = hasVault;
        if (rec is not null)
        {
            SecKeyReqHelloCheck.IsChecked = rec.RequireWindowsHello;
            SecKeyReqMasterCheck.IsChecked = rec.RequireWithMasterPassword;
            SecKeyRemoveBtn.Visibility = Visibility.Visible;
        }
        else
        {
            SecKeyRemoveBtn.Visibility = Visibility.Collapsed;
        }
    }

    private void OnOpenVaultAction(object sender, RoutedEventArgs e)
    {
        RequestedVaultAction = "open";
        DialogResult = true;
        Close();
    }

    private void OnImportVaultAction(object sender, RoutedEventArgs e)
    {
        RequestedVaultAction = "import";
        DialogResult = true;
        Close();
    }

    private void OnExportVaultAction(object sender, RoutedEventArgs e)
    {
        RequestedVaultAction = "export";
        DialogResult = true;
        Close();
    }

    private void OnDisableHello(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(_currentVaultPath)) return;
        if (WindowsHelloUnlock.HasQuickUnlock(_currentVaultPath))
        {
            WindowsHelloUnlock.RemoveQuickUnlock(_currentVaultPath);
            UpdateStatusText.Text = Loc.T("HelloDisabledMsg");
        }
        else if (!string.IsNullOrEmpty(_currentMasterPassword))
        {
            WindowsHelloUnlock.SaveQuickUnlock(_currentVaultPath, _currentMasterPassword);
            UpdateStatusText.Text = Loc.T("HelloEnabledMsg");
        }
        RefreshHelloButton();
    }

    private void OnSecKeyPolicyChanged(object sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrWhiteSpace(_currentVaultPath) && SecurityKeyUnlock.HasSecurityKey(_currentVaultPath))
        {
            SecurityKeyUnlock.UpdatePolicy(
                _currentVaultPath,
                SecKeyReqMasterCheck.IsChecked == true,
                SecKeyReqHelloCheck.IsChecked == true);
        }
    }

    private async void OnEnrollSecurityKey(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(_currentVaultPath) || string.IsNullOrEmpty(_currentMasterPassword)) return;
        SecKeyEnrollBtn.IsEnabled = false;
        UpdateStatusText.Text = Loc.T("SecKeyTouchEnroll");
        try
        {
            IntPtr hwnd = new WindowInteropHelper(this).Handle;
            string mode = await SecurityKeyUnlock.EnrollAsync(
                hwnd,
                _currentVaultPath,
                _currentMasterPassword,
                SecKeyReqMasterCheck.IsChecked == true,
                SecKeyReqHelloCheck.IsChecked == true);
            UpdateStatusText.Text = string.Format(Loc.T("SecKeyEnrolled"), mode);
            RefreshSecurityKeyUi();
        }
        catch (Exception ex)
        {
            UpdateStatusText.Text = string.Format(Loc.T("SecKeyEnrollFailed"), ex.Message);
            SecKeyEnrollBtn.IsEnabled = true;
        }
    }

    private void OnRemoveSecurityKey(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(_currentVaultPath)) return;
        SecurityKeyUnlock.RemoveSecurityKey(_currentVaultPath);
        UpdateStatusText.Text = Loc.T("SecKeyRemoved");
        RefreshSecurityKeyUi();
    }

    private async void OnCheckUpdates(object sender, RoutedEventArgs e)
    {
        CheckUpdateBtn.IsEnabled = false;
        InstallUpdateBtn.Visibility = Visibility.Collapsed;
        UpdateStatusText.Text = Loc.T("CheckingUpdates");
        try
        {
            _latestUpdate = await UpdateService.CheckForUpdatesAsync(_prefs.UpdateRepo);
            UpdateStatusText.Text = _latestUpdate.Message;
            if (_latestUpdate.UpdateAvailable && !string.IsNullOrWhiteSpace(_latestUpdate.InstallerUrl))
            {
                InstallUpdateBtn.Visibility = Visibility.Visible;
            }
        }
        finally
        {
            CheckUpdateBtn.IsEnabled = true;
        }
    }

    private async void OnInstallUpdate(object sender, RoutedEventArgs e)
    {
        if (_latestUpdate?.InstallerUrl is null) return;
        InstallUpdateBtn.IsEnabled = false;
        UpdateStatusText.Text = Loc.T("UpdateDownloading");
        try
        {
            string exePath = await UpdateService.DownloadAndVerifyInstallerAsync(_latestUpdate.InstallerUrl, _latestUpdate.Sha256Url);
            UpdateStatusText.Text = Loc.T("UpdateLaunching");
            UpdateService.LaunchInstaller(exePath);
            Application.Current.Shutdown();
        }
        catch (Exception ex)
        {
            UpdateStatusText.Text = string.Format(Loc.T("UpdateFailed"), ex.Message);
            InstallUpdateBtn.IsEnabled = true;
        }
    }

    private void OnSave(object sender, RoutedEventArgs e)
    {
        if (LangCombo.SelectedItem is ComboBoxItem lbi && lbi.Tag is string lang)
        {
            _prefs.Language = lang;
        }
        _prefs.AutoSave = true;
        if (ClipCombo.SelectedItem is ComboBoxItem cbi && int.TryParse(cbi.Tag?.ToString(), out int secs))
        {
            _prefs.ClipboardClearSeconds = secs;
        }
        _prefs.CloudBackupFolder = CloudFolderBox.Text.Trim();
        _prefs.CloudAutoBackupOnSave = CloudAutoBackupCheck.IsChecked == true;
        _prefs.SshAgentAutoLoadOnUnlock = SshAgentAutoLoadCheck.IsChecked == true;
        _prefs.SshAgentClearOnLock = SshAgentAutoLoadCheck.IsChecked == true;
        _prefs.MinimizeToTray = MinimizeToTrayCheck.IsChecked == true;
        PreferencesStore.Save(_prefs);
        DialogResult = true;
        Close();
    }
}
