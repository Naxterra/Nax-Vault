using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using NaxVault.App.Security;
using NaxVault.App.Services;

namespace NaxVault.App.Windows;

public partial class SettingsWindow : Window
{
    private readonly AppPreferences _prefs;
    private readonly string? _currentVaultPath;
    private readonly string? _currentMasterPassword;
    private UpdateCheckResult? _latestUpdate;
    public string? RequestedVaultAction { get; private set; } // "open", "import", "export"

    public SettingsWindow(AppPreferences prefs, string? currentVaultPath, string? currentMasterPassword)
    {
        InitializeComponent();
        App.EnableDarkTitleBar(this);
        _prefs = prefs;
        _currentVaultPath = currentVaultPath;
        _currentMasterPassword = currentMasterPassword;

        Title = Loc.T("SettingsTitle");
        TitleText.Text = Loc.T("SettingsTitle");
        LangLabel.Text = Loc.T("LanguageLabel");
        ClipLabel.Text = Loc.T("ClipboardLabel");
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
            UpdateStatusText.Text = "Windows Hello quick unlock disabled for this vault.";
        }
        else if (!string.IsNullOrEmpty(_currentMasterPassword))
        {
            WindowsHelloUnlock.SaveQuickUnlock(_currentVaultPath, _currentMasterPassword);
            UpdateStatusText.Text = "Windows Hello quick unlock enabled for this vault.";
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
        UpdateStatusText.Text = "Insert and touch your FIDO2 security key (2 touches: register + derive key)...";
        try
        {
            IntPtr hwnd = new WindowInteropHelper(this).Handle;
            string mode = await SecurityKeyUnlock.EnrollAsync(
                hwnd,
                _currentVaultPath,
                _currentMasterPassword,
                SecKeyReqMasterCheck.IsChecked == true,
                SecKeyReqHelloCheck.IsChecked == true);
            UpdateStatusText.Text = $"FIDO2 security key enrolled ({mode}).";
            RefreshSecurityKeyUi();
        }
        catch (Exception ex)
        {
            UpdateStatusText.Text = $"Security key enrollment failed: {ex.Message}";
            SecKeyEnrollBtn.IsEnabled = true;
        }
    }

    private void OnRemoveSecurityKey(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(_currentVaultPath)) return;
        SecurityKeyUnlock.RemoveSecurityKey(_currentVaultPath);
        UpdateStatusText.Text = "FIDO2 security key removed for this vault.";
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
        UpdateStatusText.Text = "Downloading and verifying installer...";
        try
        {
            string exePath = await UpdateService.DownloadAndVerifyInstallerAsync(_latestUpdate.InstallerUrl, _latestUpdate.Sha256Url);
            UpdateStatusText.Text = "Launching installer...";
            UpdateService.LaunchInstaller(exePath);
            Application.Current.Shutdown();
        }
        catch (Exception ex)
        {
            UpdateStatusText.Text = $"Update failed: {ex.Message}";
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
        PreferencesStore.Save(_prefs);
        DialogResult = true;
        Close();
    }
}
