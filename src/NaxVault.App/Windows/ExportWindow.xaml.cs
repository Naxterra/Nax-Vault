using System.Windows;
using Microsoft.Win32;
using NaxVault.App.Services;
using NaxVault.Core.Import;
using NaxVault.Core.Models;

namespace NaxVault.App.Windows;

public partial class ExportWindow : Window
{
    private readonly VaultDatabase _db;
    private readonly string _masterPassword;

    public ExportWindow(VaultDatabase db, string masterPassword)
    {
        InitializeComponent();
        App.EnableDarkTitleBar(this);
        _db = db;
        _masterPassword = masterPassword;

        Title = Loc.T("ExportTitle");
        TitleText.Text = Loc.T("ExportTitle");
        KdbxHeaderText.Text = Loc.T("ExportKdbxHeader");
        KdbxDescText.Text = Loc.T("ExportKdbxDesc");
        ExportKdbxBtn.Content = Loc.T("ExportKdbx");
        BwJsonHeaderText.Text = Loc.T("ExportBwJsonHeader");
        BwJsonDescText.Text = Loc.T("ExportBwJsonDesc");
        ExportBwJsonBtn.Content = Loc.T("ExportBwJson");
        JsonHeaderText.Text = Loc.T("ExportJsonHeader");
        JsonDescText.Text = Loc.T("ExportJsonDesc");
        ExportJsonBtn.Content = Loc.T("ExportJson");
    }

    private void OnExportKdbx(object sender, RoutedEventArgs e)
    {
        var dlg = new SaveFileDialog
        {
            Filter = "KeePass KDBX 4 (*.kdbx)|*.kdbx",
            FileName = $"NaxVault-Backup-{DateTime.Now:yyyyMMdd-HHmm}.kdbx",
        };
        if (dlg.ShowDialog(this) != true) return;
        try
        {
            VaultExporter.ExportEncryptedKdbx(_db, dlg.FileName, _masterPassword);
            StatusText.Text = $"OK: {dlg.FileName}";
        }
        catch (Exception ex)
        {
            DarkDialog.Show(this, string.Format(Loc.T("DlgExportFailed"), ex.Message), "Nax-Vault", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void OnExportBwJson(object sender, RoutedEventArgs e)
    {
        if (DarkDialog.Show(this, Loc.T("ExportJsonWarnMsg"), Loc.T("ExportJsonWarnTitle"), MessageBoxButton.YesNo, MessageBoxImage.Warning, dangerPrimary: true) != MessageBoxResult.Yes)
        {
            return;
        }
        var dlg = new SaveFileDialog
        {
            Filter = "Bitwarden JSON (*.json)|*.json",
            FileName = $"NaxVault-Bitwarden-{DateTime.Now:yyyyMMdd-HHmm}.json",
        };
        if (dlg.ShowDialog(this) != true) return;
        try
        {
            VaultExporter.ExportBitwardenJson(_db, dlg.FileName);
            StatusText.Text = $"OK: {dlg.FileName}";
        }
        catch (Exception ex)
        {
            DarkDialog.Show(this, string.Format(Loc.T("DlgExportFailed"), ex.Message), "Nax-Vault", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void OnExportJson(object sender, RoutedEventArgs e)
    {
        if (DarkDialog.Show(this, Loc.T("ExportJsonWarnMsg"), Loc.T("ExportJsonWarnTitle"), MessageBoxButton.YesNo, MessageBoxImage.Warning, dangerPrimary: true) != MessageBoxResult.Yes)
        {
            return;
        }
        var dlg = new SaveFileDialog
        {
            Filter = "JSON File (*.json)|*.json",
            FileName = $"NaxVault-Export-{DateTime.Now:yyyyMMdd-HHmm}.json",
        };
        if (dlg.ShowDialog(this) != true) return;
        try
        {
            VaultExporter.ExportUnencryptedJson(_db, dlg.FileName);
            StatusText.Text = $"OK: {dlg.FileName}";
        }
        catch (Exception ex)
        {
            DarkDialog.Show(this, string.Format(Loc.T("DlgExportFailed"), ex.Message), "Nax-Vault", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }
}
