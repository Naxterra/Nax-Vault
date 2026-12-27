using System.IO;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using NaxVault.App.Services;
using NaxVault.Core.Crypto;
using NaxVault.Core.Import;
using NaxVault.Core.Models;

namespace NaxVault.App.Windows;

public partial class ImportWindow : Window
{
    private readonly bool _initialized;
    private readonly VaultDatabase? _activeVault;

    public bool MergedIntoActiveVault { get; private set; }
    public string? CreatedVaultPath { get; private set; }
    public string? CreatedMasterPassword { get; private set; }
    public ImportReport? Report { get; private set; }

    public ImportWindow(VaultDatabase? activeVault)
    {
        _activeVault = activeVault;
        InitializeComponent();
        _initialized = true;
        App.EnableDarkTitleBar(this);

        Title = Loc.T("ImportTitle");
        TitleText.Text = Loc.T("ImportTitle");
        DescText.Text = Loc.T("ImportDesc");
        SourceLabel.Text = Loc.T("ImportSourceLabel");
        Src1PuxItem.Content = Loc.T("ImportSrc1Pux");
        SrcBwItem.Content = Loc.T("ImportSrcBitwarden");
        SrcNaxItem.Content = Loc.T("ImportSrcNaxJson");
        DestMergeRadio.Content = Loc.T("ImportDestMerge");
        DestNewRadio.Content = Loc.T("ImportDestNew");
        PuxLabel.Text = Loc.T("ImportPuxLabel");
        OutLabel.Text = Loc.T("ImportOutLabel");
        Pw1Label.Text = Loc.T("ImportPw1Label");
        Pw2Label.Text = Loc.T("ImportPw2Label");
        BrowsePuxBtn.Content = Loc.T("Browse");
        BrowseBwBtn.Content = Loc.T("Browse");
        BrowseOutBtn.Content = Loc.T("Browse");
        CancelBtn.Content = Loc.T("Cancel");
        ImportBtn.Content = Loc.T("ImportSubmit");

        if (_activeVault is null)
        {
            DestMergeRadio.IsEnabled = false;
            DestNewRadio.IsChecked = true;
        }
        UpdateVisibility();
    }

    private string SelectedSource =>
        (SourceCombo.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "1pux";

    private void OnSourceChanged(object sender, SelectionChangedEventArgs e) => UpdateVisibility();
    private void OnDestChanged(object sender, RoutedEventArgs e) => UpdateVisibility();

    private void UpdateVisibility()
    {
        if (!_initialized) return;
        string src = SelectedSource;
        PuxPanel.Visibility = src == "1pux" ? Visibility.Visible : Visibility.Collapsed;
        BwLabel.Text = src switch
        {
            "bitwarden" => Loc.T("ImportBwOnlyLabel"),
            "naxjson" => Loc.T("ImportNaxJsonLabel"),
            _ => Loc.T("ImportBwLabel"),
        };
        NewVaultPanel.Visibility = DestNewRadio.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
    }

    private void OnBrowsePux(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog { Filter = "1Password Export (*.1pux)|*.1pux|All Files (*.*)|*.*" };
        if (dlg.ShowDialog(this) == true)
        {
            PuxPathBox.Text = dlg.FileName;
            if (string.IsNullOrWhiteSpace(OutPathBox.Text))
            {
                OutPathBox.Text = Path.Combine(Path.GetDirectoryName(dlg.FileName)!, "NaxVault.kdbx");
            }
        }
    }

    private void OnBrowseBw(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog { Filter = "Bitwarden JSON (*.json)|*.json|All Files (*.*)|*.*" };
        if (dlg.ShowDialog(this) == true)
        {
            BwPathBox.Text = dlg.FileName;
            if (string.IsNullOrWhiteSpace(OutPathBox.Text))
            {
                OutPathBox.Text = Path.Combine(Path.GetDirectoryName(dlg.FileName)!, "NaxVault.kdbx");
            }
        }
    }

    private void OnBrowseOut(object sender, RoutedEventArgs e)
    {
        var dlg = new SaveFileDialog { Filter = "KeePass KDBX 4 (*.kdbx)|*.kdbx", FileName = "NaxVault.kdbx" };
        if (dlg.ShowDialog(this) == true)
        {
            OutPathBox.Text = dlg.FileName;
        }
    }

    private async void OnImport(object sender, RoutedEventArgs e)
    {
        string src = SelectedSource;
        bool mergeMode = DestMergeRadio.IsChecked == true && _activeVault is not null;
        string pux = PuxPathBox.Text.Trim();
        string? bw = string.IsNullOrWhiteSpace(BwPathBox.Text) ? null : BwPathBox.Text.Trim();
        string output = OutPathBox.Text.Trim();
        string pw1 = Pw1Box.Password;
        string pw2 = Pw2Box.Password;

        if (src is "bitwarden" or "naxjson")
        {
            if (bw is null || !File.Exists(bw))
            {
                StatusText.Text = "Select a valid .json export file.";
                return;
            }
        }
        else
        {
            if (!File.Exists(pux))
            {
                StatusText.Text = "Select a valid .1pux file.";
                return;
            }
            if (bw is not null && !File.Exists(bw))
            {
                StatusText.Text = "Selected Bitwarden .json file does not exist.";
                return;
            }
        }

        if (!mergeMode)
        {
            if (string.IsNullOrWhiteSpace(output))
            {
                StatusText.Text = "Choose an output .kdbx file path.";
                return;
            }
            if (string.IsNullOrEmpty(pw1) || pw1 != pw2)
            {
                StatusText.Text = "Master passwords must be non-empty and match.";
                return;
            }
        }

        ImportBtn.IsEnabled = false;
        StatusText.Text = "Importing...";

        try
        {
            var (importedDb, report) = await Task.Run(() => src switch
            {
                "bitwarden" => VaultImporter.ImportFromBitwardenJson(bw!),
                "naxjson" => VaultImporter.ImportFromNaxVaultJson(bw!),
                _ => VaultImporter.ImportFrom1PuxAndBitwarden(pux, bw),
            });

            if (mergeMode && _activeVault is not null)
            {
                VaultImporter.MergeInto(_activeVault, importedDb);
                MergedIntoActiveVault = true;
            }
            else
            {
                await Task.Run(() => Kdbx4Format.Save(importedDb, output, pw1, createBackup: true));
                CreatedVaultPath = output;
                CreatedMasterPassword = pw1;
            }

            Report = report;
            DialogResult = true;
            Close();
        }
        catch (Exception ex)
        {
            StatusText.Text = $"Import failed: {ex.Message}";
            ImportBtn.IsEnabled = true;
        }
    }
}
