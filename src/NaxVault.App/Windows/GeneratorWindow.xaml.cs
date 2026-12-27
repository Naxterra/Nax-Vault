using System.Windows;
using NaxVault.App.Services;
using NaxVault.Core.Security;

namespace NaxVault.App.Windows;

public partial class GeneratorWindow : Window
{
    private readonly bool _initialized;
    public string? SelectedPassword { get; private set; }

    public GeneratorWindow(bool allowUse = false)
    {
        InitializeComponent();
        _initialized = true;
        App.EnableDarkTitleBar(this);

        Title = Loc.T("GenTitle");
        HeaderText.Text = Loc.T("GenTitle");
        RandomMode.Content = Loc.T("GenRandomMode");
        PassphraseMode.Content = Loc.T("GenPassphraseMode");
        LengthCaption.Text = Loc.T("GenLength");
        SymbolsCheck.Content = Loc.T("GenSymbols");
        NoAmbiguousCheck.Content = Loc.T("GenNoAmbiguous");
        WordsCaption.Text = Loc.T("GenWords");
        PhraseNumberCheck.Content = Loc.T("GenIncludeNumber");
        RegenBtn.Content = Loc.T("GenRegenerate");
        CopyBtn.Content = Loc.T("Copy");
        UseBtn.Content = Loc.T("GenUse");

        if (allowUse)
        {
            UseBtn.Visibility = Visibility.Visible;
        }
        Generate();
    }

    private void Generate()
    {
        if (!_initialized || PreviewBox is null) return;
        bool isRandom = RandomMode.IsChecked == true;
        RandomPanel.Visibility = isRandom ? Visibility.Visible : Visibility.Collapsed;
        PassphrasePanel.Visibility = isRandom ? Visibility.Collapsed : Visibility.Visible;

        if (isRandom)
        {
            int len = (int)LengthSlider.Value;
            LengthLabel.Text = len.ToString();
            PreviewBox.Text = PasswordGenerator.GenerateRandom(
                len,
                UpperCheck.IsChecked == true,
                LowerCheck.IsChecked == true,
                DigitsCheck.IsChecked == true,
                SymbolsCheck.IsChecked == true,
                NoAmbiguousCheck.IsChecked == true);
        }
        else
        {
            int words = (int)WordsSlider.Value;
            WordsLabel.Text = words.ToString();
            PreviewBox.Text = PasswordGenerator.GeneratePassphrase(words, "-", PhraseNumberCheck.IsChecked == true);
        }
    }

    private void OnSettingsChanged(object sender, RoutedEventArgs e) => Generate();
    private void OnSliderChanged(object sender, RoutedPropertyChangedEventArgs<double> e) => Generate();
    private void OnRegenerate(object sender, RoutedEventArgs e) => Generate();

    private void OnCopy(object sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrEmpty(PreviewBox.Text))
        {
            Clipboard.SetText(PreviewBox.Text);
        }
    }

    private void OnUse(object sender, RoutedEventArgs e)
    {
        SelectedPassword = PreviewBox.Text;
        DialogResult = true;
        Close();
    }
}
