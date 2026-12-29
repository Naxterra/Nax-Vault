using System.Windows;
using System.Windows.Controls;
using NaxVault.App.Services;
using NaxVault.Core.Security;

namespace NaxVault.App.Windows;

public enum GeneratorMode
{
    RandomPassword,
    Passphrase,
    Username
}

public partial class GeneratorWindow : Window
{
    private readonly bool _initialized;
    public string? SelectedValue { get; private set; }
    public string? SelectedPassword => SelectedValue;

    public GeneratorWindow(
        bool allowUse = false,
        GeneratorMode initialMode = GeneratorMode.RandomPassword,
        string? initialWebsite = null)
    {
        InitializeComponent();
        App.EnableDarkTitleBar(this);

        Title = Loc.T("GenTitle");
        HeaderText.Text = Loc.T("GenTitle");
        RandomMode.Content = Loc.T("GenRandomMode");
        PassphraseMode.Content = Loc.T("GenPassphraseMode");
        UsernameMode.Content = Loc.T("GenUsernameMode");
        LengthCaption.Text = Loc.T("GenLength");
        SymbolsCheck.Content = Loc.T("GenSymbols");
        NoAmbiguousCheck.Content = Loc.T("GenNoAmbiguous");
        PhraseLangCaption.Text = Loc.T("GenLanguage");
        PhraseLangEn.Content = Loc.T("GenLangEn");
        PhraseLangDe.Content = Loc.T("GenLangDe");
        WordsCaption.Text = Loc.T("GenWords");
        PhraseNumberCheck.Content = Loc.T("GenIncludeNumber");
        UserStyleCaption.Text = Loc.T("GenUserStyle");
        UserWordsStyle.Content = Loc.T("GenUserWordBased");
        UserWebsiteStyle.Content = Loc.T("GenUserWebsiteBased");
        UserLangCaption.Text = Loc.T("GenLanguage");
        UserLangEn.Content = Loc.T("GenLangEn");
        UserLangDe.Content = Loc.T("GenLangDe");
        UserWordsCaption.Text = Loc.T("GenWords");
        UserNumberCheck.Content = Loc.T("GenIncludeNumber");
        WebsiteCaption.Text = Loc.T("GenWebsiteLabel");
        WebsiteHint.Text = Loc.T("GenWebsiteHint");
        RegenBtn.Content = Loc.T("GenRegenerate");
        CopyBtn.Content = Loc.T("Copy");
        UseBtn.Content = Loc.T("GenUse");

        bool isDe = string.Equals(Loc.Language, "de", StringComparison.OrdinalIgnoreCase);
        PhraseLangDe.IsChecked = isDe;
        PhraseLangEn.IsChecked = !isDe;
        UserLangDe.IsChecked = isDe;
        UserLangEn.IsChecked = !isDe;

        if (!string.IsNullOrWhiteSpace(initialWebsite))
        {
            WebsiteBox.Text = initialWebsite.Trim();
            if (initialMode == GeneratorMode.Username)
            {
                UserWebsiteStyle.IsChecked = true;
            }
        }

        switch (initialMode)
        {
            case GeneratorMode.Passphrase:
                PassphraseMode.IsChecked = true;
                break;
            case GeneratorMode.Username:
                UsernameMode.IsChecked = true;
                break;
            default:
                RandomMode.IsChecked = true;
                break;
        }

        if (allowUse)
        {
            UseBtn.Visibility = Visibility.Visible;
        }

        _initialized = true;
        Generate();
    }

    private void Generate()
    {
        if (!_initialized || PreviewBox is null) return;

        bool isRandom = RandomMode.IsChecked == true;
        bool isPassphrase = PassphraseMode.IsChecked == true;
        bool isUsername = UsernameMode.IsChecked == true;

        RandomPanel.Visibility = isRandom ? Visibility.Visible : Visibility.Collapsed;
        PassphrasePanel.Visibility = isPassphrase ? Visibility.Visible : Visibility.Collapsed;
        UsernamePanel.Visibility = isUsername ? Visibility.Visible : Visibility.Collapsed;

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
        else if (isPassphrase)
        {
            int words = (int)WordsSlider.Value;
            WordsLabel.Text = words.ToString();
            WordLanguage lang = PhraseLangDe.IsChecked == true ? WordLanguage.De : WordLanguage.En;
            PreviewBox.Text = PasswordGenerator.GeneratePassphrase(words, "-", PhraseNumberCheck.IsChecked == true, lang);
        }
        else if (isUsername)
        {
            bool isWebsite = UserWebsiteStyle.IsChecked == true;
            UserWordsOptions.Visibility = isWebsite ? Visibility.Collapsed : Visibility.Visible;
            UserWebsiteOptions.Visibility = isWebsite ? Visibility.Visible : Visibility.Collapsed;

            WordLanguage lang = UserLangDe.IsChecked == true ? WordLanguage.De : WordLanguage.En;
            if (isWebsite)
            {
                PreviewBox.Text = PasswordGenerator.GenerateWebsiteUsername(WebsiteBox.Text, "-", lang);
            }
            else
            {
                int words = (int)UserWordsSlider.Value;
                UserWordsLabel.Text = words.ToString();
                PreviewBox.Text = PasswordGenerator.GenerateUsername(lang, words, "-", UserNumberCheck.IsChecked == true);
            }
        }
    }

    private void OnSettingsChanged(object sender, RoutedEventArgs e) => Generate();
    private void OnSliderChanged(object sender, RoutedPropertyChangedEventArgs<double> e) => Generate();
    private void OnWebsiteChanged(object sender, TextChangedEventArgs e) => Generate();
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
        SelectedValue = PreviewBox.Text;
        DialogResult = true;
        Close();
    }
}
