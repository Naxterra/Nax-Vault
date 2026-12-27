using System.Windows;
using System.Windows.Input;
using NaxVault.App.Services;

namespace NaxVault.App.Windows;

public partial class PromptWindow : Window
{
    public string ResultText => InputBox.Text.Trim();

    public PromptWindow(string title, string label, string initialValue)
    {
        InitializeComponent();
        App.EnableDarkTitleBar(this);
        Title = title;
        PromptLabel.Text = label;
        InputBox.Text = initialValue;
        CancelBtn.Content = Loc.T("Cancel");
        Loaded += (_, _) =>
        {
            InputBox.Focus();
            InputBox.SelectAll();
        };
    }

    private void OnInputKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter) OnOk(sender, e);
    }

    private void OnOk(object sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrWhiteSpace(InputBox.Text))
        {
            DialogResult = true;
            Close();
        }
    }
}
