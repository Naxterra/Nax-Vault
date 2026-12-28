using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using NaxVault.App.Services;

namespace NaxVault.App.Windows;

/// <summary>
/// Dark-mode replacement for Win32 MessageBox.Show so every confirmation, warning,
/// and error dialog matches Nax-Vault's dark theme and active language.
/// </summary>
public static class DarkDialog
{
    public static MessageBoxResult Show(
        Window? owner,
        string message,
        string title,
        MessageBoxButton buttons = MessageBoxButton.OK,
        MessageBoxImage icon = MessageBoxImage.None,
        bool dangerPrimary = false)
    {
        var result = MessageBoxResult.Cancel;

        var win = new Window
        {
            Title = title,
            Width = 440,
            SizeToContent = SizeToContent.Height,
            ResizeMode = ResizeMode.NoResize,
            WindowStartupLocation = owner is not null ? WindowStartupLocation.CenterOwner : WindowStartupLocation.CenterScreen,
            Owner = owner,
            ShowInTaskbar = false,
            Background = (Brush)Application.Current.FindResource("BgBase"),
            Foreground = (Brush)Application.Current.FindResource("TextPrimary"),
        };
        App.EnableDarkTitleBar(win);

        var root = new Grid { Margin = new Thickness(22) };
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

        var bodyDock = new DockPanel { Margin = new Thickness(0, 0, 0, 20) };
        string glyph = icon switch
        {
            MessageBoxImage.Warning => "\uE7BA",
            MessageBoxImage.Error => "\uEA39",
            MessageBoxImage.Question => "\uE897",
            _ => "\uE946",
        };
        Brush glyphBrush = icon switch
        {
            MessageBoxImage.Warning => (Brush)Application.Current.FindResource("WarningBrush"),
            MessageBoxImage.Error => (Brush)Application.Current.FindResource("DangerBrush"),
            _ => (Brush)Application.Current.FindResource("AccentBrush"),
        };

        var iconBlock = new TextBlock
        {
            Text = glyph,
            FontFamily = new FontFamily("Segoe Fluent Icons, Segoe MDL2 Assets"),
            FontSize = 24,
            Foreground = glyphBrush,
            VerticalAlignment = VerticalAlignment.Top,
            Margin = new Thickness(0, 2, 14, 0),
        };
        DockPanel.SetDock(iconBlock, Dock.Left);
        bodyDock.Children.Add(iconBlock);

        bodyDock.Children.Add(new TextBlock
        {
            Text = message,
            FontSize = 13.5,
            TextWrapping = TextWrapping.Wrap,
            VerticalAlignment = VerticalAlignment.Center,
            Foreground = (Brush)Application.Current.FindResource("TextPrimary"),
        });

        Grid.SetRow(bodyDock, 0);
        root.Children.Add(bodyDock);

        var btnPanel = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right,
        };

        Button MakeBtn(string text, string styleKey, MessageBoxResult res, bool isDefault = false, bool isCancel = false)
        {
            var b = new Button
            {
                Content = text,
                Style = (Style)Application.Current.FindResource(styleKey),
                MinWidth = 84,
                Margin = new Thickness(8, 0, 0, 0),
                IsDefault = isDefault,
                IsCancel = isCancel,
            };
            b.Click += (_, _) =>
            {
                result = res;
                win.DialogResult = true;
                win.Close();
            };
            return b;
        }

        switch (buttons)
        {
            case MessageBoxButton.YesNo:
                btnPanel.Children.Add(MakeBtn(Loc.T("BtnNo"), "DarkButton", MessageBoxResult.No, isCancel: true));
                btnPanel.Children.Add(MakeBtn(Loc.T("BtnYes"), dangerPrimary ? "DangerButton" : "PrimaryButton", MessageBoxResult.Yes, isDefault: !dangerPrimary));
                break;
            case MessageBoxButton.YesNoCancel:
                btnPanel.Children.Add(MakeBtn(Loc.T("Cancel"), "DarkButton", MessageBoxResult.Cancel, isCancel: true));
                btnPanel.Children.Add(MakeBtn(Loc.T("BtnNo"), "DarkButton", MessageBoxResult.No));
                btnPanel.Children.Add(MakeBtn(Loc.T("BtnYes"), "PrimaryButton", MessageBoxResult.Yes, isDefault: true));
                break;
            default:
                btnPanel.Children.Add(MakeBtn(Loc.T("BtnOk"), "PrimaryButton", MessageBoxResult.OK, isDefault: true, isCancel: true));
                break;
        }

        Grid.SetRow(btnPanel, 1);
        root.Children.Add(btnPanel);
        win.Content = root;

        win.ShowDialog();
        return result;
    }
}
