using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using NaxVault.App.Security;

namespace NaxVault.App;

public partial class App : Application
{
    private const int DwmwaUseImmersiveDarkMode = 20;

    [DllImport("dwmapi.dll", PreserveSig = true)]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        WindowsPasskeyProvider.StartComServer();

        bool pluginActivated = e.Args.Any(a => string.Equals(a, "-PluginActivated", StringComparison.OrdinalIgnoreCase));
        if (pluginActivated)
        {
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            // Shut down headless COM host after 2 minutes of inactivity
            var idleTimer = new System.Windows.Threading.DispatcherTimer { Interval = TimeSpan.FromMinutes(2) };
            idleTimer.Tick += (_, _) =>
            {
                idleTimer.Stop();
                Shutdown();
            };
            idleTimer.Start();
            return;
        }

        var mainWindow = new MainWindow();
        MainWindow = mainWindow;
        mainWindow.Show();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        WindowsPasskeyProvider.StopComServer();
        base.OnExit(e);
    }

    public static void EnableDarkTitleBar(Window window)
    {
        window.SourceInitialized += (_, _) =>
        {
            var hwnd = new WindowInteropHelper(window).Handle;
            if (hwnd != IntPtr.Zero)
            {
                int dark = 1;
                _ = DwmSetWindowAttribute(hwnd, DwmwaUseImmersiveDarkMode, ref dark, sizeof(int));
            }
        };
    }
}
