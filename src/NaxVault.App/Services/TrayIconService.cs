using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;

namespace NaxVault.App.Services;

/// <summary>
/// Lightweight Win32 Shell_NotifyIcon system tray integration with a dark-mode WPF ContextMenu.
/// </summary>
public sealed class TrayIconService : IDisposable
{
    private const int WmApp = 0x8000;
    private const int WmTrayIcon = WmApp + 0x42;
    private const int WmLButtonUp = 0x0202;
    private const int WmLButtonDblClk = 0x0203;
    private const int WmRButtonUp = 0x0205;

    private const uint NimAdd = 0x00000000;
    private const uint NimDelete = 0x00000002;
    private const uint NifMessage = 0x00000001;
    private const uint NifIcon = 0x00000002;
    private const uint NifTip = 0x00000004;

    private readonly Window _window;
    private readonly Action _onRestore;
    private readonly Action _onLock;
    private readonly Action _onExit;
    private IntPtr _hwnd;
    private IntPtr _hIcon;
    private HwndSource? _hwndSource;
    private bool _added;
    private bool _disposed;

    public TrayIconService(Window window, Action onRestore, Action onLock, Action onExit)
    {
        _window = window;
        _onRestore = onRestore;
        _onLock = onLock;
        _onExit = onExit;
    }

    public void Initialize()
    {
        if (_added || _disposed) return;
        _hwnd = new WindowInteropHelper(_window).Handle;
        if (_hwnd == IntPtr.Zero) return;

        _hwndSource = HwndSource.FromHwnd(_hwnd);
        _hwndSource?.AddHook(WndProc);

        string? exePath = Environment.ProcessPath;
        if (!string.IsNullOrEmpty(exePath))
        {
            IntPtr extracted = ExtractIcon(IntPtr.Zero, exePath, 0);
            // ExtractIcon returns (IntPtr)1 if file is not an exe/dll/ico, and IntPtr.Zero if no icon found
            _hIcon = extracted == new IntPtr(1) ? IntPtr.Zero : extracted;
        }

        var data = new NOTIFYICONDATA
        {
            cbSize = (uint)Marshal.SizeOf<NOTIFYICONDATA>(),
            hWnd = _hwnd,
            uID = 1,
            uFlags = NifMessage | NifIcon | NifTip,
            uCallbackMessage = WmTrayIcon,
            hIcon = _hIcon,
            szTip = "Nax-Vault",
        };

        _added = Shell_NotifyIcon(NimAdd, ref data);
    }

    private IntPtr WndProc(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if (msg == WmTrayIcon)
        {
            int mouseMsg = lParam.ToInt32() & 0xFFFF;
            if (mouseMsg is WmLButtonUp or WmLButtonDblClk)
            {
                _onRestore();
                handled = true;
            }
            else if (mouseMsg == WmRButtonUp)
            {
                ShowDarkTrayMenu();
                handled = true;
            }
        }
        return IntPtr.Zero;
    }

    private void ShowDarkTrayMenu()
    {
        SetForegroundWindow(_hwnd);
        var menu = new ContextMenu();

        var openItem = new MenuItem { Header = Loc.T("TrayOpen") };
        openItem.Click += (_, _) => _onRestore();
        menu.Items.Add(openItem);

        var lockItem = new MenuItem { Header = Loc.T("TrayLock") };
        lockItem.Click += (_, _) => _onLock();
        menu.Items.Add(lockItem);

        menu.Items.Add(new Separator());

        var exitItem = new MenuItem { Header = Loc.T("TrayExit") };
        exitItem.Click += (_, _) => _onExit();
        menu.Items.Add(exitItem);

        menu.Placement = System.Windows.Controls.Primitives.PlacementMode.MousePoint;
        menu.IsOpen = true;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;

        if (_added && _hwnd != IntPtr.Zero)
        {
            var data = new NOTIFYICONDATA
            {
                cbSize = (uint)Marshal.SizeOf<NOTIFYICONDATA>(),
                hWnd = _hwnd,
                uID = 1,
            };
            Shell_NotifyIcon(NimDelete, ref data);
            _added = false;
        }

        _hwndSource?.RemoveHook(WndProc);
        if (_hIcon != IntPtr.Zero)
        {
            DestroyIcon(_hIcon);
            _hIcon = IntPtr.Zero;
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NOTIFYICONDATA
    {
        public uint cbSize;
        public IntPtr hWnd;
        public uint uID;
        public uint uFlags;
        public uint uCallbackMessage;
        public IntPtr hIcon;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
        public string szTip;
        public uint dwState;
        public uint dwStateMask;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string szInfo;
        public uint uVersion;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)]
        public string szInfoTitle;
        public uint dwInfoFlags;
        public Guid guidItem;
        public IntPtr hBalloonIcon;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Shell_NotifyIcon(uint dwMessage, ref NOTIFYICONDATA lpData);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr ExtractIcon(IntPtr hInst, string lpszExeFileName, int nIconIndex);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetForegroundWindow(IntPtr hWnd);
}
