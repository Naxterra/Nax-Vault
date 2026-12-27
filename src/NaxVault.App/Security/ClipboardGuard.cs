using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Threading;

namespace NaxVault.App.Security;

/// <summary>
/// Copies secrets to the Windows clipboard while opting out of Windows 11 Clipboard History
/// and Cloud Clipboard sync, and automatically clears the clipboard after a timeout.
/// </summary>
public sealed class ClipboardGuard
{
    private readonly DispatcherTimer _timer;
    private string? _lastCopiedSecret;

    public ClipboardGuard(int clearAfterSeconds = 25)
    {
        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(Math.Clamp(clearAfterSeconds, 5, 300)) };
        _timer.Tick += (_, _) => ClearIfUnchanged();
    }

    public int ClearAfterSeconds => (int)_timer.Interval.TotalSeconds;

    public void SetClearTimeout(int seconds)
    {
        _timer.Interval = TimeSpan.FromSeconds(Math.Clamp(seconds, 5, 300));
    }

    public bool CopySecret(string secret)
    {
        if (string.IsNullOrEmpty(secret)) return false;

        var data = new DataObject();
        data.SetData(DataFormats.UnicodeText, secret);
        data.SetData("ExcludeClipboardContentFromMonitorProcessing", new MemoryStream([1, 0, 0, 0]));
        data.SetData("CanIncludeInClipboardHistory", new MemoryStream([0, 0, 0, 0]));
        data.SetData("CanUploadToCloudClipboard", new MemoryStream([0, 0, 0, 0]));

        for (int attempt = 0; attempt < 5; attempt++)
        {
            try
            {
                Clipboard.SetDataObject(data, copy: true);
                _lastCopiedSecret = secret;
                _timer.Stop();
                _timer.Start();
                return true;
            }
            catch (COMException)
            {
                Thread.Sleep(40);
            }
        }
        return false;
    }

    public void ClearNow()
    {
        _timer.Stop();
        ClearIfUnchanged();
    }

    private void ClearIfUnchanged()
    {
        _timer.Stop();
        try
        {
            if (_lastCopiedSecret is not null && Clipboard.ContainsText() && Clipboard.GetText() == _lastCopiedSecret)
            {
                Clipboard.Clear();
            }
        }
        catch { }
        finally
        {
            _lastCopiedSecret = null;
        }
    }
}
