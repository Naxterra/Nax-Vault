using System.IO;
using System.Text;
using System.Text.Json;

namespace NaxVault.App.Services;

public sealed class AppPreferences
{
    public string Language { get; set; } = "en"; // "en" or "de"
    public bool AutoSave { get; set; } = true;
    public int ClipboardClearSeconds { get; set; } = 25;
    public string CategorySortMode { get; set; } = "count"; // "count" or "alpha"
    public string TagSortMode { get; set; } = "count"; // "count" or "alpha"
    public string UpdateRepo { get; set; } = "Naxterra/Nax-Vault";
    public string CloudBackupFolder { get; set; } = "";
    public bool CloudAutoBackupOnSave { get; set; } = false;
    public bool SshAgentAutoLoadOnUnlock { get; set; } = false;
    public bool SshAgentClearOnLock { get; set; } = true;
    public bool MinimizeToTray { get; set; } = true;
}

public static class PreferencesStore
{
    private static readonly string AppDataDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "Nax-Vault");

    private static readonly string PrefsPath = Path.Combine(AppDataDir, "preferences.json");

    public static AppPreferences Load()
    {
        try
        {
            if (File.Exists(PrefsPath))
            {
                return JsonSerializer.Deserialize<AppPreferences>(File.ReadAllText(PrefsPath)) ?? new AppPreferences();
            }
        }
        catch { }
        return new AppPreferences();
    }

    public static void Save(AppPreferences prefs)
    {
        Directory.CreateDirectory(AppDataDir);
        string tmp = PrefsPath + ".tmp";
        byte[] bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(prefs, new JsonSerializerOptions { WriteIndented = true }));
        using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            fs.Write(bytes, 0, bytes.Length);
            fs.Flush(flushToDisk: true);
        }
        File.Move(tmp, PrefsPath, overwrite: true);
    }
}
