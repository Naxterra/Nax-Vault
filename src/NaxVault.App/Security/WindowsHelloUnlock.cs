using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using NaxVault.App.Services;
using Windows.Security.Credentials.UI;

namespace NaxVault.App.Security;

/// <summary>
/// Wraps a vault master password using Windows DPAPI (CurrentUser) and enforces OS-level
/// Windows Hello verification (UserConsentVerifier) before unwrapping.
/// Note: DPAPI is user-session-bound convenience unlock; hardware-enforced TPM key wrapping
/// will be added alongside the Phase 3 Windows Hello / WebAuthn provider.
/// </summary>
public static class WindowsHelloUnlock
{
    private static readonly string AppDataDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "Nax-Vault");

    private static readonly string ConfigPath = Path.Combine(AppDataDir, "settings.json");

    private sealed class SettingsModel
    {
        public string? LastVaultPath { get; set; }
        public Dictionary<string, string> ProtectedSecrets { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    }

    public static string? GetLastVaultPath() => LoadSettings().LastVaultPath;

    public static void SetLastVaultPath(string path)
    {
        var s = LoadSettings();
        s.LastVaultPath = path;
        SaveSettings(s);
    }

    public static bool HasQuickUnlock(string vaultPath)
    {
        if (string.IsNullOrWhiteSpace(vaultPath)) return false;
        var s = LoadSettings();
        return s.ProtectedSecrets.ContainsKey(Path.GetFullPath(vaultPath));
    }

    public static void SaveQuickUnlock(string vaultPath, string masterPassword)
    {
        var s = LoadSettings();
        byte[] plain = Encoding.UTF8.GetBytes(masterPassword);
        try
        {
            byte[] entropy = SHA256.HashData(Encoding.UTF8.GetBytes("Nax-Vault::" + Path.GetFullPath(vaultPath).ToLowerInvariant()));
            byte[] protectedBytes = ProtectedData.Protect(plain, entropy, DataProtectionScope.CurrentUser);
            s.ProtectedSecrets[Path.GetFullPath(vaultPath)] = Convert.ToBase64String(protectedBytes);
            s.LastVaultPath = Path.GetFullPath(vaultPath);
            SaveSettings(s);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    public static void RemoveQuickUnlock(string vaultPath)
    {
        var s = LoadSettings();
        if (s.ProtectedSecrets.Remove(Path.GetFullPath(vaultPath)))
        {
            SaveSettings(s);
        }
    }

    public static async Task<string?> TryUnlockWithWindowsHelloAsync(string vaultPath)
    {
        var s = LoadSettings();
        string full = Path.GetFullPath(vaultPath);
        if (!s.ProtectedSecrets.TryGetValue(full, out var b64))
        {
            return null;
        }

        var availability = await UserConsentVerifier.CheckAvailabilityAsync();
        if (availability != UserConsentVerifierAvailability.Available)
        {
            return null;
        }

        var result = await UserConsentVerifier.RequestVerificationAsync(string.Format(Loc.T("HelloPromptUnlock"), Path.GetFileName(full)));
        if (result != UserConsentVerificationResult.Verified)
        {
            return null;
        }

        byte[]? plain = null;
        try
        {
            byte[] protectedBytes = Convert.FromBase64String(b64);
            byte[] entropy = SHA256.HashData(Encoding.UTF8.GetBytes("Nax-Vault::" + full.ToLowerInvariant()));
            plain = ProtectedData.Unprotect(protectedBytes, entropy, DataProtectionScope.CurrentUser);
            return Encoding.UTF8.GetString(plain);
        }
        catch
        {
            return null;
        }
        finally
        {
            if (plain is not null)
            {
                CryptographicOperations.ZeroMemory(plain);
            }
        }
    }

    private static SettingsModel LoadSettings()
    {
        try
        {
            if (File.Exists(ConfigPath))
            {
                return JsonSerializer.Deserialize<SettingsModel>(File.ReadAllText(ConfigPath)) ?? new SettingsModel();
            }
        }
        catch { }
        return new SettingsModel();
    }

    private static void SaveSettings(SettingsModel model)
    {
        Directory.CreateDirectory(AppDataDir);
        string tmp = ConfigPath + ".tmp";
        byte[] jsonBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(model, new JsonSerializerOptions { WriteIndented = true }));
        using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            fs.Write(jsonBytes, 0, jsonBytes.Length);
            fs.Flush(flushToDisk: true);
        }
        File.Move(tmp, ConfigPath, overwrite: true);
    }
}
