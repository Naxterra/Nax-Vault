using System.IO;
using System.Text.Json;
using NaxVault.Core.Crypto;
using NaxVault.Core.Models;

namespace NaxVault.App.Services;

public sealed record CloudProviderOption(string Name, string BackupFolder)
{
    public string DisplayLabel => $"{Name} ({BackupFolder})";
    public override string ToString() => DisplayLabel;
}

/// <summary>
/// Auto-detects locally installed desktop cloud sync folders (Google Drive, OneDrive, Dropbox,
/// iCloud Drive, Proton Drive, Nextcloud, ownCloud, Box, MEGA, pCloud) and writes verified
/// encrypted KDBX 4 backups directly into the selected cloud sync folder.
/// </summary>
public static class CloudBackupService
{
    private const string BackupSubfolderName = "Nax-Vault Backups";

    private static readonly string[] GoogleMyDriveNames =
    [
        "My Drive",
        "Meine Ablage",
        "Mon Drive",
        "Mi unidad",
        "Il mio Drive",
        "Drive'ım",
        "Mijn Drive",
    ];

    public static List<CloudProviderOption> DetectCloudProviders()
    {
        var results = new List<CloudProviderOption>();
        var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void AddIfValid(string name, string rootDir)
        {
            if (string.IsNullOrWhiteSpace(rootDir) || !Directory.Exists(rootDir)) return;
            string backupPath = Path.Combine(rootDir, BackupSubfolderName);
            if (seenPaths.Add(backupPath))
            {
                results.Add(new CloudProviderOption(name, backupPath));
            }
        }

        // 1. Google Drive for Desktop (virtual drive like F:\Meine Ablage or G:\My Drive)
        foreach (var drive in DriveInfo.GetDrives())
        {
            try
            {
                if (!drive.IsReady) continue;
                string root = drive.RootDirectory.FullName;
                string label = drive.VolumeLabel ?? "";

                string? myDriveDir = GoogleMyDriveNames
                    .Select(n => Path.Combine(root, n))
                    .FirstOrDefault(Directory.Exists);

                if (myDriveDir is not null)
                {
                    AddIfValid("Google Drive", myDriveDir);
                }
                else if (label.Contains("Google Drive", StringComparison.OrdinalIgnoreCase))
                {
                    AddIfValid("Google Drive", root);
                }
                else if (label.Contains("pCloud", StringComparison.OrdinalIgnoreCase))
                {
                    AddIfValid("pCloud Drive", root);
                }
            }
            catch
            {
                // Ignore inaccessible drives
            }
        }

        string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

        // 2. OneDrive (Personal / Business via env vars and user profile)
        foreach (string envName in new[] { "OneDrive", "OneDriveConsumer", "OneDriveCommercial" })
        {
            string? val = Environment.GetEnvironmentVariable(envName);
            if (!string.IsNullOrWhiteSpace(val) && Directory.Exists(val))
            {
                string label = envName == "OneDriveCommercial" ? "OneDrive (Business)" : "OneDrive";
                AddIfValid(label, val);
            }
        }

        // 3. Dropbox (via %LOCALAPPDATA%\Dropbox\info.json or %USERPROFILE%\Dropbox)
        try
        {
            string dropboxInfo = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Dropbox",
                "info.json");
            if (File.Exists(dropboxInfo))
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(dropboxInfo));
                if (doc.RootElement.TryGetProperty("personal", out var pers)
                    && pers.TryGetProperty("path", out var pp)
                    && pp.GetString() is { Length: > 0 } pPath)
                {
                    AddIfValid("Dropbox", pPath);
                }
                if (doc.RootElement.TryGetProperty("business", out var biz)
                    && biz.TryGetProperty("path", out var bp)
                    && bp.GetString() is { Length: > 0 } bPath)
                {
                    AddIfValid("Dropbox (Business)", bPath);
                }
            }
        }
        catch { }

        // 4. Standard user-profile cloud folders
        if (!string.IsNullOrWhiteSpace(userProfile) && Directory.Exists(userProfile))
        {
            AddIfValid("Google Drive", Path.Combine(userProfile, "Google Drive"));
            AddIfValid("Dropbox", Path.Combine(userProfile, "Dropbox"));
            AddIfValid("iCloud Drive", Path.Combine(userProfile, "iCloudDrive"));
            AddIfValid("Proton Drive", Path.Combine(userProfile, "Proton Drive"));
            AddIfValid("Nextcloud", Path.Combine(userProfile, "Nextcloud"));
            AddIfValid("ownCloud", Path.Combine(userProfile, "ownCloud"));
            AddIfValid("Box", Path.Combine(userProfile, "Box"));
            AddIfValid("MEGA", Path.Combine(userProfile, "MEGA"));
        }

        return results;
    }

    public static (bool Success, string DestPath, string Message) PerformEncryptedBackup(
        VaultDatabase db,
        string masterPassword,
        string targetFolder)
    {
        if (string.IsNullOrWhiteSpace(targetFolder))
        {
            return (false, "", Loc.T("CloudBackupNoFolder"));
        }

        try
        {
            Directory.CreateDirectory(targetFolder);
            string fileName = !string.IsNullOrWhiteSpace(db.FilePath)
                ? Path.GetFileName(db.FilePath)
                : "NaxVault.kdbx";
            if (!fileName.EndsWith(".kdbx", StringComparison.OrdinalIgnoreCase))
            {
                fileName += ".kdbx";
            }

            string destPath = Path.Combine(targetFolder, fileName);
            // Save with createBackup: true so the cloud folder always retains both NaxVault.kdbx and NaxVault.kdbx.bak
            Kdbx4Format.Save(db, destPath, masterPassword, createBackup: true);
            return (true, destPath, string.Format(Loc.T("CloudBackupOk"), destPath));
        }
        catch (Exception ex)
        {
            return (false, "", string.Format(Loc.T("CloudBackupFailed"), ex.Message));
        }
    }
}
