using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;

namespace NaxVault.App.Services;

public sealed class UpdateCheckResult
{
    public bool UpdateAvailable { get; init; }
    public string CurrentVersion { get; init; } = "";
    public string LatestVersion { get; init; } = "";
    public string? InstallerUrl { get; init; }
    public string? Sha256Url { get; init; }
    public string? ReleasePageUrl { get; init; }
    public string Message { get; init; } = "";
}

public static class UpdateService
{
    public static string CurrentVersion =>
        Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "0.2.0";

    public static async Task<UpdateCheckResult> CheckForUpdatesAsync(string repoSlug, CancellationToken ct = default)
    {
        string current = CurrentVersion;
        if (string.IsNullOrWhiteSpace(repoSlug) || !repoSlug.Contains('/'))
        {
            return new UpdateCheckResult { CurrentVersion = current, Message = "No update repository configured." };
        }

        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(12) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd($"Nax-Vault/{current}");
        http.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");

        try
        {
            string url = $"https://api.github.com/repos/{repoSlug}/releases/latest";
            using var resp = await http.GetAsync(url, ct);
            if (!resp.IsSuccessStatusCode)
            {
                return new UpdateCheckResult
                {
                    CurrentVersion = current,
                    Message = $"No published release found ({(int)resp.StatusCode}). Current version is v{current}.",
                };
            }

            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
            var root = doc.RootElement;
            string tag = (root.TryGetProperty("tag_name", out var tn) ? tn.GetString() : "") ?? "";
            string latestClean = tag.TrimStart('v', 'V');
            string? htmlUrl = root.TryGetProperty("html_url", out var hu) ? hu.GetString() : null;

            string? installerUrl = null;
            string? shaUrl = null;
            if (root.TryGetProperty("assets", out var assets) && assets.ValueKind == JsonValueKind.Array)
            {
                foreach (var a in assets.EnumerateArray())
                {
                    string name = a.TryGetProperty("name", out var n) ? (n.GetString() ?? "") : "";
                    string dl = a.TryGetProperty("browser_download_url", out var d) ? (d.GetString() ?? "") : "";
                    if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && name.Contains("Setup", StringComparison.OrdinalIgnoreCase))
                    {
                        installerUrl = dl;
                    }
                    else if (name.EndsWith(".sha256", StringComparison.OrdinalIgnoreCase))
                    {
                        shaUrl = dl;
                    }
                }
            }

            bool newer = Version.TryParse(latestClean, out var vLatest)
                && Version.TryParse(current, out var vCur)
                && vLatest > vCur;

            return new UpdateCheckResult
            {
                UpdateAvailable = newer,
                CurrentVersion = current,
                LatestVersion = latestClean,
                InstallerUrl = installerUrl,
                Sha256Url = shaUrl,
                ReleasePageUrl = htmlUrl,
                Message = newer
                    ? $"Update available: v{latestClean} (installed: v{current})."
                    : $"You are up to date (v{current}).",
            };
        }
        catch (Exception ex)
        {
            return new UpdateCheckResult { CurrentVersion = current, Message = $"Update check failed: {ex.Message}" };
        }
    }

    public static async Task<string> DownloadAndVerifyInstallerAsync(string installerUrl, string? sha256Url, CancellationToken ct = default)
    {
        if (!Uri.TryCreate(installerUrl, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
        {
            throw new InvalidOperationException("Update download URL must use HTTPS.");
        }

        using var http = new HttpClient { Timeout = TimeSpan.FromMinutes(3) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd($"Nax-Vault/{CurrentVersion}");

        string fileName = Path.GetFileName(uri.LocalPath);
        if (string.IsNullOrWhiteSpace(fileName) || !fileName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            fileName = "Nax-Vault-Setup.exe";
        }
        string targetPath = Path.Combine(Path.GetTempPath(), fileName);

        byte[] bytes = await http.GetByteArrayAsync(uri, ct);
        if (!string.IsNullOrWhiteSpace(sha256Url) && Uri.TryCreate(sha256Url, UriKind.Absolute, out var shaUri) && shaUri.Scheme == Uri.UriSchemeHttps)
        {
            string expectedText = (await http.GetStringAsync(shaUri, ct)).Trim().Split(' ', '\t', '\r', '\n')[0];
            string actualHex = Convert.ToHexString(SHA256.HashData(bytes));
            if (!string.Equals(expectedText, actualHex, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("Downloaded installer SHA-256 verification failed.");
            }
        }

        await File.WriteAllBytesAsync(targetPath, bytes, ct);
        return targetPath;
    }

    public static void LaunchInstaller(string installerPath)
    {
        Process.Start(new ProcessStartInfo(installerPath) { UseShellExecute = true });
    }
}
