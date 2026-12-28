using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;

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

public static partial class UpdateService
{
    private static readonly HttpClient SharedHttp = CreateHttpClient();

    [GeneratedRegex(@"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")]
    private static partial Regex RepoSlugRegex();

    private static HttpClient CreateHttpClient()
    {
        var client = new HttpClient { Timeout = TimeSpan.FromMinutes(3) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd($"Nax-Vault/{CurrentVersion}");
        client.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");
        return client;
    }

    public static string CurrentVersion =>
        Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "1.0.0";

    public static async Task<UpdateCheckResult> CheckForUpdatesAsync(string repoSlug, CancellationToken ct = default)
    {
        string current = CurrentVersion;
        if (string.IsNullOrWhiteSpace(repoSlug) || !RepoSlugRegex().IsMatch(repoSlug.Trim()))
        {
            return new UpdateCheckResult { CurrentVersion = current, Message = Loc.T("UpdateNoRepo") };
        }

        try
        {
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(12));
            string url = $"https://api.github.com/repos/{repoSlug.Trim()}/releases/latest";
            using var resp = await SharedHttp.GetAsync(url, timeoutCts.Token);
            if (!resp.IsSuccessStatusCode)
            {
                return new UpdateCheckResult
                {
                    CurrentVersion = current,
                    Message = string.Format(Loc.T("UpdateNonePublished"), (int)resp.StatusCode, current),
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
                    ? string.Format(Loc.T("UpdateAvailable"), latestClean, current)
                    : string.Format(Loc.T("UpdateUpToDate"), current),
            };
        }
        catch (Exception ex)
        {
            return new UpdateCheckResult { CurrentVersion = current, Message = string.Format(Loc.T("UpdateCheckFailed"), ex.Message) };
        }
    }

    public static async Task<string> DownloadAndVerifyInstallerAsync(string installerUrl, string? sha256Url, CancellationToken ct = default)
    {
        if (!Uri.TryCreate(installerUrl, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
        {
            throw new InvalidOperationException("Update download URL must use HTTPS.");
        }
        if (string.IsNullOrWhiteSpace(sha256Url) || !Uri.TryCreate(sha256Url, UriKind.Absolute, out var shaUri) || shaUri.Scheme != Uri.UriSchemeHttps)
        {
            throw new InvalidOperationException("Update release is missing a required HTTPS SHA-256 checksum file.");
        }

        string fileName = Path.GetFileName(uri.LocalPath);
        if (string.IsNullOrWhiteSpace(fileName) || !fileName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            fileName = "Nax-Vault-Setup.exe";
        }
        string privateDir = Path.Combine(Path.GetTempPath(), "NaxVaultUpdate_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(privateDir);
        string targetPath = Path.Combine(privateDir, fileName);

        byte[] bytes = await SharedHttp.GetByteArrayAsync(uri, ct);
        string expectedText = (await SharedHttp.GetStringAsync(shaUri, ct)).Trim().Split(' ', '\t', '\r', '\n')[0];
        if (expectedText.Length != 64)
        {
            throw new InvalidDataException("Downloaded SHA-256 checksum file has invalid format.");
        }
        string actualHex = Convert.ToHexString(SHA256.HashData(bytes));
        if (!string.Equals(expectedText, actualHex, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException("Downloaded installer SHA-256 verification failed.");
        }

        await File.WriteAllBytesAsync(targetPath, bytes, ct);
        return targetPath;
    }

    public static void LaunchInstaller(string installerPath)
    {
        Process.Start(new ProcessStartInfo(installerPath) { UseShellExecute = true });
    }
}
