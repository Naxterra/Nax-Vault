using System.Buffers.Binary;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace NaxVault.Core.Security;

public sealed record GeneratedSshKeyPair(
    string PrivateKeyOpenSsh,
    string PublicKeyAuthorized,
    string FingerprintSha256,
    string KeyType);

/// <summary>
/// Pure .NET Ed25519 OpenSSH key generator, SHA-256 fingerprint calculator, and
/// Windows OpenSSH Agent (ssh-add) integration for PowerShell / Git / SSH workflows.
/// Private keys are piped directly to ssh-add over stdin and never written to disk.
/// </summary>
public static class SshKeyService
{
    /// <summary>
    /// Generates a new Ed25519 SSH key pair in standard OpenSSH private key format
    /// (openssh-key-v1) and authorized_keys public key format.
    /// </summary>
    public static GeneratedSshKeyPair GenerateEd25519KeyPair(string comment = "nax-vault")
    {
        var gen = new Ed25519KeyPairGenerator();
        gen.Init(new Ed25519KeyGenerationParameters(new SecureRandom()));
        var kp = gen.GenerateKeyPair();

        var privParam = (Ed25519PrivateKeyParameters)kp.Private;
        var pubParam = (Ed25519PublicKeyParameters)kp.Public;
        return BuildEd25519KeyPair(privParam.GetEncoded(), pubParam.GetEncoded(), comment);
    }

    private const string OpenSshKeyLabel = "OPENSSH PRIVATE KEY";
    private const string Pkcs8KeyLabel = "PRIVATE KEY";
    private static readonly string OpenSshBegin = $"-----BEGIN {OpenSshKeyLabel}-----";
    private static readonly string OpenSshEnd = $"-----END {OpenSshKeyLabel}-----";
    private static readonly string Pkcs8Begin = $"-----BEGIN {Pkcs8KeyLabel}-----";
    private static readonly string Pkcs8End = $"-----END {Pkcs8KeyLabel}-----";

    /// <summary>
    /// Converts a PKCS#8 PEM Ed25519 private key (as exported by 1Password .1pux) into standard
    /// OpenSSH private key format (openssh-key-v1) accepted by Windows OpenSSH ssh-add.exe.
    /// Already-OpenSSH or legacy PEM keys are returned unchanged.
    /// </summary>
    public static string ConvertToOpenSshPrivateKeyIfNeeded(string privateKeyText, string comment = "nax-vault")
    {
        if (string.IsNullOrWhiteSpace(privateKeyText)) return "";
        string trimmed = privateKeyText.Replace("\r\n", "\n").Trim();
        if (trimmed.Contains(OpenSshBegin, StringComparison.Ordinal))
        {
            return trimmed + "\n";
        }

        if (trimmed.Contains(Pkcs8Begin, StringComparison.Ordinal) && trimmed.Contains(Pkcs8End, StringComparison.Ordinal))
        {
            int start = trimmed.IndexOf(Pkcs8Begin, StringComparison.Ordinal) + Pkcs8Begin.Length;
            int end = trimmed.IndexOf(Pkcs8End, start, StringComparison.Ordinal);
            if (end > start)
            {
                string b64 = trimmed[start..end].Replace("\n", "").Replace("\r", "").Replace(" ", "").Trim();
                try
                {
                    byte[] der = Convert.FromBase64String(b64);
                    var keyParam = PrivateKeyFactory.CreateKey(der);
                    if (keyParam is Ed25519PrivateKeyParameters edPriv)
                    {
                        var edPub = edPriv.GeneratePublicKey();
                        var converted = BuildEd25519KeyPair(edPriv.GetEncoded(), edPub.GetEncoded(), comment);
                        return converted.PrivateKeyOpenSsh.Replace("\r\n", "\n").Trim() + "\n";
                    }
                }
                catch
                {
                    // Fall back to original key text if non-Ed25519 PKCS#8
                }
            }
        }

        return trimmed + "\n";
    }

    private static GeneratedSshKeyPair BuildEd25519KeyPair(byte[] seed32, byte[] pub32, string comment)
    {
        byte[] priv64 = new byte[64];
        byte[]? privSection = null;
        byte[]? outer = null;
        try
        {
            Buffer.BlockCopy(seed32, 0, priv64, 0, 32);
            Buffer.BlockCopy(pub32, 0, priv64, 32, 32);

            string cleanComment = (comment ?? "").Trim();

            // Public key wire blob: string("ssh-ed25519") || string(pub32)
            byte[] pubBlob;
            using (var ms = new MemoryStream())
            {
                WriteSshString(ms, Encoding.ASCII.GetBytes("ssh-ed25519"));
                WriteSshString(ms, pub32);
                pubBlob = ms.ToArray();
            }

            string pubB64 = Convert.ToBase64String(pubBlob);
            string pubLine = string.IsNullOrEmpty(cleanComment)
                ? $"ssh-ed25519 {pubB64}"
                : $"ssh-ed25519 {pubB64} {cleanComment}";

            // Private section: checkint || checkint || keytype || pub32 || priv64 || comment || padding(1..N)
            uint checkInt = BinaryPrimitives.ReadUInt32BigEndian(RandomNumberGenerator.GetBytes(4));
            using (var ms = new MemoryStream())
            {
                WriteUInt32BE(ms, checkInt);
                WriteUInt32BE(ms, checkInt);
                WriteSshString(ms, Encoding.ASCII.GetBytes("ssh-ed25519"));
                WriteSshString(ms, pub32);
                WriteSshString(ms, priv64);
                WriteSshString(ms, Encoding.UTF8.GetBytes(cleanComment));
                byte pad = 1;
                while (ms.Length % 8 != 0)
                {
                    ms.WriteByte(pad++);
                }
                privSection = ms.ToArray();
            }

            // Outer openssh-key-v1 envelope
            using (var ms = new MemoryStream())
            {
                ms.Write(Encoding.ASCII.GetBytes("openssh-key-v1\0"));
                WriteSshString(ms, Encoding.ASCII.GetBytes("none")); // ciphername
                WriteSshString(ms, Encoding.ASCII.GetBytes("none")); // kdfname
                WriteSshString(ms, []);                              // kdfoptions
                WriteUInt32BE(ms, 1);                                // number of keys
                WriteSshString(ms, pubBlob);
                WriteSshString(ms, privSection);
                outer = ms.ToArray();
            }

            string b64Outer = Convert.ToBase64String(outer);
            var sb = new StringBuilder();
            sb.AppendLine(OpenSshBegin);
            for (int i = 0; i < b64Outer.Length; i += 70)
            {
                sb.AppendLine(b64Outer.Substring(i, Math.Min(70, b64Outer.Length - i)));
            }
            sb.Append(OpenSshEnd);

            string fp = ComputeSha256Fingerprint(pubLine);
            return new GeneratedSshKeyPair(sb.ToString(), pubLine, fp, "ssh-ed25519");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed32);
            CryptographicOperations.ZeroMemory(priv64);
            if (privSection is not null) CryptographicOperations.ZeroMemory(privSection);
            if (outer is not null) CryptographicOperations.ZeroMemory(outer);
        }
    }

    /// <summary>
    /// Computes the standard OpenSSH SHA-256 fingerprint (SHA256:...) from an authorized_keys public key line.
    /// </summary>
    public static string ComputeSha256Fingerprint(string publicKeyLine)
    {
        if (string.IsNullOrWhiteSpace(publicKeyLine)) return "";
        string[] parts = publicKeyLine.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2) return "";
        try
        {
            byte[] blob = Convert.FromBase64String(parts[1]);
            byte[] hash = SHA256.HashData(blob);
            return "SHA256:" + Convert.ToBase64String(hash).TrimEnd('=');
        }
        catch
        {
            return "";
        }
    }

    public static string DetectKeyType(string publicKeyLine, string privateKeyText)
    {
        if (!string.IsNullOrWhiteSpace(publicKeyLine))
        {
            string first = publicKeyLine.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "";
            if (first.StartsWith("ssh-", StringComparison.OrdinalIgnoreCase)
                || first.StartsWith("ecdsa-", StringComparison.OrdinalIgnoreCase)
                || first.StartsWith("sk-", StringComparison.OrdinalIgnoreCase))
            {
                return first;
            }
        }
        if (privateKeyText.Contains("OPENSSH PRIVATE KEY", StringComparison.Ordinal)) return "OpenSSH";
        if (privateKeyText.Contains("RSA PRIVATE KEY", StringComparison.Ordinal)) return "RSA";
        if (privateKeyText.Contains("EC PRIVATE KEY", StringComparison.Ordinal)) return "ECDSA";
        return "SSH";
    }

    public static string ResolveSystemExecutable(string relativeUnderSystem32)
    {
        string sysDir = Environment.GetFolderPath(Environment.SpecialFolder.System);
        string full = Path.Combine(sysDir, relativeUnderSystem32);
        return File.Exists(full) ? full : throw new FileNotFoundException($"System binary not found: {full}");
    }

    private static (int ExitCode, string Stdout, string Stderr) RunProcessWithTimeout(
        ProcessStartInfo psi,
        string? stdinPayload,
        int timeoutMs)
    {
        using var proc = Process.Start(psi) ?? throw new InvalidOperationException($"Could not start {psi.FileName}.");
        var stdoutTask = proc.StandardOutput.ReadToEndAsync();
        var stderrTask = proc.StandardError.ReadToEndAsync();

        if (stdinPayload is not null)
        {
            using var sw = new StreamWriter(proc.StandardInput.BaseStream, new UTF8Encoding(false));
            sw.Write(stdinPayload);
            sw.Flush();
        }

        if (!proc.WaitForExit(timeoutMs))
        {
            try { proc.Kill(entireProcessTree: true); } catch { }
            return (-1, "", "Operation timed out (if the SSH key is passphrase-protected, unlock or remove the passphrase first).");
        }

        Task.WaitAll([stdoutTask, stderrTask], 2000);
        return (proc.ExitCode, stdoutTask.IsCompletedSuccessfully ? stdoutTask.Result.Trim() : "", stderrTask.IsCompletedSuccessfully ? stderrTask.Result.Trim() : "");
    }

    public static (bool IsRunning, string StatusText) GetWindowsSshAgentStatus()
    {
        try
        {
            string psExe = ResolveSystemExecutable(@"WindowsPowerShell\v1.0\powershell.exe");
            var psi = new ProcessStartInfo(psExe, "-NoProfile -Command \"(Get-Service ssh-agent -ErrorAction SilentlyContinue).Status\"")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            var (_, stdout, _) = RunProcessWithTimeout(psi, null, 4000);
            bool running = string.Equals(stdout, "Running", StringComparison.OrdinalIgnoreCase);
            return (running, string.IsNullOrWhiteSpace(stdout) ? "Not Installed" : stdout);
        }
        catch
        {
            return (false, "Unavailable");
        }
    }

    /// <summary>
    /// Pipes the SSH private key directly into Windows OpenSSH ssh-add.exe via stdin (never writes to disk).
    /// </summary>
    public static (bool Success, string Output) LoadKeyIntoWindowsAgent(string privateKeyText)
    {
        if (string.IsNullOrWhiteSpace(privateKeyText))
        {
            return (false, "Private key is empty.");
        }

        string normalizedKey = ConvertToOpenSshPrivateKeyIfNeeded(privateKeyText);

        try
        {
            string sshAddExe = ResolveSystemExecutable(@"OpenSSH\ssh-add.exe");
            var psi = new ProcessStartInfo(sshAddExe, "-")
            {
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            // Prevent interactive passphrase prompt hang
            psi.Environment["SSH_ASKPASS_REQUIRE"] = "never";
            psi.Environment["DISPLAY"] = "";

            var (exitCode, stdout, stderr) = RunProcessWithTimeout(psi, normalizedKey, 8000);
            string combined = string.IsNullOrEmpty(stderr) ? stdout : (string.IsNullOrEmpty(stdout) ? stderr : $"{stdout} {stderr}");
            return (exitCode == 0, combined);
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }

    public static (bool Success, string Output) ClearWindowsAgent()
    {
        try
        {
            string sshAddExe = ResolveSystemExecutable(@"OpenSSH\ssh-add.exe");
            var psi = new ProcessStartInfo(sshAddExe, "-D")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            var (exitCode, stdout, stderr) = RunProcessWithTimeout(psi, null, 5000);
            return (exitCode == 0, string.IsNullOrEmpty(stderr) ? stdout : stderr);
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }

    public static HashSet<string> ListLoadedAgentFingerprints()
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        try
        {
            string sshAddExe = ResolveSystemExecutable(@"OpenSSH\ssh-add.exe");
            var psi = new ProcessStartInfo(sshAddExe, "-l")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            var (exitCode, stdout, _) = RunProcessWithTimeout(psi, null, 5000);
            if (exitCode != 0) return set;

            foreach (string line in stdout.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
            {
                foreach (string token in line.Split(' ', StringSplitOptions.RemoveEmptyEntries))
                {
                    if (token.StartsWith("SHA256:", StringComparison.Ordinal))
                    {
                        set.Add(token);
                    }
                }
            }
        }
        catch { }
        return set;
    }

    private static void WriteUInt32BE(Stream s, uint val)
    {
        Span<byte> buf = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(buf, val);
        s.Write(buf);
    }

    private static void WriteSshString(Stream s, byte[] data)
    {
        WriteUInt32BE(s, (uint)data.Length);
        s.Write(data, 0, data.Length);
    }
}
