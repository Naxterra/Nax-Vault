using System.Buffers.Binary;
using System.Security.Cryptography;

namespace NaxVault.Core.Security;

public readonly record struct TotpResult(string Code, int SecondsRemaining, int Period);

public static class TotpGenerator
{
    public static TotpResult? Compute(string otpUriOrSecret, DateTimeOffset? utcNow = null)
    {
        if (string.IsNullOrWhiteSpace(otpUriOrSecret))
        {
            return null;
        }

        string secret = otpUriOrSecret.Trim();
        int digits = 6;
        int period = 30;
        string algorithm = "SHA1";

        if (secret.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase))
        {
            if (!Uri.TryCreate(secret, UriKind.Absolute, out var uri))
            {
                return null;
            }
            var query = ParseQuery(uri.Query);
            if (!query.TryGetValue("secret", out var s) || string.IsNullOrWhiteSpace(s))
            {
                return null;
            }
            secret = s;
            if (query.TryGetValue("digits", out var dStr) && int.TryParse(dStr, out int d) && d is >= 6 and <= 10)
            {
                digits = d;
            }
            if (query.TryGetValue("period", out var pStr) && int.TryParse(pStr, out int p) && p > 0)
            {
                period = p;
            }
            if (query.TryGetValue("algorithm", out var alg) && !string.IsNullOrWhiteSpace(alg))
            {
                algorithm = alg.ToUpperInvariant();
            }
        }

        byte[] keyBytes;
        try
        {
            keyBytes = DecodeBase32(secret);
        }
        catch
        {
            return null;
        }
        if (keyBytes.Length == 0)
        {
            return null;
        }

        long unixSeconds = (utcNow ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds();
        long counter = unixSeconds / period;
        int remaining = period - (int)(unixSeconds % period);

        byte[] counterBytes = new byte[8];
        BinaryPrimitives.WriteInt64BigEndian(counterBytes, counter);

        byte[] hash = algorithm switch
        {
            "SHA256" => HMACSHA256.HashData(keyBytes, counterBytes),
            "SHA512" => HMACSHA512.HashData(keyBytes, counterBytes),
            _ => HMACSHA1.HashData(keyBytes, counterBytes),
        };

        int offset = hash[^1] & 0x0F;
        int binaryCode =
            ((hash[offset] & 0x7F) << 24) |
            ((hash[offset + 1] & 0xFF) << 16) |
            ((hash[offset + 2] & 0xFF) << 8) |
            (hash[offset + 3] & 0xFF);

        long mod = (long)Math.Pow(10, digits);
        string code = (binaryCode % mod).ToString().PadLeft(digits, '0');
        return new TotpResult(code, remaining, period);
    }

    private static Dictionary<string, string> ParseQuery(string query)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var trimmed = query.TrimStart('?');
        foreach (var part in trimmed.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = part.IndexOf('=');
            if (eq > 0)
            {
                string k = Uri.UnescapeDataString(part[..eq]);
                string v = Uri.UnescapeDataString(part[(eq + 1)..]);
                map[k] = v;
            }
        }
        return map;
    }

    private static byte[] DecodeBase32(string input)
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        var cleaned = input.Trim().Replace(" ", "").Replace("-", "").TrimEnd('=').ToUpperInvariant();
        if (cleaned.Length == 0)
        {
            return [];
        }

        var output = new List<byte>(cleaned.Length * 5 / 8);
        int buffer = 0;
        int bitsLeft = 0;

        foreach (char c in cleaned)
        {
            int val = alphabet.IndexOf(c);
            if (val < 0)
            {
                throw new FormatException($"Invalid Base32 character: {c}");
            }
            buffer = (buffer << 5) | val;
            bitsLeft += 5;
            if (bitsLeft >= 8)
            {
                bitsLeft -= 8;
                output.Add((byte)((buffer >> bitsLeft) & 0xFF));
            }
        }
        return [.. output];
    }
}
