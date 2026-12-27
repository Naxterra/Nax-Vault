using System.Security.Cryptography;

namespace NaxVault.Core.Security;

public static class PasswordGenerator
{
    private const string Lower = "abcdefghijklmnopqrstuvwxyz";
    private const string Upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private const string Digits = "0123456789";
    private const string Symbols = "!@#$%^&*-_=+?";
    private const string Ambiguous = "Il1O0";

    private static readonly string[] Words =
    [
        "anchor", "atlas", "badge", "basalt", "beacon", "birch", "bison", "blade",
        "cedar", "cipher", "cliff", "cobalt", "comet", "copper", "coral", "crane",
        "delta", "drift", "eagle", "ember", "falcon", "fjord", "flint", "forge",
        "frost", "glacier", "granite", "harbor", "hawk", "horizon", "iron", "ivory",
        "jasper", "kestrel", "lantern", "larch", "lynx", "maple", "marble", "mesa",
        "nebula", "north", "obsidian", "onyx", "orbit", "osprey", "otter", "peak",
        "pebble", "phoenix", "pine", "prism", "pulse", "quartz", "raven", "ridge",
        "river", "sable", "shield", "signal", "silver", "slate", "solar", "spark",
        "spruce", "steel", "stone", "storm", "summit", "swift", "thistle", "thunder",
        "timber", "titan", "topaz", "trail", "tundra", "umbra", "valor", "vault",
        "vector", "velvet", "vertex", "vortex", "walnut", "warden", "willow", "zenith"
    ];

    public static string GenerateRandom(
        int length = 24,
        bool includeUpper = true,
        bool includeLower = true,
        bool includeDigits = true,
        bool includeSymbols = true,
        bool excludeAmbiguous = false)
    {
        length = Math.Clamp(length, 8, 128);
        var pools = new List<string>();
        string Filter(string s) => excludeAmbiguous ? new string(s.Where(c => !Ambiguous.Contains(c)).ToArray()) : s;

        if (includeLower) pools.Add(Filter(Lower));
        if (includeUpper) pools.Add(Filter(Upper));
        if (includeDigits) pools.Add(Filter(Digits));
        if (includeSymbols) pools.Add(Symbols);
        if (pools.Count == 0) pools.Add(Lower);

        string combined = string.Concat(pools);
        var chars = new List<char>(length);
        foreach (var pool in pools)
        {
            if (chars.Count < length)
            {
                chars.Add(pool[RandomNumberGenerator.GetInt32(pool.Length)]);
            }
        }
        while (chars.Count < length)
        {
            chars.Add(combined[RandomNumberGenerator.GetInt32(combined.Length)]);
        }

        // Fisher-Yates shuffle
        for (int i = chars.Count - 1; i > 0; i--)
        {
            int j = RandomNumberGenerator.GetInt32(i + 1);
            (chars[i], chars[j]) = (chars[j], chars[i]);
        }
        return new string(chars.ToArray());
    }

    public static string GeneratePassphrase(int wordCount = 5, string separator = "-", bool includeNumber = true)
    {
        wordCount = Math.Clamp(wordCount, 3, 12);
        var chosen = new List<string>(wordCount);
        for (int i = 0; i < wordCount; i++)
        {
            string w = Words[RandomNumberGenerator.GetInt32(Words.Length)];
            chosen.Add(char.ToUpperInvariant(w[0]) + w[1..]);
        }
        if (includeNumber)
        {
            int idx = RandomNumberGenerator.GetInt32(chosen.Count);
            chosen[idx] += RandomNumberGenerator.GetInt32(10, 99).ToString();
        }
        return string.Join(separator, chosen);
    }
}
