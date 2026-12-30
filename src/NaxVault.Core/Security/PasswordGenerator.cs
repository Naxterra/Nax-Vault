using System.Reflection;
using System.Security.Cryptography;
using System.Text;

namespace NaxVault.Core.Security;

public enum WordLanguage
{
    En,
    De
}

public static class PasswordGenerator
{
    private const string Lower = "abcdefghijklmnopqrstuvwxyz";
    private const string Upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private const string UpperUnambiguous = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    private const string Digits = "0123456789";
    private const string Symbols = "!@#$%^&*-_=+?";
    private const string Ambiguous = "Il1O0";

    private static readonly Lazy<string[]> PassphraseWordsEn = new(() =>
        LoadEmbeddedWordList("NaxVault.Core.Resources.Wordlists.passphrase-en.txt"));

    private static readonly Lazy<string[]> PassphraseWordsDe = new(() =>
        LoadEmbeddedWordList("NaxVault.Core.Resources.Wordlists.passphrase-de.txt"));

    private static readonly string[] UsernameWordsEn =
    [
        "acorn", "amber", "anchor", "anvil", "arrow", "aspen", "atlas", "badge",
        "basalt", "beacon", "birch", "bison", "blade", "blaze", "boulder", "breeze",
        "brook", "canyon", "cedar", "cipher", "cliff", "cloud", "cobalt", "comet",
        "compass", "copper", "coral", "crane", "crest", "crown", "crystal", "delta",
        "drift", "dune", "eagle", "ember", "falcon", "fern", "fjord", "flame",
        "flint", "forest", "forge", "frost", "garnet", "glacier", "granite", "grove",
        "harbor", "hawk", "hazel", "hearth", "heron", "horizon", "iron", "island",
        "ivory", "jade", "jasper", "kestrel", "lagoon", "lantern", "larch", "laurel",
        "linden", "lotus", "lynx", "maple", "marble", "meadow", "mesa", "meteor",
        "mist", "monarch", "nebula", "north", "oak", "obsidian", "onyx", "opal",
        "orbit", "osprey", "otter", "peak", "pebble", "phoenix", "pine", "plume",
        "prism", "pulse", "quartz", "raven", "reef", "ridge", "river", "robin",
        "sable", "sage", "shield", "signal", "silver", "slate", "solar", "spark",
        "spruce", "star", "steel", "stone", "storm", "summit", "swift", "thistle",
        "thunder", "tiger", "timber", "titan", "topaz", "trail", "tundra", "umbra",
        "valley", "valor", "vault", "vector", "velvet", "vertex", "vortex", "walnut",
        "warden", "willow", "wolf", "zenith"
    ];

    // Authentic German words without umlauts or Eszett so generated usernames and passphrases
    // work reliably across all websites, forms, and keyboard layouts.
    private static readonly string[] UsernameWordsDe =
    [
        "adler", "ahorn", "alpen", "amboss", "anker", "apfel", "basalt", "baum",
        "beere", "berg", "biber", "biene", "birke", "blatt", "blitz", "blume",
        "boden", "bogen", "brand", "brise", "buche", "burg", "dachs", "damast",
        "distel", "donner", "dorn", "drache", "drossel", "eiche", "eisen", "elch",
        "erle", "esche", "falke", "farn", "feder", "feld", "felsen", "fichte",
        "fink", "flamme", "flinte", "fluss", "forelle", "forst", "frost", "fuchs",
        "funke", "garten", "geier", "gipfel", "glanz", "gleis", "glut", "gold",
        "granit", "greif", "hafen", "hain", "hammer", "hang", "hasel", "hecht",
        "heide", "helm", "herbst", "hirsch", "holz", "horn", "horst", "igel",
        "insel", "jade", "jagd", "kamm", "kanal", "kante", "kiesel", "kiefer",
        "klang", "klee", "klippe", "komet", "koralle", "korn", "kraft", "kranich",
        "kreis", "krone", "kupfer", "lanze", "laub", "lehm", "licht", "linde",
        "luchs", "marder", "marmor", "mast", "meer", "meise", "mond", "moor",
        "moos", "morgen", "nacht", "nadel", "nebel", "nest", "nord", "opal",
        "otter", "palme", "pappel", "pfad", "pfeil", "pforte", "planet", "quarz",
        "quelle", "rabe", "rauch", "regen", "reif", "rhein", "rinde", "ring",
        "ritter", "roggen", "rose", "rubin", "salbei", "sand", "schiff", "schild",
        "schnee", "schwan", "segel", "seide", "silber", "sonne", "spatz", "speer",
        "sporn", "stahl", "stamm", "stein", "stern", "stier", "strand", "strom",
        "sturm", "tanne", "taube", "teich", "thron", "tiger", "turm", "ufer",
        "ulme", "wald", "weide", "weizen", "welle", "wiese", "wind", "winter",
        "wolf", "wolke", "zeder", "zweig"
    ];

    private static readonly HashSet<string> CommonSubdomains = new(StringComparer.OrdinalIgnoreCase)
    {
        "www", "m", "mobile", "app", "portal", "login", "signin", "auth", "sso",
        "account", "accounts", "id", "my", "mail", "webmail", "shop", "store", "secure"
    };

    private static readonly HashSet<string> SecondLevelTldParts = new(StringComparer.OrdinalIgnoreCase)
    {
        "co", "com", "net", "org", "gov", "edu", "ac", "ne", "or", "gv"
    };

    public static IReadOnlyList<string> GetWordList(WordLanguage language) =>
        language == WordLanguage.De ? PassphraseWordsDe.Value : PassphraseWordsEn.Value;

    public static IReadOnlyList<string> GetUsernameWordList(WordLanguage language) =>
        language == WordLanguage.De ? UsernameWordsDe : UsernameWordsEn;

    private static string[] LoadEmbeddedWordList(string resourceName)
    {
        var assembly = Assembly.GetExecutingAssembly();
        using Stream stream = assembly.GetManifestResourceStream(resourceName)
            ?? throw new InvalidOperationException($"Embedded wordlist resource '{resourceName}' was not found.");
        using var reader = new StreamReader(stream, Encoding.UTF8);
        var words = new List<string>(8000);
        while (reader.ReadLine() is { } line)
        {
            string trimmed = line.Trim();
            if (trimmed.Length > 0)
            {
                words.Add(trimmed);
            }
        }
        return words.ToArray();
    }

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

    public static string GeneratePassphrase(
        int wordCount = 5,
        string separator = "-",
        bool includeNumber = true,
        WordLanguage language = WordLanguage.En)
    {
        wordCount = Math.Clamp(wordCount, 3, 12);
        var words = GetWordList(language);
        var chosen = new List<string>(wordCount);
        for (int i = 0; i < wordCount; i++)
        {
            string w = words[RandomNumberGenerator.GetInt32(words.Count)];
            chosen.Add(char.ToUpperInvariant(w[0]) + w[1..]);
        }
        if (includeNumber)
        {
            int idx = RandomNumberGenerator.GetInt32(chosen.Count);
            chosen[idx] += RandomNumberGenerator.GetInt32(10, 100).ToString();
        }
        return string.Join(separator, chosen);
    }

    public static string GenerateUsername(
        WordLanguage language = WordLanguage.En,
        int wordCount = 2,
        string separator = "-",
        bool includeNumber = true)
    {
        wordCount = Math.Clamp(wordCount, 1, 4);
        var words = GetUsernameWordList(language);
        var chosen = new List<string>(wordCount);
        var usedIndices = new HashSet<int>();

        while (chosen.Count < wordCount)
        {
            int idx = RandomNumberGenerator.GetInt32(words.Count);
            if (!usedIndices.Add(idx)) continue;
            string w = words[idx];
            chosen.Add(char.ToUpperInvariant(w[0]) + w[1..]);
        }

        if (includeNumber)
        {
            int num = wordCount == 1
                ? RandomNumberGenerator.GetInt32(100, 1000)
                : RandomNumberGenerator.GetInt32(10, 100);
            chosen[^1] += num.ToString();
        }

        return string.Join(separator, chosen);
    }

    /// <summary>
    /// Extracts a clean PascalCase service label from a URL, domain, or plain service name
    /// (for example "https://www.hermes.de/paket" -> "Hermes", "login.amazon.co.uk" -> "Amazon").
    /// Returns an empty string if no usable label can be derived.
    /// </summary>
    public static string ExtractWebsiteLabel(string? websiteOrLabel)
    {
        if (string.IsNullOrWhiteSpace(websiteOrLabel)) return string.Empty;

        string trimmed = websiteOrLabel.Trim();
        string candidate = trimmed;

        bool looksLikeUrlOrDomain =
            trimmed.Contains("://", StringComparison.Ordinal) ||
            (!trimmed.Contains(' ') && trimmed.Contains('.'));

        if (looksLikeUrlOrDomain)
        {
            string toParse = trimmed.Contains("://", StringComparison.Ordinal) ? trimmed : "https://" + trimmed;
            if (Uri.TryCreate(toParse, UriKind.Absolute, out var uri) && !string.IsNullOrWhiteSpace(uri.Host))
            {
                if (uri.HostNameType is UriHostNameType.IPv4 or UriHostNameType.IPv6)
                {
                    return string.Empty;
                }

                string[] parts = uri.Host.Split('.', StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length >= 3 &&
                    parts[^1].Length == 2 &&
                    SecondLevelTldParts.Contains(parts[^2]))
                {
                    candidate = parts[^3];
                }
                else if (parts.Length >= 2)
                {
                    candidate = parts[^2];
                }
                else if (parts.Length == 1)
                {
                    candidate = parts[0];
                }

                // If the selected label is somehow still a generic subdomain and a more specific label exists, keep it clean.
                if (parts.Length >= 3 && CommonSubdomains.Contains(candidate))
                {
                    candidate = parts[0];
                }
            }
        }

        // Transliterate German characters and build a clean ASCII PascalCase label.
        var sb = new StringBuilder(candidate.Length);
        bool startOfToken = true;
        foreach (char ch in candidate)
        {
            string? mapped = ch switch
            {
                'ä' or 'Ä' => startOfToken ? "Ae" : "ae",
                'ö' or 'Ö' => startOfToken ? "Oe" : "oe",
                'ü' or 'Ü' => startOfToken ? "Ue" : "ue",
                'ß' => "ss",
                _ => null
            };

            if (mapped is not null)
            {
                sb.Append(mapped);
                startOfToken = false;
                continue;
            }

            if (char.IsAsciiLetterOrDigit(ch))
            {
                sb.Append(startOfToken ? char.ToUpperInvariant(ch) : ch);
                startOfToken = false;
            }
            else
            {
                startOfToken = true;
            }
        }

        string clean = sb.ToString();
        if (clean.Length > 18)
        {
            clean = clean[..18];
        }
        return clean;
    }

    /// <summary>
    /// Generates a website-based username such as "Hermes-XR12" using a clean service label
    /// and a 4-character suffix (2 unambiguous uppercase letters + 2 digits).
    /// </summary>
    public static string GenerateWebsiteUsername(
        string? websiteOrLabel,
        string separator = "-",
        WordLanguage fallbackLanguage = WordLanguage.En)
    {
        string label = ExtractWebsiteLabel(websiteOrLabel);
        if (string.IsNullOrEmpty(label))
        {
            var words = GetUsernameWordList(fallbackLanguage);
            string w = words[RandomNumberGenerator.GetInt32(words.Count)];
            label = char.ToUpperInvariant(w[0]) + w[1..];
        }

        char l1 = UpperUnambiguous[RandomNumberGenerator.GetInt32(UpperUnambiguous.Length)];
        char l2 = UpperUnambiguous[RandomNumberGenerator.GetInt32(UpperUnambiguous.Length)];
        char d1 = Digits[RandomNumberGenerator.GetInt32(Digits.Length)];
        char d2 = Digits[RandomNumberGenerator.GetInt32(Digits.Length)];

        string suffix = new([l1, l2, d1, d2]);
        return string.IsNullOrEmpty(separator) ? $"{label}{suffix}" : $"{label}{separator}{suffix}";
    }
}
