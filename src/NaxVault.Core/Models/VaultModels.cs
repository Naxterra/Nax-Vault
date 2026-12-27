using System.Text.Json;
using System.Text.Json.Serialization;

namespace NaxVault.Core.Models;

public sealed class VaultDatabase
{
    public string DatabaseName { get; set; } = "Nax-Vault";
    public string? FilePath { get; set; }
    public VaultGroup RootGroup { get; set; } = new() { Name = "Root" };
    public DateTimeOffset ModifiedUtc { get; set; } = DateTimeOffset.UtcNow;

    public IEnumerable<VaultEntry> AllEntries()
    {
        return EnumerateEntries(RootGroup);
    }

    public int RenameCategory(string oldCategory, string newCategory)
    {
        string target = newCategory.Trim();
        if (string.IsNullOrWhiteSpace(target) || string.Equals(oldCategory, target, StringComparison.OrdinalIgnoreCase))
        {
            return 0;
        }
        int changed = 0;
        foreach (var entry in AllEntries().Where(e => string.Equals(e.CategoryName, oldCategory, StringComparison.OrdinalIgnoreCase)).ToList())
        {
            var newGroup = GetOrCreateGroupPath(entry.VaultName, target);
            entry.Group?.Entries.Remove(entry);
            entry.Group = newGroup;
            newGroup.Entries.Add(entry);
            var schema = entry.GetNaxSchema();
            if (schema is not null)
            {
                schema.CategoryName = target;
                entry.SetCustomField("NAX_SCHEMA_V1", JsonSerializer.Serialize(schema), true);
            }
            entry.ModifiedUtc = DateTimeOffset.UtcNow;
            changed++;
        }
        PruneEmptyGroups(RootGroup);
        return changed;
    }

    public int DeleteCategory(string categoryName, string fallbackCategory = "Logins")
    {
        if (string.Equals(categoryName, fallbackCategory, StringComparison.OrdinalIgnoreCase))
        {
            return 0;
        }
        return RenameCategory(categoryName, fallbackCategory);
    }

    public int RenameTag(string oldTag, string newTag)
    {
        string target = newTag.Trim().TrimStart('#');
        if (string.IsNullOrWhiteSpace(target) || string.Equals(oldTag, target, StringComparison.OrdinalIgnoreCase))
        {
            return 0;
        }
        int changed = 0;
        foreach (var entry in AllEntries())
        {
            int idx = entry.Tags.FindIndex(t => string.Equals(t, oldTag, StringComparison.OrdinalIgnoreCase));
            if (idx >= 0)
            {
                entry.Tags.RemoveAt(idx);
                if (!entry.Tags.Any(t => string.Equals(t, target, StringComparison.OrdinalIgnoreCase)))
                {
                    entry.Tags.Insert(idx, target);
                }
                entry.ModifiedUtc = DateTimeOffset.UtcNow;
                changed++;
            }
        }
        return changed;
    }

    public int DeleteTag(string tagName)
    {
        int changed = 0;
        foreach (var entry in AllEntries())
        {
            int removed = entry.Tags.RemoveAll(t => string.Equals(t, tagName, StringComparison.OrdinalIgnoreCase));
            if (removed > 0)
            {
                entry.ModifiedUtc = DateTimeOffset.UtcNow;
                changed++;
            }
        }
        return changed;
    }

    private static void PruneEmptyGroups(VaultGroup parent)
    {
        for (int i = parent.Subgroups.Count - 1; i >= 0; i--)
        {
            var sub = parent.Subgroups[i];
            PruneEmptyGroups(sub);
            if (sub.Entries.Count == 0 && sub.Subgroups.Count == 0)
            {
                parent.Subgroups.RemoveAt(i);
            }
        }
    }

    private static IEnumerable<VaultEntry> EnumerateEntries(VaultGroup group)
    {
        foreach (var entry in group.Entries)
        {
            yield return entry;
        }
        foreach (var sub in group.Subgroups)
        {
            foreach (var entry in EnumerateEntries(sub))
            {
                yield return entry;
            }
        }
    }

    public VaultGroup GetOrCreateGroupPath(params string[] names)
    {
        var current = RootGroup;
        foreach (var rawName in names)
        {
            var name = string.IsNullOrWhiteSpace(rawName) ? "General" : rawName.Trim();
            var next = current.Subgroups.FirstOrDefault(g => string.Equals(g.Name, name, StringComparison.OrdinalIgnoreCase));
            if (next is null)
            {
                next = new VaultGroup { Name = name, Parent = current };
                current.Subgroups.Add(next);
            }
            current = next;
        }
        return current;
    }
}

public sealed class VaultGroup
{
    public byte[] Uuid { get; set; } = Guid.NewGuid().ToByteArray();
    public string Name { get; set; } = "Group";
    public int IconId { get; set; } = 48;
    public VaultGroup? Parent { get; set; }
    public List<VaultGroup> Subgroups { get; } = [];
    public List<VaultEntry> Entries { get; } = [];
    public DateTimeOffset CreatedUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset ModifiedUtc { get; set; } = DateTimeOffset.UtcNow;

    public string FullPath
    {
        get
        {
            var parts = new Stack<string>();
            var cur = this;
            while (cur is not null && cur.Parent is not null)
            {
                parts.Push(cur.Name);
                cur = cur.Parent;
            }
            return string.Join(" / ", parts);
        }
    }
}

public sealed class CustomField
{
    public string Key { get; set; } = "";
    public string Value { get; set; } = "";
    public bool IsProtected { get; set; }
}

public sealed class VaultAttachment
{
    public string FileName { get; set; } = "";
    public byte[] Data { get; set; } = [];
}

public sealed class PasskeyInfo
{
    public string CredentialId { get; init; } = "";
    public string PrivateKeyPem { get; init; } = "";
    public string RelyingParty { get; init; } = "";
    public string Username { get; init; } = "";
    public string UserHandle { get; init; } = "";
    public string BackupEligible { get; init; } = "1";
    public string BackupState { get; init; } = "1";
}

public sealed class VaultEntry
{
    public byte[] Uuid { get; set; } = Guid.NewGuid().ToByteArray();
    public VaultGroup? Group { get; set; }
    public int IconId { get; set; }
    public string Title { get; set; } = "Untitled";
    public string Username { get; set; } = "";
    public string Password { get; set; } = "";
    public string Url { get; set; } = "";
    public string Notes { get; set; } = "";
    public string Otp { get; set; } = "";
    public List<string> Tags { get; } = [];
    public List<CustomField> CustomFields { get; } = [];
    public List<VaultAttachment> Attachments { get; } = [];
    public DateTimeOffset CreatedUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset ModifiedUtc { get; set; } = DateTimeOffset.UtcNow;

    public string? GetCustomField(string key) =>
        CustomFields.FirstOrDefault(f => string.Equals(f.Key, key, StringComparison.Ordinal))?.Value;

    public void SetCustomField(string key, string value, bool isProtected = false)
    {
        var existing = CustomFields.FirstOrDefault(f => string.Equals(f.Key, key, StringComparison.Ordinal));
        if (existing is not null)
        {
            existing.Value = value;
            existing.IsProtected = isProtected;
            return;
        }
        CustomFields.Add(new CustomField { Key = key, Value = value, IsProtected = isProtected });
    }

    public bool HasTotp => !string.IsNullOrWhiteSpace(Otp) ||
        CustomFields.Any(f => f.Key.StartsWith("otp_", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(f.Value));

    public bool HasPasskey => !string.IsNullOrWhiteSpace(GetCustomField("KPEX_PASSKEY_PRIVATE_KEY_PEM"));

    public bool HasAttachments => Attachments.Count > 0;

    public bool IsArchived
    {
        get => string.Equals(GetCustomField("NAX_ARCHIVED"), "1", StringComparison.Ordinal);
        set
        {
            if (value)
            {
                SetCustomField("NAX_ARCHIVED", "1", false);
            }
            else
            {
                CustomFields.RemoveAll(f => string.Equals(f.Key, "NAX_ARCHIVED", StringComparison.Ordinal));
            }
        }
    }

    public bool IsWifiOrRouter
    {
        get
        {
            if (CategoryName.Contains("Router", StringComparison.OrdinalIgnoreCase)
                || CategoryName.Contains("Wi-Fi", StringComparison.OrdinalIgnoreCase)
                || CategoryName.Contains("WLAN", StringComparison.OrdinalIgnoreCase)
                || Title.Contains("Wi-Fi", StringComparison.OrdinalIgnoreCase)
                || Title.Contains("WLAN", StringComparison.OrdinalIgnoreCase)
                || Title.Contains("Fritz", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            return CustomFields.Any(f =>
                f.Key.Contains("SSID", StringComparison.OrdinalIgnoreCase)
                || f.Key.Contains("Network Name", StringComparison.OrdinalIgnoreCase)
                || f.Key.Contains("Netzwerkname", StringComparison.OrdinalIgnoreCase)
                || f.Key.Contains("Wireless Network", StringComparison.OrdinalIgnoreCase));
        }
    }

    public (string Ssid, string Password, string AuthType)? GetWifiCredentials()
    {
        if (!IsWifiOrRouter) return null;

        string? ssid = CustomFields.FirstOrDefault(f =>
            f.Key.Contains("SSID", StringComparison.OrdinalIgnoreCase)
            || f.Key.Contains("Network Name", StringComparison.OrdinalIgnoreCase)
            || f.Key.Contains("Netzwerkname", StringComparison.OrdinalIgnoreCase)
            || f.Key.Contains("Wireless Network", StringComparison.OrdinalIgnoreCase))?.Value;

        if (string.IsNullOrWhiteSpace(ssid))
        {
            ssid = !string.IsNullOrWhiteSpace(Username) ? Username : Title;
        }

        string? pass = CustomFields.FirstOrDefault(f =>
            f.Key.Contains("Wireless Network Password", StringComparison.OrdinalIgnoreCase)
            || f.Key.Contains("Wi-Fi Password", StringComparison.OrdinalIgnoreCase)
            || f.Key.Contains("WLAN", StringComparison.OrdinalIgnoreCase) && f.Key.Contains("Pass", StringComparison.OrdinalIgnoreCase))?.Value;

        if (string.IsNullOrWhiteSpace(pass))
        {
            pass = CustomFields.FirstOrDefault(f =>
                f.Key.Contains("Password", StringComparison.OrdinalIgnoreCase)
                || f.Key.Contains("Passwort", StringComparison.OrdinalIgnoreCase)
                || f.Key.Contains("Key", StringComparison.OrdinalIgnoreCase) && f.IsProtected)?.Value;
        }
        if (string.IsNullOrWhiteSpace(pass))
        {
            pass = Password;
        }

        string? secRaw = CustomFields.FirstOrDefault(f =>
            f.Key.Contains("Security", StringComparison.OrdinalIgnoreCase)
            || f.Key.Contains("Sicherheit", StringComparison.OrdinalIgnoreCase))?.Value;

        string auth = "WPA";
        if (string.IsNullOrEmpty(pass))
        {
            auth = "nopass";
        }
        else if (secRaw is not null && secRaw.Contains("WEP", StringComparison.OrdinalIgnoreCase))
        {
            auth = "WEP";
        }

        return (ssid.Trim(), pass ?? "", auth);
    }

    public static string BuildWifiQrPayload(string ssid, string password, string authType = "WPA")
    {
        static string Escape(string s) => s
            .Replace("\\", "\\\\")
            .Replace(";", "\\;")
            .Replace(",", "\\,")
            .Replace("\"", "\\\"")
            .Replace(":", "\\:");

        string auth = string.IsNullOrEmpty(password) ? "nopass" : authType;
        return $"WIFI:T:{auth};S:{Escape(ssid)};P:{Escape(password)};;";
    }

    public PasskeyInfo? GetPasskey()
    {
        var pem = GetCustomField("KPEX_PASSKEY_PRIVATE_KEY_PEM");
        if (string.IsNullOrWhiteSpace(pem))
        {
            return null;
        }
        return new PasskeyInfo
        {
            CredentialId = GetCustomField("KPEX_PASSKEY_CREDENTIAL_ID") ?? "",
            PrivateKeyPem = pem,
            RelyingParty = GetCustomField("KPEX_PASSKEY_RELYING_PARTY") ?? "",
            Username = GetCustomField("KPEX_PASSKEY_USERNAME") ?? "",
            UserHandle = GetCustomField("KPEX_PASSKEY_USER_HANDLE") ?? "",
            BackupEligible = GetCustomField("KPEX_PASSKEY_FLAG_BE") ?? "1",
            BackupState = GetCustomField("KPEX_PASSKEY_FLAG_BS") ?? "1",
        };
    }

    public NaxSchemaDocument? GetNaxSchema()
    {
        var raw = GetCustomField("NAX_SCHEMA_V1");
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }
        try
        {
            return JsonSerializer.Deserialize<NaxSchemaDocument>(raw);
        }
        catch
        {
            return null;
        }
    }

    public string CategoryName
    {
        get
        {
            var schema = GetNaxSchema();
            if (!string.IsNullOrWhiteSpace(schema?.CategoryName))
            {
                return schema.CategoryName;
            }
            return Group?.Name ?? "Logins";
        }
    }

    public string VaultName
    {
        get
        {
            var schema = GetNaxSchema();
            if (!string.IsNullOrWhiteSpace(schema?.VaultName))
            {
                return schema.VaultName;
            }
            var cur = Group;
            while (cur?.Parent is not null && cur.Parent.Parent is not null)
            {
                cur = cur.Parent;
            }
            return cur?.Name ?? "Default Vault";
        }
    }
}

public sealed class NaxSchemaDocument
{
    [JsonPropertyName("version")] public int Version { get; set; } = 1;
    [JsonPropertyName("source")] public string Source { get; set; } = "nax-vault";
    [JsonPropertyName("itemUuid")] public string? ItemUuid { get; set; }
    [JsonPropertyName("vaultName")] public string? VaultName { get; set; }
    [JsonPropertyName("categoryUuid")] public string? CategoryUuid { get; set; }
    [JsonPropertyName("categoryName")] public string? CategoryName { get; set; }
    [JsonPropertyName("extraUrls")] public List<string> ExtraUrls { get; set; } = [];
    [JsonPropertyName("extraLoginFields")] public List<NaxExtraLoginField> ExtraLoginFields { get; set; } = [];
    [JsonPropertyName("sections")] public List<NaxSection> Sections { get; set; } = [];
}

public sealed class NaxExtraLoginField
{
    [JsonPropertyName("label")] public string Label { get; set; } = "";
    [JsonPropertyName("fieldType")] public string FieldType { get; set; } = "T";
    [JsonPropertyName("attrKey")] public string AttrKey { get; set; } = "";
}

public sealed class NaxSection
{
    [JsonPropertyName("title")] public string Title { get; set; } = "";
    [JsonPropertyName("fields")] public List<NaxSectionField> Fields { get; set; } = [];
}

public sealed class NaxSectionField
{
    [JsonPropertyName("title")] public string Title { get; set; } = "";
    [JsonPropertyName("type")] public string Type { get; set; } = "string";
    [JsonPropertyName("attrKey")] public string? AttrKey { get; set; }
    [JsonPropertyName("pubAttrKey")] public string? PubAttrKey { get; set; }
    [JsonPropertyName("fileName")] public string? FileName { get; set; }
}
