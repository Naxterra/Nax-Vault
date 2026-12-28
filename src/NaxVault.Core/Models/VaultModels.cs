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

    /// <summary>
    /// Creates an isolated deep snapshot of the database so background saves and cloud backups
    /// never race with UI-thread mutations on Entries, CustomFields, or Tags.
    /// </summary>
    public VaultDatabase CreateSnapshot()
    {
        var snap = new VaultDatabase
        {
            DatabaseName = DatabaseName,
            FilePath = FilePath,
            ModifiedUtc = ModifiedUtc,
            RootGroup = CloneGroup(RootGroup, null),
        };
        return snap;
    }

    private static VaultGroup CloneGroup(VaultGroup src, VaultGroup? parent)
    {
        var dst = new VaultGroup
        {
            Uuid = (byte[])src.Uuid.Clone(),
            Name = src.Name,
            IconId = src.IconId,
            Parent = parent,
            CreatedUtc = src.CreatedUtc,
            ModifiedUtc = src.ModifiedUtc,
        };
        foreach (var e in src.Entries)
        {
            dst.Entries.Add(CloneEntry(e, dst));
        }
        foreach (var sub in src.Subgroups)
        {
            dst.Subgroups.Add(CloneGroup(sub, dst));
        }
        return dst;
    }

    private static VaultEntry CloneEntry(VaultEntry src, VaultGroup? parentGroup)
    {
        var dst = new VaultEntry
        {
            Uuid = (byte[])src.Uuid.Clone(),
            Group = parentGroup,
            IconId = src.IconId,
            Title = src.Title,
            Username = src.Username,
            Password = src.Password,
            Url = src.Url,
            Notes = src.Notes,
            Otp = src.Otp,
            CreatedUtc = src.CreatedUtc,
            ModifiedUtc = src.ModifiedUtc,
        };
        dst.Tags.AddRange(src.Tags);
        foreach (var cf in src.CustomFields)
        {
            dst.CustomFields.Add(new CustomField { Key = cf.Key, Value = cf.Value, IsProtected = cf.IsProtected });
        }
        foreach (var att in src.Attachments)
        {
            dst.Attachments.Add(new VaultAttachment { FileName = att.FileName, Data = att.Data });
        }
        foreach (var h in src.History)
        {
            dst.History.Add(CloneEntry(h, null));
        }
        return dst;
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

public sealed class SshKeyInfo
{
    public string PrivateKey { get; init; } = "";
    public string PublicKey { get; init; } = "";
    public string PrivateKeyAttrKey { get; init; } = "";
    public string PublicKeyAttrKey { get; init; } = "";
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
    public List<VaultEntry> History { get; } = [];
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

    public static bool LooksLikeEmail(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return false;
        string s = value.Trim();
        int at = s.IndexOf('@');
        return at > 0 && at < s.Length - 2 && !s.Contains(' ') && s.IndexOf('.', at) > at + 1;
    }

    public CustomField? GetPrimaryEmailField()
    {
        var schema = GetNaxSchema();
        if (schema is not null)
        {
            // Prefer an untitled section's email field first (1Password login E-Mail field), then any section's email field
            var orderedSections = schema.Sections
                .OrderBy(s => string.IsNullOrWhiteSpace(s.Title) ? 0 : 1);
            foreach (var sec in orderedSections)
            {
                foreach (var sf in sec.Fields)
                {
                    if (string.Equals(sf.Type, "email", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(sf.AttrKey))
                    {
                        var cf = CustomFields.FirstOrDefault(f => string.Equals(f.Key, sf.AttrKey, StringComparison.Ordinal));
                        if (cf is not null && !string.IsNullOrWhiteSpace(cf.Value)) return cf;
                    }
                }
            }
        }

        return CustomFields.FirstOrDefault(f =>
            (string.Equals(f.Key, "E-Mail", StringComparison.OrdinalIgnoreCase)
             || string.Equals(f.Key, "Email", StringComparison.OrdinalIgnoreCase)
             || string.Equals(f.Key, "E-Mail-Adresse", StringComparison.OrdinalIgnoreCase)
             || string.Equals(f.Key, "Email Address", StringComparison.OrdinalIgnoreCase))
            && !string.IsNullOrWhiteSpace(f.Value));
    }

    public bool HasTotp => !string.IsNullOrWhiteSpace(Otp) ||
        CustomFields.Any(f => f.Key.StartsWith("otp_", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(f.Value));

    public bool HasPasskey => !string.IsNullOrWhiteSpace(GetCustomField("KPEX_PASSKEY_PRIVATE_KEY_PEM"));

    public bool HasSshKey => GetSshKey() is not null;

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

    public SshKeyInfo? GetSshKey()
    {
        var schema = GetNaxSchema();
        if (schema is not null)
        {
            foreach (var sec in schema.Sections)
            {
                foreach (var sf in sec.Fields)
                {
                    if (string.Equals(sf.Type, "sshKey", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(sf.AttrKey))
                    {
                        string? priv = GetCustomField(sf.AttrKey);
                        if (!string.IsNullOrWhiteSpace(priv))
                        {
                            string pub = !string.IsNullOrEmpty(sf.PubAttrKey) ? (GetCustomField(sf.PubAttrKey) ?? "") : "";
                            return new SshKeyInfo
                            {
                                PrivateKey = priv,
                                PublicKey = pub,
                                PrivateKeyAttrKey = sf.AttrKey,
                                PublicKeyAttrKey = sf.PubAttrKey ?? "",
                            };
                        }
                    }
                }
            }
        }

        var privField = CustomFields.FirstOrDefault(f =>
            !f.Key.StartsWith("KPEX_PASSKEY_", StringComparison.Ordinal)
            && (f.Key.Contains("Private Key", StringComparison.OrdinalIgnoreCase)
                || f.Value.Contains("BEGIN OPENSSH PRIVATE KEY", StringComparison.Ordinal)
                || f.Value.Contains("BEGIN RSA PRIVATE KEY", StringComparison.Ordinal)
                || f.Value.Contains("BEGIN EC PRIVATE KEY", StringComparison.Ordinal))
            && !string.IsNullOrWhiteSpace(f.Value));

        if (privField is null) return null;

        var pubField = CustomFields.FirstOrDefault(f =>
            f.Key.Contains("Public Key", StringComparison.OrdinalIgnoreCase)
            || f.Value.TrimStart().StartsWith("ssh-", StringComparison.Ordinal)
            || f.Value.TrimStart().StartsWith("ecdsa-sha2-", StringComparison.Ordinal));

        return new SshKeyInfo
        {
            PrivateKey = privField.Value,
            PublicKey = pubField?.Value ?? "",
            PrivateKeyAttrKey = privField.Key,
            PublicKeyAttrKey = pubField?.Key ?? "",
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
