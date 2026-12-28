using System.IO.Compression;
using System.Text.Json;
using System.Text.RegularExpressions;
using NaxVault.Core.Models;

namespace NaxVault.Core.Import;

public sealed class ImportReport
{
    public int Vaults { get; set; }
    public int PuxItems { get; set; }
    public int SectionsPreserved { get; set; }
    public int TotpsPreserved { get; set; }
    public int AttachmentsEmbedded { get; set; }
    public int AttachmentsMissing { get; set; }
    public int PasskeysTotal { get; set; }
    public int PasskeysAttached { get; set; }
    public int PasskeysSibling { get; set; }
    public int PasskeysStandalone { get; set; }
}

public static partial class VaultImporter
{
    private static readonly Dictionary<string, string> CategoryNames = new(StringComparer.Ordinal)
    {
        ["001"] = "Logins",
        ["002"] = "Credit Cards",
        ["003"] = "Secure Notes",
        ["004"] = "Identities",
        ["005"] = "Passwords",
        ["006"] = "Documents",
        ["100"] = "Software Licenses",
        ["101"] = "Bank Accounts",
        ["102"] = "Databases",
        ["103"] = "Driver Licenses",
        ["104"] = "Outdoor Licenses",
        ["105"] = "Memberships",
        ["106"] = "Passports",
        ["107"] = "Reward Programs",
        ["108"] = "Social Security Numbers",
        ["109"] = "Wireless Routers",
        ["110"] = "Servers",
        ["111"] = "Email Accounts",
        ["112"] = "API Credentials",
        ["113"] = "Medical Records",
        ["114"] = "SSH Keys",
        ["115"] = "Crypto Wallets",
    };

    public static (VaultDatabase Database, ImportReport Report) ImportFromNaxVaultJson(string naxJsonPath)
    {
        var db = new VaultDatabase { DatabaseName = "Nax-Vault" };
        var report = new ImportReport { Vaults = 1 };

        using var doc = JsonDocument.Parse(File.ReadAllText(naxJsonPath));
        var root = doc.RootElement;
        if (!root.TryGetProperty("entries", out var entriesEl) || entriesEl.ValueKind != JsonValueKind.Array)
        {
            throw new InvalidDataException("Not a valid Nax-Vault JSON export (missing entries array).");
        }

        foreach (var item in entriesEl.EnumerateArray())
        {
            report.PuxItems++;
            string vaultName = GetStr(item, "vault");
            if (vaultName.Length == 0) vaultName = "Personal";
            string catName = GetStr(item, "category");
            if (catName.Length == 0) catName = "Logins";

            var grp = db.GetOrCreateGroupPath(vaultName, catName);
            var entry = new VaultEntry
            {
                Group = grp,
                Title = GetStr(item, "title") is { Length: > 0 } t ? t : "Untitled",
                Username = GetStr(item, "username"),
                Password = GetStr(item, "password"),
                Url = GetStr(item, "url"),
                Otp = GetStr(item, "otp"),
                Notes = GetStr(item, "notes"),
            };

            if (!string.IsNullOrWhiteSpace(entry.Otp)) report.TotpsPreserved++;

            if (item.TryGetProperty("archived", out var archEl) && archEl.ValueKind == JsonValueKind.True)
            {
                entry.IsArchived = true;
            }

            if (item.TryGetProperty("tags", out var tagsEl) && tagsEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var tag in tagsEl.EnumerateArray())
                {
                    if (tag.GetString() is { Length: > 0 } ts) entry.Tags.Add(ts);
                }
            }

            if (item.TryGetProperty("customFields", out var cfEl) && cfEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var f in cfEl.EnumerateArray())
                {
                    string k = GetStr(f, "key");
                    string v = GetStr(f, "value");
                    bool prot = f.TryGetProperty("isProtected", out var pe) && pe.ValueKind == JsonValueKind.True;
                    if (k.Length > 0) entry.SetCustomField(UniqueKey(entry, k), v, prot);
                }
            }

            if (item.TryGetProperty("passkey", out var pkEl) && pkEl.ValueKind == JsonValueKind.Object)
            {
                string pem = GetStr(pkEl, "privateKeyPem");
                if (pem.Length > 0)
                {
                    report.PasskeysTotal++;
                    report.PasskeysAttached++;
                    entry.SetCustomField("KPEX_PASSKEY_CREDENTIAL_ID", GetStr(pkEl, "credentialId"), false);
                    entry.SetCustomField("KPEX_PASSKEY_PRIVATE_KEY_PEM", pem, true);
                    entry.SetCustomField("KPEX_PASSKEY_RELYING_PARTY", GetStr(pkEl, "relyingParty"), false);
                    entry.SetCustomField("KPEX_PASSKEY_USERNAME", GetStr(pkEl, "username"), false);
                    entry.SetCustomField("KPEX_PASSKEY_USER_HANDLE", GetStr(pkEl, "userHandle"), false);
                    entry.SetCustomField("KPEX_PASSKEY_FLAG_BE", GetStr(pkEl, "backupEligible") is { Length: > 0 } be ? be : "1", false);
                    entry.SetCustomField("KPEX_PASSKEY_FLAG_BS", GetStr(pkEl, "backupState") is { Length: > 0 } bs ? bs : "1", false);
                }
            }

            if (item.TryGetProperty("attachments", out var attEl) && attEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var a in attEl.EnumerateArray())
                {
                    string fname = GetStr(a, "fileName");
                    string b64 = GetStr(a, "dataBase64");
                    if (fname.Length > 0 && b64.Length > 0)
                    {
                        try
                        {
                            AddUniqueAttachment(entry, fname, Convert.FromBase64String(b64));
                            report.AttachmentsEmbedded++;
                        }
                        catch (FormatException) { }
                    }
                }
            }

            grp.Entries.Add(entry);
        }

        return (db, report);
    }

    public static (VaultDatabase Database, ImportReport Report) ImportFromBitwardenJson(string bitwardenJsonPath)
    {
        var db = new VaultDatabase { DatabaseName = "Nax-Vault" };
        var report = new ImportReport();

        using var doc = JsonDocument.Parse(File.ReadAllText(bitwardenJsonPath));
        var root = doc.RootElement;

        var folders = new Dictionary<string, string>(StringComparer.Ordinal);
        if (root.TryGetProperty("folders", out var foldersEl) && foldersEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var f in foldersEl.EnumerateArray())
            {
                string id = GetStr(f, "id");
                string name = GetStr(f, "name");
                if (id.Length > 0 && name.Length > 0) folders[id] = name;
            }
        }

        if (!root.TryGetProperty("items", out var itemsEl) || itemsEl.ValueKind != JsonValueKind.Array)
        {
            return (db, report);
        }

        report.Vaults = 1;
        foreach (var item in itemsEl.EnumerateArray())
        {
            report.PuxItems++;
            int typeCode = item.TryGetProperty("type", out var tEl) && tEl.TryGetInt32(out int tc) ? tc : 1;
            string catName = typeCode switch
            {
                2 => "Secure Notes",
                3 => "Credit Cards",
                4 => "Identities",
                _ => "Logins",
            };

            string folderId = GetStr(item, "folderId");
            string vaultName = (folderId.Length > 0 && folders.TryGetValue(folderId, out var fn)) ? fn : "Bitwarden";
            var group = db.GetOrCreateGroupPath(vaultName, catName);

            var entry = new VaultEntry
            {
                Group = group,
                Title = GetStr(item, "name").Trim() is { Length: > 0 } t ? t : "Untitled",
                Notes = GetStr(item, "notes"),
            };

            if (item.TryGetProperty("login", out var login) && login.ValueKind == JsonValueKind.Object)
            {
                entry.Username = GetStr(login, "username");
                entry.Password = GetStr(login, "password");

                string totp = GetStr(login, "totp").Trim();
                if (totp.Length > 0)
                {
                    entry.Otp = totp.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase)
                        ? totp
                        : $"otpauth://totp/Bitwarden?secret={totp}";
                    report.TotpsPreserved++;
                }

                if (login.TryGetProperty("uris", out var uris) && uris.ValueKind == JsonValueKind.Array)
                {
                    var urlList = new List<string>();
                    foreach (var u in uris.EnumerateArray())
                    {
                        string uri = GetStr(u, "uri").Trim();
                        if (uri.Length > 0 && !urlList.Contains(uri)) urlList.Add(uri);
                    }
                    if (urlList.Count > 0) entry.Url = urlList[0];
                    for (int i = 1; i < urlList.Count; i++)
                    {
                        entry.SetCustomField($"KP2A_URL_{i}", urlList[i], false);
                    }
                }

                if (login.TryGetProperty("fido2Credentials", out var creds) && creds.ValueKind == JsonValueKind.Array)
                {
                    int pkIndex = 0;
                    foreach (var c in creds.EnumerateArray())
                    {
                        report.PasskeysTotal++;
                        var pk = new BitwardenPasskey
                        {
                            CredentialId = NormalizeCredentialId(GetStr(c, "credentialId")),
                            PrivateKeyPem = KeyValueToRfc7468Pem(GetStr(c, "keyValue")),
                            RelyingParty = GetStr(c, "rpId").Trim(),
                            Username = GetStr(c, "userName").Trim(),
                            UserHandle = NormalizeUserHandle(GetStr(c, "userHandle")),
                            SourceTitle = entry.Title,
                        };
                        if (pkIndex == 0)
                        {
                            AttachPasskey(entry, pk);
                            report.PasskeysAttached++;
                        }
                        else
                        {
                            var sib = new VaultEntry
                            {
                                Group = group,
                                Title = $"{entry.Title} (Passkey {pkIndex + 1})",
                                Username = pk.Username,
                                Url = pk.RelyingParty.Length > 0 ? $"https://{pk.RelyingParty}" : entry.Url,
                                Notes = "Additional passkey imported from Bitwarden.",
                            };
                            AttachPasskey(sib, pk);
                            group.Entries.Add(sib);
                            report.PasskeysSibling++;
                        }
                        pkIndex++;
                    }
                }
            }

            if (item.TryGetProperty("card", out var card) && card.ValueKind == JsonValueKind.Object)
            {
                AddIfNonEmpty(entry, "Cardholder Name", GetStr(card, "cardholderName"), false);
                AddIfNonEmpty(entry, "Brand", GetStr(card, "brand"), false);
                AddIfNonEmpty(entry, "Card Number", GetStr(card, "number"), true);
                AddIfNonEmpty(entry, "Expiration", $"{GetStr(card, "expMonth")}/{GetStr(card, "expYear")}".Trim('/'), false);
                AddIfNonEmpty(entry, "Security Code", GetStr(card, "code"), true);
            }

            if (item.TryGetProperty("identity", out var ident) && ident.ValueKind == JsonValueKind.Object)
            {
                string fullName = string.Join(" ", new[] { GetStr(ident, "title"), GetStr(ident, "firstName"), GetStr(ident, "middleName"), GetStr(ident, "lastName") }.Where(s => s.Length > 0));
                AddIfNonEmpty(entry, "Full Name", fullName, false);
                AddIfNonEmpty(entry, "Email", GetStr(ident, "email"), false);
                AddIfNonEmpty(entry, "Phone", GetStr(ident, "phone"), false);
                AddIfNonEmpty(entry, "Company", GetStr(ident, "company"), false);
                AddIfNonEmpty(entry, "Address", string.Join(", ", new[] { GetStr(ident, "address1"), GetStr(ident, "city"), GetStr(ident, "state"), GetStr(ident, "postalCode"), GetStr(ident, "country") }.Where(s => s.Length > 0)), false);
                AddIfNonEmpty(entry, "Passport Number", GetStr(ident, "passportNumber"), true);
                AddIfNonEmpty(entry, "License Number", GetStr(ident, "licenseNumber"), true);
                AddIfNonEmpty(entry, "SSN", GetStr(ident, "ssn"), true);
            }

            if (item.TryGetProperty("fields", out var fieldsEl) && fieldsEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var f in fieldsEl.EnumerateArray())
                {
                    string fname = GetStr(f, "name").Trim();
                    string fval = GetStr(f, "value");
                    int ftype = f.TryGetProperty("type", out var ftEl) && ftEl.TryGetInt32(out int ft) ? ft : 0;
                    if (fname.Length > 0 && fval.Length > 0)
                    {
                        string key = UniqueKey(entry, fname);
                        entry.SetCustomField(key, fval, ftype == 1);
                    }
                }
            }

            group.Entries.Add(entry);
        }

        return (db, report);
    }

    public static int MergeInto(VaultDatabase target, VaultDatabase source)
    {
        int added = 0;
        foreach (var entry in source.AllEntries().ToList())
        {
            var destGroup = target.GetOrCreateGroupPath(entry.VaultName, entry.CategoryName);
            entry.Group?.Entries.Remove(entry);
            entry.Group = destGroup;
            destGroup.Entries.Add(entry);
            added++;
        }
        return added;
    }

    private static void AddIfNonEmpty(VaultEntry entry, string label, string value, bool protect)
    {
        if (!string.IsNullOrWhiteSpace(value))
        {
            entry.SetCustomField(UniqueKey(entry, label), value.Trim(), protect);
        }
    }

    public static (VaultDatabase Database, ImportReport Report) ImportFrom1PuxAndBitwarden(string puxPath, string? bitwardenJsonPath)
    {
        var db = new VaultDatabase { DatabaseName = "Nax-Vault" };
        var report = new ImportReport();

        var passkeys = bitwardenJsonPath is not null ? ParseBitwardenPasskeys(bitwardenJsonPath) : [];
        report.PasskeysTotal = passkeys.Count;

        var indexed = new List<IndexedEntry>();

        using var archive = ZipFile.OpenRead(puxPath);
        var zipFilesByDocId = new Dictionary<string, ZipArchiveEntry>(StringComparer.Ordinal);
        foreach (var ze in archive.Entries)
        {
            if (ze.FullName.StartsWith("files/", StringComparison.Ordinal) && !ze.FullName.EndsWith('/'))
            {
                string baseName = ze.FullName["files/".Length..];
                string docId = baseName.Split("__", 2)[0];
                zipFilesByDocId[docId] = ze;
            }
        }

        var dataEntry = archive.GetEntry("export.data") ?? throw new InvalidDataException("Missing export.data inside .1pux archive.");
        using var dataStream = dataEntry.Open();
        using var jsonDoc = JsonDocument.Parse(dataStream);

        if (jsonDoc.RootElement.TryGetProperty("accounts", out var accountsEl))
        {
            foreach (var acc in accountsEl.EnumerateArray())
            {
                if (!acc.TryGetProperty("vaults", out var vaultsEl)) continue;
                foreach (var vault in vaultsEl.EnumerateArray())
                {
                    report.Vaults++;
                    string vaultName = vault.TryGetProperty("attrs", out var attrsEl) && attrsEl.TryGetProperty("name", out var vnEl)
                        ? vnEl.GetString() ?? "Default Vault"
                        : "Default Vault";

                    if (!vault.TryGetProperty("items", out var itemsEl)) continue;
                    foreach (var item in itemsEl.EnumerateArray())
                    {
                        report.PuxItems++;
                        string catUuid = item.TryGetProperty("categoryUuid", out var cu) ? cu.GetString() ?? "001" : "001";
                        string catName = CategoryNames.GetValueOrDefault(catUuid, $"Category {catUuid}");
                        var group = db.GetOrCreateGroupPath(vaultName, catName);

                        var entry = new VaultEntry { Group = group };
                        var schema = new NaxSchemaDocument
                        {
                            Source = "1pux",
                            ItemUuid = item.TryGetProperty("uuid", out var iu) ? iu.GetString() : null,
                            VaultName = vaultName,
                            CategoryUuid = catUuid,
                            CategoryName = catName,
                        };

                        var allUrls = new List<string>();
                        if (item.TryGetProperty("overview", out var ov))
                        {
                            entry.Title = (ov.TryGetProperty("title", out var t) ? t.GetString() : null)?.Trim() is { Length: > 0 } title ? title : "Untitled";
                            if (ov.TryGetProperty("url", out var u) && u.GetString() is { Length: > 0 } uStr)
                            {
                                allUrls.Add(uStr.Trim());
                            }
                            if (ov.TryGetProperty("urls", out var urlsEl) && urlsEl.ValueKind == JsonValueKind.Array)
                            {
                                foreach (var uo in urlsEl.EnumerateArray())
                                {
                                    if (uo.TryGetProperty("url", out var uu) && uu.GetString() is { Length: > 0 } uuStr)
                                    {
                                        string clean = uuStr.Trim();
                                        if (!allUrls.Contains(clean)) allUrls.Add(clean);
                                    }
                                }
                            }
                            if (ov.TryGetProperty("tags", out var tagsEl) && tagsEl.ValueKind == JsonValueKind.Array)
                            {
                                foreach (var tag in tagsEl.EnumerateArray())
                                {
                                    if (tag.GetString() is { Length: > 0 } ts) entry.Tags.Add(ts);
                                }
                            }
                        }

                        if (allUrls.Count > 0) entry.Url = allUrls[0];
                        for (int i = 1; i < allUrls.Count; i++)
                        {
                            entry.SetCustomField($"KP2A_URL_{i}", allUrls[i], false);
                            schema.ExtraUrls.Add(allUrls[i]);
                        }

                        var candidateUsers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                        if (item.TryGetProperty("details", out var det))
                        {
                            if (det.TryGetProperty("notesPlain", out var np)) entry.Notes = np.GetString() ?? "";

                            if (det.TryGetProperty("loginFields", out var lfs) && lfs.ValueKind == JsonValueKind.Array)
                            {
                                var lfList = lfs.EnumerateArray().ToList();
                                var usedIdx = new HashSet<int>();

                                for (int i = 0; i < lfList.Count; i++)
                                {
                                    string des = GetStr(lfList[i], "designation");
                                    string val = GetStr(lfList[i], "value");
                                    if (des == "username" && val.Length > 0)
                                    {
                                        entry.Username = val;
                                        usedIdx.Add(i);
                                        break;
                                    }
                                }
                                if (entry.Username.Length == 0)
                                {
                                    for (int i = 0; i < lfList.Count; i++)
                                    {
                                        string ft = GetStr(lfList[i], "fieldType");
                                        string val = GetStr(lfList[i], "value");
                                        if (ft is "E" or "T" && val.Length > 0)
                                        {
                                            entry.Username = val;
                                            usedIdx.Add(i);
                                            break;
                                        }
                                    }
                                }
                                for (int i = 0; i < lfList.Count; i++)
                                {
                                    string des = GetStr(lfList[i], "designation");
                                    string val = GetStr(lfList[i], "value");
                                    if (des == "password" && val.Length > 0)
                                    {
                                        entry.Password = val;
                                        usedIdx.Add(i);
                                        break;
                                    }
                                }
                                if (entry.Password.Length == 0)
                                {
                                    for (int i = 0; i < lfList.Count; i++)
                                    {
                                        string ft = GetStr(lfList[i], "fieldType");
                                        string val = GetStr(lfList[i], "value");
                                        if (ft == "P" && val.Length > 0)
                                        {
                                            entry.Password = val;
                                            usedIdx.Add(i);
                                            break;
                                        }
                                    }
                                }

                                if (entry.Username.Length > 0) candidateUsers.Add(entry.Username.Trim());

                                for (int i = 0; i < lfList.Count; i++)
                                {
                                    string val = GetStr(lfList[i], "value");
                                    string ft = GetStr(lfList[i], "fieldType");
                                    string des = GetStr(lfList[i], "designation");
                                    if ((des == "username" || ft == "E") && val.Length > 0) candidateUsers.Add(val.Trim());
                                    if (usedIdx.Contains(i) || val.Length == 0) continue;
                                    // Skip non-credential HTML form controls (checkboxes, radios, buttons, image inputs) that 1Password hides in its UI
                                    if (ft is "C" or "R" or "B" or "I") continue;

                                    string label = GetStr(lfList[i], "name");
                                    if (label.Length == 0) label = GetStr(lfList[i], "id");
                                    if (label.Length == 0) label = $"Login Field {i + 1}";
                                    string key = UniqueKey(entry, label);
                                    entry.SetCustomField(key, val, ft == "P");
                                    schema.ExtraLoginFields.Add(new NaxExtraLoginField { Label = label, FieldType = ft, AttrKey = key });
                                }
                            }

                            if (det.TryGetProperty("documentAttributes", out var da) && da.ValueKind == JsonValueKind.Object)
                            {
                                string docId = GetStr(da, "documentId");
                                if (docId.Length > 0)
                                {
                                    if (zipFilesByDocId.TryGetValue(docId, out var ze))
                                    {
                                        string fname = GetStr(da, "fileName");
                                        if (fname.Length == 0) fname = Path.GetFileName(ze.FullName);
                                        AddUniqueAttachment(entry, fname, ReadZipBytes(ze));
                                        report.AttachmentsEmbedded++;
                                    }
                                    else
                                    {
                                        report.AttachmentsMissing++;
                                    }
                                }
                            }

                            int totpCount = 0;
                            var seenTotpSecrets = new HashSet<string>(StringComparer.Ordinal);
                            if (det.TryGetProperty("sections", out var secsEl) && secsEl.ValueKind == JsonValueKind.Array)
                            {
                                foreach (var sec in secsEl.EnumerateArray())
                                {
                                    report.SectionsPreserved++;
                                    string secTitle = GetStr(sec, "title").Trim();
                                    var secMeta = new NaxSection { Title = secTitle };
                                    if (sec.TryGetProperty("fields", out var fldsEl) && fldsEl.ValueKind == JsonValueKind.Array)
                                    {
                                        foreach (var fld in fldsEl.EnumerateArray())
                                        {
                                            string fTitle = GetStr(fld, "title").Trim();
                                            if (fTitle.Length == 0) fTitle = GetStr(fld, "id").Trim();
                                            if (fTitle.Length == 0) fTitle = "Field";
                                            if (!fld.TryGetProperty("value", out var vObj) || vObj.ValueKind != JsonValueKind.Object) continue;

                                            var prop = vObj.EnumerateObject().FirstOrDefault();
                                            if (prop.Value.ValueKind == JsonValueKind.Undefined || prop.Value.ValueKind == JsonValueKind.Null) continue;

                                            string fType = prop.Name;
                                            if (fType == "file" && prop.Value.ValueKind == JsonValueKind.Object)
                                            {
                                                string docId = GetStr(prop.Value, "documentId");
                                                string fname = GetStr(prop.Value, "fileName");
                                                if (fname.Length == 0) fname = fTitle;
                                                if (zipFilesByDocId.TryGetValue(docId, out var ze))
                                                {
                                                    AddUniqueAttachment(entry, fname, ReadZipBytes(ze));
                                                    report.AttachmentsEmbedded++;
                                                }
                                                else
                                                {
                                                    report.AttachmentsMissing++;
                                                }
                                                secMeta.Fields.Add(new NaxSectionField { Title = fTitle, Type = "file", FileName = fname });
                                                continue;
                                            }

                                            if (fType == "totp")
                                            {
                                                string rawOtp = (prop.Value.GetString() ?? "").Trim();
                                                if (rawOtp.Length == 0) continue;
                                                bool wasFullUri = rawOtp.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase);
                                                if (!wasFullUri)
                                                {
                                                    rawOtp = $"otpauth://totp/Imported?secret={rawOtp}";
                                                }
                                                string secretKey = NormalizeTotpSecretKey(rawOtp);
                                                if (!seenTotpSecrets.Add(secretKey))
                                                {
                                                    if (wasFullUri && entry.Otp.StartsWith("otpauth://totp/Imported?", StringComparison.OrdinalIgnoreCase)
                                                        && string.Equals(NormalizeTotpSecretKey(entry.Otp), secretKey, StringComparison.Ordinal))
                                                    {
                                                        entry.Otp = rawOtp;
                                                    }
                                                    continue;
                                                }
                                                report.TotpsPreserved++;
                                                totpCount++;
                                                if (totpCount == 1)
                                                {
                                                    entry.Otp = rawOtp;
                                                    secMeta.Fields.Add(new NaxSectionField { Title = fTitle, Type = "totp", AttrKey = "otp" });
                                                }
                                                else
                                                {
                                                    string otpKey = UniqueKey(entry, $"otp_{totpCount}");
                                                    entry.SetCustomField(otpKey, rawOtp, true);
                                                    secMeta.Fields.Add(new NaxSectionField { Title = fTitle, Type = "totp", AttrKey = otpKey });
                                                }
                                                continue;
                                            }

                                            if (fType == "sshKey" && prop.Value.ValueKind == JsonValueKind.Object)
                                            {
                                                string priv = GetStr(prop.Value, "privateKey");
                                                string pub = prop.Value.TryGetProperty("metadata", out var m) ? GetStr(m, "publicKey") : "";
                                                string privKey = UniqueKey(entry, secTitle.Length > 0 ? $"{secTitle} - Private Key" : "SSH Private Key");
                                                entry.SetCustomField(privKey, priv, true);
                                                string pubKey = "";
                                                if (pub.Length > 0)
                                                {
                                                    pubKey = UniqueKey(entry, secTitle.Length > 0 ? $"{secTitle} - Public Key" : "SSH Public Key");
                                                    entry.SetCustomField(pubKey, pub, false);
                                                }
                                                secMeta.Fields.Add(new NaxSectionField { Title = fTitle, Type = "sshKey", AttrKey = privKey, PubAttrKey = pubKey });
                                                continue;
                                            }

                                            (string formatted, bool isProt) = FormatFieldValue(fType, prop.Value);
                                            if (formatted.Length == 0) continue;
                                            if ((fType == "email" || fType == "string") && formatted.Contains('@'))
                                            {
                                                candidateUsers.Add(formatted.Trim());
                                            }
                                            string preferred = secTitle.Length > 0 ? $"{secTitle} / {fTitle}" : fTitle;
                                            string attrKey = UniqueKey(entry, preferred);
                                            entry.SetCustomField(attrKey, formatted, isProt);
                                            secMeta.Fields.Add(new NaxSectionField { Title = fTitle, Type = fType, AttrKey = attrKey });
                                        }
                                    }
                                    schema.Sections.Add(secMeta);
                                }
                            }
                        }

                        entry.SetCustomField("NAX_SCHEMA_V1", JsonSerializer.Serialize(schema), true);
                        group.Entries.Add(entry);

                        var hosts = allUrls.Select(NormalizeHost).Where(h => h.Length > 0).ToHashSet(StringComparer.OrdinalIgnoreCase);
                        indexed.Add(new IndexedEntry
                        {
                            Entry = entry,
                            VaultName = vaultName,
                            CategoryName = catName,
                            Hosts = hosts,
                            Rdoms = hosts.Select(RegistrableDomain).ToHashSet(StringComparer.OrdinalIgnoreCase),
                            Users = candidateUsers,
                        });
                    }
                }
            }
        }

        // Merge Bitwarden passkeys
        foreach (var pk in passkeys)
        {
            var matched = MatchPasskey(pk, indexed);
            if (matched is not null && !matched.HasPasskey)
            {
                matched.HasPasskey = true;
                AttachPasskey(matched.Entry, pk);
                report.PasskeysAttached++;
            }
            else if (matched is not null && matched.HasPasskey)
            {
                var grp = db.GetOrCreateGroupPath(matched.VaultName, matched.CategoryName);
                var sib = new VaultEntry
                {
                    Group = grp,
                    Title = $"{matched.Entry.Title} (Passkey)",
                    Username = pk.Username,
                    Url = pk.RelyingParty.Length > 0 ? $"https://{pk.RelyingParty}" : "",
                    Notes = "Additional passkey merged from Bitwarden export.",
                };
                AttachPasskey(sib, pk);
                grp.Entries.Add(sib);
                report.PasskeysSibling++;
            }
            else
            {
                var grp = db.GetOrCreateGroupPath("Imported Passkeys", "Logins");
                var standalone = new VaultEntry
                {
                    Group = grp,
                    Title = pk.SourceTitle.Length > 0 ? pk.SourceTitle : (pk.RelyingParty.Length > 0 ? pk.RelyingParty : "Passkey"),
                    Username = pk.Username,
                    Url = pk.RelyingParty.Length > 0 ? $"https://{pk.RelyingParty}" : "",
                    Notes = "Standalone passkey merged from Bitwarden export.",
                };
                AttachPasskey(standalone, pk);
                grp.Entries.Add(standalone);
                report.PasskeysStandalone++;
            }
        }

        return (db, report);
    }

    private sealed class BitwardenPasskey
    {
        public string CredentialId { get; init; } = "";
        public string PrivateKeyPem { get; init; } = "";
        public string RelyingParty { get; init; } = "";
        public string Username { get; init; } = "";
        public string UserHandle { get; init; } = "";
        public string SourceTitle { get; init; } = "";
    }

    private sealed class IndexedEntry
    {
        public required VaultEntry Entry { get; init; }
        public required string VaultName { get; init; }
        public required string CategoryName { get; init; }
        public required HashSet<string> Hosts { get; init; }
        public required HashSet<string> Rdoms { get; init; }
        public required HashSet<string> Users { get; init; }
        public bool HasPasskey { get; set; }
    }

    private static List<BitwardenPasskey> ParseBitwardenPasskeys(string path)
    {
        var list = new List<BitwardenPasskey>();
        using var doc = JsonDocument.Parse(File.ReadAllText(path));
        if (!doc.RootElement.TryGetProperty("items", out var items)) return list;

        foreach (var item in items.EnumerateArray())
        {
            if (!item.TryGetProperty("login", out var login) || login.ValueKind != JsonValueKind.Object) continue;
            if (!login.TryGetProperty("fido2Credentials", out var creds) || creds.ValueKind != JsonValueKind.Array) continue;
            string title = GetStr(item, "name");
            foreach (var c in creds.EnumerateArray())
            {
                list.Add(new BitwardenPasskey
                {
                    CredentialId = NormalizeCredentialId(GetStr(c, "credentialId")),
                    PrivateKeyPem = KeyValueToRfc7468Pem(GetStr(c, "keyValue")),
                    RelyingParty = GetStr(c, "rpId").Trim(),
                    Username = GetStr(c, "userName").Trim(),
                    UserHandle = NormalizeUserHandle(GetStr(c, "userHandle")),
                    SourceTitle = title,
                });
            }
        }
        return list;
    }

    private static IndexedEntry? MatchPasskey(BitwardenPasskey pk, List<IndexedEntry> candidates)
    {
        string rpHost = NormalizeHost(pk.RelyingParty);
        string rpRdom = RegistrableDomain(rpHost);

        IndexedEntry PickBest(List<IndexedEntry> matches)
        {
            if (matches.Count == 1) return matches[0];
            var pool = matches.Where(m => !m.HasPasskey).ToList();
            if (pool.Count == 0) pool = matches;
            var exact = pool.FirstOrDefault(m => pk.SourceTitle.Length > 0 && string.Equals(m.Entry.Title, pk.SourceTitle, StringComparison.OrdinalIgnoreCase));
            return exact ?? pool[0];
        }

        var m1 = candidates.Where(c => rpHost.Length > 0 && c.Hosts.Contains(rpHost) && pk.Username.Length > 0 && c.Users.Contains(pk.Username)).ToList();
        if (m1.Count > 0) return PickBest(m1);

        var m2 = candidates.Where(c => rpRdom.Length > 0 && c.Rdoms.Contains(rpRdom) && pk.Username.Length > 0 && c.Users.Contains(pk.Username)).ToList();
        if (m2.Count > 0) return PickBest(m2);

        var m3 = candidates.Where(c => rpHost.Length > 0 && (c.Hosts.Contains(rpHost) || c.Rdoms.Contains(rpRdom))).ToList();
        if (m3.Count > 0) return PickBest(m3);

        var m4 = candidates.Where(c => pk.SourceTitle.Length > 0 && string.Equals(c.Entry.Title, pk.SourceTitle, StringComparison.OrdinalIgnoreCase)).ToList();
        if (m4.Count > 0) return PickBest(m4);

        return null;
    }

    private static void AttachPasskey(VaultEntry entry, BitwardenPasskey pk)
    {
        entry.SetCustomField("KPEX_PASSKEY_CREDENTIAL_ID", pk.CredentialId, false);
        entry.SetCustomField("KPEX_PASSKEY_PRIVATE_KEY_PEM", pk.PrivateKeyPem, true);
        entry.SetCustomField("KPEX_PASSKEY_RELYING_PARTY", pk.RelyingParty, false);
        entry.SetCustomField("KPEX_PASSKEY_USERNAME", pk.Username, false);
        entry.SetCustomField("KPEX_PASSKEY_USER_HANDLE", pk.UserHandle, false);
        entry.SetCustomField("KPEX_PASSKEY_FLAG_BE", "1", false);
        entry.SetCustomField("KPEX_PASSKEY_FLAG_BS", "1", false);
    }

    public static string NormalizeCredentialId(string rawId)
    {
        string cid = rawId.Trim();
        if (cid.StartsWith("b64.", StringComparison.Ordinal))
        {
            cid = cid[4..];
            return Base64UrlEncode(Base64UrlDecode(cid));
        }
        if (Guid.TryParse(cid, out var g))
        {
            return Base64UrlEncode(g.ToByteArray(bigEndian: true));
        }
        return Base64UrlEncode(Base64UrlDecode(cid));
    }

    public static string NormalizeUserHandle(string raw) =>
        string.IsNullOrWhiteSpace(raw) ? "" : Base64UrlEncode(Base64UrlDecode(raw));

    public static string KeyValueToRfc7468Pem(string keyValueB64u)
    {
        byte[] der = Base64UrlDecode(keyValueB64u);
        if (der.Length == 0 || der[0] != 0x30)
        {
            throw new InvalidDataException("Passkey keyValue is not a valid ASN.1 DER PKCS#8 key.");
        }
        string b64 = Convert.ToBase64String(der);
        var lines = new List<string>();
        for (int i = 0; i < b64.Length; i += 64)
        {
            lines.Add(b64.Substring(i, Math.Min(64, b64.Length - i)));
        }
        const string pemLabel = "PRIVATE KEY";
        return $"-----BEGIN {pemLabel}-----\n" + string.Join("\n", lines) + $"\n-----END {pemLabel}-----";
    }

    private static byte[] Base64UrlDecode(string s)
    {
        string padded = s.Trim().Replace('-', '+').Replace('_', '/');
        padded += (padded.Length % 4) switch { 2 => "==", 3 => "=", _ => "" };
        return Convert.FromBase64String(padded);
    }

    private static string Base64UrlEncode(byte[] raw) =>
        Convert.ToBase64String(raw).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static (string Value, bool IsProtected) FormatFieldValue(string fieldType, JsonElement val)
    {
        if (fieldType is "concealed" or "creditCardNumber")
        {
            return (val.ToString(), true);
        }
        if (fieldType == "email")
        {
            if (val.ValueKind == JsonValueKind.Object)
            {
                string addr = GetStr(val, "email_address").Trim();
                if (addr.Length == 0) addr = GetStr(val, "email").Trim();
                return (addr, false);
            }
            return (val.ValueKind == JsonValueKind.String ? (val.GetString() ?? "").Trim() : "", false);
        }
        if (fieldType == "ssoLogin")
        {
            if (val.ValueKind == JsonValueKind.Object)
            {
                string provider = GetStr(val, "provider").Trim();
                return (FormatSsoProvider(provider), false);
            }
            return (val.ValueKind == JsonValueKind.String ? FormatSsoProvider((val.GetString() ?? "").Trim()) : "", false);
        }
        if (fieldType == "date" && val.ValueKind == JsonValueKind.Number && val.TryGetInt64(out long unix))
        {
            return (DateTimeOffset.FromUnixTimeSeconds(unix).ToString("yyyy-MM-dd"), false);
        }
        if (fieldType == "monthYear")
        {
            string s = val.ToString();
            if (s.Length == 6 && s.All(char.IsDigit)) return ($"{s[..4]}-{s[4..]}", false);
            return (s, false);
        }
        if (fieldType == "address" && val.ValueKind == JsonValueKind.Object)
        {
            var parts = new[] { GetStr(val, "street"), GetStr(val, "city"), GetStr(val, "state"), GetStr(val, "zip"), GetStr(val, "country") };
            return (string.Join(", ", parts.Where(p => p.Length > 0)), false);
        }
        return (val.ValueKind == JsonValueKind.String ? (val.GetString() ?? "") : val.GetRawText(), false);
    }

    private static string FormatSsoProvider(string provider)
    {
        if (string.IsNullOrWhiteSpace(provider)) return "";
        return provider.ToLowerInvariant() switch
        {
            "github" => "GitHub",
            "google" => "Google",
            "microsoft" => "Microsoft",
            "apple" => "Apple",
            "facebook" => "Facebook",
            "discord" => "Discord",
            "amazon" => "Amazon",
            "okta" => "Okta",
            "twitter" => "Twitter",
            "x" => "X",
            _ => char.ToUpperInvariant(provider[0]) + provider[1..],
        };
    }

    private static string NormalizeTotpSecretKey(string otpUriOrSecret)
    {
        string s = otpUriOrSecret.Trim();
        if (s.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase) && Uri.TryCreate(s, UriKind.Absolute, out var uri))
        {
            string query = uri.Query.TrimStart('?');
            foreach (string part in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                int eq = part.IndexOf('=');
                if (eq > 0 && string.Equals(part[..eq], "secret", StringComparison.OrdinalIgnoreCase))
                {
                    s = Uri.UnescapeDataString(part[(eq + 1)..]);
                    break;
                }
            }
        }
        return s.Replace(" ", "", StringComparison.Ordinal)
            .Replace("-", "", StringComparison.Ordinal)
            .TrimEnd('=')
            .ToUpperInvariant();
    }

    public static int NormalizeLegacyStructuredFields(VaultDatabase db)
    {
        int normalized = 0;
        foreach (var entry in db.AllEntries())
        {
            // Deduplicate identical TOTP secrets stored in otp_2, otp_3, etc.
            var seenTotp = new HashSet<string>(StringComparer.Ordinal);
            if (!string.IsNullOrWhiteSpace(entry.Otp))
            {
                seenTotp.Add(NormalizeTotpSecretKey(entry.Otp));
            }
            var duplicateOtpKeys = new HashSet<string>(StringComparer.Ordinal);
            foreach (var cf in entry.CustomFields.Where(f => f.Key.StartsWith("otp_", StringComparison.OrdinalIgnoreCase)).ToList())
            {
                string key = NormalizeTotpSecretKey(cf.Value);
                if (string.IsNullOrEmpty(key) || !seenTotp.Add(key))
                {
                    if (!string.IsNullOrEmpty(key)
                        && entry.Otp.StartsWith("otpauth://totp/Imported?", StringComparison.OrdinalIgnoreCase)
                        && !cf.Value.StartsWith("otpauth://totp/Imported?", StringComparison.OrdinalIgnoreCase)
                        && cf.Value.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase)
                        && string.Equals(NormalizeTotpSecretKey(entry.Otp), key, StringComparison.Ordinal))
                    {
                        entry.Otp = cf.Value;
                    }
                    entry.CustomFields.Remove(cf);
                    duplicateOtpKeys.Add(cf.Key);
                    normalized++;
                }
            }

            var schema = entry.GetNaxSchema();
            if (schema is null) continue;
            bool schemaChanged = false;

            if (duplicateOtpKeys.Count > 0)
            {
                foreach (var sec in schema.Sections)
                {
                    if (sec.Fields.RemoveAll(sf => !string.IsNullOrEmpty(sf.AttrKey) && duplicateOtpKeys.Contains(sf.AttrKey)) > 0)
                    {
                        schemaChanged = true;
                    }
                }
            }

            // Remove legacy HTML form control junk (checkboxes, radios, buttons, image inputs) captured in 1PUX loginFields
            for (int i = schema.ExtraLoginFields.Count - 1; i >= 0; i--)
            {
                var extra = schema.ExtraLoginFields[i];
                if (extra.FieldType is "C" or "R" or "B" or "I")
                {
                    if (!string.IsNullOrEmpty(extra.AttrKey))
                    {
                        entry.CustomFields.RemoveAll(f => string.Equals(f.Key, extra.AttrKey, StringComparison.Ordinal));
                    }
                    schema.ExtraLoginFields.RemoveAt(i);
                    schemaChanged = true;
                    normalized++;
                }
            }

            if (schemaChanged)
            {
                entry.SetCustomField("NAX_SCHEMA_V1", JsonSerializer.Serialize(schema), true);
            }

            foreach (var sec in schema.Sections)
            {
                foreach (var sf in sec.Fields)
                {
                    if (sf.Type is not ("email" or "ssoLogin") || string.IsNullOrEmpty(sf.AttrKey)) continue;
                    var cf = entry.CustomFields.FirstOrDefault(f => string.Equals(f.Key, sf.AttrKey, StringComparison.Ordinal));
                    if (cf is null) continue;

                    string trimmed = cf.Value.Trim();
                    if (!trimmed.StartsWith('{') || !trimmed.EndsWith('}')) continue;

                    try
                    {
                        using var doc = JsonDocument.Parse(trimmed);
                        if (doc.RootElement.ValueKind != JsonValueKind.Object) continue;

                        if (sf.Type == "email")
                        {
                            string addr = GetStr(doc.RootElement, "email_address").Trim();
                            if (addr.Length == 0) addr = GetStr(doc.RootElement, "email").Trim();
                            if (addr.Length > 0)
                            {
                                cf.Value = addr;
                                normalized++;
                            }
                        }
                        else if (sf.Type == "ssoLogin")
                        {
                            string prov = FormatSsoProvider(GetStr(doc.RootElement, "provider").Trim());
                            if (prov.Length > 0)
                            {
                                cf.Value = prov;
                                normalized++;
                            }
                        }
                    }
                    catch (JsonException)
                    {
                        // Leave non-JSON values untouched.
                    }
                }
            }
        }
        return normalized;
    }

    private static string UniqueKey(VaultEntry entry, string preferred)
    {
        string key = string.IsNullOrWhiteSpace(preferred) ? "Field" : preferred.Trim();
        if (key is "Title" or "UserName" or "Password" or "URL" or "Notes" or "otp") key = "Extra " + key;
        if (entry.GetCustomField(key) is null) return key;
        int n = 2;
        while (entry.GetCustomField($"{key} ({n})") is not null) n++;
        return $"{key} ({n})";
    }

    private static string GetStr(JsonElement el, string prop) =>
        el.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.String ? (v.GetString() ?? "") : "";

    private static byte[] ReadZipBytes(ZipArchiveEntry ze)
    {
        const long maxEntryBytes = 64L * 1024L * 1024L;
        if (ze.Length > maxEntryBytes)
        {
            throw new InvalidDataException($"ZIP entry '{ze.Name}' exceeds maximum allowed size (64 MiB).");
        }
        using var s = ze.Open();
        using var ms = new MemoryStream();
        byte[] buffer = new byte[81920];
        long total = 0;
        int read;
        while ((read = s.Read(buffer, 0, buffer.Length)) > 0)
        {
            total += read;
            if (total > maxEntryBytes)
            {
                throw new InvalidDataException($"ZIP entry '{ze.Name}' decompressed size exceeds maximum allowed size (64 MiB).");
            }
            ms.Write(buffer, 0, read);
        }
        return ms.ToArray();
    }

    private static string NormalizeHost(string urlOrHost)
    {
        if (string.IsNullOrWhiteSpace(urlOrHost)) return "";
        string text = urlOrHost.Trim();
        if (!text.Contains("://", StringComparison.Ordinal)) text = "https://" + text;
        if (!Uri.TryCreate(text, UriKind.Absolute, out var uri)) return "";
        string h = uri.Host.ToLowerInvariant();
        return h.StartsWith("www.", StringComparison.Ordinal) ? h[4..] : h;
    }

    private static readonly HashSet<string> MultiPartSuffixes = new(StringComparer.OrdinalIgnoreCase)
    {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
        "co.jp", "ne.jp", "or.jp", "com.tr", "org.tr", "gov.tr", "edu.tr",
        "com.br", "co.nz", "co.za", "com.mx", "com.cn", "co.kr", "com.sg",
        "com.hk", "co.in", "net.in", "org.in", "co.il", "com.tw", "com.ua"
    };

    private static string RegistrableDomain(string host)
    {
        var parts = host.Split('.', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2) return host;
        string lastTwo = $"{parts[^2]}.{parts[^1]}";
        if (MultiPartSuffixes.Contains(lastTwo))
        {
            return parts.Length >= 3 ? $"{parts[^3]}.{lastTwo}" : host;
        }
        return lastTwo;
    }

    private static string SanitizeFileName(string? preferredName)
    {
        if (string.IsNullOrWhiteSpace(preferredName)) return "attachment.bin";
        // Strip both Windows and POSIX path components to prevent path traversal
        string leaf = preferredName.Replace('\\', '/').Split('/', StringSplitOptions.RemoveEmptyEntries).LastOrDefault() ?? "";
        leaf = Path.GetFileName(leaf).Trim();
        char[] invalid = Path.GetInvalidFileNameChars();
        var cleaned = new string(leaf.Select(ch => invalid.Contains(ch) ? '_' : ch).ToArray()).Trim('.', ' ');
        return string.IsNullOrWhiteSpace(cleaned) ? "attachment.bin" : cleaned;
    }

    private static void AddUniqueAttachment(VaultEntry entry, string preferredName, byte[] data)
    {
        string name = SanitizeFileName(preferredName);
        if (entry.Attachments.Any(a => string.Equals(a.FileName, name, StringComparison.OrdinalIgnoreCase)))
        {
            string stem = Path.GetFileNameWithoutExtension(name);
            string ext = Path.GetExtension(name);
            int idx = 2;
            while (entry.Attachments.Any(a => string.Equals(a.FileName, $"{stem}_{idx}{ext}", StringComparison.OrdinalIgnoreCase)))
            {
                idx++;
            }
            name = $"{stem}_{idx}{ext}";
        }
        entry.Attachments.Add(new VaultAttachment { FileName = name, Data = data });
    }
}
