using System.Text;
using System.Text.Json;
using NaxVault.Core.Crypto;
using NaxVault.Core.Models;

namespace NaxVault.Core.Import;

public static class VaultExporter
{
    public static void ExportEncryptedKdbx(VaultDatabase db, string outputPath, string password)
    {
        Kdbx4Format.Save(db, outputPath, password, createBackup: false);
    }

    public static void ExportUnencryptedJson(VaultDatabase db, string outputPath)
    {
        var payload = new
        {
            exportedAtUtc = DateTimeOffset.UtcNow,
            format = "nax-vault-json-v1",
            databaseName = db.DatabaseName,
            entries = db.AllEntries().Select(e => new
            {
                uuid = Convert.ToHexString(e.Uuid),
                vault = e.VaultName,
                category = e.CategoryName,
                archived = e.IsArchived,
                title = e.Title,
                username = e.Username,
                password = e.Password,
                url = e.Url,
                otp = e.Otp,
                notes = e.Notes,
                tags = e.Tags,
                passkey = e.GetPasskey() is { } pk ? new
                {
                    credentialId = pk.CredentialId,
                    relyingParty = pk.RelyingParty,
                    username = pk.Username,
                    userHandle = pk.UserHandle,
                    privateKeyPem = pk.PrivateKeyPem,
                    backupEligible = pk.BackupEligible,
                    backupState = pk.BackupState,
                } : null,
                customFields = e.CustomFields
                    .Where(f => !f.Key.Equals("NAX_SCHEMA_V1", StringComparison.Ordinal)
                             && !f.Key.Equals("NAX_ARCHIVED", StringComparison.Ordinal)
                             && !f.Key.StartsWith("KPEX_PASSKEY_", StringComparison.Ordinal))
                    .Select(f => new { key = f.Key, value = f.Value, isProtected = f.IsProtected }),
                attachments = e.Attachments.Select(a => new
                {
                    fileName = a.FileName,
                    sizeBytes = a.Data.Length,
                    dataBase64 = Convert.ToBase64String(a.Data),
                }),
            }),
        };

        WriteAtomicJsonFile(outputPath, payload);
    }

    public static void ExportBitwardenJson(VaultDatabase db, string outputPath)
    {
        var vaultNames = db.AllEntries()
            .Select(e => e.VaultName)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var folderMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var folders = new List<object>();
        foreach (var v in vaultNames)
        {
            string fid = Guid.NewGuid().ToString();
            folderMap[v] = fid;
            folders.Add(new { id = fid, name = v });
        }

        var items = new List<object>();
        foreach (var e in db.AllEntries())
        {
            string? folderId = folderMap.TryGetValue(e.VaultName, out var fid) ? fid : null;
            var uris = new List<object>();
            if (!string.IsNullOrWhiteSpace(e.Url))
            {
                uris.Add(new { match = (int?)null, uri = e.Url });
            }
            foreach (var uf in e.CustomFields.Where(f => f.Key.StartsWith("KP2A_URL_", StringComparison.Ordinal)))
            {
                if (!string.IsNullOrWhiteSpace(uf.Value))
                {
                    uris.Add(new { match = (int?)null, uri = uf.Value });
                }
            }

            var fido2 = new List<object>();
            var pk = e.GetPasskey();
            if (pk is not null && !string.IsNullOrWhiteSpace(pk.PrivateKeyPem))
            {
                string keyValueB64u = PemToBase64UrlDer(pk.PrivateKeyPem);
                fido2.Add(new
                {
                    credentialId = pk.CredentialId.StartsWith("b64.", StringComparison.Ordinal) ? pk.CredentialId : "b64." + pk.CredentialId,
                    keyType = "public-key",
                    keyAlgorithm = "ECDSA",
                    keyCurve = "P-256",
                    keyValue = keyValueB64u,
                    rpId = pk.RelyingParty,
                    userHandle = pk.UserHandle,
                    userName = pk.Username,
                    counter = "0",
                    rpName = pk.RelyingParty,
                    userDisplayName = pk.Username,
                    discoverable = "true",
                    creationDate = e.CreatedUtc.ToUniversalTime().ToString("O"),
                });
            }

            var customFields = e.CustomFields
                .Where(f => !f.Key.Equals("NAX_SCHEMA_V1", StringComparison.Ordinal)
                         && !f.Key.Equals("NAX_ARCHIVED", StringComparison.Ordinal)
                         && !f.Key.StartsWith("KPEX_PASSKEY_", StringComparison.Ordinal)
                         && !f.Key.StartsWith("KP2A_URL_", StringComparison.Ordinal))
                .Select(f => new { name = f.Key, value = f.Value, type = f.IsProtected ? 1 : 0 })
                .ToList();

            bool isNote = e.CategoryName.Contains("Note", StringComparison.OrdinalIgnoreCase) && string.IsNullOrEmpty(e.Username) && string.IsNullOrEmpty(e.Password) && fido2.Count == 0;
            items.Add(new
            {
                id = new Guid(e.Uuid).ToString(),
                organizationId = (string?)null,
                folderId,
                type = isNote ? 2 : 1,
                reprompt = 0,
                name = e.Title,
                notes = string.IsNullOrEmpty(e.Notes) ? null : e.Notes,
                favorite = false,
                fields = customFields.Count > 0 ? customFields : null,
                login = isNote ? null : new
                {
                    fido2Credentials = fido2,
                    uris,
                    username = string.IsNullOrEmpty(e.Username) ? null : e.Username,
                    password = string.IsNullOrEmpty(e.Password) ? null : e.Password,
                    totp = string.IsNullOrEmpty(e.Otp) ? null : e.Otp,
                },
                secureNote = isNote ? new { type = 0 } : null,
            });
        }

        var payload = new
        {
            encrypted = false,
            folders,
            items,
        };

        WriteAtomicJsonFile(outputPath, payload);
    }

    private static void WriteAtomicJsonFile(string outputPath, object payload)
    {
        string fullOut = Path.GetFullPath(outputPath);
        Directory.CreateDirectory(Path.GetDirectoryName(fullOut)!);
        string tmp = $"{fullOut}.{Guid.NewGuid():N}.tmp";
        byte[] bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(payload, new JsonSerializerOptions { WriteIndented = true }));
        try
        {
            using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                fs.Write(bytes, 0, bytes.Length);
                fs.Flush(flushToDisk: true);
            }
            File.Move(tmp, fullOut, overwrite: true);
        }
        catch
        {
            try { File.Delete(tmp); } catch { }
            throw;
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static string PemToBase64UrlDer(string pem)
    {
        var lines = pem.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
            .Where(l => !l.StartsWith("-----", StringComparison.Ordinal));
        byte[] der = Convert.FromBase64String(string.Concat(lines));
        return Convert.ToBase64String(der).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }
}
