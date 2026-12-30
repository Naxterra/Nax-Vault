using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using NaxVault.Core.Crypto;
using NaxVault.Core.Import;
using NaxVault.Core.Models;
using NaxVault.Core.Security;
using Xunit;

namespace NaxVault.Tests;

public sealed class KdbxAndImporterTests
{
    [Fact]
    public void Kdbx4_save_and_load_roundtrip_preserves_entries_protected_fields_and_attachments()
    {
        var db = new VaultDatabase { DatabaseName = "TestVault" };
        var grp = db.GetOrCreateGroupPath("Personal", "Logins");
        var entry = new VaultEntry
        {
            Group = grp,
            Title = "GitHub",
            Username = "dev@example.com",
            Password = "SuperSecretPassword!42",
            Url = "https://github.com",
            Notes = "Line 1\nLine 2",
            Otp = "otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXP",
        };
        entry.Tags.Add("dev");
        entry.Tags.Add("2fa");
        entry.SetCustomField("Recovery Code", "REC-9988", isProtected: true);
        entry.SetCustomField("Backup Email", "alt@example.com", isProtected: false);
        entry.Attachments.Add(new VaultAttachment { FileName = "backup.txt", Data = Encoding.UTF8.GetBytes("KEY-DATA-123") });
        grp.Entries.Add(entry);

        string tempDir = Path.Combine(Path.GetTempPath(), "naxvault_test_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            string kdbxPath = Path.Combine(tempDir, "test.kdbx");
            Kdbx4Format.Save(db, kdbxPath, "MasterPass#2026", createBackup: false);

            var loaded = Kdbx4Format.Load(kdbxPath, "MasterPass#2026");
            Assert.Equal("TestVault", loaded.DatabaseName);
            var loadedEntries = loaded.AllEntries().ToList();
            Assert.Single(loadedEntries);

            var e = loadedEntries[0];
            Assert.Equal("GitHub", e.Title);
            Assert.Equal("dev@example.com", e.Username);
            Assert.Equal("SuperSecretPassword!42", e.Password);
            Assert.Equal("https://github.com", e.Url);
            Assert.Equal("Line 1\nLine 2", e.Notes);
            Assert.Equal("otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXP", e.Otp);
            Assert.Contains("dev", e.Tags);
            Assert.Contains("2fa", e.Tags);
            Assert.Equal("REC-9988", e.GetCustomField("Recovery Code"));
            Assert.True(e.CustomFields.First(f => f.Key == "Recovery Code").IsProtected);
            Assert.Equal("alt@example.com", e.GetCustomField("Backup Email"));
            Assert.Single(e.Attachments);
            Assert.Equal("backup.txt", e.Attachments[0].FileName);
            Assert.Equal("KEY-DATA-123", Encoding.UTF8.GetString(e.Attachments[0].Data));
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void Kdbx4_load_with_wrong_password_throws_cryptographic_exception()
    {
        var db = new VaultDatabase();
        db.GetOrCreateGroupPath("Personal", "Logins").Entries.Add(new VaultEntry { Title = "Test", Password = "abc" });
        byte[] raw = Kdbx4Format.SaveToBytes(db, "correct-password");

        Assert.Throws<CryptographicException>(() => Kdbx4Format.LoadFromBytes(raw, "wrong-password"));
    }

    [Fact]
    public void Totp_generator_matches_rfc6238_sha1_test_vector()
    {
        // RFC 6238 SHA-1 test vector: secret "12345678901234567890" (Base32: GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ) at T=59 -> 94287082 (8 digits) / 287082 (6 digits)
        var t59 = DateTimeOffset.FromUnixTimeSeconds(59);
        var res6 = TotpGenerator.Compute("otpauth://totp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=6&period=30", t59);
        Assert.NotNull(res6);
        Assert.Equal("287082", res6.Value.Code);
        Assert.Equal(1, res6.Value.SecondsRemaining);

        // Verify 10-digit TOTP does not overflow 32-bit int
        var res10 = TotpGenerator.Compute("otpauth://totp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=10&period=30", t59);
        Assert.NotNull(res10);
        Assert.Equal(10, res10.Value.Code.Length);
    }

    [Fact]
    public void Normalize_credential_id_uses_rfc4122_big_endian_for_uuid_inputs()
    {
        string expected = Convert.ToBase64String(Convert.FromHexString("00112233445566778899AABBCCDDEEFF"))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');
        string actual = VaultImporter.NormalizeCredentialId("00112233-4455-6677-8899-aabbccddeeff");
        Assert.Equal(expected, actual);
    }

    [Fact]
    public void Category_and_tag_rename_delete_and_archive_roundtrip_in_kdbx4()
    {
        var db = new VaultDatabase();
        var grp = db.GetOrCreateGroupPath("Personal", "OldCat");
        var e = new VaultEntry { Group = grp, Title = "Router 1", Password = "pass" };
        e.Tags.Add("home");
        e.Tags.Add("legacy");
        e.IsArchived = true;
        grp.Entries.Add(e);

        Assert.Equal(1, db.RenameCategory("OldCat", "NewCat"));
        Assert.Equal("NewCat", e.CategoryName);
        Assert.Equal(1, db.RenameTag("home", "network"));
        Assert.Contains("network", e.Tags);
        Assert.Equal(1, db.DeleteTag("legacy"));
        Assert.DoesNotContain("legacy", e.Tags);

        byte[] raw = Kdbx4Format.SaveToBytes(db, "pw123");
        var reloaded = Kdbx4Format.LoadFromBytes(raw, "pw123");
        var re = reloaded.AllEntries().Single();
        Assert.Equal("NewCat", re.CategoryName);
        Assert.True(re.IsArchived);
        Assert.Contains("network", re.Tags);
    }

    [Fact]
    public void Wifi_qr_payload_escapes_special_characters_and_detects_router_fields()
    {
        var grp = new VaultGroup { Name = "Wireless Routers" };
        var e = new VaultEntry { Group = grp, Title = "Home FritzBox" };
        e.SetCustomField("Network Name (SSID)", "My;Home:Net", false);
        e.SetCustomField("Wireless Network Password", "p@ss\\word,1", true);

        var wifi = e.GetWifiCredentials();
        Assert.NotNull(wifi);
        Assert.Equal("My;Home:Net", wifi.Value.Ssid);
        Assert.Equal("p@ss\\word,1", wifi.Value.Password);
        Assert.Equal("WPA", wifi.Value.AuthType);

        string payload = VaultEntry.BuildWifiQrPayload(wifi.Value.Ssid, wifi.Value.Password, wifi.Value.AuthType);
        Assert.Equal(@"WIFI:T:WPA;S:My\;Home\:Net;P:p@ss\\word\,1;;", payload);
    }

    [Fact]
    public void Vault_exporter_writes_encrypted_kdbx_and_unencrypted_json()
    {
        var db = new VaultDatabase { DatabaseName = "ExpTest" };
        var grp = db.GetOrCreateGroupPath("Personal", "Logins");
        grp.Entries.Add(new VaultEntry { Group = grp, Title = "Site", Username = "u", Password = "p" });

        string tempDir = Path.Combine(Path.GetTempPath(), "naxvault_exp_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            string kdbx = Path.Combine(tempDir, "backup.kdbx");
            string json = Path.Combine(tempDir, "export.json");
            VaultExporter.ExportEncryptedKdbx(db, kdbx, "backup-pw");
            VaultExporter.ExportUnencryptedJson(db, json);

            var loaded = Kdbx4Format.Load(kdbx, "backup-pw");
            Assert.Single(loaded.AllEntries());
            using var doc = JsonDocument.Parse(File.ReadAllText(json));
            Assert.Equal("nax-vault-json-v1", doc.RootElement.GetProperty("format").GetString());
            Assert.Equal(1, doc.RootElement.GetProperty("entries").GetArrayLength());
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void Bitwarden_standalone_json_import_preserves_folders_logins_cards_identities_totp_and_passkeys()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "naxvault_bwonly_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            string bwPath = Path.Combine(tempDir, "bw.json");
            byte[] fakeDer = [0x30, 0x81, 0x87, .. Enumerable.Range(1, 135).Select(i => (byte)i)];
            string keyB64u = Convert.ToBase64String(fakeDer).TrimEnd('=').Replace('+', '-').Replace('/', '_');
            string cidB64u = Convert.ToBase64String(Encoding.UTF8.GetBytes("bw-cred-1")).TrimEnd('=').Replace('+', '-').Replace('/', '_');

            var bw = new
            {
                folders = new[] { new { id = "f1", name = "Work" } },
                items = new object[]
                {
                    new
                    {
                        type = 1,
                        folderId = "f1",
                        name = "GitLab",
                        notes = "Dev login",
                        login = new
                        {
                            username = "dev@work.test",
                            password = "pw!",
                            totp = "JBSWY3DPEHPK3PXP",
                            uris = new[] { new { uri = "https://gitlab.work.test" }, new { uri = "https://sso.work.test" } },
                            fido2Credentials = new[]
                            {
                                new { credentialId = "b64." + cidB64u, keyValue = keyB64u, rpId = "gitlab.work.test", userHandle = "AAAA", userName = "dev@work.test" }
                            }
                        },
                        fields = new[] { new { name = "PIN", value = "1234", type = 1 } }
                    },
                    new
                    {
                        type = 3,
                        name = "Corp Visa",
                        card = new { cardholderName = "Nax", brand = "Visa", number = "4111111111111111", expMonth = "12", expYear = "2029", code = "999" }
                    }
                }
            };
            File.WriteAllText(bwPath, JsonSerializer.Serialize(bw));

            var (imported, rep) = VaultImporter.ImportFromBitwardenJson(bwPath);
            Assert.Equal(2, rep.PuxItems);
            Assert.Equal(1, rep.TotpsPreserved);
            Assert.Equal(1, rep.PasskeysAttached);

            var target = new VaultDatabase();
            Assert.Equal(2, VaultImporter.MergeInto(target, imported));
            var gl = target.AllEntries().Single(e => e.Title == "GitLab");
            Assert.Equal("Work", gl.VaultName);
            Assert.True(gl.HasPasskey);
            Assert.Equal("https://sso.work.test", gl.GetCustomField("KP2A_URL_1"));
            Assert.Equal("1234", gl.GetCustomField("PIN"));
            Assert.True(gl.CustomFields.First(f => f.Key == "PIN").IsProtected);
            var card = target.AllEntries().Single(e => e.Title == "Corp Visa");
            Assert.Equal("Credit Cards", card.CategoryName);
            Assert.Equal("4111111111111111", card.GetCustomField("Card Number"));

            // Round-trip Bitwarden JSON export -> Bitwarden JSON import (verifying passkey private key survives)
            string bwRoundTripPath = Path.Combine(tempDir, "bw_out.json");
            VaultExporter.ExportBitwardenJson(target, bwRoundTripPath);
            var (reimportedBw, bwRep) = VaultImporter.ImportFromBitwardenJson(bwRoundTripPath);
            Assert.Equal(1, bwRep.PasskeysAttached);
            var gl2 = reimportedBw.AllEntries().Single(e => e.Title == "GitLab");
            Assert.Equal(gl.GetPasskey()!.PrivateKeyPem, gl2.GetPasskey()!.PrivateKeyPem);

            // Round-trip Nax-Vault JSON export -> Nax-Vault JSON import (verifying passkey survives)
            string naxJsonPath = Path.Combine(tempDir, "nax_out.json");
            VaultExporter.ExportUnencryptedJson(target, naxJsonPath);
            var (reimportedNax, naxRep) = VaultImporter.ImportFromNaxVaultJson(naxJsonPath);
            Assert.Equal(1, naxRep.PasskeysAttached);
            var gl3 = reimportedNax.AllEntries().Single(e => e.Title == "GitLab");
            Assert.Equal(gl.GetPasskey()!.PrivateKeyPem, gl3.GetPasskey()!.PrivateKeyPem);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void Password_generator_respects_length_and_ambiguous_filter()
    {
        string pw = PasswordGenerator.GenerateRandom(32, true, true, true, false, excludeAmbiguous: true);
        Assert.Equal(32, pw.Length);
        Assert.DoesNotContain('I', pw);
        Assert.DoesNotContain('l', pw);
        Assert.DoesNotContain('1', pw);
        Assert.DoesNotContain('O', pw);
        Assert.DoesNotContain('0', pw);
    }

    [Fact]
    public void Word_lists_contain_only_unique_ascii_lowercase_words()
    {
        foreach (var lang in new[] { WordLanguage.En, WordLanguage.De })
        {
            var passphraseWords = PasswordGenerator.GetWordList(lang);
            Assert.True(passphraseWords.Count >= 7770, $"Expected Diceware-sized passphrase wordlist (>= 7770) for {lang}, got {passphraseWords.Count}");
            Assert.Equal(passphraseWords.Count, passphraseWords.Distinct(StringComparer.Ordinal).Count());
            foreach (string w in passphraseWords)
            {
                Assert.True(w.Length >= 3, $"Passphrase word too short: {w}");
                Assert.All(w, c => Assert.True(c is >= 'a' and <= 'z', $"Non-ASCII lowercase char '{c}' in {w}"));
            }

            var usernameWords = PasswordGenerator.GetUsernameWordList(lang);
            Assert.True(usernameWords.Count >= 100, $"Expected at least 100 username words for {lang}");
            Assert.Equal(usernameWords.Count, usernameWords.Distinct(StringComparer.Ordinal).Count());
            foreach (string w in usernameWords)
            {
                Assert.True(w.Length >= 3, $"Username word too short: {w}");
                Assert.All(w, c => Assert.True(c is >= 'a' and <= 'z', $"Non-ASCII lowercase char '{c}' in {w}"));
            }
        }
    }

    [Fact]
    public void Passphrase_generator_uses_requested_language_word_list_for_en_and_de()
    {
        var enSet = new HashSet<string>(PasswordGenerator.GetWordList(WordLanguage.En), StringComparer.OrdinalIgnoreCase);
        var deSet = new HashSet<string>(PasswordGenerator.GetWordList(WordLanguage.De), StringComparer.OrdinalIgnoreCase);

        string enPhrase = PasswordGenerator.GeneratePassphrase(wordCount: 5, separator: "-", includeNumber: true, language: WordLanguage.En);
        string[] enParts = enPhrase.Split('-');
        Assert.Equal(5, enParts.Length);
        Assert.Single(enParts, p => p.Any(char.IsDigit));
        foreach (string part in enParts)
        {
            string wordOnly = new(part.TakeWhile(char.IsAsciiLetter).ToArray());
            Assert.Contains(wordOnly, enSet);
        }

        string dePhrase = PasswordGenerator.GeneratePassphrase(wordCount: 6, separator: "-", includeNumber: false, language: WordLanguage.De);
        string[] deParts = dePhrase.Split('-');
        Assert.Equal(6, deParts.Length);
        Assert.DoesNotContain(deParts, p => p.Any(char.IsDigit));
        foreach (string part in deParts)
        {
            Assert.Contains(part, deSet);
        }
    }

    [Fact]
    public void Username_generator_produces_distinct_words_for_en_and_de()
    {
        var enSet = new HashSet<string>(PasswordGenerator.GetUsernameWordList(WordLanguage.En), StringComparer.OrdinalIgnoreCase);
        var deSet = new HashSet<string>(PasswordGenerator.GetUsernameWordList(WordLanguage.De), StringComparer.OrdinalIgnoreCase);

        string enUser = PasswordGenerator.GenerateUsername(WordLanguage.En, wordCount: 2, separator: "-", includeNumber: true);
        string[] enParts = enUser.Split('-');
        Assert.Equal(2, enParts.Length);
        string enWord1 = enParts[0];
        string enWord2 = new(enParts[1].TakeWhile(char.IsAsciiLetter).ToArray());
        string enDigits = new(enParts[1].SkipWhile(char.IsAsciiLetter).ToArray());
        Assert.Contains(enWord1, enSet);
        Assert.Contains(enWord2, enSet);
        Assert.NotEqual(enWord1, enWord2, StringComparer.OrdinalIgnoreCase);
        Assert.Equal(2, enDigits.Length);
        Assert.All(enDigits, c => Assert.True(char.IsAsciiDigit(c)));

        string deUser = PasswordGenerator.GenerateUsername(WordLanguage.De, wordCount: 2, separator: "-", includeNumber: false);
        string[] deParts = deUser.Split('-');
        Assert.Equal(2, deParts.Length);
        Assert.Contains(deParts[0], deSet);
        Assert.Contains(deParts[1], deSet);
        Assert.NotEqual(deParts[0], deParts[1], StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public void Website_username_generator_formats_urls_domains_and_service_names()
    {
        Assert.Equal("Hermes", PasswordGenerator.ExtractWebsiteLabel("https://www.hermes.de/paketshop"));
        Assert.Equal("Amazon", PasswordGenerator.ExtractWebsiteLabel("login.amazon.co.uk"));
        Assert.Equal("HermesVersand", PasswordGenerator.ExtractWebsiteLabel("hermes-versand.de"));
        Assert.Equal("GitHub", PasswordGenerator.ExtractWebsiteLabel("GitHub"));
        Assert.Equal("BaeckereiMueller", PasswordGenerator.ExtractWebsiteLabel("Bäckerei Müller"));
        Assert.Equal(string.Empty, PasswordGenerator.ExtractWebsiteLabel("192.168.1.1"));
        Assert.Equal(string.Empty, PasswordGenerator.ExtractWebsiteLabel("   "));

        string user = PasswordGenerator.GenerateWebsiteUsername("https://www.hermes.de/paket");
        Assert.StartsWith("Hermes-", user, StringComparison.Ordinal);
        string suffix = user["Hermes-".Length..];
        Assert.Equal(4, suffix.Length);
        Assert.True(char.IsAsciiLetterUpper(suffix[0]) && suffix[0] != 'I' && suffix[0] != 'O');
        Assert.True(char.IsAsciiLetterUpper(suffix[1]) && suffix[1] != 'I' && suffix[1] != 'O');
        Assert.True(char.IsAsciiDigit(suffix[2]) && char.IsAsciiDigit(suffix[3]));

        var deSet = new HashSet<string>(PasswordGenerator.GetUsernameWordList(WordLanguage.De), StringComparer.OrdinalIgnoreCase);
        string fallback = PasswordGenerator.GenerateWebsiteUsername("", "-", WordLanguage.De);
        string[] parts = fallback.Split('-');
        Assert.Equal(2, parts.Length);
        Assert.Contains(parts[0], deSet);
        Assert.Equal(4, parts[1].Length);
    }

    [Fact]
    public void Csharp_importer_merges_1pux_sections_attachments_and_bitwarden_passkeys_into_kdbx4()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "naxvault_imp_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            string puxPath = Path.Combine(tempDir, "sample.1pux");
            string bwPath = Path.Combine(tempDir, "bw.json");
            string outPath = Path.Combine(tempDir, "merged.kdbx");

            var exportData = new
            {
                accounts = new[]
                {
                    new
                    {
                        vaults = new[]
                        {
                            new
                            {
                                attrs = new { name = "Personal" },
                                items = new[]
                                {
                                    new
                                    {
                                        uuid = "u1",
                                        categoryUuid = "001",
                                        overview = new
                                        {
                                            title = "Acme Cloud",
                                            url = "https://www.acme.example/login",
                                            urls = new[] { new { url = "https://console.acme.example" } },
                                            tags = new[] { "cloud" },
                                        },
                                        details = new
                                        {
                                            notesPlain = "Primary cloud account.",
                                            loginFields = new object[]
                                            {
                                                new { value = "bob@acme.example", designation = "username", fieldType = "T" },
                                                new { value = "p@ssword", designation = "password", fieldType = "P" },
                                                new { value = "bob.alt@acme.example", name = "Alt Email", fieldType = "E" },
                                            },
                                            sections = new[]
                                            {
                                                new
                                                {
                                                    title = "MFA",
                                                    fields = new object[]
                                                    {
                                                        new { title = "OTP", value = new { totp = "otpauth://totp/Acme?secret=JBSWY3DPEHPK3PXP" } },
                                                        new { title = "PIN", value = new { concealed = "4321" } },
                                                        new { title = "Backup", value = new { file = new { documentId = "doc9", fileName = "codes.txt" } } },
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            };

            using (var zf = ZipFile.Open(puxPath, ZipArchiveMode.Create))
            {
                WriteZipEntry(zf, "export.attributes", "{\"version\":3}");
                WriteZipEntry(zf, "export.data", JsonSerializer.Serialize(exportData));
                WriteZipEntry(zf, "files/doc9__codes.txt", "CODE-111");
            }

            byte[] fakeDer = [0x30, 0x81, 0x87, .. Enumerable.Range(1, 135).Select(i => (byte)i)];
            string keyB64u = Convert.ToBase64String(fakeDer).TrimEnd('=').Replace('+', '-').Replace('/', '_');
            string cidB64u = Convert.ToBase64String(Encoding.UTF8.GetBytes("cred-001")).TrimEnd('=').Replace('+', '-').Replace('/', '_');
            string uhB64u = Convert.ToBase64String(Encoding.UTF8.GetBytes("uh-001")).TrimEnd('=').Replace('+', '-').Replace('/', '_');

            var bw = new
            {
                items = new[]
                {
                    new
                    {
                        name = "Acme Cloud",
                        login = new
                        {
                            fido2Credentials = new[]
                            {
                                new
                                {
                                    credentialId = "b64." + cidB64u,
                                    keyValue = keyB64u,
                                    rpId = "acme.example",
                                    userHandle = uhB64u,
                                    userName = "bob@acme.example",
                                }
                            }
                        }
                    }
                }
            };
            File.WriteAllText(bwPath, JsonSerializer.Serialize(bw));

            var (db, report) = VaultImporter.ImportFrom1PuxAndBitwarden(puxPath, bwPath);
            Assert.Equal(1, report.PuxItems);
            Assert.Equal(1, report.TotpsPreserved);
            Assert.Equal(1, report.AttachmentsEmbedded);
            Assert.Equal(1, report.PasskeysAttached);

            Kdbx4Format.Save(db, outPath, "TestVaultPass!", createBackup: false);
            var reloaded = Kdbx4Format.Load(outPath, "TestVaultPass!");
            var entry = reloaded.AllEntries().Single();

            Assert.Equal("Acme Cloud", entry.Title);
            Assert.Equal("bob.alt@acme.example", entry.GetCustomField("Alt Email"));
            Assert.Equal("https://console.acme.example", entry.GetCustomField("KP2A_URL_1"));
            Assert.True(entry.HasPasskey);
            var pk = entry.GetPasskey()!;
            Assert.Equal(cidB64u, pk.CredentialId);
            const string pemLabel = "PRIVATE KEY";
            Assert.StartsWith($"-----BEGIN {pemLabel}-----\n", pk.PrivateKeyPem);
            Assert.EndsWith($"\n-----END {pemLabel}-----", pk.PrivateKeyPem);
            Assert.Single(entry.Attachments);
            Assert.Equal("codes.txt", entry.Attachments[0].FileName);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void Csharp_importer_unwraps_1pux_email_and_ssologin_objects_and_normalizes_legacy_fields()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "naxvault_email_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            string puxPath = Path.Combine(tempDir, "email_sample.1pux");
            var exportData = new
            {
                accounts = new[]
                {
                    new
                    {
                        vaults = new[]
                        {
                            new
                            {
                                attrs = new { name = "Personal" },
                                items = new[]
                                {
                                    new
                                    {
                                        uuid = "u-email-1",
                                        categoryUuid = "001",
                                        overview = new { title = "Forum Account", url = "https://forum.example.test" },
                                        details = new
                                        {
                                            loginFields = new object[]
                                            {
                                                new { value = "ForumUser", designation = "username", fieldType = "T" },
                                                new { value = "SecretPass!1", designation = "password", fieldType = "P" },
                                            },
                                            sections = new object[]
                                            {
                                                new
                                                {
                                                    title = "",
                                                    fields = new object[]
                                                    {
                                                        new { title = "E-Mail", value = new { email = new { email_address = "forum@example.test", provider = (object?)null } } },
                                                        new { title = "Masked E-Mail", value = new { email = new { email_address = "masked@example.test", provider = new { fastmail = new { accountId = "a1", aliasId = "m1" } } } } },
                                                        new { title = "Sign in with", value = new { ssoLogin = new { provider = "github", item = new { itemUuid = "i1", vaultUuid = "v1" } } } },
                                                        new { title = "Secondary SSO", value = new { ssoLogin = new { provider = "google" } } },
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            };

            using (var zf = ZipFile.Open(puxPath, ZipArchiveMode.Create))
            {
                WriteZipEntry(zf, "export.attributes", "{\"version\":3}");
                WriteZipEntry(zf, "export.data", JsonSerializer.Serialize(exportData));
            }

            var (db, _) = VaultImporter.ImportFrom1PuxAndBitwarden(puxPath, null);
            var entry = db.AllEntries().Single();
            Assert.Equal("forum@example.test", entry.GetCustomField("E-Mail"));
            Assert.Equal("masked@example.test", entry.GetCustomField("Masked E-Mail"));
            Assert.Equal("GitHub", entry.GetCustomField("Sign in with"));
            Assert.Equal("Google", entry.GetCustomField("Secondary SSO"));

            // Verify legacy vault normalization cleans raw JSON email/ssoLogin fields without touching normal string fields
            entry.SetCustomField("E-Mail", "{\"email_address\": \"legacy@example.test\", \"provider\": null}", false);
            entry.SetCustomField("Sign in with", "{\"provider\": \"microsoft\", \"item\": {\"itemUuid\": \"x\"}}", false);
            entry.SetCustomField("RawJsonNote", "{\"email_address\": \"keep-me\"}", false);

            int normalized = VaultImporter.NormalizeLegacyStructuredFields(db);
            Assert.Equal(2, normalized);
            Assert.Equal("legacy@example.test", entry.GetCustomField("E-Mail"));
            Assert.Equal("Microsoft", entry.GetCustomField("Sign in with"));
            Assert.Equal("{\"email_address\": \"keep-me\"}", entry.GetCustomField("RawJsonNote"));
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void Csharp_importer_skips_1pux_html_checkbox_and_radio_login_fields_and_cleans_legacy_vaults()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "naxvault_chk_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            string puxPath = Path.Combine(tempDir, "checkboxes.1pux");
            var exportData = new
            {
                accounts = new[]
                {
                    new
                    {
                        vaults = new[]
                        {
                            new
                            {
                                attrs = new { name = "Personal" },
                                items = new[]
                                {
                                    new
                                    {
                                        uuid = "u-chk-1",
                                        categoryUuid = "001",
                                        overview = new { title = "Shop Site", url = "https://shop.example.test" },
                                        details = new
                                        {
                                            loginFields = new object[]
                                            {
                                                new { value = "buyer@example.test", designation = "username", fieldType = "E" },
                                                new { value = "Pass!123", designation = "password", fieldType = "P" },
                                                new { value = "✓", name = "orderAddress[account][create]", fieldType = "C" },
                                                new { value = "✓", name = "change_email", fieldType = "R" },
                                                new { value = "A3-ACCOUNT-KEY", name = "account-key", fieldType = "T" },
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            };

            using (var zf = ZipFile.Open(puxPath, ZipArchiveMode.Create))
            {
                WriteZipEntry(zf, "export.attributes", "{\"version\":3}");
                WriteZipEntry(zf, "export.data", JsonSerializer.Serialize(exportData));
            }

            var (db, _) = VaultImporter.ImportFrom1PuxAndBitwarden(puxPath, null);
            var entry = db.AllEntries().Single();
            Assert.Null(entry.GetCustomField("orderAddress[account][create]"));
            Assert.Null(entry.GetCustomField("change_email"));
            Assert.Equal("A3-ACCOUNT-KEY", entry.GetCustomField("account-key"));

            // Simulate a legacy vault that already imported checkbox/radio fields before this fix
            var schema = entry.GetNaxSchema()!;
            entry.SetCustomField("orderAddress[account][create]", "✓", false);
            schema.ExtraLoginFields.Add(new NaxExtraLoginField { Label = "orderAddress[account][create]", FieldType = "C", AttrKey = "orderAddress[account][create]" });
            entry.SetCustomField("NAX_SCHEMA_V1", JsonSerializer.Serialize(schema), true);

            int cleaned = VaultImporter.NormalizeLegacyStructuredFields(db);
            Assert.Equal(1, cleaned);
            Assert.Null(entry.GetCustomField("orderAddress[account][create]"));
            Assert.Equal("A3-ACCOUNT-KEY", entry.GetCustomField("account-key"));

            // Simulate duplicate TOTP fields with the exact same Base32 secret (raw + full otpauth URI)
            entry.Otp = "otpauth://totp/Imported?secret=JBSWY3DPEHPK3PXP";
            entry.SetCustomField("otp_2", "otpauth://totp/Shop:buyer@example.test?secret=JBSWY3DPEHPK3PXP&issuer=Shop", true);
            entry.SetCustomField("otp_3", "otpauth://totp/Shop:buyer@example.test?secret=jbswy3dpehpk3pxp==", true);

            int deduped = VaultImporter.NormalizeLegacyStructuredFields(db);
            Assert.Equal(2, deduped);
            Assert.Equal("otpauth://totp/Shop:buyer@example.test?secret=JBSWY3DPEHPK3PXP&issuer=Shop", entry.Otp);
            Assert.Null(entry.GetCustomField("otp_2"));
            Assert.Null(entry.GetCustomField("otp_3"));
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void Ctap2_passkey_engine_roundtrips_make_credential_and_verifies_ecdsa_assertion_signature()
    {
        byte[] info = Ctap2PasskeyEngine.BuildAuthenticatorGetInfoCbor();
        Assert.NotEmpty(info);

        // Encode a CTAP2 MakeCredential request
        byte[] mcClientHash = SHA256.HashData(Encoding.UTF8.GetBytes("{\"type\":\"webauthn.create\"}"));
        byte[] userId = Encoding.UTF8.GetBytes("user-handle-42");
        var mcWriter = new System.Formats.Cbor.CborWriter(System.Formats.Cbor.CborConformanceMode.Canonical);
        mcWriter.WriteStartMap(4);
        mcWriter.WriteInt32(1); mcWriter.WriteByteString(mcClientHash);
        mcWriter.WriteInt32(2); mcWriter.WriteStartMap(2);
        mcWriter.WriteTextString("id"); mcWriter.WriteTextString("passkeys.example.test");
        mcWriter.WriteTextString("name"); mcWriter.WriteTextString("Passkeys Example");
        mcWriter.WriteEndMap();
        mcWriter.WriteInt32(3); mcWriter.WriteStartMap(3);
        mcWriter.WriteTextString("id"); mcWriter.WriteByteString(userId);
        mcWriter.WriteTextString("name"); mcWriter.WriteTextString("alice@example.test");
        mcWriter.WriteTextString("displayName"); mcWriter.WriteTextString("Alice");
        mcWriter.WriteEndMap();
        mcWriter.WriteInt32(4); mcWriter.WriteStartArray(1);
        mcWriter.WriteStartMap(2);
        mcWriter.WriteTextString("alg"); mcWriter.WriteInt32(-7);
        mcWriter.WriteTextString("type"); mcWriter.WriteTextString("public-key");
        mcWriter.WriteEndMap();
        mcWriter.WriteEndArray();
        mcWriter.WriteEndMap();

        var decodedMc = Ctap2PasskeyEngine.DecodeMakeCredentialRequest(mcWriter.Encode());
        Assert.Equal("passkeys.example.test", decodedMc.RpId);
        Assert.Equal("alice@example.test", decodedMc.UserName);

        var db = new VaultDatabase();
        var created = Ctap2PasskeyEngine.CreatePasskey(decodedMc, db);
        Assert.NotEmpty(created.CborResponse);
        var savedEntry = Ctap2PasskeyEngine.SaveCreatedPasskeyToVault(db, created);
        Assert.True(savedEntry.HasPasskey);

        // Encode a CTAP2 GetAssertion request with allowList pointing to the created credential
        byte[] gaClientHash = SHA256.HashData(Encoding.UTF8.GetBytes("{\"type\":\"webauthn.get\"}"));
        var gaWriter = new System.Formats.Cbor.CborWriter(System.Formats.Cbor.CborConformanceMode.Canonical);
        gaWriter.WriteStartMap(3);
        gaWriter.WriteInt32(1); gaWriter.WriteTextString("passkeys.example.test");
        gaWriter.WriteInt32(2); gaWriter.WriteByteString(gaClientHash);
        gaWriter.WriteInt32(3); gaWriter.WriteStartArray(1);
        gaWriter.WriteStartMap(2);
        gaWriter.WriteTextString("id"); gaWriter.WriteByteString(created.CredentialId);
        gaWriter.WriteTextString("type"); gaWriter.WriteTextString("public-key");
        gaWriter.WriteEndMap();
        gaWriter.WriteEndArray();
        gaWriter.WriteEndMap();

        var decodedGa = Ctap2PasskeyEngine.DecodeGetAssertionRequest(gaWriter.Encode());
        var matches = Ctap2PasskeyEngine.FindMatchingPasskeys(db, decodedGa);
        Assert.Single(matches);

        var assertion = Ctap2PasskeyEngine.SignAssertion(decodedGa, matches[0].Entry, matches[0].Passkey);
        Assert.NotEmpty(assertion.CborResponse);

        // Parse the CBOR assertion response and verify the DER ECDSA signature against the stored public key
        var reader = new System.Formats.Cbor.CborReader(assertion.CborResponse);
        byte[] authData = [];
        byte[] sig = [];
        reader.ReadStartMap();
        while (reader.PeekState() != System.Formats.Cbor.CborReaderState.EndMap)
        {
            int k = reader.ReadInt32();
            if (k == 2) authData = reader.ReadByteString();
            else if (k == 3) sig = reader.ReadByteString();
            else reader.SkipValue();
        }
        reader.ReadEndMap();

        byte[] signedPayload = [.. authData, .. gaClientHash];
        using var verifyKey = ECDsa.Create();
        verifyKey.ImportFromPem(created.PrivateKeyPem);
        Assert.True(verifyKey.VerifyData(signedPayload, sig, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
    }

    [Fact]
    public void Ssh_key_service_generates_valid_openssh_ed25519_key_pair_and_fingerprint()
    {
        const string opensshLabel = "OPENSSH PRIVATE KEY";
        const string pkcs8Label = "PRIVATE KEY";
        var kp = SshKeyService.GenerateEd25519KeyPair("dev@nax-vault");
        Assert.StartsWith($"-----BEGIN {opensshLabel}-----", kp.PrivateKeyOpenSsh);
        Assert.EndsWith($"-----END {opensshLabel}-----", kp.PrivateKeyOpenSsh);
        Assert.StartsWith("ssh-ed25519 ", kp.PublicKeyAuthorized);
        Assert.EndsWith(" dev@nax-vault", kp.PublicKeyAuthorized);
        Assert.StartsWith("SHA256:", kp.FingerprintSha256);
        Assert.Equal(kp.FingerprintSha256, SshKeyService.ComputeSha256Fingerprint(kp.PublicKeyAuthorized));
        Assert.Equal("ssh-ed25519", SshKeyService.DetectKeyType(kp.PublicKeyAuthorized, kp.PrivateKeyOpenSsh));

        // Verify ssh-keygen.exe accepts our generated OpenSSH private key and derives the exact same public key
        string tempDir = Path.Combine(Path.GetTempPath(), "naxvault_ssh_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            string keyPath = Path.Combine(tempDir, "id_ed25519");
            File.WriteAllText(keyPath, kp.PrivateKeyOpenSsh.Replace("\r\n", "\n") + "\n", new UTF8Encoding(false));
            var psi = new ProcessStartInfo("ssh-keygen.exe", ["-y", "-f", keyPath])
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            using var proc = Process.Start(psi)!;
            string derivedPub = proc.StandardOutput.ReadToEnd().Trim();
            string stderr = proc.StandardError.ReadToEnd().Trim();
            proc.WaitForExit(5000);
            Assert.True(proc.ExitCode == 0, $"ssh-keygen -y rejected generated key: {stderr}");
            Assert.Equal(kp.PublicKeyAuthorized.Split(' ')[1], derivedPub.Split(' ')[1]);

            // Verify PKCS#8 Ed25519 private keys (as exported by 1Password .1pux) convert cleanly to OpenSSH format
            var bcGen = new Org.BouncyCastle.Crypto.Generators.Ed25519KeyPairGenerator();
            bcGen.Init(new Org.BouncyCastle.Crypto.Parameters.Ed25519KeyGenerationParameters(new Org.BouncyCastle.Security.SecureRandom()));
            var bcKp = bcGen.GenerateKeyPair();
            byte[] pkcs8Der = Org.BouncyCastle.Pkcs.PrivateKeyInfoFactory.CreatePrivateKeyInfo(bcKp.Private).GetDerEncoded();
            string pkcs8Pem = $"-----BEGIN {pkcs8Label}-----\n" + Convert.ToBase64String(pkcs8Der) + $"\n-----END {pkcs8Label}-----\n";
            string converted = SshKeyService.ConvertToOpenSshPrivateKeyIfNeeded(pkcs8Pem, "1p-import");
            Assert.StartsWith($"-----BEGIN {opensshLabel}-----", converted);

            string convPath = Path.Combine(tempDir, "id_ed25519_from_pkcs8");
            File.WriteAllText(convPath, converted, new UTF8Encoding(false));
            var psi2 = new ProcessStartInfo("ssh-keygen.exe", ["-y", "-f", convPath])
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            using var proc2 = Process.Start(psi2)!;
            string derived2 = proc2.StandardOutput.ReadToEnd().Trim();
            string stderr2 = proc2.StandardError.ReadToEnd().Trim();
            proc2.WaitForExit(5000);
            Assert.True(proc2.ExitCode == 0, $"ssh-keygen -y rejected PKCS#8-converted key: {stderr2}");
            Assert.StartsWith("ssh-ed25519 ", derived2);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void Export_encrypted_kdbx_does_not_overwrite_live_vault_filepath()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "naxvault_exppath_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            string primaryPath = Path.Combine(tempDir, "primary.kdbx");
            string backupPath = Path.Combine(tempDir, "cloud_backup.kdbx");
            var db = new VaultDatabase { DatabaseName = "LiveVault", FilePath = primaryPath };
            db.GetOrCreateGroupPath("Personal", "Logins").Entries.Add(new VaultEntry { Title = "Site", Password = "secret" });

            VaultExporter.ExportEncryptedKdbx(db, backupPath, "pw123");
            Assert.Equal(primaryPath, db.FilePath);
            Assert.True(File.Exists(backupPath));
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task Snapshot_save_survives_concurrent_ui_mutation_without_exception()
    {
        var db = new VaultDatabase { DatabaseName = "ConcurrentTest" };
        var grp = db.GetOrCreateGroupPath("Personal", "Logins");
        for (int i = 0; i < 40; i++)
        {
            var e = new VaultEntry { Group = grp, Title = $"Entry {i}", Password = $"pw-{i}" };
            e.SetCustomField("FieldA", "ValA", false);
            grp.Entries.Add(e);
        }

        var snap = db.CreateSnapshot();
        var saveTask = Task.Run(() => Kdbx4Format.SaveToBytes(snap, "MasterPass!1"));

        // Mutate the live database heavily while the snapshot is being encrypted on a background thread
        for (int i = 0; i < 40; i++)
        {
            grp.Entries[i].CustomFields.Clear();
            grp.Entries[i].SetCustomField("Mutated", "Yes", false);
            grp.Entries.Add(new VaultEntry { Group = grp, Title = $"New {i}" });
        }

        byte[] raw = await saveTask;
        var reloaded = Kdbx4Format.LoadFromBytes(raw, "MasterPass!1");
        Assert.Equal(40, reloaded.AllEntries().Count());
    }

    [Fact]
    public void Kdbx4_roundtrip_preserves_entry_history_created_by_pykeepass()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "naxvault_hist_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            string pyKdbx = Path.Combine(tempDir, "with_history.kdbx");
            string csKdbx = Path.Combine(tempDir, "roundtrip.kdbx");

            RunPy($@"
from pykeepass import create_database
kp = create_database(r'{pyKdbx}', password='HistPassword!1')
g = kp.add_group(kp.root_group, 'Personal')
e = kp.add_entry(g, 'Bank', 'alice', 'old-password')
e.save_history()
e.password = 'new-password'
kp.save()
");

            var loaded = Kdbx4Format.Load(pyKdbx, "HistPassword!1");
            var entry = loaded.AllEntries().Single();
            Assert.Equal("new-password", entry.Password);
            Assert.Single(entry.History);
            Assert.Equal("old-password", entry.History[0].Password);

            Kdbx4Format.Save(loaded, csKdbx, "HistPassword!1", createBackup: false);

            RunPy($@"
from pykeepass import PyKeePass
kp = PyKeePass(r'{csKdbx}', password='HistPassword!1')
e = kp.find_entries(title='Bank', first=True)
assert e is not None
assert e.password == 'new-password'
assert len(e.history) == 1
assert e.history[0].password == 'old-password'
");
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void Importer_sanitizes_path_traversal_in_attachment_filenames()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "naxvault_trav_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            string puxPath = Path.Combine(tempDir, "trav.1pux");
            var exportData = new
            {
                accounts = new[]
                {
                    new
                    {
                        vaults = new[]
                        {
                            new
                            {
                                attrs = new { name = "Personal" },
                                items = new[]
                                {
                                    new
                                    {
                                        uuid = "u-trav",
                                        categoryUuid = "006",
                                        overview = new { title = "Doc" },
                                        details = new
                                        {
                                            documentAttributes = new { documentId = "d1", fileName = @"..\..\evil.exe" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            };
            using (var zf = ZipFile.Open(puxPath, ZipArchiveMode.Create))
            {
                WriteZipEntry(zf, "export.attributes", "{\"version\":3}");
                WriteZipEntry(zf, "export.data", JsonSerializer.Serialize(exportData));
                WriteZipEntry(zf, "files/d1__payload", "DATA");
            }

            var (db, _) = VaultImporter.ImportFrom1PuxAndBitwarden(puxPath, null);
            var att = db.AllEntries().Single().Attachments.Single();
            Assert.Equal("evil.exe", att.FileName);
            Assert.DoesNotContain("..", att.FileName);
            Assert.DoesNotContain("\\", att.FileName);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void Ctap2_rejects_short_client_data_hash_and_empty_user_id()
    {
        var w = new System.Formats.Cbor.CborWriter(System.Formats.Cbor.CborConformanceMode.Canonical);
        w.WriteStartMap(3);
        w.WriteInt32(1); w.WriteByteString([0x01]); // invalid: must be 32 bytes
        w.WriteInt32(2); w.WriteStartMap(1); w.WriteTextString("id"); w.WriteTextString("example.test"); w.WriteEndMap();
        w.WriteInt32(3); w.WriteStartMap(1); w.WriteTextString("id"); w.WriteByteString([]); w.WriteEndMap(); // invalid: empty
        w.WriteEndMap();

        Assert.Throws<InvalidDataException>(() => Ctap2PasskeyEngine.DecodeMakeCredentialRequest(w.Encode()));
    }

    [Fact]
    public void Kdbx4_interoperates_bidirectionally_with_pykeepass()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "naxvault_interop_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            string pyKdbx = Path.Combine(tempDir, "from_py.kdbx");
            string csKdbx = Path.Combine(tempDir, "from_cs.kdbx");

            // 1. Create KDBX 4 in pykeepass
            RunPy($@"
from pykeepass import create_database
kp = create_database(r'{pyKdbx}', password='InteropPassword!99')
g = kp.add_group(kp.root_group, 'Personal')
e = kp.add_entry(g, 'Interop Entry', 'alice', 'p@ss!', url='https://example.com', otp='otpauth://totp/X?secret=JBSWY3DPEHPK3PXP')
e.set_custom_property('SecretField', 'top-secret', protect=True)
bid = kp.add_binary(b'HELLO-BIN')
e.add_attachment(bid, 'hello.txt')
kp.save()
");

            // 2. Load pykeepass KDBX 4 in C# Kdbx4Format and verify all fields
            var loaded = Kdbx4Format.Load(pyKdbx, "InteropPassword!99");
            var entry = loaded.AllEntries().Single();
            Assert.Equal("Interop Entry", entry.Title);
            Assert.Equal("alice", entry.Username);
            Assert.Equal("p@ss!", entry.Password);
            Assert.Equal("https://example.com", entry.Url);
            Assert.Equal("otpauth://totp/X?secret=JBSWY3DPEHPK3PXP", entry.Otp);
            Assert.Equal("top-secret", entry.GetCustomField("SecretField"));
            Assert.Single(entry.Attachments);
            Assert.Equal("hello.txt", entry.Attachments[0].FileName);
            Assert.Equal("HELLO-BIN", Encoding.UTF8.GetString(entry.Attachments[0].Data));

            // 3. Re-save with C# Kdbx4Format and open in pykeepass
            entry.SetCustomField("AddedInCSharp", "cs-secret-val", isProtected: true);
            Kdbx4Format.Save(loaded, csKdbx, "InteropPassword!99", createBackup: false);

            RunPy($@"
from pykeepass import PyKeePass
kp = PyKeePass(r'{csKdbx}', password='InteropPassword!99')
e = kp.find_entries(title='Interop Entry', first=True)
assert e is not None
assert e.username == 'alice'
assert e.password == 'p@ss!'
assert e.otp == 'otpauth://totp/X?secret=JBSWY3DPEHPK3PXP'
assert e.get_custom_property('SecretField') == 'top-secret'
assert e.get_custom_property('AddedInCSharp') == 'cs-secret-val'
assert len(e.attachments) == 1 and e.attachments[0].data == b'HELLO-BIN'
");
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    private static void RunPy(string script)
    {
        var psi = new ProcessStartInfo("py", ["-c", script])
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        using var proc = Process.Start(psi)!;
        string stderr = proc.StandardError.ReadToEnd();
        proc.WaitForExit();
        Assert.True(proc.ExitCode == 0, $"Python script failed (exit {proc.ExitCode}): {stderr}");
    }

    private static void WriteZipEntry(ZipArchive zf, string name, string text)
    {
        var e = zf.CreateEntry(name);
        using var s = e.Open();
        using var sw = new StreamWriter(s, Encoding.UTF8);
        sw.Write(text);
    }
}
