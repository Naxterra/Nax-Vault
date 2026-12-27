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
