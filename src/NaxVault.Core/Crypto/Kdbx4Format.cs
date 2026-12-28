using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using System.Xml.Linq;
using NaxVault.Core.Models;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;

namespace NaxVault.Core.Crypto;

/// <summary>
/// Self-contained KDBX 4.0/4.1 reader and writer supporting Argon2id/Argon2d/AES-KDF,
/// AES-256-CBC and ChaCha20 outer ciphers, HMAC-SHA256 block streams, GZip compression,
/// and ChaCha20/Salsa20 protected inner streams.
/// </summary>
public static class Kdbx4Format
{
    private const uint Sig1 = 0x9AA2D903;
    private const uint Sig2 = 0xB54BFB67;

    private static readonly byte[] CipherAes256 = Convert.FromHexString("31C1F2E6BF714350BE5805216AFC5AFF");
    private static readonly byte[] CipherChaCha20 = Convert.FromHexString("D6038A2B8B6F4CB5A524339A31DBB59A");

    private static readonly byte[] KdfArgon2d = Convert.FromHexString("EF636DDF8C29444B91F7A9A403E30A0C");
    private static readonly byte[] KdfArgon2id = Convert.FromHexString("9E298B1956DB4773B23DFC3EC6F0A1E6");
    private static readonly byte[] KdfAes = Convert.FromHexString("C9D9F39A628A4460BF740D08C18A4FEA");

    private static readonly byte[] Salsa20Iv = Convert.FromHexString("E830094B97205D2A");
    private static readonly DateTimeOffset KdbxEpoch = new(1, 1, 1, 0, 0, 0, TimeSpan.Zero);

    public static VaultDatabase Load(string path, string masterPassword)
    {
        var raw = File.ReadAllBytes(path);
        var db = LoadFromBytes(raw, masterPassword);
        db.FilePath = path;
        return db;
    }

    public static VaultDatabase LoadFromBytes(byte[] fileBytes, string masterPassword)
    {
        using var ms = new MemoryStream(fileBytes, writable: false);
        using var br = new BinaryReader(ms, Encoding.UTF8, leaveOpen: true);

        uint s1 = br.ReadUInt32();
        uint s2 = br.ReadUInt32();
        if (s1 != Sig1 || s2 != Sig2)
        {
            throw new InvalidDataException("Not a valid KDBX file (invalid signature).");
        }

        ushort minor = br.ReadUInt16();
        ushort major = br.ReadUInt16();
        if (major != 4)
        {
            throw new NotSupportedException($"Unsupported KDBX version {major}.{minor}. Only KDBX 4.x is supported.");
        }

        byte[]? cipherId = null;
        uint compression = 0;
        byte[]? masterSeed = null;
        byte[]? encryptionIv = null;
        Dictionary<string, object>? kdfParams = null;

        while (true)
        {
            byte fieldId = br.ReadByte();
            int len = br.ReadInt32();
            byte[] data = ReadCheckedBytes(br, len, maxLen: 16 * 1024 * 1024);
            if (fieldId == 0)
            {
                break;
            }
            switch (fieldId)
            {
                case 2: cipherId = data; break;
                case 3:
                    if (data.Length != 4) throw new InvalidDataException("Invalid KDBX compression header length.");
                    compression = BinaryPrimitives.ReadUInt32LittleEndian(data);
                    break;
                case 4: masterSeed = data; break;
                case 7: encryptionIv = data; break;
                case 11: kdfParams = ReadVariantDictionary(data); break;
            }
        }

        int headerLength = (int)ms.Position;
        byte[] headerBytes = fileBytes.AsSpan(0, headerLength).ToArray();
        byte[] storedHeaderHash = ReadCheckedBytes(br, 32, 32);
        byte[] storedHeaderHmac = ReadCheckedBytes(br, 32, 32);

        byte[] computedHeaderHash = SHA256.HashData(headerBytes);
        if (!CryptographicOperations.FixedTimeEquals(storedHeaderHash, computedHeaderHash))
        {
            throw new InvalidDataException("KDBX header SHA-256 verification failed.");
        }

        if (cipherId is null || masterSeed is null || encryptionIv is null || kdfParams is null)
        {
            throw new InvalidDataException("KDBX 4 outer header is missing required fields.");
        }

        byte[] pwBytes = Encoding.UTF8.GetBytes(masterPassword);
        byte[]? compositeKey = null;
        byte[]? transformedKey = null;
        byte[]? masterKey = null;
        byte[]? hmacKey64 = null;
        byte[]? decryptedPayload = null;
        try
        {
            byte[] pwHash = SHA256.HashData(pwBytes);
            try
            {
                compositeKey = SHA256.HashData(pwHash);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pwHash);
            }
            transformedKey = DeriveKey(compositeKey, kdfParams);
            masterKey = SHA256.HashData(Concat(masterSeed, transformedKey));
            hmacKey64 = SHA512.HashData(Concat(masterSeed, transformedKey, [0x01]));

            byte[] headerHmacKey = ComputeBlockHmacKey(ulong.MaxValue, hmacKey64);
            byte[] computedHeaderHmac = HMACSHA256.HashData(headerHmacKey, headerBytes);
            CryptographicOperations.ZeroMemory(headerHmacKey);
            if (!CryptographicOperations.FixedTimeEquals(storedHeaderHmac, computedHeaderHmac))
            {
                throw new CryptographicException("Invalid master password or corrupted KDBX header HMAC.");
            }

            byte[] encryptedPayload = ReadHmacBlockStream(br, hmacKey64);
            decryptedPayload = DecryptOuter(encryptedPayload, cipherId, masterKey, encryptionIv);

            byte[] innerPayload = compression switch
            {
                0 => decryptedPayload,
                1 => DecompressGZip(decryptedPayload),
                _ => throw new NotSupportedException($"Unsupported KDBX compression flag: {compression}"),
            };

            try
            {
                return ParseInnerPayload(innerPayload);
            }
            finally
            {
                if (!ReferenceEquals(innerPayload, decryptedPayload))
                {
                    CryptographicOperations.ZeroMemory(innerPayload);
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pwBytes);
            if (compositeKey is not null) CryptographicOperations.ZeroMemory(compositeKey);
            if (transformedKey is not null) CryptographicOperations.ZeroMemory(transformedKey);
            if (masterKey is not null) CryptographicOperations.ZeroMemory(masterKey);
            if (hmacKey64 is not null) CryptographicOperations.ZeroMemory(hmacKey64);
            if (decryptedPayload is not null) CryptographicOperations.ZeroMemory(decryptedPayload);
        }
    }

    public static void Save(VaultDatabase db, string outputPath, string masterPassword, bool createBackup = true)
    {
        byte[] bytes = SaveToBytes(db, masterPassword);
        var fullOut = Path.GetFullPath(outputPath);
        Directory.CreateDirectory(Path.GetDirectoryName(fullOut)!);
        string tmpPath = $"{fullOut}.{Guid.NewGuid():N}.tmp";

        try
        {
            using (var fs = new FileStream(tmpPath, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                fs.Write(bytes, 0, bytes.Length);
                fs.Flush(flushToDisk: true);
            }

            // Verify readback (entries, passkeys, and attachments) before replacing the live vault file
            var verify = Load(tmpPath, masterPassword);
            var expectedEntries = db.AllEntries().ToList();
            var actualEntries = verify.AllEntries().ToList();
            if (actualEntries.Count != expectedEntries.Count)
            {
                throw new InvalidDataException($"Readback entry count mismatch: expected {expectedEntries.Count}, got {actualEntries.Count}.");
            }
            int expectedPasskeys = expectedEntries.Count(e => e.HasPasskey);
            int actualPasskeys = actualEntries.Count(e => e.HasPasskey);
            if (actualPasskeys != expectedPasskeys)
            {
                throw new InvalidDataException($"Readback passkey count mismatch: expected {expectedPasskeys}, got {actualPasskeys}.");
            }
            int expectedAtts = expectedEntries.Sum(e => e.Attachments.Count);
            int actualAtts = actualEntries.Sum(e => e.Attachments.Count);
            if (actualAtts != expectedAtts)
            {
                throw new InvalidDataException($"Readback attachment count mismatch: expected {expectedAtts}, got {actualAtts}.");
            }

            if (createBackup && File.Exists(fullOut))
            {
                string bakPath = fullOut + ".bak";
                File.Copy(fullOut, bakPath, overwrite: true);
            }

            File.Move(tmpPath, fullOut, overwrite: true);
        }
        catch
        {
            try { File.Delete(tmpPath); } catch { }
            throw;
        }
    }

    public static byte[] SaveToBytes(VaultDatabase db, string masterPassword)
    {
        byte[] masterSeed = RandomNumberGenerator.GetBytes(32);
        byte[] encryptionIv = RandomNumberGenerator.GetBytes(16);
        byte[] kdfSalt = RandomNumberGenerator.GetBytes(32);
        byte[] innerStreamKey = RandomNumberGenerator.GetBytes(64);

        var kdfParams = new Dictionary<string, object>
        {
            ["$UUID"] = KdfArgon2id,
            ["S"] = kdfSalt,
            ["P"] = 2u,
            ["M"] = 64UL * 1024UL * 1024UL,
            ["I"] = 2UL,
            ["V"] = 0x13u,
        };

        byte[] kdfBytes = WriteVariantDictionary(kdfParams);
        byte[] headerBytes;
        using (var hms = new MemoryStream())
        using (var hbw = new BinaryWriter(hms, Encoding.UTF8, leaveOpen: true))
        {
            hbw.Write(Sig1);
            hbw.Write(Sig2);
            hbw.Write((ushort)1); // minor (KDBX 4.1, required for Argon2id per KDBX 4.1 spec)
            hbw.Write((ushort)4); // major
            WriteOuterHeaderField(hbw, 2, CipherAes256);
            WriteOuterHeaderField(hbw, 3, BitConverter.GetBytes(1u)); // GZip
            WriteOuterHeaderField(hbw, 4, masterSeed);
            WriteOuterHeaderField(hbw, 7, encryptionIv);
            WriteOuterHeaderField(hbw, 11, kdfBytes);
            WriteOuterHeaderField(hbw, 0, [0x0D, 0x0A, 0x0D, 0x0A]);
            headerBytes = hms.ToArray();
        }

        byte[] pwBytes = Encoding.UTF8.GetBytes(masterPassword);
        byte[]? compositeKey = null;
        byte[]? transformedKey = null;
        byte[]? masterKey = null;
        byte[]? hmacKey64 = null;
        byte[]? innerPayload = null;
        try
        {
            byte[] pwHash = SHA256.HashData(pwBytes);
            try
            {
                compositeKey = SHA256.HashData(pwHash);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pwHash);
            }
            transformedKey = DeriveKey(compositeKey, kdfParams);
            masterKey = SHA256.HashData(Concat(masterSeed, transformedKey));
            hmacKey64 = SHA512.HashData(Concat(masterSeed, transformedKey, [0x01]));

            byte[] headerHash = SHA256.HashData(headerBytes);
            byte[] headerHmacKey = ComputeBlockHmacKey(ulong.MaxValue, hmacKey64);
            byte[] headerHmac = HMACSHA256.HashData(headerHmacKey, headerBytes);
            CryptographicOperations.ZeroMemory(headerHmacKey);

            innerPayload = BuildInnerPayload(db, innerStreamKey);
            byte[] compressed = CompressGZip(innerPayload);
            byte[] encrypted = EncryptAes256Cbc(compressed, masterKey, encryptionIv);

            using var outMs = new MemoryStream();
            using var outBw = new BinaryWriter(outMs, Encoding.UTF8, leaveOpen: true);
            outBw.Write(headerBytes);
            outBw.Write(headerHash);
            outBw.Write(headerHmac);
            WriteHmacBlockStream(outBw, encrypted, hmacKey64);
            return outMs.ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pwBytes);
            CryptographicOperations.ZeroMemory(innerStreamKey);
            if (compositeKey is not null) CryptographicOperations.ZeroMemory(compositeKey);
            if (transformedKey is not null) CryptographicOperations.ZeroMemory(transformedKey);
            if (masterKey is not null) CryptographicOperations.ZeroMemory(masterKey);
            if (hmacKey64 is not null) CryptographicOperations.ZeroMemory(hmacKey64);
            if (innerPayload is not null) CryptographicOperations.ZeroMemory(innerPayload);
        }
    }

    private static VaultDatabase ParseInnerPayload(byte[] innerPayload)
    {
        using var ms = new MemoryStream(innerPayload, writable: false);
        using var br = new BinaryReader(ms, Encoding.UTF8, leaveOpen: true);

        uint streamId = 0;
        byte[]? streamKey = null;
        var binaries = new List<byte[]>();

        while (true)
        {
            byte fieldId = br.ReadByte();
            int len = br.ReadInt32();
            byte[] data = ReadCheckedBytes(br, len, maxLen: 128 * 1024 * 1024);
            if (fieldId == 0)
            {
                break;
            }
            switch (fieldId)
            {
                case 1:
                    if (data.Length != 4) throw new InvalidDataException("Invalid KDBX inner stream ID length.");
                    streamId = BinaryPrimitives.ReadUInt32LittleEndian(data);
                    break;
                case 2: streamKey = data; break;
                case 3:
                    // First byte is flags (bit 0 = memory protection), remaining bytes are binary payload
                    binaries.Add(data.Length > 1 ? data.AsSpan(1).ToArray() : []);
                    break;
            }
        }

        IStreamCipher? innerCipher = CreateInnerCipher(streamId, streamKey);
        if (streamKey is not null) CryptographicOperations.ZeroMemory(streamKey);

        int xmlLen = (int)(ms.Length - ms.Position);
        byte[] xmlBytes = ReadCheckedBytes(br, xmlLen, maxLen: 128 * 1024 * 1024);
        string xmlText = Encoding.UTF8.GetString(xmlBytes).TrimStart('\uFEFF');

        var xmlSettings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = 128 * 1024 * 1024,
        };
        XDocument doc;
        using (var sr = new StringReader(xmlText))
        using (var xr = XmlReader.Create(sr, xmlSettings))
        {
            doc = XDocument.Load(xr, LoadOptions.PreserveWhitespace);
        }
        var db = new VaultDatabase();
        var meta = doc.Root?.Element("Meta");
        if (meta is not null)
        {
            db.DatabaseName = meta.Element("DatabaseName")?.Value ?? "Nax-Vault";
        }

        var rootGroupEl = doc.Root?.Element("Root")?.Element("Group");
        if (rootGroupEl is not null)
        {
            db.RootGroup = ParseGroup(rootGroupEl, null, innerCipher, binaries);
        }
        return db;
    }

    private static VaultGroup ParseGroup(XElement el, VaultGroup? parent, IStreamCipher? innerCipher, List<byte[]> binaries)
    {
        var grp = new VaultGroup
        {
            Uuid = ParseUuid(el.Element("UUID")?.Value),
            Name = el.Element("Name")?.Value ?? "Group",
            IconId = int.TryParse(el.Element("IconID")?.Value, out int icon) ? icon : 48,
            Parent = parent,
            CreatedUtc = ParseKdbxTime(el.Element("Times")?.Element("CreationTime")?.Value),
            ModifiedUtc = ParseKdbxTime(el.Element("Times")?.Element("LastModificationTime")?.Value),
        };

        foreach (var child in el.Elements())
        {
            if (child.Name == "Entry")
            {
                grp.Entries.Add(ParseEntry(child, grp, innerCipher, binaries));
            }
            else if (child.Name == "Group")
            {
                grp.Subgroups.Add(ParseGroup(child, grp, innerCipher, binaries));
            }
        }

        return grp;
    }

    private static VaultEntry ParseEntry(XElement el, VaultGroup group, IStreamCipher? innerCipher, List<byte[]> binaries)
    {
        var entry = new VaultEntry
        {
            Uuid = ParseUuid(el.Element("UUID")?.Value),
            Group = group,
            IconId = int.TryParse(el.Element("IconID")?.Value, out int icon) ? icon : 0,
            CreatedUtc = ParseKdbxTime(el.Element("Times")?.Element("CreationTime")?.Value),
            ModifiedUtc = ParseKdbxTime(el.Element("Times")?.Element("LastModificationTime")?.Value),
        };

        string? tagsRaw = el.Element("Tags")?.Value;
        if (!string.IsNullOrWhiteSpace(tagsRaw))
        {
            foreach (var t in tagsRaw.Split([';', ','], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                entry.Tags.Add(t);
            }
        }

        // Process Entry children in exact XML document order so the inner stream cipher stays synchronized
        // regardless of whether <History> appears before or after <String> elements.
        foreach (var child in el.Elements())
        {
            if (child.Name == "String")
            {
                string key = child.Element("Key")?.Value ?? "";
                var valEl = child.Element("Value");
                string val = valEl?.Value ?? "";
                bool isProtected = string.Equals(valEl?.Attribute("Protected")?.Value, "True", StringComparison.OrdinalIgnoreCase);

                if (isProtected && innerCipher is not null && val.Length > 0)
                {
                    byte[] enc = Convert.FromBase64String(val);
                    byte[] dec = new byte[enc.Length];
                    innerCipher.ProcessBytes(enc, 0, enc.Length, dec, 0);
                    val = Encoding.UTF8.GetString(dec);
                }

                switch (key)
                {
                    case "Title": entry.Title = val; break;
                    case "UserName": entry.Username = val; break;
                    case "Password": entry.Password = val; break;
                    case "URL": entry.Url = val; break;
                    case "Notes": entry.Notes = val; break;
                    case "otp": entry.Otp = val; break;
                    default:
                        if (!string.IsNullOrEmpty(key))
                        {
                            entry.CustomFields.Add(new CustomField { Key = key, Value = val, IsProtected = isProtected });
                        }
                        break;
                }
            }
            else if (child.Name == "History")
            {
                foreach (var histEntryEl in child.Elements("Entry"))
                {
                    entry.History.Add(ParseEntry(histEntryEl, group, innerCipher, binaries));
                }
            }
            else if (child.Name == "Binary")
            {
                string fname = child.Element("Key")?.Value ?? "attachment.bin";
                string? refStr = child.Element("Value")?.Attribute("Ref")?.Value;
                if (int.TryParse(refStr, out int refIdx) && refIdx >= 0 && refIdx < binaries.Count)
                {
                    entry.Attachments.Add(new VaultAttachment { FileName = fname, Data = binaries[refIdx] });
                }
            }
        }

        return entry;
    }

    private static byte[] BuildInnerPayload(VaultDatabase db, byte[] innerStreamKey)
    {
        var binaries = new List<byte[]>();
        var innerCipher = CreateInnerCipher(3, innerStreamKey)!; // ChaCha20

        var rootGroupXml = SerializeGroup(db.RootGroup, innerCipher, binaries);
        var doc = new XDocument(
            new XDeclaration("1.0", "utf-8", "yes"),
            new XElement("KeePassFile",
                new XElement("Meta",
                    new XElement("Generator", "Nax-Vault"),
                    new XElement("DatabaseName", db.DatabaseName),
                    new XElement("MemoryProtection",
                        new XElement("ProtectTitle", "False"),
                        new XElement("ProtectUserName", "False"),
                        new XElement("ProtectPassword", "True"),
                        new XElement("ProtectURL", "False"),
                        new XElement("ProtectNotes", "False")
                    )
                ),
                new XElement("Root", rootGroupXml)
            )
        );

        byte[] xmlBytes;
        using (var xms = new MemoryStream())
        {
            var settings = new XmlWriterSettings { Encoding = new UTF8Encoding(false), Indent = false };
            using (var xw = XmlWriter.Create(xms, settings))
            {
                doc.Save(xw);
            }
            xmlBytes = xms.ToArray();
        }

        using var ms = new MemoryStream();
        using var bw = new BinaryWriter(ms, Encoding.UTF8, leaveOpen: true);
        WriteInnerHeaderField(bw, 1, BitConverter.GetBytes(3u)); // ChaCha20
        WriteInnerHeaderField(bw, 2, innerStreamKey);
        foreach (var bin in binaries)
        {
            byte[] withFlag = new byte[bin.Length + 1];
            withFlag[0] = 0x01; // protected
            Buffer.BlockCopy(bin, 0, withFlag, 1, bin.Length);
            WriteInnerHeaderField(bw, 3, withFlag);
        }
        WriteInnerHeaderField(bw, 0, []);
        bw.Write(xmlBytes);
        return ms.ToArray();
    }

    private static XElement SerializeGroup(VaultGroup grp, IStreamCipher innerCipher, List<byte[]> binaries)
    {
        var el = new XElement("Group",
            new XElement("UUID", Convert.ToBase64String(grp.Uuid)),
            new XElement("Name", grp.Name),
            new XElement("IconID", grp.IconId),
            new XElement("Times",
                new XElement("CreationTime", FormatKdbxTime(grp.CreatedUtc)),
                new XElement("LastModificationTime", FormatKdbxTime(grp.ModifiedUtc))
            )
        );

        foreach (var entry in grp.Entries)
        {
            el.Add(SerializeEntry(entry, innerCipher, binaries));
        }
        foreach (var sub in grp.Subgroups)
        {
            el.Add(SerializeGroup(sub, innerCipher, binaries));
        }
        return el;
    }

    private static XElement SerializeEntry(VaultEntry entry, IStreamCipher innerCipher, List<byte[]> binaries)
    {
        var el = new XElement("Entry",
            new XElement("UUID", Convert.ToBase64String(entry.Uuid)),
            new XElement("IconID", entry.IconId),
            new XElement("Tags", string.Join(";", entry.Tags)),
            new XElement("Times",
                new XElement("CreationTime", FormatKdbxTime(entry.CreatedUtc)),
                new XElement("LastModificationTime", FormatKdbxTime(entry.ModifiedUtc))
            )
        );

        el.Add(MakeStringEl("Title", entry.Title, false, innerCipher));
        el.Add(MakeStringEl("UserName", entry.Username, false, innerCipher));
        el.Add(MakeStringEl("Password", entry.Password, true, innerCipher));
        el.Add(MakeStringEl("URL", entry.Url, false, innerCipher));
        el.Add(MakeStringEl("Notes", entry.Notes, false, innerCipher));
        if (!string.IsNullOrEmpty(entry.Otp))
        {
            el.Add(MakeStringEl("otp", entry.Otp, true, innerCipher));
        }
        foreach (var cf in entry.CustomFields)
        {
            bool mustProtect = cf.IsProtected
                || cf.Key.Equals("NAX_SCHEMA_V1", StringComparison.Ordinal)
                || cf.Key.Equals("KPEX_PASSKEY_PRIVATE_KEY_PEM", StringComparison.Ordinal)
                || cf.Key.StartsWith("otp_", StringComparison.OrdinalIgnoreCase);
            el.Add(MakeStringEl(cf.Key, cf.Value, mustProtect, innerCipher));
        }

        foreach (var att in entry.Attachments)
        {
            int idx = binaries.Count;
            binaries.Add(att.Data);
            el.Add(new XElement("Binary",
                new XElement("Key", att.FileName),
                new XElement("Value", new XAttribute("Ref", idx))
            ));
        }

        if (entry.History.Count > 0)
        {
            var histEl = new XElement("History");
            foreach (var h in entry.History)
            {
                histEl.Add(SerializeEntry(h, innerCipher, binaries));
            }
            el.Add(histEl);
        }

        return el;
    }

    private static XElement MakeStringEl(string key, string value, bool protect, IStreamCipher innerCipher)
    {
        if (protect && !string.IsNullOrEmpty(value))
        {
            byte[] plain = Encoding.UTF8.GetBytes(value);
            byte[] enc = new byte[plain.Length];
            innerCipher.ProcessBytes(plain, 0, plain.Length, enc, 0);
            return new XElement("String",
                new XElement("Key", key),
                new XElement("Value", new XAttribute("Protected", "True"), Convert.ToBase64String(enc))
            );
        }
        if (protect)
        {
            return new XElement("String",
                new XElement("Key", key),
                new XElement("Value", new XAttribute("Protected", "True"), "")
            );
        }
        return new XElement("String",
            new XElement("Key", key),
            new XElement("Value", value)
        );
    }

    private static IStreamCipher? CreateInnerCipher(uint streamId, byte[]? key)
    {
        if (streamId == 0 || key is null || key.Length == 0)
        {
            return null;
        }
        if (streamId == 3) // ChaCha20
        {
            byte[] hash = SHA512.HashData(key);
            var cipher = new ChaCha7539Engine();
            cipher.Init(true, new ParametersWithIV(new KeyParameter(hash, 0, 32), hash, 32, 12));
            return cipher;
        }
        if (streamId == 2) // Salsa20
        {
            byte[] hash = SHA256.HashData(key);
            var cipher = new Salsa20Engine();
            cipher.Init(true, new ParametersWithIV(new KeyParameter(hash), Salsa20Iv));
            return cipher;
        }
        throw new NotSupportedException($"Unsupported KDBX inner stream cipher ID: {streamId}");
    }

    private static byte[] DeriveKey(byte[] compositeKey, Dictionary<string, object> kdf)
    {
        byte[] kdfUuid = (byte[])kdf["$UUID"];
        if (kdfUuid.AsSpan().SequenceEqual(KdfArgon2id) || kdfUuid.AsSpan().SequenceEqual(KdfArgon2d))
        {
            int type = kdfUuid.AsSpan().SequenceEqual(KdfArgon2id) ? Argon2Parameters.Argon2id : Argon2Parameters.Argon2d;
            byte[] salt = (byte[])kdf["S"];
            int parallelism = Convert.ToInt32(kdf["P"]);
            ulong memoryBytes = Convert.ToUInt64(kdf["M"]);
            ulong iterationsUl = Convert.ToUInt64(kdf["I"]);
            int version = kdf.TryGetValue("V", out var vObj) ? Convert.ToInt32(vObj) : Argon2Parameters.Version13;

            if (parallelism is < 1 or > 64) throw new InvalidDataException($"Argon2 parallelism out of safe bounds: {parallelism}");
            if (memoryBytes < 1024UL || memoryBytes > 1024UL * 1024UL * 1024UL) throw new InvalidDataException($"Argon2 memory out of safe bounds: {memoryBytes}");
            if (iterationsUl is < 1UL or > 1000UL) throw new InvalidDataException($"Argon2 iterations out of safe bounds: {iterationsUl}");

            int memoryKb = (int)(memoryBytes / 1024UL);
            int iterations = (int)iterationsUl;

            var builder = new Argon2Parameters.Builder(type)
                .WithSalt(salt)
                .WithParallelism(parallelism)
                .WithMemoryAsKB(memoryKb)
                .WithIterations(iterations)
                .WithVersion(version);
            var gen = new Argon2BytesGenerator();
            gen.Init(builder.Build());
            byte[] result = new byte[32];
            gen.GenerateBytes(compositeKey, result, 0, result.Length);
            return result;
        }
        if (kdfUuid.AsSpan().SequenceEqual(KdfAes))
        {
            byte[] seed = (byte[])kdf["S"];
            ulong rounds = Convert.ToUInt64(kdf["R"]);
            if (rounds == 0 || rounds > 100_000_000UL) throw new InvalidDataException($"AES-KDF rounds out of safe bounds: {rounds}");
            byte[] cur = (byte[])compositeKey.Clone();
            using var aes = Aes.Create();
            aes.Mode = CipherMode.ECB;
            aes.Padding = PaddingMode.None;
            aes.Key = seed;
            using var enc = aes.CreateEncryptor();
            for (ulong i = 0; i < rounds; i++)
            {
                enc.TransformBlock(cur, 0, 16, cur, 0);
                enc.TransformBlock(cur, 16, 16, cur, 16);
            }
            return SHA256.HashData(cur);
        }
        throw new NotSupportedException($"Unsupported KDF UUID: {Convert.ToHexString(kdfUuid)}");
    }

    private static byte[] DecryptOuter(byte[] encrypted, byte[] cipherId, byte[] key, byte[] iv)
    {
        if (cipherId.AsSpan().SequenceEqual(CipherAes256))
        {
            using var aes = Aes.Create();
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;
            aes.Key = key;
            aes.IV = iv;
            using var dec = aes.CreateDecryptor();
            return dec.TransformFinalBlock(encrypted, 0, encrypted.Length);
        }
        if (cipherId.AsSpan().SequenceEqual(CipherChaCha20))
        {
            var cipher = new ChaCha7539Engine();
            cipher.Init(false, new ParametersWithIV(new KeyParameter(key), iv));
            byte[] plain = new byte[encrypted.Length];
            cipher.ProcessBytes(encrypted, 0, encrypted.Length, plain, 0);
            return plain;
        }
        throw new NotSupportedException($"Unsupported outer cipher UUID: {Convert.ToHexString(cipherId)}");
    }

    private static byte[] EncryptAes256Cbc(byte[] plain, byte[] key, byte[] iv)
    {
        using var aes = Aes.Create();
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;
        aes.Key = key;
        aes.IV = iv;
        using var enc = aes.CreateEncryptor();
        return enc.TransformFinalBlock(plain, 0, plain.Length);
    }

    private static byte[] ReadHmacBlockStream(BinaryReader br, byte[] hmacKey64)
    {
        using var output = new MemoryStream();
        ulong blockIndex = 0;
        while (true)
        {
            byte[] storedHmac = ReadCheckedBytes(br, 32, 32);
            int blockSize = br.ReadInt32();
            if (blockSize < 0 || blockSize > 64 * 1024 * 1024)
            {
                throw new InvalidDataException($"Invalid KDBX HMAC block size: {blockSize}");
            }
            byte[] blockData = blockSize > 0 ? ReadCheckedBytes(br, blockSize, 64 * 1024 * 1024) : [];

            byte[] blockKey = ComputeBlockHmacKey(blockIndex, hmacKey64);
            byte[] toMac = new byte[8 + 4 + blockData.Length];
            BinaryPrimitives.WriteUInt64LittleEndian(toMac.AsSpan(0, 8), blockIndex);
            BinaryPrimitives.WriteInt32LittleEndian(toMac.AsSpan(8, 4), blockSize);
            Buffer.BlockCopy(blockData, 0, toMac, 12, blockData.Length);

            byte[] computed = HMACSHA256.HashData(blockKey, toMac);
            if (!CryptographicOperations.FixedTimeEquals(storedHmac, computed))
            {
                throw new CryptographicException($"KDBX block {blockIndex} HMAC verification failed.");
            }

            if (blockSize == 0)
            {
                break;
            }
            output.Write(blockData, 0, blockData.Length);
            blockIndex++;
        }
        return output.ToArray();
    }

    private static void WriteHmacBlockStream(BinaryWriter bw, byte[] data, byte[] hmacKey64)
    {
        const int chunkSize = 1024 * 1024;
        ulong blockIndex = 0;
        int offset = 0;
        while (offset < data.Length)
        {
            int len = Math.Min(chunkSize, data.Length - offset);
            WriteSingleHmacBlock(bw, blockIndex++, data.AsSpan(offset, len), hmacKey64);
            offset += len;
        }
        WriteSingleHmacBlock(bw, blockIndex, ReadOnlySpan<byte>.Empty, hmacKey64);
    }

    private static void WriteSingleHmacBlock(BinaryWriter bw, ulong blockIndex, ReadOnlySpan<byte> blockData, byte[] hmacKey64)
    {
        byte[] blockKey = ComputeBlockHmacKey(blockIndex, hmacKey64);
        byte[] toMac = new byte[8 + 4 + blockData.Length];
        BinaryPrimitives.WriteUInt64LittleEndian(toMac.AsSpan(0, 8), blockIndex);
        BinaryPrimitives.WriteInt32LittleEndian(toMac.AsSpan(8, 4), blockData.Length);
        blockData.CopyTo(toMac.AsSpan(12));
        byte[] mac = HMACSHA256.HashData(blockKey, toMac);
        bw.Write(mac);
        bw.Write(blockData.Length);
        if (!blockData.IsEmpty)
        {
            bw.Write(blockData);
        }
    }

    private static byte[] ComputeBlockHmacKey(ulong blockIndex, byte[] hmacKey64)
    {
        byte[] buf = new byte[8 + hmacKey64.Length];
        BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(0, 8), blockIndex);
        Buffer.BlockCopy(hmacKey64, 0, buf, 8, hmacKey64.Length);
        return SHA512.HashData(buf);
    }

    private static Dictionary<string, object> ReadVariantDictionary(byte[] data)
    {
        using var ms = new MemoryStream(data, writable: false);
        using var br = new BinaryReader(ms, Encoding.UTF8, leaveOpen: true);
        _ = br.ReadUInt16(); // version
        var dict = new Dictionary<string, object>();
        while (true)
        {
            byte valueType = br.ReadByte();
            if (valueType == 0)
            {
                break;
            }
            int nameLen = br.ReadInt32();
            string name = Encoding.UTF8.GetString(br.ReadBytes(nameLen));
            int valLen = br.ReadInt32();
            byte[] valBytes = br.ReadBytes(valLen);
            object val = valueType switch
            {
                0x04 => BinaryPrimitives.ReadUInt32LittleEndian(valBytes),
                0x05 => BinaryPrimitives.ReadUInt64LittleEndian(valBytes),
                0x08 => valBytes[0] != 0,
                0x0C => BinaryPrimitives.ReadInt32LittleEndian(valBytes),
                0x0D => BinaryPrimitives.ReadInt64LittleEndian(valBytes),
                0x18 => Encoding.UTF8.GetString(valBytes),
                0x42 => valBytes,
                _ => valBytes,
            };
            dict[name] = val;
        }
        return dict;
    }

    private static byte[] WriteVariantDictionary(Dictionary<string, object> dict)
    {
        using var ms = new MemoryStream();
        using var bw = new BinaryWriter(ms, Encoding.UTF8, leaveOpen: true);
        bw.Write((ushort)0x0100);
        foreach (var (name, value) in dict)
        {
            byte[] nameBytes = Encoding.UTF8.GetBytes(name);
            byte typeCode;
            byte[] valBytes;
            switch (value)
            {
                case uint u:
                    typeCode = 0x04;
                    valBytes = BitConverter.GetBytes(u);
                    break;
                case ulong ul:
                    typeCode = 0x05;
                    valBytes = BitConverter.GetBytes(ul);
                    break;
                case byte[] b:
                    typeCode = 0x42;
                    valBytes = b;
                    break;
                case string s:
                    typeCode = 0x18;
                    valBytes = Encoding.UTF8.GetBytes(s);
                    break;
                default:
                    throw new NotSupportedException($"Unsupported VariantDictionary type: {value.GetType().Name}");
            }
            bw.Write(typeCode);
            bw.Write(nameBytes.Length);
            bw.Write(nameBytes);
            bw.Write(valBytes.Length);
            bw.Write(valBytes);
        }
        bw.Write((byte)0);
        return ms.ToArray();
    }

    private static void WriteOuterHeaderField(BinaryWriter bw, byte fieldId, byte[] data)
    {
        bw.Write(fieldId);
        bw.Write(data.Length);
        bw.Write(data);
    }

    private static void WriteInnerHeaderField(BinaryWriter bw, byte fieldId, byte[] data)
    {
        bw.Write(fieldId);
        bw.Write(data.Length);
        bw.Write(data);
    }

    private static byte[] ReadCheckedBytes(BinaryReader br, int len, int maxLen)
    {
        if (len < 0 || len > maxLen)
        {
            throw new InvalidDataException($"KDBX field length out of bounds: {len}");
        }
        if (len == 0) return [];
        byte[] buf = br.ReadBytes(len);
        if (buf.Length != len)
        {
            throw new EndOfStreamException($"Unexpected end of KDBX stream (expected {len} bytes, got {buf.Length}).");
        }
        return buf;
    }

    private static byte[] DecompressGZip(byte[] data)
    {
        const long maxDecompressedBytes = 256L * 1024L * 1024L;
        using var input = new MemoryStream(data);
        using var gz = new GZipStream(input, CompressionMode.Decompress);
        using var output = new MemoryStream();
        byte[] buffer = new byte[81920];
        long total = 0;
        int read;
        while ((read = gz.Read(buffer, 0, buffer.Length)) > 0)
        {
            total += read;
            if (total > maxDecompressedBytes)
            {
                throw new InvalidDataException("KDBX GZip payload exceeds maximum allowed size (256 MiB).");
            }
            output.Write(buffer, 0, read);
        }
        return output.ToArray();
    }

    private static byte[] CompressGZip(byte[] data)
    {
        using var output = new MemoryStream();
        using (var gz = new GZipStream(output, CompressionLevel.Optimal, leaveOpen: true))
        {
            gz.Write(data, 0, data.Length);
        }
        return output.ToArray();
    }

    private static byte[] Concat(params byte[][] arrays)
    {
        int total = arrays.Sum(a => a.Length);
        byte[] result = new byte[total];
        int pos = 0;
        foreach (var a in arrays)
        {
            Buffer.BlockCopy(a, 0, result, pos, a.Length);
            pos += a.Length;
        }
        return result;
    }

    private static byte[] ParseUuid(string? b64)
    {
        if (!string.IsNullOrWhiteSpace(b64))
        {
            try
            {
                byte[] raw = Convert.FromBase64String(b64);
                if (raw.Length == 16)
                {
                    return raw;
                }
            }
            catch { }
        }
        return Guid.NewGuid().ToByteArray();
    }

    private static DateTimeOffset ParseKdbxTime(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return DateTimeOffset.UtcNow;
        }
        if (DateTimeOffset.TryParse(value, out var parsed))
        {
            return parsed;
        }
        try
        {
            byte[] raw = Convert.FromBase64String(value);
            if (raw.Length == 8)
            {
                long seconds = BinaryPrimitives.ReadInt64LittleEndian(raw);
                return KdbxEpoch.AddSeconds(seconds);
            }
        }
        catch { }
        return DateTimeOffset.UtcNow;
    }

    private static string FormatKdbxTime(DateTimeOffset dt)
    {
        long seconds = (long)(dt.ToUniversalTime() - KdbxEpoch).TotalSeconds;
        byte[] buf = new byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(buf, seconds);
        return Convert.ToBase64String(buf);
    }
}
