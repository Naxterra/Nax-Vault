using System.Buffers.Binary;
using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Text;
using NaxVault.Core.Models;

namespace NaxVault.Core.Security;

/// <summary>
/// Pure .NET CTAP2 CBOR engine for Windows 11 third-party passkey plugin operations
/// (authenticatorGetInfo, authenticatorMakeCredential, and authenticatorGetAssertion)
/// backed by Nax-Vault KDBX 4 KPEX_PASSKEY_* ECDSA P-256 credentials.
/// </summary>
public static class Ctap2PasskeyEngine
{
    public sealed class PasskeyAlreadyExistsException(string message) : Exception(message);

    /// <summary>
    /// Unique 16-byte AAGUID identifying Nax-Vault as a synced passkey authenticator.
    /// </summary>
    public static readonly Guid Aaguid = new("9F3A7E42-6C18-4D9B-A52E-81C4B3F0D219");

    public sealed record MakeCredentialRequest(
        byte[] ClientDataHash,
        string RpId,
        string RpName,
        byte[] UserId,
        string UserName,
        string UserDisplayName,
        List<int> Algorithms,
        List<byte[]> ExcludeCredentialIds);

    public sealed record MakeCredentialResult(
        byte[] CborResponse,
        byte[] CredentialId,
        string CredentialIdBase64Url,
        string PrivateKeyPem,
        string RpId,
        string RpName,
        string UserName,
        string UserDisplayName,
        string UserHandleBase64Url);

    public sealed record GetAssertionRequest(
        string RpId,
        byte[] ClientDataHash,
        List<byte[]> AllowCredentialIds);

    public sealed record GetAssertionResult(
        byte[] CborResponse,
        VaultEntry MatchedEntry,
        PasskeyInfo Passkey);

    /// <summary>
    /// Builds the CTAP2 CBOR authenticatorGetInfo payload passed to WebAuthNPluginAddAuthenticator.
    /// </summary>
    public static byte[] BuildAuthenticatorGetInfoCbor()
    {
        var w = new CborWriter(CborConformanceMode.Canonical);
        w.WriteStartMap(6);

        // 1: versions
        w.WriteInt32(1);
        w.WriteStartArray(2);
        w.WriteTextString("FIDO_2_0");
        w.WriteTextString("FIDO_2_1");
        w.WriteEndArray();

        // 2: extensions
        w.WriteInt32(2);
        w.WriteStartArray(0);
        w.WriteEndArray();

        // 3: aaguid (16 bytes, RFC 4122 big-endian)
        w.WriteInt32(3);
        w.WriteByteString(Aaguid.ToByteArray(bigEndian: true));

        // 4: options (rk=true, up=true, uv=true)
        w.WriteInt32(4);
        w.WriteStartMap(3);
        w.WriteTextString("rk");
        w.WriteBoolean(true);
        w.WriteTextString("up");
        w.WriteBoolean(true);
        w.WriteTextString("uv");
        w.WriteBoolean(true);
        w.WriteEndMap();

        // 9: transports
        w.WriteInt32(9);
        w.WriteStartArray(1);
        w.WriteTextString("internal");
        w.WriteEndArray();

        // 10: algorithms (ES256 = -7)
        w.WriteInt32(10);
        w.WriteStartArray(1);
        w.WriteStartMap(2);
        w.WriteTextString("alg");
        w.WriteInt32(-7);
        w.WriteTextString("type");
        w.WriteTextString("public-key");
        w.WriteEndMap();
        w.WriteEndArray();

        w.WriteEndMap();
        return w.Encode();
    }

    public static MakeCredentialRequest DecodeMakeCredentialRequest(ReadOnlyMemory<byte> encoded)
    {
        var payload = StripOptionalCommandByte(encoded, expectedCommand: 0x01);
        var reader = new CborReader(payload, CborConformanceMode.Lax);

        byte[] clientDataHash = [];
        string rpId = "";
        string rpName = "";
        byte[] userId = [];
        string userName = "";
        string userDisplayName = "";
        var algorithms = new List<int>();
        var excludeIds = new List<byte[]>();

        int? mapLen = reader.ReadStartMap();
        while (reader.PeekState() != CborReaderState.EndMap)
        {
            int key = reader.ReadInt32();
            switch (key)
            {
                case 1: // clientDataHash
                    clientDataHash = reader.ReadByteString();
                    break;
                case 2: // rp
                    reader.ReadStartMap();
                    while (reader.PeekState() != CborReaderState.EndMap)
                    {
                        string rk = reader.ReadTextString();
                        if (rk == "id") rpId = reader.ReadTextString();
                        else if (rk == "name") rpName = reader.ReadTextString();
                        else reader.SkipValue();
                    }
                    reader.ReadEndMap();
                    break;
                case 3: // user
                    reader.ReadStartMap();
                    while (reader.PeekState() != CborReaderState.EndMap)
                    {
                        string uk = reader.ReadTextString();
                        if (uk == "id") userId = reader.ReadByteString();
                        else if (uk == "name") userName = reader.ReadTextString();
                        else if (uk == "displayName") userDisplayName = reader.ReadTextString();
                        else reader.SkipValue();
                    }
                    reader.ReadEndMap();
                    break;
                case 4: // pubKeyCredParams
                    reader.ReadStartArray();
                    while (reader.PeekState() != CborReaderState.EndArray)
                    {
                        reader.ReadStartMap();
                        int? alg = null;
                        while (reader.PeekState() != CborReaderState.EndMap)
                        {
                            string pk = reader.ReadTextString();
                            if (pk == "alg") alg = reader.ReadInt32();
                            else reader.SkipValue();
                        }
                        reader.ReadEndMap();
                        if (alg.HasValue) algorithms.Add(alg.Value);
                    }
                    reader.ReadEndArray();
                    break;
                case 5: // excludeList
                    reader.ReadStartArray();
                    while (reader.PeekState() != CborReaderState.EndArray)
                    {
                        byte[]? cid = ReadDescriptorId(reader);
                        if (cid is { Length: > 0 }) excludeIds.Add(cid);
                    }
                    reader.ReadEndArray();
                    break;
                default:
                    reader.SkipValue();
                    break;
            }
        }
        reader.ReadEndMap();

        if (clientDataHash.Length != 32 || string.IsNullOrWhiteSpace(rpId) || userId.Length is < 1 or > 64)
        {
            throw new InvalidDataException("CTAP2 MakeCredential request has invalid clientDataHash, rp.id, or user.id length.");
        }

        return new MakeCredentialRequest(
            clientDataHash,
            rpId.Trim(),
            string.IsNullOrWhiteSpace(rpName) ? rpId.Trim() : rpName.Trim(),
            userId,
            userName.Trim(),
            string.IsNullOrWhiteSpace(userDisplayName) ? userName.Trim() : userDisplayName.Trim(),
            algorithms,
            excludeIds);
    }

    public static GetAssertionRequest DecodeGetAssertionRequest(ReadOnlyMemory<byte> encoded)
    {
        var payload = StripOptionalCommandByte(encoded, expectedCommand: 0x02);
        var reader = new CborReader(payload, CborConformanceMode.Lax);

        string rpId = "";
        byte[] clientDataHash = [];
        var allowIds = new List<byte[]>();

        reader.ReadStartMap();
        while (reader.PeekState() != CborReaderState.EndMap)
        {
            int key = reader.ReadInt32();
            switch (key)
            {
                case 1: // rpId
                    rpId = reader.ReadTextString();
                    break;
                case 2: // clientDataHash
                    clientDataHash = reader.ReadByteString();
                    break;
                case 3: // allowList
                    reader.ReadStartArray();
                    while (reader.PeekState() != CborReaderState.EndArray)
                    {
                        byte[]? cid = ReadDescriptorId(reader);
                        if (cid is { Length: > 0 }) allowIds.Add(cid);
                    }
                    reader.ReadEndArray();
                    break;
                default:
                    reader.SkipValue();
                    break;
            }
        }
        reader.ReadEndMap();

        if (string.IsNullOrWhiteSpace(rpId) || clientDataHash.Length != 32)
        {
            throw new InvalidDataException("CTAP2 GetAssertion request has invalid rpId or clientDataHash length.");
        }

        return new GetAssertionRequest(rpId.Trim(), clientDataHash, allowIds);
    }

    /// <summary>
    /// Creates a new ECDSA P-256 (ES256) passkey and returns the CTAP2 CBOR attestation response
    /// along with KeePassXC/KeePassium/Strongbox compatible KPEX_PASSKEY_* values.
    /// </summary>
    public static MakeCredentialResult CreatePasskey(MakeCredentialRequest request, VaultDatabase? existingVault = null)
    {
        if (request.Algorithms.Count > 0 && !request.Algorithms.Contains(-7))
        {
            throw new NotSupportedException("Only ES256 (COSE algorithm -7) passkeys are supported.");
        }

        if (existingVault is not null && request.ExcludeCredentialIds.Count > 0)
        {
            foreach (var entry in existingVault.AllEntries())
            {
                var pk = entry.GetPasskey();
                if (pk is null || !RpMatches(pk.RelyingParty, request.RpId)) continue;
                byte[] existingId = Base64UrlDecode(pk.CredentialId);
                if (request.ExcludeCredentialIds.Any(ex => ex.AsSpan().SequenceEqual(existingId)))
                {
                    throw new PasskeyAlreadyExistsException("A matching passkey already exists in the excludeList.");
                }
            }
        }

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pubParams = ecdsa.ExportParameters(includePrivateParameters: false);
        byte[] x = PadCoordinate32(pubParams.Q.X!);
        byte[] y = PadCoordinate32(pubParams.Q.Y!);

        byte[] pkcs8Der = ecdsa.ExportPkcs8PrivateKey();
        string pem;
        try
        {
            pem = FormatRfc7468PrivateKeyPem(pkcs8Der);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs8Der);
        }

        byte[] credId = RandomNumberGenerator.GetBytes(32);
        string credIdB64u = Base64UrlEncode(credId);
        string userHandleB64u = Base64UrlEncode(request.UserId);

        byte[] coseKey = EncodeEs256CosePublicKey(x, y);
        byte[] authData = BuildAttestedAuthenticatorData(request.RpId, credId, coseKey);

        var w = new CborWriter(CborConformanceMode.Canonical);
        w.WriteStartMap(3);
        w.WriteInt32(1); // fmt
        w.WriteTextString("none");
        w.WriteInt32(2); // authData
        w.WriteByteString(authData);
        w.WriteInt32(3); // attStmt
        w.WriteStartMap(0);
        w.WriteEndMap();
        w.WriteEndMap();

        return new MakeCredentialResult(
            CborResponse: w.Encode(),
            CredentialId: credId,
            CredentialIdBase64Url: credIdB64u,
            PrivateKeyPem: pem,
            RpId: request.RpId,
            RpName: request.RpName,
            UserName: request.UserName,
            UserDisplayName: request.UserDisplayName,
            UserHandleBase64Url: userHandleB64u);
    }

    /// <summary>
    /// Finds matching passkeys in the vault for a GetAssertion request.
    /// </summary>
    public static List<(VaultEntry Entry, PasskeyInfo Passkey)> FindMatchingPasskeys(VaultDatabase db, GetAssertionRequest request)
    {
        var matches = new List<(VaultEntry Entry, PasskeyInfo Passkey)>();
        foreach (var entry in db.AllEntries())
        {
            if (entry.IsArchived) continue;
            var pk = entry.GetPasskey();
            if (pk is null) continue;
            if (!RpMatches(pk.RelyingParty, request.RpId)) continue;

            if (request.AllowCredentialIds.Count > 0)
            {
                byte[] cid = TryBase64UrlDecode(pk.CredentialId);
                if (cid.Length == 0 || !request.AllowCredentialIds.Any(a => a.AsSpan().SequenceEqual(cid)))
                {
                    continue;
                }
            }
            matches.Add((entry, pk));
        }
        return matches;
    }

    /// <summary>
    /// Signs a CTAP2 GetAssertion request using the chosen vault entry's KPEX_PASSKEY_PRIVATE_KEY_PEM key.
    /// </summary>
    public static GetAssertionResult SignAssertion(GetAssertionRequest request, VaultEntry entry, PasskeyInfo pk)
    {
        byte[] credId = Base64UrlDecode(pk.CredentialId);
        byte[] userHandle = TryBase64UrlDecode(pk.UserHandle);
        if (userHandle.Length == 0)
        {
            userHandle = Encoding.UTF8.GetBytes(string.IsNullOrWhiteSpace(pk.Username) ? entry.Username : pk.Username);
        }

        // flags: UP (0x01) | UV (0x04) | BE (0x08) | BS (0x10) = 0x1D
        byte flags = 0x01 | 0x04;
        if (pk.BackupEligible != "0") flags |= 0x08;
        if (pk.BackupState != "0") flags |= 0x10;

        byte[] authData = new byte[37];
        SHA256.HashData(Encoding.UTF8.GetBytes(request.RpId), authData.AsSpan(0, 32));
        authData[32] = flags;
        BinaryPrimitives.WriteUInt32BigEndian(authData.AsSpan(33, 4), 0);

        byte[] signedPayload = new byte[authData.Length + request.ClientDataHash.Length];
        Buffer.BlockCopy(authData, 0, signedPayload, 0, authData.Length);
        Buffer.BlockCopy(request.ClientDataHash, 0, signedPayload, authData.Length, request.ClientDataHash.Length);

        byte[] signature;
        using (var ecdsa = ECDsa.Create())
        {
            ecdsa.ImportFromPem(pk.PrivateKeyPem);
            signature = ecdsa.SignData(signedPayload, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        }

        string userName = !string.IsNullOrWhiteSpace(pk.Username) ? pk.Username : entry.Username;

        var w = new CborWriter(CborConformanceMode.Canonical);
        w.WriteStartMap(4);

        // 1: credential
        w.WriteInt32(1);
        w.WriteStartMap(2);
        w.WriteTextString("id");
        w.WriteByteString(credId);
        w.WriteTextString("type");
        w.WriteTextString("public-key");
        w.WriteEndMap();

        // 2: authData
        w.WriteInt32(2);
        w.WriteByteString(authData);

        // 3: signature (ASN.1 DER)
        w.WriteInt32(3);
        w.WriteByteString(signature);

        // 4: user
        w.WriteInt32(4);
        w.WriteStartMap(string.IsNullOrEmpty(userName) ? 1 : 3);
        w.WriteTextString("id");
        w.WriteByteString(userHandle);
        if (!string.IsNullOrEmpty(userName))
        {
            w.WriteTextString("name");
            w.WriteTextString(userName);
            w.WriteTextString("displayName");
            w.WriteTextString(userName);
        }
        w.WriteEndMap();

        w.WriteEndMap();

        return new GetAssertionResult(w.Encode(), entry, pk);
    }

    /// <summary>
    /// Saves a newly created passkey into the vault, attaching to an existing matching login or creating a new entry.
    /// </summary>
    public static VaultEntry SaveCreatedPasskeyToVault(VaultDatabase db, MakeCredentialResult result)
    {
        // Attach to an existing login for the same RP and username if it does not already have a passkey
        VaultEntry? target = db.AllEntries().FirstOrDefault(e =>
            !e.IsArchived
            && !e.HasPasskey
            && RpMatches(ExtractHost(e.Url), result.RpId)
            && !string.IsNullOrWhiteSpace(result.UserName)
            && (string.Equals(e.Username, result.UserName, StringComparison.OrdinalIgnoreCase)
                || string.Equals(e.GetPrimaryEmailField()?.Value, result.UserName, StringComparison.OrdinalIgnoreCase)));

        if (target is null)
        {
            string defaultVault = db.AllEntries().Select(e => e.VaultName).FirstOrDefault(v => !string.IsNullOrWhiteSpace(v)) ?? "Personal";
            var grp = db.GetOrCreateGroupPath(defaultVault, "Logins");
            target = new VaultEntry
            {
                Group = grp,
                Title = string.IsNullOrWhiteSpace(result.RpName) ? result.RpId : result.RpName,
                Username = result.UserName,
                Url = $"https://{result.RpId}",
                Notes = "Passkey created via Windows 11 Passkey Provider.",
            };
            grp.Entries.Add(target);
        }

        target.SetCustomField("KPEX_PASSKEY_CREDENTIAL_ID", result.CredentialIdBase64Url, false);
        target.SetCustomField("KPEX_PASSKEY_PRIVATE_KEY_PEM", result.PrivateKeyPem, true);
        target.SetCustomField("KPEX_PASSKEY_RELYING_PARTY", result.RpId, false);
        target.SetCustomField("KPEX_PASSKEY_USERNAME", result.UserName, false);
        target.SetCustomField("KPEX_PASSKEY_USER_HANDLE", result.UserHandleBase64Url, false);
        target.SetCustomField("KPEX_PASSKEY_FLAG_BE", "1", false);
        target.SetCustomField("KPEX_PASSKEY_FLAG_BS", "1", false);
        target.ModifiedUtc = DateTimeOffset.UtcNow;
        return target;
    }

    public static byte[] Base64UrlDecode(string value)
    {
        string s = value.Trim().Replace('-', '+').Replace('_', '/');
        s += (s.Length % 4) switch { 2 => "==", 3 => "=", _ => "" };
        return Convert.FromBase64String(s);
    }

    public static byte[] TryBase64UrlDecode(string value)
    {
        if (string.IsNullOrWhiteSpace(value)) return [];
        try { return Base64UrlDecode(value); }
        catch { return []; }
    }

    public static string Base64UrlEncode(byte[] raw) =>
        Convert.ToBase64String(raw).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static ReadOnlyMemory<byte> StripOptionalCommandByte(ReadOnlyMemory<byte> encoded, byte expectedCommand)
    {
        if (encoded.Length > 1 && encoded.Span[0] == expectedCommand)
        {
            return encoded[1..];
        }
        return encoded;
    }

    private static byte[]? ReadDescriptorId(CborReader reader)
    {
        byte[]? id = null;
        reader.ReadStartMap();
        while (reader.PeekState() != CborReaderState.EndMap)
        {
            string k = reader.ReadTextString();
            if (k == "id") id = reader.ReadByteString();
            else reader.SkipValue();
        }
        reader.ReadEndMap();
        return id;
    }

    private static byte[] EncodeEs256CosePublicKey(byte[] x, byte[] y)
    {
        var w = new CborWriter(CborConformanceMode.Canonical);
        w.WriteStartMap(5);
        w.WriteInt32(1); w.WriteInt32(2);   // kty: EC2
        w.WriteInt32(3); w.WriteInt32(-7);  // alg: ES256
        w.WriteInt32(-1); w.WriteInt32(1);  // crv: P-256
        w.WriteInt32(-2); w.WriteByteString(x);
        w.WriteInt32(-3); w.WriteByteString(y);
        w.WriteEndMap();
        return w.Encode();
    }

    private static byte[] BuildAttestedAuthenticatorData(string rpId, byte[] credId, byte[] cosePublicKey)
    {
        byte[] rpHash = SHA256.HashData(Encoding.UTF8.GetBytes(rpId));
        byte[] aaguidBytes = Aaguid.ToByteArray(bigEndian: true);
        // flags: UP (0x01) | UV (0x04) | BE (0x08) | BS (0x10) | AT (0x40) = 0x5D
        const byte flags = 0x01 | 0x04 | 0x08 | 0x10 | 0x40;

        byte[] authData = new byte[32 + 1 + 4 + 16 + 2 + credId.Length + cosePublicKey.Length];
        int offset = 0;
        Buffer.BlockCopy(rpHash, 0, authData, offset, 32); offset += 32;
        authData[offset++] = flags;
        BinaryPrimitives.WriteUInt32BigEndian(authData.AsSpan(offset, 4), 0); offset += 4;
        Buffer.BlockCopy(aaguidBytes, 0, authData, offset, 16); offset += 16;
        BinaryPrimitives.WriteUInt16BigEndian(authData.AsSpan(offset, 2), (ushort)credId.Length); offset += 2;
        Buffer.BlockCopy(credId, 0, authData, offset, credId.Length); offset += credId.Length;
        Buffer.BlockCopy(cosePublicKey, 0, authData, offset, cosePublicKey.Length);
        return authData;
    }

    private static byte[] PadCoordinate32(byte[] coord)
    {
        if (coord.Length == 32) return coord;
        var padded = new byte[32];
        if (coord.Length < 32)
        {
            Buffer.BlockCopy(coord, 0, padded, 32 - coord.Length, coord.Length);
        }
        else
        {
            Buffer.BlockCopy(coord, coord.Length - 32, padded, 0, 32);
        }
        return padded;
    }

    private static string FormatRfc7468PrivateKeyPem(byte[] der)
    {
        string b64 = Convert.ToBase64String(der);
        var lines = new List<string>();
        for (int i = 0; i < b64.Length; i += 64)
        {
            lines.Add(b64.Substring(i, Math.Min(64, b64.Length - i)));
        }
        const string pemLabel = "PRIVATE KEY";
        return $"-----BEGIN {pemLabel}-----\n" + string.Join("\n", lines) + $"\n-----END {pemLabel}-----";
    }

    private static bool RpMatches(string storedRp, string requestedRp)
    {
        if (string.IsNullOrWhiteSpace(storedRp) || string.IsNullOrWhiteSpace(requestedRp)) return false;
        string a = storedRp.Trim().TrimStart('.').ToLowerInvariant();
        string b = requestedRp.Trim().TrimStart('.').ToLowerInvariant();
        return string.Equals(a, b, StringComparison.Ordinal);
    }

    private static string ExtractHost(string url)
    {
        if (string.IsNullOrWhiteSpace(url)) return "";
        string text = url.Trim();
        if (!text.Contains("://", StringComparison.Ordinal)) text = "https://" + text;
        if (!Uri.TryCreate(text, UriKind.Absolute, out var uri)) return "";
        string h = uri.Host.ToLowerInvariant();
        return h.StartsWith("www.", StringComparison.Ordinal) ? h[4..] : h;
    }
}
