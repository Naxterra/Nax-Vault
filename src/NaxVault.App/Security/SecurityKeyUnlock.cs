using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DSInternals.Win32.WebAuthn;
using DSInternals.Win32.WebAuthn.COSE;
using NaxVault.App.Services;
using Windows.Security.Credentials.UI;

namespace NaxVault.App.Security;

public sealed class SecurityKeyRecord
{
    public string Mode { get; set; } = "prf"; // "prf" (hardware hmac-secret AES-GCM) or "fido2-sig" (ECDSA/RSA challenge signature + DPAPI)
    public string CredentialIdBase64 { get; set; } = "";
    public string PublicKeySpkiBase64 { get; set; } = "";
    public int PublicKeyAlgorithm { get; set; } = -7; // ES256
    public string SaltBase64 { get; set; } = "";
    public string NonceBase64 { get; set; } = "";
    public string CiphertextBase64 { get; set; } = "";
    public string TagBase64 { get; set; } = "";
    public string DpapiProtectedPasswordBase64 { get; set; } = "";
    public bool RequireWithMasterPassword { get; set; } = true;
    public bool RequireWindowsHello { get; set; } = true;
}

/// <summary>
/// Hardware FIDO2 / WebAuthn security key support (YubiKey, Nitrokey, SoloKey, Titan, etc.)
/// using Windows webauthn.dll. Uses hardware PRF/hmac-secret AES-256-GCM wrapping when returned
/// by the key and OS, and falls back to live FIDO2 ECDSA/RSA challenge-signature verification + DPAPI.
/// </summary>
public static class SecurityKeyUnlock
{
    private const string RpId = "nax-vault.local";

    private static readonly string AppDataDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "Nax-Vault");

    private static readonly string StorePath = Path.Combine(AppDataDir, "securitykeys.json");

    private sealed class StoreModel
    {
        public Dictionary<string, SecurityKeyRecord> VaultKeys { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    }

    public static SecurityKeyRecord? GetRecord(string? vaultPath)
    {
        if (string.IsNullOrWhiteSpace(vaultPath)) return null;
        var store = LoadStore();
        return store.VaultKeys.TryGetValue(Path.GetFullPath(vaultPath), out var rec) ? rec : null;
    }

    public static bool HasSecurityKey(string? vaultPath) => GetRecord(vaultPath) is not null;

    public static void UpdatePolicy(string vaultPath, bool requireWithMasterPassword, bool requireWindowsHello)
    {
        var store = LoadStore();
        string full = Path.GetFullPath(vaultPath);
        if (store.VaultKeys.TryGetValue(full, out var rec))
        {
            rec.RequireWithMasterPassword = requireWithMasterPassword;
            rec.RequireWindowsHello = requireWindowsHello;
            SaveStore(store);
        }
    }

    public static void RemoveSecurityKey(string vaultPath)
    {
        var store = LoadStore();
        if (store.VaultKeys.Remove(Path.GetFullPath(vaultPath)))
        {
            SaveStore(store);
        }
    }

    public static async Task<string> EnrollAsync(
        IntPtr ownerHwnd,
        string vaultPath,
        string masterPassword,
        bool requireWithMasterPassword,
        bool requireWindowsHello,
        CancellationToken ct = default)
    {
        string full = Path.GetFullPath(vaultPath);
        var api = new WebAuthnApi();
        var hwnd = ownerHwnd != IntPtr.Zero ? new WindowHandle(ownerHwnd) : WindowHandle.ForegroundWindow;

        var rp = new RelyingPartyInformation { Id = RpId, Name = "Nax-Vault" };
        var user = new UserInformation
        {
            Id = SHA256.HashData(Encoding.UTF8.GetBytes(full.ToLowerInvariant())),
            Name = Path.GetFileName(full),
            DisplayName = $"Nax-Vault ({Path.GetFileName(full)})",
        };

        byte[] salt = RandomNumberGenerator.GetBytes(32);

        var options = new PublicKeyCredentialCreationOptions
        {
            RelyingParty = rp,
            User = user,
            Challenge = RandomNumberGenerator.GetBytes(32),
            TimeoutMilliseconds = 60_000,
            Attestation = AttestationConveyancePreference.None,
            PublicKeyCredentialParameters =
            [
                new PublicKeyCredentialParameter(Algorithm.ES256, "public-key"),
                new PublicKeyCredentialParameter(Algorithm.RS256, "public-key"),
            ],
            AuthenticatorSelection = new AuthenticatorSelectionCriteria
            {
                AuthenticatorAttachment = AuthenticatorAttachment.CrossPlatform,
                ResidentKey = ResidentKeyRequirement.Discouraged,
                UserVerificationRequirement = UserVerificationRequirement.Preferred,
            },
            Extensions = new AuthenticationExtensionsClientAttestationInputs
            {
                Prf = new PRFAttestationInputs { Eval = new PRFValues { First = salt } },
                HmacCreateSecret = true,
            },
        };

        var cred = await api.AuthenticatorMakeCredentialAsync(options, $"https://{RpId}", hwnd, ct);
        byte[] credId = cred.RawId ?? throw new CryptographicException("Security key returned an empty credential ID.");
        byte[]? pubKeySpki = cred.Response?.PublicKey;
        int pubKeyAlg = cred.Response?.PublicKeyAlgorithm ?? (int)Algorithm.ES256;

        // 1. Try PRF / hmac-secret output (directly from registration or via assertion)
        byte[]? prfSecret = cred.ClientExtensionResults?.Prf?.Results?.First;
        if (prfSecret is null || prfSecret.Length == 0)
        {
            var (assertion, challenge) = await RequestAssertionAsync(api, hwnd, credId, salt, ct);
            prfSecret = assertion.ClientExtensionResults?.Prf?.Results?.First
                ?? assertion.ClientExtensionResults?.HmacGetSecret?.Output1;

            if (prfSecret is null || prfSecret.Length == 0)
            {
                // Verify the assertion signature right now before saving fido2-sig mode
                if (pubKeySpki is null || pubKeySpki.Length == 0)
                {
                    throw new NotSupportedException("Security key returned neither PRF output nor an SPKI public key.");
                }
                if (!VerifyAssertionSignature(assertion, pubKeySpki, pubKeyAlg, challenge))
                {
                    throw new CryptographicException("Security key signature verification failed during enrollment.");
                }

                byte[] plainBytes = Encoding.UTF8.GetBytes(masterPassword);
                try
                {
                    byte[] entropy = SHA256.HashData(Encoding.UTF8.GetBytes("Nax-Vault-FIDO2-SIG::" + full.ToLowerInvariant() + "::" + Convert.ToBase64String(credId)));
                    byte[] dpapi = ProtectedData.Protect(plainBytes, entropy, DataProtectionScope.CurrentUser);

                    var store = LoadStore();
                    store.VaultKeys[full] = new SecurityKeyRecord
                    {
                        Mode = "fido2-sig",
                        CredentialIdBase64 = Convert.ToBase64String(credId),
                        PublicKeySpkiBase64 = Convert.ToBase64String(pubKeySpki),
                        PublicKeyAlgorithm = pubKeyAlg,
                        DpapiProtectedPasswordBase64 = Convert.ToBase64String(dpapi),
                        RequireWithMasterPassword = requireWithMasterPassword,
                        RequireWindowsHello = requireWindowsHello,
                    };
                    SaveStore(store);
                    return "FIDO2 ECDSA Signature";
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(plainBytes);
                }
            }
        }

        // PRF / hmac-secret succeeded -> hardware AES-256-GCM wrapping
        byte[] wrapKey = DeriveWrapKey(full, prfSecret);
        byte[] pwPlain = Encoding.UTF8.GetBytes(masterPassword);
        try
        {
            byte[] nonce = RandomNumberGenerator.GetBytes(12);
            byte[] ciphertext = new byte[pwPlain.Length];
            byte[] tag = new byte[16];
            using (var aes = new AesGcm(wrapKey, 16))
            {
                aes.Encrypt(nonce, pwPlain, ciphertext, tag);
            }

            var store = LoadStore();
            store.VaultKeys[full] = new SecurityKeyRecord
            {
                Mode = "prf",
                CredentialIdBase64 = Convert.ToBase64String(credId),
                PublicKeySpkiBase64 = pubKeySpki is { Length: > 0 } ? Convert.ToBase64String(pubKeySpki) : "",
                PublicKeyAlgorithm = pubKeyAlg,
                SaltBase64 = Convert.ToBase64String(salt),
                NonceBase64 = Convert.ToBase64String(nonce),
                CiphertextBase64 = Convert.ToBase64String(ciphertext),
                TagBase64 = Convert.ToBase64String(tag),
                RequireWithMasterPassword = requireWithMasterPassword,
                RequireWindowsHello = requireWindowsHello,
            };
            SaveStore(store);
            return "FIDO2 PRF / hmac-secret";
        }
        finally
        {
            CryptographicOperations.ZeroMemory(prfSecret);
            CryptographicOperations.ZeroMemory(wrapKey);
            CryptographicOperations.ZeroMemory(pwPlain);
        }
    }

    public static async Task<string?> TryUnlockWithSecurityKeyAsync(
        IntPtr ownerHwnd,
        string vaultPath,
        CancellationToken ct = default)
    {
        string full = Path.GetFullPath(vaultPath);
        var rec = GetRecord(full);
        if (rec is null) return null;

        if (rec.RequireWindowsHello)
        {
            var avail = await UserConsentVerifier.CheckAvailabilityAsync();
            if (avail != UserConsentVerifierAvailability.Available)
            {
                return null;
            }
            var consent = await UserConsentVerifier.RequestVerificationAsync(string.Format(Loc.T("HelloPromptStep1"), Path.GetFileName(full)));
            if (consent != UserConsentVerificationResult.Verified)
            {
                return null;
            }
        }

        return await UnwrapWithHardwareKeyAsync(ownerHwnd, full, rec, ct);
    }

    public static async Task<bool> VerifySecurityKeyMatchesPasswordAsync(
        IntPtr ownerHwnd,
        string vaultPath,
        string enteredPassword,
        CancellationToken ct = default)
    {
        string full = Path.GetFullPath(vaultPath);
        var rec = GetRecord(full);
        if (rec is null) return true;

        string? unwrapped = await UnwrapWithHardwareKeyAsync(ownerHwnd, full, rec, ct);
        if (unwrapped is null) return false;

        byte[] a = Encoding.UTF8.GetBytes(enteredPassword);
        byte[] b = Encoding.UTF8.GetBytes(unwrapped);
        try
        {
            return a.Length == b.Length && CryptographicOperations.FixedTimeEquals(a, b);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(a);
            CryptographicOperations.ZeroMemory(b);
        }
    }

    private static async Task<string?> UnwrapWithHardwareKeyAsync(
        IntPtr ownerHwnd,
        string fullVaultPath,
        SecurityKeyRecord rec,
        CancellationToken ct)
    {
        var api = new WebAuthnApi();
        var hwnd = ownerHwnd != IntPtr.Zero ? new WindowHandle(ownerHwnd) : WindowHandle.ForegroundWindow;

        byte[] credId = Convert.FromBase64String(rec.CredentialIdBase64);
        byte[]? salt = string.IsNullOrEmpty(rec.SaltBase64) ? null : Convert.FromBase64String(rec.SaltBase64);
        var (assertion, challenge) = await RequestAssertionAsync(api, hwnd, credId, salt, ct);

        if (rec.Mode == "fido2-sig")
        {
            byte[] spkiDer = Convert.FromBase64String(rec.PublicKeySpkiBase64);
            if (!VerifyAssertionSignature(assertion, spkiDer, rec.PublicKeyAlgorithm, challenge))
            {
                return null;
            }
            byte[]? plain = null;
            try
            {
                byte[] dpapi = Convert.FromBase64String(rec.DpapiProtectedPasswordBase64);
                byte[] entropy = SHA256.HashData(Encoding.UTF8.GetBytes("Nax-Vault-FIDO2-SIG::" + fullVaultPath.ToLowerInvariant() + "::" + rec.CredentialIdBase64));
                plain = ProtectedData.Unprotect(dpapi, entropy, DataProtectionScope.CurrentUser);
                return Encoding.UTF8.GetString(plain);
            }
            catch
            {
                return null;
            }
            finally
            {
                if (plain is not null) CryptographicOperations.ZeroMemory(plain);
            }
        }

        byte[]? prfSecret = assertion.ClientExtensionResults?.Prf?.Results?.First
            ?? assertion.ClientExtensionResults?.HmacGetSecret?.Output1;
        if (prfSecret is null || prfSecret.Length == 0)
        {
            return null;
        }

        byte[] wrapKey = DeriveWrapKey(fullVaultPath, prfSecret);
        byte[] ciphertext = Convert.FromBase64String(rec.CiphertextBase64);
        byte[] plainBytes = new byte[ciphertext.Length];
        try
        {
            byte[] nonce = Convert.FromBase64String(rec.NonceBase64);
            byte[] tag = Convert.FromBase64String(rec.TagBase64);
            using (var aes = new AesGcm(wrapKey, 16))
            {
                aes.Decrypt(nonce, ciphertext, tag, plainBytes);
            }
            return Encoding.UTF8.GetString(plainBytes);
        }
        catch
        {
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(prfSecret);
            CryptographicOperations.ZeroMemory(wrapKey);
            CryptographicOperations.ZeroMemory(plainBytes);
        }
    }

    private static async Task<(PublicKeyCredential<AuthenticatorAssertionResponse, AuthenticationExtensionsClientAssertionOutputs> Assertion, byte[] Challenge)> RequestAssertionAsync(
        WebAuthnApi api,
        WindowHandle hwnd,
        byte[] credId,
        byte[]? salt,
        CancellationToken ct)
    {
        AuthenticationExtensionsClientAssertionInputs? ext = null;
        if (salt is not null && salt.Length > 0)
        {
            string credIdB64u = Base64UrlEncode(credId);
            ext = new AuthenticationExtensionsClientAssertionInputs
            {
                Prf = new PRFAssertionInputs
                {
                    Eval = new PRFValues { First = salt },
                    EvalByCredential = new Dictionary<string, PRFValues>
                    {
                        [credIdB64u] = new PRFValues { First = salt },
                    },
                },
            };
        }

        byte[] challenge = RandomNumberGenerator.GetBytes(32);
        var options = new PublicKeyCredentialRequestOptions
        {
            RpId = RpId,
            Challenge = challenge,
            Timeout = 60_000,
            UserVerification = UserVerificationRequirement.Preferred,
            AllowCredentials =
            [
                new PublicKeyCredentialDescriptor(credId, AuthenticatorTransport.USB | AuthenticatorTransport.NFC | AuthenticatorTransport.BLE),
            ],
            Extensions = ext,
        };

        var result = await api.AuthenticatorGetAssertionAsync(options, windowHandle: hwnd, cancellationToken: ct);
        return (result, challenge);
    }

    private static bool VerifyAssertionSignature(
        PublicKeyCredential<AuthenticatorAssertionResponse, AuthenticationExtensionsClientAssertionOutputs> assertion,
        byte[] spkiDer,
        int coseAlg,
        byte[] expectedChallenge)
    {
        byte[]? authData = assertion.Response?.AuthenticatorData;
        string? clientDataJson = assertion.Response?.ClientDataJson;
        byte[]? sig = assertion.Response?.Signature;
        if (authData is null || authData.Length < 37 || string.IsNullOrEmpty(clientDataJson) || sig is null || sig.Length == 0)
        {
            return false;
        }

        // Validate clientDataJson: type, challenge, and origin
        try
        {
            using var cdDoc = JsonDocument.Parse(clientDataJson);
            var root = cdDoc.RootElement;
            string? type = root.TryGetProperty("type", out var tEl) ? tEl.GetString() : null;
            string? challenge = root.TryGetProperty("challenge", out var cEl) ? cEl.GetString() : null;
            string? origin = root.TryGetProperty("origin", out var oEl) ? oEl.GetString() : null;

            if (!string.Equals(type, "webauthn.get", StringComparison.Ordinal)) return false;
            if (!string.Equals(challenge, Base64UrlEncode(expectedChallenge), StringComparison.Ordinal)) return false;
            if (!string.Equals(origin, $"https://{RpId}", StringComparison.OrdinalIgnoreCase)) return false;
        }
        catch
        {
            return false;
        }

        // Verify RP ID hash (first 32 bytes of authenticatorData) and User Present flag (bit 0 of byte 32)
        byte[] expectedRpHash = SHA256.HashData(Encoding.UTF8.GetBytes(RpId));
        if (!CryptographicOperations.FixedTimeEquals(authData.AsSpan(0, 32), expectedRpHash))
        {
            return false;
        }
        if ((authData[32] & 0x01) == 0)
        {
            return false;
        }

        byte[] clientDataHash = SHA256.HashData(Encoding.UTF8.GetBytes(clientDataJson));
        byte[] signedData = new byte[authData.Length + clientDataHash.Length];
        Buffer.BlockCopy(authData, 0, signedData, 0, authData.Length);
        Buffer.BlockCopy(clientDataHash, 0, signedData, authData.Length, clientDataHash.Length);

        if (coseAlg == -7) // ES256
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(spkiDer, out _);
            return ecdsa.VerifyData(signedData, sig, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        }
        if (coseAlg == -257) // RS256
        {
            using var rsa = RSA.Create();
            rsa.ImportSubjectPublicKeyInfo(spkiDer, out _);
            return rsa.VerifyData(signedData, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }
        return false;
    }

    private static byte[] DeriveWrapKey(string fullVaultPath, byte[] hmacSecret)
    {
        byte[] prefix = Encoding.UTF8.GetBytes("Nax-Vault-FIDO2-v1::" + fullVaultPath.ToLowerInvariant() + "::");
        byte[] combined = new byte[prefix.Length + hmacSecret.Length];
        try
        {
            Buffer.BlockCopy(prefix, 0, combined, 0, prefix.Length);
            Buffer.BlockCopy(hmacSecret, 0, combined, prefix.Length, hmacSecret.Length);
            return SHA256.HashData(combined);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(combined);
        }
    }

    private static byte[] Base64UrlDecode(string s)
    {
        string padded = s.Trim().Replace('-', '+').Replace('_', '/');
        padded += (padded.Length % 4) switch { 2 => "==", 3 => "=", _ => "" };
        return Convert.FromBase64String(padded);
    }

    private static string Base64UrlEncode(byte[] raw) =>
        Convert.ToBase64String(raw).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static StoreModel LoadStore()
    {
        try
        {
            if (File.Exists(StorePath))
            {
                return JsonSerializer.Deserialize<StoreModel>(File.ReadAllText(StorePath)) ?? new StoreModel();
            }
        }
        catch { }
        return new StoreModel();
    }

    private static void SaveStore(StoreModel model)
    {
        Directory.CreateDirectory(AppDataDir);
        string tmp = StorePath + ".tmp";
        byte[] bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(model, new JsonSerializerOptions { WriteIndented = true }));
        using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            fs.Write(bytes, 0, bytes.Length);
            fs.Flush(flushToDisk: true);
        }
        File.Move(tmp, StorePath, overwrite: true);
    }
}
