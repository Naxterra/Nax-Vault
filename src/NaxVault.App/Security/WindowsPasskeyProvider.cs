using System.Buffers.Binary;
using System.Formats.Cbor;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using NaxVault.App.Services;
using NaxVault.Core.Crypto;
using NaxVault.Core.Models;
using NaxVault.Core.Security;

namespace NaxVault.App.Security;

public enum WindowsPasskeyProviderStatus
{
    NoPackageIdentity,
    NotRegistered,
    RegisteredDisabled,
    RegisteredEnabled,
    UnsupportedOs,
}

/// <summary>
/// Windows 11 native third-party Passkey Provider (WebAuthNPlugin API + IPluginAuthenticator COM server).
/// Registers Nax-Vault under Settings > Accounts > Passkeys > Advanced options, syncs passkey metadata
/// to the Windows autofill cache, and handles MakeCredential / GetAssertion CTAP2 CBOR calls from Windows.
/// </summary>
public static class WindowsPasskeyProvider
{
    public static readonly Guid PluginClsid = new("E4C9A821-7D3B-4F5A-9B1E-2A6C8D0F4E31");
    public const string PluginName = "Nax-Vault";
    public const string PluginRpId = "nax-vault.local";

    // Clean shield-and-key SVG 1.1 icon for Windows Settings > Accounts > Passkeys
    private const string LogoSvg =
        "<svg xmlns=\"http://www.w3.org/2000/svg\" version=\"1.1\" viewBox=\"0 0 64 64\">" +
        "<defs><linearGradient id=\"g\" x1=\"0%\" y1=\"0%\" x2=\"100%\" y2=\"100%\">" +
        "<stop offset=\"0%\" stop-color=\"#3B82F6\"/><stop offset=\"100%\" stop-color=\"#1D4ED8\"/>" +
        "</linearGradient></defs>" +
        "<path d=\"M32 4 L56 14 V32 C56 47 45.5 57.5 32 61 C18.5 57.5 8 47 8 32 V14 Z\" fill=\"url(#g)\"/>" +
        "<circle cx=\"32\" cy=\"27\" r=\"8\" fill=\"none\" stroke=\"#FFFFFF\" stroke-width=\"4\"/>" +
        "<path d=\"M32 35 V48 M32 42 H39 M32 47 H37\" stroke=\"#FFFFFF\" stroke-width=\"4\" stroke-linecap=\"round\"/>" +
        "</svg>";

    private static uint _comCookie;
    private static PluginClassFactory? _factory;
    private static readonly object SyncLock = new();
    private static SemaphoreSlim _vaultSaveLock = new(1, 1);
    private static Func<(VaultDatabase? Db, string? MasterPassword, IntPtr Hwnd)>? _activeVaultProvider;
    private static Action? _onVaultMutatedFromPlugin;

    public static void ConfigureCallbacks(
        Func<(VaultDatabase? Db, string? MasterPassword, IntPtr Hwnd)> activeVaultProvider,
        Action onVaultMutatedFromPlugin,
        SemaphoreSlim? sharedVaultSaveLock = null)
    {
        _activeVaultProvider = activeVaultProvider;
        _onVaultMutatedFromPlugin = onVaultMutatedFromPlugin;
        if (sharedVaultSaveLock is not null) _vaultSaveLock = sharedVaultSaveLock;
    }

    public static bool HasPackageIdentity()
    {
        uint len = 0;
        int rc = GetCurrentPackageFullName(ref len, null);
        // ERROR_INSUFFICIENT_BUFFER (122) means the process HAS a package identity; APPMODEL_ERROR_NO_PACKAGE (15700) means unpackaged.
        return rc == 122 || rc == 0;
    }

    public static WindowsPasskeyProviderStatus GetStatus()
    {
        if (!HasPackageIdentity())
        {
            return WindowsPasskeyProviderStatus.NoPackageIdentity;
        }
        try
        {
            Guid clsid = PluginClsid;
            int hr = WebAuthNPluginGetAuthenticatorState(in clsid, out int state);
            if (hr < 0)
            {
                return WindowsPasskeyProviderStatus.NotRegistered;
            }
            return state == 1
                ? WindowsPasskeyProviderStatus.RegisteredEnabled
                : WindowsPasskeyProviderStatus.RegisteredDisabled;
        }
        catch (EntryPointNotFoundException)
        {
            return WindowsPasskeyProviderStatus.UnsupportedOs;
        }
        catch (DllNotFoundException)
        {
            return WindowsPasskeyProviderStatus.UnsupportedOs;
        }
    }

    public static void StartComServer()
    {
        if (_comCookie != 0) return;
        _factory = new PluginClassFactory();
        Guid clsid = PluginClsid;
        int hr = CoRegisterClassObject(ref clsid, _factory, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE, out _comCookie);
        if (hr < 0)
        {
            _factory = null;
            _comCookie = 0;
        }
    }

    public static void StopComServer()
    {
        if (_comCookie != 0)
        {
            CoRevokeClassObject(_comCookie);
            _comCookie = 0;
        }
        _factory = null;
    }

    public static (bool Success, string Message) RegisterAuthenticator()
    {
        if (!HasPackageIdentity())
        {
            return (false, "Nax-Vault needs Windows Package Identity first. Run the Sparse MSIX setup button to enable it.");
        }

        byte[] infoCbor = Ctap2PasskeyEngine.BuildAuthenticatorGetInfoCbor();
        string svgB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(LogoSvg));

        IntPtr pName = IntPtr.Zero;
        IntPtr pClsid = IntPtr.Zero;
        IntPtr pRpId = IntPtr.Zero;
        IntPtr pLogo = IntPtr.Zero;
        IntPtr pInfo = IntPtr.Zero;
        IntPtr pResponse = IntPtr.Zero;

        try
        {
            pName = Marshal.StringToHGlobalUni(PluginName);
            pClsid = Marshal.AllocHGlobal(Marshal.SizeOf<Guid>());
            Marshal.StructureToPtr(PluginClsid, pClsid, false);
            pRpId = Marshal.StringToHGlobalUni(PluginRpId);
            pLogo = Marshal.StringToHGlobalUni(svgB64);
            pInfo = Marshal.AllocHGlobal(infoCbor.Length);
            Marshal.Copy(infoCbor, 0, pInfo, infoCbor.Length);

            var opts = new WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_OPTIONS
            {
                pwszAuthenticatorName = pName,
                rclsid = pClsid,
                pwszPluginRpId = pRpId,
                pwszLightThemeLogoSvg = pLogo,
                pwszDarkThemeLogoSvg = pLogo,
                cbAuthenticatorInfo = (uint)infoCbor.Length,
                pbAuthenticatorInfo = pInfo,
                cSupportedRpIds = 0,
                ppwszSupportedRpIds = IntPtr.Zero,
            };

            int hr = WebAuthNPluginAddAuthenticator(in opts, out pResponse);
            if (pResponse != IntPtr.Zero)
            {
                WebAuthNPluginFreeAddAuthenticatorResponse(pResponse);
            }

            // 0x8009000F (NTE_EXISTS) means already registered
            if (hr < 0 && hr != unchecked((int)0x8009000F))
            {
                return (false, $"WebAuthNPluginAddAuthenticator failed (HRESULT 0x{hr:X8}).");
            }

            return (true, Loc.T("WinPasskeyRegOk"));
        }
        catch (EntryPointNotFoundException)
        {
            return (false, "This Windows version does not expose WebAuthNPluginAddAuthenticator (requires Windows 11 24H2+).");
        }
        finally
        {
            if (pName != IntPtr.Zero) Marshal.FreeHGlobal(pName);
            if (pClsid != IntPtr.Zero) Marshal.FreeHGlobal(pClsid);
            if (pRpId != IntPtr.Zero) Marshal.FreeHGlobal(pRpId);
            if (pLogo != IntPtr.Zero) Marshal.FreeHGlobal(pLogo);
            if (pInfo != IntPtr.Zero) Marshal.FreeHGlobal(pInfo);
        }
    }

    public static (bool Success, string Message) UnregisterAuthenticator()
    {
        try
        {
            Guid clsid = PluginClsid;
            WebAuthNPluginAuthenticatorRemoveAllCredentials(in clsid);
            int hr = WebAuthNPluginRemoveAuthenticator(in clsid);
            if (hr < 0)
            {
                return (false, $"WebAuthNPluginRemoveAuthenticator failed (HRESULT 0x{hr:X8}).");
            }
            return (true, Loc.T("WinPasskeyUnregOk"));
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }

    /// <summary>
    /// Syncs all non-archived passkeys from the open vault into Windows' passkey autofill metadata cache.
    /// </summary>
    public static (bool Success, int SyncedCount, string Message) SyncPasskeyMetadata(VaultDatabase db)
    {
        var status = GetStatus();
        if (status is WindowsPasskeyProviderStatus.NoPackageIdentity or WindowsPasskeyProviderStatus.NotRegistered or WindowsPasskeyProviderStatus.UnsupportedOs)
        {
            return (false, 0, Loc.T("WinPasskeyNotReg"));
        }

        var items = new List<(byte[] CredId, string RpId, string RpName, byte[] UserId, string UserName, string DisplayName)>();
        foreach (var entry in db.AllEntries())
        {
            if (entry.IsArchived) continue;
            var pk = entry.GetPasskey();
            if (pk is null || string.IsNullOrWhiteSpace(pk.RelyingParty) || string.IsNullOrWhiteSpace(pk.CredentialId)) continue;

            byte[] credId = Ctap2PasskeyEngine.TryBase64UrlDecode(pk.CredentialId);
            if (credId.Length == 0) continue;

            string userName = !string.IsNullOrWhiteSpace(pk.Username) ? pk.Username : entry.Username;
            if (string.IsNullOrWhiteSpace(userName)) userName = entry.Title;

            byte[] userId = Ctap2PasskeyEngine.TryBase64UrlDecode(pk.UserHandle);
            if (userId.Length == 0) userId = Encoding.UTF8.GetBytes(userName);

            string rpName = !string.IsNullOrWhiteSpace(entry.Title) ? entry.Title : pk.RelyingParty;
            items.Add((credId, pk.RelyingParty.Trim(), rpName, userId, userName, userName));
        }

        Guid clsid = PluginClsid;
        lock (SyncLock)
        {
            WebAuthNPluginAuthenticatorRemoveAllCredentials(in clsid);

            if (items.Count == 0)
            {
                return (true, 0, Loc.T("WinPasskeyCleared"));
            }

            var allocations = new List<IntPtr>();
            int structSize = Marshal.SizeOf<WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS>();
            IntPtr arrayPtr = Marshal.AllocHGlobal(structSize * items.Count);
            allocations.Add(arrayPtr);

            try
            {
                for (int i = 0; i < items.Count; i++)
                {
                    var item = items[i];
                    IntPtr pCred = Marshal.AllocHGlobal(item.CredId.Length);
                    Marshal.Copy(item.CredId, 0, pCred, item.CredId.Length);
                    allocations.Add(pCred);

                    IntPtr pUser = Marshal.AllocHGlobal(item.UserId.Length);
                    Marshal.Copy(item.UserId, 0, pUser, item.UserId.Length);
                    allocations.Add(pUser);

                    IntPtr pRpId = Marshal.StringToHGlobalUni(item.RpId); allocations.Add(pRpId);
                    IntPtr pRpName = Marshal.StringToHGlobalUni(item.RpName); allocations.Add(pRpName);
                    IntPtr pUserName = Marshal.StringToHGlobalUni(item.UserName); allocations.Add(pUserName);
                    IntPtr pDispName = Marshal.StringToHGlobalUni(item.DisplayName); allocations.Add(pDispName);

                    var detail = new WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS
                    {
                        cbCredentialId = (uint)item.CredId.Length,
                        pbCredentialId = pCred,
                        pwszRpId = pRpId,
                        pwszRpName = pRpName,
                        cbUserId = (uint)item.UserId.Length,
                        pbUserId = pUser,
                        pwszUserName = pUserName,
                        pwszUserDisplayName = pDispName,
                    };
                    Marshal.StructureToPtr(detail, IntPtr.Add(arrayPtr, i * structSize), false);
                }

                int hr = WebAuthNPluginAuthenticatorAddCredentials(in clsid, (uint)items.Count, arrayPtr);
                if (hr < 0)
                {
                    return (false, 0, $"WebAuthNPluginAuthenticatorAddCredentials failed (HRESULT 0x{hr:X8}).");
                }
                return (true, items.Count, string.Format(Loc.T("WinPasskeySynced"), items.Count));
            }
            finally
            {
                foreach (var ptr in allocations) Marshal.FreeHGlobal(ptr);
            }
        }
    }

    private static (VaultDatabase? Db, string? Password, string? Path, bool OpenedTemporarily) AcquireVaultForPlugin()
    {
        if (_activeVaultProvider is not null)
        {
            var (activeDb, activePw, _) = _activeVaultProvider();
            if (activeDb is not null && !string.IsNullOrEmpty(activePw))
            {
                return (activeDb, activePw, activeDb.FilePath, false);
            }
        }

        // Background activation path: unlock last vault via Windows Hello DPAPI quick unlock
        string? lastPath = WindowsHelloUnlock.GetLastVaultPath();
        if (string.IsNullOrWhiteSpace(lastPath) || !File.Exists(lastPath))
        {
            return (null, null, null, false);
        }

        string? pw = WindowsHelloUnlock.TryUnlockWithWindowsHelloAsync(lastPath).GetAwaiter().GetResult();
        if (string.IsNullOrEmpty(pw))
        {
            return (null, null, null, false);
        }

        var loaded = Kdbx4Format.Load(lastPath, pw);
        return (loaded, pw, lastPath, true);
    }

    /// <summary>
    /// Verifies Windows' operation request signature using the OS signing public key from
    /// WebAuthNPluginGetOperationSigningPublicKey so untrusted local COM callers are rejected.
    /// </summary>
    private static bool VerifyWindowsRequestSignature(byte[] encodedRequest, uint cbSig, IntPtr pbSig)
    {
        if (cbSig == 0 || pbSig == IntPtr.Zero || encodedRequest.Length == 0) return false;
        IntPtr pbPubKey = IntPtr.Zero;
        try
        {
            Guid clsid = PluginClsid;
            int hr = WebAuthNPluginGetOperationSigningPublicKey(in clsid, out uint cbPubKey, out pbPubKey);
            if (hr < 0 || cbPubKey < 4 || pbPubKey == IntPtr.Zero) return false;

            byte[] pubKeyBlob = new byte[cbPubKey];
            Marshal.Copy(pbPubKey, pubKeyBlob, 0, (int)cbPubKey);

            byte[] sigBytes = new byte[cbSig];
            Marshal.Copy(pbSig, sigBytes, 0, (int)cbSig);

            uint magic = BinaryPrimitives.ReadUInt32LittleEndian(pubKeyBlob);
            using var cngKey = CngKey.Import(pubKeyBlob, CngKeyBlobFormat.GenericPublicBlob);

            // BCRYPT_RSAPUBLIC_MAGIC = 0x31415352 ("RSA1")
            if (magic == 0x31415352)
            {
                using var rsa = new RSACng(cngKey);
                return rsa.VerifyData(encodedRequest, sigBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            }
            else
            {
                using var ecdsa = new ECDsaCng(cngKey);
                return ecdsa.VerifyData(encodedRequest, sigBytes, HashAlgorithmName.SHA256);
            }
        }
        catch
        {
            return false;
        }
        finally
        {
            if (pbPubKey != IntPtr.Zero) WebAuthNPluginFreePublicKeyResponse(pbPubKey);
        }
    }

    private static bool VerifyUserWithWindowsHello(IntPtr hwnd, Guid transactionId, string username, string hint)
    {
        IntPtr pTx = IntPtr.Zero;
        IntPtr pUser = IntPtr.Zero;
        IntPtr pHint = IntPtr.Zero;
        IntPtr pResp = IntPtr.Zero;
        try
        {
            pTx = Marshal.AllocHGlobal(Marshal.SizeOf<Guid>());
            Marshal.StructureToPtr(transactionId, pTx, false);
            pUser = Marshal.StringToHGlobalUni(string.IsNullOrWhiteSpace(username) ? "Nax-Vault" : username);
            pHint = Marshal.StringToHGlobalUni(hint);

            var req = new WEBAUTHN_PLUGIN_USER_VERIFICATION_REQUEST
            {
                hwnd = hwnd,
                rguidTransactionId = pTx,
                pwszUsername = pUser,
                pwszDisplayHint = pHint,
            };

            int hr = WebAuthNPluginPerformUserVerification(in req, out _, out pResp);
            if (pResp != IntPtr.Zero)
            {
                WebAuthNPluginFreeUserVerificationResponse(pResp);
            }
            return hr >= 0;
        }
        catch
        {
            return false;
        }
        finally
        {
            if (pTx != IntPtr.Zero) Marshal.FreeHGlobal(pTx);
            if (pUser != IntPtr.Zero) Marshal.FreeHGlobal(pUser);
            if (pHint != IntPtr.Zero) Marshal.FreeHGlobal(pHint);
        }
    }

    // -------------------------------------------------------------------------
    // COM IPluginAuthenticator Implementation
    // -------------------------------------------------------------------------

    [ComImport]
    [Guid("d26bcf6f-b54c-43ff-9f06-d5bf148625f7")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    internal interface IPluginAuthenticator
    {
        [PreserveSig] int MakeCredential(IntPtr requestPtr, IntPtr responsePtr);
        [PreserveSig] int GetAssertion(IntPtr requestPtr, IntPtr responsePtr);
        [PreserveSig] int CancelOperation(IntPtr requestPtr);
        [PreserveSig] int GetLockStatus(out int lockStatus);
    }

    [ComImport]
    [Guid("00000001-0000-0000-C000-000000000046")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IClassFactory
    {
        [PreserveSig] int CreateInstance(IntPtr pUnkOuter, ref Guid riid, out IntPtr ppvObject);
        [PreserveSig] int LockServer([MarshalAs(UnmanagedType.Bool)] bool fLock);
    }

    private sealed class PluginClassFactory : IClassFactory
    {
        private static readonly Guid IidIUnknown = new("00000000-0000-0000-C000-000000000046");
        private static readonly Guid IidIPluginAuthenticator = new("d26bcf6f-b54c-43ff-9f06-d5bf148625f7");

        public int CreateInstance(IntPtr pUnkOuter, ref Guid riid, out IntPtr ppvObject)
        {
            ppvObject = IntPtr.Zero;
            if (pUnkOuter != IntPtr.Zero) return unchecked((int)0x80040110); // CLASS_E_NOAGGREGATION

            if (riid == IidIPluginAuthenticator || riid == IidIUnknown)
            {
                var impl = new NaxVaultPluginAuthenticator();
                ppvObject = Marshal.GetComInterfaceForObject<NaxVaultPluginAuthenticator, IPluginAuthenticator>(impl);
                return 0;
            }
            return unchecked((int)0x80004002); // E_NOINTERFACE
        }

        public int LockServer(bool fLock) => 0;
    }

    private sealed class NaxVaultPluginAuthenticator : IPluginAuthenticator
    {
        public int MakeCredential(IntPtr requestPtr, IntPtr responsePtr)
        {
            if (requestPtr == IntPtr.Zero || responsePtr == IntPtr.Zero) return unchecked((int)0x80070057);
            try
            {
                var req = Marshal.PtrToStructure<WEBAUTHN_PLUGIN_OPERATION_REQUEST>(requestPtr);
                if (req.requestType != 1 || req.cbEncodedRequest == 0 || req.pbEncodedRequest == IntPtr.Zero)
                {
                    return unchecked((int)0x80070057);
                }

                byte[] encoded = new byte[req.cbEncodedRequest];
                Marshal.Copy(req.pbEncodedRequest, encoded, 0, encoded.Length);

                if (!VerifyWindowsRequestSignature(encoded, req.cbRequestSignature, req.pbRequestSignature))
                {
                    return unchecked((int)0x80070005); // E_ACCESSDENIED
                }

                var decoded = Ctap2PasskeyEngine.DecodeMakeCredentialRequest(encoded);

                // Always enforce transaction-bound Windows Hello UV before touching vault secrets
                IntPtr uvHwnd = req.hWnd != IntPtr.Zero ? req.hWnd : (_activeVaultProvider?.Invoke().Hwnd ?? IntPtr.Zero);
                if (!VerifyUserWithWindowsHello(uvHwnd, req.transactionId, decoded.UserName, string.Format(Loc.T("HelloPromptSavePasskey"), decoded.RpId)))
                {
                    return unchecked((int)0x8009002E); // NTE_USER_CANCELLED
                }

                var (db, pw, path, openedTemp) = AcquireVaultForPlugin();
                if (db is null || string.IsNullOrEmpty(pw) || string.IsNullOrEmpty(path))
                {
                    return unchecked((int)0x8009002E); // NTE_USER_CANCELLED
                }

                Ctap2PasskeyEngine.MakeCredentialResult created;
                _vaultSaveLock.Wait();
                try
                {
                    created = Ctap2PasskeyEngine.CreatePasskey(decoded, db);
                    Ctap2PasskeyEngine.SaveCreatedPasskeyToVault(db, created);
                    Kdbx4Format.Save(db.CreateSnapshot(), path, pw, createBackup: true);
                    SyncPasskeyMetadata(db);
                }
                finally
                {
                    _vaultSaveLock.Release();
                }

                if (!openedTemp)
                {
                    _onVaultMutatedFromPlugin?.Invoke();
                }

                WriteResponse(responsePtr, created.CborResponse);
                return 0;
            }
            catch (Ctap2PasskeyEngine.PasskeyAlreadyExistsException)
            {
                return unchecked((int)0x8009000F); // NTE_EXISTS (excludeList match)
            }
            catch (Exception ex) when (ex is InvalidDataException or CborContentException)
            {
                return unchecked((int)0x80070057); // E_INVALIDARG
            }
            catch (NotSupportedException)
            {
                return unchecked((int)0x80090029); // NTE_NOT_SUPPORTED
            }
            catch
            {
                return unchecked((int)0x80004005); // E_FAIL
            }
        }

        public int GetAssertion(IntPtr requestPtr, IntPtr responsePtr)
        {
            if (requestPtr == IntPtr.Zero || responsePtr == IntPtr.Zero) return unchecked((int)0x80070057);
            try
            {
                var req = Marshal.PtrToStructure<WEBAUTHN_PLUGIN_OPERATION_REQUEST>(requestPtr);
                if (req.requestType != 1 || req.cbEncodedRequest == 0 || req.pbEncodedRequest == IntPtr.Zero)
                {
                    return unchecked((int)0x80070057);
                }

                byte[] encoded = new byte[req.cbEncodedRequest];
                Marshal.Copy(req.pbEncodedRequest, encoded, 0, encoded.Length);

                if (!VerifyWindowsRequestSignature(encoded, req.cbRequestSignature, req.pbRequestSignature))
                {
                    return unchecked((int)0x80070005); // E_ACCESSDENIED
                }

                var decoded = Ctap2PasskeyEngine.DecodeGetAssertionRequest(encoded);

                var (db, _, _, _) = AcquireVaultForPlugin();
                if (db is null)
                {
                    return unchecked((int)0x8009002E);
                }

                var matches = Ctap2PasskeyEngine.FindMatchingPasskeys(db, decoded);
                if (matches.Count == 0)
                {
                    return unchecked((int)0x80090011); // NTE_NOT_FOUND
                }

                var (entry, pk) = matches[0];

                IntPtr uvHwnd = req.hWnd != IntPtr.Zero ? req.hWnd : (_activeVaultProvider?.Invoke().Hwnd ?? IntPtr.Zero);
                string userLabel = !string.IsNullOrWhiteSpace(pk.Username) ? pk.Username : entry.Username;
                if (!VerifyUserWithWindowsHello(uvHwnd, req.transactionId, userLabel, string.Format(Loc.T("HelloPromptSignInPasskey"), decoded.RpId)))
                {
                    return unchecked((int)0x8009002E);
                }

                var assertion = Ctap2PasskeyEngine.SignAssertion(decoded, entry, pk);
                WriteResponse(responsePtr, assertion.CborResponse);
                return 0;
            }
            catch (Exception ex) when (ex is InvalidDataException or CborContentException)
            {
                return unchecked((int)0x80070057); // E_INVALIDARG
            }
            catch
            {
                return unchecked((int)0x80004005);
            }
        }

        public int CancelOperation(IntPtr requestPtr) => 0;

        public int GetLockStatus(out int lockStatus)
        {
            bool unlocked = _activeVaultProvider?.Invoke().Db is not null;
            lockStatus = unlocked ? 1 : 0; // PluginUnlocked = 1, PluginLocked = 0
            return 0;
        }

        private static void WriteResponse(IntPtr responsePtr, byte[] cborBytes)
        {
            IntPtr buf = Marshal.AllocCoTaskMem(cborBytes.Length);
            Marshal.Copy(cborBytes, 0, buf, cborBytes.Length);
            var resp = new WEBAUTHN_PLUGIN_OPERATION_RESPONSE
            {
                cbEncodedResponse = (uint)cborBytes.Length,
                pbEncodedResponse = buf,
            };
            Marshal.StructureToPtr(resp, responsePtr, false);
        }
    }

    // -------------------------------------------------------------------------
    // Native Structs and P/Invokes (webauthnplugin.h / pluginauthenticator.idl)
    // -------------------------------------------------------------------------

    private const uint CLSCTX_LOCAL_SERVER = 0x4;
    private const uint REGCLS_MULTIPLEUSE = 1;

    [StructLayout(LayoutKind.Sequential)]
    private struct WEBAUTHN_PLUGIN_OPERATION_REQUEST
    {
        public IntPtr hWnd;
        public Guid transactionId;
        public uint cbRequestSignature;
        public IntPtr pbRequestSignature;
        public int requestType;
        public uint cbEncodedRequest;
        public IntPtr pbEncodedRequest;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WEBAUTHN_PLUGIN_OPERATION_RESPONSE
    {
        public uint cbEncodedResponse;
        public IntPtr pbEncodedResponse;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_OPTIONS
    {
        public IntPtr pwszAuthenticatorName;
        public IntPtr rclsid;
        public IntPtr pwszPluginRpId;
        public IntPtr pwszLightThemeLogoSvg;
        public IntPtr pwszDarkThemeLogoSvg;
        public uint cbAuthenticatorInfo;
        public IntPtr pbAuthenticatorInfo;
        public uint cSupportedRpIds;
        public IntPtr ppwszSupportedRpIds;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS
    {
        public uint cbCredentialId;
        public IntPtr pbCredentialId;
        public IntPtr pwszRpId;
        public IntPtr pwszRpName;
        public uint cbUserId;
        public IntPtr pbUserId;
        public IntPtr pwszUserName;
        public IntPtr pwszUserDisplayName;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WEBAUTHN_PLUGIN_USER_VERIFICATION_REQUEST
    {
        public IntPtr hwnd;
        public IntPtr rguidTransactionId;
        public IntPtr pwszUsername;
        public IntPtr pwszDisplayHint;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetCurrentPackageFullName(ref uint packageFullNameLength, StringBuilder? packageFullName);

    [DllImport("ole32.dll")]
    private static extern int CoRegisterClassObject(
        ref Guid rclsid,
        [MarshalAs(UnmanagedType.IUnknown)] object pUnk,
        uint dwClsContext,
        uint flags,
        out uint lpdwRegister);

    [DllImport("ole32.dll")]
    private static extern int CoRevokeClassObject(uint dwRegister);

    [DllImport("webauthn.dll", ExactSpelling = true)]
    private static extern int WebAuthNPluginGetAuthenticatorState(in Guid rclsid, out int pluginAuthenticatorState);

    [DllImport("webauthn.dll", ExactSpelling = true)]
    private static extern int WebAuthNPluginAddAuthenticator(
        in WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_OPTIONS pPluginAddAuthenticatorOptions,
        out IntPtr ppPluginAddAuthenticatorResponse);

    [DllImport("webauthn.dll", ExactSpelling = true)]
    private static extern void WebAuthNPluginFreeAddAuthenticatorResponse(IntPtr pPluginAddAuthenticatorResponse);

    [DllImport("webauthn.dll", ExactSpelling = true)]
    private static extern int WebAuthNPluginRemoveAuthenticator(in Guid rclsid);

    [DllImport("webauthn.dll", ExactSpelling = true)]
    private static extern int WebAuthNPluginAuthenticatorAddCredentials(
        in Guid rclsid,
        uint cCredentialDetails,
        IntPtr pCredentialDetails);

    [DllImport("webauthn.dll", ExactSpelling = true)]
    private static extern int WebAuthNPluginAuthenticatorRemoveAllCredentials(in Guid rclsid);

    [DllImport("webauthn.dll", ExactSpelling = true)]
    private static extern int WebAuthNPluginPerformUserVerification(
        in WEBAUTHN_PLUGIN_USER_VERIFICATION_REQUEST pPluginUserVerification,
        out uint pcbResponse,
        out IntPtr ppbResponse);

    [DllImport("webauthn.dll", ExactSpelling = true)]
    private static extern void WebAuthNPluginFreeUserVerificationResponse(IntPtr ppbResponse);

    [DllImport("webauthn.dll", ExactSpelling = true)]
    private static extern int WebAuthNPluginGetOperationSigningPublicKey(
        in Guid rclsid,
        out uint pcbOpSignPubKey,
        out IntPtr ppbOpSignPubKey);

    [DllImport("webauthn.dll", ExactSpelling = true)]
    private static extern void WebAuthNPluginFreePublicKeyResponse(IntPtr pbOpSignPubKey);
}
