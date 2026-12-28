namespace NaxVault.App.Services;

/// <summary>
/// Complete English / German localization table for all Nax-Vault windows, dialogs, and messages.
/// </summary>
public static class Loc
{
    private static string _lang = "en";

    public static string Language
    {
        get => _lang;
        set => _lang = string.Equals(value, "de", StringComparison.OrdinalIgnoreCase) ? "de" : "en";
    }

    private static readonly Dictionary<string, (string En, string De)> Strings = new(StringComparer.Ordinal)
    {
        // Unlock & Main Top Bar
        ["AppSubtitle"] = ("Local KDBX 4 Password & Passkey Manager", "Lokaler KDBX-4-Passwort- und Passkey-Manager"),
        ["VaultFile"] = ("Vault File (.kdbx)", "Tresordatei (.kdbx)"),
        ["Browse"] = ("Browse...", "Durchsuchen..."),
        ["MasterPassword"] = ("Master Password", "Master-Passwort"),
        ["EnableHello"] = ("Enable Windows Hello quick unlock for this vault", "Windows Hello Schnellentsperrung aktivieren"),
        ["UnlockVault"] = ("Unlock Vault", "Tresor entsperren"),
        ["UnlockVault2FA"] = ("Unlock (Master Password + Security Key)", "Entsperren (Master-Passwort + Sicherheitsschlüssel)"),
        ["UnlockHello"] = ("Unlock with Windows Hello", "Mit Windows Hello entsperren"),
        ["UnlockHelloKey"] = ("Unlock with Windows Hello + Security Key", "Mit Windows Hello + Sicherheitsschlüssel entsperren"),
        ["UnlockKeyOnly"] = ("Unlock with Security Key (FIDO2)", "Mit Sicherheitsschlüssel (FIDO2) entsperren"),
        ["SecKeySection"] = ("FIDO2 Security Key (YubiKey / Hardware 2FA)", "FIDO2-Sicherheitsschlüssel (YubiKey / Hardware-2FA)"),
        ["SecKeyEnroll"] = ("Enroll Security Key...", "Sicherheitsschlüssel einrichten..."),
        ["SecKeyRemove"] = ("Remove Security Key", "Sicherheitsschlüssel entfernen"),
        ["SecKeyReqMaster"] = ("Require Security Key together with Master Password", "Sicherheitsschlüssel zusätzlich zum Master-Passwort verlangen"),
        ["SecKeyReqHello"] = ("Require Windows Hello together with Security Key", "Windows Hello zusammen mit Sicherheitsschlüssel verlangen"),
        ["WinPasskeySection"] = ("Windows 11 Passkey Provider (System Integration)", "Windows 11 Hauptschlüssel-Manager (Systemintegration)"),
        ["WinPasskeyRegister"] = ("Register & Sync Passkeys", "Registrieren & Synchronisieren"),
        ["WinPasskeySync"] = ("Sync Passkeys Now", "Jetzt synchronisieren"),
        ["WinPasskeyOpenSettings"] = ("Windows Passkey Settings", "Windows-Einstellungen"),
        ["WinPasskeyUnregister"] = ("Unregister", "Entfernen"),
        ["WinPasskeyStatusEnabled"] = ("Status: Registered & Enabled in Windows 11 Passkeys.", "Status: Registriert und in Windows 11 Hauptschlüsseln aktiviert."),
        ["WinPasskeyStatusDisabled"] = ("Status: Registered, but toggled Off in Windows Settings > Accounts > Passkeys > Advanced options.", "Status: Registriert, aber unter Windows-Einstellungen > Konten > Hauptschlüssel > Erweiterte Optionen deaktiviert."),
        ["WinPasskeyStatusReady"] = ("Status: Package identity active. Click Register & Sync to add Nax-Vault to Windows Passkeys.", "Status: Paketidentität aktiv. Klicken Sie auf Registrieren & Synchronisieren, um Nax-Vault hinzuzufügen."),
        ["WinPasskeyStatusNoId"] = ("Status: Sparse MSIX package identity not installed yet. Run Register-WindowsPasskeyProvider.ps1 as Administrator once, then reopen Nax-Vault.", "Status: Paketidentität noch nicht installiert. Führen Sie Register-WindowsPasskeyProvider.ps1 einmalig als Administrator aus und starten Sie Nax-Vault neu."),
        ["WinPasskeyStatusUnsupported"] = ("Status: Requires Windows 11 24H2 or newer.", "Status: Erfordert Windows 11 24H2 oder neuer."),
        ["HelloPromptUnlock"] = ("Unlock {0} in Nax-Vault", "{0} in Nax-Vault entsperren"),
        ["HelloPromptStep1"] = ("Unlock {0} (Step 1/2: Windows Hello)", "{0} entsperren (Schritt 1/2: Windows Hello)"),
        ["HelloPromptSavePasskey"] = ("Save passkey for {0} in Nax-Vault", "Passkey für {0} in Nax-Vault speichern"),
        ["HelloPromptSignInPasskey"] = ("Sign in to {0} with Nax-Vault", "Bei {0} mit Nax-Vault anmelden"),
        ["HelloDisabledMsg"] = ("Windows Hello quick unlock disabled for this vault.", "Windows Hello Schnellentsperrung für diesen Tresor deaktiviert."),
        ["HelloEnabledMsg"] = ("Windows Hello quick unlock enabled for this vault.", "Windows Hello Schnellentsperrung für diesen Tresor aktiviert."),
        ["WinPasskeyRegOk"] = ("Registered Nax-Vault as a Windows 11 Passkey Provider.", "Nax-Vault als Windows 11 Hauptschlüssel-Manager registriert."),
        ["WinPasskeyUnregOk"] = ("Unregistered Nax-Vault from Windows Passkeys.", "Nax-Vault aus den Windows-Hauptschlüsseln entfernt."),
        ["WinPasskeySynced"] = ("Synced {0} passkeys to Windows Passkeys.", "{0} Passkeys mit Windows-Hauptschlüsseln synchronisiert."),
        ["WinPasskeyCleared"] = ("Cleared Windows passkey cache (0 passkeys in vault).", "Windows-Passkey-Cache geleert (0 Passkeys im Tresor)."),
        ["WinPasskeyNotReg"] = ("Windows Passkey Provider is not registered.", "Windows Hauptschlüssel-Manager ist nicht registriert."),

        // Cloud Backup
        ["CloudBackupSection"] = ("Cloud Backup (Encrypted .kdbx Copy)", "Cloud-Backup (Verschlüsselte .kdbx-Kopie)"),
        ["CloudBackupAuto"] = ("Automatically update encrypted cloud backup on every save", "Verschlüsseltes Cloud-Backup bei jedem Speichern automatisch aktualisieren"),
        ["CloudBackupNow"] = ("Backup Now", "Jetzt sichern"),
        ["CloudBackupNoneDetected"] = ("No cloud drive detected. Click Browse... to choose a folder.", "Kein Cloud-Laufwerk erkannt. Klicken Sie auf Durchsuchen..., um einen Ordner zu wählen."),
        ["CloudBackupNoFolder"] = ("Select a cloud backup folder first.", "Wählen Sie zuerst einen Cloud-Backup-Ordner aus."),
        ["CloudBackupOk"] = ("Encrypted backup saved to {0}.", "Verschlüsseltes Backup gespeichert unter {0}."),
        ["CloudBackupFailed"] = ("Cloud backup failed: {0}", "Cloud-Backup fehlgeschlagen: {0}"),

        // Update & Security Key Status Messages
        ["UpdateUpToDate"] = ("You are up to date (v{0}).", "Sie verwenden bereits die neueste Version (v{0})."),
        ["UpdateAvailable"] = ("Update available: v{0} (installed: v{1}).", "Update verfügbar: v{0} (installiert: v{1})."),
        ["UpdateNonePublished"] = ("No published release found ({0}). Current version is v{1}.", "Kein veröffentlichtes Release gefunden ({0}). Aktuelle Version ist v{1}."),
        ["UpdateCheckFailed"] = ("Update check failed: {0}", "Update-Prüfung fehlgeschlagen: {0}"),
        ["UpdateNoRepo"] = ("No update repository configured.", "Kein Update-Repository konfiguriert."),
        ["UpdateDownloading"] = ("Downloading and verifying installer...", "Installer wird heruntergeladen und geprüft..."),
        ["UpdateLaunching"] = ("Launching installer...", "Installer wird gestartet..."),
        ["UpdateFailed"] = ("Update failed: {0}", "Update fehlgeschlagen: {0}"),
        ["SecKeyTouchEnroll"] = ("Insert and touch your FIDO2 security key (2 touches: register + derive key)...", "Stecken und berühren Sie Ihren FIDO2-Sicherheitsschlüssel (2 Berührungen: Registrieren + Schlüssel ableiten)..."),
        ["SecKeyEnrolled"] = ("FIDO2 security key enrolled ({0}).", "FIDO2-Sicherheitsschlüssel eingerichtet ({0})."),
        ["SecKeyEnrollFailed"] = ("Security key enrollment failed: {0}", "Einrichtung des Sicherheitsschlüssels fehlgeschlagen: {0}"),
        ["SecKeyRemoved"] = ("FIDO2 security key removed for this vault.", "FIDO2-Sicherheitsschlüssel für diesen Tresor entfernt."),

        // SSH Key & PowerShell OpenSSH Agent
        ["SshKeySection"] = ("SSH Key (PowerShell / OpenSSH)", "SSH-Schlüssel (PowerShell / OpenSSH)"),
        ["SshKeyType"] = ("Key Type", "Schlüsseltyp"),
        ["SshFingerprint"] = ("SHA-256 Fingerprint", "SHA-256-Fingerabdruck"),
        ["SshPublicKey"] = ("Public Key", "Öffentlicher Schlüssel"),
        ["SshPrivateKey"] = ("Private Key", "Privater Schlüssel"),
        ["SshLoadAgent"] = ("Load into SSH Agent (PowerShell / Git)", "In SSH-Agent laden (PowerShell / Git)"),
        ["SshEnableAgent"] = ("Enable & Start Windows ssh-agent", "Windows ssh-agent aktivieren & starten"),
        ["SshGenerateEd25519"] = ("Generate New Ed25519 Key", "Neuen Ed25519-Schlüssel generieren"),
        ["SshAgentSection"] = ("SSH Agent (PowerShell / Git Integration)", "SSH-Agent (PowerShell- / Git-Integration)"),
        ["SshAgentLoadAll"] = ("Load All Vault SSH Keys", "Alle Tresor-SSH-Schlüssel laden"),
        ["SshAgentClear"] = ("Clear SSH Agent (ssh-add -D)", "SSH-Agent leeren (ssh-add -D)"),
        ["SshAgentAutoLoad"] = ("Auto-load vault SSH keys on unlock and clear on lock", "Tresor-SSH-Schlüssel beim Entsperren automatisch laden und beim Sperren entfernen"),
        ["SshAgentStatusRunning"] = ("Status: Windows ssh-agent is Running ({0} key(s) loaded).", "Status: Windows ssh-agent läuft ({0} Schlüssel geladen)."),
        ["SshAgentStatusStopped"] = ("Status: Windows ssh-agent is {0}. Click Enable & Start to use SSH keys in PowerShell and Git.", "Status: Windows ssh-agent ist {0}. Klicken Sie auf Aktivieren & Starten für PowerShell und Git."),
        ["SshAgentLoadedOk"] = ("Loaded SSH key into Windows ssh-agent (available in PowerShell & Git).", "SSH-Schlüssel in Windows ssh-agent geladen (in PowerShell & Git verfügbar)."),
        ["SshAgentLoadedMulti"] = ("Loaded {0} SSH key(s) into Windows ssh-agent.", "{0} SSH-Schlüssel in Windows ssh-agent geladen."),
        ["SshAgentCleared"] = ("Cleared all keys from Windows ssh-agent.", "Alle Schlüssel aus Windows ssh-agent entfernt."),
        ["SshAgentLoadFailed"] = ("Could not load SSH key into ssh-agent: {0}", "SSH-Schlüssel konnte nicht in ssh-agent geladen werden: {0}"),

        // Dialog Buttons & Prompts
        ["BtnYes"] = ("Yes", "Ja"),
        ["BtnNo"] = ("No", "Nein"),
        ["BtnOk"] = ("OK", "OK"),
        ["DlgConfirmDeleteTitle"] = ("Confirm Delete", "Löschen bestätigen"),
        ["DlgDeleteItem"] = ("Delete \"{0}\"?", "\"{0}\" wirklich löschen?"),
        ["DlgDeleteItems"] = ("Delete {0} selected items?", "{0} ausgewählte Einträge wirklich löschen?"),
        ["DlgUnsavedSwitch"] = ("You have unsaved changes. Save before switching vaults?", "Sie haben ungespeicherte Änderungen. Vor dem Tresorwechsel speichern?"),
        ["DlgUnsavedLock"] = ("You have unsaved changes. Save before locking?", "Sie haben ungespeicherte Änderungen. Vor dem Sperren speichern?"),
        ["DlgUnsavedClose"] = ("You have unsaved changes. Save before closing?", "Sie haben ungespeicherte Änderungen. Vor dem Schließen speichern?"),
        ["DlgSaveFailed"] = ("Save failed: {0}", "Speichern fehlgeschlagen: {0}"),
        ["DlgExportFailed"] = ("Export failed: {0}", "Export fehlgeschlagen: {0}"),
        ["DlgDeleteCat"] = ("Move all items in \"{0}\" to \"Logins\" and remove this category?", "Alle Einträge aus \"{0}\" nach \"Logins\" verschieben und diese Kategorie entfernen?"),
        ["DlgDeleteTag"] = ("Remove tag #{0} from all items?", "Tag #{0} von allen Einträgen entfernen?"),
        ["DlgReservedFieldTitle"] = ("Invalid Field Name", "Ungültiger Feldname"),
        ["DlgReservedFieldMsg"] = ("\"{0}\" is a reserved field name and cannot be used as a custom field.", "\"{0}\" ist ein reservierter Feldname und kann nicht als benutzerdefiniertes Feld verwendet werden."),
        ["DlgDupFieldTitle"] = ("Duplicate Field Name", "Doppelter Feldname"),
        ["DlgDupFieldMsg"] = ("Duplicate custom field name \"{0}\". Rename one of them before saving.", "Doppelter Feldname \"{0}\". Bitte benennen Sie eines der Felder um."),

        // System Tray
        ["TrayMinimizeSetting"] = ("Minimize to system tray when minimizing or closing window", "Beim Minimieren oder Schließen in den Infobereich (System Tray) minimieren"),
        ["TrayOpen"] = ("Open Nax-Vault", "Nax-Vault öffnen"),
        ["TrayLock"] = ("Lock Vault", "Tresor sperren"),
        ["TrayExit"] = ("Exit Nax-Vault", "Nax-Vault beenden"),

        // Unlock & Toast Messages
        ["UnlockSelectVault"] = ("Select an existing .kdbx vault file or create a new vault.", "Wählen Sie eine vorhandene .kdbx-Tresordatei aus oder erstellen Sie einen neuen Tresor."),
        ["UnlockEnterMaster"] = ("Enter your master password.", "Geben Sie Ihr Master-Passwort ein."),
        ["UnlockTouchSecKey"] = ("Touch your FIDO2 security key to complete 2FA unlock...", "Berühren Sie Ihren FIDO2-Sicherheitsschlüssel zum Abschließen der 2FA-Entsperrung..."),
        ["UnlockSecKeyMismatch"] = ("Security key verification failed or master password did not match.", "Sicherheitsschlüssel-Prüfung fehlgeschlagen oder Master-Passwort stimmt nicht überein."),
        ["UnlockSecKeyError"] = ("Security key error: {0}", "Sicherheitsschlüssel-Fehler: {0}"),
        ["UnlockVerifyingHelloKey"] = ("Verifying Windows Hello / FIDO2 security key...", "Windows Hello / FIDO2-Sicherheitsschlüssel wird geprüft..."),
        ["UnlockHelloKeyFailed"] = ("Security key / Windows Hello verification cancelled or failed.", "Sicherheitsschlüssel- / Windows Hello-Prüfung abgebrochen oder fehlgeschlagen."),
        ["UnlockHelloFailed"] = ("Windows Hello verification cancelled, unavailable, or failed.", "Windows Hello-Prüfung abgebrochen, nicht verfügbar oder fehlgeschlagen."),
        ["UnlockDecrypting"] = ("Decrypting vault (Argon2id)...", "Tresor wird entschlüsselt (Argon2id)..."),
        ["UnlockFailed"] = ("Failed to unlock: {0}", "Entsperren fehlgeschlagen: {0}"),
        ["UnlockTypePwCreate"] = ("Type a master password first, then click Create New Vault.", "Geben Sie zuerst ein Master-Passwort ein und klicken Sie dann auf Neuen Tresor erstellen."),
        ["UnlockCreateFailed"] = ("Could not create vault: {0}", "Tresor konnte nicht erstellt werden: {0}"),
        ["ToastUnlocked"] = ("Unlocked {0} items.", "{0} Einträge entsperrt."),
        ["ToastSaved"] = ("Saved {0} items (verified).", "{0} Einträge gespeichert (verifiziert)."),
        ["ToastPasskeySaved"] = ("Passkey saved from Windows Passkeys.", "Passkey über Windows-Hauptschlüssel gespeichert."),
        ["ToastCopiedUser"] = ("Copied username.", "Benutzername kopiert."),
        ["ToastCopiedPass"] = ("Copied password (clears in {0}s).", "Passwort kopiert (wird in {0}s gelöscht)."),
        ["ToastCopiedOtp"] = ("Copied OTP {0} (clears in {1}s).", "OTP {0} kopiert (wird in {1}s gelöscht)."),
        ["ToastCopiedTotp"] = ("Copied TOTP code (clears in {0}s).", "TOTP-Code kopiert (wird in {0}s gelöscht)."),
        ["ToastCopiedFieldSecret"] = ("Copied {0} (clears in {1}s).", "{0} kopiert (wird in {1}s gelöscht)."),
        ["ToastCopiedField"] = ("Copied {0}.", "{0} kopiert."),
        ["ToastCopiedUrl"] = ("Copied URL.", "URL kopiert."),
        ["ToastBlockedUrl"] = ("Blocked opening non-HTTP(S) URL.", "Öffnen einer Nicht-HTTP(S)-URL blockiert."),
        ["ToastSavedAttachment"] = ("Saved attachment {0}.", "Anhang {0} gespeichert."),
        ["ToastSavedWifiQr"] = ("Saved Wi-Fi QR code PNG.", "WLAN-QR-Code als PNG gespeichert."),
        ["ToastStagedFile"] = ("Staged {0}.", "{0} vorgemerkt."),
        ["Import1PuxBtn"] = ("Import 1Password (.1pux)", "1Password (.1pux) importieren"),
        ["CreateNewVault"] = ("Create New Vault", "Neuen Tresor erstellen"),
        ["NewItem"] = ("+ New Item", "+ Neuer Eintrag"),
        ["OpenVaultShort"] = ("Open Vault", "Tresor öffnen"),
        ["ImportVaultBtn"] = ("Import Vault", "Tresor importieren"),
        ["ImportVaultTip"] = ("Import 1Password (.1pux) and Bitwarden passkeys (.json)", "1Password (.1pux) und Bitwarden-Passkeys (.json) importieren"),
        ["ExportVaultBtn"] = ("Export Vault", "Tresor exportieren"),
        ["ExportVaultTip"] = ("Export encrypted KDBX 4 backup or unencrypted JSON", "Verschlüsseltes KDBX-4-Backup oder unverschlüsseltes JSON exportieren"),
        ["Generator"] = ("Generator", "Generator"),
        ["Settings"] = ("Settings", "Einstellungen"),
        ["Lock"] = ("Lock", "Sperren"),

        // Sidebar
        ["SmartFilters"] = ("SMART FILTERS", "FILTER"),
        ["AllItems"] = ("All Items", "Alle Einträge"),
        ["Passkeys"] = ("Passkeys", "Passkeys"),
        ["Totps"] = ("TOTPs", "TOTPs"),
        ["Attachments"] = ("Attachments", "Anhänge"),
        ["Archive"] = ("Archive", "Archiv"),
        ["Vaults"] = ("VAULTS", "TRESORE"),
        ["Categories"] = ("CATEGORIES", "KATEGORIEN"),
        ["Tags"] = ("TAGS", "TAGS"),
        ["SortAlpha"] = ("A-Z", "A-Z"),
        ["SortCount"] = ("#", "#"),
        ["AddCategoryTip"] = ("Add predefined or custom category", "Vordefinierte oder eigene Kategorie hinzufügen"),
        ["AddCustomCategory"] = ("+ Custom Category...", "+ Eigene Kategorie..."),
        ["CustomCategoryTitle"] = ("New Category", "Neue Kategorie"),
        ["CategoryAddedToast"] = ("Added category \"{0}\".", "Kategorie \"{0}\" hinzugefügt."),

        // Sort & Search
        ["SearchTip"] = ("Search titles, usernames, URLs, tags, fields (Ctrl+F)", "Titel, Benutzernamen, URLs, Tags, Felder durchsuchen (Strg+F)"),
        ["SortTitleAsc"] = ("Title (A - Z)", "Titel (A - Z)"),
        ["SortTitleDesc"] = ("Title (Z - A)", "Titel (Z - A)"),
        ["SortModDesc"] = ("Recently Modified", "Zuletzt geändert"),
        ["SortCreatedDesc"] = ("Recently Created", "Zuletzt erstellt"),
        ["SortCatAsc"] = ("Category (A - Z)", "Kategorie (A - Z)"),
        ["SortUserAsc"] = ("Username (A - Z)", "Benutzername (A - Z)"),

        // Detail & Edit View
        ["Edit"] = ("Edit", "Bearbeiten"),
        ["Delete"] = ("Delete", "Löschen"),
        ["Copy"] = ("Copy", "Kopieren"),
        ["Show"] = ("Show", "Anzeigen"),
        ["Hide"] = ("Hide", "Verbergen"),
        ["Open"] = ("Open", "Öffnen"),
        ["CopyCode"] = ("Copy Code", "Code kopieren"),
        ["Credentials"] = ("Credentials", "Zugangsdaten"),
        ["EmailAddress"] = ("Email Address", "E-Mail-Adresse"),
        ["EmailOrUsername"] = ("Email or Username", "E-Mail-Adresse oder Benutzername"),
        ["SplitEmailUser"] = ("+ Separate", "+ Trennen"),
        ["SplitEmailUserTip"] = ("Enter Email Address and Username separately", "E-Mail-Adresse und Benutzername getrennt eingeben"),
        ["CombineEmailUser"] = ("Combine", "Kombinieren"),
        ["Username"] = ("Username", "Benutzername"),
        ["Password"] = ("Password", "Passwort"),
        ["Website"] = ("Website", "Webseite"),
        ["AdditionalUrl"] = ("Additional URL", "Weitere URL"),
        ["AuthenticatorTotp"] = ("Authenticator (TOTP)", "Authentifikator (TOTP)"),
        ["OneTimePassword"] = ("One-Time Password", "Einmalpasswort"),
        ["PasskeySection"] = ("Passkey (WebAuthn)", "Passkey (WebAuthn)"),
        ["RelyingParty"] = ("Relying Party", "Vertrauende Seite (RP ID)"),
        ["PasskeyUser"] = ("Passkey Username", "Passkey-Benutzername"),
        ["CredentialId"] = ("Credential ID", "Anmeldedaten-ID"),
        ["BackupFlags"] = ("Backup Eligible / State", "Backup-Status"),
        ["PrivateKeyPem"] = ("Private Key (PKCS#8 PEM)", "Privater Schlüssel (PKCS#8 PEM)"),
        ["WifiQrSection"] = ("Wi-Fi QR Code", "WLAN-QR-Code"),
        ["WifiSecurity"] = ("Security", "Sicherheit"),
        ["SaveQrPng"] = ("Save QR PNG...", "QR-PNG speichern..."),
        ["Notes"] = ("Notes", "Notizen"),
        ["CustomFields"] = ("Custom Fields", "Benutzerdefinierte Felder"),
        ["AdditionalFields"] = ("Additional Fields", "Weitere Felder"),
        ["SaveAs"] = ("Save As...", "Speichern unter..."),
        ["SelectItemPrompt"] = ("Select an item to view details.", "Wählen Sie einen Eintrag aus, um Details anzuzeigen."),
        ["EditItem"] = ("Edit Item", "Eintrag bearbeiten"),
        ["Cancel"] = ("Cancel", "Abbrechen"),
        ["ApplyChanges"] = ("Save Changes", "Änderungen speichern"),
        ["ItemDetails"] = ("Item Details", "Eintragsdetails"),
        ["Title"] = ("Title", "Titel"),
        ["Vault"] = ("Vault", "Tresor"),
        ["Category"] = ("Category", "Kategorie"),
        ["PrimaryUrl"] = ("Primary URL", "Primäre URL"),
        ["TotpLabel"] = ("TOTP Secret or otpauth:// URI", "TOTP-Schlüssel oder otpauth://-URI"),
        ["TagsLabel"] = ("Tags (comma separated)", "Tags (durch Komma getrennt)"),
        ["AddCustomField"] = ("+ Add Custom Field", "+ Feld hinzufügen"),
        ["SecretCheck"] = ("Secret", "Geheim"),
        ["AttachFile"] = ("+ Attach File...", "+ Datei anhängen..."),
        ["NewLoginTitle"] = ("New Login", "Neuer Login"),

        // Context Menus
        ["CtxCopyUser"] = ("Copy Username", "Benutzername kopieren"),
        ["CtxCopyPass"] = ("Copy Password", "Passwort kopieren"),
        ["CtxCopyOtp"] = ("Copy OTP Code", "OTP-Code kopieren"),
        ["CtxArchive"] = ("Archive", "Archivieren"),
        ["CtxUnarchive"] = ("Restore from Archive", "Aus Archiv wiederherstellen"),
        ["CtxDelete"] = ("Delete", "Löschen"),
        ["CtxRenameCat"] = ("Rename Category...", "Kategorie umbenennen..."),
        ["CtxDeleteCat"] = ("Delete Category (move to Logins)", "Kategorie löschen (nach Logins)"),
        ["CtxRenameTag"] = ("Rename Tag...", "Tag umbenennen..."),
        ["CtxDeleteTag"] = ("Delete Tag from All Items", "Tag überall entfernen"),

        // Multi-Select Bulk Actions
        ["ItemsSelected"] = ("Items Selected", "Einträge ausgewählt"),
        ["BulkTag"] = ("Bulk Tag", "Tags für Auswahl"),
        ["AddTagSelected"] = ("Add Tag to Selected", "Tag hinzufügen"),
        ["MoveVaultCat"] = ("Move to Vault / Category", "In Tresor / Kategorie verschieben"),
        ["MoveSelected"] = ("Move Selected", "Verschieben"),
        ["BulkActions"] = ("Bulk Actions", "Sammelaktionen"),
        ["ClearSelection"] = ("Clear Selection", "Auswahl aufheben"),

        // Settings Window
        ["SettingsTitle"] = ("Settings", "Einstellungen"),
        ["VaultMgmtSection"] = ("Vault Management", "Tresor-Verwaltung"),
        ["LanguageLabel"] = ("Interface Language", "Sprache der Oberfläche"),
        ["ClipboardLabel"] = ("Clear copied secrets from clipboard after (seconds)", "Kopierte Geheimnisse aus Zwischenablage löschen nach (Sekunden)"),
        ["HelloSection"] = ("Windows Hello Quick Unlock", "Windows Hello Schnellentsperrung"),
        ["EnableHelloVault"] = ("Enable Windows Hello for Current Vault", "Windows Hello für diesen Tresor aktivieren"),
        ["DisableHello"] = ("Disable Windows Hello for Current Vault", "Windows Hello für diesen Tresor deaktivieren"),
        ["UpdatesSection"] = ("Application Updates", "Programm-Updates"),
        ["CheckUpdates"] = ("Check for Updates", "Nach Updates suchen"),
        ["DownloadInstall"] = ("Download & Install", "Herunterladen & Installieren"),
        ["CheckingUpdates"] = ("Checking for updates...", "Suche nach Updates..."),
        ["SaveSettings"] = ("Save Settings", "Einstellungen speichern"),

        // Generator Window
        ["GenTitle"] = ("Password Generator", "Passwort-Generator"),
        ["GenRandomMode"] = ("Random Password", "Zufallspasswort"),
        ["GenPassphraseMode"] = ("Passphrase", "Passphrase"),
        ["GenLength"] = ("Length:", "Länge:"),
        ["GenSymbols"] = ("Symbols", "Sonderzeichen"),
        ["GenNoAmbiguous"] = ("No Il1O0", "Ohne Il1O0"),
        ["GenWords"] = ("Words:", "Wörter:"),
        ["GenIncludeNumber"] = ("Include number", "Zahl einschließen"),
        ["GenRegenerate"] = ("Regenerate", "Neu generieren"),
        ["GenUse"] = ("Use", "Übernehmen"),

        // Export Window
        ["ExportTitle"] = ("Export Vault", "Tresor exportieren"),
        ["ExportKdbxHeader"] = ("Encrypted KDBX 4 Backup (Recommended)", "Verschlüsseltes KDBX-4-Backup (Empfohlen)"),
        ["ExportKdbxDesc"] = ("Creates a full encrypted .kdbx copy including all attachments, TOTPs, custom sections, and passkeys.", "Erstellt eine vollständig verschlüsselte .kdbx-Kopie inklusive aller Anhänge, TOTPs, Bereiche und Passkeys."),
        ["ExportKdbx"] = ("Export Encrypted KDBX 4 Backup (.kdbx)", "Verschlüsseltes KDBX-4-Backup exportieren (.kdbx)"),
        ["ExportJsonHeader"] = ("Unencrypted JSON (Plaintext Warning)", "Unverschlüsseltes JSON (Klartext-Warnung)"),
        ["ExportJsonDesc"] = ("Exports all passwords, TOTPs, and passkey private keys in readable plaintext JSON. Delete immediately after use.", "Exportiert alle Passwörter, TOTPs und privaten Passkey-Schlüssel im Klartext als JSON. Nach Verwendung sofort löschen."),
        ["ExportJson"] = ("Export Unencrypted JSON (.json)", "Unverschlüsseltes JSON exportieren (.json)"),
        ["ExportBwJsonHeader"] = ("Bitwarden-Compatible JSON (with Passkeys)", "Bitwarden-kompatibles JSON (mit Passkeys)"),
        ["ExportBwJsonDesc"] = ("Exports logins, TOTPs, folders, and passkeys (fido2Credentials) in unencrypted Bitwarden JSON format.", "Exportiert Logins, TOTPs, Ordner und Passkeys (fido2Credentials) im unverschlüsselten Bitwarden-JSON-Format."),
        ["ExportBwJson"] = ("Export Bitwarden JSON (.json)", "Bitwarden-JSON exportieren (.json)"),
        ["ExportJsonWarnTitle"] = ("Plaintext Export Warning", "Klartext-Export-Warnung"),
        ["ExportJsonWarnMsg"] = ("This file will contain all passwords, TOTP secrets, and passkey private keys in unencrypted plaintext. Continue?", "Diese Datei enthält alle Passwörter, TOTP-Geheimnisse und privaten Passkey-Schlüssel unverschlüsselt im Klartext. Fortfahren?"),

        // Import Window
        ["ImportTitle"] = ("Import Vault", "Tresor importieren"),
        ["ImportDesc"] = ("Import from 1Password (.1pux) or Bitwarden (.json) into your current vault or a new KDBX 4 file.", "Importiert aus 1Password (.1pux) oder Bitwarden (.json) in den aktuellen Tresor oder in eine neue KDBX-4-Datei."),
        ["ImportSourceLabel"] = ("Import Format", "Import-Format"),
        ["ImportSrc1Pux"] = ("1Password (.1pux) + optional Bitwarden Passkeys (.json)", "1Password (.1pux) + optionale Bitwarden-Passkeys (.json)"),
        ["ImportSrcBitwarden"] = ("Bitwarden (.json) - Logins, Notes, Cards, Identities & Passkeys", "Bitwarden (.json) - Logins, Notizen, Karten, Identitäten & Passkeys"),
        ["ImportSrcNaxJson"] = ("Nax-Vault JSON (.json) - Full Backup incl. Passkeys", "Nax-Vault JSON (.json) - Komplettes Backup inkl. Passkeys"),
        ["ImportNaxJsonLabel"] = ("Nax-Vault JSON Export (.json)", "Nax-Vault JSON-Export (.json)"),
        ["ImportDestMerge"] = ("Merge into currently open vault", "In den aktuell geöffneten Tresor importieren"),
        ["ImportDestNew"] = ("Create a new KDBX 4 vault file", "Neue KDBX-4-Tresordatei erstellen"),
        ["ImportPuxLabel"] = ("1Password Export (.1pux)", "1Password-Export (.1pux)"),
        ["ImportBwLabel"] = ("Bitwarden Export (.json, optional for passkeys)", "Bitwarden-Export (.json, optional für Passkeys)"),
        ["ImportBwOnlyLabel"] = ("Bitwarden Export (.json)", "Bitwarden-Export (.json)"),
        ["ImportOutLabel"] = ("Output KDBX 4 Vault (.kdbx)", "Ziel-Tresor (.kdbx)"),
        ["ImportPw1Label"] = ("New Master Password", "Neues Master-Passwort"),
        ["ImportPw2Label"] = ("Confirm Master Password", "Master-Passwort bestätigen"),
        ["ImportSubmit"] = ("Import Now", "Jetzt importieren"),
    };

    public static readonly string[] PredefinedCategories =
    [
        "Logins",
        "Bank Accounts",
        "Credit Cards",
        "Driver Licenses",
        "Identities",
        "Passports",
        "Secure Notes",
        "Software Licenses",
        "SSH Keys",
        "Wireless Routers",
        "Documents",
        "Databases",
        "Servers",
        "API Credentials",
        "Email Accounts",
        "Memberships",
        "Reward Programs",
        "Medical Records",
        "Crypto Wallets",
        "Passwords",
        "Outdoor Licenses",
        "Social Security Numbers",
    ];

    private static readonly Dictionary<string, (string En, string De)> CategoryLabels = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Logins"] = ("Logins", "Logins"),
        ["Bank Accounts"] = ("Bank Accounts", "Bankkonten"),
        ["Credit Cards"] = ("Credit Cards", "Kreditkarten"),
        ["Driver Licenses"] = ("Driver Licenses", "Führerscheine"),
        ["Identities"] = ("Identities", "Identitäten"),
        ["Passports"] = ("Passports", "Reisepässe"),
        ["Secure Notes"] = ("Secure Notes", "Sichere Notizen"),
        ["Software Licenses"] = ("Software Licenses", "Softwarelizenzen"),
        ["SSH Keys"] = ("SSH Keys", "SSH-Schlüssel"),
        ["Wireless Routers"] = ("Wireless Routers", "WLAN-Router"),
        ["Documents"] = ("Documents", "Dokumente"),
        ["Databases"] = ("Databases", "Datenbanken"),
        ["Servers"] = ("Servers", "Server"),
        ["API Credentials"] = ("API Credentials", "API-Zugangsdaten"),
        ["Email Accounts"] = ("Email Accounts", "E-Mail-Konten"),
        ["Memberships"] = ("Memberships", "Mitgliedschaften"),
        ["Reward Programs"] = ("Reward Programs", "Bonusprogramme"),
        ["Medical Records"] = ("Medical Records", "Medizinische Daten"),
        ["Crypto Wallets"] = ("Crypto Wallets", "Krypto-Wallets"),
        ["Passwords"] = ("Passwords", "Passwörter"),
        ["Outdoor Licenses"] = ("Outdoor Licenses", "Freizeitlizenzen"),
        ["Social Security Numbers"] = ("Social Security Numbers", "Sozialversicherungsnummern"),
    };

    public static string CategoryDisplayName(string canonicalName)
    {
        if (string.IsNullOrWhiteSpace(canonicalName)) return canonicalName;
        if (CategoryLabels.TryGetValue(canonicalName.Trim(), out var pair))
        {
            return _lang == "de" ? pair.De : pair.En;
        }
        return canonicalName;
    }

    public static string T(string key)
    {
        if (Strings.TryGetValue(key, out var pair))
        {
            return _lang == "de" ? pair.De : pair.En;
        }
        return key;
    }
}
