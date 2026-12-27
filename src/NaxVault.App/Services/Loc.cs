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

    public static string T(string key)
    {
        if (Strings.TryGetValue(key, out var pair))
        {
            return _lang == "de" ? pair.De : pair.En;
        }
        return key;
    }
}
