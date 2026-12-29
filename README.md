# Nax-Vault

[English](#english) | [Deutsch](#deutsch)

---

## English

Nax-Vault is a native Windows 11 dark-mode password and passkey manager built with .NET 11 and WPF. It stores all credentials locally in standard KeePass KDBX 4 vaults using a self-contained cryptographic engine, without requiring a cloud account or subscription.

### Features

- **KDBX 4 Vault Engine:** Supports Argon2id, Argon2d, and AES-KDF key derivation, AES-256-CBC and ChaCha20 outer ciphers, HMAC-SHA256 integrity verification, GZip compression, and ChaCha20/Salsa20 protected inner streams. Every save writes atomically, verifies the saved vault by reading entries, passkeys, and attachments back, and keeps a `.bak` backup of the previous file.
- **Migration and Export:** Imports 1Password `.1pux` archives (preserving categories, custom sections, extra fields, TOTP secrets, and binary attachments) and merges Bitwarden `.json` passkeys into standard `KPEX_PASSKEY_*` fields compatible with KeePassXC, KeePassium, and Strongbox. Exports both encrypted `.kdbx` backups and plaintext `.json` dumps with an explicit warning prompt.
- **Desktop Interface:** Provides a resizable three-pane dark-mode layout designed for modern and ultrawide displays, with live English and German localization, Auto-Save, category and tag management, multi-item selection for bulk actions, and right-click quick actions for copying credentials, archiving, or deleting items.
- **Security and Daily Tools:** Includes live TOTP code generation with countdown, native Windows 11 Passkey Provider integration (`IPluginAuthenticator` + Sparse MSIX), FIDO2 hardware security key 2FA unlock, Ed25519 SSH key generation and Windows `ssh-agent` PowerShell/Git integration, encrypted Cloud Backup (auto-detecting Google Drive, OneDrive, Dropbox, iCloud Drive, Proton Drive, and more), a configurable password and passphrase generator, Wi-Fi QR code cards with PNG export, system tray minimization, Windows Hello quick unlock, and a clipboard guard that keeps copied secrets out of Windows 11 Clipboard History and Cloud Clipboard.
- **Built-in Updater:** Checks [GitHub Releases](https://github.com/Naxterra/Nax-Vault/releases) directly from Settings and verifies downloaded installers against their published SHA-256 checksum over HTTPS.

### Installation

1. Open the [Releases](https://github.com/Naxterra/Nax-Vault/releases) page and download the latest `Nax-Vault-Setup-<version>.exe` installer (and optionally the matching `.sha256` file).
2. Run the installer. It installs per-user by default and supports English and German setup languages.
3. Nax-Vault requires Windows 11 (x64) and the .NET 11 Desktop Runtime.

### Building from Source

Building Nax-Vault locally requires the .NET 11 SDK and Inno Setup 7 (for packaging the installer).

```powershell
dotnet test Nax-Vault.slnx -c Release
.\build\build-release.ps1 -Version 1.1.0
```

The build script runs the test suite, publishes the `win-x64` release build, compiles the Inno Setup 7 installer into `artifacts/`, and generates the matching `.sha256` checksum file.

### License

Nax-Vault is licensed under the **Nax Source-Available License 1.1**. See [LICENSE](LICENSE) for the full terms. Bundled third-party open-source components and their licenses are listed in [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).

---

## Deutsch

Nax-Vault ist ein nativer Passwort- und Passkey-Manager im Dark Mode für Windows 11 auf Basis von .NET 11 und WPF. Alle Zugangsdaten werden lokal in standardkonformen KeePass-KDBX-4-Tresoren mit einer eigenständigen Krypto-Engine gespeichert, ganz ohne Cloud-Konto oder Abonnement.

### Funktionen

- **KDBX-4-Tresor-Engine:** Unterstützt Argon2id, Argon2d und AES-KDF zur Schlüsselableitung, AES-256-CBC und ChaCha20 als äußere Verschlüsselung, HMAC-SHA256-Integritätsprüfung, GZip-Kompression sowie ChaCha20/Salsa20 für geschützte innere Streams. Jeder Speichervorgang erfolgt atomar, prüft Einträge, Passkeys und Anhänge durch Rücklesen und legt eine `.bak`-Sicherung der vorherigen Datei an.
- **Import und Export:** Importiert 1Password-`.1pux`-Archive inklusive Kategorien, benutzerdefinierter Abschnitte, Zusatzfelder, TOTP-Geheimnisse und binärer Anhänge und führt Bitwarden-`.json`-Passkeys in standardkonforme `KPEX_PASSKEY_*`-Felder zusammen, die mit KeePassXC, KeePassium und Strongbox kompatibel sind. Exportiert sowohl verschlüsselte `.kdbx`-Backups als auch Klartext-`.json`-Dateien nach ausdrücklicher Warnbestätigung.
- **Desktop-Oberfläche:** Bietet ein anpassbares dreispaltiges Dark-Mode-Layout für moderne und Ultrawide-Monitore mit sofort umschaltbarer deutscher und englischer Oberfläche, Auto-Save, Kategorie- und Tag-Verwaltung, Mehrfachauswahl für Sammelaktionen sowie Kontextmenü-Aktionen zum Kopieren, Archivieren oder Löschen von Einträgen.
- **Sicherheit und Alltagswerkzeuge:** Enthält eine Live-TOTP-Anzeige mit Countdown, native Windows-11-Hauptschlüssel-Integration (`IPluginAuthenticator` + Sparse MSIX), FIDO2-Sicherheitsschlüssel-2FA, Ed25519-SSH-Schlüsselgenerierung mit Windows-`ssh-agent`-Integration für PowerShell und Git, verschlüsseltes Cloud-Backup (automatische Erkennung von Google Drive, OneDrive, Dropbox, iCloud Drive, Proton Drive u. a.), einen konfigurierbaren Passwort- und Passphrasen-Generator, WLAN-QR-Code-Karten mit PNG-Export, System-Tray-Minimierung, Windows-Hello-Schnellentsperrung sowie einen Zwischenablage-Schutz, der kopierte Geheimnisse aus dem Windows-11-Zwischenablageverlauf und der Cloud-Zwischenablage heraushält.
- **Integrierter Updater:** Prüft direkt aus den Einstellungen auf neue Versionen über [GitHub Releases](https://github.com/Naxterra/Nax-Vault/releases) und verifiziert heruntergeladene Installer über HTTPS anhand der veröffentlichten SHA-256-Prüfsumme.

### Installation

1. Öffne die [Releases](https://github.com/Naxterra/Nax-Vault/releases)-Seite und lade den aktuellen Installer `Nax-Vault-Setup-<version>.exe` (sowie optional die zugehörige `.sha256`-Datei) herunter.
2. Starte den Installer. Die Installation erfolgt standardmäßig pro Benutzer und unterstützt Deutsch sowie Englisch.
3. Nax-Vault benötigt Windows 11 (x64) und die .NET 11 Desktop Runtime.

### Aus dem Quellcode bauen

Für den lokalen Build werden das .NET 11 SDK sowie Inno Setup 7 (für den Installer) benötigt.

```powershell
dotnet test Nax-Vault.slnx -c Release
.\build\build-release.ps1 -Version 1.1.0
```

Das Build-Skript führt die Tests aus, erstellt den `win-x64`-Release-Build, baut den Inno-Setup-7-Installer im Ordner `artifacts/` und erzeugt die zugehörige `.sha256`-Prüfsummendatei.

### Lizenz

Nax-Vault steht unter der **Nax Source-Available License 1.1**. Die vollständigen Bedingungen stehen in [LICENSE](LICENSE). Gebündelte Open-Source-Komponenten von Drittanbietern und deren Lizenzen sind in [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt) aufgeführt.
