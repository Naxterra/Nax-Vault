# Nax-Vault Checklist

What Nax-Vault must never do:

1. Never drop or silently overwrite 1Password categories, custom sections, extra username/email fields, TOTPs, or binary attachments during `.1pux` import.
2. Never overwrite an existing passkey on a KDBX entry when a second passkey matches the same login; always create a sibling passkey entry.
3. Never write passkey private keys (`KPEX_PASSKEY_PRIVATE_KEY_PEM`), TOTPs (`otp`), concealed fields, or `NAX_SCHEMA_V1` without KDBX memory-protection enabled (`protect=True`).
4. Never emit malformed passkey PEM blocks or raw `b64.`-prefixed credential IDs that break KeePassXC, KeePassium, or Strongbox.
5. Never corrupt or overwrite an existing `.kdbx` vault if import, encryption, or readback verification fails.
6. Never print plaintext passwords, private keys, TOTP secrets, or personal vault data to stdout, stderr, logs, or committed files.
