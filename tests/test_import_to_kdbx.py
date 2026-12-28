"""Unit tests for tools/import_to_kdbx.py using synthetic test fixtures."""

from __future__ import annotations

import base64
import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

from pykeepass import PyKeePass

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import import_to_kdbx as imp  # noqa: E402


def _make_fake_der_b64u() -> str:
    # Valid ASN.1 SEQUENCE tag (0x30) followed by synthetic bytes (not a real key)
    raw = bytes([0x30, 0x81, 0x87]) + bytes(range(1, 136))
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _write_synthetic_pux(path: Path) -> None:
    export_data = {
        "accounts": [
            {
                "vaults": [
                    {
                        "attrs": {"name": "Personal"},
                        "items": [
                            {
                                "uuid": "item-1",
                                "categoryUuid": "001",
                                "overview": {
                                    "title": "Example Corp",
                                    "url": "https://www.example.com/login",
                                    "urls": [
                                        {"label": "primary", "url": "https://www.example.com/login"},
                                        {"label": "portal", "url": "https://portal.example.com"},
                                    ],
                                    "tags": ["work", "2fa"],
                                },
                                "details": {
                                    "notesPlain": "Account note line.",
                                    "loginFields": [
                                        {"value": "alice@example.com", "designation": "username", "fieldType": "T"},
                                        {"value": "s3cr3t-pass", "designation": "password", "fieldType": "P"},
                                        {"value": "alice.alt@example.com", "name": "Backup Email", "fieldType": "E"},
                                    ],
                                    "sections": [
                                        {
                                            "title": "Security",
                                            "fields": [
                                                {
                                                    "title": "One-Time Password",
                                                    "value": {"totp": "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP"},
                                                },
                                                {
                                                    "title": "Recovery PIN",
                                                    "value": {"concealed": "998877"},
                                                },
                                                {
                                                    "title": "Recovery Key File",
                                                    "value": {
                                                        "file": {
                                                            "documentId": "doc123",
                                                            "fileName": "recovery.txt",
                                                        }
                                                    },
                                                },
                                            ],
                                        }
                                    ],
                                },
                            },
                            {
                                "uuid": "item-2",
                                "categoryUuid": "100",
                                "overview": {"title": "Editor Pro"},
                                "details": {
                                    "notesPlain": "",
                                    "loginFields": [],
                                    "sections": [
                                        {
                                            "title": "License",
                                            "fields": [
                                                {"title": "Key", "value": {"string": "XXXX-YYYY-ZZZZ"}},
                                            ],
                                        }
                                    ],
                                },
                            },
                        ],
                    }
                ]
            }
        ]
    }
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("export.attributes", json.dumps({"version": 3}))
        zf.writestr("export.data", json.dumps(export_data))
        zf.writestr("files/doc123__recovery.txt", b"RECOVERY-CODE-001")


def _write_synthetic_bitwarden(path: Path, duplicate_same_login: bool = False) -> None:
    cred_1 = {
        "credentialId": "b64." + base64.urlsafe_b64encode(b"cred-id-bytes-001").decode("ascii").rstrip("="),
        "keyType": "public-key",
        "keyAlgorithm": "ECDSA",
        "keyCurve": "P-256",
        "keyValue": _make_fake_der_b64u(),
        "rpId": "example.com",
        "userHandle": base64.urlsafe_b64encode(b"user-handle-001").decode("ascii").rstrip("="),
        "userName": "alice@example.com",
        "rpName": "Example",
        "userDisplayName": "Alice",
    }
    creds = [cred_1]
    if duplicate_same_login:
        cred_2 = dict(cred_1)
        cred_2["credentialId"] = "b64." + base64.urlsafe_b64encode(b"cred-id-bytes-002").decode("ascii").rstrip("=")
        creds.append(cred_2)

    bw = {
        "items": [
            {
                "name": "Example Corp",
                "login": {
                    "uris": [{"uri": "https://example.com"}],
                    "fido2Credentials": creds,
                },
            }
        ]
    }
    path.write_text(json.dumps(bw), encoding="utf-8")


class TestImportToKdbx(unittest.TestCase):
    def test_import_pux_preserves_categories_sections_multi_usernames_totps_and_attachments(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pux = root / "test.1pux"
            out = root / "out.kdbx"
            _write_synthetic_pux(pux)

            stats = imp.build_kdbx(pux, None, out, "test-master-pw", dry_run=False)
            self.assertEqual(stats.pux_items, 2)
            self.assertEqual(stats.totps_preserved, 1)
            self.assertEqual(stats.attachments_embedded, 1)
            self.assertEqual(stats.attachments_missing, 0)

            kp = PyKeePass(str(out), password="test-master-pw")
            entry = kp.find_entries(title="Example Corp", first=True)
            self.assertIsNotNone(entry)
            assert entry is not None
            self.assertEqual(entry.username, "alice@example.com")
            self.assertEqual(entry.password, "s3cr3t-pass")
            self.assertEqual(entry.get_custom_property("Backup Email"), "alice.alt@example.com")
            self.assertEqual(entry.get_custom_property("KP2A_URL_1"), "https://portal.example.com")
            self.assertTrue(str(entry.otp).startswith("otpauth://totp/"))
            self.assertEqual(entry.get_custom_property("Security / Recovery PIN"), "998877")
            self.assertTrue(entry.is_custom_property_protected("Security / Recovery PIN"))
            self.assertEqual(len(entry.attachments), 1)
            self.assertEqual(entry.attachments[0].filename, "recovery.txt")
            self.assertEqual(entry.attachments[0].data, b"RECOVERY-CODE-001")
            schema = json.loads(entry.get_custom_property("NAX_SCHEMA_V1"))
            self.assertEqual(schema["categoryName"], "Logins")
            self.assertEqual(schema["sections"][0]["title"], "Security")

    def test_import_bitwarden_passkeys_strips_b64_prefix_and_formats_rfc7468_pem(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pux = root / "test.1pux"
            bw = root / "bw.json"
            out = root / "out.kdbx"
            _write_synthetic_pux(pux)
            _write_synthetic_bitwarden(bw)

            stats = imp.build_kdbx(pux, bw, out, "test-master-pw", dry_run=False)
            self.assertEqual(stats.passkeys_total, 1)
            self.assertEqual(stats.passkeys_attached_to_existing, 1)

            kp = PyKeePass(str(out), password="test-master-pw")
            entry = kp.find_entries(title="Example Corp", first=True)
            assert entry is not None
            cid = entry.get_custom_property("KPEX_PASSKEY_CREDENTIAL_ID")
            self.assertFalse(cid.startswith("b64."))
            self.assertFalse(cid.endswith("="))
            pem = entry.get_custom_property("KPEX_PASSKEY_PRIVATE_KEY_PEM")
            lines = pem.splitlines()
            pem_label = "PRIVATE KEY"
            self.assertEqual(lines[0], f"-----BEGIN {pem_label}-----")
            self.assertEqual(lines[-1], f"-----END {pem_label}-----")
            for mid in lines[1:-1]:
                self.assertLessEqual(len(mid), 64)
            self.assertTrue(entry.is_custom_property_protected("KPEX_PASSKEY_PRIVATE_KEY_PEM"))
            self.assertEqual(entry.get_custom_property("KPEX_PASSKEY_RELYING_PARTY"), "example.com")
            self.assertEqual(entry.get_custom_property("KPEX_PASSKEY_FLAG_BE"), "1")
            self.assertEqual(entry.get_custom_property("KPEX_PASSKEY_FLAG_BS"), "1")

    def test_import_duplicate_passkey_on_same_login_creates_sibling_entry_without_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pux = root / "test.1pux"
            bw = root / "bw.json"
            out = root / "out.kdbx"
            _write_synthetic_pux(pux)
            _write_synthetic_bitwarden(bw, duplicate_same_login=True)

            stats = imp.build_kdbx(pux, bw, out, "test-master-pw", dry_run=False)
            self.assertEqual(stats.passkeys_total, 2)
            self.assertEqual(stats.passkeys_attached_to_existing, 1)
            self.assertEqual(stats.passkeys_created_as_sibling, 1)

            kp = PyKeePass(str(out), password="test-master-pw")
            sib = kp.find_entries(title="Example Corp (Passkey)", first=True)
            self.assertIsNotNone(sib)

    def test_import_invalid_passkey_der_raises_without_touching_existing_output(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pux = root / "test.1pux"
            bw = root / "bw.json"
            out = root / "existing.kdbx"
            out.write_bytes(b"ORIGINAL-VAULT-BYTES")
            _write_synthetic_pux(pux)
            bad_bw = {
                "items": [
                    {
                        "name": "Bad",
                        "login": {
                            "fido2Credentials": [
                                {
                                    "credentialId": "b64.AAAA",
                                    "keyValue": base64.urlsafe_b64encode(b"NOT_ASN1").decode("ascii").rstrip("="),
                                    "rpId": "bad.example",
                                    "userHandle": "AAAA",
                                    "userName": "u",
                                }
                            ]
                        },
                    }
                ]
            }
            bw.write_text(json.dumps(bad_bw), encoding="utf-8")

            with self.assertRaises(ValueError):
                imp.build_kdbx(pux, bw, out, "test-master-pw", dry_run=False)
            self.assertEqual(out.read_bytes(), b"ORIGINAL-VAULT-BYTES")

    def test_import_pux_unwraps_email_and_ssologin_objects(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pux = root / "email_sso.1pux"
            out = root / "out.kdbx"
            export_data = {
                "accounts": [
                    {
                        "vaults": [
                            {
                                "attrs": {"name": "Personal"},
                                "items": [
                                    {
                                        "uuid": "item-email",
                                        "categoryUuid": "001",
                                        "overview": {"title": "Forum Login", "url": "https://forum.example.test"},
                                        "details": {
                                            "loginFields": [
                                                {"value": "ForumUser", "designation": "username", "fieldType": "T"},
                                                {"value": "Secret!1", "designation": "password", "fieldType": "P"},
                                                {"value": "✓", "name": "orderAddress[account][create]", "fieldType": "C"},
                                                {"value": "✓", "name": "change_email", "fieldType": "R"},
                                            ],
                                            "sections": [
                                                {
                                                    "title": "",
                                                    "fields": [
                                                        {
                                                            "title": "E-Mail",
                                                            "value": {
                                                                "email": {
                                                                    "email_address": "forum@example.test",
                                                                    "provider": None,
                                                                }
                                                            },
                                                        },
                                                        {
                                                            "title": "Masked E-Mail",
                                                            "value": {
                                                                "email": {
                                                                    "email_address": "alias@example.test",
                                                                    "provider": {"fastmail": {"accountId": "a1", "aliasId": "m1"}},
                                                                }
                                                            },
                                                        },
                                                        {
                                                            "title": "Sign in with",
                                                            "value": {
                                                                "ssoLogin": {
                                                                    "provider": "github",
                                                                    "item": {"itemUuid": "i1", "vaultUuid": "v1"},
                                                                }
                                                            },
                                                        },
                                                        {
                                                            "title": "Secondary SSO",
                                                            "value": {"ssoLogin": {"provider": "google"}},
                                                        },
                                                        {
                                                            "title": "OTP Raw",
                                                            "value": {"totp": "JBSWY3DPEHPK3PXP"},
                                                        },
                                                        {
                                                            "title": "OTP URI Duplicate",
                                                            "value": {"totp": "otpauth://totp/Forum?secret=jbswy3dpehpk3pxp"},
                                                        },
                                                    ],
                                                }
                                            ],
                                        },
                                    }
                                ],
                            }
                        ]
                    }
                ]
            }
            with zipfile.ZipFile(pux, "w") as zf:
                zf.writestr("export.attributes", json.dumps({"version": 3}))
                zf.writestr("export.data", json.dumps(export_data))

            imp.build_kdbx(pux, None, out, "test-master-pw", dry_run=False)
            kp = PyKeePass(str(out), password="test-master-pw")
            entry = kp.find_entries(title="Forum Login", first=True)
            assert entry is not None
            self.assertEqual(entry.get_custom_property("E-Mail"), "forum@example.test")
            self.assertEqual(entry.get_custom_property("Masked E-Mail"), "alias@example.test")
            self.assertEqual(entry.get_custom_property("Sign in with"), "GitHub")
            self.assertEqual(entry.get_custom_property("Secondary SSO"), "Google")
            self.assertIsNone(entry.get_custom_property("orderAddress[account][create]"))
            self.assertIsNone(entry.get_custom_property("change_email"))
            self.assertEqual(entry.otp, "otpauth://totp/Forum?secret=jbswy3dpehpk3pxp")
            self.assertIsNone(entry.get_custom_property("otp_2"))


if __name__ == "__main__":
    unittest.main()
