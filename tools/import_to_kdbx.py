"""Merge a 1Password .1pux export and a Bitwarden .json export (for passkeys) into a KDBX 4 vault.

Preserves all 1Password vaults, categories, custom sections, multiple username/email fields,
TOTPs, tags, notes, and binary file attachments, and merges Bitwarden fido2Credentials into
KeePassXC / KeePassium / Strongbox compatible KPEX_PASSKEY_* attributes.
"""

from __future__ import annotations

import argparse
import base64
import collections
import datetime as dt
import getpass
import json
import os
import re
import sys
import uuid
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from pykeepass import PyKeePass, create_database

CATEGORY_NAMES: dict[str, str] = {
    "001": "Logins",
    "002": "Credit Cards",
    "003": "Secure Notes",
    "004": "Identities",
    "005": "Passwords",
    "006": "Documents",
    "100": "Software Licenses",
    "101": "Bank Accounts",
    "102": "Databases",
    "103": "Driver Licenses",
    "104": "Outdoor Licenses",
    "105": "Memberships",
    "106": "Passports",
    "107": "Reward Programs",
    "108": "Social Security Numbers",
    "109": "Wireless Routers",
    "110": "Servers",
    "111": "Email Accounts",
    "112": "API Credentials",
    "113": "Medical Records",
    "114": "SSH Keys",
    "115": "Crypto Wallets",
}

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


@dataclass
class PasskeyRecord:
    credential_id_b64u: str
    private_key_pem: str
    relying_party: str
    username: str
    user_handle_b64u: str
    rp_name: str
    user_display_name: str
    source_title: str
    source_urls: list[str] = field(default_factory=list)


@dataclass
class ImportStats:
    vaults: int = 0
    pux_items: int = 0
    categories: dict[str, int] = field(default_factory=dict)
    sections_preserved: int = 0
    totps_preserved: int = 0
    attachments_embedded: int = 0
    attachments_missing: int = 0
    passkeys_total: int = 0
    passkeys_attached_to_existing: int = 0
    passkeys_created_as_sibling: int = 0
    passkeys_standalone: int = 0
    kdbx_entries_written: int = 0


def _b64u_decode(value: str) -> bytes:
    cleaned = value.strip()
    pad = "=" * (-len(cleaned) % 4)
    return base64.urlsafe_b64decode(cleaned + pad)


def _b64u_encode_unpadded(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def normalize_credential_id(raw_id: str) -> str:
    """Convert Bitwarden credentialId (b64.<b64u>, UUID, or raw b64u) to unpadded Base64url."""
    cid = raw_id.strip()
    if cid.startswith("b64."):
        cid = cid[4:]
        return _b64u_encode_unpadded(_b64u_decode(cid))
    if UUID_RE.match(cid):
        return _b64u_encode_unpadded(uuid.UUID(cid).bytes)
    return _b64u_encode_unpadded(_b64u_decode(cid))


def normalize_user_handle(raw_handle: str) -> str:
    """Normalize Bitwarden userHandle to unpadded Base64url."""
    if not raw_handle:
        return ""
    return _b64u_encode_unpadded(_b64u_decode(raw_handle))


def key_value_to_rfc7468_pem(key_value_b64u: str) -> str:
    """Convert Bitwarden base64url PKCS#8 DER keyValue into strict RFC 7468 PEM (64-char lines)."""
    der = _b64u_decode(key_value_b64u)
    if not der or der[0] != 0x30:
        raise ValueError("Passkey keyValue does not decode to a valid ASN.1 DER sequence.")
    std_b64 = base64.b64encode(der).decode("ascii")
    lines = [std_b64[i : i + 64] for i in range(0, len(std_b64), 64)]
    pem_label = "PRIVATE KEY"
    return f"-----BEGIN {pem_label}-----\n" + "\n".join(lines) + f"\n-----END {pem_label}-----"


def normalize_host(url_or_host: str) -> str:
    if not url_or_host:
        return ""
    text = url_or_host.strip()
    if "://" not in text:
        text = "https://" + text
    host = (urlparse(text).hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    return host


MULTI_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.jp", "ne.jp", "or.jp", "com.tr", "org.tr", "gov.tr", "edu.tr",
    "com.br", "co.nz", "co.za", "com.mx", "com.cn", "co.kr", "com.sg",
    "com.hk", "co.in", "net.in", "org.in", "co.il", "com.tw", "com.ua",
}


def registrable_domain(host: str) -> str:
    parts = [p for p in host.split(".") if p]
    if len(parts) < 2:
        return host
    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_SUFFIXES:
        return ".".join(parts[-3:]) if len(parts) >= 3 else host
    return last_two


def parse_bitwarden_passkeys(bw_json_path: Path) -> list[PasskeyRecord]:
    data = json.loads(bw_json_path.read_text(encoding="utf-8"))
    records: list[PasskeyRecord] = []
    for item in data.get("items", []):
        login = item.get("login") or {}
        creds = login.get("fido2Credentials") or []
        if not creds:
            continue
        urls = [u.get("uri", "") for u in (login.get("uris") or []) if u.get("uri")]
        for cred in creds:
            records.append(
                PasskeyRecord(
                    credential_id_b64u=normalize_credential_id(str(cred["credentialId"])),
                    private_key_pem=key_value_to_rfc7468_pem(str(cred["keyValue"])),
                    relying_party=str(cred.get("rpId") or "").strip(),
                    username=str(cred.get("userName") or "").strip(),
                    user_handle_b64u=normalize_user_handle(str(cred.get("userHandle") or "")),
                    rp_name=str(cred.get("rpName") or "").strip(),
                    user_display_name=str(cred.get("userDisplayName") or "").strip(),
                    source_title=str(item.get("name") or "").strip(),
                    source_urls=urls,
                )
            )
    return records


SSO_PROVIDER_NAMES: dict[str, str] = {
    "github": "GitHub",
    "google": "Google",
    "microsoft": "Microsoft",
    "apple": "Apple",
    "facebook": "Facebook",
    "discord": "Discord",
    "amazon": "Amazon",
    "okta": "Okta",
    "twitter": "Twitter",
    "x": "X",
}


def _normalize_totp_secret_key(otp_uri_or_secret: str) -> str:
    s = otp_uri_or_secret.strip()
    if s.lower().startswith("otpauth://"):
        qs = parse_qs(urlparse(s).query)
        sec = qs.get("secret")
        if sec and sec[0]:
            s = sec[0]
    return s.replace(" ", "").replace("-", "").rstrip("=").upper()


def _format_sso_provider(provider: str) -> str:
    cleaned = provider.strip()
    if not cleaned:
        return ""
    return SSO_PROVIDER_NAMES.get(cleaned.lower(), cleaned[0].upper() + cleaned[1:])


def _format_field_value(value_dict: dict[str, Any]) -> tuple[str, str, bool]:
    """Return (field_type, string_value, is_protected) for a 1PUX section field value dict."""
    if not value_dict:
        return ("empty", "", False)
    for key, val in value_dict.items():
        if val is None:
            return (key, "", False)
        if key in ("concealed", "creditCardNumber"):
            return (key, str(val), True)
        if key == "email":
            if isinstance(val, dict):
                addr = str(val.get("email_address") or val.get("email") or "").strip()
                return ("email", addr, False)
            return ("email", str(val).strip(), False)
        if key == "ssoLogin":
            if isinstance(val, dict):
                prov = _format_sso_provider(str(val.get("provider") or ""))
                return ("ssoLogin", prov, False)
            return ("ssoLogin", _format_sso_provider(str(val)), False)
        if key == "totp":
            s = str(val).strip()
            if s and not s.lower().startswith("otpauth://"):
                s = f"otpauth://totp/Imported?secret={s}"
            return ("totp", s, True)
        if key == "date":
            if isinstance(val, (int, float)):
                return ("date", dt.datetime.fromtimestamp(val, tz=dt.timezone.utc).strftime("%Y-%m-%d"), False)
            return ("date", str(val), False)
        if key == "monthYear":
            s = str(val)
            if len(s) == 6 and s.isdigit():
                return ("monthYear", f"{s[:4]}-{s[4:]}", False)
            return ("monthYear", s, False)
        if key == "address" and isinstance(val, dict):
            parts = [
                val.get("street", ""),
                val.get("city", ""),
                val.get("state", ""),
                val.get("zip", ""),
                val.get("country", ""),
            ]
            return ("address", ", ".join(p for p in parts if p), False)
        if key == "sshKey" and isinstance(val, dict):
            priv = val.get("privateKey", "")
            return ("sshKey", str(priv), True)
        if key == "file" and isinstance(val, dict):
            return ("file", str(val.get("fileName") or val.get("documentId") or ""), False)
        if isinstance(val, dict):
            return (key, json.dumps(val, ensure_ascii=False), False)
        return (key, str(val), False)
    return ("unknown", "", False)


def _unique_attr_key(existing: dict[str, Any], preferred: str) -> str:
    key = preferred.strip() or "Field"
    reserved = {"Title", "UserName", "Password", "URL", "Notes", "otp"}
    if key in reserved:
        key = f"Extra {key}"
    if key not in existing:
        return key
    idx = 2
    while f"{key} ({idx})" in existing:
        idx += 1
    return f"{key} ({idx})"


def _find_zip_file_by_doc_id(zip_file_index: dict[str, str], doc_id: str) -> str | None:
    return zip_file_index.get(doc_id)


def _sanitize_attachment_name(preferred: str) -> str:
    leaf = preferred.replace("\\", "/").rsplit("/", 1)[-1].strip()
    leaf = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", leaf).strip(". ")
    return leaf or "attachment.bin"


def _read_zip_bytes_capped(zf: zipfile.ZipFile, name: str, max_bytes: int = 64 * 1024 * 1024) -> bytes:
    info = zf.getinfo(name)
    if info.file_size > max_bytes:
        raise ValueError(f"ZIP entry '{name}' exceeds maximum allowed size ({max_bytes} bytes).")
    with zf.open(name, "r") as stream:
        data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"ZIP entry '{name}' decompressed size exceeds maximum allowed size ({max_bytes} bytes).")
    return data


def _attach_passkey_attributes(entry: Any, pk: PasskeyRecord) -> None:
    entry.set_custom_property("KPEX_PASSKEY_CREDENTIAL_ID", pk.credential_id_b64u, protect=False)
    entry.set_custom_property("KPEX_PASSKEY_PRIVATE_KEY_PEM", pk.private_key_pem, protect=True)
    entry.set_custom_property("KPEX_PASSKEY_RELYING_PARTY", pk.relying_party, protect=False)
    entry.set_custom_property("KPEX_PASSKEY_USERNAME", pk.username, protect=False)
    entry.set_custom_property("KPEX_PASSKEY_USER_HANDLE", pk.user_handle_b64u, protect=False)
    entry.set_custom_property("KPEX_PASSKEY_FLAG_BE", "1", protect=False)
    entry.set_custom_property("KPEX_PASSKEY_FLAG_BS", "1", protect=False)


def _match_passkey_to_entry(
    pk: PasskeyRecord,
    candidates: list[dict[str, Any]],
) -> dict[str, Any] | None:
    rp_host = normalize_host(pk.relying_party)
    rp_rdom = registrable_domain(rp_host)
    uname = pk.username.lower()
    btitle = pk.source_title.lower()

    def pick_best(matches: list[dict[str, Any]]) -> dict[str, Any]:
        if len(matches) == 1:
            return matches[0]
        # Prefer entry that does not yet have a passkey, then closest title match
        no_pk = [m for m in matches if not m["has_passkey"]]
        pool = no_pk or matches
        exact_t = [m for m in pool if btitle and m["title"] == btitle]
        if exact_t:
            return exact_t[0]
        sub_t = [m for m in pool if btitle and (btitle in m["title"] or m["title"] in btitle)]
        if sub_t:
            return sub_t[0]
        return pool[0]

    m1 = [c for c in candidates if rp_host and rp_host in c["hosts"] and uname and uname in c["users"]]
    if m1:
        return pick_best(m1)

    m2 = [c for c in candidates if rp_rdom and rp_rdom in c["rdoms"] and uname and uname in c["users"]]
    if m2:
        return pick_best(m2)

    m3 = [c for c in candidates if rp_host and (rp_host in c["hosts"] or rp_rdom in c["rdoms"])]
    if m3:
        return pick_best(m3)

    m4 = [c for c in candidates if btitle and c["title"] == btitle]
    if m4:
        return pick_best(m4)

    return None


def build_kdbx(
    pux_path: Path,
    bitwarden_path: Path | None,
    output_path: Path | None,
    master_password: str | None,
    dry_run: bool = False,
) -> ImportStats:
    stats = ImportStats()
    cat_counter: collections.Counter[str] = collections.Counter()

    passkeys: list[PasskeyRecord] = []
    if bitwarden_path is not None:
        passkeys = parse_bitwarden_passkeys(bitwarden_path)
        stats.passkeys_total = len(passkeys)

    with zipfile.ZipFile(pux_path, "r") as zf:
        data = json.loads(zf.read("export.data").decode("utf-8"))
        zip_file_index: dict[str, str] = {}
        for name in zf.namelist():
            if name.startswith("files/") and not name.endswith("/"):
                base = name[len("files/") :]
                doc_id = base.split("__", 1)[0]
                zip_file_index[doc_id] = name

        kp: PyKeePass | None = None
        tmp_path: Path | None = None
        if not dry_run:
            if output_path is None or master_password is None:
                raise ValueError("output_path and master_password are required when dry_run is False.")
            tmp_path = output_path.with_suffix(output_path.suffix + ".tmp")
            if tmp_path.exists():
                tmp_path.unlink()
            kp = create_database(str(tmp_path), password=master_password)

        group_cache: dict[tuple[str, str], Any] = {}

        def get_group(vault_name: str, category_name: str) -> Any:
            assert kp is not None
            key = (vault_name, category_name)
            if key in group_cache:
                return group_cache[key]
            v_grp = kp.find_groups(name=vault_name, first=True, recursive=False)
            if v_grp is None:
                v_grp = kp.add_group(kp.root_group, vault_name)
            c_grp = None
            for sub in v_grp.subgroups:
                if sub.name == category_name:
                    c_grp = sub
                    break
            if c_grp is None:
                c_grp = kp.add_group(v_grp, category_name)
            group_cache[key] = c_grp
            return c_grp

        indexed_entries: list[dict[str, Any]] = []

        for acc in data.get("accounts", []):
            for vault in acc.get("vaults", []):
                stats.vaults += 1
                vault_name = (vault.get("attrs") or {}).get("name") or "Default Vault"
                for item in vault.get("items", []):
                    stats.pux_items += 1
                    cat_uuid = str(item.get("categoryUuid") or "001")
                    cat_name = CATEGORY_NAMES.get(cat_uuid, f"Category {cat_uuid}")
                    cat_counter[cat_name] += 1

                    ov = item.get("overview") or {}
                    det = item.get("details") or {}

                    title = str(ov.get("title") or "Untitled").strip() or "Untitled"
                    notes = str(det.get("notesPlain") or "")
                    tags = [str(t) for t in (ov.get("tags") or []) if t]

                    # URLs
                    all_urls: list[str] = []
                    if ov.get("url"):
                        all_urls.append(str(ov["url"]).strip())
                    for uo in ov.get("urls") or []:
                        u = str(uo.get("url") or "").strip()
                        if u and u not in all_urls:
                            all_urls.append(u)
                    primary_url = all_urls[0] if all_urls else ""
                    extra_urls = all_urls[1:]

                    # Login fields
                    login_fields = det.get("loginFields") or []
                    primary_user = ""
                    primary_pass = ""
                    used_login_indices: set[int] = set()

                    for idx, lf in enumerate(login_fields):
                        if lf.get("designation") == "username" and lf.get("value"):
                            primary_user = str(lf["value"])
                            used_login_indices.add(idx)
                            break
                    if not primary_user:
                        for idx, lf in enumerate(login_fields):
                            if lf.get("fieldType") in ("E", "T") and lf.get("value"):
                                primary_user = str(lf["value"])
                                used_login_indices.add(idx)
                                break

                    for idx, lf in enumerate(login_fields):
                        if lf.get("designation") == "password" and lf.get("value"):
                            primary_pass = str(lf["value"])
                            used_login_indices.add(idx)
                            break
                    if not primary_pass:
                        for idx, lf in enumerate(login_fields):
                            if lf.get("fieldType") == "P" and lf.get("value"):
                                primary_pass = str(lf["value"])
                                used_login_indices.add(idx)
                                break

                    custom_props: dict[str, tuple[str, bool]] = {}
                    schema_sections: list[dict[str, Any]] = []
                    extra_login_meta: list[dict[str, Any]] = []

                    # Extra URLs (KeePassium / Strongbox compatible)
                    for u_idx, eu in enumerate(extra_urls, start=1):
                        custom_props[f"KP2A_URL_{u_idx}"] = (eu, False)

                    # Extra loginFields (multiple usernames/emails/etc., skipping HTML checkboxes/radios/buttons)
                    for idx, lf in enumerate(login_fields):
                        if idx in used_login_indices:
                            continue
                        val = str(lf.get("value") or "")
                        if not val:
                            continue
                        ft = str(lf.get("fieldType") or "T")
                        if ft in ("C", "R", "B", "I"):
                            continue
                        label = str(lf.get("name") or lf.get("id") or f"Login Field {idx + 1}")
                        is_prot = ft == "P"
                        attr_key = _unique_attr_key(custom_props, label)
                        custom_props[attr_key] = (val, is_prot)
                        extra_login_meta.append({"label": label, "fieldType": ft, "attrKey": attr_key})

                    # Attachments to embed
                    attachments_to_add: list[tuple[str, bytes]] = []

                    # Document item attachment (if any)
                    doc_attr = det.get("documentAttributes")
                    if isinstance(doc_attr, dict) and doc_attr.get("documentId"):
                        zname = _find_zip_file_by_doc_id(zip_file_index, str(doc_attr["documentId"]))
                        if zname:
                            fname = _sanitize_attachment_name(str(doc_attr.get("fileName") or Path(zname).name))
                            attachments_to_add.append((fname, _read_zip_bytes_capped(zf, zname)))
                            stats.attachments_embedded += 1
                        else:
                            stats.attachments_missing += 1

                    # Sections
                    primary_otp = ""
                    totp_count_on_item = 0
                    seen_totp_secrets: set[str] = set()
                    candidate_users: set[str] = set()
                    if primary_user:
                        candidate_users.add(primary_user.strip().lower())
                    for lf in login_fields:
                        if lf.get("designation") == "username" or lf.get("fieldType") == "E":
                            lv = str(lf.get("value") or "").strip().lower()
                            if lv:
                                candidate_users.add(lv)

                    for sec in det.get("sections") or []:
                        stats.sections_preserved += 1
                        sec_title = str(sec.get("title") or "").strip()
                        sec_fields_meta: list[dict[str, Any]] = []
                        for fld in sec.get("fields") or []:
                            f_title = str(fld.get("title") or fld.get("id") or "Field").strip()
                            vdict = fld.get("value") or {}
                            ftype, fval, is_prot = _format_field_value(vdict)

                            if ftype == "file" and isinstance(vdict.get("file"), dict):
                                doc_id = str(vdict["file"].get("documentId") or "")
                                zname = _find_zip_file_by_doc_id(zip_file_index, doc_id)
                                fname = _sanitize_attachment_name(str(vdict["file"].get("fileName") or f_title or doc_id))
                                if zname:
                                    attachments_to_add.append((fname, _read_zip_bytes_capped(zf, zname)))
                                    stats.attachments_embedded += 1
                                else:
                                    stats.attachments_missing += 1
                                sec_fields_meta.append({"title": f_title, "type": "file", "fileName": fname})
                                continue

                            if ftype == "totp" and fval:
                                raw_orig = str(vdict.get("totp") or "").strip()
                                was_full_uri = raw_orig.lower().startswith("otpauth://")
                                secret_key = _normalize_totp_secret_key(fval)
                                if secret_key in seen_totp_secrets:
                                    if (
                                        was_full_uri
                                        and primary_otp.lower().startswith("otpauth://totp/imported?")
                                        and _normalize_totp_secret_key(primary_otp) == secret_key
                                    ):
                                        primary_otp = fval
                                    continue
                                seen_totp_secrets.add(secret_key)
                                stats.totps_preserved += 1
                                totp_count_on_item += 1
                                if totp_count_on_item == 1:
                                    primary_otp = fval
                                    attr_key = "otp"
                                else:
                                    attr_key = _unique_attr_key(custom_props, f"otp_{totp_count_on_item}")
                                    custom_props[attr_key] = (fval, True)
                                sec_fields_meta.append({"title": f_title, "type": "totp", "attrKey": attr_key})
                                continue

                            if ftype == "sshKey" and isinstance(vdict.get("sshKey"), dict):
                                ssh = vdict["sshKey"]
                                priv_key = _unique_attr_key(custom_props, f"{sec_title} - Private Key" if sec_title else "SSH Private Key")
                                custom_props[priv_key] = (str(ssh.get("privateKey") or ""), True)
                                meta_pub = ssh.get("metadata") or {}
                                pub_val = str(meta_pub.get("publicKey") or "")
                                pub_key = _unique_attr_key(custom_props, f"{sec_title} - Public Key" if sec_title else "SSH Public Key")
                                if pub_val:
                                    custom_props[pub_key] = (pub_val, False)
                                sec_fields_meta.append({"title": f_title, "type": "sshKey", "attrKey": priv_key, "pubAttrKey": pub_key if pub_val else ""})
                                continue

                            if not fval:
                                continue

                            if ftype in ("email", "string") and "@" in fval:
                                candidate_users.add(fval.strip().lower())

                            preferred = f"{sec_title} / {f_title}" if sec_title else f_title
                            attr_key = _unique_attr_key(custom_props, preferred)
                            custom_props[attr_key] = (fval, is_prot)
                            sec_fields_meta.append({"title": f_title, "type": ftype, "attrKey": attr_key})

                        schema_sections.append({"title": sec_title, "fields": sec_fields_meta})

                    schema_doc = {
                        "version": 1,
                        "source": "1pux",
                        "itemUuid": item.get("uuid"),
                        "vaultName": vault_name,
                        "categoryUuid": cat_uuid,
                        "categoryName": cat_name,
                        "extraUrls": extra_urls,
                        "extraLoginFields": extra_login_meta,
                        "sections": schema_sections,
                    }

                    entry_obj = None
                    if not dry_run and kp is not None:
                        grp = get_group(vault_name, cat_name)
                        entry_obj = kp.add_entry(
                            grp,
                            title=title,
                            username=primary_user,
                            password=primary_pass,
                            url=primary_url,
                            notes=notes,
                            tags=tags or None,
                            otp=primary_otp or None,
                            force_creation=True,
                        )
                        for k, (v, prot) in custom_props.items():
                            entry_obj.set_custom_property(k, v, protect=prot)
                        entry_obj.set_custom_property(
                            "NAX_SCHEMA_V1",
                            json.dumps(schema_doc, ensure_ascii=False, separators=(",", ":")),
                            protect=True,
                        )
                        used_att_names: set[str] = set()
                        for fname, raw_bytes in attachments_to_add:
                            unique_name = fname
                            n_idx = 2
                            while unique_name in used_att_names:
                                stem = Path(fname).stem
                                suf = Path(fname).suffix
                                unique_name = f"{stem}_{n_idx}{suf}"
                                n_idx += 1
                            used_att_names.add(unique_name)
                            bin_id = kp.add_binary(raw_bytes)
                            entry_obj.add_attachment(bin_id, unique_name)
                        stats.kdbx_entries_written += 1

                    hosts = {normalize_host(u) for u in all_urls if u}
                    indexed_entries.append(
                        {
                            "entry": entry_obj,
                            "vault_name": vault_name,
                            "cat_name": cat_name,
                            "title": title.lower(),
                            "orig_title": title,
                            "hosts": hosts,
                            "rdoms": {registrable_domain(h) for h in hosts if h},
                            "users": candidate_users,
                            "has_passkey": False,
                        }
                    )

        # Merge Bitwarden passkeys
        for pk in passkeys:
            matched = _match_passkey_to_entry(pk, indexed_entries)
            if matched is not None and not matched["has_passkey"]:
                matched["has_passkey"] = True
                stats.passkeys_attached_to_existing += 1
                if not dry_run and matched["entry"] is not None:
                    _attach_passkey_attributes(matched["entry"], pk)
            elif matched is not None and matched["has_passkey"]:
                stats.passkeys_created_as_sibling += 1
                if not dry_run and kp is not None:
                    grp = get_group(matched["vault_name"], matched["cat_name"])
                    sib_title = f"{matched['orig_title']} (Passkey)"
                    sib = kp.add_entry(
                        grp,
                        title=sib_title,
                        username=pk.username,
                        password="",
                        url=f"https://{pk.relying_party}" if pk.relying_party else "",
                        notes="Additional passkey merged from Bitwarden export.",
                        force_creation=True,
                    )
                    _attach_passkey_attributes(sib, pk)
                    stats.kdbx_entries_written += 1
            else:
                stats.passkeys_standalone += 1
                if not dry_run and kp is not None:
                    grp = get_group("Imported Passkeys", "Logins")
                    pk_title = pk.source_title or pk.rp_name or pk.relying_party or "Passkey"
                    entry = kp.add_entry(
                        grp,
                        title=pk_title,
                        username=pk.username,
                        password="",
                        url=pk.source_urls[0] if pk.source_urls else (f"https://{pk.relying_party}" if pk.relying_party else ""),
                        notes="Standalone passkey merged from Bitwarden export.",
                        force_creation=True,
                    )
                    _attach_passkey_attributes(entry, pk)
                    stats.kdbx_entries_written += 1

        stats.categories = dict(cat_counter)

        if not dry_run and kp is not None and tmp_path is not None and output_path is not None:
            kp.save()
            # Verify readback before atomic swap
            verify_kp = PyKeePass(str(tmp_path), password=master_password)
            readback_entries = len(verify_kp.entries)
            readback_passkeys = sum(
                1 for e in verify_kp.entries if e.get_custom_property("KPEX_PASSKEY_PRIVATE_KEY_PEM")
            )
            readback_attachments = sum(len(e.attachments) for e in verify_kp.entries)
            if readback_entries != stats.kdbx_entries_written:
                tmp_path.unlink(missing_ok=True)
                raise RuntimeError(
                    f"Readback entry count mismatch: expected {stats.kdbx_entries_written}, got {readback_entries}."
                )
            if readback_passkeys != stats.passkeys_total:
                tmp_path.unlink(missing_ok=True)
                raise RuntimeError(
                    f"Readback passkey count mismatch: expected {stats.passkeys_total}, got {readback_passkeys}."
                )
            if readback_attachments != stats.attachments_embedded:
                tmp_path.unlink(missing_ok=True)
                raise RuntimeError(
                    f"Readback attachment count mismatch: expected {stats.attachments_embedded}, got {readback_attachments}."
                )
            os.replace(tmp_path, output_path)

    return stats


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Merge 1Password .1pux and Bitwarden .json passkeys into a KDBX 4 vault."
    )
    parser.add_argument("--pux", required=True, type=Path, help="Path to 1Password .1pux export.")
    parser.add_argument("--bitwarden", type=Path, default=None, help="Path to Bitwarden .json export (for passkeys).")
    parser.add_argument("--output", type=Path, default=None, help="Output .kdbx file path.")
    parser.add_argument("--dry-run", action="store_true", help="Parse and match without writing a .kdbx file.")
    args = parser.parse_args(argv)

    if not args.pux.exists():
        print(f"Error: .1pux file not found: {args.pux}", file=sys.stderr)
        return 1
    if args.bitwarden is not None and not args.bitwarden.exists():
        print(f"Error: Bitwarden JSON file not found: {args.bitwarden}", file=sys.stderr)
        return 1

    master_password: str | None = None
    if not args.dry_run:
        if args.output is None:
            print("Error: --output is required unless --dry-run is set.", file=sys.stderr)
            return 1
        pw1 = getpass.getpass("Enter master password for new KDBX 4 vault: ")
        pw2 = getpass.getpass("Confirm master password: ")
        if not pw1 or pw1 != pw2:
            print("Error: passwords did not match or were empty.", file=sys.stderr)
            return 1
        master_password = pw1

    stats = build_kdbx(
        pux_path=args.pux,
        bitwarden_path=args.bitwarden,
        output_path=args.output,
        master_password=master_password,
        dry_run=args.dry_run,
    )

    print("=== NAX-VAULT IMPORT SUMMARY ===")
    print(f"Mode: {'DRY RUN' if args.dry_run else 'WRITTEN & VERIFIED'}")
    print(f"Vaults: {stats.vaults}")
    print(f"1PUX items parsed: {stats.pux_items}")
    print(f"Categories: {stats.categories}")
    print(f"Custom sections preserved: {stats.sections_preserved}")
    print(f"TOTPs preserved: {stats.totps_preserved}")
    print(f"Attachments embedded: {stats.attachments_embedded} (missing: {stats.attachments_missing})")
    print(
        f"Passkeys: total={stats.passkeys_total}, attached={stats.passkeys_attached_to_existing}, "
        f"sibling={stats.passkeys_created_as_sibling}, standalone={stats.passkeys_standalone}"
    )
    if not args.dry_run:
        print(f"KDBX entries verified on readback: {stats.kdbx_entries_written}")
        print(f"Output vault: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
