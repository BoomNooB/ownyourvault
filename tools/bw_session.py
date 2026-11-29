"""Shared Bitwarden CLI wrapper, isolation guards, and secret-redaction helpers."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
from typing import Any
from urllib.parse import urlsplit

UGLY_URL_MARKERS = (
    "oauth",
    "authorize",
    "forgot",
    "reset",
    "changepassword",
    "callback",
    "signin",
    "sso",
    "auth/",
    "saml",
    "redirect",
)


def hash12(value: str | None) -> str | None:
    """Return a non-reversible 12-hex SHA-256 fingerprint for deduplication checks."""
    if not value:
        return None
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


def mask_username(username: str | None) -> str | None:
    """Redact local parts of emails or usernames so audit files stay non-sensitive."""
    if not username:
        return None
    text = str(username).strip()
    if "@" in text:
        local, domain = text.split("@", 1)
        prefix = local[:2] if len(local) >= 2 else local[:1]
        return f"{prefix}***@{domain.lower()}"
    if len(text) <= 2:
        return "***"
    return f"{text[:2]}***"


def normalize_username(username: str | None) -> str:
    """Return lowercase stripped username for matching (never persisted plaintext)."""
    return (username or "").strip().lower()


def normalize_origin(uri: str | None) -> tuple[str | None, str | None, bool]:
    """Return (origin_url, host, is_ugly_url) from any URI string."""
    if not uri:
        return None, None, False
    raw = str(uri).strip()
    if not raw:
        return None, None, False
    if raw.startswith(("androidapp://", "iosapp://")):
        return raw, raw.split("://", 1)[1].split("/", 1)[0].lower(), False
    candidate = raw if "://" in raw else f"https://{raw}"
    parts = urlsplit(candidate)
    host = (parts.hostname or "").lower()
    if not host:
        return raw, None, False
    port = f":{parts.port}" if parts.port else ""
    origin = f"{parts.scheme}://{host}{port}/"
    low = raw.lower()
    is_ugly = bool(parts.query or parts.fragment or len(parts.path) > 30 or any(m in low for m in UGLY_URL_MARKERS))
    return origin, host, is_ugly


def require_bw_session(require_isolated_dir: bool = False) -> str:
    """Read BW_SESSION from env and optionally verify BITWARDENCLI_APPDATA_DIR isolation."""
    token = (os.environ.get("BW_SESSION") or "").strip()
    if not token:
        raise RuntimeError("BW_SESSION environment variable is required")
    if require_isolated_dir and not (os.environ.get("BITWARDENCLI_APPDATA_DIR") or "").strip():
        raise RuntimeError("Set BITWARDENCLI_APPDATA_DIR to an isolated temporary folder per account")
    return token


def run_bw(args: list[str], *, session: str | None = None, stdin_text: str | None = None) -> str:
    """Invoke the official Bitwarden CLI cleanly without leaking tokens in arguments."""
    tok = session or require_bw_session()
    env = dict(os.environ, BW_SESSION=tok)
    try:
        res = subprocess.run(
            ["bw", *args],
            input=stdin_text,
            env=env,
            text=True,
            capture_output=True,
            check=True,
        )
        return res.stdout
    except subprocess.CalledProcessError as exc:
        err = (exc.stderr or exc.stdout or "").strip()
        cmd_label = " ".join(args[:2])
        raise RuntimeError(f"bw {cmd_label} failed (exit={exc.returncode}): {err or 'no stderr'}") from exc


def encode_bw_payload(payload: dict[str, Any]) -> str:
    """Base64-encode a JSON payload for `bw edit` / `bw create` stdin."""
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    return base64.b64encode(raw).decode("ascii")


def item_fingerprint(item: dict[str, Any], folder_map: dict[str, str] | None = None) -> dict[str, Any]:
    """Convert a live Bitwarden cipher item into a secret-free redacted summary."""
    login = item.get("login") or {}
    uris = [u.get("uri") for u in (login.get("uris") or []) if u.get("uri")]
    origins: list[str] = []
    hosts: list[str] = []
    ugly_uris: list[str] = []
    for uri in uris:
        origin, host, is_ugly = normalize_origin(uri)
        if origin and origin not in origins:
            origins.append(origin)
        if host and host not in hosts:
            hosts.append(host)
        if is_ugly:
            ugly_uris.append(uri)

    username_raw = login.get("username")
    password_raw = login.get("password")
    totp_raw = login.get("totp")
    passkeys = login.get("fido2Credentials") or []
    card = item.get("card") or {}
    card_num = card.get("number")
    notes_raw = item.get("notes")

    folder_id = item.get("folderId")
    folder_name = (folder_map or {}).get(folder_id or "", "NoFolder")

    return {
        "id": item.get("id"),
        "type": item.get("type"),
        "name": item.get("name") or "",
        "folderId": folder_id,
        "folder": folder_name,
        "collectionIds": list(item.get("collectionIds") or []),
        "organizationId": item.get("organizationId"),
        "revisionDate": item.get("revisionDate") or "",
        "creationDate": item.get("creationDate") or "",
        "username_masked": mask_username(username_raw),
        "username_hash": hash12(normalize_username(username_raw)),
        "password_hash": hash12(password_raw),
        "has_password": bool(password_raw),
        "has_totp": bool(totp_raw),
        "totp_hash": hash12(totp_raw),
        "passkey_count": len(passkeys),
        "has_notes": bool(notes_raw),
        "notes_hash": hash12(notes_raw),
        "card_hash": hash12(card_num),
        "attachment_count": len(item.get("attachments") or []),
        "attachment_names": sorted(a.get("fileName") for a in (item.get("attachments") or []) if a.get("fileName")),
        "attachment_meta": [
            {"id": a.get("id"), "fileName": a.get("fileName"), "size": a.get("size")}
            for a in (item.get("attachments") or [])
            if a.get("fileName")
        ],
        "uris": uris,
        "origins": origins,
        "hosts": hosts,
        "ugly_uris": ugly_uris,
    }
