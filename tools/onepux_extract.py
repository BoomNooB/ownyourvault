#!/usr/bin/python3
"""Extract redacted metadata, archived flags, and attachment manifest from a 1Password .1pux archive."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
from typing import Any
import zipfile

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.bw_session import hash12, normalize_origin, normalize_username  # noqa: E402


def _short_hash(value: str | None) -> str | None:
    return hash12(value)


def extract_1pux_summary(archive_path: Path, attachments_out: Path | None = None) -> dict[str, Any]:
    """Parse export.data inside a .1pux zip without leaking plaintext secrets."""
    summary_items: list[dict[str, Any]] = []
    attachment_files: list[dict[str, Any]] = []
    counts = {"total": 0, "archived": 0, "with_totp": 0, "with_attachments": 0}

    with zipfile.ZipFile(archive_path, "r") as zf:
        names = set(zf.namelist())
        if "export.data" not in names:
            raise ValueError(f"{archive_path} is not a valid .1pux export (missing export.data)")
        data = json.loads(zf.read("export.data").decode("utf-8"))

        for account in data.get("accounts", []):
            for vault in account.get("vaults", []):
                vault_name = (vault.get("attrs") or {}).get("name") or "Personal"
                for item in vault.get("items", []):
                    counts["total"] += 1
                    overview = item.get("overview") or {}
                    details = item.get("details") or {}
                    state = (item.get("state") or "active").lower()
                    is_archived = state == "archived"
                    if is_archived:
                        counts["archived"] += 1

                    totp_raw: str | None = None
                    for lf in details.get("loginFields") or []:
                        val = lf.get("value")
                        if lf.get("designation") == "totp" and isinstance(val, str) and val:
                            totp_raw = val
                        elif isinstance(val, dict) and val.get("totp"):
                            totp_raw = str(val["totp"])
                    doc_candidates: list[dict[str, Any]] = []
                    if isinstance(details.get("documentAttributes"), dict):
                        doc_candidates.append(details["documentAttributes"])
                    for sec in details.get("sections") or []:
                        for f in sec.get("fields") or []:
                            val = f.get("value") or {}
                            if isinstance(val, dict) and val.get("totp") and not totp_raw:
                                totp_raw = str(val["totp"])
                            doc = val.get("documentAttributes") if isinstance(val, dict) else None
                            if isinstance(doc, dict):
                                doc_candidates.append(doc)
                    has_totp = bool(totp_raw)
                    if has_totp:
                        counts["with_totp"] += 1

                    item_attachments: list[dict[str, Any]] = []
                    for doc in doc_candidates:
                        if doc.get("fileName"):
                            doc_id = (doc.get("documentId") or "").strip()
                            file_name = doc["fileName"]
                            exact_member = f"files/{doc_id}__{file_name}" if doc_id else ""
                            zip_member: str | None = None
                            ambiguous = False
                            if exact_member and exact_member in names:
                                zip_member = exact_member
                            elif doc_id:
                                id_matches = sorted(
                                    n for n in names if n.startswith(f"files/{doc_id}__")
                                )
                                if len(id_matches) == 1:
                                    zip_member = id_matches[0]
                                elif len(id_matches) > 1:
                                    ambiguous = True
                            exists = zip_member is not None and zip_member in names
                            blob = zf.read(zip_member) if exists and zip_member is not None else None
                            sha256 = hashlib.sha256(blob).hexdigest() if blob is not None else None
                            att = {
                                "documentId": doc_id or None,
                                "fileName": file_name,
                                "zipMember": zip_member,
                                "existsInZip": exists,
                                "ambiguous": ambiguous,
                                "sha256": sha256,
                                "byteSize": doc.get("decryptedSize"),
                            }
                            item_attachments.append(att)
                            attachment_files.append({"itemTitle": overview.get("title"), **att})
                            if attachments_out and blob is not None:
                                base_name = Path(file_name).name
                                if base_name in ("", ".", ".."):
                                    raise ValueError(f"Unsafe attachment filename in archive: {file_name!r}")
                                attachments_out.mkdir(parents=True, exist_ok=True)
                                os.chmod(attachments_out, 0o700)
                                target = attachments_out / base_name
                                if target.exists():
                                    prefix = str(doc_id or item.get("uuid") or "dup")[:8]
                                    target = attachments_out / f"{prefix}_{base_name}"
                                fd = os.open(target, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
                                with os.fdopen(fd, "wb") as fh:
                                    fh.write(blob)

                    if item_attachments:
                        counts["with_attachments"] += 1

                    pw = next((f.get("value") for f in (details.get("loginFields") or []) if f.get("designation") == "password"), None)
                    uname = next((f.get("value") for f in (details.get("loginFields") or []) if f.get("designation") == "username"), None)
                    raw_urls = [u.get("url") for u in (overview.get("urls") or []) if u.get("url")]
                    origins: list[str] = []
                    hosts: list[str] = []
                    for u in raw_urls:
                        origin, host, _ = normalize_origin(u)
                        if origin and origin not in origins:
                            origins.append(origin)
                        if host and host not in hosts:
                            hosts.append(host)
                    summary_items.append(
                        {
                            "uuid": item.get("uuid"),
                            "vault": vault_name,
                            "title": overview.get("title") or "",
                            "category": item.get("categoryUuid"),
                            "state": state,
                            "archived": is_archived,
                            "urls": raw_urls,
                            "origins": origins,
                            "hosts": hosts,
                            "username_hash": _short_hash(normalize_username(uname)),
                            "has_totp": has_totp,
                            "totp_hash": _short_hash(totp_raw),
                            "password_hash": _short_hash(pw),
                            "attachments": item_attachments,
                        }
                    )

    return {
        "counts": counts,
        "attachments": attachment_files,
        "items": summary_items,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Inspect a 1Password .1pux archive safely (redacted output).")
    parser.add_argument("--1pux", dest="onepux", required=True, help="Path to .1pux export file")
    parser.add_argument("--out", default="onepux_report.json", help="Redacted summary JSON path")
    parser.add_argument("--extract-attachments-dir", help="Optional directory to extract attached files")
    args = parser.parse_args(argv)

    att_dir = Path(args.extract_attachments_dir) if args.extract_attachments_dir else None
    report = extract_1pux_summary(Path(args.onepux), attachments_out=att_dir)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(out_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
        f.write("\n")
    print(json.dumps(report["counts"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
