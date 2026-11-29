#!/usr/bin/python3
"""Verify item-level parity (identity, password, TOTP, attachment digests) before deleting a .1pux export."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.bw_session import require_bw_session, run_bw  # noqa: E402


def _identity_candidates(src: dict[str, Any], target_items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Find target items matching source item identity (shared host or matching title), never by password alone."""
    src_hosts = set(src.get("hosts") or ())
    src_title = (src.get("title") or "").strip().lower()
    src_uname = src.get("username_hash")

    matches: list[dict[str, Any]] = []
    for t in target_items:
        t_hosts = set(t.get("hosts") or ())
        t_title = (t.get("name") or "").strip().lower()
        host_match = bool(src_hosts and t_hosts and (src_hosts & t_hosts))
        title_match = bool(src_title and t_title and (src_title == t_title or src_title in t_title))
        if not (host_match or title_match):
            continue
        if src_uname and t.get("username_hash") and t["username_hash"] != src_uname:
            continue
        matches.append(t)

    if len(matches) > 1 and src_title:
        exact_titled = [m for m in matches if (m.get("name") or "").strip().lower() == src_title]
        if exact_titled:
            return exact_titled
        titled = [m for m in matches if src_title in (m.get("name") or "").strip().lower()]
        if titled:
            return titled
    return matches


def check_onepux_parity(
    onepux_report: dict[str, Any],
    audit_report: dict[str, Any],
    *,
    allow_archived_omitted: bool = False,
    allow_unverified_attachments: bool = False,
    live_attachment_hashes: dict[tuple[str, str], str] | None = None,
) -> dict[str, Any]:
    """Compare .1pux items against target items using identity + credential + attachment verification."""
    target_items = audit_report.get("items", [])
    live_hashes = live_attachment_hashes or {}

    missing_items: list[dict[str, Any]] = []
    password_mismatches: list[dict[str, Any]] = []
    missing_totp: list[dict[str, Any]] = []
    missing_attachments: list[dict[str, Any]] = []
    unverified_attachments: list[dict[str, Any]] = []
    attachment_content_mismatches: list[dict[str, Any]] = []
    archived_omitted: list[dict[str, Any]] = []

    for src in onepux_report.get("items", []):
        title = (src.get("title") or "").strip()
        id_candidates = _identity_candidates(src, target_items)

        if src.get("archived"):
            if not id_candidates:
                archived_omitted.append({"uuid": src.get("uuid"), "title": title})
            continue

        if not id_candidates:
            missing_items.append({"uuid": src.get("uuid"), "title": title, "has_totp": src.get("has_totp")})
            continue

        src_pw = src.get("password_hash")
        if src_pw:
            matched_creds = [c for c in id_candidates if c.get("password_hash") == src_pw]
            if not matched_creds:
                password_mismatches.append(
                    {"uuid": src.get("uuid"), "title": title, "candidateIds": [c.get("id") for c in id_candidates]}
                )
                continue
        else:
            matched_creds = id_candidates

        if src.get("has_totp"):
            exp_totp = src.get("totp_hash")
            totp_ok = any((c.get("totp_hash") == exp_totp if exp_totp else c.get("has_totp")) for c in matched_creds)
            if not totp_ok:
                missing_totp.append({"uuid": src.get("uuid"), "title": title})

        for att in src.get("attachments") or []:
            fname = att.get("fileName")
            if not fname:
                continue
            holders = [c for c in matched_creds if fname in (c.get("attachment_names") or [])]
            if not holders:
                missing_attachments.append({"uuid": src.get("uuid"), "title": title, "fileName": fname})
                continue
            exp_sha = att.get("sha256")
            verified = False
            conflict = False
            for h in holders:
                key = (str(h.get("id")), fname)
                if key in live_hashes:
                    if exp_sha and live_hashes[key] == exp_sha:
                        verified = True
                    else:
                        conflict = True
            if conflict and not verified:
                attachment_content_mismatches.append({"uuid": src.get("uuid"), "title": title, "fileName": fname})
            elif not verified:
                unverified_attachments.append({"uuid": src.get("uuid"), "title": title, "fileName": fname})

    attachments_ok = not missing_attachments and not attachment_content_mismatches and (
        allow_unverified_attachments or not unverified_attachments
    )
    passed = (
        not missing_items
        and not password_mismatches
        and not missing_totp
        and attachments_ok
        and (allow_archived_omitted or not archived_omitted)
    )
    return {
        "ok": passed,
        "counts": {
            "source_total": len(onepux_report.get("items", [])),
            "missing_active_items": len(missing_items),
            "password_mismatches": len(password_mismatches),
            "missing_totp": len(missing_totp),
            "missing_attachments": len(missing_attachments),
            "unverified_attachments": len(unverified_attachments),
            "attachment_content_mismatches": len(attachment_content_mismatches),
            "archived_omitted": len(archived_omitted),
        },
        "missing_active_items": missing_items,
        "password_mismatches": password_mismatches,
        "missing_totp": missing_totp,
        "missing_attachments": missing_attachments,
        "unverified_attachments": unverified_attachments,
        "attachment_content_mismatches": attachment_content_mismatches,
        "archived_omitted": archived_omitted,
    }


def _collect_live_attachment_hashes(
    audit_report: dict[str, Any],
    onepux_report: dict[str, Any],
    *,
    allow_shared_session: bool,
) -> dict[tuple[str, str], str]:
    needed: set[tuple[str, str, str]] = set()
    target_items = audit_report.get("items", [])
    for src in onepux_report.get("items", []):
        if src.get("archived") or not (src.get("attachments") or []):
            continue
        cands = _identity_candidates(src, target_items)
        for att in src.get("attachments") or []:
            fname = att.get("fileName")
            if not fname:
                continue
            for c in cands:
                for meta in c.get("attachment_meta") or []:
                    if meta.get("fileName") == fname and meta.get("id"):
                        needed.add((str(c["id"]), str(meta["id"]), fname))

    hashes: dict[tuple[str, str], str] = {}
    if not needed:
        return hashes

    session = require_bw_session(require_isolated_dir=not allow_shared_session)
    tmp_dir = Path(tempfile.mkdtemp(prefix="vw-par-"))
    os.chmod(tmp_dir, 0o700)
    try:
        for idx, (item_id, att_id, fname) in enumerate(sorted(needed)):
            out_path = tmp_dir / f"{idx}_{Path(fname).name}"
            run_bw(
                ["get", "attachment", att_id, "--itemid", item_id, "--output", str(out_path)],
                session=session,
            )
            hashes[(item_id, fname)] = hashlib.sha256(out_path.read_bytes()).hexdigest()
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
    return hashes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify item-level migration parity before deleting .1pux export.")
    parser.add_argument("--onepux-report", required=True, help="Redacted JSON generated by onepux_extract.py")
    parser.add_argument("--audit", required=True, help="Post-cleanup redacted JSON generated by vault_audit.py")
    parser.add_argument(
        "--verify-live-attachments",
        action="store_true",
        help="Download target attachments via bw CLI (requires BW_SESSION) and compare exact SHA-256 digests",
    )
    parser.add_argument(
        "--accept-unverified-attachments",
        action="store_true",
        help="Allow attachment name match without live SHA-256 check after human verification",
    )
    parser.add_argument(
        "--allow-archived-omitted",
        action="store_true",
        help="Allow archived 1Password items omitted from active Vaultwarden after human review",
    )
    parser.add_argument("--allow-shared-session", action="store_true", help="Skip isolated BITWARDENCLI_APPDATA_DIR guard")
    args = parser.parse_args(argv)

    onepux_rep = json.loads(Path(args.onepux_report).read_text(encoding="utf-8"))
    audit_rep = json.loads(Path(args.audit).read_text(encoding="utf-8"))
    live_hashes = (
        _collect_live_attachment_hashes(
            audit_rep, onepux_rep, allow_shared_session=args.allow_shared_session
        )
        if args.verify_live_attachments
        else {}
    )
    result = check_onepux_parity(
        onepux_rep,
        audit_rep,
        allow_archived_omitted=args.allow_archived_omitted,
        allow_unverified_attachments=args.accept_unverified_attachments,
        live_attachment_hashes=live_hashes,
    )
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
