#!/usr/bin/python3
"""Verify conservative single-target parity (identity, password, TOTP, attachment SHA-256) before deleting a .1pux export."""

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


def _titles_compatible(src_title: str, t_title: str, *, same_host: bool) -> bool:
    """Require exact normalized title match, or vault_plan's '<title> (...)' suffix only when host also matches."""
    if src_title == t_title:
        return True
    if same_host and t_title.startswith(f"{src_title} ("):
        return True
    return False


def _identity_candidates(src: dict[str, Any], target_items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Conservatively match target items checking host, title, and username contradictions (fail closed)."""
    src_hosts = {h.lower() for h in (src.get("hosts") or ()) if h}
    src_origins = {o.lower() for o in (src.get("origins") or ()) if o}
    src_title = (src.get("title") or "").strip().lower()
    src_uname = src.get("username_hash")

    matches: list[dict[str, Any]] = []
    for t in target_items:
        t_hosts = {h.lower() for h in (t.get("hosts") or ()) if h}
        t_origins = {o.lower() for o in (t.get("origins") or ()) if o}
        t_title = (t.get("name") or "").strip().lower()
        t_uname = t.get("username_hash")

        # Username contradiction: if source knows username, target MUST match the exact username_hash.
        if src_uname and t_uname != src_uname:
            continue

        # Host/origin contradiction: if source knows hosts, target MUST share host (and origin when both have origins).
        same_host = False
        if src_hosts:
            if not t_hosts or not (src_hosts & t_hosts):
                continue
            if src_origins and t_origins and not (src_origins & t_origins):
                continue
            same_host = True
        elif t_hosts and not src_title:
            continue

        # Title contradiction: if both titles exist, they must match conservatively (never substring match).
        if src_title and t_title:
            if not _titles_compatible(src_title, t_title, same_host=same_host):
                continue
        elif not same_host:
            # Neither exact title nor confirmed host match exists
            continue

        matches.append(t)

    return matches


def _verify_single_target(
    src: dict[str, Any],
    target: dict[str, Any],
    *,
    live_hashes: dict[tuple[str, str], str],
    password_mismatches: list[dict[str, Any]],
    missing_totp: list[dict[str, Any]],
    missing_attachments: list[dict[str, Any]],
    unverified_attachments: list[dict[str, Any]],
    attachment_content_mismatches: list[dict[str, Any]],
) -> None:
    """Evaluate password, TOTP, and all attachments strictly on the single resolved target item."""
    title = (src.get("title") or "").strip()
    target_id = str(target.get("id"))

    src_pw = src.get("password_hash")
    if src_pw and target.get("password_hash") != src_pw:
        password_mismatches.append({"uuid": src.get("uuid"), "title": title, "targetId": target_id})
        return

    if src.get("has_totp"):
        exp_totp = src.get("totp_hash")
        totp_ok = (target.get("totp_hash") == exp_totp) if exp_totp else bool(target.get("has_totp"))
        if not totp_ok:
            missing_totp.append({"uuid": src.get("uuid"), "title": title, "targetId": target_id})

    target_att_names = set(target.get("attachment_names") or ())
    for att in src.get("attachments") or []:
        fname = att.get("fileName")
        if not fname:
            continue
        if fname not in target_att_names:
            missing_attachments.append({"uuid": src.get("uuid"), "title": title, "targetId": target_id, "fileName": fname})
            continue
        exp_sha = att.get("sha256")
        key = (target_id, fname)
        if key in live_hashes:
            if not exp_sha or live_hashes[key] != exp_sha:
                attachment_content_mismatches.append(
                    {"uuid": src.get("uuid"), "title": title, "targetId": target_id, "fileName": fname}
                )
        else:
            unverified_attachments.append(
                {"uuid": src.get("uuid"), "title": title, "targetId": target_id, "fileName": fname}
            )


def check_onepux_parity(
    onepux_report: dict[str, Any],
    audit_report: dict[str, Any],
    *,
    allow_archived_omitted: bool = False,
    allow_unverified_attachments: bool = False,
    live_attachment_hashes: dict[tuple[str, str], str] | None = None,
) -> dict[str, Any]:
    """Compare .1pux items against target items failing closed on ambiguity and evaluating one target per item."""
    target_items = audit_report.get("items", [])
    live_hashes = live_attachment_hashes or {}

    missing_items: list[dict[str, Any]] = []
    ambiguous_matches: list[dict[str, Any]] = []
    password_mismatches: list[dict[str, Any]] = []
    missing_totp: list[dict[str, Any]] = []
    missing_attachments: list[dict[str, Any]] = []
    unverified_attachments: list[dict[str, Any]] = []
    attachment_content_mismatches: list[dict[str, Any]] = []
    archived_omitted: list[dict[str, Any]] = []

    for src in onepux_report.get("items", []):
        title = (src.get("title") or "").strip()
        id_candidates = _identity_candidates(src, target_items)

        if not id_candidates:
            if src.get("archived"):
                archived_omitted.append({"uuid": src.get("uuid"), "title": title})
            else:
                missing_items.append({"uuid": src.get("uuid"), "title": title, "has_totp": src.get("has_totp")})
            continue

        if len(id_candidates) > 1:
            ambiguous_matches.append(
                {
                    "uuid": src.get("uuid"),
                    "title": title,
                    "archived": bool(src.get("archived")),
                    "candidateIds": [str(c.get("id")) for c in id_candidates],
                }
            )
            continue

        # Single confirmed target: verify password, TOTP, and attachments even if archived (when migrated)!
        _verify_single_target(
            src,
            id_candidates[0],
            live_hashes=live_hashes,
            password_mismatches=password_mismatches,
            missing_totp=missing_totp,
            missing_attachments=missing_attachments,
            unverified_attachments=unverified_attachments,
            attachment_content_mismatches=attachment_content_mismatches,
        )

    attachments_ok = not missing_attachments and not attachment_content_mismatches and (
        allow_unverified_attachments or not unverified_attachments
    )
    passed = (
        not missing_items
        and not ambiguous_matches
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
            "ambiguous_matches": len(ambiguous_matches),
            "password_mismatches": len(password_mismatches),
            "missing_totp": len(missing_totp),
            "missing_attachments": len(missing_attachments),
            "unverified_attachments": len(unverified_attachments),
            "attachment_content_mismatches": len(attachment_content_mismatches),
            "archived_omitted": len(archived_omitted),
        },
        "missing_active_items": missing_items,
        "ambiguous_matches": ambiguous_matches,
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
        if not (src.get("attachments") or []):
            continue
        cands = _identity_candidates(src, target_items)
        if len(cands) != 1:
            continue
        target = cands[0]
        for att in src.get("attachments") or []:
            fname = att.get("fileName")
            if not fname:
                continue
            for meta in target.get("attachment_meta") or []:
                if meta.get("fileName") == fname and meta.get("id"):
                    needed.add((str(target["id"]), str(meta["id"]), fname))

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
