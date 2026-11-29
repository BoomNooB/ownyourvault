#!/usr/bin/python3
"""Plan and upload missing .1pux attachments strictly via SHA-256-bound itemId approvals."""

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
import zipfile

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.bw_session import require_bw_session, run_bw  # noqa: E402
from tools.onepux_extract import extract_1pux_summary  # noqa: E402


def plan_attachment_uploads(
    onepux_report: dict[str, Any],
    bw_items: list[dict[str, Any]],
) -> dict[str, Any]:
    """Match .1pux attachments strictly against non-shared personal items and bind each entry to its SHA-256."""
    active = [x for x in bw_items if not x.get("deletedDate")]
    by_title: dict[str, list[dict[str, Any]]] = {}
    for item in active:
        key = (item.get("name") or "").strip().lower()
        if key:
            by_title.setdefault(key, []).append(item)

    uploads: list[dict[str, Any]] = []
    already_present: list[dict[str, Any]] = []
    unmatched: list[dict[str, Any]] = []

    for src in onepux_report.get("items", []):
        atts = src.get("attachments") or []
        if not atts:
            continue
        title_key = (src.get("title") or "").strip().lower()
        all_candidates = by_title.get(title_key, [])
        personal_candidates = [c for c in all_candidates if not c.get("organizationId")]

        if len(all_candidates) != 1 or not personal_candidates:
            reason = (
                "org_item_requires_explicit_item_id"
                if all_candidates and not personal_candidates
                else ("no_unique_title_match" if not all_candidates else "multiple_title_matches")
            )
            for att in atts:
                unmatched.append(
                    {
                        "sourceTitle": src.get("title"),
                        "fileName": att["fileName"],
                        "documentId": att.get("documentId"),
                        "zipMember": att.get("zipMember"),
                        "sha256": att.get("sha256"),
                        "candidateItemIds": [c["id"] for c in all_candidates],
                        "reason": reason,
                    }
                )
            continue

        target = personal_candidates[0]
        existing_names = {a.get("fileName") for a in (target.get("attachments") or []) if a.get("fileName")}
        for att in atts:
            if not att.get("existsInZip") or not att.get("sha256"):
                unmatched.append(
                    {
                        "sourceTitle": src.get("title"),
                        "fileName": att["fileName"],
                        "documentId": att.get("documentId"),
                        "zipMember": att.get("zipMember"),
                        "sha256": att.get("sha256"),
                        "candidateItemIds": [target["id"]],
                        "reason": "missing_or_ambiguous_in_zip",
                    }
                )
                continue
            if att["fileName"] in existing_names:
                already_present.append(
                    {
                        "itemId": target["id"],
                        "itemName": target["name"],
                        "fileName": att["fileName"],
                        "sha256": att["sha256"],
                        "status": "name_present_sha_not_yet_verified",
                    }
                )
                continue
            uploads.append(
                {
                    "itemId": target["id"],
                    "itemName": target["name"],
                    "fileName": att["fileName"],
                    "zipMember": att["zipMember"],
                    "documentId": att.get("documentId"),
                    "sha256": att["sha256"],
                }
            )

    return {
        "counts": {
            "to_upload": len(uploads),
            "already_present": len(already_present),
            "needs_manual_review": len(unmatched),
        },
        "uploads": uploads,
        "already_present": already_present,
        "needs_manual_review": unmatched,
    }


def _safe_basename(name: str) -> str:
    clean = Path(name).name
    if clean in ("", ".", ".."):
        raise SystemExit(f"Unsafe attachment filename in plan: {name!r}")
    return clean


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build a SHA-256-bound attach_plan.json (dry-run) or upload approved entries (--apply --plan)."
    )
    parser.add_argument("--1pux", dest="onepux", required=True, help="Path to 1Password .1pux archive")
    parser.add_argument("--out", default="attach_plan.json", help="Output attachment plan JSON in dry-run mode")
    parser.add_argument("--plan", help="Approved attach_plan.json required for --apply")
    parser.add_argument("--apply", action="store_true", help="Upload entries from --plan (requires --plan)")
    parser.add_argument("--allow-shared-session", action="store_true", help="Skip isolated BITWARDENCLI_APPDATA_DIR guard")
    args = parser.parse_args(argv)

    session = require_bw_session(require_isolated_dir=not args.allow_shared_session)
    run_bw(["sync"], session=session)
    bw_items = json.loads(run_bw(["list", "items"], session=session) or "[]")

    if not args.apply:
        report = extract_1pux_summary(Path(args.onepux))
        plan = plan_attachment_uploads(report, bw_items)
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(out_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(plan, f, indent=2, ensure_ascii=False)
            f.write("\n")
        print(json.dumps({"mode": "DRY_RUN", "plan_file": str(out_path), **plan["counts"]}))
        return 0

    if not args.plan:
        raise SystemExit("--apply requires --plan attach_plan.json generated during dry-run review")

    approved_plan = json.loads(Path(args.plan).read_text(encoding="utf-8"))
    uploads = approved_plan.get("uploads") or []
    print(json.dumps({"mode": "APPLY", "planned_uploads": len(uploads)}))
    if not uploads:
        return 0

    active_by_id = {x["id"]: x for x in bw_items if not x.get("deletedDate")}
    staged_blobs: list[tuple[str, str, bytes]] = []
    skipped_already_verified = 0

    tmp_verify = Path(tempfile.mkdtemp(prefix="vw-att-chk-"))
    os.chmod(tmp_verify, 0o700)
    try:
        with zipfile.ZipFile(args.onepux, "r") as zf:
            names = set(zf.namelist())
            for idx, entry in enumerate(uploads):
                target = active_by_id.get(entry.get("itemId", ""))
                if not target:
                    raise SystemExit(f"Approved target itemId {entry.get('itemId')!r} not found or deleted")
                if target.get("organizationId") and entry.get("allowSharedItem") is not True:
                    raise SystemExit(
                        f"Refusing upload to shared Org item {target['id']} ({target.get('name')!r}) "
                        "unless allowSharedItem is JSON boolean true"
                    )
                safe_name = _safe_basename(entry.get("fileName") or "")
                member = entry.get("zipMember") or ""
                expected_sha = entry.get("sha256")
                if not expected_sha:
                    raise SystemExit(f"Missing required sha256 in plan entry for {safe_name!r}")
                if member not in names:
                    raise SystemExit(f"ZIP member missing in {args.onepux}: {member!r}")
                blob = zf.read(member)
                actual_sha = hashlib.sha256(blob).hexdigest()
                if actual_sha != expected_sha:
                    raise SystemExit(
                        f"SHA-256 mismatch for {member!r}: plan={expected_sha[:12]} archive={actual_sha[:12]}"
                    )

                existing_by_name = {
                    a.get("fileName"): a for a in (target.get("attachments") or []) if a.get("fileName")
                }
                if safe_name in existing_by_name:
                    att_id = existing_by_name[safe_name].get("id")
                    if not att_id:
                        raise SystemExit(
                            f"Attachment {safe_name!r} already exists on {target['id']} without id; inspect manually"
                        )
                    chk_path = tmp_verify / f"{idx}_{safe_name}"
                    run_bw(
                        ["get", "attachment", str(att_id), "--itemid", target["id"], "--output", str(chk_path)],
                        session=session,
                    )
                    live_sha = hashlib.sha256(chk_path.read_bytes()).hexdigest()
                    if live_sha != expected_sha:
                        raise SystemExit(
                            f"Attachment content conflict on item {target['id']} for {safe_name!r}: "
                            f"live={live_sha[:12]} plan={expected_sha[:12]}"
                        )
                    skipped_already_verified += 1
                    continue

                staged_blobs.append((target["id"], safe_name, blob))
    finally:
        shutil.rmtree(tmp_verify, ignore_errors=True)

    if not staged_blobs:
        print(f"UPLOADED_ATTACHMENTS count=0 skipped_already_verified={skipped_already_verified}")
        return 0

    tmp_dir = Path(tempfile.mkdtemp(prefix="vw-att-"))
    os.chmod(tmp_dir, 0o700)
    try:
        for idx, (item_id, safe_name, blob) in enumerate(staged_blobs):
            slot_dir = tmp_dir / str(idx)
            slot_dir.mkdir()
            os.chmod(slot_dir, 0o700)
            out_file = slot_dir / safe_name
            fd = os.open(out_file, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(blob)
            run_bw(["create", "attachment", "--file", str(out_file), "--itemid", item_id], session=session)
        run_bw(["sync"], session=session)
        print(f"UPLOADED_ATTACHMENTS count={len(staged_blobs)} skipped_already_verified={skipped_already_verified}")
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
