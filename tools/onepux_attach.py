#!/usr/bin/python3
"""Match attachments from a 1Password .1pux export to live Vaultwarden items and upload missing files."""

from __future__ import annotations

import argparse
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
    """Match .1pux attachment entries to active Vaultwarden items without uploading duplicates."""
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
        candidates = by_title.get(title_key, [])
        if len(candidates) != 1:
            for att in atts:
                unmatched.append(
                    {
                        "sourceTitle": src.get("title"),
                        "fileName": att["fileName"],
                        "reason": "no_unique_title_match" if not candidates else "multiple_title_matches",
                    }
                )
            continue

        target = candidates[0]
        existing_names = {a.get("fileName") for a in (target.get("attachments") or []) if a.get("fileName")}
        for att in atts:
            if not att.get("existsInZip"):
                unmatched.append({"sourceTitle": src.get("title"), "fileName": att["fileName"], "reason": "missing_in_zip"})
                continue
            if att["fileName"] in existing_names:
                already_present.append({"itemId": target["id"], "itemName": target["name"], "fileName": att["fileName"]})
                continue
            uploads.append(
                {
                    "itemId": target["id"],
                    "itemName": target["name"],
                    "fileName": att["fileName"],
                    "zipMember": att["zipMember"],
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Match and upload missing .1pux attachments into Vaultwarden.")
    parser.add_argument("--1pux", dest="onepux", required=True, help="Path to 1Password .1pux archive")
    parser.add_argument("--apply", action="store_true", help="Upload missing attachments (default: dry-run)")
    parser.add_argument("--allow-shared-session", action="store_true", help="Skip isolated BITWARDENCLI_APPDATA_DIR guard")
    args = parser.parse_args(argv)

    session = require_bw_session(require_isolated_dir=not args.allow_shared_session)
    run_bw(["sync"], session=session)
    bw_items = json.loads(run_bw(["list", "items"], session=session) or "[]")
    report = extract_1pux_summary(Path(args.onepux))
    plan = plan_attachment_uploads(report, bw_items)

    print(json.dumps({"mode": "APPLY" if args.apply else "DRY_RUN", **plan["counts"]}))
    if not args.apply or not plan["uploads"]:
        return 0

    tmp_dir = Path(tempfile.mkdtemp(prefix="vw-att-"))
    os.chmod(tmp_dir, 0o700)
    try:
        with zipfile.ZipFile(args.onepux, "r") as zf:
            for idx, entry in enumerate(plan["uploads"]):
                out_file = tmp_dir / f"{idx}_{Path(entry['fileName']).name}"
                out_file.write_bytes(zf.read(entry["zipMember"]))
                run_bw(
                    ["create", "attachment", "--file", str(out_file), "--itemid", entry["itemId"]],
                    session=session,
                )
        run_bw(["sync"], session=session)
        print(f"UPLOADED_ATTACHMENTS count={len(plan['uploads'])}")
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
