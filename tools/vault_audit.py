#!/usr/bin/python3
"""Audit a Vaultwarden account (via isolated bw CLI or raw JSON fixture) and write redacted metadata."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import json
import os
from pathlib import Path
import sys
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.bw_session import item_fingerprint, require_bw_session, run_bw  # noqa: E402


def build_audit_report(raw_items: list[dict[str, Any]], folders: dict[str, str]) -> dict[str, Any]:
    """Build a secret-free redacted report including duplicate candidates and URL/folder histograms."""
    active = [x for x in raw_items if not x.get("deletedDate")]
    rows = [item_fingerprint(x, folders) for x in active]

    by_title = Counter(r["name"].strip().lower() for r in rows if r["name"].strip())
    dup_titles = {k: v for k, v in sorted(by_title.items()) if v > 1}

    exact_buckets: dict[tuple[str, tuple[str, ...], str, str, str], list[str]] = defaultdict(list)
    for r in rows:
        if r["has_password"] and r["hosts"]:
            org_scope = r["organizationId"] or "personal"
            col_scope = tuple(sorted(r["collectionIds"]))
            for host in r["hosts"]:
                key = (org_scope, col_scope, host, r["username_hash"] or "NOUSER", r["password_hash"] or "NOPW")
                exact_buckets[key].append(r["id"])

    duplicate_groups = [
        {
            "scope": k[0],
            "collections": list(k[1]),
            "host": k[2],
            "username_hash": k[3],
            "password_hash": k[4],
            "itemIds": sorted(set(ids)),
        }
        for k, ids in sorted(exact_buckets.items())
        if len(set(ids)) > 1
    ]

    folders_hist = dict(sorted(Counter(r["folder"] for r in rows).items()))
    ugly_url_items = [r["id"] for r in rows if r["ugly_uris"]]
    unnamed_items = [r["id"] for r in rows if "unnamed" in r["name"].lower() or not r["name"].strip()]

    return {
        "counts": {
            "active_items": len(rows),
            "passkeys": sum(r["passkey_count"] for r in rows),
            "totp_items": sum(1 for r in rows if r["has_totp"]),
            "attachments": sum(r["attachment_count"] for r in rows),
            "duplicate_title_groups": len(dup_titles),
            "exact_duplicate_groups": len(duplicate_groups),
            "ugly_url_items": len(ugly_url_items),
            "unnamed_items": len(unnamed_items),
        },
        "folders": folders_hist,
        "duplicate_titles": dup_titles,
        "exact_duplicate_groups": duplicate_groups,
        "ugly_url_item_ids": ugly_url_items,
        "unnamed_item_ids": unnamed_items,
        "items": rows,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export redacted Vaultwarden audit report.")
    parser.add_argument("--out", default="audit_report.json", help="Output redacted JSON report")
    parser.add_argument("--input-json", help="Offline raw bw items+folders JSON fixture for dry verification")
    parser.add_argument("--allow-shared-session", action="store_true", help="Skip isolated BITWARDENCLI_APPDATA_DIR guard")
    args = parser.parse_args(argv)

    if args.input_json:
        fixture = json.loads(Path(args.input_json).read_text(encoding="utf-8"))
        raw_items = fixture.get("items", [])
        folders = {f["id"]: f["name"] for f in fixture.get("folders", []) if f.get("id")}
    else:
        session = require_bw_session(require_isolated_dir=not args.allow_shared_session)
        run_bw(["sync"], session=session)
        folders_raw = json.loads(run_bw(["list", "folders"], session=session) or "[]")
        folders = {f["id"]: f["name"] for f in folders_raw if f.get("id")}
        raw_items = json.loads(run_bw(["list", "items"], session=session) or "[]")

    report = build_audit_report(raw_items, folders)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(out_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
        f.write("\n")

    print(json.dumps(report["counts"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
