#!/usr/bin/python3
"""Apply a migration_plan.json safely against Vaultwarden (dry-run by default)."""

from __future__ import annotations

import argparse
from collections import Counter
import copy
import json
from pathlib import Path
import sys
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.bw_session import encode_bw_payload, require_bw_session, run_bw  # noqa: E402


def _sharing_scope(item: dict[str, Any]) -> tuple[str | None, tuple[str, ...]]:
    return item.get("organizationId") or None, tuple(sorted(item.get("collectionIds") or ()))


def verify_written_items(updated_items: list[dict[str, Any]], live_items: list[dict[str, Any]]) -> None:
    """Confirm every edited winner retained passkeys and TOTP on the server before trashing losers."""
    live_by_id = {x["id"]: x for x in live_items if not x.get("deletedDate")}
    for expected in updated_items:
        iid = expected["id"]
        live = live_by_id.get(iid)
        if not live:
            raise RuntimeError(f"Post-write check failed: item {iid} missing from server; losers NOT trashed")
        exp_login = expected.get("login") or {}
        live_login = live.get("login") or {}
        exp_pks = {p.get("credentialId") for p in (exp_login.get("fido2Credentials") or []) if p.get("credentialId")}
        live_pks = {p.get("credentialId") for p in (live_login.get("fido2Credentials") or []) if p.get("credentialId")}
        missing_pks = exp_pks - live_pks
        if missing_pks:
            raise RuntimeError(
                f"Post-write check failed on item {iid}: missing passkeys {sorted(missing_pks)}; losers NOT trashed"
            )
        if exp_login.get("totp") and not live_login.get("totp"):
            raise RuntimeError(f"Post-write check failed on item {iid}: TOTP missing on server; losers NOT trashed")


def apply_plan_to_items(
    raw_items: list[dict[str, Any]],
    existing_folders: list[dict[str, Any]],
    plan: dict[str, Any],
) -> tuple[list[str], list[dict[str, Any]], list[str], dict[str, Any]]:
    """Compute exact folder creations, item mutations, and soft-delete IDs while verifying invariants."""
    active = {x["id"]: copy.deepcopy(x) for x in raw_items if not x.get("deletedDate")}
    folder_ids = {f["name"]: f["id"] for f in existing_folders if f.get("id") and f.get("name")}

    before_pk = sum(len((x.get("login") or {}).get("fido2Credentials") or []) for x in active.values())
    before_totp = sum(1 for x in active.values() if (x.get("login") or {}).get("totp"))

    folders_to_create: list[str] = []
    updated_items: list[dict[str, Any]] = []
    trashed_ids = [t["id"] for t in plan.get("trashes", []) if t["id"] in active]
    trash_set = set(trashed_ids)

    simulated = {k: copy.deepcopy(v) for k, v in active.items() if k not in trash_set}

    for edit in plan.get("edits", []):
        iid = edit["id"]
        if iid not in simulated:
            continue
        item = simulated[iid]
        item["name"] = edit["toName"]

        to_folder = edit.get("toFolder")
        if to_folder and not item.get("organizationId"):
            if to_folder not in folder_ids and to_folder not in folders_to_create:
                folders_to_create.append(to_folder)
            item["folderId"] = folder_ids.get(to_folder, f"NEW:{to_folder}")

        login = item.setdefault("login", {}) if item.get("type") == 1 or "login" in item else None
        if login is not None:
            merged_pks: list[dict[str, Any]] = list(login.get("fido2Credentials") or [])
            seen_pk_ids = {p.get("credentialId") for p in merged_pks if p.get("credentialId")}

            existing_match = {u.get("uri"): u.get("match") for u in (login.get("uris") or []) if u.get("uri")}

            for src_id in edit.get("mergeFrom") or []:
                loser = active.get(src_id)
                if not loser:
                    continue
                if _sharing_scope(loser) != _sharing_scope(item):
                    raise ValueError(
                        f"Refusing cross-sharing merge between {item['id']} {_sharing_scope(item)} "
                        f"and {src_id} {_sharing_scope(loser)}"
                    )
                if loser.get("attachments"):
                    raise ValueError(
                        f"Refusing to merge/trash item {src_id} ({loser.get('name')!r}) because it holds attachments; "
                        "run vault_apply before onepux_attach or transfer attachments first."
                    )
                loser_login = loser.get("login") or {}
                for u in loser_login.get("uris") or []:
                    if u.get("uri") and u["uri"] not in existing_match:
                        existing_match[u["uri"]] = u.get("match")
                for pk in loser_login.get("fido2Credentials") or []:
                    cid = pk.get("credentialId")
                    if cid not in seen_pk_ids:
                        merged_pks.append(copy.deepcopy(pk))
                        if cid:
                            seen_pk_ids.add(cid)
                if not login.get("totp") and loser_login.get("totp"):
                    login["totp"] = loser_login["totp"]
                if not item.get("notes") and loser.get("notes"):
                    item["notes"] = loser["notes"]
                elif loser.get("notes") and loser["notes"] != item.get("notes"):
                    item["notes"] = f"{item['notes']}\n\n[Merged note from {loser.get('name') or src_id}]\n{loser['notes']}"

            if merged_pks:
                login["fido2Credentials"] = merged_pks
            if edit.get("uris") is not None:
                login["uris"] = [{"match": existing_match.get(u), "uri": u} for u in edit["uris"]]

        updated_items.append(item)

    after_pk = sum(len((x.get("login") or {}).get("fido2Credentials") or []) for x in simulated.values())
    after_totp = sum(1 for x in simulated.values() if (x.get("login") or {}).get("totp"))
    if after_pk != before_pk:
        raise ValueError(f"Passkey conservation failed: before={before_pk}, after={after_pk}")
    if after_totp < before_totp:
        raise ValueError(f"TOTP conservation failed: before={before_totp}, after={after_totp}")

    dup_titles = {
        k: v
        for k, v in Counter((x.get("name") or "").strip().lower() for x in simulated.values()).items()
        if k and v > 1
    }
    if dup_titles:
        raise ValueError(f"Duplicate titles remain after applying plan: {dup_titles}")

    stats = {
        "before_active": len(active),
        "after_active": len(simulated),
        "folders_to_create": len(folders_to_create),
        "edits": len(updated_items),
        "trashes": len(trashed_ids),
        "passkeys": after_pk,
        "totp_items": after_totp,
    }
    return folders_to_create, updated_items, trashed_ids, stats


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify and apply migration_plan.json via Bitwarden CLI.")
    parser.add_argument("--plan", default="migration_plan.json", help="Input migration plan JSON")
    parser.add_argument("--apply", action="store_true", help="Execute edits and soft-deletes (default: dry-run)")
    parser.add_argument("--allow-shared-session", action="store_true", help="Skip isolated BITWARDENCLI_APPDATA_DIR guard")
    args = parser.parse_args(argv)

    plan = json.loads(Path(args.plan).read_text(encoding="utf-8"))
    session = require_bw_session(require_isolated_dir=not args.allow_shared_session)
    run_bw(["sync"], session=session)
    existing_folders = json.loads(run_bw(["list", "folders"], session=session) or "[]")
    raw_items = json.loads(run_bw(["list", "items"], session=session) or "[]")

    folders_to_create, updated_items, trashed_ids, stats = apply_plan_to_items(raw_items, existing_folders, plan)
    mode = "APPLY" if args.apply else "DRY_RUN"
    print(json.dumps({"mode": mode, **stats}))
    if not args.apply:
        return 0

    created_map: dict[str, str] = {}
    for fname in folders_to_create:
        created = json.loads(
            run_bw(["create", "folder"], session=session, stdin_text=encode_bw_payload({"name": fname}))
        )
        created_map[fname] = created["id"]

    for item in updated_items:
        fid = item.get("folderId") or ""
        if isinstance(fid, str) and fid.startswith("NEW:"):
            item["folderId"] = created_map[fid[4:]]
        run_bw(["edit", "item", item["id"]], session=session, stdin_text=encode_bw_payload(item))

    # Re-read live server state and verify passkeys/TOTP survived BEFORE trashing any duplicate.
    run_bw(["sync"], session=session)
    live_after_edits = json.loads(run_bw(["list", "items"], session=session) or "[]")
    verify_written_items(updated_items, live_after_edits)

    # Intentionally soft-delete (move to Trash without --permanent) so duplicates stay recoverable.
    for tid in trashed_ids:
        run_bw(["delete", "item", tid], session=session)

    run_bw(["sync"], session=session)
    print("VAULT_APPLY_COMPLETE")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
