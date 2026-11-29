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

from tools.bw_session import encode_bw_payload, hash12, normalize_origin, require_bw_session, run_bw  # noqa: E402


def _sharing_scope(item: dict[str, Any]) -> tuple[str | None, tuple[str, ...]]:
    return item.get("organizationId") or None, tuple(sorted(item.get("collectionIds") or ()))


def _pk_core(pk: dict[str, Any]) -> str:
    core = {k: v for k, v in pk.items() if k != "creationDate"}
    return json.dumps(core, sort_keys=True, ensure_ascii=False)


def _pk_fingerprint(creds: list[dict[str, Any]]) -> str:
    canonical = json.dumps(
        sorted(creds, key=lambda c: str(c.get("credentialId") or "")),
        sort_keys=True,
        ensure_ascii=False,
    )
    return hash12(canonical) or ""


def verify_written_items(updated_items: list[dict[str, Any]], live_items: list[dict[str, Any]]) -> None:
    """Verify passkeys, TOTP hash, password/username hashes, and URIs on live items before trashing losers."""
    live_by_id = {x["id"]: x for x in live_items if not x.get("deletedDate")}
    for expected in updated_items:
        iid = expected["id"]
        live = live_by_id.get(iid)
        if not live:
            raise RuntimeError(f"Post-write check failed: item {iid} missing from server; losers NOT trashed")
        exp_login = expected.get("login") or {}
        live_login = live.get("login") or {}

        exp_creds = exp_login.get("fido2Credentials") or []
        live_creds = live_login.get("fido2Credentials") or []
        exp_pks = {p.get("credentialId") for p in exp_creds if p.get("credentialId")}
        live_pks = {p.get("credentialId") for p in live_creds if p.get("credentialId")}
        missing_pks = exp_pks - live_pks
        if missing_pks or _pk_fingerprint(exp_creds) != _pk_fingerprint(live_creds):
            raise RuntimeError(
                f"Post-write check failed on item {iid}: passkey payload mismatch "
                f"(missing_ids={sorted(missing_pks)}); losers NOT trashed"
            )
        if hash12(exp_login.get("totp")) != hash12(live_login.get("totp")):
            raise RuntimeError(f"Post-write check failed on item {iid}: TOTP hash mismatch on server; losers NOT trashed")
        if hash12(exp_login.get("password")) != hash12(live_login.get("password")):
            raise RuntimeError(
                f"Post-write check failed on item {iid}: password hash mismatch on server; losers NOT trashed"
            )
        if hash12(exp_login.get("username")) != hash12(live_login.get("username")):
            raise RuntimeError(
                f"Post-write check failed on item {iid}: username hash mismatch on server; losers NOT trashed"
            )
        exp_uris = [u.get("uri") for u in (exp_login.get("uris") or []) if u.get("uri")]
        live_uris = [u.get("uri") for u in (live_login.get("uris") or []) if u.get("uri")]
        if exp_uris != live_uris:
            raise RuntimeError(f"Post-write check failed on item {iid}: URI list mismatch on server; losers NOT trashed")


def _collect_secret_invariants(items: list[dict[str, Any]]) -> tuple[set[str], int, set[str]]:
    pk_ids: set[str] = set()
    unnamed_pk_count = 0
    totp_hashes: set[str] = set()
    for x in items:
        login = x.get("login") or {}
        for pk in login.get("fido2Credentials") or []:
            cid = pk.get("credentialId")
            if cid:
                pk_ids.add(str(cid))
            else:
                unnamed_pk_count += 1
        th = hash12(login.get("totp"))
        if th:
            totp_hashes.add(th)
    return pk_ids, unnamed_pk_count, totp_hashes


def apply_plan_to_items(
    raw_items: list[dict[str, Any]],
    existing_folders: list[dict[str, Any]],
    plan: dict[str, Any],
) -> tuple[list[str], list[dict[str, Any]], list[str], dict[str, Any]]:
    """Compute exact folder creations, item mutations, and soft-delete IDs while verifying invariants."""
    active = {x["id"]: copy.deepcopy(x) for x in raw_items if not x.get("deletedDate")}
    folder_ids = {f["name"]: f["id"] for f in existing_folders if f.get("id") and f.get("name")}

    before_pk_ids, before_null_pks, before_totp_hashes = _collect_secret_invariants(list(active.values()))

    folders_to_create: list[str] = []
    updated_items: list[dict[str, Any]] = []
    trashed_ids = [t["id"] for t in plan.get("trashes", []) if t["id"] in active]
    trash_set = set(trashed_ids)

    simulated = {k: copy.deepcopy(v) for k, v in active.items() if k not in trash_set}

    for edit in plan.get("edits", []):
        iid = edit["id"]
        merge_sources = edit.get("mergeFrom") or []
        if iid not in simulated:
            if merge_sources:
                raise ValueError(f"Merge winner {iid} missing or trashed; refusing to delete losers {merge_sources}")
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
            seen_pk_map = {p.get("credentialId"): p for p in merged_pks if p.get("credentialId")}

            existing_match: dict[str, Any] = {}
            for u in login.get("uris") or []:
                raw_uri = u.get("uri")
                if not raw_uri:
                    continue
                if u.get("match") is not None:
                    existing_match[raw_uri] = u.get("match")
                    origin, _, _ = normalize_origin(raw_uri)
                    if origin and origin not in existing_match:
                        existing_match[origin] = u.get("match")

            for src_id in merge_sources:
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
                    raw_uri = u.get("uri")
                    if raw_uri and u.get("match") is not None:
                        existing_match.setdefault(raw_uri, u.get("match"))
                        origin, _, _ = normalize_origin(raw_uri)
                        if origin:
                            existing_match.setdefault(origin, u.get("match"))
                for pk in loser_login.get("fido2Credentials") or []:
                    cid = pk.get("credentialId")
                    if cid and cid in seen_pk_map:
                        if _pk_core(seen_pk_map[cid]) != _pk_core(pk):
                            raise ValueError(
                                f"Conflicting passkey payload for credentialId {cid!r} between winner {iid} and loser {src_id}"
                            )
                        continue
                    merged_pks.append(copy.deepcopy(pk))
                    if cid:
                        seen_pk_map[cid] = pk
                loser_totp = loser_login.get("totp")
                if loser_totp:
                    if not login.get("totp"):
                        login["totp"] = loser_totp
                    elif hash12(login.get("totp")) != hash12(loser_totp):
                        raise ValueError(
                            f"Conflicting distinct TOTP seeds between winner {iid} and loser {src_id}; resolve manually"
                        )
                if not item.get("notes") and loser.get("notes"):
                    item["notes"] = loser["notes"]
                elif loser.get("notes") and loser["notes"] != item.get("notes"):
                    item["notes"] = f"{item['notes']}\n\n[Merged note from {loser.get('name') or src_id}]\n{loser['notes']}"

            if merged_pks:
                login["fido2Credentials"] = merged_pks
            if edit.get("uris") is not None:
                login["uris"] = [{"match": existing_match.get(u), "uri": u} for u in edit["uris"]]

        updated_items.append(item)

    after_pk_ids, after_null_pks, after_totp_hashes = _collect_secret_invariants(list(simulated.values()))
    if after_pk_ids != before_pk_ids or after_null_pks < before_null_pks:
        raise ValueError(
            f"Passkey conservation failed: missing_ids={sorted(before_pk_ids - after_pk_ids)}, "
            f"unnamed_before={before_null_pks}, unnamed_after={after_null_pks}"
        )
    if not before_totp_hashes.issubset(after_totp_hashes):
        raise ValueError(f"TOTP conservation failed: missing hashes={sorted(before_totp_hashes - after_totp_hashes)}")

    dup_titles = {
        k: v
        for k, v in Counter((x.get("name") or "").strip().lower() for x in simulated.values()).items()
        if k and v > 1
    }
    if dup_titles:
        raise ValueError(f"Duplicate titles remain after applying plan: {dup_titles}")

    after_pk_total = sum(len((x.get("login") or {}).get("fido2Credentials") or []) for x in simulated.values())
    stats = {
        "before_active": len(active),
        "after_active": len(simulated),
        "folders_to_create": len(folders_to_create),
        "edits": len(updated_items),
        "trashes": len(trashed_ids),
        "passkeys": after_pk_total,
        "unique_passkey_ids": len(after_pk_ids),
        "totp_items": sum(1 for x in simulated.values() if (x.get("login") or {}).get("totp")),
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
