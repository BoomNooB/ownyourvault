#!/usr/bin/python3
"""Generate a deterministic, non-destructive deduplication, cleanup, and folder plan from audit_report.json."""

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

from tools.bw_session import normalize_origin  # noqa: E402

DEFAULT_FOLDER_KEYWORDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Finance", ("bank", "kbiz", "scb", "ktc", "uob", "paypal", "wise", "stripe", "tax", "finance", "crypto")),
    ("Dev", ("github", "gitlab", "npm", "pypi", "docker", "aws", "cloudflare", "vercel", "posit", "dev")),
    ("Infra", ("proxmox", "mikrotik", "unifi", "synology", "tailscale", "router", "nas", "ipmi", "vault")),
    ("Gov", ("gov", ".go.th", "sso.go", "passport", "revenue", "lifelong", "university", "edu")),
    ("Shopping", ("amazon", "shopee", "lazada", "agoda", "airasia", "booking", "shop", "store", "ticket")),
    ("Social", ("discord", "instagram", "facebook", "reddit", "x.com", "twitter", "tiktok", "line", "whatsapp", "steam")),
)


def classify_folder(
    item: dict[str, Any],
    default_folder: str = "Tools",
    keyword_rules: tuple[tuple[str, tuple[str, ...]], ...] = DEFAULT_FOLDER_KEYWORDS,
) -> str:
    """Assign a space-free top-level folder based on item title, hosts, or existing folder."""
    existing = (item.get("folder") or "").strip()
    if existing and existing != "NoFolder" and " " not in existing and "_" not in existing:
        return existing
    haystack = " ".join([item.get("name", ""), *item.get("hosts", []), *item.get("uris", [])]).lower()
    for folder, keywords in keyword_rules:
        if any(kw in haystack for kw in keywords):
            return folder
    return default_folder


def _winner_key(item: dict[str, Any]) -> tuple[Any, ...]:
    name = (item.get("name") or "").strip()
    return (
        1 if item.get("passkey_count", 0) > 0 else 0,
        item.get("passkey_count", 0),
        1 if item.get("has_totp") else 0,
        item.get("attachment_count", 0),
        1 if item.get("has_notes") else 0,
        item.get("revisionDate") or "",
        -len(name) if name else -9999,
        item.get("id") or "",
    )


def _merge_components(exact_groups: list[dict[str, Any]]) -> list[list[str]]:
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        while parent.setdefault(x, x) != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: str, b: str) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    for g in exact_groups:
        ids = g.get("itemIds") or []
        if len(ids) >= 2:
            head = ids[0]
            for other in ids[1:]:
                union(head, other)

    buckets: dict[str, list[str]] = defaultdict(list)
    for node in sorted(parent):
        buckets[find(node)].append(node)
    return [sorted(v) for v in buckets.values() if len(v) > 1]


def build_migration_plan(
    audit: dict[str, Any],
    *,
    rules: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Produce a reviewable deduplication + URL/title cleanup + folder assignment plan."""
    rules = rules or {}
    default_folder = rules.get("default_folder", "Tools")
    extra_trash_ids = set(rules.get("trash_ids", ()))
    rename_overrides = dict(rules.get("renames", {}))
    folder_overrides = dict(rules.get("folders", {}))

    custom_kw = rules.get("folder_keywords")
    kw_rules: tuple[tuple[str, tuple[str, ...]], ...] = (
        tuple((k, tuple(v)) for k, v in custom_kw.items())
        if isinstance(custom_kw, dict)
        else DEFAULT_FOLDER_KEYWORDS
    )

    items_by_id = {item["id"]: item for item in audit.get("items", [])}
    merges: list[dict[str, Any]] = []
    trashed_ids: set[str] = set()

    for comp in _merge_components(audit.get("exact_duplicate_groups", [])):
        candidates = [items_by_id[iid] for iid in comp if iid in items_by_id and iid not in extra_trash_ids]
        if len(candidates) <= 1:
            continue
        candidates.sort(key=_winner_key, reverse=True)
        winner = candidates[0]
        losers = [x for x in candidates[1:]]
        loser_ids = [x["id"] for x in losers]
        trashed_ids.update(loser_ids)

        merged_uris: list[str] = []
        for entry in [winner, *losers]:
            for u in entry.get("uris", []):
                origin, _, is_ugly = normalize_origin(u)
                clean_u = origin if (is_ugly and origin) else u
                if clean_u and clean_u not in merged_uris:
                    merged_uris.append(clean_u)

        merges.append(
            {
                "winnerId": winner["id"],
                "winnerName": winner["name"],
                "loserIds": loser_ids,
                "mergedUris": merged_uris,
                "totalPasskeys": sum(x.get("passkey_count", 0) for x in [winner, *losers]),
                "hasTotp": any(x.get("has_totp") for x in [winner, *losers]),
            }
        )

    for tid in sorted(extra_trash_ids):
        if tid in items_by_id:
            trashed_ids.add(tid)

    merge_by_winner = {m["winnerId"]: m for m in merges}
    surviving = [items_by_id[iid] for iid in sorted(items_by_id) if iid not in trashed_ids]

    base_names: dict[str, str] = {}
    for item in surviving:
        iid = item["id"]
        base_names[iid] = rename_overrides.get(iid) or (item.get("name") or "").strip() or (item.get("hosts") or ["Unnamed Entry"])[0]

    base_counts = Counter(v.lower() for v in base_names.values())
    pair_counts = Counter((base_names[s["id"]].lower(), s.get("username_masked") or "") for s in surviving)
    pair_seen: Counter[tuple[str, str]] = Counter()
    used_lower: set[str] = set()
    proposed_names: dict[str, str] = {}

    for item in surviving:
        iid = item["id"]
        cname = base_names[iid]
        low = cname.lower()
        masked = item.get("username_masked") or ""
        if base_counts[low] == 1 and low not in used_lower:
            candidate = cname
        elif pair_counts[(low, masked)] == 1 and masked and f"{cname} ({masked})".lower() not in used_lower:
            candidate = f"{cname} ({masked})"
        else:
            pair_seen[(low, masked)] += 1
            idx = pair_seen[(low, masked)]
            label = f"{masked} #{idx}" if masked else f"#{idx}"
            candidate = f"{cname} ({label})"
            while candidate.lower() in used_lower:
                idx += 1
                label = f"{masked} #{idx}" if masked else f"#{idx}"
                candidate = f"{cname} ({label})"
        used_lower.add(candidate.lower())
        proposed_names[iid] = candidate

    edits: list[dict[str, Any]] = []
    for item in surviving:
        iid = item["id"]
        merge_info = merge_by_winner.get(iid)
        new_name = proposed_names[iid]
        if merge_info:
            new_uris = merge_info["mergedUris"]
        else:
            new_uris = []
            for u in item.get("uris", []):
                origin, _, is_ugly = normalize_origin(u)
                clean_u = origin if (is_ugly and origin) else u
                if clean_u and clean_u not in new_uris:
                    new_uris.append(clean_u)

        if item.get("organizationId"):
            target_folder = None
        else:
            target_folder = folder_overrides.get(iid) or classify_folder(
                item, default_folder=default_folder, keyword_rules=kw_rules
            )

        changed = (
            new_name != item.get("name")
            or new_uris != item.get("uris")
            or (target_folder is not None and target_folder != item.get("folder"))
            or bool(merge_info)
        )
        if changed:
            edits.append(
                {
                    "id": iid,
                    "fromName": item.get("name"),
                    "toName": new_name,
                    "fromFolder": item.get("folder"),
                    "toFolder": target_folder,
                    "uris": new_uris,
                    "mergeFrom": merge_info["loserIds"] if merge_info else [],
                }
            )

    trashes = [
        {
            "id": tid,
            "name": items_by_id[tid].get("name"),
            "username_masked": items_by_id[tid].get("username_masked"),
        }
        for tid in sorted(trashed_ids)
    ]

    folders_needed = sorted({e["toFolder"] for e in edits if e["toFolder"]})
    return {
        "summary": {
            "before_active": len(items_by_id),
            "after_active": len(surviving),
            "edits": len(edits),
            "merges": len(merges),
            "trashes": len(trashes),
            "passkeys_preserved": sum(item.get("passkey_count", 0) for item in items_by_id.values()),
            "folders_target": folders_needed,
        },
        "merges": merges,
        "edits": edits,
        "trashes": trashes,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build migration_plan.json from redacted audit_report.json.")
    parser.add_argument("--audit", default="audit_report.json", help="Input audit report path")
    parser.add_argument("--rules", help="Optional custom rules.json overrides")
    parser.add_argument("--out", default="migration_plan.json", help="Output migration plan path")
    args = parser.parse_args(argv)

    audit = json.loads(Path(args.audit).read_text(encoding="utf-8"))
    rules = json.loads(Path(args.rules).read_text(encoding="utf-8")) if args.rules else None
    plan = build_migration_plan(audit, rules=rules)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(out_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(plan, f, indent=2, ensure_ascii=False)
        f.write("\n")

    print(json.dumps(plan["summary"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
