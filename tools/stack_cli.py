#!/usr/bin/python3
"""CLI for listing infrastructure/migration adapters and rendering deployment bundles."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from adapters.registry import VALID_CATEGORIES, discover_adapters, render_bundle  # noqa: E402


def cmd_list(as_json: bool) -> int:
    discovered = discover_adapters()
    if as_json:
        payload = {
            cat: {
                aid: {
                    "name": spec.name,
                    "summary": spec.summary,
                    "supports": list(spec.supports),
                    "required_vars": list(spec.required_vars),
                }
                for aid, spec in items.items()
            }
            for cat, items in discovered.items()
        }
        print(json.dumps(payload, indent=2))
        return 0

    for cat in VALID_CATEGORIES:
        print(f"[{cat}]")
        for aid, spec in discovered[cat].items():
            print(f"  - {aid}: {spec.name} — {spec.summary}")
    return 0


def cmd_render(args: argparse.Namespace) -> int:
    cfg: dict = {}
    if args.stack:
        cfg = json.loads(Path(args.stack).read_text(encoding="utf-8"))

    compute = args.compute or cfg.get("compute") or "proxmox"
    ingress = args.ingress or cfg.get("ingress") or "cloudflare_tunnel"
    backup = args.backup or cfg.get("backup") or ["rclone_cloud"]
    notify = args.notify or cfg.get("notify") or "none"
    sources = args.source or cfg.get("sources") or []
    domain = args.domain or cfg.get("domain")
    if not domain:
        raise SystemExit("--domain (or 'domain' in --stack) is required")

    extra_vars = dict(cfg.get("vars", {}))
    for item in args.var or []:
        if "=" not in item:
            raise SystemExit(f"Invalid --var {item!r}, expected KEY=VALUE")
        k, v = item.split("=", 1)
        extra_vars[k] = v

    manifest = render_bundle(
        compute=compute,
        ingress=ingress,
        backup=backup,
        notify=notify,
        domain=domain,
        out_dir=Path(args.out),
        sources=sources,
        extra_vars=extra_vars,
    )
    print(json.dumps(manifest, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Inspect and render ownyourvault adapter stacks.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_list = sub.add_parser("list", help="List available adapters by category")
    p_list.add_argument("--json", action="store_true", help="Emit machine-readable JSON")

    p_render = sub.add_parser("render", help="Render a deployment bundle from selected adapters")
    p_render.add_argument("--stack", help="Optional stack.json file")
    p_render.add_argument("--compute", help="Compute adapter id")
    p_render.add_argument("--ingress", help="Ingress adapter id")
    p_render.add_argument("--backup", action="append", help="Backup adapter id (repeatable)")
    p_render.add_argument("--notify", help="Notification adapter id")
    p_render.add_argument("--source", action="append", help="Migration source adapter id (repeatable)")
    p_render.add_argument("--domain", help="Target Vaultwarden HTTPS hostname")
    p_render.add_argument("--var", action="append", help="Override template variable (KEY=VALUE)")
    p_render.add_argument("--out", default="./out/stack", help="Output bundle directory")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "list":
        return cmd_list(args.json)
    if args.command == "render":
        return cmd_render(args)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
