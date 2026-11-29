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


def _prompt_choice(label: str, options: list[str], default: str, multi: bool = False) -> list[str]:
    print(f"\nSelect {label}:")
    for idx, opt in enumerate(options, 1):
        print(f"  {idx}) {opt}")
    hint = f"comma-separated numbers or ids [default: {default}]" if multi else f"number or id [default: {default}]"
    raw = input(f"> {hint}: ").strip()
    if not raw:
        return [x.strip() for x in default.split(",") if x.strip()]
    tokens = [t.strip() for t in raw.split(",") if t.strip()] if multi else [raw]
    resolved: list[str] = []
    for tok in tokens:
        if tok.isdigit():
            i = int(tok)
            if 1 <= i <= len(options):
                resolved.append(options[i - 1])
                continue
            raise SystemExit(f"Selection out of range: {tok}")
        if tok not in options:
            raise SystemExit(f"Unknown option {tok!r}; choose from {options}")
        resolved.append(tok)
    return resolved


def _prompt_optional_var(label: str, default: str) -> str:
    try:
        raw = input(f"{label} [{default}]: ").strip()
    except EOFError:
        return default
    return raw or default


def cmd_init(args: argparse.Namespace) -> int:
    discovered = discover_adapters()
    print("=== OwnYourVault Interactive Stack Builder ===")
    domain = input("Target Vaultwarden hostname (e.g. vault.example.com): ").strip()
    if not domain:
        raise SystemExit("Domain cannot be empty")

    compute = _prompt_choice("Compute host", sorted(discovered["compute"]), "proxmox")[0]
    ingress = _prompt_choice("Ingress / HTTPS", sorted(discovered["ingress"]), "cloudflare_tunnel")[0]
    backups = _prompt_choice("Backup targets", sorted(discovered["backup"]), "local_mount,rclone_cloud", multi=True)
    notify = _prompt_choice("Notifications", sorted(discovered["notify"]), "none")[0]
    sources = _prompt_choice("Migration sources", sorted(discovered["source"]), "onepassword", multi=True)

    extra_vars: dict[str, str] = {"TZ": _prompt_optional_var("Timezone (TZ)", "UTC")}
    if compute == "proxmox":
        extra_vars["VM_ID"] = _prompt_optional_var("Proxmox VM ID", "102")
    elif compute == "aws_ec2":
        extra_vars["AWS_REGION"] = _prompt_optional_var("AWS Region", "ap-southeast-1")
    if "local_mount" in backups:
        extra_vars["BACKUP_LOCAL_DIR"] = _prompt_optional_var("Local/USB backup path", "/var/backups/vaultwarden")
    if "rclone_cloud" in backups:
        extra_vars["RCLONE_REMOTE"] = _prompt_optional_var("rclone remote path", "gdrive:Vaultwarden-backups")
    if notify == "resend":
        extra_vars["NOTIFY_EMAIL"] = _prompt_optional_var("Alert email (NOTIFY_TO)", "admin@example.com")
    elif notify == "webhook":
        print("Note: WEBHOOK_URL is a secret and will NOT be saved in stack.json; set it in host .env on deploy.")

    cfg = {
        "domain": domain,
        "compute": compute,
        "ingress": ingress,
        "backup": backups,
        "notify": notify,
        "sources": sources,
        "vars": extra_vars,
    }
    stack_path = Path(args.stack_out)
    stack_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")

    manifest = render_bundle(
        compute=compute,
        ingress=ingress,
        backup=backups,
        notify=notify,
        domain=domain,
        out_dir=Path(args.out),
        sources=sources,
        extra_vars=extra_vars,
    )
    print(f"\nWrote {stack_path} and rendered bundle into {args.out}/")
    print("Next step: edit .env on your server from .env.example, then follow docs/MANUAL_GUIDE.md or PROMPT.md.")
    print(json.dumps({"files": manifest["files"], "post_checks": manifest["post_checks"]}, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Inspect and render ownyourvault adapter stacks.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_list = sub.add_parser("list", help="List available adapters by category")
    p_list.add_argument("--json", action="store_true", help="Emit machine-readable JSON")

    p_init = sub.add_parser("init", help="Interactive wizard to choose adapters and render a bundle")
    p_init.add_argument("--stack-out", default="stack.json", help="Where to save stack.json (default: stack.json)")
    p_init.add_argument("--out", default="./out/stack", help="Output bundle directory")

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
    if args.command == "init":
        return cmd_init(args)
    if args.command == "render":
        return cmd_render(args)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
