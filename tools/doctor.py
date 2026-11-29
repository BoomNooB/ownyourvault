#!/usr/bin/python3
"""Preflight dependency checker for ownyourvault workstation and host environments."""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from typing import Any

CHECKS: tuple[tuple[str, str, str, str], ...] = (
    ("python3", "workstation", "Core Python tools and migration pipeline", "apt install python3 / brew install python"),
    ("openssl", "workstation", "AES-256-PBKDF2 backup encryption & verification", "apt install openssl / brew install openssl"),
    ("sqlite3", "workstation", "Hot consistent SQLite backups & restore integrity checks", "apt install sqlite3 / brew install sqlite"),
    ("tar", "workstation", "Archive packaging for encrypted backups", "apt install tar"),
    ("curl", "workstation", "Healthchecks, API verification, and notifications", "apt install curl"),
    ("bw", "migration", "Bitwarden CLI for vault_audit / vault_apply / onepux_attach", "npm i -g @bitwarden/cli / brew install bitwarden-cli"),
    ("rclone", "target-host", "Off-site encrypted backup upload on server (rclone_cloud)", "curl https://rclone.org/install.sh | sudo bash"),
    ("docker", "target-host", "Target server container engine (not required on laptop)", "On Ubuntu/Debian host: curl -fsSL https://get.docker.com | sh"),
)


def inspect_environment() -> dict[str, Any]:
    """Check presence of workstation/host executables cleanly."""
    results: list[dict[str, Any]] = []
    for cmd, role, purpose, install_hint in CHECKS:
        path = shutil.which(cmd)
        results.append(
            {
                "command": cmd,
                "role": role,
                "installed": path is not None,
                "path": path,
                "purpose": purpose,
                "install_hint": install_hint,
            }
        )
    core_ok = all(r["installed"] for r in results if r["role"] == "workstation")
    return {"core_ok": core_ok, "tools": results}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check required CLI tools for ownyourvault.")
    parser.add_argument("--json", action="store_true", help="Print JSON output")
    args = parser.parse_args(argv)

    report = inspect_environment()
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for item in report["tools"]:
            mark = "OK" if item["installed"] else "MISSING"
            loc = item["path"] or item["install_hint"]
            print(f"[{mark:7}] {item['command']:8} ({item['role']:11}) -> {loc}")
    return 0 if report["core_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
