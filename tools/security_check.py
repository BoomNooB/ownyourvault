#!/usr/bin/python3
"""Post-install and pre-retire security verification for Vaultwarden endpoint and local workspace."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import ssl
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

FORBIDDEN_WORKSPACE_PATTERNS = (
    ".bw_session*",
    "*.1pux",
    "*.csv",
    ".env",
    ".env.*",
    "bw-appdata*",
    "*_report.json",
    "*_plan.json",
)


def check_local_hygiene(workspace: Path) -> list[str]:
    """Return paths matching leftover sensitive exports, sessions, or raw env files."""
    findings: list[str] = []
    for pattern in FORBIDDEN_WORKSPACE_PATTERNS:
        for p in sorted(workspace.glob(pattern)):
            if p.name != ".env.example":
                findings.append(str(p.relative_to(workspace)))
    return findings


def _fetch_status_and_body(
    url: str,
    *,
    method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: int = 8,
) -> tuple[int, str]:
    req_headers = {"User-Agent": "ownyourvault-security-check/1.0", **(headers or {})}
    req = Request(url, data=body, method=method, headers=req_headers)
    ctx = ssl.create_default_context()
    try:
        with urlopen(req, timeout=timeout, context=ctx) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")


def evaluate_endpoint_responses(
    *,
    alive_status: int,
    config_json: dict[str, Any] | None,
    admin_status: int,
    register_status: int | None = None,
    register_body: str = "",
) -> list[dict[str, Any]]:
    """Evaluate endpoint responses cleanly without coupling to live sockets."""
    checks: list[dict[str, Any]] = []
    checks.append({"check": "alive_endpoint", "ok": alive_status == 200, "detail": f"status={alive_status}"})

    # Public /api/config exposes signups flags on Vaultwarden/Bitwarden
    signups_flag = None
    if isinstance(config_json, dict):
        env = config_json.get("environment") or {}
        if "signupsAllowed" in config_json:
            signups_flag = bool(config_json["signupsAllowed"])
        elif "signups" in env:
            signups_flag = bool(env["signups"])
    body_low = (register_body or "").lower()
    if signups_flag is False:
        reg_ok = True
    elif signups_flag is True:
        reg_ok = False
    else:
        reg_ok = (register_status in (401, 403, 404, 405)) or ("not allowed" in body_low or "registration" in body_low)
    checks.append(
        {
            "check": "signups_disabled",
            "ok": reg_ok,
            "detail": f"signups_flag={signups_flag} register_status={register_status}",
        }
    )

    admin_ok = admin_status in (401, 403, 404)
    checks.append({"check": "admin_locked_or_disabled", "ok": admin_ok, "detail": f"status={admin_status}"})
    return checks


def run_security_check(url: str | None, workspace: Path) -> dict[str, Any]:
    """Run local hygiene + optional live HTTPS endpoint security checks."""
    hygiene = check_local_hygiene(workspace)
    checks: list[dict[str, Any]] = [
        {
            "check": "local_workspace_hygiene",
            "ok": len(hygiene) == 0,
            "detail": "clean" if not hygiene else f"leftover_sensitive_files={hygiene}",
        }
    ]

    if url:
        base = url.rstrip("/")
        if not base.startswith("https://"):
            checks.append({"check": "https_scheme", "ok": False, "detail": f"Expected https://, got {base}"})
        else:
            checks.append({"check": "https_scheme", "ok": True, "detail": base})
        try:
            alive_code, _ = _fetch_status_and_body(f"{base}/alive")
            cfg_code, cfg_body = _fetch_status_and_body(f"{base}/api/config")
            cfg_json = json.loads(cfg_body) if cfg_code == 200 else None
            admin_code, _ = _fetch_status_and_body(f"{base}/admin")
            reg_code, reg_body = _fetch_status_and_body(
                f"{base}/identity/accounts/register/send-verification-email",
                method="POST",
                body=b"{}",
                headers={"Content-Type": "application/json"},
            )
            checks.extend(
                evaluate_endpoint_responses(
                    alive_status=alive_code,
                    config_json=cfg_json,
                    admin_status=admin_code,
                    register_status=reg_code,
                    register_body=reg_body,
                )
            )
        except (URLError, ssl.SSLError, OSError, json.JSONDecodeError) as exc:
            checks.append({"check": "endpoint_reachability", "ok": False, "detail": str(exc)})

    return {"passed": all(c["ok"] for c in checks), "checks": checks}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify Vaultwarden endpoint and local repo hygiene.")
    parser.add_argument("--url", help="Vaultwarden base HTTPS URL (e.g. https://vault.example.com)")
    parser.add_argument("--workspace", default=".", help="Local directory to scan for leftover sensitive files")
    args = parser.parse_args(argv)

    result = run_security_check(args.url, Path(args.workspace).resolve())
    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
