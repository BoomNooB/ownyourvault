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
    "vaultwarden.env",
    "bw-appdata*",
    "*_report.json",
    "*_plan.json",
    "audit_after.json",
    "audit_*_after.json",
)


DEPLOYMENT_ENV_FILES = {".env", "vaultwarden.env"}


def check_local_hygiene(workspace: Path, *, deploy_dirs: list[Path] | None = None) -> list[str]:
    """Recursively scan workspace (excluding .git) for leftover secrets, sessions, exports, or reports."""
    allowed_deploy_roots = {d.resolve() for d in (deploy_dirs or [])}
    findings: list[str] = []
    for pattern in FORBIDDEN_WORKSPACE_PATTERNS:
        for p in workspace.rglob(pattern):
            rel_parts = p.relative_to(workspace).parts
            if ".git" in rel_parts or "__pycache__" in rel_parts:
                continue
            if p.name.endswith(".example"):
                continue
            if p.name in DEPLOYMENT_ENV_FILES and p.parent.resolve() in allowed_deploy_roots:
                continue
            findings.append(p.relative_to(workspace).as_posix())
    return sorted(set(findings))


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
    admin_body: str = "",
    register_status: int | None = None,
    register_body: str = "",
) -> list[dict[str, Any]]:
    """Evaluate endpoint responses cleanly without coupling to live sockets."""
    checks: list[dict[str, Any]] = []
    checks.append({"check": "alive_endpoint", "ok": alive_status == 200, "detail": f"status={alive_status}"})

    # Vaultwarden exposes settings.disableUserRegistration (True = signups disabled) on /api/config.
    signups_disabled: bool | None = None
    if isinstance(config_json, dict):
        settings = config_json.get("settings") or {}
        env = config_json.get("environment") or {}
        if isinstance(settings.get("disableUserRegistration"), bool):
            signups_disabled = settings["disableUserRegistration"]
        elif isinstance(config_json.get("signupsAllowed"), bool):
            signups_disabled = not config_json["signupsAllowed"]
        elif isinstance(env.get("signups"), bool):
            signups_disabled = not env["signups"]

    body_low = (register_body or "").lower()
    explicit_disabled_body = (
        register_status in (400, 403)
        and ("registration not allowed" in body_low or "signups are not allowed" in body_low)
    )
    if signups_disabled is True or explicit_disabled_body:
        reg_ok = True
        status_label = "confirmed"
    elif signups_disabled is False:
        reg_ok = False
        status_label = "failed"
    else:
        reg_ok = False
        status_label = "unverified"
    checks.append(
        {
            "check": "signups_disabled",
            "ok": reg_ok,
            "status": status_label,
            "detail": f"disableUserRegistration={signups_disabled} register_status={register_status}",
        }
    )

    admin_disabled_page = admin_status == 200 and "admin panel is disabled" in (admin_body or "").lower()
    admin_ok = admin_status in (401, 403, 404) or admin_disabled_page
    checks.append(
        {
            "check": "admin_locked_or_disabled",
            "ok": admin_ok,
            "detail": f"status={admin_status} disabled_page={admin_disabled_page}",
        }
    )
    return checks


def run_security_check(
    url: str | None,
    workspace: Path,
    *,
    deploy_dirs: list[Path] | None = None,
) -> dict[str, Any]:
    """Run local hygiene + optional live HTTPS endpoint security checks."""
    hygiene = check_local_hygiene(workspace, deploy_dirs=deploy_dirs)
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
            admin_code, admin_body = _fetch_status_and_body(f"{base}/admin")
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
                    admin_body=admin_body,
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
    parser.add_argument(
        "--deploy-dir",
        action="append",
        help="Runtime deployment directory allowed to hold .env / vaultwarden.env (repeatable)",
    )
    args = parser.parse_args(argv)

    deploy_dirs = [Path(d) for d in (args.deploy_dir or [])]
    result = run_security_check(args.url, Path(args.workspace).resolve(), deploy_dirs=deploy_dirs)
    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
