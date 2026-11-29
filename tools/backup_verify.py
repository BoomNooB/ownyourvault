#!/usr/bin/python3
"""Decrypt an encrypted Vaultwarden backup archive into a temp sandbox and verify SQLite integrity."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile
from typing import Any


def verify_backup_archive(archive_path: Path, passphrase: str) -> dict[str, Any]:
    """Decrypt archive with OpenSSL AES-256-PBKDF2, validate SQLite integrity, and count core tables."""
    if not archive_path.is_file():
        raise FileNotFoundError(f"Backup archive not found: {archive_path}")
    if not passphrase:
        raise ValueError("Backup passphrase must not be empty")

    tmp_dir = Path(tempfile.mkdtemp(prefix="vw-verify-"))
    os.chmod(tmp_dir, 0o700)
    try:
        tar_path = tmp_dir / "decrypted.tar.gz"
        env = dict(os.environ, VW_BACKUP_VERIFY_PASS=passphrase)
        subprocess.run(
            [
                "openssl",
                "enc",
                "-d",
                "-aes-256-cbc",
                "-pbkdf2",
                "-iter",
                "600000",
                "-pass",
                "env:VW_BACKUP_VERIFY_PASS",
                "-in",
                str(archive_path),
                "-out",
                str(tar_path),
            ],
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )

        extract_dir = tmp_dir / "extracted"
        extract_dir.mkdir()
        subprocess.run(
            ["tar", "-xzf", str(tar_path), "-C", str(extract_dir)],
            check=True,
            capture_output=True,
            text=True,
        )

        db_path = extract_dir / "db.sqlite3"
        if not db_path.is_file():
            raise ValueError("Decrypted backup does not contain db.sqlite3")

        conn = sqlite3.connect(str(db_path))
        try:
            integrity = conn.execute("PRAGMA integrity_check;").fetchone()[0]
            if integrity != "ok":
                raise ValueError(f"SQLite integrity check failed: {integrity}")
            tables = {
                row[0]
                for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            counts: dict[str, int] = {}
            for tbl in ("users", "ciphers", "folders", "organizations"):
                if tbl in tables:
                    counts[tbl] = int(conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])
        finally:
            conn.close()

        attachments_dir = extract_dir / "attachments"
        attachment_files = sum(1 for p in attachments_dir.rglob("*") if p.is_file()) if attachments_dir.is_dir() else 0

        return {
            "ok": True,
            "archive": archive_path.name,
            "sqlite_integrity": integrity,
            "counts": counts,
            "has_rsa_key": (extract_dir / "rsa_key.pem").is_file(),
            "attachment_files": attachment_files,
        }
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Decrypt and verify an encrypted Vaultwarden backup archive.")
    parser.add_argument("--archive", required=True, help="Path to vaultwarden-*.tar.gz.enc")
    parser.add_argument(
        "--passphrase-env",
        default="BACKUP_PASSPHRASE",
        help="Environment variable holding decryption passphrase (default: BACKUP_PASSPHRASE)",
    )
    args = parser.parse_args(argv)

    passphrase = os.environ.get(args.passphrase_env, "")
    if not passphrase:
        raise SystemExit(f"Environment variable {args.passphrase_env} is required")

    report = verify_backup_archive(Path(args.archive), passphrase)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
