#!/usr/bin/python3
"""Decrypt an encrypted Vaultwarden backup archive into a temp sandbox and verify completeness + SQLite integrity."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile
from typing import Any


def _verify_manifest(extract_dir: Path, *, allow_missing: bool = False) -> int:
    manifest = extract_dir / "manifest.sha256"
    if not manifest.is_file():
        if allow_missing:
            return 0
        raise ValueError("Decrypted backup is missing required manifest.sha256")
    checked = 0
    for line in manifest.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        expected_hash, rel_path = line.split(None, 1)
        target = extract_dir / rel_path.strip()
        if not target.is_file():
            raise ValueError(f"Backup manifest file missing: {rel_path}")
        actual_hash = hashlib.sha256(target.read_bytes()).hexdigest()
        if actual_hash != expected_hash:
            raise ValueError(f"SHA-256 checksum mismatch for {rel_path}")
        checked += 1
    if checked == 0 and not allow_missing:
        raise ValueError("manifest.sha256 is empty (0 files verified)")
    return checked


def verify_backup_archive(archive_path: Path, passphrase: str, *, allow_legacy: bool = False) -> dict[str, Any]:
    """Decrypt archive, require manifest checksums + rsa_key.pem + attachments schema parity, and check SQLite integrity."""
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

        manifest_checked = _verify_manifest(extract_dir, allow_missing=allow_legacy)

        db_path = extract_dir / "db.sqlite3"
        if not db_path.is_file():
            raise ValueError("Decrypted backup does not contain db.sqlite3")
        if not (extract_dir / "rsa_key.pem").is_file():
            raise ValueError("Decrypted backup does not contain rsa_key.pem")

        attachments_dir = extract_dir / "attachments"
        missing_attachments: list[str] = []

        conn = sqlite3.connect(str(db_path))
        try:
            integrity = conn.execute("PRAGMA integrity_check;").fetchone()[0]
            if integrity != "ok":
                raise ValueError(f"SQLite integrity check failed: {integrity}")
            tables = {
                row[0]
                for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            if not allow_legacy and not {"users", "ciphers", "attachments"}.issubset(tables):
                missing_tbls = sorted({"users", "ciphers", "attachments"} - tables)
                raise ValueError(f"DB missing expected Vaultwarden table(s): {missing_tbls}")

            counts: dict[str, int] = {}
            for tbl in ("users", "ciphers", "folders", "organizations", "attachments"):
                if tbl in tables:
                    counts[tbl] = int(conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])

            if "attachments" in tables:
                cols = {r[1] for r in conn.execute("PRAGMA table_info(attachments)").fetchall()}
                if not {"id", "cipher_uuid"}.issubset(cols):
                    raise ValueError(f"attachments table missing expected columns (id, cipher_uuid): got {sorted(cols)}")
                for att_id, cipher_uuid in conn.execute("SELECT id, cipher_uuid FROM attachments").fetchall():
                    expected_file = attachments_dir / str(cipher_uuid) / str(att_id)
                    if not expected_file.is_file():
                        missing_attachments.append(f"{cipher_uuid}/{att_id}")
        finally:
            conn.close()

        if missing_attachments:
            raise ValueError(f"DB references missing attachment file(s): {missing_attachments}")

        attachment_files = sum(1 for p in attachments_dir.rglob("*") if p.is_file()) if attachments_dir.is_dir() else 0

        return {
            "ok": True,
            "archive": archive_path.name,
            "sqlite_integrity": integrity,
            "manifest_files_verified": manifest_checked,
            "counts": counts,
            "has_rsa_key": True,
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
    parser.add_argument(
        "--allow-legacy",
        action="store_true",
        help="Allow verifying legacy archives without manifest.sha256 or full Vaultwarden table set",
    )
    args = parser.parse_args(argv)

    passphrase = os.environ.get(args.passphrase_env, "")
    if not passphrase:
        raise SystemExit(f"Environment variable {args.passphrase_env} is required")

    report = verify_backup_archive(Path(args.archive), passphrase, allow_legacy=args.allow_legacy)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
