"""Tests for encrypted backup verification (OpenSSL AES-256-PBKDF2 + SQLite integrity)."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest

from tools.backup_verify import verify_backup_archive


class BackupVerifyTests(unittest.TestCase):
    def _build_encrypted_archive(
        self,
        base: Path,
        passphrase: str,
        *,
        include_rsa: bool = True,
        include_manifest: bool = True,
        include_attachments_table: bool = True,
        attachment_file: bool = True,
        db_attachment_row: bool = False,
    ) -> Path:
        stage = base / "stage"
        (stage / "attachments" / "c1").mkdir(parents=True)
        if include_rsa:
            (stage / "rsa_key.pem").write_text("DUMMY_PEM", encoding="utf-8")
        if attachment_file:
            (stage / "attachments" / "c1" / "att1").write_bytes(b"hello")

        db_path = stage / "db.sqlite3"
        conn = sqlite3.connect(str(db_path))
        conn.execute("CREATE TABLE users (uuid TEXT PRIMARY KEY)")
        conn.execute("CREATE TABLE ciphers (uuid TEXT PRIMARY KEY)")
        conn.execute("CREATE TABLE folders (uuid TEXT PRIMARY KEY)")
        if include_attachments_table:
            conn.execute("CREATE TABLE attachments (id TEXT PRIMARY KEY, cipher_uuid TEXT)")
        conn.execute("INSERT INTO users VALUES ('u1')")
        conn.execute("INSERT INTO ciphers VALUES ('c1'), ('c2')")
        conn.execute("INSERT INTO folders VALUES ('f1')")
        if include_attachments_table and db_attachment_row:
            conn.execute("INSERT INTO attachments VALUES ('att1', 'c1')")
        conn.commit()
        conn.close()

        if include_manifest:
            lines = []
            for p in sorted(stage.rglob("*")):
                if p.is_file():
                    lines.append(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(stage).as_posix()}")
            (stage / "manifest.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")

        archive_path = base / "vaultwarden-test.tar.gz.enc"
        tar_path = base / "plain.tar.gz"
        subprocess.run(["tar", "-C", str(stage), "-czf", str(tar_path), "."], check=True)
        env = dict(os.environ, TEST_BACKUP_PASS=passphrase)
        subprocess.run(
            [
                "openssl",
                "enc",
                "-aes-256-cbc",
                "-salt",
                "-pbkdf2",
                "-iter",
                "600000",
                "-pass",
                "env:TEST_BACKUP_PASS",
                "-in",
                str(tar_path),
                "-out",
                str(archive_path),
            ],
            env=env,
            check=True,
        )
        return archive_path

    def test_valid_and_wrong_passphrase(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            archive = self._build_encrypted_archive(
                Path(tmp), "correct-horse-battery-staple", db_attachment_row=True
            )
            result = verify_backup_archive(archive, "correct-horse-battery-staple")
            self.assertTrue(result["ok"])
            self.assertEqual(result["sqlite_integrity"], "ok")
            self.assertGreaterEqual(result["manifest_files_verified"], 3)
            self.assertTrue(result["has_rsa_key"])
            self.assertEqual(result["attachment_files"], 1)
            self.assertEqual(result["counts"]["ciphers"], 2)
            self.assertEqual(result["counts"]["attachments"], 1)

            with self.assertRaises(subprocess.CalledProcessError):
                verify_backup_archive(archive, "wrong-passphrase")

    def test_missing_rsa_key_manifest_or_db_attachment_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            no_rsa = self._build_encrypted_archive(Path(tmp) / "a", "pass123", include_rsa=False)
            with self.assertRaisesRegex(ValueError, "rsa_key.pem"):
                verify_backup_archive(no_rsa, "pass123")

            no_manifest = self._build_encrypted_archive(Path(tmp) / "m", "pass123", include_manifest=False)
            with self.assertRaisesRegex(ValueError, "manifest.sha256"):
                verify_backup_archive(no_manifest, "pass123")
            self.assertTrue(verify_backup_archive(no_manifest, "pass123", allow_legacy=True)["ok"])

            no_att_table = self._build_encrypted_archive(
                Path(tmp) / "t", "pass123", include_attachments_table=False
            )
            with self.assertRaisesRegex(ValueError, "attachments"):
                verify_backup_archive(no_att_table, "pass123")

            missing_att = self._build_encrypted_archive(
                Path(tmp) / "b", "pass123", attachment_file=False, db_attachment_row=True
            )
            with self.assertRaisesRegex(ValueError, "missing attachment"):
                verify_backup_archive(missing_att, "pass123")


if __name__ == "__main__":
    unittest.main()
