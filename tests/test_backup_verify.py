"""Tests for encrypted backup verification (OpenSSL AES-256-PBKDF2 + SQLite integrity)."""

from __future__ import annotations

import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest

from tools.backup_verify import verify_backup_archive


class BackupVerifyTests(unittest.TestCase):
    def _build_encrypted_archive(self, base: Path, passphrase: str) -> Path:
        stage = base / "stage"
        (stage / "attachments").mkdir(parents=True)
        (stage / "rsa_key.pem").write_text("DUMMY_PEM", encoding="utf-8")
        (stage / "attachments" / "sample.bin").write_bytes(b"hello")

        db_path = stage / "db.sqlite3"
        conn = sqlite3.connect(str(db_path))
        conn.execute("CREATE TABLE users (uuid TEXT PRIMARY KEY)")
        conn.execute("CREATE TABLE ciphers (uuid TEXT PRIMARY KEY)")
        conn.execute("CREATE TABLE folders (uuid TEXT PRIMARY KEY)")
        conn.execute("INSERT INTO users VALUES ('u1')")
        conn.execute("INSERT INTO ciphers VALUES ('c1'), ('c2')")
        conn.execute("INSERT INTO folders VALUES ('f1')")
        conn.commit()
        conn.close()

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
            archive = self._build_encrypted_archive(Path(tmp), "correct-horse-battery-staple")
            result = verify_backup_archive(archive, "correct-horse-battery-staple")
            self.assertTrue(result["ok"])
            self.assertEqual(result["sqlite_integrity"], "ok")
            self.assertTrue(result["has_rsa_key"])
            self.assertEqual(result["attachment_files"], 1)
            self.assertEqual(result["counts"]["ciphers"], 2)
            self.assertEqual(result["counts"]["users"], 1)

            with self.assertRaises(subprocess.CalledProcessError):
                verify_backup_archive(archive, "wrong-passphrase")


if __name__ == "__main__":
    unittest.main()
