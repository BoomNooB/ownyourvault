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

    def _encrypt_stage(self, base: Path, stage: Path, passphrase: str) -> Path:
        base.mkdir(parents=True, exist_ok=True)
        tar_path = base / "plain.tar.gz"
        archive_path = base / "custom.tar.gz.enc"
        subprocess.run(["tar", "-C", str(stage), "-czf", str(tar_path), "."], check=True)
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
            env=dict(os.environ, TEST_BACKUP_PASS=passphrase),
            check=True,
        )
        return archive_path

    def _make_stage(self, stage: Path) -> None:
        (stage / "attachments" / "c1").mkdir(parents=True)
        (stage / "rsa_key.pem").write_text("DUMMY_PEM", encoding="utf-8")
        (stage / "attachments" / "c1" / "att1").write_bytes(b"hello")
        conn = sqlite3.connect(str(stage / "db.sqlite3"))
        conn.execute("CREATE TABLE users (uuid TEXT PRIMARY KEY)")
        conn.execute("CREATE TABLE ciphers (uuid TEXT PRIMARY KEY)")
        conn.execute("CREATE TABLE attachments (id TEXT PRIMARY KEY, cipher_uuid TEXT)")
        conn.execute("INSERT INTO users VALUES ('u1')")
        conn.execute("INSERT INTO ciphers VALUES ('c1')")
        conn.execute("INSERT INTO attachments VALUES ('att1', 'c1')")
        conn.commit()
        conn.close()

    def test_manifest_rejects_partial_subset_duplicates_and_unsafe_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1) Partial manifest covering only rsa_key.pem (leaving db.sqlite3 & attachment uncovered) MUST fail
            s1 = root / "s1"
            self._make_stage(s1)
            rsa_hash = hashlib.sha256((s1 / "rsa_key.pem").read_bytes()).hexdigest()
            (s1 / "manifest.sha256").write_text(f"{rsa_hash}  rsa_key.pem\n", encoding="utf-8")
            a1 = self._encrypt_stage(root / "o1", s1, "pass123")
            with self.assertRaisesRegex(ValueError, "uncovered payload"):
                verify_backup_archive(a1, "pass123")
            self.assertTrue(verify_backup_archive(a1, "pass123", allow_legacy=True)["ok"])

            # 2) Duplicate manifest entry MUST fail
            s2 = root / "s2"
            self._make_stage(s2)
            lines = [
                f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(s2).as_posix()}"
                for p in sorted(s2.rglob("*"))
                if p.is_file()
            ]
            lines.append(lines[0])
            (s2 / "manifest.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")
            a2 = self._encrypt_stage(root / "o2", s2, "pass123")
            with self.assertRaisesRegex(ValueError, "Duplicate manifest entry"):
                verify_backup_archive(a2, "pass123")

            # 3) Traversal path ('../') MUST fail
            s3 = root / "s3"
            self._make_stage(s3)
            (s3 / "manifest.sha256").write_text(f"{rsa_hash}  ../rsa_key.pem\n", encoding="utf-8")
            a3 = self._encrypt_stage(root / "o3", s3, "pass123")
            with self.assertRaisesRegex(ValueError, "Unsafe manifest path traversal"):
                verify_backup_archive(a3, "pass123")

            # 4) Nested same-basename 'manifest.sha256' and leading/trailing filename whitespace MUST be covered cleanly
            s4 = root / "s4"
            self._make_stage(s4)
            nested_manifest_rel = "attachments/c1/manifest.sha256"
            spaced_rel = "attachments/c1/ spaced file "
            (s4 / nested_manifest_rel).write_bytes(b"nested")
            (s4 / spaced_rel).write_bytes(b"ws")
            conn4 = sqlite3.connect(str(s4 / "db.sqlite3"))
            conn4.execute("INSERT INTO attachments VALUES ('manifest.sha256', 'c1')")
            conn4.execute("INSERT INTO attachments VALUES (' spaced file ', 'c1')")
            conn4.commit()
            conn4.close()

            # Omitting nested 'attachments/c1/manifest.sha256' while covering the rest MUST fail as uncovered payload
            partial_lines = [
                f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(s4).as_posix()}"
                for p in sorted(s4.rglob("*"))
                if p.is_file() and p.relative_to(s4).as_posix() != nested_manifest_rel
            ]
            (s4 / "manifest.sha256").write_text("\n".join(partial_lines) + "\n", encoding="utf-8")
            a4_missing_nested = self._encrypt_stage(root / "o4a", s4, "pass123")
            with self.assertRaisesRegex(ValueError, "uncovered payload"):
                verify_backup_archive(a4_missing_nested, "pass123")

            # Single-space separator must be rejected rather than misparsing spaced filenames
            bad_sep_lines = [line.replace("  ", " ", 1) for line in partial_lines]
            bad_sep_lines.append(
                f"{hashlib.sha256((s4 / nested_manifest_rel).read_bytes()).hexdigest()} {nested_manifest_rel}"
            )
            (s4 / "manifest.sha256").write_text("\n".join(bad_sep_lines) + "\n", encoding="utf-8")
            a4_bad_sep = self._encrypt_stage(root / "o4b", s4, "pass123")
            with self.assertRaisesRegex(ValueError, "Malformed manifest.sha256 line"):
                verify_backup_archive(a4_bad_sep, "pass123")

            # Full root manifest covering nested 'manifest.sha256' and verbatim whitespace filename succeeds
            full_lines = [
                f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(s4).as_posix()}"
                for p in sorted(s4.rglob("*"))
                if p.is_file() and p.relative_to(s4).as_posix() != "manifest.sha256"
            ]
            (s4 / "manifest.sha256").write_text("\n".join(full_lines) + "\n", encoding="utf-8")
            a4_ok = self._encrypt_stage(root / "o4c", s4, "pass123")
            res4 = verify_backup_archive(a4_ok, "pass123")
            self.assertTrue(res4["ok"])
            self.assertEqual(res4["manifest_files_verified"], 5)
            self.assertEqual(res4["counts"]["attachments"], 3)


if __name__ == "__main__":
    unittest.main()
