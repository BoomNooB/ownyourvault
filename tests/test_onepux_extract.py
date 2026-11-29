"""Tests for synthetic 1Password .1pux archive inspection and attachment extraction."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
import zipfile

from tools.onepux_extract import extract_1pux_summary


class OnePuxExtractTests(unittest.TestCase):
    def test_extracts_metadata_archived_and_attachments_without_leaking_secrets(self) -> None:
        export_data = {
            "accounts": [
                {
                    "vaults": [
                        {
                            "attrs": {"name": "Personal"},
                            "items": [
                                {
                                    "uuid": "item-1",
                                    "state": "active",
                                    "categoryUuid": "001",
                                    "overview": {
                                        "title": "Server SSH Key",
                                        "urls": [{"url": "https://ssh.example.test"}],
                                    },
                                    "details": {
                                        "loginFields": [
                                            {"designation": "password", "value": "SecretPass123!"}
                                        ],
                                        "sections": [
                                            {
                                                "fields": [
                                                    {
                                                        "value": {
                                                            "totp": "otpauth://totp/Test?secret=VERYSECRET"
                                                        }
                                                    },
                                                    {
                                                        "value": {
                                                            "documentAttributes": {
                                                                "documentId": "doc42",
                                                                "fileName": "recovery-key.txt",
                                                                "decryptedSize": 19,
                                                            }
                                                        }
                                                    },
                                                ]
                                            }
                                        ],
                                    },
                                },
                                {
                                    "uuid": "item-2",
                                    "state": "archived",
                                    "categoryUuid": "001",
                                    "overview": {"title": "Old Archived Login", "urls": []},
                                    "details": {"loginFields": [], "sections": []},
                                },
                            ],
                        }
                    ]
                }
            ]
        }

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            onepux_path = root / "sample.1pux"
            att_out = root / "extracted"
            with zipfile.ZipFile(onepux_path, "w") as zf:
                zf.writestr("export.data", json.dumps(export_data))
                zf.writestr("files/doc42__recovery-key.txt", b"SSH_KEY_PLACEHOLDER")

            report = extract_1pux_summary(onepux_path, attachments_out=att_out)
            serialized = json.dumps(report)
            self.assertNotIn("SecretPass123!", serialized)
            self.assertNotIn("VERYSECRET", serialized)
            self.assertEqual(report["counts"]["total"], 2)
            self.assertEqual(report["counts"]["archived"], 1)
            self.assertEqual(report["counts"]["with_totp"], 1)
            self.assertEqual(report["counts"]["with_attachments"], 1)
            self.assertEqual((att_out / "recovery-key.txt").read_bytes(), b"SSH_KEY_PLACEHOLDER")

    def test_does_not_guess_wrong_file_by_suffix_when_document_id_missing(self) -> None:
        export_data = {
            "accounts": [
                {
                    "vaults": [
                        {
                            "attrs": {"name": "Personal"},
                            "items": [
                                {
                                    "uuid": "item-b",
                                    "state": "active",
                                    "categoryUuid": "006",
                                    "overview": {"title": "Doc Two", "urls": []},
                                    "details": {
                                        "documentAttributes": {
                                            "documentId": "doc999",
                                            "fileName": "recovery-key.txt",
                                            "decryptedSize": 10,
                                        }
                                    },
                                }
                            ],
                        }
                    ]
                }
            ]
        }
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "dup.1pux"
            with zipfile.ZipFile(p, "w") as zf:
                zf.writestr("export.data", json.dumps(export_data))
                zf.writestr("files/doc42__recovery-key.txt", b"WRONG_ITEM_FILE")
            rep = extract_1pux_summary(p)
            att = rep["items"][0]["attachments"][0]
            self.assertFalse(att["existsInZip"])
            self.assertIsNone(att["zipMember"])


if __name__ == "__main__":
    unittest.main()
