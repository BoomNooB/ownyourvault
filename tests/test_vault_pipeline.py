"""End-to-end deterministic tests for vault audit -> plan -> apply invariants."""

from __future__ import annotations

import json
import unittest

from tools.vault_audit import build_audit_report
from tools.vault_plan import build_migration_plan
from tools.vault_apply import apply_plan_to_items


def _sample_vault() -> tuple[list[dict], list[dict]]:
    folders = [{"id": "fld-existing", "name": "Dev"}]
    items = [
        # Duplicate 1: GitHub entry without passkey (longer ugly OAuth URL) vs newer entry WITH passkey + TOTP
        {
            "id": "gh-old",
            "type": 1,
            "name": "GitHub Login",
            "folderId": None,
            "revisionDate": "2026-10-01T00:00:00Z",
            "login": {
                "username": "alice@example.com",
                "password": "SuperSecretPassword!1",
                "totp": None,
                "uris": [{"uri": "https://github.com/login/oauth/authorize?client_id=abc123&state=xyz"}],
            },
        },
        {
            "id": "gh-pk",
            "type": 1,
            "name": "GitHub",
            "folderId": "fld-existing",
            "revisionDate": "2026-11-01T00:00:00Z",
            "login": {
                "username": "alice@example.com",
                "password": "SuperSecretPassword!1",
                "totp": "otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXP",
                "fido2Credentials": [{"credentialId": "cred-1", "rpId": "github.com"}],
                "uris": [{"uri": "https://github.com/"}],
            },
        },
        # Duplicate 2: Bank login across Google + Apple, loser holds TOTP -> TOTP must transfer to winner!
        {
            "id": "bank-1",
            "type": 1,
            "name": "MyBank",
            "folderId": None,
            "revisionDate": "2026-11-05T00:00:00Z",
            "login": {
                "username": "alice",
                "password": "BankSecret#2",
                "totp": None,
                "uris": [{"uri": "https://online.ktc-example.test/forgotpassword?step=2"}],
            },
        },
        {
            "id": "bank-2",
            "type": 1,
            "name": "MyBank Old",
            "folderId": None,
            "revisionDate": "2026-09-01T00:00:00Z",
            "login": {
                "username": "alice",
                "password": "BankSecret#2",
                "totp": "JBSWY3DPEHPK3PXQ",
                "uris": [{"uri": "https://online.ktc-example.test/"}],
            },
        },
        # Distinct accounts sharing identical title "Portal" -> must disambiguate cleanly
        {
            "id": "portal-a",
            "type": 1,
            "name": "Portal",
            "folderId": None,
            "revisionDate": "2026-10-01T00:00:00Z",
            "login": {
                "username": "alice.work@corp.test",
                "password": "CorpPassword#1",
                "uris": [{"uri": "https://portal.corp.test/"}],
            },
        },
        {
            "id": "portal-b",
            "type": 1,
            "name": "Portal",
            "folderId": None,
            "revisionDate": "2026-10-02T00:00:00Z",
            "login": {
                "username": "alice.personal@home.test",
                "password": "HomePassword#2",
                "uris": [{"uri": "https://portal.home.test/"}],
            },
        },
        # Shared Org item: folder assignment must remain untouched (None)
        {
            "id": "shared-org-1",
            "type": 1,
            "name": "Family Streaming",
            "folderId": None,
            "organizationId": "org-family",
            "collectionIds": ["col-1"],
            "revisionDate": "2026-11-01T00:00:00Z",
            "login": {
                "username": "family@example.com",
                "password": "FamilySecret#9",
                "uris": [{"uri": "https://stream.example.test/"}],
            },
        },
    ]
    return items, folders


class VaultPipelineTests(unittest.TestCase):
    def test_redacted_audit_never_contains_plaintext_secrets(self) -> None:
        items, folders = _sample_vault()
        folder_map = {f["id"]: f["name"] for f in folders}
        audit = build_audit_report(items, folder_map)

        serialized = json.dumps(audit)
        for secret in (
            "SuperSecretPassword!1",
            "BankSecret#2",
            "CorpPassword#1",
            "JBSWY3DPEHPK3PXP",
            "JBSWY3DPEHPK3PXQ",
            "alice@example.com",
        ):
            self.assertNotIn(secret, serialized)

        self.assertEqual(audit["counts"]["active_items"], 7)
        self.assertEqual(audit["counts"]["passkeys"], 1)
        self.assertEqual(audit["counts"]["exact_duplicate_groups"], 2)

    def test_plan_and_apply_preserve_passkeys_totp_and_clean_urls(self) -> None:
        items, folders = _sample_vault()
        folder_map = {f["id"]: f["name"] for f in folders}
        audit = build_audit_report(items, folder_map)
        plan = build_migration_plan(audit)

        self.assertEqual(plan["summary"]["before_active"], 7)
        self.assertEqual(plan["summary"]["after_active"], 5)
        self.assertEqual(plan["summary"]["trashes"], 2)
        self.assertEqual(plan["summary"]["passkeys_preserved"], 1)

        folders_to_create, updated_items, trashed_ids, stats = apply_plan_to_items(items, folders, plan)
        self.assertEqual(stats["passkeys"], 1)
        self.assertEqual(stats["totp_items"], 2)
        self.assertEqual(set(trashed_ids), {"gh-old", "bank-1"})
        self.assertIn("Finance", folders_to_create)

        by_id = {x["id"]: x for x in updated_items}
        # Winner gh-pk keeps clean origin URL without ugly OAuth query
        self.assertEqual(by_id["gh-pk"]["login"]["uris"], [{"match": None, "uri": "https://github.com/"}])
        # Winner bank-2 receives TOTP from bank-1? Actually bank-2 already had TOTP and won over bank-1!
        self.assertEqual(by_id["bank-2"]["login"]["totp"], "JBSWY3DPEHPK3PXQ")
        # Shared org item is not forced into a personal folder
        self.assertNotIn("shared-org-1", by_id)


if __name__ == "__main__":
    unittest.main()
