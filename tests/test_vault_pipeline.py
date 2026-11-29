"""End-to-end deterministic tests for vault audit -> plan -> apply invariants."""

from __future__ import annotations

import copy
import json
import unittest

from tools.vault_audit import build_audit_report
from tools.vault_plan import build_migration_plan
from tools.vault_apply import apply_plan_to_items, verify_written_items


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

    def test_org_vs_personal_not_merged_three_dups_disambiguated_and_loser_attachments_blocked(self) -> None:
        items = [
            {
                "id": "p1",
                "type": 1,
                "name": "SameNote",
                "folderId": None,
                "revisionDate": "2026-11-01T00:00:00Z",
                "login": {"username": "u@x.test", "password": "pw", "uris": [{"match": 1, "uri": "https://a.test/"}]},
            },
            {
                "id": "org1",
                "type": 1,
                "name": "SameNote Shared",
                "folderId": None,
                "organizationId": "org-1",
                "collectionIds": ["c-1"],
                "revisionDate": "2026-11-02T00:00:00Z",
                "login": {"username": "u@x.test", "password": "pw", "uris": [{"uri": "https://a.test/"}]},
            },
            # Three items with identical title and identical masked username (distinct hosts so no dedup merge)
            {
                "id": "s1",
                "type": 1,
                "name": "DupName",
                "folderId": None,
                "revisionDate": "2026-11-01T00:00:00Z",
                "login": {"username": "same@x.test", "password": "pw1", "uris": [{"uri": "https://h1.test/"}]},
            },
            {
                "id": "s2",
                "type": 1,
                "name": "DupName",
                "folderId": None,
                "revisionDate": "2026-11-02T00:00:00Z",
                "login": {"username": "same@x.test", "password": "pw2", "uris": [{"uri": "https://h2.test/"}]},
            },
            {
                "id": "s3",
                "type": 1,
                "name": "DupName",
                "folderId": None,
                "revisionDate": "2026-11-03T00:00:00Z",
                "login": {"username": "same@x.test", "password": "pw3", "uris": [{"uri": "https://h3.test/"}]},
            },
        ]
        audit = build_audit_report(items, {})
        self.assertEqual(audit["counts"]["exact_duplicate_groups"], 0)

        plan = build_migration_plan(audit)
        _, updated, trashed, stats = apply_plan_to_items(items, [], plan)
        self.assertEqual(len(trashed), 0)
        self.assertEqual(stats["after_active"], 5)
        by_id = {x["id"]: x for x in updated}
        self.assertEqual(by_id["p1"]["login"]["uris"][0]["match"], 1)
        dup_names = [by_id[k]["name"] for k in ("s1", "s2", "s3")]
        self.assertEqual(len(set(dup_names)), 3)

        # Verify loser holding attachments refuses unsafe merge/trash
        bad_items = [
            {
                "id": "win",
                "type": 1,
                "name": "Site",
                "folderId": None,
                "login": {"username": "u@x.test", "password": "pw", "fido2Credentials": [{"credentialId": "c1"}], "uris": [{"uri": "https://x.test/"}]},
            },
            {
                "id": "lose",
                "type": 1,
                "name": "Site Old",
                "folderId": None,
                "attachments": [{"id": "att1", "fileName": "key.txt"}],
                "login": {"username": "u@x.test", "password": "pw", "uris": [{"uri": "https://x.test/"}]},
            },
        ]
        bad_plan = build_migration_plan(build_audit_report(bad_items, {}))
        with self.assertRaises(ValueError):
            apply_plan_to_items(bad_items, [], bad_plan)

        # Verify read-after-write check catches server dropping passkey, wrong TOTP, or changed password BEFORE losers are trashed
        expected_written = [
            {
                "id": "w1",
                "login": {
                    "username": "alice",
                    "password": "pw1",
                    "fido2Credentials": [{"credentialId": "pk1"}],
                    "totp": "TOTP_OK",
                    "uris": [{"uri": "https://example.test/"}],
                },
            }
        ]
        dropped_live = [{"id": "w1", "login": {"username": "alice", "password": "pw1", "fido2Credentials": [], "totp": "TOTP_OK", "uris": [{"uri": "https://example.test/"}]}}]
        with self.assertRaisesRegex(RuntimeError, "losers NOT trashed"):
            verify_written_items(expected_written, dropped_live)

        wrong_totp_live = [{"id": "w1", "login": {"username": "alice", "password": "pw1", "fido2Credentials": [{"credentialId": "pk1"}], "totp": "TOTP_WRONG", "uris": [{"uri": "https://example.test/"}]}}]
        with self.assertRaisesRegex(RuntimeError, "TOTP hash mismatch"):
            verify_written_items(expected_written, wrong_totp_live)

        # Verify P0 fix: merging duplicates that hold IDENTICAL credentialId passkey + IDENTICAL totp succeeds!
        dual_same = [
            {
                "id": "dup-a",
                "type": 1,
                "name": "Dual",
                "folderId": None,
                "revisionDate": "2026-11-02T00:00:00Z",
                "login": {
                    "username": "u@x.test",
                    "password": "pw",
                    "totp": "SAME_TOTP",
                    "fido2Credentials": [{"credentialId": "same-pk"}],
                    "uris": [{"match": 1, "uri": "https://dual.test/login/oauth/authorize?x=1"}],
                },
            },
            {
                "id": "dup-b",
                "type": 1,
                "name": "Dual Legacy",
                "folderId": None,
                "revisionDate": "2026-11-01T00:00:00Z",
                "login": {
                    "username": "u@x.test",
                    "password": "pw",
                    "totp": "SAME_TOTP",
                    "fido2Credentials": [{"credentialId": "same-pk"}],
                    "uris": [{"uri": "https://dual.test/"}],
                },
            },
        ]
        dual_plan = build_migration_plan(build_audit_report(dual_same, {}))
        _, dual_upd, dual_trash, dual_stats = apply_plan_to_items(dual_same, [], dual_plan)
        self.assertEqual(dual_stats["after_active"], 1)
        self.assertEqual(dual_stats["unique_passkey_ids"], 1)
        self.assertEqual(len(dual_trash), 1)
        # URI normalization preserves original custom match=1
        self.assertEqual(dual_upd[0]["login"]["uris"][0]["match"], 1)

        # Verify merging duplicates with CONFLICTING distinct TOTPs refuses auto-merge
        dual_same[1]["login"]["totp"] = "DIFFERENT_TOTP"
        conflict_plan = build_migration_plan(build_audit_report(dual_same, {}))
        with self.assertRaisesRegex(ValueError, "Conflicting distinct TOTP"):
            apply_plan_to_items(dual_same, [], conflict_plan)

        # Verify conflicting passkey payloads for identical credentialId refuse merge
        conflict_pk_items = copy.deepcopy(dual_same)
        conflict_pk_items[1]["login"]["totp"] = "SAME_TOTP"
        conflict_pk_items[1]["login"]["fido2Credentials"][0]["rpId"] = "evil.example"
        conflict_pk_plan = build_migration_plan(build_audit_report(conflict_pk_items, {}))
        with self.assertRaisesRegex(ValueError, "Conflicting passkey payload"):
            apply_plan_to_items(conflict_pk_items, [], conflict_pk_plan)

        # Verify parity_check: identity check NEVER accepts unrelated site just because password matches,
        # detects password mismatch when title matches, and marks offline attachment content unverified
        from tools.parity_check import check_onepux_parity
        src_rep = {
            "items": [
                {
                    "uuid": "1",
                    "title": "App",
                    "archived": False,
                    "hosts": ["app.test"],
                    "username_hash": "uh1",
                    "password_hash": "pw-same",
                    "has_totp": True,
                    "totp_hash": "th1",
                    "attachments": [{"fileName": "key.pem", "sha256": "deadbeef"}],
                },
                {
                    "uuid": "2",
                    "title": "Old",
                    "archived": True,
                    "hosts": [],
                    "username_hash": None,
                    "password_hash": "h2",
                    "has_totp": False,
                    "totp_hash": None,
                    "attachments": [],
                },
            ]
        }
        # Unrelated site other.test sharing exact same password hash must FAIL parity
        unrelated_audit = {
            "items": [
                {
                    "id": "x1",
                    "name": "OtherSite",
                    "hosts": ["other.test"],
                    "username_hash": "uh1",
                    "password_hash": "pw-same",
                    "has_totp": True,
                    "totp_hash": "th1",
                    "attachment_names": ["key.pem"],
                }
            ]
        }
        self.assertFalse(check_onepux_parity(src_rep, unrelated_audit, allow_archived_omitted=True, allow_unverified_attachments=True)["ok"])

        # Same host/title with wrong password hash must FAIL password_mismatches
        wrong_pw_audit = {
            "items": [
                {
                    "id": "x2",
                    "name": "App",
                    "hosts": ["app.test"],
                    "username_hash": "uh1",
                    "password_hash": "pw-wrong",
                    "has_totp": True,
                    "totp_hash": "th1",
                    "attachment_names": ["key.pem"],
                }
            ]
        }
        wrong_pw_res = check_onepux_parity(src_rep, wrong_pw_audit, allow_archived_omitted=True, allow_unverified_attachments=True)
        self.assertFalse(wrong_pw_res["ok"])
        self.assertEqual(wrong_pw_res["counts"]["password_mismatches"], 1)

        # Matching host + password + TOTP still fails offline attachment check unless sha256 verified or accepted
        good_audit = {
            "items": [
                {
                    "id": "app-id",
                    "name": "App",
                    "hosts": ["app.test"],
                    "username_hash": "uh1",
                    "password_hash": "pw-same",
                    "has_totp": True,
                    "totp_hash": "th1",
                    "attachment_names": ["key.pem"],
                }
            ]
        }
        self.assertFalse(check_onepux_parity(src_rep, good_audit, allow_archived_omitted=True)["ok"])
        self.assertTrue(check_onepux_parity(src_rep, good_audit, allow_archived_omitted=True, live_attachment_hashes={("app-id", "key.pem"): "deadbeef"})["ok"])
        self.assertFalse(check_onepux_parity(src_rep, good_audit, allow_archived_omitted=True, live_attachment_hashes={("app-id", "key.pem"): "wrongsha"})["ok"])

        # Shared host with different titles ("Git" vs "GitLab"), host contradiction with matching title,
        # title substring ("Git" vs "GitHub Enterprise"), and missing target username must ALL fail identity matching.
        strict_checks = [
            (
                {"uuid": "a", "title": "Git", "hosts": ["corp.test"], "username_hash": "u1", "password_hash": "pw", "attachments": []},
                {"id": "t1", "name": "GitLab", "hosts": ["corp.test"], "username_hash": "u1", "password_hash": "pw", "attachment_names": []},
            ),
            (
                {"uuid": "b", "title": "Mail", "hosts": ["a.test"], "username_hash": "u1", "password_hash": "pw", "attachments": []},
                {"id": "t2", "name": "Mail", "hosts": ["b.test"], "username_hash": "u1", "password_hash": "pw", "attachment_names": []},
            ),
            (
                {"uuid": "c", "title": "Git", "hosts": [], "username_hash": "u1", "password_hash": "pw", "attachments": []},
                {"id": "t3", "name": "GitHub Enterprise", "hosts": [], "username_hash": "u1", "password_hash": "pw", "attachment_names": []},
            ),
            (
                {"uuid": "d", "title": "App", "hosts": ["app.test"], "username_hash": "u1", "password_hash": "pw", "attachments": []},
                {"id": "t4", "name": "App", "hosts": ["app.test"], "username_hash": None, "password_hash": "pw", "attachment_names": []},
            ),
        ]
        for s_item, t_item in strict_checks:
            r = check_onepux_parity({"items": [s_item]}, {"items": [t_item]})
            self.assertFalse(r["ok"])
            self.assertEqual(r["counts"]["missing_active_items"], 1)

        # Split evidence across two ambiguous target IDs (TOTP on one, attachment on another) must FAIL CLOSED!
        split_src = {
            "items": [
                {
                    "uuid": "s1",
                    "title": "App",
                    "archived": False,
                    "hosts": ["app.test"],
                    "username_hash": "u1",
                    "password_hash": "pw",
                    "has_totp": True,
                    "totp_hash": "th1",
                    "attachments": [{"fileName": "key.pem", "sha256": "deadbeef"}],
                }
            ]
        }
        split_targets = {
            "items": [
                {
                    "id": "cand-1",
                    "name": "App",
                    "hosts": ["app.test"],
                    "username_hash": "u1",
                    "password_hash": "pw",
                    "has_totp": True,
                    "totp_hash": "th1",
                    "attachment_names": [],
                },
                {
                    "id": "cand-2",
                    "name": "App (al***@x)",
                    "hosts": ["app.test"],
                    "username_hash": "u1",
                    "password_hash": "pw",
                    "has_totp": False,
                    "totp_hash": None,
                    "attachment_names": ["key.pem"],
                },
            ]
        }
        amb_res = check_onepux_parity(
            split_src,
            split_targets,
            live_attachment_hashes={("cand-2", "key.pem"): "deadbeef"},
        )
        self.assertFalse(amb_res["ok"])
        self.assertEqual(amb_res["counts"]["ambiguous_matches"], 1)

        # Migrated archived item present on target must STILL have its password/TOTP/attachment verified!
        arch_src = {
            "items": [
                {
                    "uuid": "arch-1",
                    "title": "LegacyBank",
                    "archived": True,
                    "hosts": ["legacy.test"],
                    "username_hash": "u1",
                    "password_hash": "pw",
                    "has_totp": True,
                    "totp_hash": "th1",
                    "attachments": [{"fileName": "cert.pem", "sha256": "cafe"}],
                }
            ]
        }
        arch_bad_target = {
            "items": [
                {
                    "id": "arch-t",
                    "name": "LegacyBank",
                    "hosts": ["legacy.test"],
                    "username_hash": "u1",
                    "password_hash": "pw",
                    "has_totp": False,
                    "totp_hash": None,
                    "attachment_names": [],
                }
            ]
        }
        arch_bad_res = check_onepux_parity(arch_src, arch_bad_target, allow_archived_omitted=True)
        self.assertFalse(arch_bad_res["ok"])
        self.assertEqual(arch_bad_res["counts"]["missing_totp"], 1)
        self.assertEqual(arch_bad_res["counts"]["missing_attachments"], 1)

        arch_good_target = {
            "items": [
                {
                    "id": "arch-t",
                    "name": "LegacyBank",
                    "hosts": ["legacy.test"],
                    "username_hash": "u1",
                    "password_hash": "pw",
                    "has_totp": True,
                    "totp_hash": "th1",
                    "attachment_names": ["cert.pem"],
                }
            ]
        }
        self.assertTrue(
            check_onepux_parity(
                arch_src, arch_good_target, live_attachment_hashes={("arch-t", "cert.pem"): "cafe"}
            )["ok"]
        )

        # Verify distinct collections inside the same Org do NOT merge together
        diff_cols = [
            {
                "id": "o1",
                "type": 1,
                "name": "OrgA",
                "organizationId": "org-1",
                "collectionIds": ["col-a"],
                "login": {"username": "u@x.test", "password": "pw", "uris": [{"uri": "https://x.test/"}]},
            },
            {
                "id": "o2",
                "type": 1,
                "name": "OrgB",
                "organizationId": "org-1",
                "collectionIds": ["col-b"],
                "login": {"username": "u@x.test", "password": "pw", "uris": [{"uri": "https://x.test/"}]},
            },
        ]
        self.assertEqual(build_audit_report(diff_cols, {})["counts"]["exact_duplicate_groups"], 0)


if __name__ == "__main__":
    unittest.main()
