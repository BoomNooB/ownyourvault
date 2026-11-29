"""Repository hygiene checks: Markdown relative links, privacy strings, and security check evaluator."""

from __future__ import annotations

from pathlib import Path
import re
import tempfile
import unittest

from tools.security_check import check_local_hygiene, evaluate_endpoint_responses

ROOT = Path(__file__).resolve().parent.parent
LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]*)?\)")


class RepoHygieneTests(unittest.TestCase):
    def test_markdown_relative_links_exist(self) -> None:
        md_files = [*ROOT.glob("*.md"), *(ROOT / "docs").glob("*.md"), *(ROOT / "adapters").rglob("*.md")]
        self.assertGreater(len(md_files), 10)
        for md in md_files:
            text = md.read_text(encoding="utf-8")
            for target in LINK_RE.findall(text):
                if target.startswith(("http://", "https://", "mailto:")):
                    continue
                resolved = (md.parent / target).resolve()
                self.assertTrue(
                    resolved.exists(),
                    f"Broken Markdown link in {md.relative_to(ROOT)}: {target} -> {resolved}",
                )

    def test_security_evaluator_and_workspace_hygiene(self) -> None:
        ok_checks = evaluate_endpoint_responses(
            alive_status=200,
            config_json={"settings": {"disableUserRegistration": True}},
            admin_status=403,
            register_status=400,
        )
        self.assertTrue(all(c["ok"] for c in ok_checks))

        # Disabled /admin with ADMIN_TOKEN unset returns HTTP 200 "admin panel is disabled"
        tunnel_ok = evaluate_endpoint_responses(
            alive_status=200,
            config_json={"settings": {"disableUserRegistration": True}},
            admin_status=200,
            admin_body="The admin panel is disabled, please configure the 'ADMIN_TOKEN' variable to enable it.",
            register_status=400,
        )
        self.assertTrue(all(c["ok"] for c in tunnel_ok))

        bad_admin = evaluate_endpoint_responses(
            alive_status=200,
            config_json={"settings": {"disableUserRegistration": True}},
            admin_status=200,
            admin_body="<form>Enter admin token</form>",
            register_status=400,
        )
        self.assertFalse(next(c for c in bad_admin if c["check"] == "admin_locked_or_disabled")["ok"])

        bad_checks = evaluate_endpoint_responses(
            alive_status=200,
            config_json={"settings": {"disableUserRegistration": False}},
            admin_status=200,
            register_status=200,
        )
        self.assertFalse(all(c["ok"] for c in bad_checks))

        # Generic 404 without disableUserRegistration evidence MUST report unverified (ok=False)
        unverified = evaluate_endpoint_responses(
            alive_status=200,
            config_json={},
            admin_status=404,
            register_status=404,
            register_body="",
        )
        sig_chk = next(c for c in unverified if c["check"] == "signups_disabled")
        self.assertFalse(sig_chk["ok"])
        self.assertEqual(sig_chk["status"], "unverified")

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            self.assertEqual(check_local_hygiene(ws), [])
            (ws / ".env.example").write_text("OK=1\n", encoding="utf-8")
            (ws / "vaultwarden.env.example").write_text("OK=1\n", encoding="utf-8")
            self.assertEqual(check_local_hygiene(ws), [])
            (ws / "out" / "stack").mkdir(parents=True)
            (ws / "out" / "stack" / ".env").write_text("SECRET=1\n", encoding="utf-8")
            (ws / "out" / "stack" / "vaultwarden.env").write_text("DOMAIN=x\n", encoding="utf-8")
            # Outside --deploy-dir, out/stack/.env and vaultwarden.env are flagged; with --deploy-dir they are allowed
            self.assertEqual(
                sorted(check_local_hygiene(ws)),
                ["out/stack/.env", "out/stack/vaultwarden.env"],
            )
            self.assertEqual(check_local_hygiene(ws, deploy_dirs=[ws / "out" / "stack"]), [])
            (ws / ".bw_session_user").write_text("SECRET", encoding="utf-8")
            (ws / "export.1pux").write_text("ZIP", encoding="utf-8")
            (ws / "vaultwarden.env").write_text("DOMAIN=x\n", encoding="utf-8")
            (ws / "audit_after.json").write_text("{}", encoding="utf-8")
            findings = check_local_hygiene(ws, deploy_dirs=[ws / "out" / "stack"])
            self.assertEqual(
                sorted(findings),
                [".bw_session_user", "audit_after.json", "export.1pux", "vaultwarden.env"],
            )

    def test_no_secrets_or_private_ips_in_repo(self) -> None:
        secret_patterns = (
            re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
            re.compile(r"\bre_[A-Za-z0-9]{16,}"),
            re.compile(r"\b192\.168\.\d+\.\d+"),
            re.compile(r"\b10\.\d+\.\d+\.\d+"),
        )
        for path in ROOT.rglob("*"):
            if not path.is_file() or ".git" in path.parts or "__pycache__" in path.parts:
                continue
            content = path.read_text(encoding="utf-8", errors="ignore")
            for pat in secret_patterns:
                self.assertIsNone(pat.search(content), f"Unexpected secret/private-IP match {pat.pattern} in {path}")


if __name__ == "__main__":
    unittest.main()
