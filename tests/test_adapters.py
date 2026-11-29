"""Tests for adapter registry validation, bundle rendering, and shell syntax."""

from __future__ import annotations

import contextlib
import io
from pathlib import Path
import subprocess
import tempfile
import unittest

from adapters.registry import discover_adapters, render_bundle
from tools.stack_cli import main as stack_cli_main


class AdapterRegistryTests(unittest.TestCase):
    def test_discovers_expected_adapters(self) -> None:
        discovered = discover_adapters()
        self.assertEqual(set(discovered["compute"]), {"aws_ec2", "docker_host", "proxmox"})
        self.assertEqual(set(discovered["ingress"]), {"caddy", "cloudflare_tunnel", "tailscale"})
        self.assertEqual(
            set(discovered["source"]),
            {"apple_passwords", "generic_csv_json", "google_password_manager", "onepassword"},
        )
        self.assertEqual(set(discovered["backup"]), {"local_mount", "rclone_cloud"})
        self.assertEqual(set(discovered["notify"]), {"none", "resend", "webhook"})

    def test_render_combinations_have_no_leftover_placeholders(self) -> None:
        combos = [
            ("proxmox", "cloudflare_tunnel", ["local_mount", "rclone_cloud"], "resend"),
            ("aws_ec2", "caddy", ["rclone_cloud"], "webhook"),
            ("docker_host", "tailscale", ["local_mount"], "none"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for idx, (comp, ing, bkp, ntf) in enumerate(combos):
                out = Path(tmp) / f"bundle-{idx}"
                manifest = render_bundle(
                    compute=comp,
                    ingress=ing,
                    backup=bkp,
                    notify=ntf,
                    domain="vault.example.test",
                    out_dir=out,
                    sources=("onepassword", "apple_passwords"),
                )
                self.assertIn("docker-compose.yml", manifest["files"])
                self.assertIn("docker-compose.override.yml", manifest["files"])
                self.assertIn("scripts/backup_runner.sh", manifest["files"])

                for rel in manifest["files"]:
                    p = out / rel
                    self.assertTrue(p.is_file(), f"Missing rendered file: {p}")
                    text = p.read_text(encoding="utf-8")
                    self.assertNotIn("{{", text, f"Unresolved placeholder in {p}")
                    if p.suffix == ".sh":
                        subprocess.run(["bash", "-n", str(p)], check=True)

    def test_stack_cli_list_and_render(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(stack_cli_main(["list", "--json"]), 0)
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "cli-out"
            with contextlib.redirect_stdout(io.StringIO()):
                rc = stack_cli_main(
                    [
                        "render",
                        "--compute",
                        "aws_ec2",
                        "--ingress",
                        "caddy",
                        "--backup",
                        "rclone_cloud",
                        "--notify",
                        "none",
                        "--domain",
                        "vault.example.org",
                        "--out",
                        str(out),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertTrue((out / "Caddyfile").is_file())
            self.assertIn("vault.example.org", (out / "Caddyfile").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
