"""Tests for setup_shield.py (stdlib unittest, fail-closed behavior)."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from shield import identity, integrity

ROOT = Path(__file__).resolve().parent
SCRIPT = ROOT / "setup_shield.py"


def run_cli(*args):
    return subprocess.run(
        [sys.executable, str(SCRIPT), *[str(a) for a in args]],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


class SetupShieldTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.out = self.tmp / "shield-local"

    def init_ok(self, out_dir=None, *extra):
        target = out_dir or self.out
        result = run_cli(
            "init",
            "--owner-id",
            "mi-muse",
            "--email",
            "tu-correo@ejemplo.com",
            "--out-dir",
            target,
            *extra,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result, target

    def test_init_rejects_out_dir_inside_git_repo(self):
        repo = self.tmp / "repo"
        (repo / ".git").mkdir(parents=True)
        nested = repo / "nested" / "shield-local"
        result = run_cli("init", "--owner-id", "mi-muse", "--out-dir", nested)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(nested.exists())
        payload = json.loads(result.stdout)
        self.assertEqual(payload["verdict"], "DENY")
        self.assertIn("git", payload["error"].lower())

    def test_init_rejects_overwrite_without_force_and_allows_force(self):
        _, target = self.init_ok()
        secret_before = (target / "secret.key").read_text(encoding="utf-8")
        canary_before = (target / "canary.txt").read_text(encoding="utf-8")

        refused = run_cli(
            "init", "--owner-id", "mi-muse", "--out-dir", target
        )
        self.assertNotEqual(refused.returncode, 0)
        self.assertEqual(
            (target / "secret.key").read_text(encoding="utf-8"), secret_before
        )
        self.assertEqual(
            (target / "canary.txt").read_text(encoding="utf-8"), canary_before
        )

        forced = run_cli(
            "init", "--owner-id", "mi-muse", "--out-dir", target, "--force"
        )
        self.assertEqual(forced.returncode, 0, forced.stdout + forced.stderr)
        self.assertNotEqual(
            (target / "secret.key").read_text(encoding="utf-8"), secret_before
        )
        self.assertNotEqual(
            (target / "canary.txt").read_text(encoding="utf-8"), canary_before
        )

    def test_two_inits_generate_distinct_secrets_and_canaries(self):
        _, first = self.init_ok(self.tmp / "one")
        _, second = self.init_ok(self.tmp / "two")
        key_one = (first / "secret.key").read_text(encoding="utf-8")
        key_two = (second / "secret.key").read_text(encoding="utf-8")
        canary_one = (first / "canary.txt").read_text(encoding="utf-8")
        canary_two = (second / "canary.txt").read_text(encoding="utf-8")
        self.assertEqual(len(key_one), 64)
        self.assertEqual(len(key_two), 64)
        self.assertNotEqual(key_one, key_two)
        self.assertNotEqual(canary_one, canary_two)
        self.assertTrue(canary_one.startswith("canary-"))
        self.assertTrue(canary_two.startswith("canary-"))

    def test_no_plaintext_secrets_or_email_leak(self):
        email = "tu-correo@ejemplo.com"
        result, target = self.init_ok()
        secret = (target / "secret.key").read_text(encoding="utf-8")
        canary = (target / "canary.txt").read_text(encoding="utf-8")
        self.assertNotIn(email, result.stdout)
        self.assertNotIn(secret, result.stdout)
        self.assertNotIn(canary, result.stdout)
        for name in ("manifest.json", "identity_bundle.json"):
            content = (target / name).read_text(encoding="utf-8")
            self.assertNotIn(email, content)
            self.assertNotIn(secret, content)
            self.assertNotIn(canary, content)
        manifest = json.loads(
            (target / "manifest.json").read_text(encoding="utf-8")
        )
        self.assertEqual(
            manifest["allowed_email_hashes"], [identity.hash_value(email)]
        )
        self.assertNotIn("secret", manifest)
        self.assertNotIn("canary_token", manifest)

    def test_init_self_test_passes_and_exits_zero(self):
        result, target = self.init_ok()
        payload = json.loads(result.stdout)
        self.assertEqual(payload["self_test"], "PASS")
        self.assertEqual(payload["emails_hashed_count"], 1)
        self.assertTrue((target / "manifest.sig").read_text(encoding="utf-8").strip())
        env_text = (target / "env.sh").read_text(encoding="utf-8")
        self.assertIn("export SHIELD_KEY=", env_text)
        self.assertNotIn((target / "secret.key").read_text(encoding="utf-8"), env_text)

    def test_default_init_without_subcommand(self):
        result = run_cli(
            "--owner-id", "mi-muse", "--out-dir", self.tmp / "default-cli"
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stdout)["self_test"], "PASS")

    def test_check_allows_clean_setup(self):
        self.init_ok()
        result = run_cli(
            "check",
            "--out-dir",
            self.out,
            "--email",
            "tu-correo@ejemplo.com",
            "--identity-text",
            "Synthetic Operator",
            "--linked-account",
            "mi-muse",
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["verdict"], "ALLOW")
        self.assertTrue(payload["signature_verified"])
        self.assertFalse(payload["freeze_memory"])

    def test_check_denies_tampered_manifest(self):
        self.init_ok()
        manifest_path = self.out / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["owner_id"] = "otro-dueno"
        manifest_path.write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        result = run_cli("check", "--out-dir", self.out)
        self.assertEqual(result.returncode, 20)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["verdict"], "DENY")
        self.assertTrue(payload["freeze_memory"])

    def test_check_denies_altered_canary(self):
        self.init_ok()
        (self.out / "canary.txt").write_text(
            "canary-00000000000000000000000000000000", encoding="utf-8"
        )
        result = run_cli("check", "--out-dir", self.out)
        self.assertEqual(result.returncode, 20)
        self.assertEqual(json.loads(result.stdout)["verdict"], "DENY")

    def test_check_denies_hebrew_or_bidi_identity_text(self):
        self.init_ok()
        for text in ("\u05e9\u05dc\u05d5\u05dd", "abc\u202edef"):
            result = run_cli(
                "check", "--out-dir", self.out, "--identity-text", text
            )
            self.assertEqual(result.returncode, 20, text)
            self.assertEqual(json.loads(result.stdout)["verdict"], "DENY")

    def test_check_quarantines_on_timezone_drift(self):
        self.init_ok()
        result = run_cli(
            "check", "--out-dir", self.out, "--timezone", "Asia/Tokyo"
        )
        self.assertEqual(result.returncode, 10, result.stdout + result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["verdict"], "QUARANTINE")
        self.assertIn("timezone_drift", payload["codes"])

    def test_check_denies_missing_secret_key(self):
        self.init_ok()
        (self.out / "secret.key").unlink()
        result = run_cli("check", "--out-dir", self.out)
        self.assertEqual(result.returncode, 20)
        self.assertEqual(json.loads(result.stdout)["verdict"], "DENY")

    def test_check_denies_when_out_dir_inside_git_repo(self):
        self.init_ok()
        (self.tmp / ".git").mkdir()
        result = run_cli("check", "--out-dir", self.out)
        self.assertEqual(result.returncode, 20)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["verdict"], "DENY")
        self.assertIn("git", payload["error"].lower())

    def test_seal_files_builds_verified_manifest_and_detects_tamper(self):
        self.init_ok()
        root = self.tmp / "files"
        root.mkdir()
        (root / "a.txt").write_text("alpha", encoding="utf-8")
        (root / "b.txt").write_text("beta", encoding="utf-8")

        result = run_cli(
            "seal-files",
            "--out-dir",
            self.out,
            "--root",
            root,
            "a.txt",
            "b.txt",
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["verdict"], "ALLOW")
        self.assertTrue(payload["signature_verified"])
        manifest_path = self.out / "file_manifest.json"
        self.assertTrue(manifest_path.is_file())

        key = (self.out / "secret.key").read_text(encoding="utf-8").strip()
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        verified = integrity.verify_file_manifest(
            str(root), manifest, key=key, require_signature=True
        )
        self.assertEqual(verified["verdict"], "ALLOW")

        (root / "a.txt").write_text("tampered", encoding="utf-8")
        tampered = integrity.verify_file_manifest(
            str(root), manifest, key=key, require_signature=True
        )
        self.assertEqual(tampered["verdict"], "DENY")
        self.assertIn("modified", tampered["codes"])

    def test_seal_files_custom_output_and_missing_secret(self):
        root = self.tmp / "src"
        root.mkdir()
        (root / "one.txt").write_text("data", encoding="utf-8")
        missing = run_cli(
            "seal-files",
            "--out-dir",
            self.tmp / "absent",
            "--root",
            root,
            "one.txt",
        )
        self.assertEqual(missing.returncode, 20)
        self.assertEqual(json.loads(missing.stdout)["verdict"], "DENY")

        self.init_ok()
        output = self.tmp / "custom_manifest.json"
        result = run_cli(
            "seal-files",
            "--out-dir",
            self.out,
            "--root",
            root,
            "--output",
            output,
            "one.txt",
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(output.is_file())

    @unittest.skipUnless(os.name == "posix", "POSIX permission bits only")
    def test_posix_permissions_restricted(self):
        _, target = self.init_ok()
        dir_mode = stat.S_IMODE(target.stat().st_mode)
        key_mode = stat.S_IMODE((target / "secret.key").stat().st_mode)
        canary_mode = stat.S_IMODE((target / "canary.txt").stat().st_mode)
        self.assertEqual(dir_mode, 0o700)
        self.assertEqual(key_mode, 0o600)
        self.assertEqual(canary_mode, 0o600)


if __name__ == "__main__":
    unittest.main()
