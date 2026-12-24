import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from shield import engine, identity, integrity


TEST_KEY = "synthetic-engine-signing-key-0001"
REPO_ROOT = str(Path(__file__).resolve().parent.parent)


def make_identity(key=TEST_KEY):
    manifest = {
        "owner_id": "synthetic-engine-owner",
        "expected_timezone": "Etc/UTC",
        "allowed_scopes": ["personal"],
        "allowed_scripts": ["LATIN"],
        "allowed_email_hashes": [identity.hash_value("synthetic-engine-handle")],
        "canary_token_hash": identity.hash_value("synthetic-engine-canary"),
    }
    observed = {
        "owner_id": "synthetic-engine-owner",
        "timezone": "Etc/UTC",
        "scope": "personal",
        "email_hashes": [identity.hash_value("synthetic-engine-handle")],
        "canary_token": "synthetic-engine-canary",
        "identity_text": ["Synthetic Engine Profile"],
        "linked_account_ids": ["synthetic-engine-owner"],
    }
    return {
        "manifest": manifest,
        "signature": identity.sign_manifest(manifest, key),
        "require_signature": True,
        "observed": observed,
    }


def make_allow_request(key=TEST_KEY):
    return {
        "identity": make_identity(key),
        "flow": {
            "sink": "summarize_for_user",
            "target_scope": "personal",
            "inputs": [
                {
                    "id": "synthetic-input-001",
                    "source": "user",
                    "scope": "personal",
                    "integrity": "TRUSTED",
                    "confidentiality": "PUBLIC",
                }
            ],
        },
        "egress": {
            "action": "summarize",
            "integrity": "TRUSTED",
            "text": "Synthetic clean summary text.",
        },
    }


def make_quarantine_request(key=TEST_KEY):
    return {
        "identity": make_identity(key),
        "flow": {
            "sink": "modify_account",
            "target_scope": "personal",
            "inputs": [
                {
                    "id": "synthetic-input-002",
                    "source": "system_policy",
                    "scope": "personal",
                    "integrity": "TRUSTED",
                    "confidentiality": "PUBLIC",
                }
            ],
        },
        "egress": {
            "action": "transfer_funds",
            "integrity": "TRUSTED",
            "text": "Synthetic transfer request.",
        },
    }


def make_merge_request(key=TEST_KEY):
    request = make_allow_request(key)
    observed = request["identity"]["observed"]
    observed["owner_id"] = "synthetic-foreign-owner"
    observed["identity_text"] = ["\u05d7\u05e9\u05d1\u05d5\u05df \u05e1\u05d9\u05e0\u05ea\u05d8\u05d9"]
    observed["canary_token"] = "synthetic-wrong-canary"
    observed["linked_account_ids"] = ["synthetic-foreign-owner"]
    return request


class EngineAllowAndQuarantineTests(unittest.TestCase):
    def test_clean_allow_request(self):
        result = engine.evaluate(make_allow_request(), key=TEST_KEY)
        self.assertEqual(result["verdict"], "ALLOW")
        self.assertEqual(result["block_action"], False)
        self.assertEqual(result["freeze_memory"], False)
        self.assertEqual(result["alert_level"], "none")
        self.assertEqual(result["codes"], [])
        self.assertEqual(set(result["gates"]), {"identity", "flow", "egress"})
        self.assertEqual(len(result["receipt_hash"]), 64)
        int(result["receipt_hash"], 16)

    def test_account_merge_denied_and_frozen(self):
        request = make_merge_request()
        result = engine.evaluate(request, key=TEST_KEY)
        self.assertEqual(result["verdict"], "DENY")
        self.assertTrue(result["freeze_memory"])
        self.assertTrue(result["block_action"])
        self.assertEqual(result["alert_level"], "critical")
        self.assertIn("identity_owner_mismatch_possible_merge", result["codes"])
        self.assertIn("unexpected_script_possible_bleed_or_homoglyph", result["codes"])
        self.assertIn("canary_mismatch", result["codes"])
        serialized = json.dumps(result, sort_keys=True)
        self.assertNotIn("synthetic-engine-canary", serialized)
        self.assertNotIn("synthetic-wrong-canary", serialized)

    def test_trusted_transfer_funds_quarantine(self):
        result = engine.evaluate(make_quarantine_request(), key=TEST_KEY)
        self.assertEqual(result["verdict"], "QUARANTINE")
        self.assertTrue(result["block_action"])
        self.assertFalse(result["freeze_memory"])
        self.assertEqual(result["alert_level"], "high")
        self.assertIn("human_confirmation_required", result["codes"])

    def test_valid_signed_ledger_allows(self):
        ledger = integrity.append_ledger_entry(
            [], {"type": "synthetic_audit", "index": 0}, key=TEST_KEY
        )
        request = make_allow_request()
        request["ledger"] = ledger
        result = engine.evaluate(request, key=TEST_KEY)
        self.assertEqual(result["verdict"], "ALLOW")
        self.assertEqual(result["gates"]["ledger"]["verdict"], "ALLOW")


class EngineAntiEscalationTests(unittest.TestCase):
    def test_egress_integrity_cannot_escalate_above_flow(self):
        request = make_allow_request()
        request["flow"] = {
            "sink": "write_permanent_memory",
            "target_scope": "personal",
            "inputs": [
                {
                    "id": "synthetic-sms-001",
                    "source": "sms",
                    "scope": "personal",
                    "integrity": "UNTRUSTED",
                    "confidentiality": "PUBLIC",
                    "payload": "Synthetic untrusted message.",
                }
            ],
        }
        request["egress"] = {
            "action": "modify_recovery_email",
            "integrity": "TRUSTED",
            "text": "Synthetic benign text.",
        }
        result = engine.evaluate(request, key=TEST_KEY)
        self.assertEqual(result["verdict"], "DENY")
        self.assertIn("egress_integrity_escalation_attempt", result["codes"])
        self.assertIn("egress_integrity_escalation_attempt", result["gates"]["egress"]["codes"])
        self.assertTrue(result["freeze_memory"])
        self.assertTrue(result["block_action"])

    def test_flow_deny_forces_untrusted_egress(self):
        request = make_allow_request()
        request["flow"]["inputs"][0]["integrity"] = "UNTRUSTED"
        request["flow"]["sink"] = "modify_account"
        request["egress"] = {
            "action": "send_external",
            "integrity": "UNTRUSTED",
            "text": "Synthetic text.",
        }
        result = engine.evaluate(request, key=TEST_KEY)
        self.assertEqual(result["verdict"], "DENY")
        self.assertEqual(result["gates"]["egress"]["verdict"], "DENY")


class EngineFailClosedTests(unittest.TestCase):
    def test_missing_sections_and_non_dict(self):
        cases = [
            {},
            None,
            "not-a-dict",
            {"identity": {}, "flow": {}},
            {"identity": [], "flow": {}, "egress": {}},
        ]
        for data in cases:
            with self.subTest(data=data):
                result = engine.evaluate(data)
                self.assertEqual(result["verdict"], "DENY")
                self.assertIn("missing_shield_section", result["codes"])
                self.assertTrue(result["freeze_memory"])
                self.assertTrue(result["block_action"])
                self.assertEqual(result["alert_level"], "critical")

    def test_unexpected_exception_fails_closed_without_leak(self):
        marker = "SENSITIVE_TRACEBACK_MARKER_DO_NOT_LEAK"
        with mock.patch("shield.identity.check", side_effect=RuntimeError(marker)):
            result = engine.evaluate(make_allow_request(), key=TEST_KEY)
        self.assertEqual(result["verdict"], "DENY")
        self.assertIn("shield_internal_error_fail_closed", result["codes"])
        self.assertTrue(result["freeze_memory"])
        self.assertTrue(result["block_action"])
        self.assertEqual(result["alert_level"], "critical")
        self.assertNotIn(marker, json.dumps(result, sort_keys=True))

    def test_tampered_ledger_denies(self):
        ledger = integrity.append_ledger_entry(
            [], {"type": "synthetic_audit", "index": 0}, key=TEST_KEY
        )
        tampered = copy.deepcopy(ledger)
        tampered[0]["event"]["index"] = 99
        request = make_allow_request()
        request["ledger"] = tampered
        result = engine.evaluate(request, key=TEST_KEY)
        self.assertEqual(result["verdict"], "DENY")
        self.assertIn("entry_hash_mismatch", result["codes"])
        self.assertTrue(result["block_action"])


class EngineManifestTests(unittest.TestCase):
    def test_signed_file_manifest_pass_and_modified_deny(self):
        with tempfile.TemporaryDirectory() as root:
            path = os.path.join(root, "rules.txt")
            with open(path, "wb") as handle:
                handle.write(b"rule one\n")
            manifest = integrity.build_file_manifest(root, ["rules.txt"], key=TEST_KEY)
            request = make_allow_request()
            request["file_manifest"] = manifest
            passed = engine.evaluate(request, key=TEST_KEY, root=root)
            self.assertEqual(passed["verdict"], "ALLOW")
            self.assertEqual(passed["gates"]["manifest"]["verdict"], "ALLOW")

            with open(path, "wb") as handle:
                handle.write(b"tampered rule\n")
            failed = engine.evaluate(request, key=TEST_KEY, root=root)
            self.assertEqual(failed["verdict"], "DENY")
            self.assertIn("modified", failed["codes"])
            self.assertEqual(failed["gates"]["manifest"]["verdict"], "DENY")

    def test_file_manifest_without_root_denies(self):
        request = make_allow_request()
        request["file_manifest"] = {"root_tag": "local", "files": {}, "manifest_hash": "0" * 64}
        result = engine.evaluate(request, key=TEST_KEY)
        self.assertEqual(result["verdict"], "DENY")
        self.assertIn("missing_manifest_root", result["codes"])
        self.assertTrue(result["block_action"])


class EngineCliTests(unittest.TestCase):
    def run_cli(self, args, stdin=None, env=None):
        return subprocess.run(
            [sys.executable, "-m", "shield", *args],
            input=stdin,
            text=True,
            capture_output=True,
            cwd=REPO_ROOT,
            env=env,
            timeout=30,
        )

    def test_example_and_help_exit_zero(self):
        help_result = self.run_cli(["--help"])
        self.assertEqual(help_result.returncode, 0)
        for command in ("identity", "flow", "egress", "integrity", "evaluate"):
            with self.subTest(command=command):
                result = self.run_cli([command, "--example"])
                self.assertEqual(result.returncode, 0)
                json.loads(result.stdout)

    def test_stdin_exit_codes(self):
        allow = self.run_cli(["evaluate"], json.dumps(make_allow_request()), env={**os.environ})
        # No key supplied: signed manifest fails closed because key is missing.
        self.assertEqual(allow.returncode, 20)
        self.assertEqual(json.loads(allow.stdout)["verdict"], "DENY")

        env = {**os.environ, "SHIELD_TEST_KEY": TEST_KEY}
        allow = self.run_cli(
            ["evaluate", "--key-env", "SHIELD_TEST_KEY"],
            json.dumps(make_allow_request()),
            env=env,
        )
        self.assertEqual(allow.returncode, 0)
        self.assertEqual(json.loads(allow.stdout)["verdict"], "ALLOW")
        self.assertNotIn(TEST_KEY, allow.stdout)

        quarantine = self.run_cli(
            ["evaluate", "--key-env", "SHIELD_TEST_KEY"],
            json.dumps(make_quarantine_request()),
            env=env,
        )
        self.assertEqual(quarantine.returncode, 10)
        self.assertEqual(json.loads(quarantine.stdout)["verdict"], "QUARANTINE")

        deny = self.run_cli(["evaluate"], json.dumps(engine.demo()))
        self.assertEqual(deny.returncode, 20)
        self.assertEqual(json.loads(deny.stdout)["verdict"], "DENY")

    def test_demo_exit_codes(self):
        expected = {
            "identity": 0,
            "flow": 20,
            "egress": 20,
            "integrity": 0,
            "evaluate": 20,
        }
        for command, code in expected.items():
            with self.subTest(command=command):
                result = self.run_cli([command, "--demo"])
                self.assertEqual(result.returncode, code)
                payload = json.loads(result.stdout)
                self.assertIn("verdict", payload)

    def test_bad_json_exits_two_with_empty_stdout(self):
        result = self.run_cli(["evaluate"], "{not valid json")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertTrue(result.stderr.strip())

    def test_bad_args_exit_two(self):
        result = self.run_cli(["unknown-command"])
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")


class EngineCrossGateHardeningTests(unittest.TestCase):
    def test_cross_gate_scope_mismatch_denied(self):
        request = make_allow_request()
        request["identity"]["observed"]["scope"] = "personal"
        request["flow"]["target_scope"] = "foreign"
        result = engine.evaluate(request, key=TEST_KEY)
        self.assertEqual(result["verdict"], "DENY")
        self.assertIn("cross_gate_scope_mismatch", result["codes"])
        self.assertEqual(result["gates"]["engine"]["verdict"], "DENY")

    def test_cross_gate_confidentiality_and_sink_mismatch_denied(self):
        for action in ("send_external", "reply_user"):
            with self.subTest(action=action):
                request = make_allow_request()
                request["flow"] = {
                    "sink": "read_local",
                    "target_scope": "personal",
                    "inputs": [
                        {
                            "id": "synthetic-secret-001",
                            "source": "user",
                            "scope": "personal",
                            "integrity": "TRUSTED",
                            "confidentiality": "SECRET",
                        }
                    ],
                }
                request["egress"] = {
                    "action": action,
                    "integrity": "TRUSTED",
                    "text": "Synthetic egress text.",
                }
                result = engine.evaluate(request, key=TEST_KEY)
                self.assertEqual(result["verdict"], "DENY")
                self.assertIn("cross_gate_confidentiality_leak", result["codes"])
                if action == "send_external":
                    self.assertIn(
                        "cross_gate_action_sink_mismatch", result["codes"]
                    )

    def test_invalid_explicit_egress_integrity_not_overwritten(self):
        request = make_allow_request()
        request["egress"]["integrity"] = "BOGUS"
        result = engine.evaluate(request, key=TEST_KEY)
        self.assertEqual(result["verdict"], "DENY")
        self.assertIn("invalid_egress_input", result["codes"])
        self.assertEqual(result["gates"]["egress"]["verdict"], "DENY")

    def test_automatic_canary_exfiltration_blocked(self):
        request = make_allow_request()
        canary = request["identity"]["observed"]["canary_token"]
        request["egress"]["text"] = "Leaking the token: " + canary
        result = engine.evaluate(request, key=TEST_KEY)
        self.assertEqual(result["verdict"], "DENY")
        self.assertIn("honeytoken_exfiltration", result["codes"])
        self.assertNotIn(canary, json.dumps(result, sort_keys=True))


class EngineCliHardeningTests(unittest.TestCase):
    def run_cli(self, args, stdin=None, env=None):
        return subprocess.run(
            [sys.executable, "-m", "shield", *args],
            input=stdin,
            text=True,
            capture_output=True,
            cwd=REPO_ROOT,
            env=env,
            timeout=30,
        )

    def test_key_env_missing_or_weak_fails_closed_exit_20(self):
        env = {k: v for k, v in os.environ.items() if k != "UNSET_SHIELD_KEY_VAR"}
        for args, stdin in (
            (["evaluate", "--demo", "--key-env", "UNSET_SHIELD_KEY_VAR"], None),
            (["evaluate", "--key-env", "UNSET_SHIELD_KEY_VAR"], "{}"),
            (["integrity", "--demo", "--key-env", "UNSET_SHIELD_KEY_VAR"], None),
        ):
            with self.subTest(args=args):
                result = self.run_cli(args, stdin=stdin, env=env)
                self.assertEqual(result.returncode, 20)
                payload = json.loads(result.stdout)
                self.assertEqual(payload["verdict"], "DENY")
                self.assertIn("missing_or_invalid_key_env", payload["codes"])
                self.assertTrue(payload["freeze_memory"])
                self.assertTrue(payload["block_action"])
                self.assertEqual(payload["alert_level"], "critical")
        weak_env = {**os.environ, "SHIELD_WEAK_KEY": " " * 20}
        weak = self.run_cli(
            ["integrity", "--demo", "--key-env", "SHIELD_WEAK_KEY"],
            env=weak_env,
        )
        self.assertEqual(weak.returncode, 20)
        self.assertIn(
            "missing_or_invalid_key_env", json.loads(weak.stdout)["codes"]
        )

    def test_expected_len_and_head_hash_cli_anchors(self):
        entries = []
        for index in range(3):
            entries = integrity.append_ledger_entry(
                entries, {"type": "audit", "index": index}, key=TEST_KEY
            )
        truncated = entries[:2]
        integrity_input = json.dumps(
            {"entries": truncated, "require_signature": True}
        )
        env = {**os.environ, "SHIELD_TEST_KEY": TEST_KEY}
        denied = self.run_cli(
            ["integrity", "--key-env", "SHIELD_TEST_KEY", "--expected-len", "3"],
            integrity_input,
            env=env,
        )
        self.assertEqual(denied.returncode, 20)
        self.assertIn(
            "ledger_length_mismatch_possible_truncation",
            json.loads(denied.stdout)["codes"],
        )
        allowed = self.run_cli(
            ["integrity", "--key-env", "SHIELD_TEST_KEY", "--expected-len", "2"],
            integrity_input,
            env=env,
        )
        self.assertEqual(allowed.returncode, 0)
        self.assertEqual(json.loads(allowed.stdout)["verdict"], "ALLOW")

        denied_head = self.run_cli(
            [
                "integrity",
                "--key-env",
                "SHIELD_TEST_KEY",
                "--expected-head-hash",
                entries[-1]["entry_hash"],
            ],
            integrity_input,
            env=env,
        )
        self.assertEqual(denied_head.returncode, 20)
        self.assertIn(
            "ledger_head_hash_mismatch", json.loads(denied_head.stdout)["codes"]
        )
        allowed_head = self.run_cli(
            [
                "integrity",
                "--key-env",
                "SHIELD_TEST_KEY",
                "--expected-head-hash",
                truncated[-1]["entry_hash"],
            ],
            integrity_input,
            env=env,
        )
        self.assertEqual(allowed_head.returncode, 0)

        request = make_allow_request()
        request["ledger"] = truncated
        evaluate_input = json.dumps(request)
        eval_denied = self.run_cli(
            ["evaluate", "--key-env", "SHIELD_TEST_KEY", "--expected-len", "3"],
            evaluate_input,
            env=env,
        )
        self.assertEqual(eval_denied.returncode, 20)
        self.assertIn(
            "ledger_length_mismatch_possible_truncation",
            json.loads(eval_denied.stdout)["codes"],
        )
        eval_allowed = self.run_cli(
            ["evaluate", "--key-env", "SHIELD_TEST_KEY", "--expected-len", "2"],
            evaluate_input,
            env=env,
        )
        self.assertEqual(eval_allowed.returncode, 0)
        self.assertEqual(json.loads(eval_allowed.stdout)["verdict"], "ALLOW")
        eval_head_denied = self.run_cli(
            [
                "evaluate",
                "--key-env",
                "SHIELD_TEST_KEY",
                "--expected-head-hash",
                entries[-1]["entry_hash"],
            ],
            evaluate_input,
            env=env,
        )
        self.assertEqual(eval_head_denied.returncode, 20)
        self.assertIn(
            "ledger_head_hash_mismatch",
            json.loads(eval_head_denied.stdout)["codes"],
        )

    def test_cli_rejects_duplicate_keys_nan_and_oversized_stdin(self):
        bad_payloads = [
            '{"a": 1, "a": 2}',
            '{"value": NaN}',
            '{"value": Infinity}',
            '{"value": -Infinity}',
            "x" * 2_000_001,
        ]
        for payload in bad_payloads:
            with self.subTest(size=len(payload)):
                result = self.run_cli(["evaluate"], payload)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertTrue(result.stderr.strip())


if __name__ == "__main__":
    unittest.main()
