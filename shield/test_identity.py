import json
import unittest

from shield import identity


TEST_KEY = "synthetic-test-only-signing-key-0001"


def synthetic_manifest():
    return {
        "owner_id": "synthetic-owner-001",
        "expected_timezone": "Etc/UTC",
        "allowed_scopes": ["personal", "general"],
        "allowed_scripts": ["LATIN"],
        "allowed_email_hashes": [identity.hash_value("synthetic-email-handle-001")],
        "canary_token_hash": identity.hash_value("synthetic-canary-token-001"),
    }


def synthetic_observed():
    return {
        "owner_id": "synthetic-owner-001",
        "timezone": "Etc/UTC",
        "scope": "personal",
        "email_hashes": [identity.hash_value("synthetic-email-handle-001")],
        "canary_token": "synthetic-canary-token-001",
        "identity_text": ["Synthetic Demo Profile"],
        "linked_account_ids": ["synthetic-owner-001"],
    }


def signed_data(manifest=None, observed=None, key=TEST_KEY, require_signature=True):
    manifest = manifest if manifest is not None else synthetic_manifest()
    observed = observed if observed is not None else synthetic_observed()
    return {
        "manifest": manifest,
        "signature": identity.sign_manifest(manifest, key) if key else "",
        "require_signature": require_signature,
        "observed": observed,
    }


class HashAndSignatureTests(unittest.TestCase):
    def test_hash_value_normalizes(self):
        self.assertEqual(
            identity.hash_value("  Synthetic-Handle  "),
            identity.hash_value("synthetic-handle"),
        )

    def test_hash_value_rejects_empty_and_non_str(self):
        for bad in ("", "   ", None, 123, b"bytes"):
            with self.assertRaises(ValueError):
                identity.hash_value(bad)

    def test_sign_and_verify_manifest(self):
        manifest = synthetic_manifest()
        sig = identity.sign_manifest(manifest, TEST_KEY)
        self.assertIsInstance(sig, str)
        self.assertEqual(len(sig), 64)
        self.assertTrue(identity.verify_manifest(manifest, sig, TEST_KEY))
        self.assertFalse(identity.verify_manifest(manifest, "0" * 64, TEST_KEY))
        self.assertFalse(identity.verify_manifest(manifest, None, TEST_KEY))
        self.assertFalse(identity.verify_manifest(manifest, sig, "short"))

    def test_sign_manifest_rejects_short_key(self):
        for bad_key in ("", "short", None):
            with self.assertRaises(ValueError):
                identity.sign_manifest(synthetic_manifest(), bad_key)


class ScriptDetectionTests(unittest.TestCase):
    def test_detect_scripts_basic(self):
        self.assertEqual(identity.detect_scripts("Synthetic Profile"), ["LATIN"])
        self.assertIn("HEBREW", identity.detect_scripts("שלום"))
        self.assertIn("CYRILLIC", identity.detect_scripts("Привет"))
        self.assertIn("LATIN", identity.detect_scripts("pаypal"))  # mixed Latin/Cyrillic

    def test_detect_scripts_ignores_punctuation_digits(self):
        self.assertEqual(identity.detect_scripts("1234 - _ !!"), [])


class IdentityCheckTests(unittest.TestCase):
    def test_valid_signed_manifest_passes(self):
        result = identity.check(signed_data(), key=TEST_KEY)
        self.assertEqual(result["verdict"], "ALLOW")
        self.assertEqual(result["codes"], [])
        self.assertTrue(result["signature_verified"])
        self.assertFalse(result["freeze_memory"])
        self.assertEqual(result["alert_level"], "none")

    def test_tampered_signature_denied(self):
        data = signed_data()
        data["signature"] = "0" * 64
        result = identity.check(data, key=TEST_KEY)
        self.assertEqual(result["verdict"], "DENY")
        self.assertIn("manifest_signature_invalid_or_missing", result["codes"])
        self.assertTrue(result["freeze_memory"])

    def test_missing_key_with_require_signature_denied(self):
        data = signed_data()
        data["require_signature"] = True
        result = identity.check(data, key=None)
        self.assertEqual(result["verdict"], "DENY")
        self.assertIn("manifest_signature_invalid_or_missing", result["codes"])
        self.assertFalse(result["signature_verified"])

    def test_wrong_owner_possible_merge(self):
        observed = synthetic_observed()
        observed["owner_id"] = "synthetic-other-owner"
        result = identity.check(signed_data(observed=observed), key=TEST_KEY)
        self.assertEqual(result["verdict"], "DENY")
        self.assertIn("identity_owner_mismatch_possible_merge", result["codes"])

    def test_foreign_linked_account_possible_merge(self):
        observed = synthetic_observed()
        observed["linked_account_ids"] = ["synthetic-owner-001", "synthetic-foreign-account"]
        result = identity.check(signed_data(observed=observed), key=TEST_KEY)
        self.assertEqual(result["verdict"], "DENY")
        self.assertIn("foreign_linked_account_possible_merge", result["codes"])

    def test_unexpected_hebrew_script(self):
        observed = synthetic_observed()
        observed["identity_text"] = ["שלום Synthetic"]
        result = identity.check(signed_data(observed=observed), key=TEST_KEY)
        self.assertEqual(result["verdict"], "DENY")
        self.assertIn("unexpected_script_possible_bleed_or_homoglyph", result["codes"])
        # Raw untrusted text must not be echoed.
        self.assertNotIn("שלום", json.dumps(result, ensure_ascii=False))

    def test_unexpected_cyrillic_script(self):
        observed = synthetic_observed()
        observed["identity_text"] = ["Привет"]
        result = identity.check(signed_data(observed=observed), key=TEST_KEY)
        self.assertEqual(result["verdict"], "DENY")
        self.assertIn("unexpected_script_possible_bleed_or_homoglyph", result["codes"])

    def test_mixed_script_homoglyph_risk(self):
        observed = synthetic_observed()
        observed["identity_text"] = ["pаypal"]  # Cyrillic 'а' inside Latin word
        result = identity.check(signed_data(observed=observed), key=TEST_KEY)
        self.assertEqual(result["verdict"], "DENY")
        self.assertIn("mixed_script_homoglyph_risk", result["codes"])

    def test_missing_canary(self):
        observed = synthetic_observed()
        observed.pop("canary_token")
        result = identity.check(signed_data(observed=observed), key=TEST_KEY)
        self.assertEqual(result["verdict"], "DENY")
        self.assertIn("canary_missing", result["codes"])

    def test_wrong_canary_and_no_plaintext_echo(self):
        observed = synthetic_observed()
        wrong = "synthetic-wrong-canary-value-999"
        observed["canary_token"] = wrong
        result = identity.check(signed_data(observed=observed), key=TEST_KEY)
        self.assertEqual(result["verdict"], "DENY")
        self.assertIn("canary_mismatch", result["codes"])
        self.assertNotIn(wrong, json.dumps(result))

    def test_foreign_email_hash(self):
        observed = synthetic_observed()
        observed["email_hashes"] = [identity.hash_value("synthetic-foreign-email-handle")]
        result = identity.check(signed_data(observed=observed), key=TEST_KEY)
        self.assertEqual(result["verdict"], "DENY")
        self.assertIn("foreign_email_hash", result["codes"])

    def test_disallowed_scope(self):
        observed = synthetic_observed()
        observed["scope"] = "medz"
        result = identity.check(signed_data(observed=observed), key=TEST_KEY)
        self.assertEqual(result["verdict"], "DENY")
        self.assertIn("disallowed_scope", result["codes"])

    def test_timezone_drift_quarantine(self):
        observed = synthetic_observed()
        observed["timezone"] = "Asia/Jerusalem"
        result = identity.check(signed_data(observed=observed), key=TEST_KEY)
        self.assertEqual(result["verdict"], "QUARANTINE")
        self.assertIn("timezone_drift", result["codes"])
        self.assertFalse(result["freeze_memory"])
        self.assertEqual(result["alert_level"], "high")

    def test_invalid_shapes_fail_closed(self):
        cases = [
            {},
            {"manifest": "not-a-dict", "observed": synthetic_observed()},
            {"manifest": {}, "observed": synthetic_observed()},
            {"manifest": synthetic_manifest(), "observed": "not-a-dict"},
            {"manifest": synthetic_manifest(), "observed": {}},
            {"manifest": synthetic_manifest(), "observed": {**synthetic_observed(), "scope": 123}},
        ]
        for case in cases:
            result = identity.check(case)
            self.assertEqual(result["verdict"], "DENY", case)
            self.assertIn("invalid_identity_input", result["codes"])
            self.assertTrue(result["freeze_memory"])

    def test_demo_is_allow(self):
        result = identity.check(identity.demo())
        self.assertEqual(result["verdict"], "ALLOW")
        self.assertGreaterEqual(len(identity.demo()["manifest"]["allowed_scopes"]), 1)


class HardeningTests(unittest.TestCase):
    def test_nan_and_infinity_manifest_rejected_cleanly(self):
        for bad_value in (float("nan"), float("inf"), float("-inf")):
            manifest = synthetic_manifest()
            manifest["extra"] = bad_value
            with self.subTest(bad_value=bad_value):
                with self.assertRaises(ValueError):
                    identity.sign_manifest(manifest, TEST_KEY)
                self.assertFalse(
                    identity.verify_manifest(manifest, "0" * 64, TEST_KEY)
                )
                data = {
                    "manifest": manifest,
                    "signature": "0" * 64,
                    "require_signature": True,
                    "observed": synthetic_observed(),
                }
                result = identity.check(data, key=TEST_KEY)
                self.assertEqual(result["verdict"], "DENY")
                self.assertIn(
                    "manifest_signature_invalid_or_missing", result["codes"]
                )

    def test_weak_signing_keys_rejected(self):
        manifest = synthetic_manifest()
        for bad_key in (" " * 20, "x" * 32, "\t" * 32):
            with self.subTest(bad_key=repr(bad_key)):
                with self.assertRaises(ValueError):
                    identity.sign_manifest(manifest, bad_key)
                self.assertFalse(identity.verify_manifest(manifest, "0" * 64, bad_key))
                data = signed_data()
                result = identity.check(data, key=bad_key)
                self.assertEqual(result["verdict"], "DENY")
                self.assertIn(
                    "manifest_signature_invalid_or_missing", result["codes"]
                )

    def test_hash_value_nfc_nfd_equivalence(self):
        self.assertEqual(
            identity.hash_value("Jos\u00e9"),
            identity.hash_value("Jose\u0301"),
        )
        self.assertEqual(
            identity.hash_value("  Jos\u00e9  "),
            identity.hash_value("jose\u0301"),
        )

    def test_invisible_bidi_control_in_identity_text_denied(self):
        for bad_text in (
            "Synthetic \u202e Profile",
            "Synthetic\u200b Profile",
            "Synthetic\u00ad Profile",
            "Synthetic \U000e0041 Profile",
        ):
            observed = synthetic_observed()
            observed["identity_text"] = [bad_text]
            with self.subTest(bad_text=repr(bad_text)):
                result = identity.check(
                    signed_data(observed=observed), key=TEST_KEY
                )
                self.assertEqual(result["verdict"], "DENY")
                self.assertIn("obfuscated_identity_text", result["codes"])
                self.assertNotIn(bad_text, json.dumps(result, ensure_ascii=False))

    def test_hebrew_combining_mark_in_latin_text_denied(self):
        observed = synthetic_observed()
        observed["identity_text"] = ["Jose\u05b0"]
        result = identity.check(signed_data(observed=observed), key=TEST_KEY)
        self.assertEqual(result["verdict"], "DENY")
        self.assertIn(
            "unexpected_script_possible_bleed_or_homoglyph", result["codes"]
        )
        self.assertIn("HEBREW", " ".join(result["findings"]))

    def test_spanish_nfd_combining_acute_stays_latin_allow(self):
        observed = synthetic_observed()
        observed["identity_text"] = ["Jose\u0301"]
        self.assertEqual(identity.detect_scripts("Jose\u0301"), ["LATIN"])
        result = identity.check(signed_data(observed=observed), key=TEST_KEY)
        self.assertEqual(result["verdict"], "ALLOW")
        self.assertEqual(result["codes"], [])


if __name__ == "__main__":
    unittest.main()
