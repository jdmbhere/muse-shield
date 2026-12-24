import hashlib
import json
import os
import tempfile
import unittest

from shield import integrity


TEST_KEY = "synthetic-integrity-signing-key-0001"


def canonical_files_hash(files):
    canonical = json.dumps(files, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class FileManifestTests(unittest.TestCase):
    def make_tree(self):
        tmp = tempfile.TemporaryDirectory()
        root = tmp.name
        with open(os.path.join(root, "rules.txt"), "wb") as handle:
            handle.write(b"rule one\n")
        with open(os.path.join(root, "policy.txt"), "wb") as handle:
            handle.write(b"policy one\n")
        return tmp, root

    def test_build_and_verify_pass(self):
        tmp, root = self.make_tree()
        self.addCleanup(tmp.cleanup)
        manifest = integrity.build_file_manifest(root, ["rules.txt", "policy.txt"])
        self.assertEqual(manifest["root_tag"], "local")
        self.assertEqual(sorted(manifest["files"]), ["policy.txt", "rules.txt"])
        self.assertEqual(manifest["manifest_hash"], canonical_files_hash(manifest["files"]))
        self.assertNotIn("signature", manifest)
        result = integrity.verify_file_manifest(root, manifest)
        self.assertEqual(result["verdict"], "ALLOW")
        self.assertEqual(result["findings"], [])

    def test_modified_file_detected(self):
        tmp, root = self.make_tree()
        self.addCleanup(tmp.cleanup)
        manifest = integrity.build_file_manifest(root, ["rules.txt"])
        with open(os.path.join(root, "rules.txt"), "wb") as handle:
            handle.write(b"tampered\n")
        result = integrity.verify_file_manifest(root, manifest)
        self.assertEqual(result["verdict"], "DENY")
        self.assertIn(
            {"rel_path": "rules.txt", "status": "modified"}, result["findings"]
        )
        self.assertIn("modified", result["codes"])

    def test_missing_file_detected(self):
        tmp, root = self.make_tree()
        self.addCleanup(tmp.cleanup)
        manifest = integrity.build_file_manifest(root, ["rules.txt", "policy.txt"])
        os.remove(os.path.join(root, "policy.txt"))
        result = integrity.verify_file_manifest(root, manifest)
        self.assertEqual(result["verdict"], "DENY")
        self.assertIn(
            {"rel_path": "policy.txt", "status": "missing"}, result["findings"]
        )
        self.assertIn("missing", result["codes"])

    def test_traversal_and_absolute_paths_rejected_by_build(self):
        tmp, root = self.make_tree()
        self.addCleanup(tmp.cleanup)
        bad_paths = [
            "../outside.txt",
            "nested/../../outside.txt",
            os.path.abspath(os.path.join(root, "rules.txt")),
            "C:/Windows/win.ini",
            "C:\\Windows\\win.ini",
            "/etc/passwd",
            "missing.txt",
        ]
        for rel in bad_paths:
            with self.assertRaises(ValueError, msg=rel):
                integrity.build_file_manifest(root, [rel])

    def test_traversal_rejected_by_verify(self):
        tmp, root = self.make_tree()
        self.addCleanup(tmp.cleanup)
        files = {"rules.txt": hashlib.sha256(b"rule one\n").hexdigest()}
        manifest = {
            "root_tag": "local",
            "files": files,
            "manifest_hash": canonical_files_hash(files),
        }
        result = integrity.verify_file_manifest(root, manifest)
        self.assertEqual(result["verdict"], "ALLOW")

        bad_files = dict(files)
        bad_files["../secret.txt"] = "0" * 64
        bad_manifest = {
            "root_tag": "local",
            "files": bad_files,
            "manifest_hash": canonical_files_hash(bad_files),
        }
        bad = integrity.verify_file_manifest(root, bad_manifest)
        self.assertEqual(bad["verdict"], "DENY")
        self.assertIn(
            {"rel_path": "../secret.txt", "status": "traversal_rejected"},
            bad["findings"],
        )
        absolute_files = dict(files)
        absolute_files[os.path.abspath(os.path.join(root, "rules.txt"))] = "0" * 64
        absolute_manifest = {
            "root_tag": "local",
            "files": absolute_files,
            "manifest_hash": canonical_files_hash(absolute_files),
        }
        absolute = integrity.verify_file_manifest(root, absolute_manifest)
        self.assertEqual(absolute["verdict"], "DENY")
        self.assertIn("traversal_rejected", absolute["codes"])

    def test_manifest_hash_mismatch_detected(self):
        tmp, root = self.make_tree()
        self.addCleanup(tmp.cleanup)
        manifest = integrity.build_file_manifest(root, ["rules.txt"])
        manifest["manifest_hash"] = "0" * 64
        result = integrity.verify_file_manifest(root, manifest)
        self.assertEqual(result["verdict"], "DENY")
        self.assertIn("manifest_hash_mismatch", result["codes"])

    def test_signature_required_and_verified(self):
        tmp, root = self.make_tree()
        self.addCleanup(tmp.cleanup)
        manifest = integrity.build_file_manifest(root, ["rules.txt"], key=TEST_KEY)
        self.assertIn("signature", manifest)
        ok = integrity.verify_file_manifest(
            root, manifest, key=TEST_KEY, require_signature=True
        )
        self.assertEqual(ok["verdict"], "ALLOW")
        bad_key = integrity.verify_file_manifest(
            root, manifest, key="different-synthetic-key-0002", require_signature=True
        )
        self.assertEqual(bad_key["verdict"], "DENY")
        self.assertIn("signature_invalid", bad_key["codes"])
        unsigned = integrity.build_file_manifest(root, ["rules.txt"])
        missing_sig = integrity.verify_file_manifest(
            root, unsigned, key=TEST_KEY, require_signature=True
        )
        self.assertEqual(missing_sig["verdict"], "DENY")
        self.assertIn("signature_invalid", missing_sig["codes"])
        tampered = dict(manifest)
        tampered["signature"] = "0" * 64
        rejected = integrity.verify_file_manifest(
            root, tampered, key=TEST_KEY, require_signature=True
        )
        self.assertEqual(rejected["verdict"], "DENY")
        self.assertIn("signature_invalid", rejected["codes"])

    def test_short_key_rejected(self):
        tmp, root = self.make_tree()
        self.addCleanup(tmp.cleanup)
        with self.assertRaises(ValueError):
            integrity.build_file_manifest(root, ["rules.txt"], key="short")


class LedgerTests(unittest.TestCase):
    def make_ledger(self, count=2, key=None):
        entries = []
        for index in range(count):
            entries = integrity.append_ledger_entry(
                entries,
                {"type": "audit", "index": index},
                key=key,
            )
        return entries

    def test_append_and_verify_pass(self):
        entries = self.make_ledger(2)
        self.assertEqual(entries[0]["prev_hash"], "0" * 64)
        self.assertEqual(entries[1]["prev_hash"], entries[0]["entry_hash"])
        self.assertEqual([e["seq"] for e in entries], [0, 1])
        result = integrity.verify_ledger(entries)
        self.assertEqual(result["verdict"], "ALLOW")
        self.assertIsNone(result["broken_at"])
        empty = integrity.verify_ledger([])
        self.assertEqual(empty["verdict"], "ALLOW")
        self.assertIsNone(empty["broken_at"])

    def test_append_is_pure(self):
        original = self.make_ledger(1)
        snapshot = json.loads(json.dumps(original))
        new_entries = integrity.append_ledger_entry(
            original, {"type": "audit", "index": 1}
        )
        self.assertEqual(original, snapshot)
        self.assertEqual(len(new_entries), 2)
        self.assertIsNot(original, new_entries)

    def test_tampered_event_denied(self):
        entries = self.make_ledger(2)
        entries[0]["event"]["index"] = 99
        result = integrity.verify_ledger(entries)
        self.assertEqual(result["verdict"], "DENY")
        self.assertEqual(result["broken_at"], 0)
        self.assertIn("entry_hash_mismatch", result["codes"])

    def test_deleted_middle_entry_denied(self):
        entries = self.make_ledger(3)
        del entries[1]
        result = integrity.verify_ledger(entries)
        self.assertEqual(result["verdict"], "DENY")
        self.assertEqual(result["broken_at"], 1)
        self.assertTrue(result["codes"])

    def test_swapped_entries_denied(self):
        entries = self.make_ledger(2)
        entries[0], entries[1] = entries[1], entries[0]
        result = integrity.verify_ledger(entries)
        self.assertEqual(result["verdict"], "DENY")
        self.assertEqual(result["broken_at"], 0)
        self.assertTrue(result["codes"])

    def test_wrong_prev_hash_denied(self):
        entries = self.make_ledger(2)
        entries[1]["prev_hash"] = "f" * 64
        result = integrity.verify_ledger(entries)
        self.assertEqual(result["verdict"], "DENY")
        self.assertEqual(result["broken_at"], 1)
        self.assertIn("prev_hash_mismatch", result["codes"])

    def test_signatures_verified_and_invalid_signature_denied(self):
        entries = self.make_ledger(2, key=TEST_KEY)
        ok = integrity.verify_ledger(entries, key=TEST_KEY, require_signature=True)
        self.assertEqual(ok["verdict"], "ALLOW")
        entries[1]["signature"] = "0" * 64
        bad = integrity.verify_ledger(entries, key=TEST_KEY, require_signature=True)
        self.assertEqual(bad["verdict"], "DENY")
        self.assertEqual(bad["broken_at"], 1)
        self.assertIn("signature_invalid", bad["codes"])
        unsigned = self.make_ledger(2)
        missing = integrity.verify_ledger(
            unsigned, key=TEST_KEY, require_signature=True
        )
        self.assertEqual(missing["verdict"], "DENY")
        self.assertEqual(missing["broken_at"], 0)
        self.assertIn("signature_invalid", missing["codes"])

    def test_invalid_input_fail_closed(self):
        for bad in ("not-a-list", [1], [{}]):
            result = integrity.verify_ledger(bad)
            self.assertEqual(result["verdict"], "DENY", bad)
        with self.assertRaises(ValueError):
            integrity.append_ledger_entry([], {"type": "x"}, key="short")

    def test_tail_truncation_detected_via_expected_len(self):
        entries = self.make_ledger(3)
        truncated = entries[:-1]
        self.assertEqual(integrity.verify_ledger(truncated)["verdict"], "ALLOW")
        denied = integrity.verify_ledger(truncated, expected_len=3)
        self.assertEqual(denied["verdict"], "DENY")
        self.assertIn("ledger_length_mismatch_possible_truncation", denied["codes"])
        ok = integrity.verify_ledger(entries, expected_len=3)
        self.assertEqual(ok["verdict"], "ALLOW")

    def test_tail_truncation_detected_via_expected_head_hash(self):
        entries = self.make_ledger(3)
        truncated = entries[:-1]
        expected_head = entries[-1]["entry_hash"]
        denied = integrity.verify_ledger(
            truncated, expected_head_hash=expected_head
        )
        self.assertEqual(denied["verdict"], "DENY")
        self.assertIn("ledger_head_hash_mismatch", denied["codes"])
        ok = integrity.verify_ledger(entries, expected_head_hash=expected_head)
        self.assertEqual(ok["verdict"], "ALLOW")
        genesis = integrity.verify_ledger(
            [], expected_len=0, expected_head_hash="0" * 64
        )
        self.assertEqual(genesis["verdict"], "ALLOW")

    def test_demo_is_deterministic_allow(self):
        first = integrity.demo()
        second = integrity.demo()
        self.assertEqual(first, second)
        result = integrity.verify_ledger(first["entries"])
        self.assertEqual(result["verdict"], "ALLOW")
        json.dumps(first)


class HardeningTests(unittest.TestCase):
    def make_tree(self):
        tmp = tempfile.TemporaryDirectory()
        root = tmp.name
        with open(os.path.join(root, "rules.txt"), "wb") as handle:
            handle.write(b"rule one\n")
        with open(os.path.join(root, "target.txt"), "wb") as handle:
            handle.write(b"target data\n")
        return tmp, root

    def make_manifest(self, files):
        return {
            "root_tag": "local",
            "files": files,
            "manifest_hash": canonical_files_hash(files),
        }

    def test_empty_file_manifest_denied(self):
        tmp, root = self.make_tree()
        self.addCleanup(tmp.cleanup)
        manifest = self.make_manifest({})
        result = integrity.verify_file_manifest(root, manifest)
        self.assertEqual(result["verdict"], "DENY")
        self.assertIn("empty_file_manifest", result["codes"])

    def test_windows_and_control_path_abuse_denied(self):
        tmp, root = self.make_tree()
        self.addCleanup(tmp.cleanup)
        digest = hashlib.sha256(b"rule one\n").hexdigest()
        bad_names = [
            "rules.txt:evil",
            "rules.txt.",
            "rules.txt ",
            "CON.txt",
            "nul",
            "rules\x01.txt",
        ]
        for name in bad_names:
            with self.subTest(name=name):
                manifest = self.make_manifest({name: digest})
                result = integrity.verify_file_manifest(root, manifest)
                self.assertEqual(result["verdict"], "DENY")
                self.assertIn("traversal_rejected", result["codes"])

    def test_symlink_to_file_inside_root_denied(self):
        tmp, root = self.make_tree()
        self.addCleanup(tmp.cleanup)
        link_path = os.path.join(root, "link.txt")
        try:
            os.symlink(os.path.join(root, "target.txt"), link_path)
        except OSError:
            self.skipTest("OS refuses symlink creation without privilege")
        digest = hashlib.sha256(b"target data\n").hexdigest()
        manifest = self.make_manifest({"link.txt": digest})
        result = integrity.verify_file_manifest(root, manifest)
        self.assertEqual(result["verdict"], "DENY")
        self.assertIn("traversal_rejected", result["codes"])

    def test_invalid_expected_len_rejected(self):
        entries = integrity.append_ledger_entry([], {"type": "audit"})
        for bad in (True, False, -1):
            with self.subTest(bad=bad):
                result = integrity.verify_ledger(entries, expected_len=bad)
                self.assertEqual(result["verdict"], "DENY")
                self.assertIn("invalid_expected_len", result["codes"])

    def test_nan_rejected_in_event_and_canonical(self):
        with self.assertRaises(ValueError):
            integrity._canonical_json({"x": float("nan")})
        with self.assertRaises(ValueError):
            integrity.append_ledger_entry([], {"x": float("nan")})
        with self.assertRaises(ValueError):
            integrity.append_ledger_entry([], {"x": float("inf")})

    def test_weak_keys_rejected(self):
        tmp, root = self.make_tree()
        self.addCleanup(tmp.cleanup)
        weak_keys = [
            " " * 20,
            "a" * 20,
            "ab" * 10,
            "abc" * 8,
        ]
        for key in weak_keys:
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    integrity.build_file_manifest(root, ["rules.txt"], key=key)
                result = integrity.verify_ledger(
                    integrity.append_ledger_entry([], {"type": "audit"}),
                    key=key,
                    require_signature=True,
                )
                self.assertEqual(result["verdict"], "DENY")
                self.assertIn("signature_invalid", result["codes"])


if __name__ == "__main__":
    unittest.main()
