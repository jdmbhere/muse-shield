"""SHA256 file manifest sealing and tamper-evident hash-chained audit ledger.

Pure deterministic functions, stdlib-only, fail-closed.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import re
import stat

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_GENESIS = "0" * 64
_WIN_RESERVED = frozenset(
    {"con", "prn", "aux", "nul"}
    | {f"com{i}" for i in range(1, 10)}
    | {f"lpt{i}" for i in range(1, 10)}
)


def _canonical_json(value) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _is_valid_key(key) -> bool:
    return (
        isinstance(key, str)
        and len(key.strip()) >= 16
        and len(set(key)) >= 4
    )


def _validate_key(key) -> None:
    if not _is_valid_key(key):
        raise ValueError(
            "signing key must be a string of length >= 16 with >= 4 distinct characters"
        )


def _safe_rel_path(rel_path) -> str:
    if not isinstance(rel_path, str):
        return ""
    cleaned = "".join(
        ch for ch in rel_path if not (ord(ch) < 32 or ord(ch) == 127)
    )
    return cleaned[:256]


def _sign_payload(payload: dict, key: str) -> str:
    canonical = _canonical_json(payload).encode("utf-8")
    return hmac.new(key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()


def _manifest_payload(manifest: dict) -> dict:
    return {
        "root_tag": manifest.get("root_tag"),
        "files": manifest.get("files"),
        "manifest_hash": manifest.get("manifest_hash"),
    }


def _normalize_rel_path(root_real: str, rel_path: str) -> str:
    """Validate and normalize a relative path; reject traversal/escapes."""
    if not isinstance(rel_path, str) or not rel_path:
        raise ValueError("relative path must be a non-empty string")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in rel_path):
        raise ValueError("relative path contains control character")
    if ":" in rel_path:
        raise ValueError("relative path contains colon")
    if (
        rel_path.startswith("/")
        or rel_path.startswith("\\")
        or os.path.isabs(rel_path)
    ):
        raise ValueError("absolute path rejected")
    if re.match(r"^[A-Za-z]:", rel_path):
        raise ValueError("drive-letter path rejected")

    parts = [part for part in re.split(r"[\\/]+", rel_path) if part not in ("", ".")]
    if not parts:
        raise ValueError("empty relative path")
    if any(part == ".." for part in parts):
        raise ValueError("path traversal rejected")
    for part in parts:
        if part.endswith(".") or part.endswith(" "):
            raise ValueError("trailing dot or space rejected")
        if part.split(".", 1)[0].lower() in _WIN_RESERVED:
            raise ValueError("reserved device name rejected")

    cur = root_real
    for part in parts:
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            raise ValueError("symlink rejected")

    candidate = os.path.join(root_real, *parts)
    target_real = os.path.realpath(candidate)
    try:
        common = os.path.commonpath([root_real, target_real])
    except ValueError as exc:
        raise ValueError("path escapes root") from exc
    if common != root_real:
        raise ValueError("path escapes root")
    return "/".join(parts)


def _hash_file(path: str) -> str:
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        raise OSError("not a regular file")
    digest = hashlib.sha256()
    if hasattr(os, "O_NOFOLLOW"):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError("not a regular file")
            with os.fdopen(fd, "rb") as handle:
                fd = -1
                while True:
                    chunk = handle.read(65536)
                    if not chunk:
                        break
                    digest.update(chunk)
        finally:
            if fd != -1:
                os.close(fd)
    else:
        with open(path, "rb") as handle:
            while True:
                chunk = handle.read(65536)
                if not chunk:
                    break
                digest.update(chunk)
    return digest.hexdigest()


def build_file_manifest(
    root: str, rel_paths: list[str], key: str | None = None
) -> dict:
    """Build a SHA256 manifest for critical files under root."""
    if not isinstance(root, str) or not root:
        raise ValueError("root must be a non-empty string")
    if not isinstance(rel_paths, list) or not all(
        isinstance(item, str) for item in rel_paths
    ):
        raise ValueError("rel_paths must be a list of strings")
    if key is not None:
        _validate_key(key)

    root_real = os.path.realpath(root)
    if not os.path.isdir(root_real):
        raise ValueError("root must be an existing directory")

    files: dict[str, str] = {}
    for rel_path in rel_paths:
        normalized = _normalize_rel_path(root_real, rel_path)
        target = os.path.join(root_real, *normalized.split("/"))
        if not os.path.isfile(target):
            raise ValueError(f"file missing or not regular: {normalized}")
        files[normalized] = _hash_file(target)

    manifest = {
        "root_tag": "local",
        "files": files,
        "manifest_hash": _sha256_text(_canonical_json(files)),
    }
    if key is not None:
        manifest["signature"] = _sign_payload(_manifest_payload(manifest), key)
    return manifest


def verify_file_manifest(
    root: str,
    manifest: dict,
    key: str | None = None,
    require_signature: bool = False,
) -> dict:
    """Verify a file manifest fail-closed; report only rel_path + status."""
    codes: list[str] = []
    findings: list[dict] = []

    def add_finding(rel_path: str, status: str) -> None:
        finding = {"rel_path": rel_path, "status": status}
        if finding not in findings:
            findings.append(finding)
        if status not in codes:
            codes.append(status)

    def finish(files_checked: int = 0) -> dict:
        return {
            "verdict": "ALLOW" if not findings else "DENY",
            "root_tag": "local",
            "codes": codes,
            "findings": findings,
            "files_checked": files_checked,
        }

    if not isinstance(root, str) or not root:
        add_finding("", "manifest_hash_mismatch")
        return finish()
    root_real = os.path.realpath(root)
    if not os.path.isdir(root_real):
        add_finding("", "missing")
        return finish()

    if not isinstance(manifest, dict):
        add_finding("", "manifest_hash_mismatch")
        return finish()

    files = manifest.get("files")
    files_valid = isinstance(files, dict) and all(
        isinstance(rel, str)
        and isinstance(digest, str)
        and _HEX64_RE.match(digest)
        for rel, digest in (files.items() if isinstance(files, dict) else [])
    )
    if not files_valid:
        add_finding("", "manifest_hash_mismatch")
        files = {}
    elif len(files) == 0:
        add_finding("", "empty_file_manifest")

    if manifest.get("root_tag") != "local":
        add_finding("", "manifest_hash_mismatch")

    # Manifest hash integrity.
    if files_valid:
        expected_manifest_hash = _sha256_text(_canonical_json(files))
        stored_manifest_hash = manifest.get("manifest_hash")
        if not isinstance(stored_manifest_hash, str) or not hmac.compare_digest(
            expected_manifest_hash, stored_manifest_hash
        ):
            add_finding("", "manifest_hash_mismatch")
    else:
        add_finding("", "manifest_hash_mismatch")

    # Signature verification.
    if key is not None and not _is_valid_key(key):
        add_finding("", "signature_invalid")
    elif require_signature and key is None:
        add_finding("", "signature_invalid")
    elif key is not None:
        signature = manifest.get("signature")
        expected_signature = _sign_payload(_manifest_payload(manifest), key)
        if not isinstance(signature, str) or not hmac.compare_digest(
            expected_signature, signature
        ):
            add_finding("", "signature_invalid")

    if not files_valid:
        return finish(0)

    for rel_path, expected_digest in files.items():
        safe_rel = _safe_rel_path(rel_path)
        try:
            normalized = _normalize_rel_path(root_real, rel_path)
        except ValueError:
            add_finding(safe_rel, "traversal_rejected")
            continue
        target = os.path.join(root_real, *normalized.split("/"))
        if os.path.islink(target):
            add_finding(safe_rel, "traversal_rejected")
            continue
        if not os.path.isfile(target):
            add_finding(safe_rel, "missing")
            continue
        try:
            actual_digest = _hash_file(target)
        except OSError:
            add_finding(safe_rel, "missing")
            continue
        if not hmac.compare_digest(actual_digest, expected_digest):
            add_finding(safe_rel, "modified")

    return finish(len(files))


def _ledger_entry_hash(seq, prev_hash, event) -> str:
    payload = {"seq": seq, "prev_hash": prev_hash, "event": event}
    return _sha256_text(_canonical_json(payload))


def _ledger_signature(entry_hash: str, key: str) -> str:
    return hmac.new(
        key.encode("utf-8"), entry_hash.encode("utf-8"), hashlib.sha256
    ).hexdigest()


def append_ledger_entry(
    entries: list[dict], event: dict, key: str | None = None
) -> list[dict]:
    """Return a new ledger list with a hash-chained entry appended (pure)."""
    if not isinstance(entries, list):
        raise ValueError("entries must be a list")
    if not isinstance(event, dict):
        raise ValueError("event must be a dict")
    if key is not None:
        _validate_key(key)

    if entries:
        last = entries[-1]
        if not isinstance(last, dict) or not isinstance(
            last.get("entry_hash"), str
        ):
            raise ValueError("existing ledger tail is malformed")
        prev_hash = last["entry_hash"]
    else:
        prev_hash = _GENESIS

    seq = len(entries)
    try:
        event_copy = copy.deepcopy(event)
        entry_hash = _ledger_entry_hash(seq, prev_hash, event_copy)
    except (TypeError, ValueError) as exc:
        raise ValueError("event is not JSON-serializable") from exc

    entry = {
        "seq": seq,
        "prev_hash": prev_hash,
        "event": event_copy,
        "entry_hash": entry_hash,
    }
    if key is not None:
        entry["signature"] = _ledger_signature(entry_hash, key)

    return list(entries) + [entry]


def verify_ledger(
    entries: list[dict],
    key: str | None = None,
    require_signature: bool = False,
    expected_len: int | None = None,
    expected_head_hash: str | None = None,
) -> dict:
    """Verify seq, prev_hash chaining, entry hashes, and optional signatures."""
    codes: list[str] = []
    broken_at = None
    entries_verified = 0

    def add_code(code: str, index) -> None:
        nonlocal broken_at
        if code not in codes:
            codes.append(code)
        if broken_at is None:
            broken_at = index

    def finish() -> dict:
        return {
            "verdict": "ALLOW" if not codes else "DENY",
            "codes": codes,
            "broken_at": broken_at,
            "entries_verified": entries_verified,
        }

    if not isinstance(entries, list):
        add_code("invalid_ledger_input", 0)
        return finish()

    key_invalid = key is not None and not _is_valid_key(key)
    if key_invalid:
        add_code("signature_invalid", 0 if entries else None)
    if require_signature and key is None:
        add_code("signature_invalid", 0 if entries else None)
    if key_invalid or (require_signature and key is None):
        return finish()

    if expected_len is not None:
        if (
            isinstance(expected_len, bool)
            or not isinstance(expected_len, int)
            or expected_len < 0
        ):
            add_code("invalid_expected_len", 0)
        elif len(entries) != expected_len:
            add_code(
                "ledger_length_mismatch_possible_truncation",
                len(entries),
            )

    if expected_head_hash is not None:
        if entries:
            last = entries[-1]
            actual_head = last.get("entry_hash") if isinstance(last, dict) else None
        else:
            actual_head = _GENESIS
        if (
            not isinstance(actual_head, str)
            or not isinstance(expected_head_hash, str)
            or not hmac.compare_digest(actual_head, expected_head_hash)
        ):
            add_code(
                "ledger_head_hash_mismatch",
                len(entries) - 1 if entries else None,
            )

    if not entries:
        return finish()

    for index, entry in enumerate(entries):
        entries_verified += 1
        if not isinstance(entry, dict):
            add_code("invalid_ledger_entry", index)
            continue

        seq = entry.get("seq")
        if isinstance(seq, bool) or not isinstance(seq, int) or seq != index:
            add_code("seq_mismatch", index)

        if index == 0:
            expected_prev = _GENESIS
        else:
            previous = entries[index - 1]
            expected_prev = (
                previous.get("entry_hash") if isinstance(previous, dict) else None
            )
        prev_hash = entry.get("prev_hash")
        if not isinstance(prev_hash, str) or prev_hash != expected_prev:
            add_code("prev_hash_mismatch", index)

        event = entry.get("event")
        try:
            expected_hash = _ledger_entry_hash(seq, prev_hash, event)
            hash_ok = True
        except (TypeError, ValueError):
            expected_hash = ""
            hash_ok = False
        stored_hash = entry.get("entry_hash")
        if (
            not hash_ok
            or not isinstance(stored_hash, str)
            or not hmac.compare_digest(expected_hash, stored_hash)
        ):
            add_code("entry_hash_mismatch", index)

        if key is not None:
            signature = entry.get("signature")
            expected_signature = _ledger_signature(expected_hash, key)
            if not isinstance(signature, str) or not hmac.compare_digest(
                expected_signature, signature
            ):
                add_code("signature_invalid", index)

    return finish()


def demo() -> dict:
    """Deterministic synthetic 2-entry hash-chained ledger verification input."""
    entries: list[dict] = []
    entries = append_ledger_entry(
        entries, {"type": "synthetic_audit", "index": 0}
    )
    entries = append_ledger_entry(
        entries, {"type": "synthetic_audit", "index": 1}
    )
    return {"entries": entries, "key": None, "require_signature": False}


if __name__ == "__main__":
    print(json.dumps(demo(), indent=2, sort_keys=True))
