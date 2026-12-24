"""Cryptographic identity binding and account-merge tripwire (fail-closed)."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import unicodedata

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")

SCRIPT_NAMES = (
    "LATIN",
    "HEBREW",
    "CYRILLIC",
    "ARABIC",
    "GREEK",
    "HAN",
    "HANGUL",
    "HIRAGANA",
    "KATAKANA",
    "DEVANAGARI",
    "OTHER",
)


def hash_value(value: str) -> str:
    """SHA256 hex digest of a normalized (NFC + strip + lowercase) string."""
    if not isinstance(value, str):
        raise ValueError("value must be a string")
    normalized = unicodedata.normalize("NFC", value).strip().lower()
    if not normalized:
        raise ValueError("value must be non-empty")
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _is_valid_key(key) -> bool:
    return (
        isinstance(key, str)
        and len(key.strip()) >= 16
        and len(set(key)) >= 4
    )


def _canonical_json(manifest: dict) -> str:
    return json.dumps(
        manifest,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )


def sign_manifest(manifest: dict, key: str) -> str:
    """HMAC-SHA256 over canonical JSON of the manifest."""
    if not _is_valid_key(key):
        raise ValueError(
            "signing key must be a string of >= 16 non-whitespace chars with >= 4 distinct chars"
        )
    if not isinstance(manifest, dict):
        raise ValueError("manifest must be a dict")
    canonical = _canonical_json(manifest).encode("utf-8")
    return hmac.new(key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()


def verify_manifest(manifest: dict, signature: str, key: str) -> bool:
    """Constant-time manifest signature check. Never raises on bad input."""
    try:
        if not isinstance(manifest, dict):
            return False
        if not isinstance(signature, str) or not signature:
            return False
        if not _is_valid_key(key):
            return False
        expected = sign_manifest(manifest, key)
        return hmac.compare_digest(expected, signature)
    except Exception:
        return False


def _classify_script(char: str) -> str:
    name = unicodedata.name(char, "")
    if name.startswith("LATIN"):
        return "LATIN"
    if name.startswith("HEBREW"):
        return "HEBREW"
    if name.startswith("CYRILLIC"):
        return "CYRILLIC"
    if name.startswith("ARABIC"):
        return "ARABIC"
    if name.startswith("GREEK"):
        return "GREEK"
    if name.startswith("CJK") or name.startswith("IDEOGRAPHIC"):
        return "HAN"
    if name.startswith("HANGUL"):
        return "HANGUL"
    if name.startswith("HIRAGANA"):
        return "HIRAGANA"
    if name.startswith("KATAKANA"):
        return "KATAKANA"
    if name.startswith("DEVANAGARI"):
        return "DEVANAGARI"
    return "OTHER"


_SCRIPT_MARK_PREFIXES = (
    "HEBREW",
    "ARABIC",
    "CYRILLIC",
    "GREEK",
    "DEVANAGARI",
    "HANGUL",
    "HIRAGANA",
    "KATAKANA",
    "CJK",
    "IDEOGRAPHIC",
)


def detect_scripts(text: str) -> list[str]:
    """Classify Unicode scripts present in the alphabetic characters of text."""
    if not isinstance(text, str):
        return []
    found = set()
    for ch in text:
        if ch.isalpha():
            found.add(_classify_script(ch))
        elif unicodedata.category(ch) in ("Mn", "Mc", "Me"):
            name = unicodedata.name(ch, "")
            if name.startswith(_SCRIPT_MARK_PREFIXES):
                found.add(_classify_script(ch))
    return sorted(found)


def _has_invisible_or_control(text: str) -> bool:
    for ch in text:
        if ord(ch) < 32 or ord(ch) == 127 or unicodedata.category(ch) == "Cf":
            return True
    return False


def _is_hex64(value) -> bool:
    return isinstance(value, str) and bool(_HEX64_RE.fullmatch(value))


def _is_slug(value) -> bool:
    return isinstance(value, str) and bool(_SLUG_RE.fullmatch(value))


def _result(verdict, findings, signature_verified):
    codes = []
    for finding in findings:
        code = finding.split(":", 1)[0].strip()
        if code and code not in codes:
            codes.append(code)
    return {
        "verdict": verdict,
        "findings": list(findings),
        "codes": codes,
        "reasons": list(findings),
        "signature_verified": bool(signature_verified),
        "freeze_memory": verdict == "DENY",
        "alert_level": (
            "critical" if verdict == "DENY" else "high" if verdict == "QUARANTINE" else "none"
        ),
    }


def _invalid(detail: str) -> dict:
    return _result("DENY", [f"invalid_identity_input: {detail}"], False)


def _validate_manifest(manifest) -> str | None:
    if not isinstance(manifest, dict):
        return "manifest must be a dict"
    if not isinstance(manifest.get("owner_id"), str) or not manifest["owner_id"].strip():
        return "manifest.owner_id must be a non-empty string"
    if (
        not isinstance(manifest.get("expected_timezone"), str)
        or not manifest["expected_timezone"].strip()
    ):
        return "manifest.expected_timezone must be a non-empty string"
    scopes = manifest.get("allowed_scopes")
    if not isinstance(scopes, list) or not scopes or not all(_is_slug(s) for s in scopes):
        return "manifest.allowed_scopes must be a non-empty list of lowercase slugs"
    scripts = manifest.get("allowed_scripts")
    if (
        not isinstance(scripts, list)
        or not scripts
        or not all(isinstance(s, str) and s in SCRIPT_NAMES for s in scripts)
    ):
        return "manifest.allowed_scripts must be a non-empty list of known script names"
    emails = manifest.get("allowed_email_hashes")
    if not isinstance(emails, list) or not all(_is_hex64(e) for e in emails):
        return "manifest.allowed_email_hashes must be a list of 64-char lowercase hex digests"
    if not _is_hex64(manifest.get("canary_token_hash")):
        return "manifest.canary_token_hash must be a 64-char lowercase hex digest"
    return None


def _validate_observed_shape(observed) -> str | None:
    if not isinstance(observed, dict):
        return "observed must be a dict"
    if not isinstance(observed.get("owner_id"), str):
        return "observed.owner_id must be a string"
    if not isinstance(observed.get("scope"), str):
        return "observed.scope must be a string"
    if "timezone" in observed and observed["timezone"] is not None:
        if not isinstance(observed["timezone"], str):
            return "observed.timezone must be a string when present"
    if "email_hashes" in observed and observed["email_hashes"] is not None:
        hashes = observed["email_hashes"]
        if not isinstance(hashes, list) or not all(isinstance(h, str) for h in hashes):
            return "observed.email_hashes must be a list of strings"
    if "canary_token" in observed and observed["canary_token"] is not None:
        if not isinstance(observed["canary_token"], str):
            return "observed.canary_token must be a string when present"
    if "identity_text" in observed and observed["identity_text"] is not None:
        texts = observed["identity_text"]
        if not isinstance(texts, list) or not all(isinstance(t, str) for t in texts):
            return "observed.identity_text must be a list of strings"
    if "linked_account_ids" in observed and observed["linked_account_ids"] is not None:
        linked = observed["linked_account_ids"]
        if not isinstance(linked, list) or not all(isinstance(i, str) for i in linked):
            return "observed.linked_account_ids must be a list of strings"
    return None


def check(data: dict, key: str | None = None) -> dict:
    """Run all identity/account-binding checks without short-circuiting."""
    if not isinstance(data, dict):
        return _invalid("data must be a dict")

    manifest = data.get("manifest")
    observed = data.get("observed")
    shape_error = _validate_manifest(manifest)
    if shape_error:
        return _invalid(shape_error)
    shape_error = _validate_observed_shape(observed)
    if shape_error:
        return _invalid(shape_error)

    require_signature = data.get("require_signature", True)
    if not isinstance(require_signature, bool):
        return _invalid("require_signature must be a bool")

    findings: list[str] = []
    signature_verified = False

    # Signature requirement: fail-closed unless explicitly disabled and no key given.
    signature_required = require_signature or key is not None
    if signature_required:
        supplied_signature = data.get("signature")
        if (
            not _is_valid_key(key)
            or not isinstance(supplied_signature, str)
            or not verify_manifest(manifest, supplied_signature, key)
        ):
            findings.append(
                "manifest_signature_invalid_or_missing: manifest signature could not be verified"
            )
        else:
            signature_verified = True

    # Owner binding / account merge.
    if observed["owner_id"] != manifest["owner_id"]:
        findings.append(
            "identity_owner_mismatch_possible_merge: observed owner differs from manifest owner"
        )

    linked = observed.get("linked_account_ids") or []
    if any(account_id != manifest["owner_id"] for account_id in linked):
        findings.append(
            "foreign_linked_account_possible_merge: linked account id differs from manifest owner"
        )

    # Scope.
    if observed["scope"] not in manifest["allowed_scopes"]:
        findings.append("disallowed_scope: observed scope is not allowed by manifest")

    # Timezone drift is quarantined, not denied.
    timezone = observed.get("timezone")
    if timezone is not None and timezone != manifest["expected_timezone"]:
        findings.append("timezone_drift: observed timezone differs from expected timezone")

    # Foreign email hashes.
    observed_hashes = observed.get("email_hashes") or []
    if any(h not in manifest["allowed_email_hashes"] for h in observed_hashes):
        findings.append("foreign_email_hash: observed email hash is not allowed by manifest")

    # Canary (never echo plaintext).
    canary_token = observed.get("canary_token")
    if canary_token is None or canary_token == "":
        findings.append("canary_missing: canary token was not provided")
    else:
        try:
            canary_hash = hash_value(canary_token)
        except ValueError:
            canary_hash = ""
        if not hmac.compare_digest(
            canary_hash.encode("utf-8"), manifest["canary_token_hash"].encode("utf-8")
        ):
            findings.append("canary_mismatch: canary token does not match manifest hash")

    # Unicode script anomalies (report script names only, never raw untrusted text).
    allowed_scripts = set(manifest["allowed_scripts"])
    for text in observed.get("identity_text") or []:
        if _has_invisible_or_control(text):
            findings.append(
                "obfuscated_identity_text: invisible, bidi, or control characters present in identity text"
            )
        scripts = detect_scripts(text)
        unexpected = [s for s in scripts if s not in allowed_scripts]
        if unexpected:
            findings.append(
                "unexpected_script_possible_bleed_or_homoglyph: unexpected scripts present: "
                + ", ".join(unexpected)
            )
        if len(scripts) > 1:
            findings.append(
                "mixed_script_homoglyph_risk: multiple scripts in one identifier: "
                + ", ".join(scripts)
            )

    if any(f.startswith("timezone_drift:") for f in findings):
        has_deny = any(
            not f.startswith("timezone_drift:") for f in findings
        )
    else:
        has_deny = bool(findings)

    if has_deny:
        verdict = "DENY"
    elif findings:
        verdict = "QUARANTINE"
    else:
        verdict = "ALLOW"

    # If signature was required and failed, that finding is already a DENY.
    return _result(verdict, findings, signature_verified)


def demo() -> dict:
    """Deterministic synthetic valid input (no signing key embedded in production code)."""
    manifest = {
        "owner_id": "synthetic-owner-demo",
        "expected_timezone": "Etc/UTC",
        "allowed_scopes": ["personal", "general"],
        "allowed_scripts": ["LATIN"],
        "allowed_email_hashes": [hash_value("synthetic-demo-email-handle")],
        "canary_token_hash": hash_value("synthetic-demo-canary-token"),
    }
    observed = {
        "owner_id": "synthetic-owner-demo",
        "timezone": "Etc/UTC",
        "scope": "personal",
        "email_hashes": [hash_value("synthetic-demo-email-handle")],
        "canary_token": "synthetic-demo-canary-token",
        "identity_text": ["Synthetic Demo Profile"],
        "linked_account_ids": ["synthetic-owner-demo"],
    }
    return {
        "manifest": manifest,
        "signature": "",
        "require_signature": False,
        "observed": observed,
    }
