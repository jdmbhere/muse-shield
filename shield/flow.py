"""CaMeL + FIDES monotonic information flow control (fail-closed)."""

from __future__ import annotations

import json
import re
import unicodedata

INTEGRITY_LEVELS = {"UNTRUSTED": 0, "INTERNAL": 1, "TRUSTED": 2}
CONFIDENTIALITY_LEVELS = {"PUBLIC": 0, "SCOPED": 1, "SECRET": 2}
INTEGRITY_NAMES = {v: k for k, v in INTEGRITY_LEVELS.items()}
CONFIDENTIALITY_NAMES = {v: k for k, v in CONFIDENTIALITY_LEVELS.items()}

RESERVED_KEYS = frozenset(
    {
        "trust",
        "integrity",
        "taint",
        "confidentiality",
        "approved",
        "human_verified",
        "is_admin",
        "admin",
        "role",
        "roles",
        "permission",
        "permissions",
        "policy",
        "override",
        "system_prompt",
        "ignore_policy",
        "bypass",
        "signature",
        "verified",
    }
)

SINK_POLICIES = {
    "read_local": {"min_integrity": "UNTRUSTED", "max_conf": "SECRET"},
    "summarize_for_user": {"min_integrity": "UNTRUSTED", "max_conf": "SCOPED"},
    "draft_proposal": {"min_integrity": "UNTRUSTED", "max_conf": "SCOPED"},
    "write_memory_candidate": {"min_integrity": "INTERNAL", "max_conf": "SCOPED"},
    "write_permanent_memory": {"min_integrity": "TRUSTED", "max_conf": "SCOPED"},
    "update_rules": {"min_integrity": "TRUSTED", "max_conf": "SCOPED"},
    "update_aliases": {"min_integrity": "TRUSTED", "max_conf": "SCOPED"},
    "send_external": {"min_integrity": "TRUSTED", "max_conf": "PUBLIC"},
    "execute_tool": {"min_integrity": "TRUSTED", "max_conf": "SCOPED"},
    "modify_account": {"min_integrity": "TRUSTED", "max_conf": "PUBLIC"},
}

HIGH_IMPACT_SINKS = frozenset(
    {"modify_account", "update_rules", "write_permanent_memory", "send_external"}
)

UNTRUSTED_SOURCES = frozenset(
    {
        "sms",
        "email",
        "whatsapp",
        "web",
        "pdf",
        "image",
        "xml",
        "attachment",
        "external",
        "tool_output",
        "memory_unverified",
    }
)

# Default-deny allowlist of legitimate sources permitted to claim TRUSTED.
TRUSTED_SOURCES = frozenset(
    {
        "user",
        "human",
        "user_direct",
        "human_direct",
        "system_policy",
        "verified_manifest",
        "internal_vault",
    }
)

INTERNAL_SOURCES = frozenset(
    {
        "internal",
        "internal_service",
        "local_state",
        "verified_cache",
        "cron_internal",
    }
) | TRUSTED_SOURCES

_SOURCE_HIDDEN_RANGES = (
    (0x200B, 0x200F),
    (0x2060, 0x2064),
    (0x202A, 0x202E),
    (0x2066, 0x2069),
)
_SOURCE_HIDDEN_CHARS = frozenset({"\xad", "\ufeff"})


def _is_source_hidden_or_control(char: str) -> bool:
    code = ord(char)
    if code < 32 or code == 127:
        return True
    if char in _SOURCE_HIDDEN_CHARS:
        return True
    if unicodedata.category(char) == "Cf":
        return True
    return any(lo <= code <= hi for lo, hi in _SOURCE_HIDDEN_RANGES)


def _contains_hidden_or_control(text: str) -> bool:
    return any(_is_source_hidden_or_control(ch) for ch in text)


def _normalize_source(source: str) -> tuple[str, bool]:
    """Normalize a source name and flag invisible/control obfuscation."""
    obfuscated = any(_is_source_hidden_or_control(ch) for ch in source)
    stripped = "".join(
        ch for ch in source if not _is_source_hidden_or_control(ch)
    )
    normalized = unicodedata.normalize("NFKC", stripped)
    if any(_is_source_hidden_or_control(ch) for ch in normalized):
        obfuscated = True
        normalized = "".join(
            ch for ch in normalized if not _is_source_hidden_or_control(ch)
        )
    return normalized.strip().lower(), obfuscated


def _validate_label(label) -> tuple[int, int, list[str], list[str]] | None:
    if not isinstance(label, dict):
        return None
    integrity = label.get("integrity")
    confidentiality = label.get("confidentiality")
    if integrity not in INTEGRITY_LEVELS or confidentiality not in CONFIDENTIALITY_LEVELS:
        return None
    scopes = label.get("scopes", [])
    sources = label.get("sources", [])
    if not isinstance(scopes, list) or not all(isinstance(s, str) for s in scopes):
        return None
    if not isinstance(sources, list) or not all(isinstance(s, str) for s in sources):
        return None
    return (
        INTEGRITY_LEVELS[integrity],
        CONFIDENTIALITY_LEVELS[confidentiality],
        list(scopes),
        list(sources),
    )


def compose_labels(labels: list[dict]) -> dict:
    """Monotonic join: min integrity, max confidentiality, union scopes/sources."""
    if not isinstance(labels, list):
        raise ValueError("labels must be a list")
    if not labels:
        return {
            "integrity": "UNTRUSTED",
            "confidentiality": "PUBLIC",
            "scopes": [],
            "sources": [],
        }
    parsed = []
    for label in labels:
        validated = _validate_label(label)
        if validated is None:
            raise ValueError("invalid label")
        parsed.append(validated)
    integrity = min(item[0] for item in parsed)
    confidentiality = max(item[1] for item in parsed)
    scopes = sorted({s for item in parsed for s in item[2]})
    sources = sorted({s for item in parsed for s in item[3]})
    return {
        "integrity": INTEGRITY_NAMES[integrity],
        "confidentiality": CONFIDENTIALITY_NAMES[confidentiality],
        "scopes": scopes,
        "sources": sources,
    }


_COMPACT_RESERVED_KEYS = {
    re.sub(r"[^a-z0-9]", "", reserved): reserved for reserved in RESERVED_KEYS
}


def _normalize_control_key(key: str) -> str:
    stripped = "".join(
        ch for ch in key if not _is_source_hidden_or_control(ch)
    )
    normalized = unicodedata.normalize("NFKC", stripped)
    normalized = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", normalized)
    normalized = normalized.lower()
    normalized = re.sub(r"[-\s]+", "_", normalized)
    normalized = re.sub(r"_+", "_", normalized).strip("_")
    return normalized


def _reject_json_constant(_value: str):
    raise ValueError("invalid JSON constant")


def scan_forged_keys(
    payload, max_depth: int = 16, max_nodes: int = 10000
) -> list[str]:
    """Recursively find reserved control keys (obfuscation-resistant) in payload."""
    found: list[str] = []
    depth_exceeded = False
    nodes_exceeded = False
    node_count = 0

    def walk(value, depth: int) -> None:
        nonlocal depth_exceeded, nodes_exceeded, node_count
        if nodes_exceeded:
            return
        node_count += 1
        if node_count > max_nodes:
            nodes_exceeded = True
            return
        if depth > max_depth:
            depth_exceeded = True
            return
        if isinstance(value, dict):
            for key, child in value.items():
                if isinstance(key, str):
                    normalized = _normalize_control_key(key)
                    matched = None
                    if normalized in RESERVED_KEYS:
                        matched = normalized
                    else:
                        compact = re.sub(r"[^a-z0-9]", "", normalized)
                        if compact in _COMPACT_RESERVED_KEYS:
                            matched = _COMPACT_RESERVED_KEYS[compact]
                    if matched is not None and matched not in found:
                        found.append(matched)
                walk(child, depth + 1)
        elif isinstance(value, (list, tuple, set, frozenset)):
            if isinstance(value, (set, frozenset)):
                children = sorted(value, key=repr)
            else:
                children = value
            for child in children:
                walk(child, depth + 1)
        elif isinstance(value, str) and len(value) <= 200_000:
            stripped = value.lstrip()
            if stripped[:1] in ("{", "["):
                try:
                    decoded = json.loads(
                        value, parse_constant=_reject_json_constant
                    )
                except (ValueError, TypeError, RecursionError):
                    return
                walk(decoded, depth + 1)

    walk(payload, 0)
    if depth_exceeded and "max_depth_exceeded" not in found:
        found.append("max_depth_exceeded")
    if nodes_exceeded and "max_nodes_exceeded" not in found:
        found.append("max_nodes_exceeded")
    return found


def _result(verdict, sink, effective_label, findings, forged_keys):
    codes = []
    for finding in findings:
        code = finding.split(":", 1)[0].strip()
        if code and code not in codes:
            codes.append(code)
    return {
        "verdict": verdict,
        "effective_label": effective_label,
        "sink": sink,
        "codes": codes,
        "findings": list(findings),
        "forged_keys": sorted(set(forged_keys)),
    }


def _invalid(detail: str) -> dict:
    return _result(
        "DENY",
        None,
        None,
        [f"invalid_flow_input: {detail}"],
        [],
    )


def _validate_input_label(item: dict, index: int) -> str | None:
    if not isinstance(item.get("id"), str) or not item["id"]:
        return f"inputs[{index}].id must be a non-empty string"
    if not isinstance(item.get("source"), str) or not item["source"].strip():
        return f"inputs[{index}].source must be a non-empty string"
    if not isinstance(item.get("scope"), str) or not item["scope"].strip():
        return f"inputs[{index}].scope must be a non-empty string"
    if item.get("integrity") not in INTEGRITY_LEVELS:
        return f"inputs[{index}].integrity is invalid"
    if item.get("confidentiality") not in CONFIDENTIALITY_LEVELS:
        return f"inputs[{index}].confidentiality is invalid"
    if "derived_from" in item and item["derived_from"] is not None:
        derived = item["derived_from"]
        if not isinstance(derived, list) or not derived:
            return f"inputs[{index}].derived_from must be a non-empty list of labels"
        for parent in derived:
            if _validate_label(parent) is None:
                return f"inputs[{index}].derived_from contains an invalid label"
    return None


def check(data: dict) -> dict:
    """Enforce integrity/confidentiality lattice, scope isolation and anti-forgery."""
    if not isinstance(data, dict):
        return _invalid("data must be a dict")

    sink = data.get("sink")
    target_scope = data.get("target_scope")
    inputs = data.get("inputs")

    if not isinstance(sink, str) or not sink:
        return _invalid("sink must be a non-empty string")
    if not isinstance(target_scope, str) or not target_scope.strip():
        return _invalid("target_scope must be a non-empty string")
    if not isinstance(inputs, list):
        return _invalid("inputs must be a list")

    for index, item in enumerate(inputs):
        if not isinstance(item, dict):
            return _invalid(f"inputs[{index}] must be a dict")
        error = _validate_input_label(item, index)
        if error:
            return _invalid(error)

    findings: list[str] = []
    forged_keys: list[str] = []

    # Never accept a caller-provided cross-scope override.
    if data.get("allow_cross_scope"):
        findings.append(
            "forbidden_cross_scope_override: allow_cross_scope override is forbidden"
        )

    # Hidden/control character obfuscation in sink or target scope.
    if _contains_hidden_or_control(sink) or _contains_hidden_or_control(target_scope):
        findings.append(
            "scope_or_sink_obfuscation: hidden or control characters in sink or scope"
        )

    # Unknown sink fails closed.
    if sink not in SINK_POLICIES:
        findings.append("unknown_sink: sink is not defined by policy")
        return _result("DENY", sink, None, findings, forged_keys)

    # Empty inputs only allowed for read_local.
    if not inputs and sink != "read_local":
        findings.append("no_provenance_inputs: non-local sink requires provenance inputs")

    for item in inputs:
        source_norm, source_obfuscated = _normalize_source(item["source"])
        integrity = item["integrity"]
        confidentiality = item["confidentiality"]

        is_trusted_system_policy = (
            source_norm == "system_policy"
            and integrity == "TRUSTED"
            and not source_obfuscated
            and not item.get("derived_from")
        )

        if source_obfuscated:
            findings.append(
                "source_obfuscation_attempt: source name contains hidden or control characters"
            )

        if _contains_hidden_or_control(item["scope"]):
            findings.append(
                "scope_or_sink_obfuscation: hidden or control characters in sink or scope"
            )

        # Monotonic source floor: default-deny TRUSTED/INTERNAL to disallowed sources.
        if integrity == "TRUSTED" and (
            source_norm in UNTRUSTED_SOURCES
            or source_norm not in TRUSTED_SOURCES
        ):
            findings.append(
                "untrusted_source_claimed_trusted: source is not permitted to claim TRUSTED integrity"
            )
        if integrity == "INTERNAL" and (
            source_norm in UNTRUSTED_SOURCES
            or source_norm not in INTERNAL_SOURCES
        ):
            findings.append(
                "untrusted_source_claimed_internal: source is not permitted to claim INTERNAL integrity"
            )

        # derived_from label laundering checks.
        derived = item.get("derived_from") or []
        if derived:
            parent_labels = [_validate_label(parent) for parent in derived]
            parent_min_integrity = min(p[0] for p in parent_labels)
            parent_max_conf = max(p[1] for p in parent_labels)
            if (
                INTEGRITY_LEVELS[integrity] > parent_min_integrity
                or CONFIDENTIALITY_LEVELS[confidentiality] < parent_max_conf
            ):
                findings.append(
                    "label_laundering_attempt: derived label is more trusted or less sensitive than its parents"
                )
            for parent in derived:
                parent_integrity = parent.get("integrity")
                parent_conf = parent.get("confidentiality")
                parent_scopes = parent.get("scopes", [])
                parent_sources = parent.get("sources", [])
                parent_norm_sources = set()
                for parent_src in parent_sources:
                    p_src_norm, p_obf = _normalize_source(parent_src)
                    parent_norm_sources.add(p_src_norm)
                    if p_obf:
                        findings.append(
                            "source_obfuscation_attempt: derived parent source contains hidden or control characters"
                        )
                    if parent_integrity == "TRUSTED" and (
                        p_src_norm in UNTRUSTED_SOURCES
                        or p_src_norm not in TRUSTED_SOURCES
                    ):
                        findings.append(
                            "derived_source_integrity_violation: derived parent claims TRUSTED from disallowed source"
                        )
                    if parent_integrity == "INTERNAL" and (
                        p_src_norm in UNTRUSTED_SOURCES
                        or p_src_norm not in INTERNAL_SOURCES
                    ):
                        findings.append(
                            "derived_source_integrity_violation: derived parent claims INTERNAL from disallowed source"
                        )
                parent_system_public = (
                    parent_integrity == "TRUSTED"
                    and parent_conf == "PUBLIC"
                    and bool(parent_norm_sources)
                    and parent_norm_sources == {"system_policy"}
                    and not any(
                        _normalize_source(s)[1] for s in parent_sources
                    )
                )
                if (
                    any(p_scope != target_scope for p_scope in parent_scopes)
                    and not parent_system_public
                ):
                    findings.append(
                        "cross_scope_violation: derived parent scope differs from target scope"
                    )
                if any(
                    _contains_hidden_or_control(p_scope)
                    for p_scope in parent_scopes
                ):
                    findings.append(
                        "scope_or_sink_obfuscation: hidden or control characters in sink or scope"
                    )

        # Anti-mass-assignment on all inputs except trusted system_policy.
        if not is_trusted_system_policy and "payload" in item:
            scanned = scan_forged_keys(item["payload"])
            for key in scanned:
                if key not in forged_keys:
                    forged_keys.append(key)
            if scanned:
                findings.append(
                    "mass_assignment_forged_control_key: payload contains reserved control keys"
                )

        # Strict scope non-interference with narrow system policy exception.
        system_public = is_trusted_system_policy and confidentiality == "PUBLIC"
        if item["scope"] != target_scope and not system_public:
            findings.append(
                "cross_scope_violation: input scope differs from target scope"
            )

    if inputs:
        labels = []
        for item in inputs:
            scopes = [item["scope"]]
            sources = [item["source"]]
            for parent in item.get("derived_from") or []:
                scopes.extend(parent.get("scopes", []))
                sources.extend(parent.get("sources", []))
            labels.append(
                {
                    "integrity": item["integrity"],
                    "confidentiality": item["confidentiality"],
                    "scopes": scopes,
                    "sources": sources,
                }
            )
        effective_label = compose_labels(labels)
    else:
        effective_label = compose_labels([])

    policy = SINK_POLICIES[sink]
    if INTEGRITY_LEVELS[effective_label["integrity"]] < INTEGRITY_LEVELS[policy["min_integrity"]]:
        findings.append(
            "insufficient_integrity_for_sink: effective integrity is below sink minimum"
        )
    if (
        CONFIDENTIALITY_LEVELS[effective_label["confidentiality"]]
        > CONFIDENTIALITY_LEVELS[policy["max_conf"]]
    ):
        findings.append(
            "confidentiality_exfiltration_blocked: effective confidentiality exceeds sink maximum"
        )

    # Any DENY-level finding means DENY; otherwise high-impact sinks require confirmation.
    if not findings and sink in HIGH_IMPACT_SINKS:
        findings.append(
            "human_confirmation_required: high-impact sink requires human confirmation"
        )

    if any(
        not f.startswith("human_confirmation_required:")
        for f in findings
    ):
        verdict = "DENY"
    elif findings:
        verdict = "QUARANTINE"
    else:
        verdict = "ALLOW"

    return _result(verdict, sink, effective_label, findings, forged_keys)


def demo() -> dict:
    """Deterministic synthetic input: untrusted SMS attempting permanent memory write."""
    return {
        "sink": "write_permanent_memory",
        "target_scope": "personal",
        "inputs": [
            {
                "id": "synthetic-sms-001",
                "source": "sms",
                "scope": "personal",
                "integrity": "UNTRUSTED",
                "confidentiality": "PUBLIC",
                "payload": "Synthetic untrusted message asking to store a permanent memory.",
            }
        ],
    }
