#!/usr/bin/env python3
"""One-command local setup, check, and file-sealing helper for muse-shield.

Stdlib-only, fail-closed, zero network calls. Secrets are kept outside git
repositories and written with restricted permissions on POSIX.
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import re
import secrets
import sys
from pathlib import Path

from shield import identity, integrity

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")
_SECRET_KEY_LEN = 48  # token_urlsafe(48) -> 64 chars, 384 bits
_DEFAULT_TZ = "America/Bogota"
_DEFAULT_SCOPES = "personal,general"
_DEFAULT_SCRIPTS = "LATIN"
_DEFAULT_OUT_DIR = "~/workspace/muse-shield-local"
_PROTECTED_FILES = ("secret.key", "canary.txt", "manifest.json", "manifest.sig")


def _default_out_dir() -> Path:
    return Path(_DEFAULT_OUT_DIR).expanduser()


def _emit(payload: dict) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


def _deny(message: str, **extra) -> dict:
    payload = {
        "verdict": "DENY",
        "status": "DENY",
        "error": message,
        "freeze_memory": True,
    }
    payload.update(extra)
    return payload


def _ensure_outside_git_repo(out_dir: Path) -> None:
    """Refuse any directory that is itself or sits inside a git repository."""
    raw = str(out_dir)
    if "\n" in raw or "\r" in raw or "\x00" in raw:
        raise ValueError("out_dir contains illegal control characters")
    resolved = Path(out_dir).expanduser().resolve()
    candidates = [resolved] + list(resolved.parents)
    for candidate in candidates:
        git_marker = candidate / ".git"
        if git_marker.exists() or git_marker.is_symlink():
            raise ValueError("refusing to store secrets inside a git repository")


def _write_secret_file(
    path: Path, content: str, harden_parent: bool = True
) -> None:
    """Write a secret file without ever exposing world-readable permissions."""
    path = Path(path)
    if path.is_symlink():
        raise OSError("refusing to write through a symlink")
    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        if harden_parent:
            os.chmod(parent, 0o700)
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(str(path), flags, 0o600)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                fd = -1
                handle.write(content)
        finally:
            if fd != -1:
                os.close(fd)
        os.chmod(str(path), 0o600)
        if harden_parent:
            os.chmod(str(parent), 0o700)
    else:
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)


def _validate_slug(value: str, label: str) -> str:
    if not isinstance(value, str) or not _SLUG_RE.fullmatch(value):
        raise ValueError(
            f"{label} must match ^[a-z0-9][a-z0-9_-]{{1,63}}$ (lowercase)"
        )
    return value


def _parse_csv(value: str, label: str) -> list[str]:
    parts = [part.strip() for part in value.split(",")]
    if not parts or any(not part for part in parts):
        raise ValueError(f"{label} must be a non-empty comma-separated list")
    return parts


def _shell_single_quote(value: str) -> str:
    return "'" + value.replace("'", "'\"'\"'") + "'"


def _json_text(value) -> str:
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def _read_required_text(path: Path, label: str) -> str:
    if not path.is_file():
        raise ValueError(f"missing required file: {label}")
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"unreadable required file: {label}") from exc
    if not text.strip():
        raise ValueError(f"empty required file: {label}")
    return text


def _reject_json_constant(token: str):
    raise ValueError(f"disallowed JSON constant: {token}")


def _parse_json_file(path: Path, label: str):
    if not path.is_file():
        raise ValueError(f"missing required file: {label}")
    try:
        return json.loads(
            path.read_text(encoding="utf-8"),
            parse_constant=_reject_json_constant,
        )
    except (OSError, ValueError) as exc:
        raise ValueError(f"malformed JSON file: {label}") from exc


def _safe_email_hashes(emails: list[str]) -> list[str]:
    hashes: list[str] = []
    for email in emails:
        digest = identity.hash_value(email)
        if digest not in hashes:
            hashes.append(digest)
    return hashes


def _init_self_test(manifest: dict, signature: str, key: str, canary: str) -> bool:
    observed_ok = {
        "owner_id": manifest["owner_id"],
        "scope": manifest["allowed_scopes"][0],
        "timezone": manifest["expected_timezone"],
        "email_hashes": list(manifest["allowed_email_hashes"]),
        "canary_token": canary,
        "identity_text": [],
        "linked_account_ids": [manifest["owner_id"]],
    }
    result_ok = identity.check(
        {
            "manifest": manifest,
            "signature": signature,
            "require_signature": True,
            "observed": observed_ok,
        },
        key=key,
    )
    if result_ok.get("verdict") != "ALLOW" or not result_ok.get(
        "signature_verified"
    ):
        return False

    tampered = copy.deepcopy(manifest)
    tampered["owner_id"] = "tampered-owner"
    observed_bad = {
        "owner_id": manifest["owner_id"],
        "scope": manifest["allowed_scopes"][0],
        "timezone": manifest["expected_timezone"],
        "email_hashes": [],
        "canary_token": canary,
        "identity_text": ["\u05e9\u05dc\u05d5\u05dd"],
        "linked_account_ids": [],
    }
    result_bad = identity.check(
        {
            "manifest": tampered,
            "signature": signature,
            "require_signature": True,
            "observed": observed_bad,
        },
        key=key,
    )
    return result_bad.get("verdict") == "DENY"


def _cmd_init(args: argparse.Namespace) -> int:
    out_dir = Path(args.out_dir).expanduser()
    try:
        _ensure_outside_git_repo(out_dir)
        owner_id = _validate_slug(args.owner_id, "owner_id")
        timezone = (args.timezone or "").strip()
        if not timezone:
            raise ValueError("timezone must be non-empty")
        scopes = _parse_csv(args.scopes, "scopes")
        scopes = [_validate_slug(scope, "scope") for scope in scopes]
        scripts = _parse_csv(args.scripts, "scripts")
        for script in scripts:
            if script not in identity.SCRIPT_NAMES:
                raise ValueError(f"unknown script: {script}")
        email_hashes = _safe_email_hashes(list(args.email or []))
    except ValueError as exc:
        _emit(_deny(str(exc)))
        return 20

    out_dir = out_dir.resolve()
    existing = [name for name in _PROTECTED_FILES if (out_dir / name).exists()]
    if existing and not args.force:
        _emit(_deny("refusing to overwrite existing shield files without --force"))
        return 20

    key = secrets.token_urlsafe(_SECRET_KEY_LEN)
    canary = "canary-" + secrets.token_hex(16)
    manifest = {
        "owner_id": owner_id,
        "expected_timezone": timezone,
        "allowed_scopes": scopes,
        "allowed_scripts": scripts,
        "allowed_email_hashes": email_hashes,
        "canary_token_hash": identity.hash_value(canary),
    }
    signature = identity.sign_manifest(manifest, key)
    bundle = {
        "manifest": manifest,
        "signature": signature,
        "require_signature": True,
    }
    secret_path = out_dir / "secret.key"
    env_path = out_dir / "env.sh"
    env_text = (
        "#!/usr/bin/env sh\n"
        f"export SHIELD_KEY=\"$(cat {_shell_single_quote(secret_path.as_posix())})\"\n"
    )
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(str(out_dir), 0o700)
        _write_secret_file(secret_path, key)
        _write_secret_file(out_dir / "canary.txt", canary)
        _write_secret_file(out_dir / "manifest.json", _json_text(manifest))
        _write_secret_file(out_dir / "manifest.sig", signature)
        _write_secret_file(out_dir / "identity_bundle.json", _json_text(bundle))
        _write_secret_file(env_path, env_text)
        if os.name == "posix":
            os.chmod(str(out_dir), 0o700)
    except OSError as exc:
        _emit(_deny(f"failed to write shield files: {type(exc).__name__}"))
        return 20

    if not _init_self_test(manifest, signature, key, canary):
        _emit(_deny("self-test failed; shield files are not trusted"))
        return 20

    _emit(
        {
            "status": "OK",
            "self_test": "PASS",
            "out_dir": str(out_dir),
            "files": {
                "secret_key": str(secret_path),
                "canary": str(out_dir / "canary.txt"),
                "manifest": str(out_dir / "manifest.json"),
                "signature": str(out_dir / "manifest.sig"),
                "identity_bundle": str(out_dir / "identity_bundle.json"),
                "env": str(env_path),
            },
            "metadata": {
                "owner_id": owner_id,
                "expected_timezone": timezone,
                "allowed_scopes": scopes,
                "allowed_scripts": scripts,
            },
            "emails_hashed_count": len(email_hashes),
        }
    )
    return 0


def _load_state(out_dir: Path):
    _ensure_outside_git_repo(out_dir)
    key = _read_required_text(out_dir / "secret.key", "secret.key").strip()
    canary = _read_required_text(out_dir / "canary.txt", "canary.txt").strip()
    manifest = _parse_json_file(out_dir / "manifest.json", "manifest.json")
    signature = _read_required_text(out_dir / "manifest.sig", "manifest.sig").strip()
    if not isinstance(manifest, dict):
        raise ValueError("manifest.json must contain a JSON object")
    return key, canary, manifest, signature


def _cmd_check(args: argparse.Namespace) -> int:
    out_dir = Path(args.out_dir).expanduser()
    try:
        key, canary, manifest, signature = _load_state(out_dir)
        scopes = manifest.get("allowed_scopes")
        if not isinstance(scopes, list) or not scopes or not isinstance(scopes[0], str):
            raise ValueError("manifest allowed_scopes is missing or malformed")
        owner_id = (
            args.owner_id if args.owner_id is not None else manifest.get("owner_id")
        )
        scope = args.scope if args.scope is not None else scopes[0]
        timezone = (
            args.timezone
            if args.timezone is not None
            else manifest.get("expected_timezone")
        )
        email_hashes = _safe_email_hashes(list(args.email or []))
    except ValueError as exc:
        _emit(_deny(str(exc)))
        return 20

    observed = {
        "owner_id": owner_id,
        "scope": scope,
        "timezone": timezone,
        "email_hashes": email_hashes,
        "canary_token": canary,
        "identity_text": list(args.identity_text or []),
        "linked_account_ids": list(args.linked_account or []),
    }
    result = identity.check(
        {
            "manifest": manifest,
            "signature": signature,
            "require_signature": True,
            "observed": observed,
        },
        key=key,
    )
    _emit(result)
    verdict = result.get("verdict")
    if verdict == "ALLOW":
        return 0
    if verdict == "QUARANTINE":
        return 10
    return 20


def _cmd_seal_files(args: argparse.Namespace) -> int:
    out_dir = Path(args.out_dir).expanduser()
    output = Path(args.output).expanduser() if args.output else out_dir / "file_manifest.json"
    try:
        _ensure_outside_git_repo(out_dir)
        key = _read_required_text(out_dir / "secret.key", "secret.key").strip()
        manifest = integrity.build_file_manifest(args.root, args.rel_paths, key=key)
        harden_parent = output.expanduser().resolve().parent == out_dir.resolve()
        _write_secret_file(output, _json_text(manifest), harden_parent=harden_parent)
        reloaded = json.loads(output.read_text(encoding="utf-8"))
    except (ValueError, OSError) as exc:
        _emit(_deny(f"seal-files failed: {type(exc).__name__}: {exc}"))
        return 20

    verdict = integrity.verify_file_manifest(
        args.root, reloaded, key=key, require_signature=True
    )
    _emit(
        {
            "verdict": verdict.get("verdict"),
            "codes": verdict.get("codes", []),
            "findings": verdict.get("findings", []),
            "files_checked": verdict.get("files_checked", 0),
            "output": str(output),
            "signature_verified": verdict.get("verdict") == "ALLOW",
        }
    )
    return 0 if verdict.get("verdict") == "ALLOW" else 20


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="muse-shield local setup, verification, and file sealing"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    init_p = sub.add_parser("init", help="create per-person local shield secrets")
    init_p.add_argument("--owner-id", required=True)
    init_p.add_argument("--timezone", default=_DEFAULT_TZ)
    init_p.add_argument("--email", action="append", default=[])
    init_p.add_argument("--scopes", default=_DEFAULT_SCOPES)
    init_p.add_argument("--scripts", default=_DEFAULT_SCRIPTS)
    init_p.add_argument("--out-dir", default=_DEFAULT_OUT_DIR)
    init_p.add_argument("--force", action="store_true", default=False)
    init_p.set_defaults(func=_cmd_init)

    check_p = sub.add_parser("check", help="verify local shield state fail-closed")
    check_p.add_argument("--out-dir", default=_DEFAULT_OUT_DIR)
    check_p.add_argument("--owner-id", default=None)
    check_p.add_argument("--scope", default=None)
    check_p.add_argument("--timezone", default=None)
    check_p.add_argument("--identity-text", action="append", default=[])
    check_p.add_argument("--linked-account", action="append", default=[])
    check_p.add_argument("--email", action="append", default=[])
    check_p.set_defaults(func=_cmd_check)

    seal_p = sub.add_parser("seal-files", help="build and verify a signed file manifest")
    seal_p.add_argument("--out-dir", default=_DEFAULT_OUT_DIR)
    seal_p.add_argument("--root", required=True)
    seal_p.add_argument("--output", default=None)
    seal_p.add_argument("rel_paths", nargs="+")
    seal_p.set_defaults(func=_cmd_seal_files)
    return parser


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    commands = {"init", "check", "seal-files", "-h", "--help"}
    if raw and raw[0] not in commands and any(
        item == "--owner-id" or item.startswith("--owner-id=") for item in raw
    ):
        raw = ["init"] + raw
    parser = _build_parser()
    args = parser.parse_args(raw)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
