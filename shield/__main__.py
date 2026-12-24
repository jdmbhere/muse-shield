"""CLI for the Muse Shield fail-closed defense package.

Exit codes: 0=ALLOW, 10=QUARANTINE, 20=DENY, 2=invalid input/arguments.
Keys are read only from an environment variable named by --key-env.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

from shield import egress, engine, flow, identity, integrity

EXIT_CODES = {"ALLOW": 0, "QUARANTINE": 10, "DENY": 20}
_MAX_STDIN_CHARS = 2_000_000
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class _MissingOrInvalidKeyEnvError(Exception):
    pass


def _reject_json_constant(value):
    raise ValueError(f"invalid JSON constant: {value}")


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _emit(payload: dict) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


def _exit_code(result) -> int:
    if not isinstance(result, dict):
        return 20
    return EXIT_CODES.get(result.get("verdict"), 20)


def _resolve_key(args) -> str | None:
    if not args.key_env:
        return None
    value = os.environ.get(args.key_env)
    if (
        not isinstance(value, str)
        or len(value.strip()) < 16
        or len(set(value)) < 4
    ):
        raise _MissingOrInvalidKeyEnvError("missing or invalid key env")
    return value


def _example(command: str) -> dict:
    if command == "identity":
        return identity.demo()
    if command == "flow":
        return flow.demo()
    if command == "egress":
        return egress.demo()
    if command == "integrity":
        return integrity.demo()
    return engine.demo()


def _demo_result(
    command: str,
    key: str | None,
    root: str | None,
    expected_len: int | None = None,
    expected_head_hash: str | None = None,
) -> dict:
    if command == "identity":
        return identity.check(identity.demo(), key=key)
    if command == "flow":
        return flow.check(flow.demo())
    if command == "egress":
        return egress.check(egress.demo())
    if command == "integrity":
        demo_input = integrity.demo()
        return integrity.verify_ledger(
            demo_input["entries"],
            key=key,
            require_signature=bool(demo_input.get("require_signature", False))
            or key is not None,
            expected_len=expected_len,
            expected_head_hash=expected_head_hash,
        )
    return engine.evaluate(
        engine.demo(),
        key=key,
        root=root,
        expected_ledger_len=expected_len,
        expected_ledger_head_hash=expected_head_hash,
    )


def _stdin_result(
    command: str,
    data,
    key: str | None,
    root: str | None,
    expected_len: int | None = None,
    expected_head_hash: str | None = None,
) -> dict:
    if command == "identity":
        return identity.check(data, key=key)
    if command == "flow":
        return flow.check(data)
    if command == "egress":
        return egress.check(data)
    if command == "integrity":
        if not isinstance(data, dict):
            raise ValueError("integrity input must be a JSON object")
        require_signature = data.get("require_signature", False)
        if not isinstance(require_signature, bool):
            require_signature = True
        if "manifest" in data:
            if not isinstance(root, str) or not root:
                raise ValueError("manifest verification requires --root PATH")
            return integrity.verify_file_manifest(
                root,
                data["manifest"],
                key=key,
                require_signature=require_signature,
            )
        if "entries" in data:
            return integrity.verify_ledger(
                data["entries"],
                key=key,
                require_signature=require_signature or key is not None,
                expected_len=expected_len,
                expected_head_hash=expected_head_hash,
            )
        raise ValueError("integrity input requires 'entries' or 'manifest'")
    return engine.evaluate(
        data,
        key=key,
        root=root,
        expected_ledger_len=expected_len,
        expected_ledger_head_hash=expected_head_hash,
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m shield",
        description="Fail-closed local defense-in-depth gates for Muse Shield.",
    )
    parser.add_argument(
        "command",
        choices=("identity", "flow", "egress", "integrity", "evaluate"),
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--demo", action="store_true", help="run built-in synthetic demo")
    mode.add_argument(
        "--example", action="store_true", help="print editable synthetic example input"
    )
    parser.add_argument(
        "--key-env",
        metavar="VARNAME",
        help="read signing/verification key from environment variable VARNAME",
    )
    parser.add_argument(
        "--root",
        metavar="PATH",
        help="root directory for file manifest verification",
    )
    parser.add_argument(
        "--expected-len",
        type=int,
        default=None,
        help="expected ledger length anchor (detects tail truncation)",
    )
    parser.add_argument(
        "--expected-head-hash",
        default=None,
        help="expected ledger head entry_hash anchor (64-char lowercase hex)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.expected_len is not None and args.expected_len < 0:
        sys.stderr.write("error: --expected-len must be >= 0\n")
        return 2
    if args.expected_head_hash is not None and not _HEX64_RE.match(
        args.expected_head_hash
    ):
        sys.stderr.write(
            "error: --expected-head-hash must be 64-char lowercase hex\n"
        )
        return 2

    if args.example:
        _emit(_example(args.command))
        return 0

    try:
        key = _resolve_key(args)
    except _MissingOrInvalidKeyEnvError:
        _emit(
            {
                "verdict": "DENY",
                "codes": ["missing_or_invalid_key_env"],
                "findings": [
                    {
                        "gate": "cli",
                        "code": "missing_or_invalid_key_env",
                        "detail": "key environment variable is missing, empty, or too weak",
                    }
                ],
                "freeze_memory": True,
                "block_action": True,
                "alert_level": "critical",
            }
        )
        return 20

    root = args.root
    expected_len = args.expected_len
    expected_head_hash = args.expected_head_hash

    if args.demo:
        result = _demo_result(
            args.command, key, root, expected_len, expected_head_hash
        )
        _emit(result)
        return _exit_code(result)

    try:
        raw = sys.stdin.read(_MAX_STDIN_CHARS + 1)
    except UnicodeDecodeError:
        sys.stderr.write("error: stdin is not valid UTF-8\n")
        return 2
    except OSError:
        sys.stderr.write("error: failed to read stdin\n")
        return 2
    if len(raw) > _MAX_STDIN_CHARS:
        sys.stderr.write("error: stdin exceeds maximum allowed size\n")
        return 2
    try:
        data = json.loads(
            raw,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except (json.JSONDecodeError, ValueError):
        sys.stderr.write("error: invalid JSON on stdin\n")
        return 2

    try:
        result = _stdin_result(
            args.command, data, key, root, expected_len, expected_head_hash
        )
    except ValueError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2
    _emit(result)
    return _exit_code(result)


if __name__ == "__main__":
    raise SystemExit(main())
