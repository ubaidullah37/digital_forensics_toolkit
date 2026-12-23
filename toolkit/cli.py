"""Command-line interface for the Digital Forensics Toolkit.

Usage:
    python -m toolkit.cli hash <file> [--algo md5,sha256]
    python -m toolkit.cli verify <file> <expected> [--algo sha256]
    python -m toolkit.cli identify <file>
    python -m toolkit.cli exif <file>

Exit codes: 0 on success (or hash match), 1 on hash mismatch,
2 on file or usage errors.
"""

from __future__ import annotations

import argparse
import sys
from typing import Sequence

from .exif import extract_exif
from .hashing import hash_file, verify_hash
from .signatures import identify_file


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="toolkit",
        description="Digital Forensics Toolkit: hashing, file identification, "
        "and JPEG EXIF extraction.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    hash_parser = subparsers.add_parser(
        "hash", help="Compute file hashes (default: md5, sha1, sha256)."
    )
    hash_parser.add_argument("file", help="Path to the file to hash.")
    hash_parser.add_argument(
        "--algo",
        default="md5,sha1,sha256",
        help="Comma-separated hash algorithms, e.g. md5,sha256.",
    )

    verify_parser = subparsers.add_parser(
        "verify", help="Verify a file against an expected hash."
    )
    verify_parser.add_argument("file", help="Path to the file to verify.")
    verify_parser.add_argument("expected", help="Expected hex digest.")
    verify_parser.add_argument(
        "--algo", default="sha256", help="Hash algorithm (default: sha256)."
    )

    identify_parser = subparsers.add_parser(
        "identify",
        help="Identify a file's real type from its magic bytes and warn "
        "if the extension does not match.",
    )
    identify_parser.add_argument("file", help="Path to the file to identify.")

    exif_parser = subparsers.add_parser(
        "exif", help="Extract EXIF metadata from a JPEG file."
    )
    exif_parser.add_argument("file", help="Path to the JPEG file.")

    return parser


def _cmd_hash(args: argparse.Namespace) -> int:
    algorithms = [name.strip() for name in args.algo.split(",") if name.strip()]
    digests = hash_file(args.file, algorithms=algorithms)
    for algorithm, digest in digests.items():
        print(f"{algorithm}: {digest}")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    if verify_hash(args.file, args.expected, algorithm=args.algo):
        print("MATCH")
        return 0
    print("MISMATCH")
    return 1


def _cmd_identify(args: argparse.Namespace) -> int:
    result = identify_file(args.file)
    print(f"Detected type: {result['detected_type']}")
    extension = result["extension"] or "(none)"
    print(f"Extension: {extension}")
    if result["mismatch"]:
        print(
            "WARNING: extension does not match the detected file type; "
            "the file may have been renamed or disguised."
        )
    return 0


def _cmd_exif(args: argparse.Namespace) -> int:
    metadata = extract_exif(args.file)
    if not metadata:
        print("No EXIF fields found.")
        return 0
    for key, value in metadata.items():
        print(f"{key}: {value}")
    return 0


_COMMANDS = {
    "hash": _cmd_hash,
    "verify": _cmd_verify,
    "identify": _cmd_identify,
    "exif": _cmd_exif,
}


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return its exit code."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        return _COMMANDS[args.command](args)
    except FileNotFoundError:
        print(f"Error: file not found: {args.file}", file=sys.stderr)
        return 2
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
