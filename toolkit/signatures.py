"""Magic-byte file type identification.

Detects the real type of a file from its leading bytes and flags when the
file extension does not match the detected type -- a common sign of a
renamed or disguised file.
"""

from __future__ import annotations

from pathlib import Path
from typing import Callable, Union

PathLike = Union[str, Path]

# How many leading bytes are read for identification. The longest check
# (MP4 ``ftyp`` box) needs 12 bytes; 64 leaves comfortable headroom.
_HEADER_SIZE = 64


def _starts_with(*magics: bytes) -> Callable[[bytes], bool]:
    """Build a checker that matches any of the given byte prefixes."""

    def check(header: bytes) -> bool:
        return any(header.startswith(magic) for magic in magics)

    return check


def _is_mp4(header: bytes) -> bool:
    """MP4 files carry an ``ftyp`` box type at byte offset 4."""
    return len(header) >= 12 and header[4:8] == b"ftyp"


# Each entry: (detected type name, accepted extensions, header checker).
# Extensions are lowercase and without the leading dot.
_SIGNATURES: list[tuple[str, frozenset[str], Callable[[bytes], bool]]] = [
    ("JPEG image", frozenset({"jpg", "jpeg", "jpe"}), _starts_with(b"\xff\xd8\xff")),
    (
        "PNG image",
        frozenset({"png"}),
        _starts_with(b"\x89PNG\r\n\x1a\n"),
    ),
    ("GIF image", frozenset({"gif"}), _starts_with(b"GIF87a", b"GIF89a")),
    ("PDF document", frozenset({"pdf"}), _starts_with(b"%PDF-")),
    (
        "ZIP archive",
        frozenset({"zip", "jar", "docx", "xlsx", "pptx", "apk", "epub"}),
        _starts_with(b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"),
    ),
    ("ELF executable", frozenset({"elf", "so", "o", "bin"}), _starts_with(b"\x7fELF")),
    (
        "PE executable (Windows)",
        frozenset({"exe", "dll", "sys", "scr", "ocx"}),
        _starts_with(b"MZ"),
    ),
    (
        "SQLite database",
        frozenset({"sqlite", "sqlite3", "db"}),
        _starts_with(b"SQLite format 3\x00"),
    ),
    ("MP4 video", frozenset({"mp4", "m4v", "mov"}), _is_mp4),
    (
        "RAR archive",
        frozenset({"rar"}),
        _starts_with(b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00"),
    ),
    ("7z archive", frozenset({"7z"}), _starts_with(b"7z\xbc\xaf'\x1c")),
    ("GZIP archive", frozenset({"gz", "gzip", "tgz"}), _starts_with(b"\x1f\x8b")),
]


def identify_file(path: PathLike) -> dict[str, object]:
    """Identify a file's type from its magic bytes.

    Returns:
        A dict with:
            ``path``: the path as given, as a string.
            ``detected_type``: human-readable type name, or ``"Unknown"``
                when no signature matches (including empty files).
            ``extension``: the file's lowercase extension without the dot,
                or ``""`` when the file has no extension.
            ``mismatch``: True when a type was detected and the extension
                is present but is not a known extension for that type.

    Raises:
        OSError: If the file cannot be read.
    """
    file_path = Path(path)
    extension = file_path.suffix.lower().lstrip(".")

    with open(file_path, "rb") as handle:
        header = handle.read(_HEADER_SIZE)

    detected_type = "Unknown"
    mismatch = False
    if header:
        for name, extensions, check in _SIGNATURES:
            if check(header):
                detected_type = name
                mismatch = bool(extension) and extension not in extensions
                break

    return {
        "path": str(path),
        "detected_type": detected_type,
        "extension": extension,
        "mismatch": mismatch,
    }
