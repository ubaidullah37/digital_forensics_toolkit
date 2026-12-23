"""Digital Forensics Toolkit.

A small, dependency-free Python toolkit for everyday forensic triage:
streaming file hashing, magic-byte file identification, and JPEG EXIF
extraction (including GPS coordinates).
"""

from .exif import extract_exif
from .hashing import hash_file, verify_hash
from .signatures import identify_file

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "extract_exif",
    "hash_file",
    "identify_file",
    "verify_hash",
]
