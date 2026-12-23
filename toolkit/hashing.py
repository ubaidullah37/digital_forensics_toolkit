"""Streaming file hashing utilities.

Hashes are computed in chunks so that large evidence files never need to
be loaded into memory in full.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Iterable, Union

PathLike = Union[str, Path]

_CHUNK_SIZE = 1024 * 1024  # 1 MiB


def hash_file(
    path: PathLike,
    algorithms: Iterable[str] = ("md5", "sha1", "sha256"),
) -> dict[str, str]:
    """Compute one or more hashes of a file in a single streaming pass.

    Args:
        path: Path to the file to hash.
        algorithms: Iterable of hashlib algorithm names, e.g. ``"sha256"``.

    Returns:
        A dict mapping each algorithm name (lowercase) to its hex digest.

    Raises:
        ValueError: If an algorithm name is not supported by hashlib.
        OSError: If the file cannot be read.
    """
    hashers: dict[str, "hashlib._Hash"] = {}
    for algorithm in algorithms:
        name = algorithm.strip().lower()
        if not name:
            continue
        try:
            hashers[name] = hashlib.new(name)
        except (ValueError, TypeError) as exc:
            raise ValueError(f"Unsupported hash algorithm: {algorithm!r}") from exc
    if not hashers:
        raise ValueError("At least one hash algorithm is required.")

    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(_CHUNK_SIZE)
            if not chunk:
                break
            for hasher in hashers.values():
                hasher.update(chunk)

    return {name: hasher.hexdigest() for name, hasher in hashers.items()}


def verify_hash(
    path: PathLike,
    expected: str,
    algorithm: str = "sha256",
) -> bool:
    """Check whether a file's hash matches an expected hex digest.

    The comparison is case-insensitive and ignores surrounding whitespace
    in ``expected``.

    Returns:
        True if the computed digest matches ``expected``, otherwise False.
    """
    name = algorithm.strip().lower()
    actual = hash_file(path, algorithms=(name,))[name]
    return actual.lower() == expected.strip().lower()
