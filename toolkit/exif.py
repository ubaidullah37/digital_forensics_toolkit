"""Minimal, dependency-free JPEG EXIF parser.

Reads the APP1 ``Exif`` segment of a JPEG file and extracts the most
forensically useful fields: camera make/model, timestamps, and GPS
coordinates converted to decimal degrees. Both TIFF byte orders
(little-endian ``II`` and big-endian ``MM``) are supported.

All offsets are bounds-checked: malformed or truncated EXIF data raises
``ValueError`` instead of crashing.
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Union

PathLike = Union[str, Path]

# TIFF field type -> size of one value in bytes.
_TYPE_SIZES = {
    1: 1,  # BYTE
    2: 1,  # ASCII
    3: 2,  # SHORT
    4: 4,  # LONG
    5: 8,  # RATIONAL
    7: 1,  # UNDEFINED
    9: 4,  # SLONG
    10: 8,  # SRATIONAL
}

# Tags we extract.
_TAG_MAKE = 0x010F
_TAG_MODEL = 0x0110
_TAG_DATETIME = 0x0132
_TAG_EXIF_IFD = 0x8769
_TAG_GPS_IFD = 0x8825
_TAG_DATETIME_ORIGINAL = 0x9003

_GPS_LATITUDE_REF = 0
_GPS_LATITUDE = 1
_GPS_LONGITUDE_REF = 2
_GPS_LONGITUDE = 3


class _TiffReader:
    """Bounds-checked reader over a TIFF block inside EXIF data."""

    def __init__(self, data: bytes) -> None:
        if len(data) < 8:
            raise ValueError("Malformed EXIF: TIFF header is truncated.")
        byte_order = data[0:2]
        if byte_order == b"II":
            self._endian = "<"
        elif byte_order == b"MM":
            self._endian = ">"
        else:
            raise ValueError("Malformed EXIF: unknown TIFF byte order.")
        self._data = data
        if self._unpack("H", 2) != 42:
            raise ValueError("Malformed EXIF: bad TIFF magic number.")
        self.ifd0_offset = self._unpack("I", 4)

    def _unpack(self, fmt: str, offset: int) -> int:
        size = struct.calcsize(fmt)
        if offset < 0 or offset + size > len(self._data):
            raise ValueError("Malformed EXIF: offset out of bounds.")
        return struct.unpack_from(self._endian + fmt, self._data, offset)[0]

    def _slice(self, offset: int, length: int) -> bytes:
        if offset < 0 or length < 0 or offset + length > len(self._data):
            raise ValueError("Malformed EXIF: value extends past end of data.")
        return self._data[offset : offset + length]

    def read_ifd(self, offset: int) -> dict[int, tuple[int, int, bytes]]:
        """Read one Image File Directory.

        Returns a dict of tag -> (field type, value count, raw value bytes).
        """
        count = self._unpack("H", offset)
        entries: dict[int, tuple[int, int, bytes]] = {}
        for index in range(count):
            entry_offset = offset + 2 + index * 12
            raw_entry = self._slice(entry_offset, 12)
            tag, field_type, value_count = struct.unpack_from(
                self._endian + "HHI", raw_entry, 0
            )
            type_size = _TYPE_SIZES.get(field_type)
            if type_size is None:
                continue  # Unknown field type; skip this entry.
            total_size = type_size * value_count
            if total_size <= 4:
                value = raw_entry[8 : 8 + total_size]
            else:
                value_offset = struct.unpack_from(
                    self._endian + "I", raw_entry, 8
                )[0]
                value = self._slice(value_offset, total_size)
            entries[tag] = (field_type, value_count, value)
        return entries

    def as_ascii(self, entry: tuple[int, int, bytes] | None) -> str | None:
        """Decode an ASCII field, or return None when absent/undecodable."""
        if entry is None:
            return None
        _, _, value = entry
        text = value.split(b"\x00", 1)[0].decode("ascii", errors="replace")
        text = text.strip()
        return text or None

    def as_long(self, entry: tuple[int, int, bytes] | None) -> int | None:
        """Decode the first LONG/SHORT value of a field, if present."""
        if entry is None:
            return None
        field_type, value_count, value = entry
        if value_count < 1:
            return None
        if field_type == 4 and len(value) >= 4:  # LONG
            return struct.unpack_from(self._endian + "I", value, 0)[0]
        if field_type == 3 and len(value) >= 2:  # SHORT
            return struct.unpack_from(self._endian + "H", value, 0)[0]
        return None

    def as_rationals(
        self, entry: tuple[int, int, bytes] | None
    ) -> list[float] | None:
        """Decode RATIONAL values to floats; zero denominators become 0.0."""
        if entry is None:
            return None
        field_type, value_count, value = entry
        if field_type != 5:
            return None
        rationals: list[float] = []
        for index in range(value_count):
            chunk = value[index * 8 : index * 8 + 8]
            if len(chunk) < 8:
                raise ValueError("Malformed EXIF: truncated RATIONAL value.")
            numerator, denominator = struct.unpack(
                self._endian + "II", chunk
            )
            rationals.append(numerator / denominator if denominator else 0.0)
        return rationals


def _find_exif_tiff(data: bytes) -> bytes:
    """Locate the TIFF block inside a JPEG's APP1 Exif segment."""
    if len(data) < 2 or data[0:2] != b"\xff\xd8":
        raise ValueError("Not a JPEG file: missing JPEG start-of-image marker.")

    offset = 2
    while offset + 4 <= len(data):
        if data[offset] != 0xFF:
            break
        marker = data[offset + 1]
        # Standalone markers carry no length field.
        if marker == 0xD9 or marker == 0x01 or 0xD0 <= marker <= 0xD8:
            offset += 2
            continue
        if marker == 0xDA:  # Start of scan: compressed data follows.
            break
        segment_length = struct.unpack_from(">H", data, offset + 2)[0]
        if segment_length < 2:
            raise ValueError("Malformed JPEG: invalid segment length.")
        segment_start = offset + 4
        segment_end = offset + 2 + segment_length
        if segment_end > len(data):
            raise ValueError("Malformed JPEG: segment extends past end of file.")
        if marker == 0xE1:  # APP1
            payload = data[segment_start:segment_end]
            if payload.startswith(b"Exif\x00\x00"):
                return payload[6:]
        offset = segment_end

    raise ValueError("No EXIF data found in this JPEG file.")


def _gps_decimal(
    rationals: list[float] | None, ref: str | None
) -> float | None:
    """Convert GPS degrees/minutes/seconds rationals to decimal degrees."""
    if not rationals or len(rationals) < 3:
        return None
    degrees, minutes, seconds = rationals[0], rationals[1], rationals[2]
    decimal = degrees + minutes / 60.0 + seconds / 3600.0
    if ref and ref.upper() in ("S", "W"):
        decimal = -decimal
    return round(decimal, 6)


def extract_exif(path: PathLike) -> dict[str, object]:
    """Extract common EXIF fields from a JPEG file.

    Returns:
        A dict that may contain ``Make``, ``Model``, ``DateTime``,
        ``DateTimeOriginal``, ``GPSLatitude``, ``GPSLongitude``,
        ``GPSLatitudeRef`` and ``GPSLongitudeRef``. Only fields actually
        present in the file are included. GPS coordinates are decimal
        degrees (negative for south/west).

    Raises:
        ValueError: If the file is not a JPEG, has no EXIF segment, or
            the EXIF data is malformed/truncated.
        OSError: If the file cannot be read.
    """
    with open(path, "rb") as handle:
        data = handle.read()

    reader = _TiffReader(_find_exif_tiff(data))
    ifd0 = reader.read_ifd(reader.ifd0_offset)

    result: dict[str, object] = {}
    for tag, key in (
        (_TAG_MAKE, "Make"),
        (_TAG_MODEL, "Model"),
        (_TAG_DATETIME, "DateTime"),
    ):
        value = reader.as_ascii(ifd0.get(tag))
        if value is not None:
            result[key] = value

    exif_offset = reader.as_long(ifd0.get(_TAG_EXIF_IFD))
    if exif_offset is not None:
        exif_ifd = reader.read_ifd(exif_offset)
        value = reader.as_ascii(exif_ifd.get(_TAG_DATETIME_ORIGINAL))
        if value is not None:
            result["DateTimeOriginal"] = value

    gps_offset = reader.as_long(ifd0.get(_TAG_GPS_IFD))
    if gps_offset is not None:
        gps_ifd = reader.read_ifd(gps_offset)
        latitude_ref = reader.as_ascii(gps_ifd.get(_GPS_LATITUDE_REF))
        longitude_ref = reader.as_ascii(gps_ifd.get(_GPS_LONGITUDE_REF))
        latitude = _gps_decimal(
            reader.as_rationals(gps_ifd.get(_GPS_LATITUDE)), latitude_ref
        )
        longitude = _gps_decimal(
            reader.as_rationals(gps_ifd.get(_GPS_LONGITUDE)), longitude_ref
        )
        if latitude is not None:
            result["GPSLatitude"] = latitude
            if latitude_ref is not None:
                result["GPSLatitudeRef"] = latitude_ref
        if longitude is not None:
            result["GPSLongitude"] = longitude
            if longitude_ref is not None:
                result["GPSLongitudeRef"] = longitude_ref

    return result
