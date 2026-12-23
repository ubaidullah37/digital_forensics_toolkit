"""Unit tests for the Digital Forensics Toolkit.

Run from the repository root with:
    python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from toolkit.exif import extract_exif
from toolkit.hashing import hash_file, verify_hash
from toolkit.signatures import identify_file

# Known digests of the bytes b"abc".
ABC_MD5 = "900150983cd24fb0d6963f7d28e17f72"
ABC_SHA1 = "a9993e364706816aba3e25717850c26c9cd0d89d"
ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

PNG_HEADER = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32


def _entry(tag: int, field_type: int, count: int, value: bytes) -> bytes:
    """Build one 12-byte little-endian TIFF IFD entry."""
    if len(value) <= 4:
        value_field = value.ljust(4, b"\x00")
    else:
        raise AssertionError("Use _offset_entry for values longer than 4 bytes.")
    return struct.pack("<HHI", tag, field_type, count) + value_field


def _offset_entry(tag: int, field_type: int, count: int, offset: int) -> bytes:
    """Build one 12-byte little-endian TIFF IFD entry pointing at data."""
    return struct.pack("<HHII", tag, field_type, count, offset)


def build_exif_jpeg() -> bytes:
    """Craft a minimal JPEG carrying EXIF Make/Model/DateTime and GPS.

    GPS position is 33 deg 36' N, 73 deg 6' E == 33.6, 73.1 decimal.
    The TIFF block is little-endian ("II").
    """
    make = b"Canon\x00"
    model = b"Canon EOS\x00"
    datetime_value = b"2026:12:23 09:40:00\x00"
    datetime_original = b"2026:12:23 09:35:00\x00"

    # Layout of the TIFF block (offsets are from the start of the TIFF data).
    ifd0_offset = 8
    ifd0_size = 2 + 5 * 12 + 4  # count + 5 entries + next-IFD offset
    make_offset = ifd0_offset + ifd0_size
    model_offset = make_offset + len(make)
    datetime_offset = model_offset + len(model)
    exif_ifd_offset = datetime_offset + len(datetime_value)
    exif_ifd_size = 2 + 1 * 12 + 4
    datetime_original_offset = exif_ifd_offset + exif_ifd_size
    gps_ifd_offset = datetime_original_offset + len(datetime_original)
    gps_ifd_size = 2 + 4 * 12 + 4
    latitude_offset = gps_ifd_offset + gps_ifd_size
    longitude_offset = latitude_offset + 3 * 8  # three RATIONALs

    def rationals(*pairs: tuple[int, int]) -> bytes:
        return b"".join(struct.pack("<II", num, den) for num, den in pairs)

    tiff = bytearray()
    # TIFF header: little-endian, magic 42, IFD0 right after the header.
    tiff += b"II" + struct.pack("<HI", 42, ifd0_offset)
    # IFD0.
    tiff += struct.pack("<H", 5)
    tiff += _offset_entry(0x010F, 2, len(make), make_offset)  # Make
    tiff += _offset_entry(0x0110, 2, len(model), model_offset)  # Model
    tiff += _offset_entry(0x0132, 2, len(datetime_value), datetime_offset)
    tiff += _entry(0x8769, 4, 1, struct.pack("<I", exif_ifd_offset))
    tiff += _entry(0x8825, 4, 1, struct.pack("<I", gps_ifd_offset))
    tiff += struct.pack("<I", 0)  # No next IFD.
    # IFD0 string data.
    tiff += make + model + datetime_value
    # Exif IFD.
    tiff += struct.pack("<H", 1)
    tiff += _offset_entry(
        0x9003, 2, len(datetime_original), datetime_original_offset
    )
    tiff += struct.pack("<I", 0)
    tiff += datetime_original
    # GPS IFD.
    tiff += struct.pack("<H", 4)
    tiff += _entry(0, 2, 2, b"N\x00")  # GPSLatitudeRef
    tiff += _offset_entry(1, 5, 3, latitude_offset)  # GPSLatitude
    tiff += _entry(2, 2, 2, b"E\x00")  # GPSLongitudeRef
    tiff += _offset_entry(3, 5, 3, longitude_offset)  # GPSLongitude
    tiff += struct.pack("<I", 0)
    tiff += rationals((33, 1), (36, 1), (0, 1))
    tiff += rationals((73, 1), (6, 1), (0, 1))

    app1_payload = b"Exif\x00\x00" + bytes(tiff)
    app1_segment = (
        b"\xff\xe1" + struct.pack(">H", len(app1_payload) + 2) + app1_payload
    )
    return b"\xff\xd8" + app1_segment + b"\xff\xd9"


class ToolkitTestCase(unittest.TestCase):
    """Base class providing a temporary directory for sample files."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)

    def write_file(self, name: str, content: bytes) -> Path:
        path = self.dir / name
        path.write_bytes(content)
        return path


class TestHashing(ToolkitTestCase):
    def test_known_vectors(self) -> None:
        path = self.write_file("abc.bin", b"abc")
        digests = hash_file(path)
        self.assertEqual(digests["md5"], ABC_MD5)
        self.assertEqual(digests["sha1"], ABC_SHA1)
        self.assertEqual(digests["sha256"], ABC_SHA256)

    def test_single_algorithm(self) -> None:
        path = self.write_file("abc.bin", b"abc")
        self.assertEqual(
            hash_file(path, algorithms=("sha256",)), {"sha256": ABC_SHA256}
        )

    def test_verify_match_is_case_insensitive(self) -> None:
        path = self.write_file("abc.bin", b"abc")
        self.assertTrue(verify_hash(path, ABC_SHA256.upper()))
        self.assertTrue(verify_hash(path, f"  {ABC_MD5}  ", algorithm="md5"))

    def test_verify_mismatch(self) -> None:
        path = self.write_file("abc.bin", b"abc")
        self.assertFalse(verify_hash(path, "0" * 64))

    def test_unknown_algorithm_raises(self) -> None:
        path = self.write_file("abc.bin", b"abc")
        with self.assertRaises(ValueError):
            hash_file(path, algorithms=("not-a-hash",))


class TestSignatures(ToolkitTestCase):
    def test_png_detection_no_mismatch(self) -> None:
        path = self.write_file("image.png", PNG_HEADER)
        result = identify_file(path)
        self.assertEqual(result["detected_type"], "PNG image")
        self.assertEqual(result["extension"], "png")
        self.assertFalse(result["mismatch"])

    def test_png_bytes_in_jpg_file_is_mismatch(self) -> None:
        path = self.write_file("photo.jpg", PNG_HEADER)
        result = identify_file(path)
        self.assertEqual(result["detected_type"], "PNG image")
        self.assertTrue(result["mismatch"])

    def test_jpeg_extension_aliases(self) -> None:
        for name in ("a.jpg", "b.jpeg", "c.JPG"):
            path = self.write_file(name, b"\xff\xd8\xff\xe0" + b"\x00" * 16)
            result = identify_file(path)
            self.assertEqual(result["detected_type"], "JPEG image", name)
            self.assertFalse(result["mismatch"], name)

    def test_pdf_and_zip_and_sqlite(self) -> None:
        cases = [
            ("doc.pdf", b"%PDF-1.7\n", "PDF document"),
            ("arc.zip", b"PK\x03\x04" + b"\x00" * 16, "ZIP archive"),
            ("data.db", b"SQLite format 3\x00" + b"\x00" * 16, "SQLite database"),
        ]
        for name, content, expected in cases:
            result = identify_file(self.write_file(name, content))
            self.assertEqual(result["detected_type"], expected, name)
            self.assertFalse(result["mismatch"], name)

    def test_unknown_file(self) -> None:
        path = self.write_file("mystery.bin", b"\x01\x02\x03\x04random-data")
        result = identify_file(path)
        self.assertEqual(result["detected_type"], "Unknown")
        self.assertFalse(result["mismatch"])

    def test_empty_file(self) -> None:
        path = self.write_file("empty.jpg", b"")
        result = identify_file(path)
        self.assertEqual(result["detected_type"], "Unknown")
        self.assertFalse(result["mismatch"])


class TestExif(ToolkitTestCase):
    def test_extracts_make_model_datetime_and_gps(self) -> None:
        path = self.write_file("photo.jpg", build_exif_jpeg())
        metadata = extract_exif(path)
        self.assertEqual(metadata["Make"], "Canon")
        self.assertEqual(metadata["Model"], "Canon EOS")
        self.assertEqual(metadata["DateTime"], "2026:12:23 09:40:00")
        self.assertEqual(metadata["DateTimeOriginal"], "2026:12:23 09:35:00")
        self.assertAlmostEqual(metadata["GPSLatitude"], 33.6, places=6)
        self.assertAlmostEqual(metadata["GPSLongitude"], 73.1, places=6)
        self.assertEqual(metadata["GPSLatitudeRef"], "N")
        self.assertEqual(metadata["GPSLongitudeRef"], "E")

    def test_non_jpeg_raises_value_error(self) -> None:
        path = self.write_file("image.png", PNG_HEADER)
        with self.assertRaises(ValueError):
            extract_exif(path)

    def test_jpeg_without_exif_raises_value_error(self) -> None:
        path = self.write_file("plain.jpg", b"\xff\xd8\xff\xd9")
        with self.assertRaises(ValueError):
            extract_exif(path)

    def test_truncated_exif_raises_value_error(self) -> None:
        path = self.write_file("cut.jpg", build_exif_jpeg()[:30])
        with self.assertRaises(ValueError):
            extract_exif(path)


if __name__ == "__main__":
    unittest.main()
