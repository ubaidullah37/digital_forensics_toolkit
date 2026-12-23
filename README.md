# Digital Forensics Toolkit

A small, dependency-free Python toolkit for everyday digital forensics
triage: computing and verifying file hashes, identifying a file's real
type from its magic bytes, and extracting EXIF metadata (including GPS
coordinates) from JPEG photos.

Built with the Python standard library only — nothing to install beyond
Python itself.

## Features

- **File hashing** — MD5, SHA-1 and SHA-256 (or any hashlib algorithm),
  computed by streaming the file in chunks, so large evidence files are
  handled without loading them into memory.
- **Hash verification** — check a file against an expected digest with a
  clear MATCH / MISMATCH result and a script-friendly exit code.
- **File signature identification** — detect JPEG, PNG, GIF, PDF, ZIP,
  ELF, PE (Windows executable), SQLite, MP4, RAR, 7z and GZIP files from
  their magic bytes, and warn when the file extension does not match the
  detected type (a common sign of a renamed or disguised file).
- **JPEG EXIF extraction** — camera make and model, timestamps, and GPS
  latitude/longitude converted to decimal degrees, parsed directly from
  the EXIF segment with no third-party libraries.

## Requirements

- Python 3.10 or newer
- No third-party dependencies

## Installation

Clone the repository and run the toolkit straight from the source tree:

```bash
git clone https://github.com/ubaidullah37/digital_forensics_toolkit.git
cd digital_forensics_toolkit
```

## Usage

All commands run through the CLI module:

```bash
python -m toolkit.cli <command> ...
```

### Hash a file

```bash
python -m toolkit.cli hash evidence.jpg
# md5: ...
# sha1: ...
# sha256: ...

# Choose specific algorithms:
python -m toolkit.cli hash evidence.jpg --algo md5,sha256
```

### Verify a hash

```bash
python -m toolkit.cli verify evidence.jpg <expected-sha256>
# MATCH      (exit code 0)
# MISMATCH   (exit code 1)
```

Use `--algo` to verify with a different algorithm, e.g. `--algo md5`.

### Identify a file's real type

```bash
python -m toolkit.cli identify suspicious.jpg
# Detected type: PNG image
# Extension: jpg
# WARNING: extension does not match the detected file type; ...
```

### Extract EXIF metadata

```bash
python -m toolkit.cli exif photo.jpg
# Make: Canon
# Model: Canon EOS
# DateTime: 2026:12:23 09:40:00
# DateTimeOriginal: 2026:12:23 09:35:00
# GPSLatitude: 33.6
# GPSLatitudeRef: N
# GPSLongitude: 73.1
# GPSLongitudeRef: E
```

### Use as a library

```python
from toolkit import hash_file, verify_hash, identify_file, extract_exif

digests = hash_file("evidence.jpg")               # {'md5': ..., 'sha1': ..., 'sha256': ...}
ok = verify_hash("evidence.jpg", digests["sha256"])
info = identify_file("suspicious.jpg")            # detected type + mismatch flag
metadata = extract_exif("photo.jpg")              # Make, Model, GPS, ...
```

## Project Structure

```
digital_forensics_toolkit/
├── toolkit/
│   ├── __init__.py      # Package exports and version
│   ├── hashing.py       # Streaming file hashing and verification
│   ├── signatures.py    # Magic-byte file type identification
│   ├── exif.py          # Minimal JPEG EXIF parser (incl. GPS)
│   └── cli.py           # Command-line interface
└── tests/
    └── test_toolkit.py  # Unit tests
```

## Running the Tests

```bash
python3 -m unittest discover -s tests -v
```

## Author

Muhammad Ubaidullah — BS Cyber Security student at the University of Wah,
focused on digital forensics and SOC operations.
