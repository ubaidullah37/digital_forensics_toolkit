# Digital Forensics Toolkit

A minimal Python project for basic digital forensics workflows. It helps investigators and learners inspect files, capture file metadata, and compute cryptographic hashes for evidence triage.

## What it does

- Recursively scans a directory for files
- Computes MD5, SHA-1, and SHA-256 hashes
- Identifies common file types using MIME detection
- Captures file sizes and timestamps
- Exports results as JSON for further analysis

## Why it helps

This project is designed as a simple starting point for digital forensics practice. It is useful for:

- Evidence collection and file integrity verification
- Triage of suspicious files in a directory
- Learning how to extract basic forensic metadata

## Requirements

- Python 3.10+

No external libraries are required.

## Usage

1. Clone or download the repository.
2. Run the script against a directory.

```bash
python forensic_toolkit.py -i /path/to/artifacts -o report.json
```

### Optional flags

- `-r`, `--recursive`: scan subdirectories
- `--md5`: compute MD5 hash
- `--sha1`: compute SHA-1 hash
- `--sha256`: compute SHA-256 hash

Example:

```bash
python forensic_toolkit.py -i ./evidence -o evidence-report.json -r
```

## Example output

The output JSON file contains an array of file entries with fields such as:

- `path`
- `mime_type`
- `size_bytes`
- `modified_time`
- `md5`
- `sha1`
- `sha256`

## Suggested GitHub README / LinkedIn post

See `post_templates.md` for copy you can use when publishing this repository on GitHub and sharing it on LinkedIn.

## License

This project is released under the MIT License.
