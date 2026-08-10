import argparse
import hashlib
import json
import mimetypes
import sys
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox
from typing import Dict, List


def compute_hash(path: Path, algorithm: str) -> str:
    hasher = hashlib.new(algorithm)
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(8192), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def get_file_metadata(path: Path, algorithms: List[str]) -> Dict[str, str]:
    mime_type, _ = mimetypes.guess_type(path.name)
    stat = path.stat()
    file_entry: Dict[str, str] = {
        "path": str(path),
        "mime_type": mime_type or "unknown",
        "size_bytes": str(stat.st_size),
        "created_time": str(stat.st_ctime),
        "modified_time": str(stat.st_mtime),
    }

    for algorithm in algorithms:
        file_entry[algorithm] = compute_hash(path, algorithm)

    return file_entry


def analyze_directory(directory: Path, recursive: bool, algorithms: List[str]) -> List[Dict[str, str]]:
    if not directory.exists() or not directory.is_dir():
        raise FileNotFoundError(f"Input path does not exist or is not a directory: {directory}")

    results: List[Dict[str, str]] = []
    scan = directory.rglob("*") if recursive else directory.glob("*")

    for item in scan:
        if item.is_file():
            results.append(get_file_metadata(item, algorithms))

    return results


def save_report(report: List[Dict[str, str]], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Digital Forensics Toolkit")
    parser.add_argument("-i", "--input", required=False, help="Directory or file to analyze")
    parser.add_argument("-o", "--output", required=False, help="JSON report file path")
    parser.add_argument("-r", "--recursive", action="store_true", help="Recursively scan subdirectories")
    parser.add_argument("--md5", action="store_true", help="Compute MD5 hash")
    parser.add_argument("--sha1", action="store_true", help="Compute SHA-1 hash")
    parser.add_argument("--sha256", action="store_true", help="Compute SHA-256 hash")
    parser.add_argument("--gui", action="store_true", help="Open graphical interface")
    return parser.parse_args()


def select_path_gui() -> Path | None:
    root = tk.Tk()
    root.withdraw()
    root.attributes("-topmost", True)

    choice = messagebox.askquestion(
        "Select Input",
        "Choose input type:\nYes = Directory\nNo = File",
        icon="question",
    )

    if choice == "yes":
        selected = filedialog.askdirectory(title="Select directory to analyze")
    else:
        selected = filedialog.askopenfilename(title="Select file to analyze")

    root.destroy()
    return Path(selected) if selected else None


def select_output_gui() -> Path | None:
    root = tk.Tk()
    root.withdraw()
    root.attributes("-topmost", True)

    selected = filedialog.asksaveasfilename(
        title="Save JSON report as",
        defaultextension=".json",
        filetypes=[("JSON files", "*.json"), ("All files", "*")],
    )

    root.destroy()
    return Path(selected) if selected else None


def process_input(input_path: Path, output_path: Path, recursive: bool, algorithms: List[str]) -> None:
    if input_path.is_file():
        report = [get_file_metadata(input_path, algorithms)]
    else:
        report = analyze_directory(input_path, recursive, algorithms)

    save_report(report, output_path)
    print(f"Analyzed {len(report)} files from {input_path}")
    print(f"Report saved to {output_path}")


def main() -> None:
    args = parse_arguments()
    algorithms: List[str] = []

    if args.md5:
        algorithms.append("md5")
    if args.sha1:
        algorithms.append("sha1")
    if args.sha256:
        algorithms.append("sha256")

    if not algorithms:
        algorithms = ["md5", "sha1", "sha256"]

    if args.gui or (not args.input and not args.output):
        input_path = select_path_gui()
        if not input_path:
            print("No input selected. Exiting.")
            sys.exit(1)

        output_path = select_output_gui()
        if not output_path:
            print("No output file selected. Exiting.")
            sys.exit(1)

        process_input(input_path, output_path, args.recursive, algorithms)
        return

    if not args.input or not args.output:
        print("Both --input and --output are required unless --gui is used.")
        sys.exit(1)

    input_path = Path(args.input)
    output_path = Path(args.output)
    process_input(input_path, output_path, args.recursive, algorithms)


if __name__ == "__main__":
    main()
