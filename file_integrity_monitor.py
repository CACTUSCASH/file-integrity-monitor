"""File Integrity Monitor
========================

This script can generate and verify file integrity baselines using SHA-256
checksums. When run in "baseline" mode, it traverses a directory tree,
computes the hash of each file, and writes the results to a JSON file. When
run in "verify" mode, it compares the current hashes of files against a
previously generated baseline and reports any changes, additions, or
deletions.

Maintaining file integrity is an important aspect of cybersecurity. This
tool demonstrates how hash functions can be used to detect tampering or
unexpected modifications to files.

Usage::

    # Generate a baseline for ./my_folder and save to baseline.json
    python file_integrity_monitor.py baseline ./my_folder baseline.json

    # Verify the current state against the baseline
    python file_integrity_monitor.py verify ./my_folder baseline.json

This project is intentionally lightweight and free of external dependencies.
It showcases the concept of integrity monitoring without requiring a full
intrusion detection system.
"""

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Dict, Tuple


def compute_file_hash(path: Path) -> str:
    """Compute the SHA-256 hash of a file.

    Args:
        path: Path to the file.

    Returns:
        A hexadecimal hash string.
    """
    hasher = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def generate_baseline(directory: Path) -> Dict[str, str]:
    """Generate a baseline of file hashes for all files under a directory.

    Args:
        directory: Root directory to scan.

    Returns:
        A dictionary mapping relative file paths to hash strings.
    """
    baseline: Dict[str, str] = {}
    for root, _, files in os.walk(directory):
        for filename in files:
            full_path = Path(root) / filename
            rel_path = os.path.relpath(full_path, directory)
            baseline[rel_path] = compute_file_hash(full_path)
    return baseline


def save_baseline(baseline: Dict[str, str], file: Path) -> None:
    with open(file, "w", encoding="utf-8") as f:
        json.dump(baseline, f, indent=2)


def load_baseline(file: Path) -> Dict[str, str]:
    with open(file, "r", encoding="utf-8") as f:
        return json.load(f)


def verify_baseline(directory: Path, baseline: Dict[str, str]) -> Tuple[Dict[str, str], Dict[str, str], Dict[str, str]]:
    """Verify the current files against a baseline.

    Args:
        directory: Root directory to verify.
        baseline: Baseline mapping of relative paths to hashes.

    Returns:
        A tuple of (modified, added, removed) dictionaries. Keys are relative
        paths and values are the current hash (for modified/added) or the
        baseline hash (for removed).
    """
    current_hashes = generate_baseline(directory)
    modified: Dict[str, str] = {}
    added: Dict[str, str] = {}
    removed: Dict[str, str] = {}
    # Identify modified and removed files
    for path, baseline_hash in baseline.items():
        if path in current_hashes:
            if current_hashes[path] != baseline_hash:
                modified[path] = current_hashes[path]
        else:
            removed[path] = baseline_hash
    # Identify added files
    for path, current_hash in current_hashes.items():
        if path not in baseline:
            added[path] = current_hash
    return modified, added, removed


def main() -> None:
    parser = argparse.ArgumentParser(description="File integrity monitor")
    subparsers = parser.add_subparsers(dest="command", required=True)
    # Baseline command
    baseline_parser = subparsers.add_parser("baseline", help="Generate a baseline of file hashes")
    baseline_parser.add_argument("directory", type=Path, help="Directory to scan")
    baseline_parser.add_argument("output", type=Path, help="Output JSON file for the baseline")
    # Verify command
    verify_parser = subparsers.add_parser("verify", help="Verify files against a baseline")
    verify_parser.add_argument("directory", type=Path, help="Directory to verify")
    verify_parser.add_argument("baseline", type=Path, help="Path to baseline JSON file")
    args = parser.parse_args()
    if args.command == "baseline":
        baseline = generate_baseline(args.directory)
        save_baseline(baseline, args.output)
        print(f"Baseline saved to {args.output}")
    elif args.command == "verify":
        baseline = load_baseline(args.baseline)
        modified, added, removed = verify_baseline(args.directory, baseline)
        if not modified and not added and not removed:
            print("No changes detected. All files match the baseline.")
        else:
            if modified:
                print("Modified files:")
                for path in modified:
                    print(f" - {path}")
            if added:
                print("Added files:")
                for path in added:
                    print(f" - {path}")
            if removed:
                print("Removed files:")
                for path in removed:
                    print(f" - {path}")
    else:
        parser.print_help()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nOperation cancelled.")
