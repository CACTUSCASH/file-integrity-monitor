# File Integrity Monitor

This repository contains a **lightweight file integrity monitoring tool**. The
script uses SHA-256 hashes to generate a baseline of file contents for an
entire directory tree, then compares the current state to the baseline to
detect modifications, additions, or deletions. Maintaining file integrity is a
key component of many cybersecurity and compliance frameworks.

## Features

- Recursively computes SHA-256 checksums for all files in a directory
- Saves the baseline to a human-readable JSON file
- Verifies the current filesystem state against a baseline and reports:
  - Modified files (hash changed)
  - Added files
  - Removed files
- Uses only the Python standard library; no external dependencies

## Usage

Generate a baseline:

```bash
python file_integrity_monitor.py baseline <directory_to_monitor> <baseline_file.json>

# Example:
python file_integrity_monitor.py baseline ./project baseline.json
```

Verify against a baseline:

```bash
python file_integrity_monitor.py verify <directory_to_monitor> <baseline_file.json>

# Example:
python file_integrity_monitor.py verify ./project baseline.json
```

The script will output any changes it detects. A clean run with no output
means everything matches the baseline.

## Why this matters

Hash-based integrity checks are widely used to detect unauthorized
modifications in critical files. This project demonstrates how to build a
simple integrity monitoring tool from scratch. It illustrates directory
traversal, hashing, JSON serialization, and change detection—all skills
valuable to an aspiring cybersecurity professional.
