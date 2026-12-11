"""Read-only checks of ZIP central-directory metadata; never extract members."""

from __future__ import annotations

import math
import argparse
import json
import re
import stat
import sys
import zipfile
from pathlib import Path


def _target_key(name: str) -> str:
    """Conservative portable target: both separators, dot segments, case folding."""
    parts: list[str] = []
    for part in name.replace("\\", "/").split("/"):
        if not part or part == ".":
            continue
        if part == "..":
            if parts and parts[-1] != "..":
                parts.pop()
            else:
                parts.append(part)
        else:
            parts.append(part)
    return "/".join(parts).casefold()


def audit_zip(
    path: str | Path,
    *,
    max_total_size: int | None = None,
    max_file_size: int | None = None,
    max_ratio: float | None = None,
) -> dict:
    """Return metadata findings. Read archive metadata only; never open member data."""
    for label, value in (("max_total_size", max_total_size), ("max_file_size", max_file_size)):
        if value is not None and (isinstance(value, bool) or not isinstance(value, int) or value < 0):
            raise ValueError(f"{label} must be a nonnegative integer")
    if max_ratio is not None and (not math.isfinite(max_ratio) or max_ratio <= 0):
        raise ValueError("max_ratio must be a positive finite number")

    issues: list[dict] = []
    targets: dict[str, str] = {}
    total_size = 0
    compressed_size = 0
    files = 0
    directories = 0
    with zipfile.ZipFile(path, "r") as archive:
        members = archive.infolist()
        for info in members:
            name = info.orig_filename
            portable = name.replace("\\", "/")
            if "\0" in name or not _target_key(name):
                issues.append({"type": "invalid-path", "member": name})
            if portable.startswith("/"):
                issues.append({"type": "absolute-path", "member": name})
            if re.match(r"^[A-Za-z]:", portable):
                issues.append({"type": "drive-path", "member": name})
            if ".." in portable.split("/"):
                issues.append({"type": "traversal-path", "member": name})
            mode = info.external_attr >> 16
            if stat.S_ISLNK(mode):
                issues.append({"type": "symlink", "member": name})

            target = _target_key(name)
            if target in targets:
                issues.append({"type": "duplicate-target", "member": name, "first_member": targets[target]})
            else:
                targets[target] = name

            if info.is_dir():
                directories += 1
            else:
                files += 1
            total_size += info.file_size
            compressed_size += info.compress_size
            if max_file_size is not None and info.file_size > max_file_size:
                issues.append({"type": "file-size-limit", "member": name, "size": info.file_size, "limit": max_file_size})
            ratio = (info.file_size / info.compress_size) if info.compress_size else (math.inf if info.file_size else 0)
            if max_ratio is not None and ratio > max_ratio:
                issues.append({"type": "compression-ratio-limit", "member": name,
                               "size": info.file_size, "compressed_size": info.compress_size, "limit": max_ratio})

    if max_total_size is not None and total_size > max_total_size:
        issues.append({"type": "total-size-limit", "size": total_size, "limit": max_total_size})
    return {"ok": not issues, "members": len(members), "files": files, "directories": directories,
            "uncompressed_size": total_size, "compressed_size": compressed_size, "issues": issues}


def _nonnegative_integer(text: str) -> int:
    try:
        number = int(text, 10)
    except ValueError as error:
        raise argparse.ArgumentTypeError("expected a nonnegative integer in bytes") from error
    if number < 0:
        raise argparse.ArgumentTypeError("expected a nonnegative integer in bytes")
    return number


def _positive_ratio(text: str) -> float:
    try:
        number = float(text)
    except ValueError as error:
        raise argparse.ArgumentTypeError("expected a positive finite ratio") from error
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("expected a positive finite ratio")
    return number


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Inspect ZIP metadata for extraction hazards without extracting anything.")
    parser.add_argument("archive", help="ZIP archive to inspect, opened read-only")
    parser.add_argument("--max-total-size", type=_nonnegative_integer, help="maximum total declared uncompressed bytes")
    parser.add_argument("--max-file-size", type=_nonnegative_integer, help="maximum declared uncompressed bytes per member")
    parser.add_argument("--max-ratio", type=_positive_ratio, help="maximum uncompressed/compressed ratio per member")
    parser.add_argument("--json", action="store_true", help="print a structured report")
    options = parser.parse_args(argv)
    try:
        result = audit_zip(options.archive, max_total_size=options.max_total_size,
                           max_file_size=options.max_file_size, max_ratio=options.max_ratio)
    except (OSError, ValueError, zipfile.BadZipFile, zipfile.LargeZipFile) as error:
        # Some parser errors contain archive bytes. Report only a safe error category.
        print(f"zip-audit: unable to inspect archive ({type(error).__name__}).", file=sys.stderr)
        return 2
    if options.json:
        print(json.dumps(result, indent=2, ensure_ascii=True, allow_nan=False))
    else:
        print(f"{result['members']} members; {result['uncompressed_size']} declared uncompressed bytes; "
              f"{len(result['issues'])} finding(s).")
        for issue in result["issues"]:
            member = " " + json.dumps(issue["member"], ensure_ascii=True) if "member" in issue else ""
            print(f"  {issue['type']}{member}")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
