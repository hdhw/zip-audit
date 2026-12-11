# zip-audit

Inspect a ZIP archive's metadata before deciding how to handle it. Flag suspicious
member paths, symlinks, duplicate extraction targets, and optional size or
compression-ratio limits. **Never extracts files or reads member contents.**

Python **3.10+**, standard library only. Windows, Linux, and macOS.

## Run

```sh
git clone https://github.com/hdhw/zip-audit.git
cd zip-audit
python zip_audit.py downloads.zip
python zip_audit.py downloads.zip --json
python zip_audit.py downloads.zip --max-total-size 104857600 --max-file-size 10485760 --max-ratio 100
```

Use `python3` instead of `python` if that is your system's Python command. No
installation or packages are needed. `python zip_audit.py --help` lists options.

```text
3 members; 256 declared uncompressed bytes; 2 finding(s).
  traversal-path "../outside.txt"
  symlink "shortcut"
```

| Check | Behavior |
| --- | --- |
| `traversal-path` | Any `..` path component, including `a/../b` |
| `absolute-path` | A leading `/` or `\`, including UNC-style paths |
| `drive-path` | Drive prefixes such as `C:/file` and `C:file` |
| `symlink` | Unix mode bits describe a symbolic link |
| `duplicate-target` | Normalized member targets collide |
| `invalid-path` | Empty normalized target or a NUL character |
| `file-size-limit` | Member's declared uncompressed bytes exceed `--max-file-size` |
| `total-size-limit` | Sum of declared uncompressed bytes exceeds `--max-total-size` |
| `compression-ratio-limit` | Member's declared uncompressed/compressed ratio exceeds `--max-ratio` |

Targets are normalized conservatively for portability: `/` and `\` are both
separators, repeated separators and `.` components are removed, `..` components
are resolved, names are case-folded, and trailing separators are ignored. Thus
`Folder/file.txt` and `folder\file.txt` collide even on a case-sensitive filesystem.
Repeated directory entries also count as duplicate targets. This can deliberately
flag archives that are acceptable to a particular extractor.

Limits are opt-in. Sizes are nonnegative integer **bytes**, the ratio is a positive
finite number, and a value equal to the limit passes. A nonempty member declaring
zero compressed bytes exceeds any ratio limit; a completely empty member has
ratio zero. Directory metadata is included in declared totals and size checks.
Members' names are escaped in the text report so newlines/control characters do
not become extra output lines.

## Reports and exit codes

`--json` prints a report with `ok`, member/file/directory counts, declared
`uncompressed_size` and `compressed_size`, and an `issues` array. A member finding
has `type` and `member`; duplicates also identify `first_member`, and limit
findings include relevant numeric sizes and the limit.

| Exit | Meaning |
| --- | --- |
| `0` | Metadata parsed and no enabled check found a problem |
| `1` | At least one metadata finding |
| `2` | Invalid arguments, unreadable input, or malformed/unsupported ZIP metadata |

Usage and input errors go to stderr as text, including when `--json` is selected.
Neither output format includes member contents.

## Limits

This is a **metadata check, not a malware scan or an assurance that extraction is
safe**. Metadata can be forged. The tool does not decompress data, verify CRCs,
inspect encrypted contents, check local-header consistency, or account for every
extractor/OS rule (for example reserved Windows names and alternate data streams).
It does not validate an archive's application-specific contents. A clean result
means only that the implemented checks passed.

Python's ZIP reader loads the central directory into memory. Use ordinary archive
files; the tool is not designed to bound the resources needed to parse arbitrarily
large or hostile metadata. No extraction is performed, regardless of findings.

## Library and development

```python
from zip_audit import audit_zip

report = audit_zip("downloads.zip", max_total_size=100_000_000, max_ratio=100)
print(report["ok"])
```

`audit_zip` raises normal file/ZIP errors when metadata cannot be read and
`ValueError` for invalid limits.

```sh
python -m unittest -v
```

Tests construct their own archives and cover path hazards, symlinks, collisions,
limits, malformed input, CLI exit codes, and the absence of member-data reads or
extraction. GitHub Actions tests Python 3.10 and 3.13 on Linux and Windows.

MIT licensed.
