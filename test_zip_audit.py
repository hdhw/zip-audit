import hashlib
import json
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from zip_audit import audit_zip

CLI = Path(__file__).with_name("zip_audit.py")


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.archive = self.root / "sample.zip"

    def create(self, entries, compression=zipfile.ZIP_STORED):
        with zipfile.ZipFile(self.archive, "w", compression=compression) as archive:
            for name, content in entries:
                if isinstance(name, str):
                    # ZipInfo normalizes backslashes on Windows; retain raw ZIP metadata for these tests.
                    info = zipfile.ZipInfo(name)
                    info.filename = name
                    info.orig_filename = name
                    info.compress_type = compression
                    name = info
                archive.writestr(name, content)

    def run_cli(self, *args):
        return subprocess.run([sys.executable, str(CLI), *map(str, args)], capture_output=True, text=True)

    def test_clean_archive_and_never_reads_member_data(self):
        self.create([("folder/", ""), ("folder/data.txt", "hello")])
        before = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        with patch.object(zipfile.ZipFile, "open", side_effect=AssertionError("member data opened")):
            result = audit_zip(self.archive)
        self.assertTrue(result["ok"])
        self.assertEqual((result["files"], result["directories"], result["uncompressed_size"]), (1, 1, 5))
        self.assertEqual(before, hashlib.sha256(self.archive.read_bytes()).hexdigest())
        self.assertEqual(list(self.root.iterdir()), [self.archive])

    def test_paths_cover_windows_and_posix_hazards(self):
        self.create([("../outside.txt", "x"), ("a/../b.txt", "x"), ("/absolute.txt", "x"),
                     ("C:relative.txt", "x"), ("C:\\absolute.txt", "x"), ("..\\outside.txt", "x"),
                     ("\\\\server\\share\\file", "x")])
        issues = audit_zip(self.archive)["issues"]
        types = {(item["member"], item["type"]) for item in issues}
        self.assertIn(("../outside.txt", "traversal-path"), types)
        self.assertIn(("a/../b.txt", "traversal-path"), types)
        self.assertIn(("..\\outside.txt", "traversal-path"), types)
        self.assertIn(("/absolute.txt", "absolute-path"), types)
        self.assertIn(("C:relative.txt", "drive-path"), types)
        self.assertIn(("C:\\absolute.txt", "drive-path"), types)
        self.assertIn(("\\\\server\\share\\file", "absolute-path"), types)

    def test_normalized_duplicate_targets_and_symlinks(self):
        link = zipfile.ZipInfo("shortcut")
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        self.create([("Folder/File.txt", "first"), ("folder\\file.txt", "second"),
                     ("./folder//file.txt", "third"), (link, "../target")])
        issues = audit_zip(self.archive)["issues"]
        duplicates = [item for item in issues if item["type"] == "duplicate-target"]
        self.assertEqual(len(duplicates), 2)
        self.assertEqual(duplicates[0]["first_member"], "Folder/File.txt")
        self.assertIn({"type": "symlink", "member": "shortcut"}, issues)

    def test_size_and_ratio_limits_are_opt_in_and_strictly_exceeded(self):
        self.create([("data", "a" * 10000)], zipfile.ZIP_DEFLATED)
        self.assertTrue(audit_zip(self.archive)["ok"])
        self.assertTrue(audit_zip(self.archive, max_file_size=10000, max_total_size=10000)["ok"])
        types = {item["type"] for item in audit_zip(self.archive, max_file_size=10, max_total_size=20, max_ratio=2)["issues"]}
        self.assertEqual(types, {"file-size-limit", "total-size-limit", "compression-ratio-limit"})

    def test_zero_compressed_size_does_not_emit_infinity_in_json(self):
        self.create([("data", "hello")])
        data = bytearray(self.archive.read_bytes())
        directory = data.index(b"PK\x01\x02")
        struct.pack_into("<I", data, directory + 20, 0)
        self.archive.write_bytes(data)
        result = self.run_cli(self.archive, "--max-ratio", "10", "--json")
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["issues"][0]["type"], "compression-ratio-limit")
        self.assertNotIn("Infinity", result.stdout)

    def test_invalid_core_limits(self):
        self.create([])
        for options in ({"max_file_size": -1}, {"max_total_size": 1.2}, {"max_ratio": float("inf")}, {"max_ratio": 0}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                audit_zip(self.archive, **options)

    def test_cli_exit_codes_and_errors(self):
        self.create([("safe.txt", "ok")])
        clean = self.run_cli(self.archive, "--json")
        self.assertEqual(clean.returncode, 0, clean.stderr)
        self.assertTrue(json.loads(clean.stdout)["ok"])
        self.create([("../unsafe.txt", "bad")])
        findings = self.run_cli(self.archive)
        self.assertEqual(findings.returncode, 1)
        self.assertIn("traversal-path", findings.stdout)
        self.assertEqual(self.run_cli(self.root / "missing.zip").returncode, 2)
        self.archive.write_bytes(b"not-a-zip PRIVATE_CONTENT")
        broken = self.run_cli(self.archive)
        self.assertEqual(broken.returncode, 2)
        self.assertNotIn("PRIVATE_CONTENT", broken.stderr)
        for options in (("--max-total-size", "-1"), ("--max-ratio", "nan"), ("--max-ratio", "0"), ("--wat",)):
            self.assertEqual(self.run_cli(self.archive, *options).returncode, 2)
        self.assertEqual(self.run_cli("--help").returncode, 0)

    def test_member_names_are_escaped_in_text_output(self):
        self.create([("../new\nline.txt", "x")])
        result = self.run_cli(self.archive)
        self.assertEqual(result.returncode, 1)
        self.assertIn('"../new\\nline.txt"', result.stdout)


if __name__ == "__main__":
    unittest.main()
