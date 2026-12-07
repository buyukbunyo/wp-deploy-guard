import contextlib
import hashlib
import html
import io
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from wp_deploy_guard.core import AuditError, _digest, scan, compare, exclusion, risk
from wp_deploy_guard.cli import main, render


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.a, self.b = self.root / "source", self.root / "target"
        for root in (self.a, self.b):
            for folder in ("wp-admin", "wp-content", "wp-includes"):
                (root / folder).mkdir(parents=True)
            (root / "wp-includes/version.php").write_bytes(b"version")

    def put(self, root, rel, data=b"test"):
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(args))
        return code, out.getvalue(), err.getvalue()

    def make_junction(self, target, path):
        import _winapi

        try:
            _winapi.CreateJunction(str(target), str(path))
        except PermissionError:
            self.skipTest("Junction creation denied")
        self.addCleanup(path.rmdir)

    def test_identical(self):
        result = compare(scan(self.a), scan(self.b))
        self.assertEqual(result["summary"], dict(missing_on_target=0, extra_on_target=0, modified=0, unchanged=1))

    def test_sha256(self):
        self.put(self.a, "index.php", b"abc")
        self.assertEqual(scan(self.a).files["index.php"].sha256, hashlib.sha256(b"abc").hexdigest())

    @unittest.skipUnless(os.name == "nt", "Windows file metadata")
    def test_windows_path_and_handle_use_shared_creation_time(self):
        path = self.put(self.a, "fixture.txt", b"abc")
        info = path.lstat()
        common = dict(
            st_dev=info.st_dev, st_ino=info.st_ino, st_mode=info.st_mode,
            st_size=info.st_size, st_mtime_ns=info.st_mtime_ns, st_birthtime_ns=info.st_ctime_ns,
        )
        path_info = SimpleNamespace(**common, st_ctime_ns=info.st_ctime_ns + 100)
        handle_info = SimpleNamespace(**common, st_ctime_ns=info.st_ctime_ns + 200)
        updated_handle = SimpleNamespace(**common, st_ctime_ns=info.st_ctime_ns + 300)

        with patch.object(Path, "lstat", return_value=path_info):
            with patch("wp_deploy_guard.core.os.fstat", return_value=handle_info):
                self.assertEqual(_digest(path, path_info).sha256, hashlib.sha256(b"abc").hexdigest())
            with patch("wp_deploy_guard.core.os.fstat", side_effect=(handle_info, updated_handle)):
                with self.assertRaisesRegex(AuditError, "File changed during hashing"):
                    _digest(path, path_info)

    def test_same_size_change(self):
        self.put(self.a, "index.php", b"aaa")
        self.put(self.b, "index.php", b"bbb")
        self.assertEqual(compare(scan(self.a), scan(self.b))["changes"][0]["status"], "modified")

    def test_add_remove(self):
        self.put(self.a, "a.php")
        self.put(self.b, "b.php")
        self.assertEqual([c["status"] for c in compare(scan(self.a), scan(self.b))["changes"]], ["missing_on_target", "extra_on_target"])

    def test_protected_exclusions(self):
        for rel in ["wp-config.php", ".env.production", "wp-content/uploads/secret.jpg", "backup.sql.gz", "wp-content/cache/a.php", ".git/config", "private.key"]:
            self.put(self.a, rel, b"SECRET")
        inv = scan(self.a)
        self.assertEqual(set(inv.files), {"wp-includes/version.php"})
        self.assertEqual(len(inv.skipped), 7)

    def test_case_insensitive_protection(self):
        self.assertEqual(exclusion("WP-CONFIG.PHP", ()), "protected-name")

    def test_custom_glob(self):
        self.put(self.a, "wp-content/test.tmp")
        self.assertNotIn("wp-content/test.tmp", scan(self.a, excludes=("*.tmp",)).files)

    def test_symlink(self):
        outside = self.put(self.root, "outside.txt", b"SECRET")
        try:
            (self.a / "link.txt").symlink_to(outside)
        except OSError:
            self.skipTest("Symlink creation unavailable")
        inv = scan(self.a)
        self.assertNotIn("link.txt", inv.files)
        self.assertTrue(compare(inv, scan(self.b))["unexpected_skips"])
        self.assertEqual(self.run_cli("scan", str(self.a))[0], 2)

    def test_root_with_linked_parent(self):
        link = self.root / "alias"
        if os.name == "nt":
            self.make_junction(self.a, link)
        else:
            link.symlink_to(self.a, target_is_directory=True)
            self.addCleanup(link.unlink)
        code, out, err = self.run_cli("scan", str(link / "wp-includes"), "--generic")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("without links or reparse points", err)

    @unittest.skipUnless(os.name == "nt", "Windows junctions")
    def test_nested_junction_is_incomplete(self):
        junction = self.a / "junction"
        self.make_junction(self.b, junction)
        code, out, err = self.run_cli("compare", str(self.a), str(self.b))
        self.assertEqual((code, err), (2, ""))
        report = json.loads(out)
        self.assertEqual(report["source_skipped"], [{"path": "junction", "reason": "link-or-reparse-point"}])
        self.assertTrue(report["unexpected_skips"])

    @unittest.skipUnless(os.name == "nt", "Windows UNC paths")
    def test_unc_root_rejected_before_filesystem_access(self):
        with patch.object(Path, "lstat") as lstat:
            code, out, err = self.run_cli("scan", r"\\example.invalid\snapshot", "--generic")
        lstat.assert_not_called()
        self.assertEqual((code, out), (2, ""))
        self.assertIn("local drive", err)

    @unittest.skipUnless(os.name == "nt", "Windows mapped drives")
    def test_mapped_drive_rejected_before_filesystem_access(self):
        from ctypes import windll

        with patch.object(windll.kernel32, "GetDriveTypeW", return_value=4), patch.object(Path, "lstat") as lstat:
            code, out, err = self.run_cli("scan", str(self.a), "--generic")
        lstat.assert_not_called()
        self.assertEqual((code, out), (2, ""))
        self.assertIn("local drive", err)

    def test_wrong_root(self):
        with self.assertRaises(AuditError):
            scan(self.root)
        self.assertEqual(scan(self.root, require_wordpress=False).scope, "generic")

    def test_nonexistent_cli(self):
        code, out, err = self.run_cli("scan", str(self.root / "missing"))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("incomplete", err)

    def test_risk(self):
        self.assertEqual(risk("wp-admin/index.php"), "high")
        self.assertEqual(risk("wp-content/plugins/foo/readme.txt"), "review")
        self.assertEqual(risk("readme.html"), "normal")

    def test_cli_exit_codes(self):
        self.assertEqual(self.run_cli("compare", str(self.a), str(self.b))[0], 0)
        self.put(self.b, "index.php")
        code, out, _ = self.run_cli("compare", str(self.a), str(self.b))
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["summary"]["extra_on_target"], 1)

    def test_does_not_modify_sources(self):
        path = self.put(self.a, "index.php")
        before = path.stat()
        scan(self.a)
        after = path.stat()
        self.assertEqual(before.st_mtime_ns, after.st_mtime_ns)
        self.assertEqual(path.read_bytes(), b"test")

    def test_html_escaped(self):
        report = {"kind": "inventory", "scope": "generic", "file_count": 1, "files": {"<script>alert(1)</script>": {}}}
        result = render(report, "html")
        self.assertNotIn("<script>", result)
        self.assertIn("&lt;script&gt;", result)

    def test_cli_reports_with_unicode_and_spaces(self):
        root = self.a.rename(self.root / "Türkçe kaynak")
        relative = "wp-content/İçerik örneği.txt"
        self.put(root, relative, b"fixture")
        reports = {}
        for fmt in ("json", "markdown", "html"):
            with self.subTest(format=fmt):
                code, out, err = self.run_cli("scan", str(root), "--format", fmt)
                self.assertEqual((code, err), (0, ""))
                if fmt == "markdown":
                    out = out.split("```json\n", 1)[1].split("\n```", 1)[0]
                if fmt == "html":
                    out = html.unescape(out.split("<pre>", 1)[1].split("</pre>", 1)[0])
                reports[fmt] = json.loads(out)
        self.assertIn(relative, reports["json"]["files"])
        self.assertEqual(reports["markdown"], reports["json"])
        self.assertEqual(reports["html"], reports["json"])

    def test_markdown_fence_safe(self):
        report = {"kind": "inventory", "scope": "generic", "file_count": 1, "files": {"```": {}}}
        self.assertEqual(render(report, "markdown").count("```"), 2)

    def test_policy_mismatch(self):
        source = scan(self.a)
        target = scan(self.b, excludes=("foo",))
        with self.assertRaisesRegex(AuditError, "different scan policies"):
            compare(source, target)

    def test_read_failure_is_not_clean(self):
        with patch("wp_deploy_guard.core._digest", side_effect=PermissionError):
            code, out, err = self.run_cli("scan", str(self.a))
        self.assertEqual((code, out), (2, ""))
        self.assertIn("'wp-includes/version.php': PermissionError", err)

    def test_changed_file_error_preserves_relative_path(self):
        with patch("wp_deploy_guard.core._digest", side_effect=AuditError("File changed during hashing")):
            code, out, err = self.run_cli("scan", str(self.a))
        self.assertEqual((code, out), (2, ""))
        self.assertIn("'wp-includes/version.php': File changed during hashing", err)

    def test_deterministic_reports(self):
        self.put(self.a, "z.php")
        self.put(self.a, "a.php")
        first = self.run_cli("scan", str(self.a))
        self.assertEqual((first[0], first[2]), (0, ""))
        self.assertEqual(first, self.run_cli("scan", str(self.a)))

    def test_empty_file(self):
        self.put(self.a, "empty.txt", b"")
        self.assertEqual(scan(self.a).files["empty.txt"].sha256, hashlib.sha256(b"").hexdigest())


if __name__ == "__main__":
    unittest.main()
