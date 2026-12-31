import tempfile
import json
import unittest
from unittest.mock import patch
from pathlib import Path
from kore_project_doctor.scanner import scan_project
from kore_project_doctor.report import render_markdown, write_reports
from kore_project_doctor.cli import main
import kore_project_doctor.scanner as scanner_module


class ScannerTests(unittest.TestCase):
    def test_detects_basic_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(
                'password = "this-is-a-long-test-secret"\neval(user_input)\nTODO: revisit\n',
                encoding="utf-8")
            result = scan_project(root)
            codes = {item["code"] for item in result["findings"]}
            self.assertTrue({"SEC001", "SEC002", "BUG001"}.issubset(codes))
            self.assertEqual(result["summary"]["source_files"], 1)
            self.assertNotIn("root", result)
            self.assertNotIn(tmp, str(result))

    def test_ignores_dependency_folders(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "node_modules").mkdir()
            (root / "node_modules" / "bad.py").write_text("eval(x)", encoding="utf-8")
            (root / "src").mkdir()
            (root / "src" / "good.py").write_text("print('ok')", encoding="utf-8")
            self.assertEqual(scan_project(root)["summary"]["source_files"], 1)

    def test_reports_are_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "project"
            root.mkdir()
            result = scan_project(root)
            json_path, md_path = write_reports(result, Path(tmp) / "out")
            self.assertTrue(json_path.is_file())
            self.assertTrue(md_path.is_file())
            exported = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(exported["summary"]["findings_total"], len(exported["findings"]))
            markdown = md_path.read_text(encoding="utf-8")
            self.assertIn("# Diagnóstico", markdown)
            self.assertIn("## Resumo", markdown)

    def test_detects_command_sql_and_broad_exception_patterns(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(
                'os.system(command)\n'
                'cur.execute("SELECT * FROM users WHERE id=" + user_id)\n'
                'except Exception:\n',
                encoding="utf-8")
            codes = {item["code"] for item in scan_project(root)["findings"]}
            self.assertTrue({"SEC003", "SEC004", "BUG002"}.issubset(codes))

    def test_symlink_files_are_not_scanned(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "project"
            root.mkdir()
            outside = Path(tmp) / "outside.py"
            outside.write_text("eval(untrusted)", encoding="utf-8")
            link = root / "linked.py"
            try:
                link.symlink_to(outside)
            except (OSError, NotImplementedError):
                self.skipTest("Symlinks are unavailable in this environment")
            result = scan_project(root)
            self.assertEqual(result["summary"]["source_files"], 0)
            self.assertNotIn("SEC002", {item["code"] for item in result["findings"]})

    def test_cli_default_reports_are_outside_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "sample"
            root.mkdir()
            with patch("sys.argv", ["kore-project-doctor", str(root)]):
                self.assertEqual(main(), 0)
            self.assertFalse((root / "sample-kore-doctor-reports").exists())
            self.assertTrue((Path(tmp) / "sample-kore-doctor-reports" / "kore-project-doctor-report.md").is_file())

    def test_rejects_file_count_above_configured_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("a.py", "b.py", "c.py"):
                (root / name).write_text("print('ok')", encoding="utf-8")
            with patch.object(scanner_module, "MAX_FILES", 2):
                with self.assertRaisesRegex(ValueError, "2 arquivos"):
                    scan_project(root)

    def test_rejects_total_read_size_above_configured_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.py").write_text("123", encoding="utf-8")
            (root / "b.py").write_text("456", encoding="utf-8")
            with patch.object(scanner_module, "MAX_TOTAL_BYTES", 5):
                with self.assertRaisesRegex(ValueError, "100 MB"):
                    scan_project(root)

    def test_invalid_package_json_top_level_is_reported_not_crashed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "package.json").write_text("[]", encoding="utf-8")
            result = scan_project(root)
            self.assertIn("DEP001", {item["code"] for item in result["findings"]})

    def test_symlink_package_manifest_is_not_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "project"
            root.mkdir()
            outside = Path(tmp) / "outside.json"
            outside.write_text('{"dependencies":{"outside":"1.0.0"}}', encoding="utf-8")
            link = root / "package.json"
            try:
                link.symlink_to(outside)
            except (OSError, NotImplementedError):
                self.skipTest("Symlinks are unavailable in this environment")
            result = scan_project(root)
            self.assertEqual(result["summary"]["dependency_counts"], {})

    def test_invalid_root(self):
        with self.assertRaises(ValueError):
            scan_project("/path/that/does/not/exist")


if __name__ == "__main__":
    unittest.main()
