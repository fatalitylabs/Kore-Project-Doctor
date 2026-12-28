import tempfile
import unittest
from pathlib import Path
from kore_project_doctor.scanner import scan_project
from kore_project_doctor.report import render_markdown, write_reports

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
            self.assertIn("# Diagnóstico", render_markdown(result))

    def test_detects_command_sql_and_broad_exception_patterns(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(
                'os.system(command)\\n'
                'cur.execute("SELECT * FROM users WHERE id=" + user_id)\\n'
                'except Exception:\\n',
                encoding="utf-8")
            codes = {item["code"] for item in scan_project(root)["findings"]}
            self.assertTrue({"SEC003", "SEC004", "BUG002"}.issubset(codes))

    def test_invalid_root(self):
        with self.assertRaises(ValueError):
            scan_project("/path/that/does/not/exist")

if __name__ == "__main__":
    unittest.main()
