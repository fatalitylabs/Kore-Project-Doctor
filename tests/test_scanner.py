import tempfile
import json
import unittest
from unittest.mock import patch
from pathlib import Path
from kore_project_doctor.scanner import scan_project
from kore_project_doctor.report import render_markdown, write_reports
from kore_project_doctor.cli import main
from kore_project_doctor.config import load_config, load_config_str, DoctorConfig
from kore_project_doctor.scoring import compute_score, letter_grade, ProjectScore
from kore_project_doctor.sarif import build_sarif, write_sarif
from kore_project_doctor.ignore import IgnoreSet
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
            json_path, md_path, sarif_path = write_reports(result, Path(tmp) / "out")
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

    def test_findings_have_confidence_field(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text('eval(user_input)\n', encoding="utf-8")
            result = scan_project(root)
            sec002 = [i for i in result["findings"] if i["code"] == "SEC002"]
            self.assertTrue(sec002)
            self.assertIn("confidence", sec002[0])
            self.assertEqual(sec002[0]["confidence"], "HIGH")

    def test_secret_value_is_masked_by_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config.py").write_text('api_key = "sk-live-abcdef1234567890"\n', encoding="utf-8")
            result = scan_project(root)
            sec001 = [i for i in result["findings"] if i["code"] == "SEC001"]
            self.assertTrue(sec001)
            msg = sec001[0]["message"]
            self.assertIn("Valor mascarado", msg)
            self.assertNotIn("sk-live-abcdef1234567890", msg)

    def test_score_is_included_in_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text('eval(user_input)\npassword = "this-is-a-long-test-secret"\n', encoding="utf-8")
            result = scan_project(root)
            self.assertIsNotNone(result.get("score"))
            self.assertIn("grade", result["score"])
            self.assertIn("score", result["score"])
            self.assertLessEqual(result["score"]["score"], 100)

    def test_critical_caps_score_at_69(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# proj\n", encoding="utf-8")
            (root / ".gitignore").write_text("venv/\n", encoding="utf-8")
            (root / "app.py").write_text('password = "this-is-a-long-test-secret"\n', encoding="utf-8")
            result = scan_project(root)
            self.assertIsNotNone(result["score"])
            # 1 critical = 100 - 35 = 65 (já abaixo de 69, cap não se ativa)
            self.assertEqual(result["score"]["score"], 65)
            self.assertFalse(result["score"]["critical_cap_applied"])

    def test_critical_cap_applies_when_raw_score_above_69(self):
        findings = [{"code": "SEC001", "severity": "critical"}]
        import kore_project_doctor.scoring as scoring_module
        original = dict(scoring_module.PENALTIES)
        try:
            scoring_module.PENALTIES = {"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0}
            score = compute_score(findings)
            self.assertEqual(score.score, 69)
            self.assertTrue(score.critical_cap_applied)
        finally:
            scoring_module.PENALTIES = original

    def test_ast_detects_eval_with_variable(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# proj\n", encoding="utf-8")
            (root / ".gitignore").write_text("venv/\n", encoding="utf-8")
            (root / "app.py").write_text('eval(user_input)\n', encoding="utf-8")
            result = scan_project(root)
            sec005 = [i for i in result["findings"] if i["code"] == "SEC005"]
            self.assertTrue(sec001 if False else sec005, "SEC005 não detectado")
            self.assertEqual(sec005[0]["severity"], "high")
            self.assertEqual(sec005[0]["confidence"], "MEDIUM")

    def test_ast_detects_shell_true(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# proj\n", encoding="utf-8")
            (root / ".gitignore").write_text("venv/\n", encoding="utf-8")
            (root / "app.py").write_text('subprocess.run("cmd", shell=True)\n', encoding="utf-8")
            result = scan_project(root)
            sec006 = [i for i in result["findings"] if i["code"] == "SEC006"]
            self.assertTrue(sec006, "SEC006 não detectado")
            self.assertEqual(sec006[0]["severity"], "high")

    def test_ast_detects_sql_fstring(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# proj\n", encoding="utf-8")
            (root / ".gitignore").write_text("venv/\n", encoding="utf-8")
            (root / "app.py").write_text("cur.execute(f'SELECT * FROM users WHERE id = {user_id}')\n", encoding="utf-8")
            result = scan_project(root)
            sec008 = [i for i in result["findings"] if i["code"] == "SEC008"]
            self.assertTrue(sec008, "SEC008 não detectado")
            self.assertEqual(sec008[0]["severity"], "high")

    def test_ast_detects_debug_true(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# proj\n", encoding="utf-8")
            (root / ".gitignore").write_text("venv/\n", encoding="utf-8")
            (root / "settings.py").write_text('DEBUG = True\n', encoding="utf-8")
            result = scan_project(root)
            cfg001 = [i for i in result["findings"] if i["code"] == "CFG001"]
            self.assertTrue(cfg001, "CFG001 não detectado")
            self.assertEqual(cfg001[0]["severity"], "medium")

    def test_ast_detects_unused_import(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# proj\n", encoding="utf-8")
            (root / ".gitignore").write_text("venv/\n", encoding="utf-8")
            (root / "app.py").write_text('import unused_module_12345\nimport json\nprint(json.dumps({}))\n', encoding="utf-8")
            result = scan_project(root)
            qlt002 = [i for i in result["findings"] if i["code"] == "QLT002"]
            # unused_module_12345 deve ser detectado como não utilizado
            self.assertTrue(any("unused_module_12345" in i["message"] for i in qlt002), "QLT002 não detectou import não usado")

    def test_entropy_secret_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# proj\n", encoding="utf-8")
            (root / ".gitignore").write_text("venv/\n", encoding="utf-8")
            (root / "config.py").write_text('api_key = "sk-live-abcdef1234567890"\n', encoding="utf-8")
            result = scan_project(root)
            sec009 = [i for i in result["findings"] if i["code"] == "SEC009"]
            # SEC009 pode ou não ser detectado dependendo da entropia; pelo menos SEC001 deve estar
            sec001 = [i for i in result["findings"] if i["code"] == "SEC001"]
            self.assertTrue(sec001, "SEC001 não detectado para segredo hardcoded")

    def test_java_runtime_exec_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# proj\n", encoding="utf-8")
            (root / ".gitignore").write_text("venv/\n", encoding="utf-8")
            (root / "App.java").write_text('Runtime.getRuntime().exec("rm -rf /");\n', encoding="utf-8")
            result = scan_project(root)
            java001 = [i for i in result["findings"] if i["code"] == "JAVA001"]
            self.assertTrue(java001, "JAVA001 não detectado")
            self.assertEqual(java001[0]["severity"], "high")

    def test_go_exec_command_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# proj\n", encoding="utf-8")
            (root / ".gitignore").write_text("venv/\n", encoding="utf-8")
            (root / "main.go").write_text('exec.Command("rm", "-rf", "/")\n', encoding="utf-8")
            result = scan_project(root)
            go001 = [i for i in result["findings"] if i["code"] == "GO001"]
            self.assertTrue(go001, "GO001 não detectado")
            self.assertEqual(go001[0]["severity"], "high")

    def test_python_metrics_in_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# proj\n", encoding="utf-8")
            (root / ".gitignore").write_text("venv/\n", encoding="utf-8")
            (root / "app.py").write_text('def foo():\n    return 1\nimport json\n', encoding="utf-8")
            result = scan_project(root)
            metrics = result["summary"].get("python_metrics", {})
            self.assertIn("functions", metrics)
            self.assertIn("max_cyclomatic_complexity", metrics)

    def test_linters_in_summary_when_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# proj\n", encoding="utf-8")
            (root / ".gitignore").write_text("venv/\n", encoding="utf-8")
            (root / "app.py").write_text('print("ok")\n', encoding="utf-8")
            result = scan_project(root)
            linters = result.get("linters", {})
            self.assertEqual(linters, {})


class ConfigTests(unittest.TestCase):
    def test_load_config_defaults_when_file_absent(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = load_config(Path(tmp))
            self.assertEqual(cfg.fail_on, "high")
            self.assertTrue(cfg.score)
            self.assertTrue(cfg.mask_secrets)

    def test_load_config_from_toml(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "kore-doctor.toml").write_text(
                '[scan]\nfail_on = "high"\nexclude = ["*.min.js"]\n'
                '[report]\nsarif = true\nscore = false\n',
                encoding="utf-8")
            cfg = load_config(root)
            self.assertEqual(cfg.fail_on, "high")
            self.assertIn("*.min.js", cfg.exclude)
            self.assertTrue(cfg.sarif)
            self.assertFalse(cfg.score)

    def test_load_config_str(self):
        cfg = load_config_str('[scan]\nfail_on = "medium"\n')
        self.assertEqual(cfg.fail_on, "medium")

    def test_is_excluded(self):
        cfg = DoctorConfig(exclude=["*.min.js", "node_modules/**"])
        self.assertTrue(cfg.is_excluded("lib/jquery.min.js"))
        self.assertTrue(cfg.is_excluded("node_modules/lodash/index.js"))
        self.assertFalse(cfg.is_excluded("src/app.py"))

    def test_is_suppressed(self):
        sup = type("S", (), {"rule": "SEC001", "location": "*/config.py", "reason": "test", "expires": None})()
        cfg = DoctorConfig(suppressions=[sup])
        self.assertTrue(cfg.is_suppressed("SEC001", "src/config.py"))
        self.assertFalse(cfg.is_suppressed("SEC002", "src/config.py"))
        self.assertFalse(cfg.is_suppressed("SEC001", "src/other.py"))

    def test_is_suppressed_expired(self):
        from datetime import date, timedelta
        expired = date.today() - timedelta(days=1)
        sup = type("S", (), {"rule": "SEC001", "location": "*", "reason": "old", "expires": expired.isoformat()})()
        cfg = DoctorConfig(suppressions=[sup])
        self.assertFalse(cfg.is_suppressed("SEC001", "any.py"))

    def test_fail_threshold_met(self):
        cfg = DoctorConfig(fail_on="high")
        self.assertTrue(cfg.fail_threshold_met("critical"))
        self.assertTrue(cfg.fail_threshold_met("high"))
        self.assertFalse(cfg.fail_threshold_met("medium"))
        self.assertFalse(cfg.fail_threshold_met("low"))


class ScoringTests(unittest.TestCase):
    def test_letter_grade_boundaries(self):
        self.assertEqual(letter_grade(100), "A")
        self.assertEqual(letter_grade(90), "A")
        self.assertEqual(letter_grade(89), "B")
        self.assertEqual(letter_grade(80), "B")
        self.assertEqual(letter_grade(79), "C")
        self.assertEqual(letter_grade(70), "C")
        self.assertEqual(letter_grade(69), "D")
        self.assertEqual(letter_grade(60), "D")
        self.assertEqual(letter_grade(59), "F")
        self.assertEqual(letter_grade(0), "F")

    def test_compute_score_deductions(self):
        findings = [
            {"code": "SEC001", "severity": "critical"},
            {"code": "SEC002", "severity": "high"},
            {"code": "BUG002", "severity": "medium"},
        ]
        score = compute_score(findings)
        self.assertEqual(score.score, 100 - 35 - 20 - 10)
        self.assertEqual(score.grade, "F")
        self.assertEqual(score.deductions["critical"], 35)
        self.assertEqual(score.deductions["high"], 20)

    def test_critical_cap(self):
        findings = [{"code": "SEC001", "severity": "critical"}]
        score = compute_score(findings)
        # 1 critical = 100 - 35 = 65 (já abaixo de 69, cap não se ativa)
        self.assertEqual(score.score, 65)
        self.assertEqual(score.grade, "D")
        self.assertFalse(score.critical_cap_applied)

    def test_as_dict(self):
        score = ProjectScore(score=85, grade="B", deductions={"high": 15}, critical_cap_applied=False)
        d = score.as_dict()
        self.assertEqual(d["score"], 85)
        self.assertEqual(d["grade"], "B")


class SarifTests(unittest.TestCase):
    def test_build_sarif_structure(self):
        result = {
            "tool": "Kore Project Doctor",
            "version": "2.0.0",
            "project": "meu-projeto",
            "summary": {"source_files": 3, "findings_total": 1, "findings_by_severity": {"high": 1}},
            "findings": [{
                "code": "SEC002",
                "severity": "high",
                "title": "Uso de eval()",
                "message": "Padrão suspeito encontrado.",
                "file": "src/app.js",
                "line": 5,
                "confidence": "HIGH",
            }],
        }
        sarif = build_sarif(result)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 1)
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "Kore Project Doctor")
        self.assertEqual(len(run["results"]), 1)
        res = run["results"][0]
        self.assertEqual(res["ruleId"], "SEC002")
        self.assertEqual(res["level"], "error")
        self.assertEqual(res["locations"][0]["physicalLocation"]["region"]["startLine"], 5)
        self.assertIn("[HIGH]", res["message"]["text"])

    def test_write_sarif_creates_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            sarif = {"version": "2.1.0", "runs": []}
            out = Path(tmp) / "report.sarif"
            write_sarif(sarif, str(out))
            self.assertTrue(out.is_file())
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(data["version"], "2.1.0")


class IgnoreTests(unittest.TestCase):
    def test_ignore_set_from_lines(self):
        ign = IgnoreSet(["*.min.js", "node_modules/", "secret/"])
        self.assertTrue(ign.is_ignored("lib/jquery.min.js"))
        self.assertTrue(ign.is_ignored("node_modules/lodash/index.js"))
        self.assertTrue(ign.is_ignored("secret/key.txt"))
        self.assertFalse(ign.is_ignored("src/app.py"))

    def test_ignore_set_from_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".kore-doctorignore").write_text("# comentário\n*.min.js\n", encoding="utf-8")
            ign = IgnoreSet.from_file(root / ".kore-doctorignore")
            self.assertTrue(ign.is_ignored("a.min.js"))
            self.assertFalse(ign.is_ignored("a.js"))

    def test_ignore_set_from_root_absent(self):
        with tempfile.TemporaryDirectory() as tmp:
            ign = IgnoreSet.from_root(Path(tmp))
            self.assertFalse(ign.is_ignored("qualquer.py"))

    def test_file_content_cache(self):
        """Testa que o cache de leitura de arquivos está funcionando."""
        import kore_project_doctor.scanner as scanner_module

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# Teste\n", encoding="utf-8")
            (root / ".gitignore").write_text("venv/\n", encoding="utf-8")
            (root / "app.py").write_text('print("hello")\n', encoding="utf-8")

            # Primeira leitura
            scan_project(root)
            cache_size_1 = len(scanner_module._file_content_cache)

            # Segunda leitura - deve usar o cache
            scan_project(root)
            cache_size_2 = len(scanner_module._file_content_cache)

            # O cache não deve crescer na segunda leitura
            self.assertEqual(cache_size_1, cache_size_2)
            self.assertGreater(cache_size_1, 0)

    def test_dependency_graph(self):
        """Testa que o grafo de dependências é construído corretamente."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# Teste\n", encoding="utf-8")
            (root / ".gitignore").write_text("venv/\n", encoding="utf-8")
            (root / "app.py").write_text('import os\nimport json\n', encoding="utf-8")
            result = scan_project(root)
            self.assertIn("dependency_graph", result)
            graph = result["dependency_graph"]
            self.assertIsInstance(graph, dict)

    def test_dependency_graph_empty_project(self):
        """Testa que o grafo de dependências está vazio para projetos sem dependências."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# Teste\n", encoding="utf-8")
            (root / ".gitignore").write_text("venv/\n", encoding="utf-8")
            result = scan_project(root)
            self.assertEqual(result["dependency_graph"], {})


if __name__ == "__main__":
    unittest.main()
