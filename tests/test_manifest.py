import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ManifestTests(unittest.TestCase):
    def test_kore_manifest_has_matching_identity_and_version(self):
        manifest = json.loads((ROOT / "kore.json").read_text(encoding="utf-8"))
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertEqual(manifest["id"], "kore-project-doctor")
        version = re.search(r'^version = "([^"]+)"$', pyproject, re.MULTILINE)
        self.assertIsNotNone(version)
        self.assertEqual(manifest["version"], version.group(1))
        index_js = (ROOT / "index.js").read_text(encoding="utf-8")
        self.assertIn('const VERSION = "' + manifest["version"] + '";', index_js)
        from kore_project_doctor.scanner import VERSION as scanner_version
        self.assertEqual(scanner_version, manifest["version"])


if __name__ == "__main__":
    unittest.main()
