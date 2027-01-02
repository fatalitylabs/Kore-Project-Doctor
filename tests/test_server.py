"""Testes do servidor local (modo --serve)."""
import json
import threading
import tempfile
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from kore_project_doctor.server import DoctorHandler, _is_loopback_host, serve


def _start_server():
    DoctorHandler.web_root = Path(__file__).resolve().parents[1]
    srv = ThreadingHTTPServer(("127.0.0.1", 0), DoctorHandler)
    port = srv.server_port
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port, t


class ServerTests(unittest.TestCase):
    def test_health_endpoint(self):
        srv, port, t = _start_server()
        try:
            resp = urlopen(f"http://127.0.0.1:{port}/api/health", timeout=5)
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(data["ok"])
            self.assertEqual(data["tool"], "Kore Project Doctor")
            self.assertEqual(data["mode"], "local-server")
        finally:
            srv.shutdown(); srv.server_close(); t.join(timeout=2)

    def test_scan_endpoint(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# Demo\n", encoding="utf-8")
            (root / ".gitignore").write_text("venv/\n", encoding="utf-8")
            (root / "app.js").write_text("eval(x)\n", encoding="utf-8")

            srv, port, t = _start_server()
            try:
                body = json.dumps({"path": str(root)}).encode("utf-8")
                req = Request(f"http://127.0.0.1:{port}/api/scan", data=body, headers={"Content-Type": "application/json"})
                resp = urlopen(req, timeout=10)
                self.assertEqual(resp.status, 200)
                data = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(data["ok"])
                result = data["result"]
                self.assertEqual(result["tool"], "Kore Project Doctor")
                self.assertGreaterEqual(result["summary"]["findings_total"], 1)
                codes = {f["code"] for f in result["findings"]}
                self.assertIn("SEC002", codes)
            finally:
                srv.shutdown(); srv.server_close(); t.join(timeout=2)

    def test_scan_missing_path(self):
        srv, port, t = _start_server()
        try:
            body = json.dumps({}).encode("utf-8")
            req = Request(f"http://127.0.0.1:{port}/api/scan", data=body, headers={"Content-Type": "application/json"})
            with self.assertRaises(HTTPError) as ctx:
                urlopen(req, timeout=5)
            self.assertEqual(ctx.exception.code, 400)
            data = json.loads(ctx.exception.read().decode("utf-8"))
            self.assertFalse(data["ok"])
            self.assertIn("path", data["error"].lower())
        finally:
            srv.shutdown(); srv.server_close(); t.join(timeout=2)

    def test_scan_invalid_json(self):
        srv, port, t = _start_server()
        try:
            body = b"{not-json"
            req = Request(f"http://127.0.0.1:{port}/api/scan", data=body, headers={"Content-Type": "application/json"})
            with self.assertRaises(HTTPError) as ctx:
                urlopen(req, timeout=5)
            self.assertEqual(ctx.exception.code, 400)
            data = json.loads(ctx.exception.read().decode("utf-8"))
            self.assertFalse(data["ok"])
        finally:
            srv.shutdown(); srv.server_close(); t.join(timeout=2)

    def test_scan_rejects_large_body(self):
        srv, port, t = _start_server()
        try:
            body = b"{" + (b"a" * 1_000_010) + b"}"
            req = Request(f"http://127.0.0.1:{port}/api/scan", data=body, headers={"Content-Type": "application/json"})
            with self.assertRaises(HTTPError) as ctx:
                urlopen(req, timeout=5)
            self.assertEqual(ctx.exception.code, 400)
            data = json.loads(ctx.exception.read().decode("utf-8"))
            self.assertFalse(data["ok"])
            self.assertIn("grande", data["error"].lower())
        finally:
            srv.shutdown(); srv.server_close(); t.join(timeout=2)

    def test_index_served(self):
        srv, port, t = _start_server()
        try:
            resp = urlopen(f"http://127.0.0.1:{port}/", timeout=5)
            self.assertEqual(resp.status, 200)
            body = resp.read().decode("utf-8", errors="replace")
            self.assertIn("Kore Project Doctor", body)
        finally:
            srv.shutdown(); srv.server_close(); t.join(timeout=2)

    def test_refuses_non_loopback_by_default(self):
        self.assertTrue(_is_loopback_host("127.0.0.1"))
        self.assertTrue(_is_loopback_host("localhost"))
        self.assertTrue(_is_loopback_host("::1"))
        self.assertFalse(_is_loopback_host("0.0.0.0"))
        with self.assertRaises(ValueError):
            serve(host="0.0.0.0", port=0, open_browser=False, allow_remote=False)


if __name__ == "__main__":
    unittest.main()
