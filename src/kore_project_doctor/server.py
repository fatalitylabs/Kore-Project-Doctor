"""Servidor local opcional para usar o Project Doctor no navegador.

Expõe a UI estática e uma API local de scan (somente leitura).
Nenhum dado sai da máquina; por padrão escuta apenas em 127.0.0.1.
"""
from __future__ import annotations

import json
import mimetypes
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .config import load_config
from .scanner import scan_project


def _find_web_root() -> Path:
    # Layout do repo: <root>/src/kore_project_doctor/server.py
    here = Path(__file__).resolve()
    repo_root = here.parents[2]
    if (repo_root / "index.html").is_file() and (repo_root / "index.js").is_file():
        return repo_root
    # Fallback: diretório atual
    cwd = Path.cwd().resolve()
    if (cwd / "index.html").is_file():
        return cwd
    return repo_root


class DoctorHandler(BaseHTTPRequestHandler):
    web_root: Path = Path(".")
    server_version = "KoreProjectDoctor/2.0.0"

    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
        # Log curto no stderr padrão do servidor.
        super().log_message(fmt, *args)

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any]:
        length_header = self.headers.get("Content-Length", "0") or "0"
        try:
            length = int(length_header)
        except ValueError as exc:
            raise ValueError("Content-Length inválido.") from exc
        if length < 0 or length > 1_000_000:
            raise ValueError("Corpo da requisição inválido ou grande demais.")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            data = json.loads(raw.decode("utf-8"))
        except UnicodeDecodeError as exc:
            raise ValueError("JSON inválido: encoding UTF-8 esperado.") from exc
        if not isinstance(data, dict):
            raise ValueError("JSON inválido: esperado objeto.")
        return data

    def do_OPTIONS(self) -> None:  # noqa: N802
        # Same-origin only; no permissive CORS.
        self.send_response(204)
        self.send_header("Allow", "GET, POST, OPTIONS")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/health":
            return self._send_json(200, {
                "ok": True,
                "tool": "Kore Project Doctor",
                "mode": "local-server",
                "version": "2.0.0",
            })

        if path == "/":
            path = "/index.html"

        # Apenas arquivos estáticos conhecidos da UI.
        allowed = {"/index.html", "/index.js", "/style.css", "/kore.json"}
        if path not in allowed:
            return self._send_json(404, {"ok": False, "error": "Not found"})

        target = (self.web_root / path.lstrip("/")).resolve()
        root = self.web_root.resolve()
        try:
            target.relative_to(root)
        except ValueError:
            return self._send_json(403, {"ok": False, "error": "Forbidden"})

        if not target.is_file():
            return self._send_json(404, {"ok": False, "error": "Not found"})

        content_type, _ = mimetypes.guess_type(str(target))
        if content_type is None:
            content_type = "application/octet-stream"
        if target.suffix in {".html", ".js", ".css", ".json"}:
            content_type = f"{content_type}; charset=utf-8" if "charset=" not in content_type else content_type
        body = target.read_bytes()
        return self._send_bytes(200, body, content_type)

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path != "/api/scan":
            return self._send_json(404, {"ok": False, "error": "Not found"})
        try:
            payload = self._read_json_body()
            project = str(payload.get("path") or "").strip()
            if not project:
                return self._send_json(400, {"ok": False, "error": "Campo 'path' é obrigatório."})

            project_path = Path(project).expanduser().resolve()
            config = load_config(project_path)
            # Opções seguras e locais vindas da UI.
            if payload.get("noScore") is True:
                config.score = False
            if payload.get("failOn") in {"critical", "high", "medium", "low", "info", None}:
                config.fail_on = payload.get("failOn")

            result = scan_project(project_path, config=config)
            return self._send_json(200, {"ok": True, "result": result})
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            return self._send_json(400, {"ok": False, "error": str(exc)})
        except Exception as exc:  # pragma: no cover - guarda final
            return self._send_json(500, {"ok": False, "error": f"Erro interno: {exc}"})


def _is_loopback_host(host: str) -> bool:
    h = (host or "").strip().lower()
    return h in {"127.0.0.1", "localhost", "::1"}


def serve(host: str = "127.0.0.1", port: int = 8765, open_browser: bool = False, allow_remote: bool = False) -> ThreadingHTTPServer:
    """Inicia o servidor local (bloqueante)."""
    if not allow_remote and not _is_loopback_host(host):
        raise ValueError(
            f"Recusando bind em host não-loopback ({host!r}) sem --allow-remote. "
            "O servidor expõe scan de caminhos locais legíveis por este processo."
        )
    web_root = _find_web_root()
    DoctorHandler.web_root = web_root
    server = ThreadingHTTPServer((host, port), DoctorHandler)
    url = f"http://{host}:{port}/"
    print(f"Kore Project Doctor UI: {url}")
    print(f"Raiz web: {web_root}")
    print("Servidor local somente leitura. Ctrl+C para encerrar.")

    if open_browser:
        threading.Timer(0.2, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        print("Servidor encerrado.")
    return server
