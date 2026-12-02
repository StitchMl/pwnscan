from __future__ import annotations

import base64
import json
import secrets
import sys
import threading
import time
import uuid
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qs, urlparse

from . import __version__
from .analyzer import scan_bytes, scan_file
from .ghidra import (
    GhidraError,
    default_cache_path,
    export_headless,
    find_headless_executable,
    is_cache_valid,
    write_cached_export,
)
from .model import GUARDED_PREFIX, NO_FLAG_PATH, ScanReport
from .report import render_batch_markdown, render_json, render_markdown

LOCALHOST = "127.0.0.1"
MAX_REQUEST_BODY = 64 * 1024 * 1024
IGNORED_BATCH_SUFFIXES = (".ghidra.json", ".report.json", ".report.txt", ".report.md")
CSP_NONCE_PLACEHOLDER = "__CSP_NONCE__"


def _iter_batch_targets(directory: Path) -> list[Path]:
    return sorted(
        path
        for path in directory.iterdir()
        if path.is_file() and not any(path.name.endswith(suffix) for suffix in IGNORED_BATCH_SUFFIXES)
    )


def _resolve_existing_path(raw: object) -> Path:
    if not isinstance(raw, str):
        raise ValueError("path must be a string")
    cleaned = raw.strip()
    if not cleaned or "\x00" in cleaned:
        raise ValueError("invalid path")
    resolved = Path(cleaned).expanduser().resolve()
    if not resolved.is_file() and not resolved.is_dir():
        raise FileNotFoundError("path not found: %s" % cleaned)
    return resolved


def _resolve_existing_file(raw: object) -> Path:
    resolved = _resolve_existing_path(raw)
    if not resolved.is_file():
        raise ValueError("target must be a file: %s" % resolved)
    return resolved


def _sanitize_upload_name(raw: object) -> str:
    if not isinstance(raw, str):
        return "upload.bin"
    cleaned = raw.replace("\\", "/").split("/")[-1].strip()
    cleaned = "".join(ch for ch in cleaned if ch.isprintable() and ch not in '<>:"|?*')
    return cleaned or "upload.bin"


def _safe_download_name(stem: str, extension: str) -> str:
    cleaned = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in stem).strip("._")
    base = cleaned or "pwnscan-report"
    return f"{base}.{extension}"


def _serialize_report(report: ScanReport, local_path: Optional[Path]) -> dict[str, Any]:
    has_cache = bool(local_path is not None and is_cache_valid(local_path, default_cache_path(local_path)))
    top_severity = report.findings[0].severity if report.findings else "none"
    name = local_path.name if local_path is not None else Path(report.target).name
    return {
        "report": report.as_dict(),
        "meta": {
            "name": name or report.target,
            "local_path": str(local_path) if local_path is not None else None,
            "has_ghidra_cache": has_cache,
            "ghidra_merged": "ghidra" in report.binary.metadata,
            "top_severity": top_severity,
        },
    }


def _load_index_html() -> str:
    return resources.files("pwnscan.web").joinpath("index.html").read_text(encoding="utf-8")


class WebUIState:
    def __init__(
        self,
        initial_target: Optional[Path] = None,
        ghidra_home: Optional[Path] = None,
        ghidra_script: Optional[Path] = None,
        ghidra_timeout: int = 300,
    ) -> None:
        self.initial_target = initial_target.resolve() if initial_target is not None else None
        self.ghidra_home = ghidra_home
        self.ghidra_script = ghidra_script
        self.ghidra_timeout = ghidra_timeout
        self._lock = threading.Lock()
        self._jobs: dict[str, dict[str, Any]] = {}
        self._reports_by_key: dict[str, ScanReport] = {}
        self._last_batch: list[ScanReport] = []

    def ghidra_info(self) -> dict[str, Any]:
        executable = find_headless_executable(self.ghidra_home)
        return {
            "available": executable is not None,
            "executable": str(executable) if executable is not None else None,
        }

    def initial_info(self) -> dict[str, Any]:
        return {
            "version": __version__,
            "initial_target": str(self.initial_target) if self.initial_target is not None else None,
            "ghidra": self.ghidra_info(),
            "guarded_prefix": GUARDED_PREFIX,
            "no_flag_path": NO_FLAG_PATH,
        }

    def _store_report(self, report: ScanReport, local_path: Optional[Path]) -> None:
        with self._lock:
            self._reports_by_key[report.sha256] = report
            self._reports_by_key[report.target] = report
            if local_path is not None:
                self._reports_by_key[str(local_path)] = report

    def _scan_local_file(self, target: Path, use_ghidra_cache: bool) -> dict[str, Any]:
        cache_path = default_cache_path(target)
        sidecar = cache_path if (use_ghidra_cache and is_cache_valid(target, cache_path)) else None
        report = scan_file(target, sidecar)
        self._store_report(report, target)
        return _serialize_report(report, target)

    def scan_path(self, raw_path: object, use_ghidra_cache: bool = True) -> dict[str, Any]:
        target = _resolve_existing_path(raw_path)
        if target.is_file():
            item = self._scan_local_file(target, use_ghidra_cache)
            return {"mode": "single", "target": str(target), "reports": [item]}
        items = self._scan_directory(target, use_ghidra_cache)
        return {"mode": "batch", "target": str(target), "reports": items}

    def _scan_directory(self, directory: Path, use_ghidra_cache: bool) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        raw_reports: list[ScanReport] = []
        for entry in _iter_batch_targets(directory):
            try:
                cache_path = default_cache_path(entry)
                sidecar = cache_path if (use_ghidra_cache and is_cache_valid(entry, cache_path)) else None
                report = scan_file(entry, sidecar)
            except ValueError:
                continue
            self._store_report(report, entry)
            raw_reports.append(report)
            items.append(_serialize_report(report, entry))
        if not items:
            raise ValueError("no supported binaries found in directory: %s" % directory)
        with self._lock:
            self._last_batch = raw_reports
        return items

    def scan_uploaded_bytes(self, filename: object, data: bytes) -> dict[str, Any]:
        if not data:
            raise ValueError("uploaded file is empty")
        safe_name = _sanitize_upload_name(filename)
        report = scan_bytes(data, target=safe_name)
        self._store_report(report, None)
        return {
            "mode": "upload",
            "target": safe_name,
            "reports": [_serialize_report(report, None)],
        }

    def start_ghidra_job(self, raw_path: object, use_cache: bool = True) -> dict[str, Any]:
        target = _resolve_existing_file(raw_path)
        job_id = uuid.uuid4().hex
        now = time.monotonic()
        with self._lock:
            self._jobs[job_id] = {
                "job_id": job_id,
                "target": str(target),
                "state": "running",
                "started_at": now,
                "elapsed": 0.0,
                "cached": False,
                "result": None,
                "error": None,
            }
        worker = threading.Thread(
            target=self._run_ghidra_job,
            args=(job_id, target, use_cache),
            daemon=True,
        )
        worker.start()
        return {"job_id": job_id, "state": "running", "target": str(target)}

    def _run_ghidra_job(self, job_id: str, target: Path, use_cache: bool) -> None:
        generated: Optional[Path] = None
        try:
            cache_path = default_cache_path(target)
            if use_cache and is_cache_valid(target, cache_path):
                report = scan_file(target, cache_path)
                cached = True
            else:
                generated = export_headless(target, self.ghidra_home, self.ghidra_script, self.ghidra_timeout)
                self._try_write_cache(target, generated, cache_path)
                report = scan_file(target, generated)
                cached = False
            self._store_report(report, target)
            self._finish_job(job_id, "done", result=_serialize_report(report, target), cached=cached)
        except (OSError, ValueError, GhidraError) as exc:
            self._finish_job(job_id, "error", error=str(exc))
        finally:
            if generated is not None:
                generated.unlink(missing_ok=True)

    @staticmethod
    def _try_write_cache(target: Path, generated: Path, cache_path: Path) -> None:
        try:
            write_cached_export(target, generated, cache_path)
        except OSError:
            return

    def _finish_job(
        self,
        job_id: str,
        state: str,
        result: Optional[dict[str, Any]] = None,
        error: Optional[str] = None,
        cached: bool = False,
    ) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return
            job["state"] = state
            job["elapsed"] = round(time.monotonic() - job["started_at"], 1)
            job["cached"] = cached
            job["result"] = result
            job["error"] = error

    def get_ghidra_job(self, job_id: str) -> dict[str, Any]:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                raise KeyError("unknown job_id")
            elapsed = round(time.monotonic() - job["started_at"], 1) if job["state"] == "running" else job["elapsed"]
            return {
                "job_id": job["job_id"],
                "target": job["target"],
                "state": job["state"],
                "elapsed": elapsed,
                "cached": job["cached"],
                "result": job["result"],
                "error": job["error"],
            }

    def export_report(self, payload: dict[str, Any]) -> tuple[bytes, str, str]:
        fmt = payload.get("format", "json")
        if fmt not in ("json", "markdown"):
            raise ValueError("format must be 'json' or 'markdown'")
        pretty = bool(payload.get("pretty", True))
        if payload.get("mode") == "batch":
            return self._export_batch(fmt, pretty)
        report = self._resolve_export_report(payload)
        stem = Path(report.target).name or "report"
        if fmt == "json":
            rendered = render_json(report, pretty=pretty) + "\n"
            return rendered.encode("utf-8"), "application/json; charset=utf-8", _safe_download_name(stem, "report.json")
        rendered = render_markdown(report)
        return rendered.encode("utf-8"), "text/markdown; charset=utf-8", _safe_download_name(stem, "report.md")

    def _resolve_export_report(self, payload: dict[str, Any]) -> ScanReport:
        with self._lock:
            for key_name in ("sha256", "path", "target"):
                key = payload.get(key_name)
                if isinstance(key, str) and key in self._reports_by_key:
                    return self._reports_by_key[key]
        raw_path = payload.get("path") or payload.get("target")
        if raw_path is None:
            raise ValueError("export requires 'path', 'target', or 'sha256'")
        target = _resolve_existing_file(raw_path)
        cache_path = default_cache_path(target)
        sidecar = cache_path if is_cache_valid(target, cache_path) else None
        report = scan_file(target, sidecar)
        self._store_report(report, target)
        return report

    def _export_batch(self, fmt: str, pretty: bool) -> tuple[bytes, str, str]:
        with self._lock:
            reports = list(self._last_batch)
        if not reports:
            raise ValueError("no batch scan available to export")
        if fmt == "json":
            indent = 2 if pretty else None
            separators = None if pretty else (",", ":")
            rendered = json.dumps(
                [item.as_dict() for item in reports],
                indent=indent,
                sort_keys=True,
                separators=separators,
                ensure_ascii=True,
            ) + "\n"
            return rendered.encode("utf-8"), "application/json; charset=utf-8", "pwnscan-batch.report.json"
        rendered = render_batch_markdown(reports)
        return rendered.encode("utf-8"), "text/markdown; charset=utf-8", "pwnscan-batch.report.md"


class PwnscanHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], state: WebUIState) -> None:
        self.ui_state = state
        super().__init__(server_address, PwnscanRequestHandler)


class PwnscanRequestHandler(BaseHTTPRequestHandler):
    server: PwnscanHTTPServer

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_common_headers(self, content_type: str, length: int, extra: Optional[dict[str, str]] = None) -> None:
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cache-Control", "no-store")
        if extra:
            for key, value in extra.items():
                self.send_header(key, value)

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        extra_headers: Optional[dict[str, str]] = None,
    ) -> None:
        self.send_response(status)
        self._send_common_headers(content_type, len(body), extra_headers)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=True).encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8")

    def _read_body(self) -> bytes:
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            raise ValueError("missing Content-Length header")
        try:
            length = int(raw_length)
        except ValueError as exc:
            raise ValueError("invalid Content-Length header") from exc
        if length < 0 or length > MAX_REQUEST_BODY:
            raise ValueError("request body exceeds allowed limit")
        return self.rfile.read(length)

    def _read_json_body(self) -> dict[str, Any]:
        raw = self._read_body()
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise ValueError("invalid JSON request body") from exc
        if not isinstance(payload, dict):
            raise ValueError("JSON body must be an object")
        return payload

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            self._handle_index()
            return
        if parsed.path == "/api/info":
            self._send_json(HTTPStatus.OK, self.server.ui_state.initial_info())
            return
        if parsed.path == "/api/ghidra/status":
            self._handle_ghidra_status(parsed.query)
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        handlers = {
            "/api/scan": self._handle_scan,
            "/api/ghidra/start": self._handle_ghidra_start,
            "/api/export": self._handle_export,
        }
        handler = handlers.get(parsed.path)
        if handler is None:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        try:
            handler()
        except FileNotFoundError as exc:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
        except (ValueError, GhidraError, OSError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

    def _handle_index(self) -> None:
        nonce = secrets.token_urlsafe(16)
        html = _load_index_html().replace(CSP_NONCE_PLACEHOLDER, nonce)
        csp = (
            f"default-src 'self'; script-src 'nonce-{nonce}'; "
            "style-src 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
        )
        self._send_bytes(
            HTTPStatus.OK,
            html.encode("utf-8"),
            "text/html; charset=utf-8",
            {"Content-Security-Policy": csp},
        )

    def _handle_ghidra_status(self, query: str) -> None:
        params = parse_qs(query)
        job_ids = params.get("job_id")
        if not job_ids or not job_ids[0]:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "missing job_id parameter"})
            return
        try:
            status = self.server.ui_state.get_ghidra_job(job_ids[0])
        except KeyError as exc:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
            return
        self._send_json(HTTPStatus.OK, status)

    def _handle_scan(self) -> None:
        content_type = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if content_type == "application/octet-stream":
            raw_bytes = self._read_body()
            filename = self.headers.get("X-Filename", "upload.bin")
            result = self.server.ui_state.scan_uploaded_bytes(filename, raw_bytes)
            self._send_json(HTTPStatus.OK, result)
            return
        payload = self._read_json_body()
        if "content_base64" in payload:
            raw_bytes = _decode_base64_field(payload.get("content_base64"))
            result = self.server.ui_state.scan_uploaded_bytes(payload.get("filename"), raw_bytes)
            self._send_json(HTTPStatus.OK, result)
            return
        use_cache = bool(payload.get("use_ghidra_cache", True))
        result = self.server.ui_state.scan_path(payload.get("path"), use_ghidra_cache=use_cache)
        self._send_json(HTTPStatus.OK, result)

    def _handle_ghidra_start(self) -> None:
        payload = self._read_json_body()
        use_cache = bool(payload.get("use_cache", True))
        result = self.server.ui_state.start_ghidra_job(payload.get("path"), use_cache=use_cache)
        self._send_json(HTTPStatus.ACCEPTED, result)

    def _handle_export(self) -> None:
        payload = self._read_json_body()
        body, content_type, filename = self.server.ui_state.export_report(payload)
        self._send_bytes(
            HTTPStatus.OK,
            body,
            content_type,
            {"Content-Disposition": f'attachment; filename="{filename}"'},
        )


def _decode_base64_field(raw: object) -> bytes:
    if not isinstance(raw, str) or not raw:
        raise ValueError("content_base64 must be a non-empty string")
    try:
        return base64.b64decode(raw, validate=True)
    except ValueError as exc:
        raise ValueError("invalid base64 binary content") from exc


def create_server(
    port: int = 0,
    initial_target: Optional[Path] = None,
    ghidra_home: Optional[Path] = None,
    ghidra_script: Optional[Path] = None,
    ghidra_timeout: int = 300,
) -> PwnscanHTTPServer:
    if port < 0 or port > 65535:
        raise ValueError("port must be between 0 and 65535")
    state = WebUIState(
        initial_target=initial_target,
        ghidra_home=ghidra_home,
        ghidra_script=ghidra_script,
        ghidra_timeout=ghidra_timeout,
    )
    return PwnscanHTTPServer((LOCALHOST, port), state)


def serve_webui(
    port: int = 0,
    open_browser: bool = True,
    initial_target: Optional[Path] = None,
    ghidra_home: Optional[Path] = None,
    ghidra_script: Optional[Path] = None,
    ghidra_timeout: int = 300,
) -> int:
    server = create_server(
        port=port,
        initial_target=initial_target,
        ghidra_home=ghidra_home,
        ghidra_script=ghidra_script,
        ghidra_timeout=ghidra_timeout,
    )
    bound_port = server.server_address[1]
    url = f"http://{LOCALHOST}:{bound_port}/"
    print(f"pwnscan webui listening on {url} (press Ctrl+C to stop)", file=sys.stderr)
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\npwnscan webui stopped.", file=sys.stderr)
    finally:
        server.server_close()
    return 0
