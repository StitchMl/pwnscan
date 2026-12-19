from __future__ import annotations

import base64
import json
import threading
import time
import urllib.error
import urllib.request
from contextlib import contextmanager

import pytest
from test_parsers import elf64_with_phdrs, minimal_elf64

from pwnscan.cli import main
from pwnscan.ghidra import GhidraError, default_cache_path, is_cache_valid
from pwnscan.webui import create_server


@contextmanager
def running_server(**kwargs):
    server = create_server(port=0, **kwargs)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    base_url = f"http://{host}:{port}"
    try:
        yield base_url, server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _request(url: str, method: str = "GET", body: bytes | None = None, headers: dict[str, str] | None = None):
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers.items()), exc.read()


def _post_json(url: str, payload: dict):
    raw = json.dumps(payload).encode("utf-8")
    return _request(url, method="POST", body=raw, headers={"Content-Type": "application/json"})


def test_index_serves_html_with_security_headers_and_csp_nonce():
    with running_server() as (base_url, _server):
        status, headers, body = _request(f"{base_url}/")
    assert status == 200
    assert headers.get("X-Content-Type-Options") == "nosniff"
    assert headers.get("X-Frame-Options") == "DENY"
    csp = headers.get("Content-Security-Policy", "")
    assert "script-src 'nonce-" in csp
    html = body.decode("utf-8")
    assert "__CSP_NONCE__" not in html
    assert "pwnscan" in html
    assert "address_delta" in html


def test_api_info_reports_metadata(tmp_path, monkeypatch):
    target = tmp_path / "chal"
    target.write_bytes(minimal_elf64())
    monkeypatch.setattr("pwnscan.webui.find_headless_executable", lambda _home: None)
    with running_server(initial_target=target) as (base_url, _server):
        status, _headers, body = _request(f"{base_url}/api/info")
    assert status == 200
    payload = json.loads(body.decode("utf-8"))
    assert payload["initial_target"] == str(target.resolve())
    assert payload["ghidra"]["available"] is False
    assert payload["guarded_prefix"] == "[guarded] "


def test_api_scan_single_file_and_errors(tmp_path):
    target = tmp_path / "challenge"
    target.write_bytes(minimal_elf64(b"gets\0"))
    with running_server() as (base_url, _server):
        status, _headers, body = _post_json(f"{base_url}/api/scan", {"path": str(target)})
        missing_status, _, _ = _post_json(f"{base_url}/api/scan", {"path": str(tmp_path / "missing")})
        bad_status, _, _ = _post_json(f"{base_url}/api/scan", {"path": ""})
    assert status == 200
    data = json.loads(body.decode("utf-8"))
    assert data["mode"] == "single"
    assert len(data["reports"]) == 1
    assert data["reports"][0]["report"]["schema"] == "pwnscan/v1"
    assert data["reports"][0]["meta"]["local_path"] == str(target.resolve())
    assert missing_status == 404
    assert bad_status == 400


def test_api_scan_batch_directory_and_ghidra_cache(tmp_path):
    first = tmp_path / "a_chal"
    first.write_bytes(minimal_elf64(b"gets\0"))
    second = tmp_path / "b_chal"
    second.write_bytes(minimal_elf64(b"printf\0"))
    (tmp_path / "notes.txt").write_text("not a binary", encoding="utf-8")
    sidecar = default_cache_path(first)
    sidecar.write_text(
        json.dumps({
            "schema": "pwnscan-ghidra/v1",
            "functions": [{"name": "win", "entry": "00401100"}],
            "imports": ["gets"],
            "calls": [{"from": "00401020", "function": "main", "to": "gets"}],
        }),
        encoding="utf-8",
    )

    with running_server() as (base_url, _server):
        status, _headers, body = _post_json(f"{base_url}/api/scan", {"path": str(tmp_path), "use_ghidra_cache": True})
    assert status == 200
    data = json.loads(body.decode("utf-8"))
    assert data["mode"] == "batch"
    assert len(data["reports"]) == 2
    by_name = {item["meta"]["name"]: item for item in data["reports"]}
    assert by_name["a_chal"]["meta"]["ghidra_merged"] is True
    assert by_name["a_chal"]["meta"]["has_ghidra_cache"] is True
    assert by_name["b_chal"]["meta"]["ghidra_merged"] is False


def test_api_scan_pie_exposes_address_convention_data(tmp_path):
    target = tmp_path / "pie_chal"
    target.write_bytes(elf64_with_phdrs([(1, 0), (3, 0), (1, 0x1000)], e_type=3, entry=0x1000))
    sidecar = default_cache_path(target)
    sidecar.write_text(
        json.dumps({
            "schema": "pwnscan-ghidra/v1",
            "image_base": "00100000",
            "functions": [{"name": "main", "entry": "00101200"}],
            "imports": ["gets"],
            "calls": [{"from": "00101731", "function": "main", "to": "gets"}],
        }),
        encoding="utf-8",
    )
    with running_server() as (base_url, _server):
        status, _headers, body = _post_json(f"{base_url}/api/scan", {"path": str(target), "use_ghidra_cache": True})
    assert status == 200
    binary = json.loads(body.decode("utf-8"))["reports"][0]["report"]["binary"]
    meta = binary["metadata"]
    assert binary["mitigations"]["pie"] is True
    assert binary["entrypoint"] == 0x1000
    assert meta["image_base"] == 0
    assert meta["ghidra"]["image_base"] == "00100000"
    assert meta["ghidra"]["address_delta"] == 0x100000
    assert meta["symbol_addresses"]["main"] == 0x1200
    assert meta["ghidra"]["calls"][0]["from"] == "00001731"


def test_api_scan_memory_upload_raw_and_base64():
    elf_bytes = minimal_elf64(b"gets\0")
    with running_server() as (base_url, _server):
        raw_status, _, raw_body = _request(
            f"{base_url}/api/scan",
            method="POST",
            body=elf_bytes,
            headers={"Content-Type": "application/octet-stream", "X-Filename": "../evil/chal.elf"},
        )
        b64_status, _, b64_body = _post_json(
            f"{base_url}/api/scan",
            {"filename": "mem.elf", "content_base64": base64.b64encode(elf_bytes).decode("ascii")},
        )
    assert raw_status == 200
    raw_data = json.loads(raw_body.decode("utf-8"))
    assert raw_data["mode"] == "upload"
    assert raw_data["reports"][0]["meta"]["name"] == "chal.elf"
    assert raw_data["reports"][0]["meta"]["local_path"] is None
    assert b64_status == 200
    b64_data = json.loads(b64_body.decode("utf-8"))
    assert b64_data["reports"][0]["report"]["schema"] == "pwnscan/v1"


def test_api_export_json_and_markdown(tmp_path):
    target = tmp_path / "challenge"
    target.write_bytes(minimal_elf64(b"gets\0"))
    with running_server() as (base_url, _server):
        _post_json(f"{base_url}/api/scan", {"path": str(target)})
        json_status, json_headers, json_body = _post_json(
            f"{base_url}/api/export",
            {"format": "json", "pretty": True, "path": str(target.resolve())},
        )
        md_status, md_headers, md_body = _post_json(
            f"{base_url}/api/export",
            {"format": "markdown", "path": str(target.resolve())},
        )
    assert json_status == 200
    assert "attachment;" in json_headers.get("Content-Disposition", "")
    assert json.loads(json_body.decode("utf-8"))["schema"] == "pwnscan/v1"
    assert md_status == 200
    assert "attachment;" in md_headers.get("Content-Disposition", "")
    assert "# pwnscan Report:" in md_body.decode("utf-8")


def test_api_ghidra_async_job_success_and_cache(tmp_path, monkeypatch):
    target = tmp_path / "challenge"
    target.write_bytes(minimal_elf64())
    generated = tmp_path / "tmp_export.json"
    generated.write_text(
        json.dumps({
            "schema": "pwnscan-ghidra/v1",
            "functions": [{"name": "win", "entry": "00401100"}],
            "imports": ["gets"],
            "calls": [{"from": "00401020", "function": "main", "to": "gets"}],
        }),
        encoding="utf-8",
    )

    monkeypatch.setattr("pwnscan.webui.export_headless", lambda *_args: generated)

    with running_server() as (base_url, _server):
        start_status, _, start_body = _post_json(
            f"{base_url}/api/ghidra/start",
            {"path": str(target), "use_cache": False},
        )
        assert start_status == 202
        job_id = json.loads(start_body.decode("utf-8"))["job_id"]

        final = None
        for _ in range(50):
            poll_status, _, poll_body = _request(f"{base_url}/api/ghidra/status?job_id={job_id}")
            assert poll_status == 200
            final = json.loads(poll_body.decode("utf-8"))
            if final["state"] != "running":
                break
            time.sleep(0.05)

    assert final is not None
    assert final["state"] == "done"
    assert final["result"]["meta"]["ghidra_merged"] is True
    assert not generated.exists()
    assert is_cache_valid(target, default_cache_path(target))


def test_api_ghidra_async_job_error(tmp_path, monkeypatch):
    target = tmp_path / "challenge"
    target.write_bytes(minimal_elf64())

    def fail_export(*_args):
        raise GhidraError("headless failed")

    monkeypatch.setattr("pwnscan.webui.export_headless", fail_export)

    with running_server() as (base_url, _server):
        start_status, _, start_body = _post_json(f"{base_url}/api/ghidra/start", {"path": str(target)})
        assert start_status == 202
        job_id = json.loads(start_body.decode("utf-8"))["job_id"]

        final = None
        for _ in range(50):
            _, _, poll_body = _request(f"{base_url}/api/ghidra/status?job_id={job_id}")
            final = json.loads(poll_body.decode("utf-8"))
            if final["state"] != "running":
                break
            time.sleep(0.05)

    assert final is not None
    assert final["state"] == "error"
    assert "headless failed" in final["error"]


def test_cli_gui_flag_invokes_webui_and_missing_target_without_gui_fails(monkeypatch, capsys):
    captured = {}

    def fake_serve(**kwargs):
        captured.update(kwargs)
        return 0

    monkeypatch.setattr("pwnscan.cli.serve_webui", fake_serve)
    assert main(["--gui", "--no-browser", "--port", "8765"]) == 0
    assert captured["port"] == 8765
    assert captured["open_browser"] is False
    assert captured["initial_target"] is None

    assert main([]) == 2
    assert "target is required" in capsys.readouterr().err


def test_create_server_rejects_invalid_port():
    with pytest.raises(ValueError, match="port must be between"):
        create_server(port=70000)
