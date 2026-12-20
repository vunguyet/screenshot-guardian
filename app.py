#!/usr/bin/env python3
"""Screenshot Guardian local web app (Python standard library only).

Run:
    python3 app.py                 # http://127.0.0.1:8765
    python3 app.py --port 9000

Endpoints:
    GET  /              single-page drag-and-drop UI
    GET  /health        {"status": "ok", "mode": "mock"|"model"}
    GET  /demo/<name>   bundled synthetic demo PNGs
    POST /analyze       analyse one image; returns JSON

POST /analyze accepts either raw image bytes (filename in the
``X-Filename`` header, URL-encoded) or JSON
``{"filename": "...", "image_base64": "..."}``:

    curl -X POST --data-binary @demo/demo1_fake_bank_email.png \\
         -H "X-Filename: demo1_fake_bank_email.png" \\
         http://127.0.0.1:8765/analyze

The server binds to 127.0.0.1 by default and stores nothing: the image is
processed in memory (or a short-lived temp file for the model command) and
never uploaded anywhere.
"""

from __future__ import annotations

import argparse
import base64
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from guardian import model_adapter, rules

ROOT = Path(__file__).resolve().parent
INDEX_PATH = ROOT / "static" / "index.html"
DEMO_DIR = ROOT / "demo"
MAX_IMAGE_BYTES = 10 * 1024 * 1024  # 10 MiB


def analyze_payload(image_bytes: bytes, filename: str) -> dict[str, Any]:
    """Full pipeline: model/mock extraction -> rule engine -> response dict."""
    result = model_adapter.analyze_image(image_bytes, filename)
    extraction = result["extraction"]
    if result["mode"] == "mock" and not result["mock_known"]:
        # Never dress an un-analysed image up as "low risk".
        risk = {
            "risk_score": None,
            "risk_level": "unknown",
            "reasons": [],
            "recommended_action": rules.RECOMMENDED_ACTIONS["unknown"],
        }
    else:
        risk = rules.analyze(extraction)
    return {
        "mode": result["mode"],
        "filename": Path(filename or "").name,
        "warnings": result["warnings"],
        "extraction": extraction,
        "risk": risk,
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "ScreenshotGuardian/0.1"

    # -- helpers ---------------------------------------------------------
    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        self._send(status, json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                   "application/json; charset=utf-8")

    # -- routes ----------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802 (http.server API)
        path = urlparse(self.path).path
        if path in {"/", "/index.html"}:
            try:
                self._send(200, INDEX_PATH.read_bytes(), "text/html; charset=utf-8")
            except OSError:
                self._send_json(500, {"error": "UI file missing"})
        elif path == "/health":
            self._send_json(200, {"status": "ok", "mode": model_adapter.current_mode()})
        elif path.startswith("/demo/"):
            name = Path(unquote(path[len("/demo/"):])).name
            demo_file = DEMO_DIR / name
            if name.endswith(".png") and demo_file.is_file():
                self._send(200, demo_file.read_bytes(), "image/png")
            else:
                self._send_json(404, {"error": "demo image not found"})
        else:
            self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802 (http.server API)
        if urlparse(self.path).path != "/analyze":
            self._send_json(404, {"error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0:
            self._send_json(400, {"error": "empty request body; POST image bytes"})
            return
        if length > MAX_IMAGE_BYTES:
            self._send_json(413, {"error": f"image too large (max {MAX_IMAGE_BYTES} bytes)"})
            return
        body = self.rfile.read(length)
        filename = unquote(self.headers.get("X-Filename", "screenshot.png"))
        if "application/json" in (self.headers.get("Content-Type") or ""):
            try:
                payload = json.loads(body.decode("utf-8"))
                filename = str(payload.get("filename") or filename)
                body = base64.b64decode(payload["image_base64"], validate=True)
            except (ValueError, KeyError, UnicodeDecodeError) as exc:
                self._send_json(400, {"error": f"invalid JSON payload: {exc}"})
                return
        if not body:
            self._send_json(400, {"error": "empty image"})
            return
        self._send_json(200, analyze_payload(body, filename))

    def log_message(self, format: str, *args: Any) -> None:
        print(f"{self.address_string()} - {format % args}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Screenshot Guardian local server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"Screenshot Guardian: http://{args.host}:{args.port} "
          f"(mode: {model_adapter.current_mode()})")
    if model_adapter.current_mode() == "mock":
        print("MOCK MODE: no model configured; demo files return recorded "
              "extractions, clearly labelled. See README.md.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
