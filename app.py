"""PhishGuard web server and REST API (pure Python standard library)."""

from __future__ import annotations

import json
import mimetypes
import os
import re
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from phishguard import __version__
from phishguard.config import (
    DEFAULT_HOST,
    DEFAULT_PORT,
    MAX_BATCH_URLS,
    MAX_REQUEST_BYTES,
    STATIC_DIR,
)
from phishguard.email_analyzer import analyze_email
from phishguard.storage import ScanStorage
from phishguard.url_analyzer import analyze_url


def make_handler(storage: ScanStorage, static_dir: Path = STATIC_DIR):
    """Create a request handler bound to the provided ScanStorage instance."""
    resolved_static = static_dir.resolve()

    class PhishGuardHandler(BaseHTTPRequestHandler):
        server_version = f"PhishGuard/{__version__}"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            if os.environ.get("PHISHGUARD_QUIET") == "1":
                return
            super().log_message(format, *args)

        def _set_security_headers(self) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; connect-src 'self';",
            )

        def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
            body = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._set_security_headers()
            self.end_headers()
            self.wfile.write(body)

        def _send_text(
            self,
            text: str,
            content_type: str = "text/plain; charset=utf-8",
            status: int = HTTPStatus.OK,
            download_filename: str | None = None,
        ) -> None:
            body = text.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            if download_filename:
                self.send_header(
                    "Content-Disposition",
                    f'attachment; filename="{download_filename}"',
                )
            self._set_security_headers()
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> dict[str, Any]:
            raw_len = self.headers.get("Content-Length", "0")
            try:
                content_length = int(raw_len)
            except ValueError as exc:
                raise ValueError("Invalid Content-Length header.") from exc
            if content_length <= 0:
                raise ValueError("Request body is required.")
            if content_length > MAX_REQUEST_BYTES:
                raise OverflowError("Request body exceeds maximum allowed size (1 MB).")
            raw_body = self.rfile.read(content_length)
            try:
                data = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ValueError("Request body must be valid JSON.") from exc
            if not isinstance(data, dict):
                raise ValueError("JSON payload must be an object.")
            return data

        def _serve_static(self, request_path: str) -> None:
            rel = "index.html" if request_path in {"", "/"} else request_path.lstrip("/")
            candidate = (resolved_static / rel).resolve()
            # Prevent path traversal outside STATIC_DIR
            try:
                candidate.relative_to(resolved_static)
            except ValueError:
                self._send_json({"error": "Forbidden"}, status=HTTPStatus.FORBIDDEN)
                return

            if not candidate.is_file():
                # Fallback to SPA index for extensionless browser routes
                if "." not in Path(rel).name:
                    candidate = resolved_static / "index.html"
                else:
                    self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)
                    return

            mime_type, _ = mimetypes.guess_type(str(candidate))
            if mime_type is None:
                mime_type = "application/octet-stream"
            data = candidate.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", mime_type)
            self.send_header("Content-Length", str(len(data)))
            self._set_security_headers()
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            query = parse_qs(parsed.query)

            if path == "/api/health":
                self._send_json({"status": "ok", "version": __version__})
                return

            if path == "/api/stats":
                self._send_json(storage.get_stats())
                return

            if path == "/api/history":
                limit_str = query.get("limit", ["50"])[0]
                try:
                    limit = int(limit_str)
                except ValueError:
                    limit = 50
                risk_level = query.get("risk_level", [None])[0]
                scan_type = query.get("scan_type", [None])[0]
                scans = storage.list_scans(
                    limit=limit,
                    risk_level=risk_level,
                    scan_type=scan_type,
                )
                self._send_json({"scans": scans, "count": len(scans)})
                return

            if path == "/api/export":
                fmt = query.get("format", ["csv"])[0].lower()
                if fmt == "json":
                    scans = storage.list_scans(limit=500)
                    self._send_text(
                        json.dumps({"scans": scans}, indent=2),
                        content_type="application/json; charset=utf-8",
                        download_filename="phishguard-history.json",
                    )
                else:
                    csv_data = storage.export_csv()
                    self._send_text(
                        csv_data,
                        content_type="text/csv; charset=utf-8",
                        download_filename="phishguard-history.csv",
                    )
                return

            match = re.fullmatch(r"/api/history/(\d+)", path)
            if match:
                scan = storage.get_scan(int(match.group(1)))
                if scan is None:
                    self._send_json({"error": "Scan record not found."}, status=HTTPStatus.NOT_FOUND)
                else:
                    self._send_json(scan)
                return

            if path.startswith("/api/"):
                self._send_json({"error": "API endpoint not found."}, status=HTTPStatus.NOT_FOUND)
                return

            self._serve_static(path)

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            try:
                body = self._read_json_body()
            except OverflowError as exc:
                self._send_json({"error": str(exc)}, status=HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
                return
            except ValueError as exc:
                self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                return

            if path == "/api/analyze/url":
                raw_url = str(body.get("url", ""))
                try:
                    result = analyze_url(raw_url)
                except ValueError as exc:
                    self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                    return
                saved = storage.save_scan(result)
                self._send_json(saved)
                return

            if path == "/api/analyze/email":
                try:
                    result = analyze_email(
                        subject=str(body.get("subject", "")),
                        body=str(body.get("body", "")),
                        sender=str(body.get("sender", "")),
                        reply_to=str(body.get("reply_to", "")),
                    )
                except ValueError as exc:
                    self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                    return
                saved = storage.save_scan(result)
                self._send_json(saved)
                return

            if path == "/api/analyze/batch":
                raw_urls = body.get("urls", [])
                if isinstance(raw_urls, str):
                    urls = [line.strip() for line in raw_urls.splitlines() if line.strip()]
                elif isinstance(raw_urls, list):
                    urls = [str(u).strip() for u in raw_urls if str(u).strip()]
                else:
                    self._send_json({"error": "'urls' must be a list or newline-separated string."}, status=HTTPStatus.BAD_REQUEST)
                    return

                if not urls:
                    self._send_json({"error": "Provide at least one URL to scan."}, status=HTTPStatus.BAD_REQUEST)
                    return
                if len(urls) > MAX_BATCH_URLS:
                    self._send_json(
                        {"error": f"Maximum {MAX_BATCH_URLS} URLs per batch request."},
                        status=HTTPStatus.BAD_REQUEST,
                    )
                    return

                results: list[dict[str, Any]] = []
                errors: list[dict[str, str]] = []
                for item in urls:
                    try:
                        res = analyze_url(item)
                        results.append(storage.save_scan(res))
                    except ValueError as exc:
                        errors.append({"url": item, "error": str(exc)})

                summary = {
                    "total": len(urls),
                    "scanned": len(results),
                    "failed": len(errors),
                    "safe": sum(1 for r in results if r["risk_level"] == "safe"),
                    "suspicious": sum(1 for r in results if r["risk_level"] == "suspicious"),
                    "phishing": sum(1 for r in results if r["risk_level"] == "phishing"),
                }
                self._send_json({"summary": summary, "results": results, "errors": errors})
                return

            self._send_json({"error": "API endpoint not found."}, status=HTTPStatus.NOT_FOUND)

        def do_DELETE(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path == "/api/history":
                deleted = storage.clear_history()
                self._send_json({"deleted": deleted})
                return

            match = re.fullmatch(r"/api/history/(\d+)", path)
            if match:
                removed = storage.delete_scan(int(match.group(1)))
                if not removed:
                    self._send_json({"error": "Scan record not found."}, status=HTTPStatus.NOT_FOUND)
                else:
                    self._send_json({"deleted": 1, "id": int(match.group(1))})
                return

            self._send_json({"error": "API endpoint not found."}, status=HTTPStatus.NOT_FOUND)

    return PhishGuardHandler


def create_server(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    db_path: Path | str | None = None,
) -> ThreadingHTTPServer:
    """Create a configured ThreadingHTTPServer without starting its loop."""
    storage = ScanStorage(db_path=db_path)
    handler = make_handler(storage)
    return ThreadingHTTPServer((host, port), handler)


def main() -> None:
    host = os.environ.get("HOST", DEFAULT_HOST)
    port = int(os.environ.get("PORT", str(DEFAULT_PORT)))
    db_path = os.environ.get("PHISHGUARD_DB_PATH")
    server = create_server(host=host, port=port, db_path=db_path)
    print(f"PhishGuard v{__version__} running at http://{host}:{port}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down PhishGuard...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
