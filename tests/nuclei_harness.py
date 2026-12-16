"""Tiny local HTTP harness for testing Nuclei templates without Nuclei."""

from __future__ import annotations

import threading
import urllib.error
import urllib.request
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


@dataclass(frozen=True)
class Route:
    status: int
    body: str


class _Handler(BaseHTTPRequestHandler):
    routes: Mapping[str, Route] = {}

    def do_GET(self) -> None:
        route = self.routes.get(self.path)
        if route is None:
            payload = b"not found"
            self.send_response(404)
        else:
            payload = route.body.encode("utf-8")
            self.send_response(route.status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format: str, *args: object) -> None:
        return


@contextmanager
def serve(routes: Mapping[str, Route]) -> Iterator[str]:
    """Serve *routes* on 127.0.0.1 and yield the base URL."""
    handler = type("_ConfiguredHandler", (_Handler,), {"routes": routes})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _fetch(url: str, method: str) -> tuple[int, str]:
    request = urllib.request.Request(url, method=method)
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def _matcher_matches(matcher: Mapping[str, Any], status: int, body: str) -> bool:
    kind = matcher.get("type")
    if kind == "status":
        return status in (matcher.get("status") or [])
    if kind == "word":
        words = [str(word) for word in matcher.get("words") or []]
        checks = [word in body for word in words]
        condition = str(matcher.get("condition", "or")).lower()
        return all(checks) if condition == "and" else any(checks)
    raise ValueError(f"unsupported matcher type in test harness: {kind!r}")


def _request_matches(request: Mapping[str, Any], status: int, body: str) -> bool:
    matchers = [item for item in request.get("matchers") or [] if isinstance(item, dict)]
    results = [_matcher_matches(matcher, status, body) for matcher in matchers]
    condition = str(request.get("matchers-condition", "or")).lower()
    return all(results) if condition == "and" else any(results)


def run_nuclei_template(template: Mapping[str, Any], base_url: str) -> bool:
    """Evaluate a Nuclei template's HTTP requests/matchers against *base_url*."""
    requests = template.get("http") or template.get("requests")
    if not isinstance(requests, list):
        return False
    for request in requests:
        if not isinstance(request, dict):
            continue
        method = str(request.get("method", "GET")).upper()
        paths = request.get("path") or ["{{BaseURL}}/"]
        if isinstance(paths, str):
            paths = [paths]
        for path in paths:
            url = str(path).replace("{{BaseURL}}", base_url)
            status, body = _fetch(url, method)
            if _request_matches(request, status, body):
                return True
    return False


# Positive and negative local responses keyed by template ID.
NUCLEI_CASES: dict[str, tuple[dict[str, Route], dict[str, Route]]] = {
    "nuclei-local-001": (
        {"/debug/status": Route(200, '{"status": "ok", "model_loaded": true}')},
        {"/debug/status": Route(404, "not found")},
    ),
    "nuclei-local-002": (
        {"/admin": Route(200, "<title>Agent Control Panel</title>")},
        {"/admin": Route(401, "Unauthorized")},
    ),
}
