"""Local HTTP JSON and SSE DLP for explicitly mapped model endpoints."""

import asyncio
from collections.abc import Mapping
import json
import logging
from pathlib import Path
import re
import sys
from threading import Lock
import time
from typing import Any


ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dlp.engine import Scanner  # noqa: E402
from dlp.sse import MAX_BODY, SSE, dump, restore_json  # noqa: E402


LOG = logging.getLogger("ai-dlp")
ANTHROPIC_PATH = re.compile(r"/v1/messages(?:/count_tokens)?")
OPENAI_PATH = re.compile(r"/v1/(?:chat/completions|responses(?:/compact)?)")
CODEX_PATH = re.compile(r"/backend-api/(?:codex/)?responses(?:/compact)?")
GEMINI_PATH = re.compile(r"/v1(?:beta)?/models/[A-Za-z0-9_.-]+:(?:streamGenerateContent|generateContent|countTokens)")
CLOUDCODE_PATH = re.compile(r"/v1internal:(?:streamGenerateContent|generateContent|countTokens)")
GOOGLE_CLOUDCODE = {
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "autopush-cloudcode-pa.googleapis.com",
}
ENDPOINTS = {
    "api.anthropic.com": (ANTHROPIC_PATH, 8781),
    "api.openai.com": (OPENAI_PATH, 8782),
    "chatgpt.com": (CODEX_PATH, 8782),
    "generativelanguage.googleapis.com": (GEMINI_PATH, 8783),
    **{host: (CLOUDCODE_PATH, 8783) for host in GOOGLE_CLOUDCODE},
}
STATS_FILE = ROOT / "logs" / "dlp-stats.json"
MAX_RECENT_EVENTS = 15
MAX_EVENT_TOKENS = 8


def _placeholder_kind(placeholder: str) -> str:
    return placeholder.removeprefix("[REDACTED_").rsplit("_", 1)[0]


def count_redactions(mapping: Mapping[str, str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for placeholder in mapping:
        kind = _placeholder_kind(placeholder)
        if kind != "LITERAL":
            counts[kind] = counts.get(kind, 0) + 1
    return counts


def recent_placeholders(mapping: Mapping[str, str], limit: int = MAX_EVENT_TOKENS) -> list[str]:
    tokens = [placeholder for placeholder in mapping if _placeholder_kind(placeholder) != "LITERAL"]
    return tokens[:limit]


class DLPStats:
    """Persist only counts, categories, and placeholder metadata for the active session, never values."""

    def __init__(self, path: Path | str = STATS_FILE) -> None:
        self.path = Path(path)
        self.lock = Lock()
        self.data: dict[str, Any] = self._empty()

    @staticmethod
    def _empty() -> dict[str, Any]:
        return {
            "requests": 0,
            "requests_with_redactions": 0,
            "rejected": 0,
            "blocked": 0,
            "secrets_total": 0,
            "redactions_total": 0,
            "by_kind": {},
            "recent": [],
        }

    def reset(self) -> None:
        with self.lock:
            self.data = self._empty()
            self._write()

    def record_request(self, mapping: Mapping[str, str], *, endpoint: str = "") -> None:
        counts = count_redactions(mapping)
        total = sum(counts.values())
        tokens = recent_placeholders(mapping) if total else []
        with self.lock:
            self.data["requests"] += 1
            if total:
                self.data["requests_with_redactions"] += 1
                self.data["redactions_total"] += total
                self.data["secrets_total"] += counts.get("SECRET", 0)
                by_kind = self.data["by_kind"]
                for kind, count in counts.items():
                    by_kind[kind] = by_kind.get(kind, 0) + count
                recent: list[dict[str, Any]] = self.data.setdefault("recent", [])
                recent.append({
                    "ts": time.strftime("%H:%M:%S"),
                    "endpoint": endpoint,
                    "total": total,
                    "by_kind": dict(sorted(counts.items())),
                    "tokens": tokens,
                })
                if len(recent) > MAX_RECENT_EVENTS:
                    del recent[:-MAX_RECENT_EVENTS]
            self._write()

    def record_outcome(self, field):
        with self.lock:
            self.data[field] += 1
            self._write()

    def _write(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(json.dumps(self.data, indent=2, sort_keys=True), encoding="utf-8")
        temporary.replace(self.path)


def route(host, path):
    endpoint = ENDPOINTS.get(host.lower().rstrip("."))
    if endpoint and endpoint[0].fullmatch(path.split("?", 1)[0]):
        return endpoint[1]
    return None


def content_type(message):
    return message.headers.get("content-type", "").partition(";")[0].lower().strip()


def is_json(message):
    mime = content_type(message)
    return mime == "application/json" or mime.endswith("+json")


class DLP:
    def running(self):
        self.stats.reset()
        self.scanner = Scanner()
        self.scanner.sanitize({"text": "Przykładowe zdanie. Sample sentence."})
        print("DLP scanners ready", flush=True)

    # mitmproxy dispatches these hooks by name.
    async def request(self, flow):
        from mitmproxy import http

        request = flow.request
        port = route(request.host, request.path)
        if port is None:
            return
        if request.method != "POST" or not is_json(request) or request.scheme != "https" or request.port != 443:
            self.stats.record_outcome("rejected")
            LOG.warning("DLP rejected %s %s%s (%s)", request.method, request.host, request.path, content_type(request))
            flow.response = http.Response.make(415, b"DLP requires HTTPS POST with JSON on this endpoint")
            return
        try:
            body = request.get_content()
            if body is None or len(body) > MAX_BODY:
                raise ValueError("Invalid DLP request size")
            payload = json.loads(body)
            clean, mapping = await asyncio.to_thread(self.scanner.sanitize, payload)
            request.content = dump(clean)
        except Exception as exc:
            self.stats.record_outcome("blocked")
            LOG.warning("DLP blocked request after %s", type(exc).__name__)
            flow.response = http.Response.make(422, b"DLP could not sanitize the request")
            return

        endpoint = f"{request.host.lower().rstrip('.')}{request.path.split('?', 1)[0]}"
        self.stats.record_request(mapping, endpoint=endpoint)
        self.mappings[flow.id] = mapping
        request.headers.pop("x-headroom-base-url", None)
        request.headers.pop("x-headroom-original-path", None)
        if request.host.lower().rstrip(".") == "chatgpt.com":
            # Headroom otherwise falls back to api.openai.com if an OAuth routing
            # hint is missing. Keep this fallback on the client's original origin.
            request.headers["x-headroom-base-url"] = "https://chatgpt.com"
            request.headers["x-headroom-original-path"] = request.path.split("?", 1)[0]
        request.headers["accept-encoding"] = "identity"
        request.scheme = "http"
        request.host = "127.0.0.1"
        request.port = port
        request.host_header = f"127.0.0.1:{port}"

    def __init__(self, stats_file=STATS_FILE):
        self.mappings = {}
        self.stats = DLPStats(stats_file)

    def responseheaders(self, flow):
        if flow.id not in self.mappings or content_type(flow.response) != "text/event-stream":
            return
        encoding = flow.response.headers.get("content-encoding", "identity").lower()
        if encoding == "identity":
            flow.response.headers.pop("content-length", None)
            flow.response.stream = SSE(self.mappings[flow.id])

    def response(self, flow):
        mapping = self.mappings.pop(flow.id, None)
        if not mapping or flow.response.stream:
            return
        try:
            if is_json(flow.response):
                payload = json.loads(flow.response.get_content())
                flow.response.content = dump(restore_json(payload, mapping))
            elif content_type(flow.response) == "text/event-stream":
                stream = SSE(mapping)
                flow.response.content = stream(flow.response.get_content()) + stream(b"")
        except (ValueError, TypeError, RecursionError):
            LOG.warning("DLP could not decode the response")
        finally:
            mapping.clear()

    def error(self, flow):
        mapping = self.mappings.pop(flow.id, None)
        if mapping is not None:
            mapping.clear()


addons = [DLP()]

if __name__ == "__main__":
    addons[0].running()
