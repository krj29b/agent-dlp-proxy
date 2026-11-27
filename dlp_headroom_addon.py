"""Local HTTP JSON and SSE DLP for explicitly mapped model endpoints."""

import asyncio
import json
import logging
from pathlib import Path
import re
import sys
from threading import Lock
from typing import Any


ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dlp.engine import Scanner, walk  # noqa: E402
from dlp.types import TOKEN  # noqa: E402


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
MAX_BODY = 8 * 1024 * 1024
STATS_FILE = ROOT / "logs" / "dlp-stats.json"


def count_redactions(mapping):
    counts = {}
    for placeholder in mapping:
        kind = placeholder.removeprefix("[REDACTED_").rsplit("_", 1)[0]
        if kind != "LITERAL":
            counts[kind] = counts.get(kind, 0) + 1
    return counts


class DLPStats:
    """Persist only counts and categories for the active session, never values."""

    def __init__(self, path=STATS_FILE):
        self.path = Path(path)
        self.lock = Lock()
        self.data = self._empty()

    @staticmethod
    def _empty():
        return {
            "requests": 0,
            "requests_with_redactions": 0,
            "rejected": 0,
            "blocked": 0,
            "secrets_total": 0,
            "redactions_total": 0,
            "by_kind": {},
        }

    def reset(self):
        with self.lock:
            self.data = self._empty()
            self._write()

    def record_request(self, mapping):
        counts = count_redactions(mapping)
        total = sum(counts.values())
        with self.lock:
            self.data["requests"] += 1
            if total:
                self.data["requests_with_redactions"] += 1
                self.data["redactions_total"] += total
                self.data["secrets_total"] += counts.get("SECRET", 0)
                by_kind = self.data["by_kind"]
                for kind, count in counts.items():
                    by_kind[kind] = by_kind.get(kind, 0) + count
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


def restore(text, mapping):
    return TOKEN.sub(lambda match: mapping.get(match[0], match[0]), text)


def restore_json(payload: Any, mapping: dict[str, str]) -> Any:
    if not mapping:
        return payload

    def transform(text, key):
        if TOKEN.search(text) is None:
            return text
        if key in {"arguments", "input"} and text.lstrip().startswith(("{", "[")):
            try:
                decoded = json.loads(text)
            except ValueError:
                return restore(text, mapping)
            restored = restore_json(decoded, mapping)
            return text if restored == decoded else dump(restored).decode()
        return restore(text, mapping)

    return walk(payload, transform)


def dump(payload):
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


class SSE:
    """Keep incomplete events at the chunk edge until their JSON can be decoded."""

    delimiter = re.compile(rb"(?:\r\n|\n)(?:\r\n|\n)")

    def __init__(self, mapping):
        self.mapping = mapping
        self.buffer = bytearray()
        self.search_from = 0
        self.failed = False

    def __call__(self, chunk):
        if self.failed:
            return b""
        self.buffer.extend(chunk)
        events = []
        start = 0
        while match := self.delimiter.search(self.buffer, self.search_from):
            if match.start() - start > MAX_BODY:
                return self.abort()
            events.append(self.event(bytes(self.buffer[start:match.start()])))
            events.append(match[0])
            start = self.search_from = match.end()
        del self.buffer[:start]
        self.search_from = max(0, len(self.buffer) - 3)
        if len(self.buffer) > MAX_BODY:
            return self.abort()
        if not chunk:
            events.append(bytes(self.buffer))
            self.buffer.clear()
            self.mapping.clear()
        return b"".join(events)

    def abort(self):
        self.failed = True
        self.buffer.clear()
        self.mapping.clear()
        LOG.warning("DLP stopped processing an oversized SSE event")
        return b""

    def event(self, event):
        lines = re.split(rb"(\r?\n)", event)
        data = [(i, line[5:].removeprefix(b" ")) for i, line in enumerate(lines)
                if i % 2 == 0 and line.startswith(b"data:")]
        if not data:
            return event
        raw = b"\n".join(value for _, value in data)
        if b"REDACTED" not in raw and b"\\u" not in raw:
            return event
        try:
            transformed = dump(restore_json(json.loads(raw), self.mapping))
        except (ValueError, RecursionError):
            return event
        lines[data[0][0]] = b"data: " + transformed
        for index, _ in reversed(data[1:]):
            del lines[index - 1:index + 1]
        return b"".join(lines)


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

        self.stats.record_request(mapping)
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
