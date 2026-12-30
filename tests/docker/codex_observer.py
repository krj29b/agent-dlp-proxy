"""Loopback-only mitmproxy hooks for the scripted Codex fixture."""

from collections.abc import Callable
import json
import os
from pathlib import Path

from mitmproxy import http
from mitmproxy.proxy.server_hooks import ServerConnectionHookData

from agent_dlp.config import Mode
from agent_dlp.proxy.addon import DLP
from benchmarks.coding_eval.recorder import observe
from benchmarks.coding_eval.tasks import TASKS


class Control:
    """Only steer the original TLS upstream to the local mock and signal readiness."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder

    def running(self) -> None:
        (self.folder / "logs/mitmdump.log").write_text(Mode.DLP_ONLY.proxy_ready_message, encoding="utf-8")

    def server_connect(self, data: ServerConnectionHookData) -> None:
        if data.server.address in (("chatgpt.com", 443), ("api.anthropic.com", 443)):
            data.server.sni = data.server.address[0]
            data.server.address = ("127.0.0.1", int(os.environ["DLP_TEST_PROVIDER_PORT"]))


class Counts:
    def __init__(self, folder: Path, values: dict[str, str], phase: str, addon: DLP | None = None) -> None:
        self.path = folder / "addon-events.jsonl"
        self.values = values
        self.phase = phase
        self.addon = addon

    def request(self, flow: http.HTTPFlow) -> None:
        if flow.request.method != "POST" or flow.request.path.partition("?")[0] not in (
            "/backend-api/codex/responses", "/v1/messages"
        ):
            return
        data = flow.request.get_content() or b""
        mapping = self.addon.mappings.get(flow.id, {}) if self.addon else {}
        masked = {
            key: any(raw == value and token.encode() in data for token, raw in mapping.items())
            for key, value in self.values.items()
        }
        row = {
            "phase": self.phase,
            "flow": flow.id,
            "hits": observe(data, self.values),
            "masked": masked,
            "blocked": flow.response is not None,
        }
        with self.path.open("a", encoding="utf-8") as output:
            output.write(json.dumps(row) + "\n")


def observers(folder: Path, spec: tuple[int, int, bool, str], factory: Callable[[Path], DLP]) -> list[object]:
    seed, repeat, control, task = spec
    values = TASKS[task].values(seed, repeat)
    addon = None if control else factory(folder)
    return [Counts(folder, values, "input"), addon or Control(folder), Counts(folder, values, "output", addon)]
