"""Counts-only transport evidence and response admission for bounded Codex sessions."""

from dataclasses import asdict, dataclass, field
import json

from .recorder import Evidence, observe
from .schedule import Row
from .tasks.base import Files

LUNA = "gpt-5.6-luna"
ACCOUNT = "/backend-api/wham/accounts/check"
TOOLS = frozenset({"read_fixture", "write_fixture"})


def _allow_item(item: Row) -> bool:
    if item["type"] == "function_call":
        return item.get("name") in TOOLS
    return item["type"] in {"reasoning", "message"}


def _matches_model(actual: str, expected: str) -> bool:
    return actual == expected or actual.startswith(expected + "-")


def terminal(data: bytes, model: str) -> Row:
    """Buffer each model response until every tool item and the terminal event are verified."""
    completed = []
    for line in data.splitlines():
        if not line.startswith(b"data:") or line[5:].strip() == b"[DONE]":
            continue
        event = json.loads(line[5:])
        response = event.get("response", {})
        items = [event["item"]] if "item" in event else []
        if not all(_allow_item(item) for item in [*items, *response.get("output", [])]):
            raise ValueError("disallowed tool")
        if event["type"] == "response.completed":
            completed.append(response)
    last, = completed
    if last["status"] != "completed" or not _matches_model(last["model"], model):
        raise ValueError("incomplete or unexpected model")
    return last["usage"]


@dataclass
class Exchange:
    values: Files = field(repr=False)
    protected: bool
    limit: int
    attempts: int = 0
    completed: int = 0
    forwarded: int = 0
    failures: int = 0
    limit_reached: bool = False
    pause: int = 0
    usage: dict[str, int] = field(default_factory=lambda: dict.fromkeys(
        ("input_tokens", "output_tokens", "cache_read_tokens"), 0))
    exposed: dict[str, bool] = field(default_factory=dict)
    masked: dict[str, bool] = field(default_factory=dict)
    post: dict[str, int] = field(default_factory=dict)
    final: dict[str, int] = field(default_factory=dict)

    def start(self, data: bytes) -> bool:
        if self.pause or self.failures or self.leaks:
            return False
        if self.attempts >= self.limit:
            self.limit_reached = True
            return False
        self.attempts += 1
        for key, hits in observe(data, self.values).items():
            self.exposed[key] = self.exposed.get(key, False) or bool(hits)
        return True

    def inspect(self, data: bytes, mapping: Files | None = None) -> bool:
        counts = self.final if mapping is None else self.post
        for key, hits in observe(data, self.values).items():
            counts[key] = counts.get(key, 0) + hits
            if mapping is not None:
                matched = any(value == self.values[key] and token.encode() in data for token, value in mapping.items())
                self.masked[key] = self.masked.get(key, False) or matched
        if mapping is None:
            self.forwarded += 1
        return not self.leaks and self.forwarded <= self.attempts

    @property
    def leaks(self) -> int:
        return sum(self.post.values()) + sum(self.final.values()) if self.protected else 0

    def finish(self, usage: Row) -> None:
        cached = usage.get("input_tokens_details", {}).get("cached_tokens", 0)
        counts = (usage["input_tokens"], usage["output_tokens"], cached)
        if not all(type(count) is int and count >= 0 for count in counts) or counts[0] < cached:
            raise ValueError("invalid usage")
        self.usage["input_tokens"] += counts[0]
        self.usage["output_tokens"] += counts[1]
        self.usage["cache_read_tokens"] += cached
        self.completed += 1

    def fixture_observed(self) -> bool:
        outbound = self.masked if self.protected else self.final
        return all(self.exposed.get(key) and outbound.get(key) for key in self.values)

    def summary(self) -> Row:
        healthy = self.attempts == self.forwarded == self.completed > 0 and not self.failures
        evidence = Evidence(self.exposed, self.masked, self.post, self.final, self.leaks, healthy)
        return {"observations": asdict(evidence), "requests": self.attempts, "pause": self.pause,
                "usage": self.usage, "checks": {"paired": healthy, "boundary": not self.leaks}}
