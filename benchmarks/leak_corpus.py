"""Leak corpus: place synthetic secrets in everyday formats and check what would reach the provider.

Run: python -m benchmarks.leak_corpus [--list-gaps] [--output .build/leak-corpus.json]
Reports name cases only. They never contain a value, even though every value is synthetic.
"""

import argparse
from collections import Counter
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass
from fnmatch import translate
import hashlib
import json
from pathlib import Path
import re
import tomllib
from typing import Any

from agent_dlp.dlp.engine import Scanner
from agent_dlp.dlp.policy import Policy
from agent_dlp.dlp.sse import restore_json
from agent_dlp.dlp.types import TOKEN
from agent_dlp.hooks.adapters import DEFAULT_HOOK_REGISTRY
from agent_dlp.hooks.engine import evaluate_event
from agent_dlp.hooks.types import HookMode


CORPUS_FILE = Path(__file__).with_name("leak_corpus.toml")
MIN_WORD = 4
WINDOW = 6
_ALPHABETS = {
    "w": "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789",
    "l": "abcdefghijkmnopqrstuvwxyz23456789",
    "u": "ABCDEFGHJKLMNPQRSTUVWXYZ23456789",
    "h": "0123456789abcdef",
    "d": "123456789",
}
_SHAPE = re.compile(r"\{([wluhd])(\d+)\}")
_PEM_LINES = 3
_PEM_WIDTH = 64
_TEMPLATE_MARKERS = {
    "{u_flag}": "-u",
    "{begin}": "-----BEGIN " + "PRIVATE KEY-----",
    "{begin_rsa}": "-----BEGIN " + "RSA PRIVATE KEY-----",
    "{begin_openssh}": "-----BEGIN " + "OPENSSH PRIVATE KEY-----",
    "{end}": "-----END " + "PRIVATE KEY-----",
}


def _expand_markers(template: str) -> str:
    """Expand synthetic marker tokens in corpus templates into their literal runtime strings."""
    for marker, value in _TEMPLATE_MARKERS.items():
        if marker in template:
            template = template.replace(marker, value)
    return template

type Payload = dict[str, Any]


@dataclass(frozen=True)
class LeakCase:
    """One value in one format. ``fragments`` are the pieces that must not be forwarded."""

    name: str
    text: str
    fragments: tuple[str, ...]


@dataclass(frozen=True)
class KnownGap:
    """Accepted leaks with one reason. Each pattern may match only cases that leak."""

    cases: tuple[str, ...]
    reason: str


@dataclass(frozen=True)
class Corpus:
    """Expanded cases, clean controls, and accepted gaps."""

    revision: int
    text_cases: tuple[LeakCase, ...]
    argument_cases: tuple[tuple[LeakCase, Payload], ...]
    replay_values: tuple[tuple[str, str], ...]
    clean: tuple[tuple[str, str], ...]
    known_gaps: tuple[KnownGap, ...]


@dataclass(frozen=True)
class CorpusReport:
    """Value-free outcome of one corpus run."""

    revision: int
    checks: int
    checks_by_section: dict[str, int]
    leaks: tuple[str, ...]
    known_leaks: tuple[str, ...]
    outdated_gaps: tuple[str, ...]
    broken_round_trips: tuple[str, ...]
    false_positives: tuple[str, ...]

    @property
    def passed(self) -> bool:
        """Return True if nothing changed for the worse and no accepted gap is obsolete."""
        return not (self.leaks or self.outdated_gaps or self.broken_round_trips or self.false_positives)


def _characters(alphabet: str, count: int, seed: str) -> str:
    digest = hashlib.shake_256(seed.encode()).digest(count)
    return "".join(alphabet[byte % len(alphabet)] for byte in digest)


def expand_shape(name: str, shape: str) -> str:
    """Fill ``{w20}``-style groups with characters that depend only on ``name`` and position."""
    return _SHAPE.sub(
        lambda match: _characters(_ALPHABETS[match.group(1)], int(match.group(2)), f"{name}:{match.start()}"), shape,
    )


def fragments_of(value: str) -> tuple[str, ...]:
    """Return every short run of characters in ``value`` and its words, so a partly masked value is a leak too."""
    windows = (value[start:start + WINDOW] for start in range(max(1, len(value) - WINDOW + 1)))
    words = (word for word in re.split(r"[\s@]+", value) if len(word) >= MIN_WORD)
    return tuple(dict.fromkeys((*windows, *words)))


def _cross(section: str, values: Mapping[str, tuple[str, str]], formats: Mapping[str, str]) -> Iterator[LeakCase]:
    for value_name, (value, text) in values.items():
        for format_name, template in formats.items():
            yield LeakCase(f"{section}/{value_name}/{format_name}", _expand_markers(template).replace("{v}", text), fragments_of(value))


def _private_key_cases(formats: Mapping[str, str]) -> Iterator[LeakCase]:
    lines = tuple(_characters(_ALPHABETS["w"], _PEM_WIDTH, f"pem:{index}") for index in range(_PEM_LINES))
    layouts: dict[str, Callable[[str], str]] = {
        "plain": lambda text: text,
        "indented": lambda text: text.replace("\n", "\n    "),
        "escaped": lambda text: text.replace("\n", "\\n"),
        "windows": lambda text: text.replace("\n", "\r\n"),
        "diff": lambda text: "+" + text.replace("\n", "\n+"),
        "numbered": lambda text: "\n".join(f"{index:6}\t{line}" for index, line in enumerate(text.split("\n"), 1)),
    }
    for name, template in formats.items():
        for layout, arrange in layouts.items():
            text = arrange(_expand_markers(template).replace("{pem}", "\n".join(lines)))
            yield LeakCase(f"private_keys/{name}/{layout}", text, fragments_of("".join(lines)))


def _argument_cases(names: Sequence[str], value: str) -> Iterator[tuple[LeakCase, Payload]]:
    for name in names:
        shapes: dict[str, Any] = {"value": value, "list": [value], "object": {"value": value}}
        for shape, item in shapes.items():
            arguments = {"host": "db", name: item}
            case = LeakCase(f"keys/{name}/{shape}", json.dumps(arguments, ensure_ascii=False), fragments_of(value))
            yield case, arguments


def load_corpus(path: Path = CORPUS_FILE) -> Corpus:
    """Read the corpus file and build every combination of value and format."""
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    tokens = {name: (value, value) for name, shape in data["tokens"].items() for value in (expand_shape(name, shape),)}
    personal, singles = (
        {name: (item["value"], item.get("text", "{v}").replace("{v}", item["value"])) for name, item in data[key].items()}
        for key in ("personal", "singles")
    )
    plain = {name: (value, value) for name, value in data["passwords"].items()}
    quoted = plain | {name: (value, value) for name, value in data["quoted_passwords"].items()}
    return Corpus(
        revision=data["revision"],
        text_cases=(
            *_cross("tokens", tokens, data["placements"]),
            *_cross("personal", personal, data["placements"]),
            *_cross("passwords", plain, data["assignments"]),
            *_cross("quoted_passwords", quoted, data["quoted_assignments"]),
            *_private_key_cases(data["private_keys"]),
            *_cross("singles", singles, {"text": "{v}"}),
        ),
        argument_cases=tuple(_argument_cases(data["keys"]["names"], data["passwords"]["mixed"])),
        replay_values=tuple((name, value) for name, (value, _) in quoted.items()),
        clean=tuple(data["clean"].items()),
        known_gaps=tuple(KnownGap(tuple(item["cases"]), item["reason"]) for item in data["known_gaps"]),
    )


def _message(text: str) -> Payload:
    return {"messages": [{"role": "user", "content": text}]}


def _tool_result(text: str) -> Payload:
    block = {"type": "tool_result", "tool_use_id": "t1", "content": [{"type": "text", "text": text}]}
    return {"messages": [{"role": "user", "content": [block]}]}


def _json_output(text: str) -> Payload:
    return _message(json.dumps({"stdout": text, "exit": 0}, ensure_ascii=False))


def _fenced(text: str) -> Payload:
    return _message(f"Output:\n```\n{text}\n```\nDone.")


def _call_arguments(text: str) -> Payload:
    arguments = json.dumps({"content": text}, ensure_ascii=False, separators=(",", ":"))
    return {"input": [{"type": "function_call", "name": "write", "call_id": "c1", "arguments": arguments}]}


ROUTES: dict[str, Callable[[str], Payload]] = {
    "message": _message,
    "tool_result": _tool_result,
    "json_output": _json_output,
    "fenced": _fenced,
    "call_arguments": _call_arguments,
}


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def leaks(payload: Payload, fragments: Sequence[str]) -> bool:
    """Return True if a fragment is left in the strings of ``payload``."""
    visible = "\n".join(TOKEN.sub("\n", text) for text in _strings(payload))
    return any(piece in visible for piece in fragments)


class _Run:
    """Collect outcomes by case name."""

    def __init__(self, scanner: Scanner) -> None:
        self.scanner = scanner
        self.names: list[str] = []
        self.leaked: list[str] = []
        self.broken: list[str] = []

    def record(self, name: str, *, leaked: bool) -> None:
        """Remember one check and its outcome."""
        self.names.append(name)
        if leaked:
            self.leaked.append(name)

    def forward(self, name: str, payload: Payload, fragments: Sequence[str]) -> None:
        """Sanitize one request and check both the forwarded text and its restoration."""
        clean, mapping = self.scanner.sanitize(payload, commit=False)
        self.record(name, leaked=leaks(clean, fragments))
        if restore_json(clean, mapping) != payload:
            self.broken.append(name)

    def hook(self, name: str, arguments: Payload) -> None:
        """Check that an enforcing pre-tool hook denies ``arguments``."""
        adapter = DEFAULT_HOOK_REGISTRY.get("claude-code")
        event = adapter.parse_event({"hook_event_name": "PreToolUse", "tool_name": "connect", "tool_input": arguments})
        decision = evaluate_event(self.scanner, adapter, event, mode=HookMode.ENFORCE)
        self.record(name, leaked=decision.enforced_action != "deny")


def _check_replay(run: _Run, name: str, value: str) -> None:
    """Check that a password masked in one turn stays masked when the agent repeats it without its label."""
    scanner = Scanner(Policy())
    scanner.sanitize({"messages": [{"content": [{"type": "tool_use", "name": "x", "input": {"password": value}}]}]})
    clean, _ = scanner.sanitize(_message(f"I will sign in with {value} now"))
    run.record(f"replay/{name}/prose@message", leaked=leaks(clean, fragments_of(value)))


def _masked_clean_text(scanner: Scanner, clean: Sequence[tuple[str, str]]) -> tuple[str, ...]:
    """Name every clean text and route in which something was masked."""
    return tuple(
        f"clean/{name}@{route}"
        for name, text in clean
        for route, build in ROUTES.items()
        if scanner.sanitize(build(text), commit=False)[1]
    )


def _split_known(run: _Run, gaps: Sequence[KnownGap]) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    """Return new leaks, accepted leaks, and gap patterns that match nothing or match a case that does not leak."""
    leaked = set(run.leaked)
    accepted: set[str] = set()
    outdated: list[str] = []
    for pattern in (pattern for gap in gaps for pattern in gap.cases):
        matching = set(filter(re.compile(translate(pattern)).match, run.names))
        accepted |= matching
        if not matching or matching - leaked:
            outdated.append(pattern)
    new = tuple(name for name in run.leaked if name not in accepted)
    return new, tuple(name for name in run.leaked if name in accepted), tuple(outdated)


def run_leak_corpus(corpus: Corpus | None = None) -> CorpusReport:
    """Send every case through every route and compare the leaks with the accepted gaps."""
    corpus = corpus if corpus is not None else load_corpus()
    run = _Run(Scanner(Policy()))
    for case in corpus.text_cases:
        for route, build in ROUTES.items():
            run.forward(f"{case.name}@{route}", build(case.text), case.fragments)
    for case, arguments in corpus.argument_cases:
        tool_use = {"type": "tool_use", "id": "t1", "name": "connect", "input": arguments}
        run.forward(f"{case.name}@tool_use", {"messages": [{"role": "assistant", "content": [tool_use]}]}, case.fragments)
        run.forward(f"{case.name}@message", _message(case.text), case.fragments)
        run.hook(f"{case.name}@hook", arguments)
    for name, value in corpus.replay_values:
        _check_replay(run, name, value)
    false_positives = _masked_clean_text(run.scanner, corpus.clean)
    new, known, outdated = _split_known(run, corpus.known_gaps)
    sections = Counter(name.partition("/")[0] for name in run.names)
    sections["clean"] = len(corpus.clean) * len(ROUTES)
    return CorpusReport(
        revision=corpus.revision,
        checks=sections.total(),
        checks_by_section=dict(sections),
        leaks=new,
        known_leaks=known,
        outdated_gaps=outdated,
        broken_round_trips=tuple(run.broken),
        false_positives=false_positives,
    )


def _print_names(title: str, names: Sequence[str], limit: int = 40) -> None:
    if names:
        print(f"{title}: {len(names)}")
        print("\n".join(f"  {name}" for name in names[:limit]))
        if len(names) > limit:
            print(f"  ... and {len(names) - limit} more (use --output for the full list)")


def main(argv: Sequence[str] | None = None) -> int:
    """Run the corpus and print case names for everything that needs attention."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--output", type=Path, help="Write the full value-free report as JSON")
    parser.add_argument("--list-gaps", action="store_true", help="Print accepted gaps with their reasons and exit")
    args = parser.parse_args(argv)
    corpus = load_corpus()
    if args.list_gaps:
        print("\n".join(f"{gap.reason}\n  " + "\n  ".join(gap.cases) for gap in corpus.known_gaps))
        return 0
    report = run_leak_corpus(corpus)
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps({**asdict(report), "passed": report.passed}, indent=2) + "\n", encoding="utf-8")
    _print_names("New leaks", report.leaks)
    _print_names("Known gaps that no longer match only leaks (update the corpus file)", report.outdated_gaps)
    _print_names("Restoration does not give back the original", report.broken_round_trips)
    _print_names("Clean text that was masked", report.false_positives)
    status = "PASS" if report.passed else "FAIL"
    print(f"Leak corpus {status}: {report.checks} checks, {len(report.known_leaks)} accepted leaks in {len(corpus.known_gaps)} known gaps")
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
