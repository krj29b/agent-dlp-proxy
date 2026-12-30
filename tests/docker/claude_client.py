"""Run only the pinned Claude Code print client in a loopback-only container."""

import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any

from tests.docker.coding_guard import isolated, require
from tests.docker.coding_workspace import validate

CLI = "/usr/local/bin/claude"


def _snapshot(root: Path) -> dict[str, str]:
    files = {}
    for path in root.rglob("*"):
        require(not path.is_symlink(), "unexpected link")
        if not path.is_dir():
            require(path.is_file() and path.stat().st_size <= 32768, "invalid file")
            files[path.relative_to(root).as_posix()] = path.read_text(encoding="utf-8")
    validate(files)
    return files


def _result(raw: bytes) -> dict[str, Any]:
    result = json.loads(raw)
    require(result["subtype"] == "success" and result["is_error"] is False, "client error")
    usage = result["usage"]
    counts = {key: usage.get(key, 0) for key in (
        "input_tokens", "output_tokens", "cache_read_input_tokens", "cache_creation_input_tokens"
    )}
    require(all(type(value) is int and value >= 0 for value in counts.values()), "invalid usage")
    require(result["num_turns"] == 5 and result["result"].strip() == "Done", "incomplete exchange")
    return {"status": "completed", "tokens": sum(counts.values()), "usage": counts, "turns": result["num_turns"]}


def _run(root: Path, prompt: str, proxy: str) -> dict[str, Any]:
    env = {"HOME": str(Path.home()), "PATH": "/usr/local/bin:/usr/bin:/bin", "HTTPS_PROXY": proxy,
           "NODE_EXTRA_CA_CERTS": str(Path.home() / "fixture.pem"), "ANTHROPIC_API_KEY": "integration-fixture",
           "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "DISABLE_AUTOUPDATER": "1"}
    options = [CLI, "-p", prompt, "--output-format", "json", "--no-session-persistence",
               "--model", "claude-sonnet-4-5", "--permission-mode", "acceptEdits",
               "--tools", "Read,Write", "--allowedTools", "Read,Write", "--max-turns", "5"]
    try:
        version = subprocess.check_output([CLI, "--version"], env=env, timeout=5)  # noqa: S603
        require(version.split()[:1] == [b"2.1.358"], "wrong Claude Code version")
        raw = subprocess.check_output(options, cwd=root, env=env, timeout=75,  # noqa: S603
                                      stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return _result(raw)
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "turns": 0}
    except (subprocess.CalledProcessError, KeyError, ValueError, RuntimeError, TypeError):
        return {"status": "agent_error", "turns": 0}


def main() -> None:
    isolated()
    require(not any(key.startswith(("ANTHROPIC_", "CLAUDE_")) for key in os.environ), "unexpected configuration")
    require(not (Path.home() / ".claude").exists(), "unexpected profile")
    config = json.load(sys.stdin)
    root = Path("/work/repo")
    root.mkdir()
    validate(config["files"])
    for name, value in config["files"].items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value, encoding="utf-8")
    (Path.home() / "fixture.pem").write_text(config["ca"], encoding="ascii")
    result = _run(root, config["prompt"], config["proxy"])
    json.dump(dict(result, files=_snapshot(root)), sys.stdout)


if __name__ == "__main__":
    main()
