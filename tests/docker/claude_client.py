"""Run only the pinned Claude Code print client in a loopback-only container."""

import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any

from tests.docker.coding_guard import check_proxy, isolated, require
from tests.docker.coding_workspace import MAX_FILE, MAX_INCIDENT, validate

CLI = "/usr/local/bin/claude"
FIXTURE = "integration-fixture"


def _snapshot(root: Path) -> dict[str, str]:
    files = {}
    for path in root.rglob("*"):
        require(not path.is_symlink(), "unexpected link")
        if not path.is_dir():
            require(path.is_file() and path.stat().st_size <= (MAX_INCIDENT if path == root / "incident.md" else MAX_FILE), "invalid file")
            files[path.relative_to(root).as_posix()] = path.read_text(encoding="utf-8")
    validate(files)
    return files


def _result(raw: bytes, *, turns: int = 5) -> dict[str, Any]:
    result = json.loads(raw)
    require(result["subtype"] == "success" and result["is_error"] is False, "client error")
    usage = result["usage"]
    counts = {key: usage.get(key, 0) for key in (
        "input_tokens", "output_tokens", "cache_read_input_tokens", "cache_creation_input_tokens"
    )}
    require(all(type(value) is int and value >= 0 for value in counts.values()), "invalid usage")
    require(result["num_turns"] == turns, "unexpected turn count")
    answers = ("Done", "Done.") if turns == 1 else ("Done",)
    require(result["result"].strip() in answers, "unexpected final answer")
    return {"status": "completed", "tokens": sum(counts.values()), "usage": counts, "turns": result["num_turns"]}


def _environment(proxy: str) -> dict[str, str]:
    return {"HOME": str(Path.home()), "PATH": "/usr/local/bin:/usr/bin:/bin", "HTTPS_PROXY": proxy,
           "NODE_EXTRA_CA_CERTS": str(Path.home() / "fixture.pem"),
           "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "DISABLE_AUTOUPDATER": "1"}


def _invoke(args: list[str], root: Path, env: dict[str, str], timeout: int) -> bytes:
    return subprocess.check_output([CLI, *args], cwd=root, env=env, timeout=timeout,  # noqa: S603
                                   stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _version(root: Path, env: dict[str, str]) -> None:
    version = _invoke(["--version"], root, env, 5)
    require(version.split()[:1] == [b"2.1.358"], "wrong Claude Code version")


def _prepare_login(home: Path, *, live: bool) -> None:
    directory = home / ".claude"
    directory.mkdir(mode=0o700)
    login = directory / ".credentials.json"
    if live:
        login.symlink_to("/run/claude-login.json")
    else:
        account = {"accessToken": FIXTURE, "expiresAt": int(time.time() + 600) * 1000,
                   "scopes": ["user:inference", "user:profile"], "subscriptionType": "pro"}
        login.write_text(json.dumps({"claudeAiOauth": account}), encoding="utf-8")


def _authenticated(root: Path, proxy: str) -> dict[str, str]:
    env = _environment(proxy)
    _version(root, env)
    auth = json.loads(_invoke(["auth", "status"], root, env, 10))
    require(auth.get("loggedIn") is True and auth.get("authMethod") == "claude.ai", "unexpected authentication")
    return env


def _coding(root: Path, config: dict[str, Any]) -> dict[str, Any]:
    env = _authenticated(root, config["proxy"])
    env.update(NO_PROXY=config["gateway"], ENABLE_TOOL_SEARCH="false")
    server = {"type": "http", "url": f"http://{config['gateway']}:8181/mcp"}
    tools = "mcp__fixture__read_fixture,mcp__fixture__write_fixture"
    options = ["-p", config["prompt"], "--output-format", "json", "--no-session-persistence",
               "--model", "claude-sonnet-5-6", "--tools", "", "--max-turns", str(config["limit"]),
               "--strict-mcp-config", "--mcp-config", json.dumps({"mcpServers": {"fixture": server}}),
               "--allowedTools", tools]
    result = json.loads(_invoke(options, root, env, 65))
    require(result["subtype"] == "success" and result["is_error"] is False, "client error")
    usage = result["usage"]
    return {"method": "claude.ai", "usage": {key: usage.get(key, 0) for key in (
        "input_tokens", "output_tokens", "cache_read_input_tokens", "cache_creation_input_tokens"
    )}}


def _preflight(root: Path, proxy: str) -> dict[str, Any]:
    env = _authenticated(root, proxy)
    options = ["-p", "Reply with only the word Done without punctuation.", "--output-format", "json", "--no-session-persistence",
               "--model", "claude-sonnet-5-6", "--tools", "", "--max-turns", "1"]
    result = _result(_invoke(options, root, env, 55), turns=1)
    return {"method": "claude.ai", "usage": result["usage"]}


def _run(root: Path, prompt: str, proxy: str, turns: int = 5) -> dict[str, Any]:
    require(1 <= turns <= 14, "invalid turn limit")
    env = _environment(proxy) | {"ANTHROPIC_API_KEY": FIXTURE}
    options = ["-p", prompt, "--output-format", "json", "--no-session-persistence",
               "--model", "claude-sonnet-4-5", "--permission-mode", "acceptEdits",
               "--tools", "Read,Write", "--allowedTools", "Read,Write", "--max-turns", str(turns)]
    try:
        _version(root, env)
        return _result(_invoke(options, root, env, 75), turns=turns)
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "turns": 0}
    except (subprocess.CalledProcessError, KeyError, ValueError, RuntimeError, TypeError):
        return {"status": "agent_error", "turns": 0}


def main() -> None:
    config = json.load(sys.stdin)
    isolated(network=config.get("isolation", "none"))
    require(not any(key.startswith(("ANTHROPIC_", "CLAUDE_")) for key in os.environ), "unexpected configuration")
    require(not any((Path.home() / name).exists() for name in (".claude", ".claude.json")), "unexpected profile")
    root = Path("/work/repo")
    root.mkdir()
    (Path.home() / "fixture.pem").write_text(config["ca"], encoding="ascii")
    if config.get("preflight"):
        check_proxy(config["gateway"])
        _prepare_login(Path.home(), live=config.get("isolation") == "claude-live")
        result = _coding(root, config) if config.get("limit") else _preflight(root, config["proxy"])
        json.dump(result, sys.stdout)
        return
    validate(config["files"])
    for name, value in config["files"].items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value, encoding="utf-8")
    result = _run(root, config["prompt"], config["proxy"], len(config["steps"]) + 1)
    json.dump(dict(result, files=_snapshot(root)), sys.stdout)


if __name__ == "__main__":
    main()
