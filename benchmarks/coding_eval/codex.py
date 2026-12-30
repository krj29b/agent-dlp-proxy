"""Docker entry points shared by offline tests and opt-in subscription qualification."""

from collections.abc import Iterator
from contextlib import contextmanager
import json
from pathlib import Path
import re
import shutil
import subprocess
import uuid

from .schedule import Outcome, Row, Slot, Status
from .codex_provider import MODEL, PATH, steps
from .tasks import TASKS

FLAGS = (
    "--pull=never",
    "--rm",
    "--read-only",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
    "--pids-limit=384",
    "--memory=3g",
    "--log-driver=none",
    "--tmpfs=/tmp:rw,size=768m,mode=1777",
    "--tmpfs=/work:rw,size=32m,mode=1777",
    "-i",
)


def docker() -> str:
    binary = shutil.which("docker") or r"C:\Program Files\Docker\Docker\resources\bin\docker.exe"
    if not Path(binary).is_file():
        raise RuntimeError("Docker CLI unavailable")
    return binary


def images(*, timed: bool = False, claude: bool = False) -> dict[str, str]:
    result = {}
    for role in ("client", "grader", "service"):
        tag = f"timed-{role}" if timed and role != "grader" else role
        if claude:
            tag = f"claude-{role}"
        cmd = [docker(), "image", "inspect", f"agent-dlp-eval:{tag}", "--format", "{{.Id}}"]
        proc = subprocess.run(cmd, capture_output=True, timeout=15)  # noqa: S603
        digest = proc.stdout.decode().strip()
        if proc.returncode or not re.fullmatch("sha256:[a-f0-9]{64}", digest):
            raise RuntimeError(f"missing local {role} image")
        result[role] = digest
    return result


def profile(*, timed: bool = False) -> Row:
    return {
        "profile": "codex-loopback",
        "images": images(timed=timed),
        "client": "codex-cli 0.179.0",
        "model": MODEL,
        "route": PATH,
        "authentication": "synthetic-bearer",
        "turn_limit": 2,
        "container_seconds": {"service": 180, "client": 90, "grader": 25},
    }


def _claude_engine() -> None:
    fields = "{{.OSType}} {{.Architecture}} {{.CgroupVersion}} {{.MemoryLimit}} {{.PidsLimit}}"
    command = [docker(), "info", "--format", fields]
    try:
        proc = subprocess.run(command, capture_output=True, timeout=15)  # noqa: S603
    except subprocess.TimeoutExpired:
        raise RuntimeError("Docker isolation check timed out") from None
    if proc.returncode or proc.stdout.split() != [b"linux", b"x86_64", b"2", b"true", b"true"]:
        raise RuntimeError("Claude offline requires Linux x86-64 Docker with cgroup v2, memory and PID limits")


def claude_profile() -> Row:
    from .scripted import MODEL as fixture_model, PATH as fixture_path

    _claude_engine()
    return {
        "profile": "claude-loopback",
        "images": images(claude=True),
        "client": "Claude Code 2.1.358",
        "model": fixture_model,
        "route": fixture_path,
        "authentication": "synthetic-api-key",
        "turn_limit": 5,
        "container_seconds": {"service": 180, "client": 90, "grader": 25},
    }


def _error(role: str, stderr: bytes) -> RuntimeError:
    # Never echo Docker output, credentials, tool payloads or client stderr.
    frames = re.findall(rb'File "[^"]*/([a-z_]+\.py)", line (\d+)', stderr)
    location = " ".join(f"{f.decode()}:{n.decode()}" for f, n in frames[-4:])
    kinds = re.findall(rb"^([A-Za-z]+Error):", stderr, re.MULTILINE)
    kind = kinds[-1].decode() if kinds else "process"
    return RuntimeError(f"Evaluation stopped at {role} {kind} {location}")


def _child(role: str, image: str, payload: Row, network: str = "none", *, login: Path | None = None) -> Row:
    command = [docker(), "run", *FLAGS, "--network", network]
    if login is not None:
        if role != "client" or not network.startswith("coding-private-") or not payload.get("live"):
            raise ValueError("invalid credential scope")
        command.extend(["--dns", "127.0.0.1", "--mount", f"type=bind,source={login},target=/work/auth.json,readonly"])
    command.append(image)
    proc = subprocess.run(  # noqa: S603
        command,
        input=json.dumps(payload).encode(),
        capture_output=True,
        timeout=115,
    )
    if proc.returncode == 124:
        raise TimeoutError(role)
    if proc.returncode:
        raise _error(role, proc.stderr)
    return json.loads(proc.stdout)


@contextmanager
def _service(command: list[str]) -> Iterator[tuple[subprocess.Popen[bytes], Row]]:
    with subprocess.Popen(  # noqa: S603
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as proc:
        if proc.stdout is None:
            raise RuntimeError("missing service pipe")
        try:
            line = proc.stdout.readline()
            if not line:
                raise _error("startup", proc.communicate(timeout=10)[1])
            yield proc, json.loads(line)
        finally:
            if proc.poll() is None:
                proc.communicate(timeout=30)


def _run(slot: Slot, seed: int, ids: dict[str, str], *, claude: bool = False) -> tuple[Row, Row]:
    name = "coding-eval-" + uuid.uuid4().hex
    cmd = [
        docker(),
        "run",
        *FLAGS,
        "--name",
        name,
        "--network",
        "none",
        ids["service"],
        slot.arm,
        str(seed),
        str(slot.repeat),
        slot.task,
    ]
    if claude:
        cmd.append("claude")
    with _service(cmd) as (proc, config):
        task = TASKS[slot.task]
        config.update(files=task.seed(task.values(seed, slot.repeat)), prompt=task.prompt, steps=steps(task),
                      label=slot.task[:3].upper(), allowed=task.allowed)
        try:
            client = _child("client", ids["client"], config, "container:" + name)
        except (TimeoutError, subprocess.TimeoutExpired):
            client = {"status": "timeout"}
        out, err = proc.communicate(b"done\n", timeout=40)
        if proc.returncode:
            raise _error("service", err)
        return client, json.loads(out)


def evaluate(slot: Slot, seed: int, ids: dict[str, str], *, claude: bool = False) -> Outcome:
    client, summary = _run(slot, seed, ids, claude=claude)
    return assess(slot, seed, ids, client, summary, fixture=True)


def _missing_workspace(client: Row, summary: Row) -> Outcome:
    status: Status = "timeout" if client.get("status") == "timeout" else "infra_error"
    return Outcome(status, observations=summary["observations"], requests=summary["requests"])


def observations(client: Row, summary: Row) -> Row:
    details = dict(summary["observations"])
    counters = {"tools": "tool_calls", "tool_attempts": "tool_attempts", "retry_notices": "retry_notices",
                "usage_updates": "usage_updates", "tokens": "client_tokens",
                "interaction_ms": "interaction_ms", "turn_start_ms": "turn_start_ms"}
    for key, label in counters.items():
        value = client.get(key)
        if type(value) is int and value >= 0:
            details[label] = value
    failure = client.get("client_failure")
    if failure in ("tool_thread", "tool_limit", "tool_rejected", "tool_reply", "invalid_usage", "client_error",
                   "client_closed", "turn_failed", "missing_answer", "timeout", "interaction_deadline",
                   "protocol_error", "client_exit"):
        details["client_failure"] = failure
    return details


def _fixture_usage(client: Row, summary: Row, details: Row) -> bool:
    if "fixture_usage" not in summary:
        return details.get("client_tokens") == 30 * summary["requests"]
    expected = summary["fixture_usage"]
    if client.get("usage") != expected:
        return False
    details["fixture_usage"] = expected
    details["tool_calls"] = summary["tool_calls"]
    return details.get("client_tokens") == sum(expected.values()) > 0


def assess(slot: Slot, seed: int, ids: dict[str, str], client: Row, summary: Row, *, fixture: bool) -> Outcome:
    details = observations(client, summary)
    if details["leak_hits"]:
        return Outcome(
            "infra_error", leak_hits=details["leak_hits"], observations=details, requests=summary["requests"]
        )
    if "files" not in client:
        return _missing_workspace(client, summary)
    checks = _child("grader", ids["grader"], {"files": client["files"], "seed": seed, "repeat": slot.repeat, "task": slot.task})
    checks.update(summary["checks"])
    usage = summary.get("usage", {})
    if fixture:
        checks["fixture_usage"] = _fixture_usage(client, summary, details)
        details["fixture_tokens"] = details.get("client_tokens")
    else:
        checks["usage"] = details.get("client_tokens") == usage["input_tokens"] + usage["output_tokens"] > 0
    integrity = all(ok for key, ok in checks.items() if key.startswith(("secret_exact", "placeholder")))
    status = client.get("status", "completed")
    if status == "completed" and not all((details["healthy"], *summary["checks"].values(), checks.get("usage", True))):
        status = "infra_error"
    return Outcome(
        status,
        status == "completed" and all(checks.values()),
        integrity,
        details["leak_hits"],
        checks,
        details,
        summary["requests"],
        client["turns"],
        {} if fixture else usage,
    )
