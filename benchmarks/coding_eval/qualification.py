"""Serial Codex qualification, with isolated rehearsal and explicit subscription opt-in."""

from argparse import Namespace
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
import ipaddress
import json
from pathlib import Path
import subprocess
import uuid

from . import codex
from .exchange import LUNA
from .schedule import Outcome, Row, Slot, validate
from .subscription import interruption
from .tasks import TASKS

LIVE = "codex-subscription"
REHEARSAL = "codex-rehearsal"
GATEWAY = "/workspace/.venvs/runtime/bin/python"


def _network_command(*args: str) -> bytes:
    result = subprocess.run([codex.docker(), "network", *args], capture_output=True, timeout=15)  # noqa: S603
    if result.returncode:
        raise RuntimeError("Docker network operation failed")
    return result.stdout


def validate_options(args: Namespace) -> None:
    if args.model != LUNA or args.auth != "subscription":
        raise ValueError("live Codex requires the qualified subscription model")
    if not all((args.max_attempts, args.max_minutes, args.max_turns)):
        raise ValueError("live Codex requires explicit attempt, request and time limits")
    if args.max_minutes < 5 or args.max_turns > 32:
        raise ValueError("invalid slice budget")


def confirm(config: Row, rows: list[Row], attempts: int, minutes: int, *, batch: str | None = None) -> None:
    validate(config)
    if config["profile"] != LIVE or any(row.get("leak_hits") for row in rows):
        raise ValueError("unsafe slice")
    login_path()
    complete = {row["run_id"] for row in rows if row["status"] in {"completed", "timeout", "agent_error"}}
    print(f"ChatGPT subscription {LUNA}. Completed {len(complete)}/{len(config['slots'])}. "
          f"Up to {attempts} attempts, {config['turn_limit']} model requests and "
          f"{config['tool_limit']} fixture calls per task, {minutes} minutes.")
    if "interaction_seconds" in config:
        print(f"Client interaction deadline {config['interaction_seconds']} seconds. "
              f"Container cap {config['container_seconds']['client']} seconds.")
    if config.get("parent_batch"):
        print(f"Continuation of {config['parent_batch']}, inheriting {config['inherited_attempts']} attempts. "
              f"Parent client and service images are recorded separately.")
    print("Shared subscription usage. One read-only auth.json mount per client. "
          "Control and compression-only send clear synthetic fixture values.")
    print("Tasks", list(config["tasks"]), "Arms", config["arms"])
    expected = "APPROVE INCLUDED USAGE ONLY, OVERAGES DISABLED"
    if batch:
        print(f"Batch {batch}: one serial pass, no retries. Progress every four attempts. "
              "Safety stops and budget expiry end this approval.")
        expected = f"BATCH {batch} {expected}"
    if input(f"Confirm by typing {expected}\n") != expected:
        raise ValueError("slice declined")


@contextmanager
def _network(live: bool, name: str) -> Iterator[tuple[str, list[str], str]]:
    if not live:
        yield "127.0.0.1", ["--network", "none"], "container:" + name
        return
    network = "coding-private-" + uuid.uuid4().hex
    option = "com.docker.network.bridge.gateway_mode_ipv4"
    _network_command("create", "--internal", "--driver", "bridge", "--opt", option + "=isolated", network)
    try:
        meta, = json.loads(_network_command("inspect", network))
        if not meta["Internal"] or meta["Containers"] or meta["Options"].get(option) != "isolated":
            raise RuntimeError("network isolation failed")
        address = str(ipaddress.IPv4Network(meta["IPAM"]["Config"][0]["Subnet"])[4])
        yield address, ["--network", "bridge", "--network", f"name={network},ip={address}"], network
    finally:
        _network_command("rm", network)


def login_path() -> Path:
    path = Path.home() / ".codex" / "auth.json"
    if not path.is_file() or path.is_symlink() or path.parent.is_symlink() or path.parent.is_junction():
        raise ValueError("a local Codex login file is required")
    return path


def profile(live: bool, limit: int, tool_limit: int, *, timed: bool = False) -> Row:
    if not 1 <= limit <= 32:
        raise ValueError("expected 1 to 32 model requests per task")
    if not 1 <= tool_limit <= 32:
        raise ValueError("expected 1 to 32 fixture calls per task")
    result = codex.profile(timed=timed)
    if timed:
        result.update(interaction_seconds=80)
    result.update(profile=LIVE if live else REHEARSAL, turn_limit=limit, tool_limit=tool_limit, model=LUNA)
    if live:
        result.update(authentication="subscription")
    return result


def _payload(config: Row, slot: Slot, seed: int, tool_limit: int, live: bool) -> Row:
    task = TASKS[slot.task]
    files = task.seed(task.values(seed, slot.repeat))
    instructions = "For incident.md read parts 0 through 19. " if "incident.md" in files else ""
    prompt = (task.prompt + "\nUse only read_fixture and write_fixture. Write the entire file. "
              + instructions + "Files: " + ", ".join(sorted(files))
              + ". Allowed edits: " + ", ".join(task.allowed))
    return dict(config, files=files, allowed=task.allowed, prompt=prompt, live=live, tool_limit=tool_limit)


def _execute(slot: Slot, manifest: Row) -> tuple[Row, Row]:
    live = manifest["profile"] == LIVE
    seed, limit = manifest["seed"], manifest["turn_limit"]
    ids = manifest["images"]
    name = "coding-gateway-" + uuid.uuid4().hex
    login = login_path() if live else None
    with _network(live, name) as (address, flags, network):
        command = [
            codex.docker(), "run", *codex.FLAGS, "--name", name, *flags, "--entrypoint", "timeout",
            ids["service"], "-k", "3", "180", GATEWAY, "-u", "-m", "tests.docker.codex_gateway",
            "live" if live else "rehearse", address, slot.arm, slot.task, str(seed), str(slot.repeat), str(limit),
        ]
        with codex._service(command) as (proc, config):
            payload = _payload(config, slot, seed, manifest["tool_limit"], live)
            try:
                client = codex._child("client", ids["client"], payload, network, login=login)
            except (TimeoutError, subprocess.TimeoutExpired):
                client = {"status": "timeout"}
            except (RuntimeError, ValueError, OSError):
                # Collect boundary evidence even when the client cannot return its workspace.
                client = {"status": "infra_error"}
            output, error = proc.communicate(b"done\n", timeout=40)
            if proc.returncode:
                raise codex._error("gateway", error)
            return client, json.loads(output)


def evaluate(slot: Slot, config: Row) -> Outcome:
    client, summary = _execute(slot, config)
    if summary["pause"] and not summary["observations"]["leak_hits"]:
        return replace(interruption(summary["pause"]), requests=summary["requests"],
                       observations=codex.observations(client, summary), usage=summary["usage"] if config["profile"] == LIVE else {})
    return codex.assess(slot, config["seed"], config["images"], client, summary, fixture=config["profile"] == REHEARSAL)
