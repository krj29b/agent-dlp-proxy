"""Start and stop loopback services from Windows, Linux, or macOS."""

import argparse
from collections.abc import Iterator, Sequence
from contextlib import contextmanager, nullcontext, redirect_stdout
import errno
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time
from typing import Any
from urllib.request import ProxyHandler, build_opener

from dlp.policy import load_policy
from runtime_config import DEFAULT_CONFIG, LOOPBACK, SNAPSHOT_ENV, ConfigError, RuntimeConfig, load_runtime_config


ROOT = Path(__file__).resolve().parent
STATE = DEFAULT_CONFIG.state_dir / "processes.json"
PERF_RE = re.compile(r"\bPERF\b.*\btok_before=(\d+)\b.*\btotal_saved=(\d+)\b")


def executable(environment, name):
    folder = "Scripts" if os.name == "nt" else "bin"
    return str(ROOT / environment / folder / (name + (".exe" if os.name == "nt" else "")))


def listening(port: int, timeout: float = 0.25) -> bool:
    try:
        with socket.create_connection((LOOPBACK, port), timeout=timeout):
            return True
    except OSError:
        return False


def ready(port: int, config: RuntimeConfig = DEFAULT_CONFIG, *, timeout: float = 1.0) -> bool:
    try:
        if port == config.proxy_port:
            log = config.state_dir / "mitmdump.log"
            return listening(port, min(0.25, timeout)) and config.mode.proxy_ready_message in log.read_text(
                encoding="utf-8", errors="replace",
            )
        with build_opener(ProxyHandler({})).open(f"http://{LOOPBACK}:{port}/health", timeout=timeout) as response:
            return response.status == 200
    except OSError:
        return False


@contextmanager
def stack_lock() -> Iterator[None]:
    STATE.parent.mkdir(parents=True, exist_ok=True)
    # The OS releases the lock when the command exits, even after a crash.
    with STATE.with_name("stack.lock").open("a+b") as lock_file:
        try:
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(lock_file.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EAGAIN):
                raise RuntimeError("Another stack start or stop is in progress") from exc
            raise
        yield


def _process_records(value: object) -> list[dict[str, Any]]:
    if not isinstance(value, list) or any(
        not isinstance(item, dict)
        or type(item.get("pid")) is not int
        or item["pid"] <= 0
        or type(item.get("created")) not in (int, float)
        for item in value
    ):
        raise RuntimeError(f"Invalid stack process state in {STATE}")
    return value


def _read_state() -> tuple[list[dict[str, Any]], str | None]:
    try:
        saved = STATE.read_text(encoding="utf-8")
        # Older versions could leave an empty file if interrupted during startup.
        state = json.loads(saved) if saved.strip() else []
    except FileNotFoundError:
        return [], None
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise RuntimeError(f"Invalid stack process state in {STATE}") from exc
    if isinstance(state, list):
        return _process_records(state), None
    if isinstance(state, dict) and isinstance(state.get("config"), str):
        return _process_records(state.get("processes")), state["config"]
    raise RuntimeError(f"Invalid stack process state in {STATE}")


def _owned_processes(items: list[dict[str, Any]]) -> list[Any]:
    import psutil

    processes = []
    for item in items:
        try:
            process = psutil.Process(item["pid"])
            if abs(process.create_time() - item["created"]) < 0.01:
                processes.append(process)
        except psutil.NoSuchProcess:
            continue
    return processes


def stop(config: RuntimeConfig = DEFAULT_CONFIG) -> None:
    import psutil

    processes = []
    for process in _owned_processes(_read_state()[0]):
        processes.append(process)
        try:
            processes.extend(process.children(recursive=True))
        except psutil.NoSuchProcess:
            continue
    for process in reversed(processes):
        try:
            process.terminate()
        except psutil.NoSuchProcess:
            continue
    grace = config.shutdown_timeout_seconds * (8 / 11)
    _, alive = psutil.wait_procs(processes, timeout=grace)
    for process in alive:
        process.kill()
    _, alive = psutil.wait_procs(alive, timeout=config.shutdown_timeout_seconds - grace)
    if alive:
        raise RuntimeError("Some stack processes could not be stopped")
    STATE.unlink(missing_ok=True)


def launch_services(
    services: Sequence[tuple[str, int, list[str]]], env: dict[str, str], config: RuntimeConfig = DEFAULT_CONFIG,
    *, quiet: bool = False, cwd: Path = ROOT,
) -> list[tuple[str, int, subprocess.Popen[bytes]]]:
    import psutil

    options: dict[str, Any] = (
        {"creationflags": subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP}
        if os.name == "nt" else {"start_new_session": True}
    )
    pids = []
    children = []
    config.state_dir.mkdir(parents=True, exist_ok=True)
    STATE.parent.mkdir(parents=True, exist_ok=True)
    for name, port, command in services:
        if name != "mitmdump":
            command = command + ["--port", str(port)]
        output = nullcontext(subprocess.DEVNULL) if quiet else (config.state_dir / f"{name}.log").open("wb")
        with output as log:
            process = subprocess.Popen(  # noqa: S603
                command, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                env=env, cwd=cwd, **options,
            )
        pids.append({"pid": process.pid, "created": psutil.Process(process.pid).create_time()})
        children.append((name, port, process))
        temporary = STATE.with_suffix(".tmp")
        temporary.write_text(json.dumps({"processes": pids, "config": config.fingerprint()}), encoding="utf-8")
        temporary.replace(STATE)
    return children


def _pending_services(
    children: Sequence[tuple[str, int, subprocess.Popen[bytes]]], config: RuntimeConfig, deadline: float,
) -> list[str]:
    pending = []
    for name, port, process in children:
        if process.poll() is not None:
            raise RuntimeError(f"{name} exited. See {config.state_dir / (name + '.log')}")
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not ready(port, config, timeout=min(1.0, remaining)):
            pending.append(name)
    return pending


def wait_until_ready(
    children: Sequence[tuple[str, int, subprocess.Popen[bytes]]], config: RuntimeConfig = DEFAULT_CONFIG,
) -> None:
    pending = [name for name, _, _ in children]
    deadline = time.monotonic() + config.startup_timeout_seconds
    while pending and time.monotonic() < deadline:
        pending = _pending_services(children, config, deadline)
        if pending:
            time.sleep(max(0.0, min(0.5, deadline - time.monotonic())))
    if pending:
        raise RuntimeError(f"Startup timed out. Check {', '.join(pending)} logs")


def service_environment(config: RuntimeConfig = DEFAULT_CONFIG) -> dict[str, str]:
    env = {
        key: value for key, value in os.environ.items()
        if not key.upper().endswith("_PROXY")
        and key.upper() not in {"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS"}
    }
    env.update(
        HEADROOM_OFFLINE="1", HEADROOM_TELEMETRY="off", HF_HUB_OFFLINE="1",
        TRANSFORMERS_OFFLINE="1", HF_HOME=str(ROOT / "model-cache"),
        HF_HUB_DISABLE_TELEMETRY="1", PYTHONUTF8="1", OMP_NUM_THREADS="2",
        HEADROOM_DISABLE_KOMPRESS="1", HEADROOM_KOMPRESS_WARMUP="0",
    )
    env[SNAPSHOT_ENV] = config.snapshot()
    return env


def _headroom_commands(config: RuntimeConfig) -> list[tuple[str, int, list[str]]]:
    headroom = executable(".headroom-venv", "headroom")
    common = [headroom, "proxy", "--host", LOOPBACK, "--no-telemetry",
              "--stateless", "--no-cache", "--no-tray", "--no-subscription-tracking"]
    return [
        ("anthropic", config.anthropic_port, common + ["--anthropic-api-url", "https://api.anthropic.com"]),
        ("openai", config.openai_port, common + ["--openai-api-url", "https://api.openai.com"]),
        ("google", config.google_port, common + ["--gemini-api-url", "https://generativelanguage.googleapis.com",
                                   "--cloudcode-api-url", "https://cloudcode-pa.googleapis.com"]),
    ]


def service_commands(config: RuntimeConfig = DEFAULT_CONFIG) -> list[tuple[str, int, list[str]]]:
    from dlp_headroom_addon import ENDPOINTS

    services = _headroom_commands(config) if config.mode.uses_headroom else []
    hosts = "(?i)^(?:" + "|".join(map(re.escape, ENDPOINTS)) + r")\.?:443$"
    services.append(("mitmdump", config.proxy_port, [
        executable(".venv", "mitmdump"), "-s", str(ROOT / "dlp_headroom_addon.py"),
        "--listen-host", LOOPBACK, "--set", f"confdir={config.ca_dir}", "--allow-hosts", hosts,
        "--set", "connection_strategy=lazy", "--set", "ssl_insecure=false", "--set", "flow_detail=0",
        "--set", "termlog_verbosity=warn", "-p", str(config.proxy_port),
    ]))
    return services


def start(config: RuntimeConfig = DEFAULT_CONFIG) -> None:
    if config.mode.dlp_enabled:
        load_policy()
    import certifi

    if _owned_processes(_read_state()[0]):
        raise RuntimeError("Stack processes are already running. Stop the stack before starting it again.")
    for port in config.ports:
        if listening(port):
            raise RuntimeError(f"Stack port {port} is already in use. Select another port or free the listener.")
    STATE.unlink(missing_ok=True)
    try:
        wait_until_ready(launch_services(service_commands(config), service_environment(config), config), config)
        ca = (config.ca_dir / "mitmproxy-ca-cert.pem").read_bytes()
        config.ca_bundle.write_bytes(Path(certifi.where()).read_bytes() + b"\n" + ca)
        print(f"Listening on {LOOPBACK} ports", *config.ports)
        print(config.mode.summary)
    except BaseException:
        stop(config)
        raise


def _matching_processes(config: RuntimeConfig) -> int:
    records, active_fingerprint = _read_state()
    count = len(_owned_processes(records))
    accepted = active_fingerprint == config.fingerprint() or (active_fingerprint is None and config == DEFAULT_CONFIG)
    if count and not accepted:
        raise RuntimeError("Stack configuration changed. Stop the running stack and start it with the new configuration.")
    return count


def is_ready(config: RuntimeConfig) -> bool:
    return (
        _matching_processes(config) == len(config.ports)
        and config.ca_bundle.is_file()
        and all(ready(port, config) for port in config.ports)
    )


def ensure(config: RuntimeConfig = DEFAULT_CONFIG) -> None:
    if not is_ready(config):
        start(config)
    elif config.mode.dlp_enabled:
        load_policy()


def headroom_live_stats(port):
    try:
        with build_opener(ProxyHandler({})).open(f"http://127.0.0.1:{port}/stats", timeout=1.5) as response:
            payload = json.loads(response.read().decode("utf-8", errors="replace"))
    except (OSError, ValueError):
        return None
    summary = payload.get("summary", {})
    compression = summary.get("compression", {})
    tokens = payload.get("tokens", {})
    before = compression.get("total_tokens_before") or tokens.get("total_before_compression") or 0
    saved = compression.get("total_tokens_saved_all_layers") or compression.get("total_tokens_removed") or 0
    pct = (saved * 100.0 / before) if before else compression.get("avg_compression_pct", 0.0)
    return {
        "source": "live",
        "requests": summary.get("api_requests", 0),
        "compressed": compression.get("requests_compressed", 0),
        "tokens_before": before,
        "tokens_saved": saved,
        "compression_pct": pct,
        "saved_usd": summary.get("cost", {}).get("total_saved_usd", 0.0),
    }


def headroom_log_stats(name: str, config: RuntimeConfig = DEFAULT_CONFIG) -> dict[str, Any] | None:
    log = config.state_dir / f"{name}.log"
    if not log.is_file():
        return None
    requests = compressed = before = saved = 0
    for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
        match = PERF_RE.search(line)
        if not match:
            continue
        requests += 1
        req_before, req_saved = int(match[1]), int(match[2])
        before += req_before
        saved += req_saved
        compressed += int(req_saved > 0)
    return {
        "source": "logs",
        "requests": requests,
        "compressed": compressed,
        "tokens_before": before,
        "tokens_saved": saved,
        "compression_pct": (saved * 100.0 / before) if before else 0.0,
        "saved_usd": 0.0,
    }


def render_table(headers, rows, align_right=()):
    widths = [max(len(header), *(len(row[i]) for row in rows)) for i, header in enumerate(headers)]

    def fmt(row):
        return "  ".join(
            cell.rjust(width) if i in align_right else cell.ljust(width)
            for i, (cell, width) in enumerate(zip(row, widths, strict=True))
        ).rstrip()

    rule = "  ".join("-" * width for width in widths)
    return [fmt(headers), rule, *(fmt(row) for row in rows)], rule


def format_headroom_stats(entries):
    headers = ("Service", "Port", "Source", "Reqs", "Comp", "Tokens In", "Saved", "Ratio", "Saved $")
    rows = []
    total_req = total_comp = total_before = total_saved = 0
    total_usd = 0.0
    for name, port, item in entries:
        if item is None:
            rows.append((name, str(port), "offline", "-", "-", "-", "-", "-", "-"))
            continue
        usd = float(item.get("saved_usd", 0.0))
        total_req += item["requests"]
        total_comp += item["compressed"]
        total_before += item["tokens_before"]
        total_saved += item["tokens_saved"]
        total_usd += usd
        rows.append((
            name, str(port), item["source"], str(item["requests"]), str(item["compressed"]),
            str(item["tokens_before"]), str(item["tokens_saved"]),
            f"{item['compression_pct']:.2f}%", f"${usd:.4f}",
        ))
    total_pct = (total_saved * 100.0 / total_before) if total_before else 0.0
    rows.append((
        "total", "", "", str(total_req), str(total_comp),
        str(total_before), str(total_saved), f"{total_pct:.2f}%", f"${total_usd:.4f}",
    ))
    table, rule = render_table(headers, rows, align_right={1, 3, 4, 5, 6, 7, 8})
    table.insert(-1, rule)
    return ["Headroom", *table]


MAX_DISPLAY_TOKENS = 2


def _format_event_tokens(tokens: list[str], total: int) -> str:
    shown = tokens[:MAX_DISPLAY_TOKENS]
    remaining = max(total - len(shown), 0)
    text = ", ".join(shown) if shown else "-"
    return f"{text} (+{remaining} more)" if remaining else text


def format_recent_redactions(events: list[dict[str, Any]], *, limit: int = 8) -> list[str]:
    if not events or limit <= 0:
        return []
    rows = []
    for event in events[-limit:]:
        by_kind = event.get("by_kind", {})
        counts = ", ".join(f"{kind}={count}" for kind, count in sorted(by_kind.items())) or "-"
        tokens = event.get("tokens", [])
        total = int(event.get("total", len(tokens)))
        rows.append((
            str(event.get("ts", "-")),
            str(event.get("endpoint") or "-"),
            counts,
            _format_event_tokens(tokens, total),
        ))
    table, _ = render_table(("Time", "Endpoint", "Categories", "Redacted Tokens"), rows)
    return ["", "Recent Redactions", *table]


def format_dlp_stats(path: Path = DEFAULT_CONFIG.stats_file, *, recent_limit: int = 8) -> list[str]:
    if not path.is_file():
        return ["DLP", "No stats file (logs/dlp-stats.json)"]
    data = json.loads(path.read_text(encoding="utf-8"))
    headers = ("Reqs", "Masked", "415", "422", "Secrets", "Redactions")
    row = (
        str(data.get("requests", 0)),
        str(data.get("requests_with_redactions", 0)),
        str(data.get("rejected", 0)),
        str(data.get("blocked", 0)),
        str(data.get("secrets_total", 0)),
        str(data.get("redactions_total", 0)),
    )
    table, _ = render_table(headers, [row], align_right={0, 1, 2, 3, 4, 5})
    by_kind = data.get("by_kind", {})
    categories = ", ".join(f"{kind}={count}" for kind, count in sorted(by_kind.items())) or "none"
    recent = format_recent_redactions(data.get("recent", []), limit=recent_limit)
    return ["DLP", *table, f"Categories: {categories}", *recent]


def format_stats_snapshot(*, recent_limit: int = 8, config: RuntimeConfig = DEFAULT_CONFIG) -> str:
    lines = [config.mode.summary]
    if config.mode.uses_headroom:
        entries = [
            (name, port, headroom_live_stats(port) or headroom_log_stats(name, config))
            for name, port in config.headroom.items()
        ]
        lines.extend(["", *format_headroom_stats(entries)])
    if config.mode.dlp_enabled:
        lines.extend(["", *format_dlp_stats(config.stats_file, recent_limit=recent_limit)])
    return "\n".join(lines)


def stats(watch: float | None = None, *, recent: int = 8, config: RuntimeConfig = DEFAULT_CONFIG) -> None:
    if recent < 0:
        raise RuntimeError("--recent must be 0 or greater")
    if watch is None:
        print(format_stats_snapshot(recent_limit=recent, config=config))
        return
    if watch <= 0:
        raise RuntimeError("--watch interval must be greater than 0")
    clear = "\x1b[2J\x1b[H" if sys.stdout.isatty() else ""
    try:
        while True:
            header = f"agent-dlp-proxy stats ({time.strftime('%H:%M:%S')}, every {watch:g}s — Ctrl+C to stop)"
            print(f"{clear}{header}\n\n{format_stats_snapshot(recent_limit=recent, config=config)}", flush=True)
            time.sleep(watch)
    except KeyboardInterrupt:
        return


def _print_agent_env(config: RuntimeConfig, output_format: str) -> None:
    if output_format == "json":
        print(json.dumps({"proxy": config.proxy_url, "bundle": str(config.ca_bundle)}))
    else:
        sys.stdout.buffer.write(f"{config.proxy_url}\n{config.ca_bundle}\n".encode())


def _legacy_action(args: argparse.Namespace, config: RuntimeConfig) -> None:
    if args.action == "stats":
        stats(watch=args.watch, recent=args.recent, config=config)
        return
    launch_output = args.agent_env or ("text" if args.action == "agent-env" else None)
    if launch_output and not config.mode.dlp_enabled:
        raise ConfigError("Legacy safe-* launchers require DLP. Use agent-dlp run for compression-only mode.")
    with stack_lock():
        if args.action == "agent-env":
            load_policy()
            if not is_ready(config):
                raise RuntimeError("The protected stack is unready. Run agent-dlp start first.")
        elif args.agent_env:
            with redirect_stdout(sys.stderr):
                ensure(config)
        else:
            {"start": start, "stop": stop, "ensure": ensure}[args.action](config)
    if launch_output:
        _print_agent_env(config, launch_output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("start", "stop", "ensure", "stats", "agent-env"))
    parser.add_argument("--agent-env", nargs="?", const="text", choices=("text", "json"), help=argparse.SUPPRESS)
    parser.add_argument(
        "--watch", nargs="?", const=2.0, type=float, metavar="SECONDS",
        help="Refresh stats continuously (stats action only; default: 2s)",
    )
    parser.add_argument(
        "--recent", type=int, default=8, metavar="COUNT",
        help="Number of recent redaction events to show (stats action only; default: 8, 0 to hide)",
    )
    args = parser.parse_args()
    if args.agent_env and args.action not in ("ensure", "agent-env"):
        parser.error("--agent-env requires ensure or agent-env")
    try:
        _legacy_action(args, load_runtime_config())
    except RuntimeError as exc:
        parser.exit(1, f"{exc}\n")
