"""Start and stop loopback services from Windows, Linux, or macOS."""

import argparse
from collections.abc import Sequence
from contextlib import contextmanager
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


ROOT = Path(__file__).resolve().parent
LOGS = ROOT / "logs"
STATE = LOGS / "processes.json"
DLP_STATS = LOGS / "dlp-stats.json"
CA_DIR = Path(os.environ["DLP_CA_DIR"]) if "DLP_CA_DIR" in os.environ else Path.home() / ".mitmproxy"
HEADROOM_SERVICES = (("anthropic", 8781), ("openai", 8782), ("google", 8783))
PORTS = (8781, 8782, 8783, 8080)
PERF_RE = re.compile(r"\bPERF\b.*\btok_before=(\d+)\b.*\btotal_saved=(\d+)\b")


def executable(environment, name):
    folder = "Scripts" if os.name == "nt" else "bin"
    return str(ROOT / environment / folder / (name + (".exe" if os.name == "nt" else "")))


def listening(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.25):
            return True
    except OSError:
        return False


def ready(port):
    if port == 8080:
        log = LOGS / "mitmdump.log"
        return listening(port) and "DLP scanners ready" in log.read_text(
            encoding="utf-8", errors="replace"
        )
    try:
        with build_opener(ProxyHandler({})).open(f"http://127.0.0.1:{port}/health", timeout=1) as response:
            return response.status == 200
    except OSError:
        return False


@contextmanager
def stack_lock():
    LOGS.mkdir(exist_ok=True)
    # The OS releases the lock when the command exits, even after a crash.
    with (LOGS / "stack.lock").open("a+b") as lock_file:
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


def recorded_processes():
    import psutil

    try:
        saved = STATE.read_text(encoding="utf-8")
        # Older versions could leave an empty file if interrupted during startup.
        items = json.loads(saved) if saved.strip() else []
    except FileNotFoundError:
        return []
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise RuntimeError(f"Invalid stack process state in {STATE}") from exc
    processes = []
    for item in items:
        try:
            process = psutil.Process(item["pid"])
            if abs(process.create_time() - item["created"]) < 0.01:
                processes.append(process)
        except psutil.NoSuchProcess:
            continue
    return processes


def stop():
    import psutil

    processes = []
    for process in recorded_processes():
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
    _, alive = psutil.wait_procs(processes, timeout=8)
    for process in alive:
        process.kill()
    _, alive = psutil.wait_procs(alive, timeout=3)
    if alive:
        raise RuntimeError("Some stack processes could not be stopped")
    STATE.unlink(missing_ok=True)


def launch_services(services, env):
    import psutil

    options: dict[str, Any] = (
        {"creationflags": subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP}
        if os.name == "nt" else {"start_new_session": True}
    )
    pids = []
    children = []
    for name, port, command in services:
        if name != "mitmdump":
            command = command + ["--port", str(port)]
        with (LOGS / f"{name}.log").open("wb") as log:
            process = subprocess.Popen(  # noqa: S603
                command, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                env=env, cwd=ROOT, **options,
            )
        pids.append({"pid": process.pid, "created": psutil.Process(process.pid).create_time()})
        children.append((name, port, process))
        temporary = STATE.with_suffix(".tmp")
        temporary.write_text(json.dumps(pids), encoding="utf-8")
        temporary.replace(STATE)
    return children


def wait_until_ready(children: Sequence[tuple[str, int, subprocess.Popen[bytes]]]) -> None:
    pending = list(children)
    deadline = time.monotonic() + 120
    while pending and time.monotonic() < deadline:
        for name, _port, process in children:
            if process.poll() is not None:
                raise RuntimeError(f"{name} exited. See logs/{name}.log")
        pending = [(name, port, process) for name, port, process in children if not ready(port)]
        if pending:
            time.sleep(0.5)
    if pending:
        raise RuntimeError(f"Startup timed out. Check {', '.join(name for name, _, _ in pending)} logs")


def service_environment() -> dict[str, str]:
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
    return env


def service_commands() -> list[tuple[str, int, list[str]]]:
    from dlp_headroom_addon import ENDPOINTS

    headroom = executable(".headroom-venv", "headroom")
    hosts = "(?i)^(?:" + "|".join(map(re.escape, ENDPOINTS)) + r")\.?:443$"
    common = [headroom, "proxy", "--host", "127.0.0.1", "--no-telemetry",
              "--stateless", "--no-cache", "--no-tray", "--no-subscription-tracking"]
    return [
        ("anthropic", 8781, common + ["--anthropic-api-url", "https://api.anthropic.com"]),
        ("openai", 8782, common + ["--openai-api-url", "https://api.openai.com"]),
        ("google", 8783, common + ["--gemini-api-url", "https://generativelanguage.googleapis.com",
                                   "--cloudcode-api-url", "https://cloudcode-pa.googleapis.com"]),
        ("mitmdump", 8080, [executable(".venv", "mitmdump"), "-s", str(ROOT / "dlp_headroom_addon.py"),
                            "--listen-host", "127.0.0.1", "--set", f"confdir={CA_DIR}",
                            "--allow-hosts", hosts,
                            "--set", "connection_strategy=lazy", "--set", "flow_detail=0",
                            "--set", "termlog_verbosity=warn", "-p", "8080"]),
    ]


def start() -> None:
    load_policy()
    import certifi

    if recorded_processes():
        raise RuntimeError("Stack processes are already running. Run stack.py stop first")
    if any(map(listening, PORTS)):
        raise RuntimeError("At least one stack port is already in use")
    STATE.unlink(missing_ok=True)
    try:
        wait_until_ready(launch_services(service_commands(), service_environment()))
        ca = (CA_DIR / "mitmproxy-ca-cert.pem").read_bytes()
        (ROOT / "ca-bundle.pem").write_bytes(Path(certifi.where()).read_bytes() + b"\n" + ca)
        print("Listening on 127.0.0.1 ports", *PORTS)
    except BaseException:
        stop()
        raise


def ensure() -> None:
    if (ROOT / "ca-bundle.pem").is_file() and all(map(ready, PORTS)):
        load_policy()
        return
    start()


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


def headroom_log_stats(name):
    log = LOGS / f"{name}.log"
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


def format_dlp_stats(path: Path = DLP_STATS, *, recent_limit: int = 8) -> list[str]:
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


def format_stats_snapshot(*, recent_limit: int = 8) -> str:
    entries = [
        (name, port, headroom_live_stats(port) or headroom_log_stats(name))
        for name, port in HEADROOM_SERVICES
    ]
    return "\n".join(format_headroom_stats(entries) + [""] + format_dlp_stats(recent_limit=recent_limit))


def stats(watch: float | None = None, *, recent: int = 8) -> None:
    if recent < 0:
        raise RuntimeError("--recent must be 0 or greater")
    if watch is None:
        print(format_stats_snapshot(recent_limit=recent))
        return
    if watch <= 0:
        raise RuntimeError("--watch interval must be greater than 0")
    clear = "\x1b[2J\x1b[H" if sys.stdout.isatty() else ""
    try:
        while True:
            header = f"agent-dlp-proxy stats ({time.strftime('%H:%M:%S')}, every {watch:g}s — Ctrl+C to stop)"
            print(f"{clear}{header}\n\n{format_stats_snapshot(recent_limit=recent)}", flush=True)
            time.sleep(watch)
    except KeyboardInterrupt:
        return


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("start", "stop", "ensure", "stats"))
    parser.add_argument(
        "--watch", nargs="?", const=2.0, type=float, metavar="SECONDS",
        help="Refresh stats continuously (stats action only; default: 2s)",
    )
    parser.add_argument(
        "--recent", type=int, default=8, metavar="COUNT",
        help="Number of recent redaction events to show (stats action only; default: 8, 0 to hide)",
    )
    args = parser.parse_args()
    try:
        if args.action == "stats":
            stats(watch=args.watch, recent=args.recent)
        else:
            with stack_lock():
                {"start": start, "stop": stop, "ensure": ensure}[args.action]()
    except RuntimeError as exc:
        parser.exit(1, f"{exc}\n")
