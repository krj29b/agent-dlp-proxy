"""Run the proxy stack and loopback mock provider inside the E2E container."""

from contextlib import suppress
import json
import os
from pathlib import Path
import signal
import socket
from threading import Event, Thread
import time
from typing import Any

import certifi

from agent_dlp.config import LOOPBACK, Mode
from tests.test_integration import CANARY, RunningStack, running_stack


PROXY_BRIDGE_PORT = 18080
CONTROL_PORT = 18081


def _bind_host() -> str:
    return os.environ.get("E2E_BIND_HOST", "").strip() or socket.gethostbyname(socket.gethostname())


def _relay_stream(source: socket.socket, destination: socket.socket) -> None:
    try:
        while chunk := source.recv(65536):
            destination.sendall(chunk)
    except OSError:
        return
    finally:
        with suppress(OSError):
            destination.shutdown(socket.SHUT_WR)


def _handle_bridge_client(client: socket.socket, target_port: int) -> None:
    try:
        upstream = socket.create_connection((LOOPBACK, target_port), timeout=10)
    except OSError:
        client.close()
        return
    try:
        outbound = Thread(target=_relay_stream, args=(client, upstream), daemon=True)
        inbound = Thread(target=_relay_stream, args=(upstream, client), daemon=True)
        outbound.start()
        inbound.start()
        outbound.join()
        inbound.join()
    finally:
        client.close()
        upstream.close()


def _serve_tcp_bridge(host: str, listen_port: int, target_port: int, stop_event: Event) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((host, listen_port))
        server.listen(32)
        server.settimeout(0.5)
        while not stop_event.is_set():
            try:
                client, _ = server.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            Thread(target=_handle_bridge_client, args=(client, target_port), daemon=True).start()


def _publish_public_ca(running: RunningStack, share_dir: Path) -> None:
    share_dir.mkdir(parents=True, exist_ok=True)
    cert_path = running.folder / "ca" / "mitmproxy-ca-cert.pem"
    bundle = Path(certifi.where()).read_bytes() + b"\n" + cert_path.read_bytes()
    (share_dir / "ca-bundle.pem").write_bytes(bundle)
    payload = {
        "proxy_port": PROXY_BRIDGE_PORT,
        "control_port": CONTROL_PORT,
        "mock_port": running.provider.server_port,
        "proxy_auth": running.session.proxy_auth_header() if running.session else "",
    }
    staging = share_dir / "ready.json.tmp"
    staging.write_text(json.dumps(payload), encoding="utf-8")
    staging.replace(share_dir / "ready.json")


def _wait_for_stats(stats_file: Path, timeout: float = 5.0) -> str | None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if stats_file.is_file():
            raw = stats_file.read_text(encoding="utf-8")
            if raw.strip():
                return raw
        time.sleep(0.05)
    return None


def _verify_invariants(running: RunningStack) -> dict[str, Any]:
    errors: list[str] = []
    observed = running.provider.requests()
    if len(observed) < 2:
        errors.append(f"Expected at least 2 upstream requests, observed {len(observed)}")
    if any(CANARY in json.dumps(body) for _, body in observed):
        errors.append("Raw canary leaked to upstream mock provider")
    stats_raw = _wait_for_stats(running.folder / "logs" / "dlp-stats.json")
    redactions = 0
    if stats_raw is None:
        errors.append("dlp-stats.json was not written")
    else:
        if CANARY in stats_raw:
            errors.append("Raw canary leaked into dlp-stats.json")
        stats = json.loads(stats_raw)
        redactions = int(stats.get("redactions", 0))
        if redactions < 1:
            errors.append(f"Expected redactions >= 1 in dlp-stats.json, got {redactions}")
    return {"ok": not errors, "errors": errors, "requests": len(observed), "redactions": redactions}


def _serve_control(host: str, running: RunningStack, stop_event: Event) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((host, CONTROL_PORT))
        server.listen(4)
        server.settimeout(0.5)
        while not stop_event.is_set():
            try:
                client, _ = server.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with client:
                command = client.recv(64).decode("utf-8", errors="replace").strip()
                result = _verify_invariants(running) if command == "VERIFY" else {"ok": False, "errors": ["Unknown command"]}
                client.sendall((json.dumps(result) + "\n").encode("utf-8"))
                if command == "VERIFY":
                    stop_event.set()


def main() -> int:
    mode_name = os.environ.get("E2E_MODE", Mode.COMBINED.value)
    mode = Mode(mode_name)
    share_dir = Path(os.environ.get("E2E_SHARE_DIR", "/shared-ca"))
    bind_host = _bind_host()
    stop_event = Event()
    signal.signal(signal.SIGTERM, lambda _sig, _frame: stop_event.set())
    signal.signal(signal.SIGINT, lambda _sig, _frame: stop_event.set())

    with running_stack(mode=mode, capture_stats=True) as running:
        bridge = Thread(
            target=_serve_tcp_bridge,
            args=(bind_host, PROXY_BRIDGE_PORT, running.port, stop_event),
            daemon=True,
        )
        bridge.start()
        _publish_public_ca(running, share_dir)
        print(f"E2E proxy ready on {bind_host}:{PROXY_BRIDGE_PORT} (mode={mode.value})", flush=True)
        _serve_control(bind_host, running, stop_event)
        bridge.join(timeout=3)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
