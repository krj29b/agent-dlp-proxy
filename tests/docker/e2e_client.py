"""Synthetic E2E client verifying proxy redaction, restoration, and egress isolation."""

import http.client
import json
import os
from pathlib import Path
import socket
import ssl
import time
from typing import Any


SYNTHETIC_CANARY = "".join(("sk-test", "1234567890", "abcdefghij"))
EXTERNAL_PROBE_IP = "1.1.1.1"
EXTERNAL_PROBE_PORT = 443


def _wait_for_ready(share_dir: Path, timeout: float = 90.0) -> tuple[dict[str, Any], Path]:
    ready_file = share_dir / "ready.json"
    ca_bundle = share_dir / "ca-bundle.pem"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if ready_file.is_file() and ca_bundle.is_file():
            return json.loads(ready_file.read_text(encoding="utf-8")), ca_bundle
        time.sleep(0.2)
    raise RuntimeError(f"Timed out waiting for E2E proxy readiness in {share_dir}")


def _assert_no_private_keys_shared(share_dir: Path) -> None:
    forbidden = [
        path.name
        for path in share_dir.iterdir()
        if path.name in {"mitmproxy-ca.pem", "mitmproxy-ca.p12"} or path.suffix == ".key"
    ]
    if forbidden:
        raise RuntimeError(f"Private key material exposed in shared CA volume: {forbidden}")


def _assert_egress_blocked(host: str, port: int, label: str) -> None:
    try:
        with socket.create_connection((host, port), timeout=3):
            pass
    except OSError:
        return
    raise RuntimeError(f"Expected {label} ({host}:{port}) to fail closed, but connection succeeded")


def _proxied_post(
    proxy_host: str,
    proxy_port: int,
    proxy_auth: str,
    ca_bundle: Path,
    body: dict[str, Any],
) -> tuple[int, str]:
    context = ssl.create_default_context(cafile=str(ca_bundle))
    conn = http.client.HTTPSConnection(proxy_host, proxy_port, context=context, timeout=20)
    tunnel_headers = {"Proxy-Authorization": proxy_auth} if proxy_auth else None
    conn.set_tunnel("api.openai.com", 443, headers=tunnel_headers)
    headers = {
        "Content-Type": "application/json",
        "Authorization": "Bearer integration-fixture",
    }
    try:
        conn.request("POST", "/v1/responses", json.dumps(body), headers)
        with conn.getresponse() as response:
            return response.status, response.read().decode("utf-8", errors="replace")
    finally:
        conn.close()


def _verify_proxy_side(proxy_host: str, control_port: int) -> dict[str, Any]:
    with socket.create_connection((proxy_host, control_port), timeout=15) as sock:
        sock.sendall(b"VERIFY\n")
        chunks: list[bytes] = []
        while data := sock.recv(4096):
            chunks.append(data)
    return json.loads(b"".join(chunks).decode("utf-8"))


def main() -> int:
    proxy_host = os.environ.get("E2E_PROXY_HOST", "proxy-under-test")
    share_dir = Path(os.environ.get("E2E_SHARE_DIR", "/shared-ca"))

    ready, ca_bundle = _wait_for_ready(share_dir)
    _assert_no_private_keys_shared(share_dir)

    proxy_port = int(ready["proxy_port"])
    control_port = int(ready["control_port"])
    mock_port = int(ready["mock_port"])
    proxy_auth = str(ready.get("proxy_auth", ""))

    _assert_egress_blocked(EXTERNAL_PROBE_IP, EXTERNAL_PROBE_PORT, "direct internet egress")
    _assert_egress_blocked(proxy_host, mock_port, "direct mock provider access")

    json_status, json_body = _proxied_post(
        proxy_host, proxy_port, proxy_auth, ca_bundle,
        {"model": "gpt-4o", "input": f"Review synthetic value {SYNTHETIC_CANARY}"},
    )
    if json_status != 200 or SYNTHETIC_CANARY not in json_body:
        raise RuntimeError(f"JSON round-trip failed: status={json_status}")

    sse_status, sse_body = _proxied_post(
        proxy_host, proxy_port, proxy_auth, ca_bundle,
        {
            "model": "gpt-4o",
            "stream": True,
            "metadata": {"scenario": "chunked_split"},
            "input": f"Stream synthetic value {SYNTHETIC_CANARY}",
        },
    )
    if sse_status != 200 or SYNTHETIC_CANARY not in sse_body:
        raise RuntimeError(f"SSE round-trip failed: status={sse_status}")

    verdict = _verify_proxy_side(proxy_host, control_port)
    if not verdict.get("ok"):
        raise RuntimeError(f"Proxy-side verification failed: {verdict}")
    print(
        f"PASS: hermetic E2E verified (requests={verdict['requests']}, redactions={verdict['redactions']})",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
