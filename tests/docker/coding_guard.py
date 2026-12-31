"""Fail closed before running any offline client, service or grading workload."""

import errno
import os
from pathlib import Path
import socket
import sys


def require(condition: bool, label: str) -> None:
    if not condition:
        raise RuntimeError(label)


def isolated(uid: int = 65534, *, network: str = "none") -> None:
    require(sys.platform == "linux" and os.getuid() == os.getgid() == uid != 0, "user")
    fields = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
    require(int(fields["CapBnd"], 16) == int(fields["CapEff"], 16) == 0, "capabilities")
    require(int(fields["NoNewPrivs"]) == 1 and int(fields["Seccomp"]) == 2, "process controls")
    mounts = {row.split()[1]: row.split() for row in Path("/proc/mounts").read_text().splitlines()}
    require("ro" in mounts["/"][3].split(","), "root filesystem")
    require(mounts["/work"][2] == mounts[str(Path.home())][2] == "tmpfs", "temporary storage")
    require(not Path("/var/run/docker.sock").exists(), "docker socket")
    if network == "none":
        require({name for _, name in socket.if_nameindex()} == {"lo"}, "network")
        require(len(Path("/proc/net/route").read_text().splitlines()) <= 1, "routes")
    else:
        _check_network(uid, network, mounts)
    require(int(Path("/sys/fs/cgroup/memory.max").read_text()) <= 3 * 1024**3, "memory")
    require(int(Path("/sys/fs/cgroup/pids.max").read_text()) <= 384, "process limit")


def _check_network(uid: int, network: str, mounts: dict[str, list[str]]) -> None:
    if network == "gateway":
        require(uid == 1000 and not Path("/work/auth.json").exists() and "/run/claude-login.json" not in mounts, "unexpected credential")
        return
    require(uid == 65534 and network in {"client", "claude-rehearse", "claude-live"}, "unexpected networking")
    if network == "claude-rehearse":
        require(not Path("/run/claude-login.json").exists(), "unexpected credential")
    else:
        target = "/work/auth.json" if network == "client" else "/run/claude-login.json"
        require("ro" in mounts[target][3].split(","), "login must be read only")
    routes = Path("/proc/net/route").read_text().splitlines()[1:]
    require(all(row.split()[1] != "00000000" for row in routes), "default route")
    with socket.socket() as test:
        test.settimeout(1)
        require(test.connect_ex(("192.0.2.1", 443)) == errno.ENETUNREACH, "direct egress")


def check_proxy(address: str) -> None:
    with socket.create_connection((address, 8080), timeout=4) as test:
        test.sendall(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
        require(b"403" in test.recv(128), "negative destination probe")
