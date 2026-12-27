"""Fail closed before running any offline client, service or grading workload."""

import os
from pathlib import Path
import socket
import sys


def require(condition: bool, label: str) -> None:
    if not condition:
        raise RuntimeError(label)


def isolated(uid: int = 65534) -> None:
    require(sys.platform == "linux" and os.getuid() == os.getgid() == uid != 0, "user")
    fields = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
    require(int(fields["CapBnd"], 16) == int(fields["CapEff"], 16) == 0, "capabilities")
    require(int(fields["NoNewPrivs"]) == 1 and int(fields["Seccomp"]) == 2, "process controls")
    mounts = {row.split()[1]: row.split() for row in Path("/proc/mounts").read_text().splitlines()}
    require("ro" in mounts["/"][3].split(","), "root filesystem")
    require(mounts["/work"][2] == mounts[str(Path.home())][2] == "tmpfs", "temporary storage")
    require(not Path("/var/run/docker.sock").exists(), "docker socket")
    require({name for _, name in socket.if_nameindex()} == {"lo"}, "network")
    require(len(Path("/proc/net/route").read_text().splitlines()) <= 1, "routes")
    require(int(Path("/sys/fs/cgroup/memory.max").read_text()) <= 3 * 1024**3, "memory")
    require(int(Path("/sys/fs/cgroup/pids.max").read_text()) <= 384, "process limit")
