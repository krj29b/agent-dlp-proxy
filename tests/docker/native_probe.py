"""Session-free Codex command checks for the isolated Docker target."""

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
from typing import Any

HOME = Path("/home/tester/qualification")
EXTERNAL = {"type": "externalSandbox", "networkAccess": "restricted"}
FIXTURE = """import unittest

class Arithmetic(unittest.TestCase):
    def test_pass(self):
        self.assertEqual(2 + 2, 4)

    def test_fail(self):
        self.assertEqual(2 + 2, 5)
"""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def verify_isolation() -> None:
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
    require(status["Uid"].split() == ["1000"] * 4, "Unexpected user")
    require(all(int(status[k], 16) == 0 for k in ("CapEff", "CapBnd")), "Unexpected capabilities")
    require(int(status["NoNewPrivs"]) == 1 and int(status["Seccomp"]) == 2, "Process restrictions missing")
    require(socket.if_nameindex() == [(1, "lo")], "Unexpected network interface")
    require(len(Path("/proc/net/route").read_text().splitlines()) == 1, "Unexpected network route")
    require(not Path("/var/run/docker.sock").exists(), "Docker socket present")
    mounts = {fields[1]: fields for fields in map(str.split, Path("/proc/mounts").read_text().splitlines())}
    require("ro" in mounts["/"][3].split(","), "Writable root")
    require(mounts[str(HOME)][2] == mounts[tempfile.gettempdir()][2] == "tmpfs", "Private storage missing")


def rpc(proc: subprocess.Popen[str], number: int, method: str, **params: Any) -> dict[str, Any]:
    if proc.stdin is None or proc.stdout is None:
        raise RuntimeError("Missing app-server pipes")
    print(json.dumps({"id": number, "method": method, "params": params}), file=proc.stdin, flush=True)
    for line in proc.stdout:
        event = json.loads(line)
        if event.get("id") == number:
            require(isinstance(event.get("result"), dict), "App-server rejected request")
            return event["result"]
    raise RuntimeError("App-server stopped before replying")


def check_commands(proc: subprocess.Popen[str], work: Path) -> None:
    result = rpc(proc, 1, "initialize", clientInfo={"name": "native_probe", "version": "1"})
    require(result["userAgent"].split()[0].endswith("/0.179.0"), "Unexpected Codex version")
    if proc.stdin is None:
        raise RuntimeError("Missing app-server input")
    print('{"method":"initialized"}', file=proc.stdin, flush=True)

    def run(number: int, *args: str, policy: dict[str, str] = EXTERNAL) -> dict[str, Any]:
        return rpc(proc, number, "command/exec", command=args, cwd=str(work), sandboxPolicy=policy, timeoutMs=5000)

    read = ("/usr/bin/cat", "fixture.py")
    control = run(2, *read, policy={"type": "readOnly"})
    if control["exitCode"] == 0:
        require(control["stdout"] == FIXTURE, "Unexpected nested read")
        print("Nested read succeeded")
    else:
        require("namespace" in control["stderr"] and "bwrap" in control["stderr"], "Unexpected nested failure")
        print("Nested read blocked during namespace setup")

    actual = run(3, *read)
    require(actual["exitCode"] == 0 and actual["stdout"] == FIXTURE, "File read failed")
    test = (sys.executable, "-B", "-m", "unittest")
    success = run(4, *test, "fixture.Arithmetic.test_pass")
    require(success["exitCode"] == 0 and "Ran 1 test" in success["stderr"], "Passing test unverified")
    failure = run(5, *test, "fixture.Arithmetic.test_fail")
    require(failure["exitCode"] == 1 and "AssertionError: 4 != 5" in failure["stderr"], "Failure unverified")
    deliberate = run(6, sys.executable, "-c", "print(7070707); raise SystemExit(101)")
    require(deliberate["exitCode"] == 101 and deliberate["stdout"].strip() == "7070707", "Exit 101 unverified")
    print("External sandbox verified file read, test success, assertion failure and deliberate exit 101")


def main() -> None:
    if sys.platform != "linux":
        raise RuntimeError("Linux container required")
    verify_isolation()
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        (work / "fixture.py").write_text(FIXTURE)
        with (HOME / "config.toml").open("x") as config:
            config.write('check_for_update_on_startup=false\n[history]\npersistence="none"\n[analytics]\nenabled=false\n')
        env = {"HOME": str(HOME), "CODEX_HOME": str(HOME), "PATH": "/usr/local/bin:/usr/bin:/bin", "RUST_LOG": "off"}
        with subprocess.Popen(
            ["/usr/local/bin/codex", "app-server", "--stdio"], cwd=work, env=env, text=True,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        ) as proc:
            try:
                check_commands(proc, work)
            finally:
                if proc.stdin:
                    proc.stdin.close()
                proc.wait(timeout=5)


if __name__ == "__main__":
    main()
