"""Checkout-local ownership checks for install.sh and install-wrappers.sh."""

import argparse
import hashlib
import os
import stat
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENVIRONMENTS = ("runtime", "headroom", "quality")
MARKER = ".agent-dlp-owner-v1"
NAMES = ("agent-dlp", "safe-codex", "safe-claude", "safe-opencode", "safe-ai-stats", "safe-ai-stop")


def metadata(path: Path) -> os.stat_result | None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError(f"Link or reparse point at {path}")
    return info


def check_directory(path: Path) -> None:
    if ".." in path.parts:
        raise ValueError("Use a direct directory path without '..'")
    for parent in (*reversed(path.parents), path):
        info = metadata(parent)
        if info and not stat.S_ISDIR(info.st_mode):
            raise ValueError(f"Expected a directory at {parent}")


def _accepted_templates(path: Path, expected: bytes) -> tuple[bytes, ...]:
    """Return current and previous-release exact templates owned by this checkout."""
    if path.suffix != ".cmd":
        return (expected,)
    legacy = expected.replace(b'" -P -m agent_dlp', b'" -m agent_dlp', 1)
    return (expected, legacy) if legacy != expected else (expected,)


def _read_regular(path: Path, max_size: int) -> bytes | None:
    info = metadata(path)
    if info is None:
        return None
    if stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= max_size:
        with path.open("rb") as stream:
            return stream.read(max_size + 1)
    raise ValueError(f"Modified or unowned file at {path}")


def matches(path: Path, expected: bytes) -> bool:
    accepted = _accepted_templates(path, expected)
    actual = _read_regular(path, max(len(item) for item in accepted))
    if actual is None:
        return False
    if actual in accepted:
        return True
    raise ValueError(f"Modified or unowned file at {path}")


def receipt(directory: Path) -> bytes:
    """Bind the marker to the original checkout, directory and venv configuration."""
    info = directory.stat()
    config = directory / "pyvenv.cfg"
    cfg = metadata(config)
    if not cfg or not stat.S_ISREG(cfg.st_mode) or cfg.st_size > 65536:
        raise ValueError(f"Incomplete environment at {directory}")
    identity = f"v1:{directory}:{info.st_dev}:{info.st_ino}".encode()
    return hashlib.sha256(identity + b"\0" + config.read_bytes()).hexdigest().encode("ascii")


def record(name: str) -> None:
    directory = ROOT / ".venvs" / name
    check_directory(directory)
    data = receipt(directory)
    with (directory / MARKER).open("xb") as stream:
        stream.write(data)


def review_environments() -> None:
    for name in ENVIRONMENTS:
        directory = ROOT / ".venvs" / name
        check_directory(directory)
        if not directory.exists():
            continue
        if not matches(directory / MARKER, receipt(directory)):
            raise ValueError(f"No installer ownership record for {directory}")
        print(f"Installer-created environment (review contents manually): {directory}")


def wrappers(folder: Path) -> dict[Path, bytes]:
    # Bash supplies its exact %q escaping, including legacy launchers with spaces.
    templates = sys.stdin.buffer.read().split(b"\0")
    names: list[str] = list(NAMES)
    if os.name == "nt":
        names.extend(f"{name}.cmd" for name in NAMES)
    if len(templates) != len(names) + 1 or templates.pop() or not all(templates):
        raise ValueError(f"Incomplete launcher templates (expected {len(NAMES)} per shell)")
    return {folder / name: data for name, data in zip(names, templates, strict=True)}


def install(folder: Path, files: dict[Path, bytes]) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    for path, data in files.items():
        if matches(path, data):
            if path.read_bytes() != data:
                path.write_bytes(data)
        else:
            with path.open("xb") as stream:
                stream.write(data)
        if path.suffix != ".cmd":
            path.chmod(path.stat().st_mode | 0o111)


def manage(action: str, folder: Path) -> None:
    check_directory(folder)
    files = wrappers(folder)
    owned = [path for path, data in files.items() if matches(path, data)]
    if action == "install":
        install(folder, files)
        return
    check_directory(ROOT / "logs")
    if metadata(ROOT / "logs/processes.json"):
        raise ValueError("Stop this checkout with ./agent-dlp.sh stop and verify STOPPED first")
    if not owned:
        print(f"No installed wrappers in {folder}")
    for path in owned:
        if action == "remove":
            check_directory(folder)
            if matches(path, files[path]):
                path.unlink()
                print(f"Removed {path}")
        else:
            print(f"Would remove {path}")
    if action == "preview":
        review_environments()
    print("Keep environments, configuration, policy, routes, state, PATH, CA and trust stores unchanged.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("install", "preview", "remove", "record"))
    parser.add_argument("target")
    args = parser.parse_args()
    try:
        if args.action == "record":
            if args.target not in ENVIRONMENTS:
                parser.error("Unknown environment")
            record(args.target)
        else:
            manage(args.action, Path(args.target).absolute())
    except (OSError, ValueError) as error:
        print(f"Refused: {error}. Inspect manually before retrying.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
