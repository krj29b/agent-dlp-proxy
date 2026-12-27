"""Local session identity registry for isolating DLP restoration vaults.

Issues per-run Basic proxy credentials, stores only SHA-256 token hashes with
owner-only permissions on POSIX, and validates incoming ``Proxy-Authorization``
headers with constant-time digest comparison.
"""

import base64
import binascii
from contextlib import suppress
from dataclasses import dataclass
from enum import StrEnum
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import secrets
import stat
from tempfile import NamedTemporaryFile
from typing import Any


SESSION_USER_PREFIX = "dlp-"
SESSION_DIR_NAME = "sessions"
REGISTRY_MARKER = ".agent-dlp-sessions.json"
REGISTRY_KIND = "agent_dlp_session_registry"
SESSION_RECORD_KIND = "agent_dlp_session"
SESSION_SCHEMA_VERSION = 2
MAX_SESSION_RECORD_BYTES = 4096
SCOPE_ID_RE = re.compile(r"^[0-9a-f]{32}$")
TOKEN_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
START_ID_RE = re.compile(r"^[0-9a-f-]{8,64}:[0-9]{1,24}$")
CREATED_TOLERANCE_SECONDS = 5.0
_REGISTRY_KEYS = frozenset({"kind", "schema_version", "registry_id"})
_SESSION_KEYS = frozenset({"kind", "schema_version", "registry_id", "scope_id", "token_hash", "pid", "created"})
_SESSION_OPTIONAL_KEYS = frozenset({"start_id"})


class OwnerStatus(StrEnum):
    """Result of checking a session launcher's PID and creation timestamp."""

    ALIVE = "alive"
    DEAD = "dead"
    UNVERIFIABLE = "unverifiable"


@dataclass(frozen=True)
class SessionRecord:
    """Validated v2 session metadata persisted on disk."""

    scope_id: str
    token_hash: str
    pid: int
    created: float
    registry_id: str
    start_id: str | None = None


@dataclass(frozen=True)
class ClearSessionsResult:
    """Summary of a session cleanup pass without exposing paths or record contents."""

    removed: int
    preserved: int
    trusted: bool


@dataclass(frozen=True)
class SessionCredentials:
    """Bearer credentials binding a local agent run to an isolated DLP vault scope."""

    scope_id: str
    token: str

    def proxy_url(self, host: str, port: int) -> str:
        """Build the authenticated HTTP proxy URL embedding these credentials."""
        return f"http://{SESSION_USER_PREFIX}{self.scope_id}:{self.token}@{host}:{port}"

    def proxy_auth_header(self) -> str:
        """Encode these credentials as an HTTP Basic ``Proxy-Authorization`` header value."""
        raw = f"{SESSION_USER_PREFIX}{self.scope_id}:{self.token}".encode("ascii")
        return "Basic " + base64.b64encode(raw).decode("ascii")


def sessions_dir(state_dir: Path) -> Path:
    """Return the subdirectory under ``state_dir`` holding session hash records."""
    return state_dir / SESSION_DIR_NAME


def _session_path(state_dir: Path, scope_id: str) -> Path | None:
    """Return the JSON record path for a valid hex ``scope_id``, or None if malformed."""
    if not SCOPE_ID_RE.fullmatch(scope_id):
        return None
    return sessions_dir(state_dir) / f"{scope_id}.json"


def _is_reparse_or_link(info: os.stat_result) -> bool:
    """Return True if ``info`` describes a symbolic link or Windows reparse point."""
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & reparse_flag)


def _current_uid() -> int | None:
    """Return the effective UID on POSIX platforms, or None on Windows."""
    geteuid = getattr(os, "geteuid", None)
    if not callable(geteuid):
        return None
    uid = geteuid()
    return uid if isinstance(uid, int) else None


def _is_owned_dir(directory: Path) -> bool:
    """Return True if ``directory`` is an owned, non-link, private session directory."""
    try:
        info = directory.lstat()
    except OSError:
        return False
    if _is_reparse_or_link(info) or not stat.S_ISDIR(info.st_mode):
        return False
    uid = _current_uid()
    if uid is None:
        return True
    return info.st_uid == uid and stat.S_IMODE(info.st_mode) == 0o700


def _read_fd_bounded(fd: int) -> bytes | None:
    """Validate an open POSIX file descriptor and read up to ``MAX_SESSION_RECORD_BYTES``."""
    uid = _current_uid()
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or (uid is not None and info.st_uid != uid):
            return None
        if stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > MAX_SESSION_RECORD_BYTES:
            return None
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            data = handle.read(MAX_SESSION_RECORD_BYTES + 1)
    except OSError:
        return None
    finally:
        if fd >= 0:
            os.close(fd)
    return data if len(data) <= MAX_SESSION_RECORD_BYTES else None


def _read_owned_bytes_posix(path: Path) -> bytes | None:
    """Read a bounded, owned, non-symlink regular file on POSIX via ``O_NOFOLLOW``."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    return _read_fd_bounded(fd)


def _read_owned_bytes_windows(path: Path) -> bytes | None:
    """Read a bounded, non-reparse regular file on Windows."""
    try:
        info = path.lstat()
        if _is_reparse_or_link(info) or not stat.S_ISREG(info.st_mode) or info.st_size > MAX_SESSION_RECORD_BYTES:
            return None
        with path.open("rb") as handle:
            data = handle.read(MAX_SESSION_RECORD_BYTES + 1)
    except OSError:
        return None
    return data if len(data) <= MAX_SESSION_RECORD_BYTES else None


def _read_owned_bytes(path: Path) -> bytes | None:
    """Read a bounded, owned, non-symlink regular file without following links."""
    return _read_owned_bytes_windows(path) if os.name == "nt" else _read_owned_bytes_posix(path)


def _read_owned_json(path: Path) -> dict[str, Any] | None:
    """Decode an owned JSON object file within the session record size limit."""
    raw = _read_owned_bytes(path)
    if raw is None:
        return None
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _chmod_owner(path: Path, mode: int) -> None:
    """Enforce owner-only file type and permission mode on non-Windows platforms."""
    if os.name == "nt":
        return
    expected = stat.S_IFDIR if mode == 0o700 else stat.S_IFREG
    before = path.lstat()
    if before.st_uid != os.geteuid() or stat.S_IFMT(before.st_mode) != expected:
        raise PermissionError("Unsafe session storage owner or file type")
    with suppress(OSError):
        path.chmod(mode)
    after = path.lstat()
    if after.st_uid != os.geteuid() or after.st_mode != expected | mode:
        raise PermissionError("Session storage requires owner-only permissions")


def _ensure_private_dir(directory: Path) -> None:
    """Create ``directory`` if absent and reject symlinks, reparse points, or unsafe owners."""
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = directory.lstat()
    if _is_reparse_or_link(info) or not stat.S_ISDIR(info.st_mode):
        raise PermissionError("Unsafe session storage owner or file type")
    _chmod_owner(directory, 0o700)


def _write_json_private(directory: Path, target: Path, payload: dict[str, Any], prefix: str) -> None:
    """Atomically write a JSON object into ``directory`` with owner-only permissions."""
    encoded = json.dumps(payload, sort_keys=True)
    temporary: Path | None = None
    try:
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=directory, prefix=prefix, suffix=".tmp", delete=False,
        ) as file:
            temporary = Path(file.name)
            _chmod_owner(temporary, 0o600)
            file.write(encoded)
        temporary.replace(target)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _read_registry_marker(directory: Path) -> str | None:
    """Return the verified v2 ``registry_id`` for ``directory``, or None if untrusted."""
    if not _is_owned_dir(directory):
        return None
    marker = directory / REGISTRY_MARKER
    data = _read_owned_json(marker)
    if data is None or set(data) != _REGISTRY_KEYS:
        return None
    registry_id = data.get("registry_id")
    if (
        data.get("kind") != REGISTRY_KIND
        or type(data.get("schema_version")) is not int
        or data.get("schema_version") != SESSION_SCHEMA_VERSION
        or not isinstance(registry_id, str)
        or not SCOPE_ID_RE.fullmatch(registry_id)
    ):
        return None
    return registry_id


def _write_registry_marker(directory: Path, registry_id: str) -> None:
    """Atomically write the v2 registry ownership marker in ``directory``."""
    _write_json_private(
        directory,
        directory / REGISTRY_MARKER,
        {"kind": REGISTRY_KIND, "schema_version": SESSION_SCHEMA_VERSION, "registry_id": registry_id},
        ".registry.",
    )


def _scope_from_filename(directory: Path, path: Path) -> str | None:
    """Return the scope ID if ``path`` sits directly in ``directory`` as ``<scope>.json``."""
    if path.parent != directory or path.suffix != ".json":
        return None
    scope_id = path.stem
    return scope_id if SCOPE_ID_RE.fullmatch(scope_id) else None


def _valid_created(value: object) -> bool:
    """Return True if ``value`` is a finite positive process creation timestamp."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return False
    return math.isfinite(value) and 0 < value < 1e12


def _valid_owner_fields(data: dict[str, Any]) -> bool:
    """Return True if ``data`` contains valid owner PID, timestamp, and token hash fields."""
    token_hash = data.get("token_hash")
    pid = data.get("pid")
    return (
        isinstance(token_hash, str)
        and TOKEN_HASH_RE.fullmatch(token_hash) is not None
        and type(pid) is int
        and pid > 0
        and _valid_created(data.get("created"))
    )


def _valid_start_id(value: object) -> bool:
    return value is None or (isinstance(value, str) and START_ID_RE.fullmatch(value) is not None)


def _valid_session_fields(data: dict[str, Any], scope_id: str, expected_registry_id: str) -> bool:
    """Validate v2 session record schema, identity binding, and field types."""
    keys = set(data)
    return (
        _SESSION_KEYS <= keys <= (_SESSION_KEYS | _SESSION_OPTIONAL_KEYS)
        and data.get("kind") == SESSION_RECORD_KIND
        and type(data.get("schema_version")) is int
        and data.get("schema_version") == SESSION_SCHEMA_VERSION
        and data.get("registry_id") == expected_registry_id
        and data.get("scope_id") == scope_id
        and _valid_owner_fields(data)
        and _valid_start_id(data.get("start_id"))
    )


def linux_monotonic_start(pid: int, *, proc_root: Path = Path("/proc")) -> str | None:
    """Return clock-independent ``boot_id:starttime_ticks`` on Linux, or None when unavailable."""
    try:
        boot_id = (proc_root / "sys" / "kernel" / "random" / "boot_id").read_text(encoding="ascii").strip()
        stat_text = (proc_root / str(pid) / "stat").read_text(encoding="ascii", errors="replace")
    except OSError:
        return None
    rparen = stat_text.rfind(")")
    if rparen < 0:
        return None
    fields = stat_text[rparen + 1 :].split()
    if len(fields) <= 19:
        return None
    candidate = f"{boot_id}:{fields[19]}"
    return candidate if START_ID_RE.fullmatch(candidate) else None


def owner_process_created(pid: int) -> float:
    """Return the process creation timestamp for ``pid`` using lazy ``psutil`` import."""
    import psutil

    return float(psutil.Process(pid).create_time())


def check_owner_liveness(pid: int, created: float, *, start_id: str | None = None) -> OwnerStatus:
    """Classify a session owner as ``ALIVE``, confirmed ``DEAD``, or ``UNVERIFIABLE``."""
    import psutil

    try:
        process = psutil.Process(pid)
        actual = process.create_time()
        status = process.status()
    except psutil.NoSuchProcess:
        return OwnerStatus.DEAD
    except (psutil.AccessDenied, OSError):
        return OwnerStatus.UNVERIFIABLE
    if status == psutil.STATUS_ZOMBIE:
        return OwnerStatus.DEAD
    if start_id is not None and (actual_start := linux_monotonic_start(pid)) is not None:
        return OwnerStatus.ALIVE if actual_start == start_id else OwnerStatus.DEAD
    return OwnerStatus.ALIVE if abs(actual - created) <= CREATED_TOLERANCE_SECONDS else OwnerStatus.DEAD


def _record_from_data(data: dict[str, Any]) -> SessionRecord:
    raw_start = data.get("start_id")
    return SessionRecord(
        scope_id=str(data["scope_id"]),
        token_hash=str(data["token_hash"]),
        pid=int(data["pid"]),
        created=float(data["created"]),
        registry_id=str(data["registry_id"]),
        start_id=str(raw_start) if isinstance(raw_start, str) else None,
    )


def _valid_entry_stat(info: os.stat_result, uid: int | None) -> bool:
    """Validate regular non-link file type, size cap, and POSIX owner-only mode."""
    if _is_reparse_or_link(info) or not stat.S_ISREG(info.st_mode) or info.st_size > MAX_SESSION_RECORD_BYTES:
        return False
    return uid is None or (info.st_uid == uid and stat.S_IMODE(info.st_mode) == 0o600)


def _cached_or_load_record(
    directory: Path,
    entry: os.DirEntry[str],
    registry_id: str,
    uid: int | None,
    cache: dict[str, tuple[int, int, str, SessionRecord]],
) -> SessionRecord | None:
    """Return a cached validated SessionRecord when stat metadata matches, else re-read."""
    if entry.name == REGISTRY_MARKER or not entry.name.endswith(".json"):
        return None
    scope_id = entry.name[:-5]
    if not SCOPE_ID_RE.fullmatch(scope_id):
        return None
    try:
        info = entry.stat(follow_symlinks=False)
    except OSError:
        return None
    if not _valid_entry_stat(info, uid):
        cache.pop(scope_id, None)
        return None
    stamp = (info.st_mtime_ns, info.st_size, registry_id)
    cached = cache.get(scope_id)
    if cached is not None and cached[:3] == stamp:
        return cached[3]
    data = _read_owned_record(directory, Path(entry.path), registry_id)
    if data is None:
        cache.pop(scope_id, None)
        return None
    record = _record_from_data(data)
    cache[scope_id] = (*stamp, record)
    return record


def scan_owned_sessions(
    state_dir: Path,
    cache: dict[str, tuple[int, int, str, SessionRecord]],
) -> list[SessionRecord]:
    """Scan ``state_dir`` once, reusing validated records whose stat metadata is unchanged."""
    directory = sessions_dir(state_dir)
    registry_id = _read_registry_marker(directory)
    if registry_id is None:
        cache.clear()
        return []
    uid = _current_uid()
    records: list[SessionRecord] = []
    seen: set[str] = set()
    try:
        with os.scandir(directory) as entries:
            for entry in entries:
                record = _cached_or_load_record(directory, entry, registry_id, uid, cache)
                if record is not None:
                    records.append(record)
                    seen.add(record.scope_id)
    except OSError:
        return []
    for stale in [scope for scope in cache if scope not in seen]:
        cache.pop(stale, None)
    return records


def _read_owned_record(directory: Path, path: Path, expected_registry_id: str) -> dict[str, Any] | None:
    """Read and validate one owned v2 session record inside ``directory``."""
    scope_id = _scope_from_filename(directory, path)
    if scope_id is None:
        return None
    data = _read_owned_json(path)
    if data is None or not _valid_session_fields(data, scope_id, expected_registry_id):
        return None
    return data


def _count_non_marker_entries(directory: Path) -> int:
    """Count non-marker entries in ``directory`` without modifying or opening them."""
    try:
        return sum(1 for entry in directory.iterdir() if entry.name != REGISTRY_MARKER)
    except OSError:
        return 0


def prepare_session_registry(state_dir: Path) -> tuple[str, bool]:
    """Rotate the session registry for a starting stack, preserving any unowned files."""
    directory = sessions_dir(state_dir)
    _ensure_private_dir(directory)
    old_id = _read_registry_marker(directory)
    if old_id is not None:
        had_unowned = clear_sessions(state_dir, expected_registry_id=old_id, remove_marker=False).preserved > 0
    else:
        had_unowned = _count_non_marker_entries(directory) > 0
    registry_id = secrets.token_hex(16)
    _write_registry_marker(directory, registry_id)
    return registry_id, had_unowned


def create_session(
    state_dir: Path, *, pid: int | None = None, created: float | None = None,
) -> SessionCredentials:
    """Create and persist a hashed local session record, returning bearer credentials."""
    directory = sessions_dir(state_dir)
    _ensure_private_dir(directory)
    registry_id = _read_registry_marker(directory)
    if registry_id is None:
        registry_id = secrets.token_hex(16)
        _write_registry_marker(directory, registry_id)
    owner_pid = os.getpid() if pid is None else pid
    owner_created = owner_process_created(owner_pid) if created is None else float(created)
    scope_id = secrets.token_hex(16)
    token = secrets.token_urlsafe(24)
    token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
    payload: dict[str, Any] = {
        "kind": SESSION_RECORD_KIND,
        "schema_version": SESSION_SCHEMA_VERSION,
        "registry_id": registry_id,
        "scope_id": scope_id,
        "token_hash": token_hash,
        "pid": owner_pid,
        "created": owner_created,
    }
    if (start_id := linux_monotonic_start(owner_pid)) is not None:
        payload["start_id"] = start_id
    _write_json_private(directory, directory / f"{scope_id}.json", payload, f".{scope_id}.")
    return SessionCredentials(scope_id=scope_id, token=token)


def delete_session(state_dir: Path, scope_id: str) -> bool:
    """Delete an owned local session record if valid and present."""
    path = _session_path(state_dir, scope_id)
    if path is None:
        return False
    directory = sessions_dir(state_dir)
    registry_id = _read_registry_marker(directory)
    if registry_id is None or _read_owned_record(directory, path, registry_id) is None:
        return False
    path.unlink(missing_ok=True)
    _unlink_restored_sidecar(directory, path.stem)
    return True


def _unlink_restored_sidecar(directory: Path, scope_id: str) -> None:
    """Delete an owned session's non-link ``.restored`` proof sidecar if present."""
    sidecar = directory / f"{scope_id}.restored"
    try:
        info = sidecar.lstat()
    except OSError:
        return
    if not _is_reparse_or_link(info) and stat.S_ISREG(info.st_mode):
        with suppress(OSError):
            sidecar.unlink(missing_ok=True)


def _unlink_owned_entries(directory: Path, registry_id: str) -> tuple[int, int]:
    """Delete only validated v2 records belonging to ``registry_id``; count preserved entries."""
    removed = 0
    preserved = 0
    try:
        entries = list(directory.iterdir())
    except OSError:
        return 0, 0
    owned_scopes: set[str] = set()
    sidecars: list[Path] = []
    for entry in entries:
        if entry.name == REGISTRY_MARKER:
            continue
        if entry.suffix == ".restored" and SCOPE_ID_RE.fullmatch(entry.stem):
            sidecars.append(entry)
            continue
        if _read_owned_record(directory, entry, registry_id) is not None:
            owned_scopes.add(entry.stem)
            with suppress(OSError):
                entry.unlink(missing_ok=True)
                removed += 1
        else:
            preserved += 1
    for sidecar in sidecars:
        if sidecar.stem in owned_scopes:
            _unlink_restored_sidecar(directory, sidecar.stem)
        else:
            preserved += 1
    return removed, preserved


def clear_sessions(
    state_dir: Path,
    *,
    expected_registry_id: str | None = None,
    remove_marker: bool = True,
) -> ClearSessionsResult:
    """Remove owned session records for the verified registry, preserving unknown files."""
    directory = sessions_dir(state_dir)
    if not (directory.exists() or directory.is_symlink()):
        return ClearSessionsResult(0, 0, True)
    registry_id = _read_registry_marker(directory)
    if registry_id is None or (expected_registry_id is not None and registry_id != expected_registry_id):
        return ClearSessionsResult(0, _count_non_marker_entries(directory), False)
    removed, preserved = _unlink_owned_entries(directory, registry_id)
    if remove_marker:
        with suppress(OSError):
            (directory / REGISTRY_MARKER).unlink(missing_ok=True)
        with suppress(OSError):
            directory.rmdir()
    return ClearSessionsResult(removed, preserved, True)


def session_exists(state_dir: Path, scope_id: str) -> bool:
    """Return whether a valid, owned, non-link v2 session record exists for ``scope_id``."""
    path = _session_path(state_dir, scope_id)
    if path is None:
        return False
    directory = sessions_dir(state_dir)
    registry_id = _read_registry_marker(directory)
    return registry_id is not None and _read_owned_record(directory, path, registry_id) is not None


def _parse_basic_auth(header: str | None) -> tuple[str, str] | None:
    """Decode a ``Basic`` Proxy-Authorization header into ``(scope_id, token)``."""
    if not header:
        return None
    scheme, sep, encoded = header.strip().partition(" ")
    if not sep or scheme.lower() != "basic":
        return None
    try:
        decoded = base64.b64decode(encoded.strip(), validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    user, colon, token = decoded.partition(":")
    if not colon or not token or not user.startswith(SESSION_USER_PREFIX):
        return None
    scope_id = user.removeprefix(SESSION_USER_PREFIX)
    return (scope_id, token) if SCOPE_ID_RE.fullmatch(scope_id) else None


def record_restored_value(
    state_dir: Path,
    scope_id: str,
    restore_key: bytes,
    original: str,
    seen: set[bytes] | None = None,
) -> None:
    """Append a domain-keyed 32-byte HMAC of ``original`` to ``<scope_id>.restored`` (0600, bounded)."""
    from agent_dlp.hooks.session_proof import MAX_RESTORED_DIGESTS, restored_digest, restored_proof_path

    if not SCOPE_ID_RE.fullmatch(scope_id):
        return
    digest = restored_digest(restore_key, original)
    if seen is not None:
        if digest in seen or len(seen) >= MAX_RESTORED_DIGESTS:
            return
        seen.add(digest)
    sidecar = restored_proof_path(state_dir, scope_id)
    if not sidecar.parent.is_dir():
        return
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(sidecar, flags, 0o600)
    except OSError:
        return
    try:
        info = os.fstat(fd)
        if stat.S_ISREG(info.st_mode) and info.st_size + len(digest) <= MAX_RESTORED_DIGESTS * len(digest):
            os.write(fd, digest)
    except OSError:
        pass
    finally:
        os.close(fd)
    with suppress(OSError):
        sidecar.chmod(0o600)


def authenticate_proxy_authorization(state_dir: Path, header: str | None) -> tuple[str, bytes] | None:
    """Validate Proxy-Authorization Basic credentials and return ``(scope_id, restore_key)``."""
    from agent_dlp.hooks.session_proof import derive_restore_key

    parsed = _parse_basic_auth(header)
    if parsed is None:
        return None
    scope_id, token = parsed
    path = _session_path(state_dir, scope_id)
    if path is None:
        return None
    directory = sessions_dir(state_dir)
    registry_id = _read_registry_marker(directory)
    if registry_id is None:
        return None
    data = _read_owned_record(directory, path, registry_id)
    if data is None:
        return None
    actual_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    if not hmac.compare_digest(actual_hash, str(data["token_hash"])):
        return None
    raw_start = data.get("start_id")
    status = check_owner_liveness(
        int(data["pid"]),
        float(data["created"]),
        start_id=raw_start if isinstance(raw_start, str) else None,
    )
    if status == OwnerStatus.ALIVE:
        return scope_id, derive_restore_key(token)
    if status == OwnerStatus.DEAD:
        delete_session(state_dir, scope_id)
    return None


def verify_proxy_authorization(state_dir: Path, header: str | None) -> str | None:
    """Validate Proxy-Authorization Basic credentials and owner liveness against the registry."""
    authed = authenticate_proxy_authorization(state_dir, header)
    return authed[0] if authed is not None else None
