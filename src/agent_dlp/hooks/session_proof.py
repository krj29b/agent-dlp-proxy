"""Stdlib-only cryptographic proof connecting runtime hooks to an active proxy session."""

from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
from urllib.parse import unquote, urlsplit


SESSION_USER_PREFIX = "dlp-"
REGISTRY_MARKER = ".agent-dlp-sessions.json"
REGISTRY_KIND = "agent_dlp_session_registry"
SESSION_RECORD_KIND = "agent_dlp_session"
SESSION_SCHEMA_VERSION = 2
SCOPE_ID_RE = re.compile(r"^[a-f0-9]{32}$")
TOKEN_HASH_RE = re.compile(r"^[a-f0-9]{64}$")
MAX_SESSION_RECORD_BYTES = 4096
RESTORED_DIGEST_SIZE = 32
MAX_RESTORED_DIGESTS = 16384
MAX_RESTORED_FILE_BYTES = MAX_RESTORED_DIGESTS * RESTORED_DIGEST_SIZE
_RESTORE_KEY_DOMAIN = b"agent-dlp-restored-v1:"


@dataclass(frozen=True)
class ActiveProxySession:
    """Verified active local proxy session and its off-disk HMAC restoration key."""

    scope_id: str
    restore_key: bytes
    restored_path: Path


def derive_restore_key(token: str) -> bytes:
    """Derive an off-disk 32-byte HMAC key from the session's bearer proxy token."""
    return hashlib.sha256(_RESTORE_KEY_DOMAIN + token.encode("utf-8")).digest()


def restored_digest(restore_key: bytes, value: str) -> bytes:
    """Return a 32-byte domain-keyed HMAC-SHA256 digest for one restored value."""
    return hmac.digest(restore_key, value.encode("utf-8"), "sha256")


def restored_proof_path(state_dir: Path, scope_id: str) -> Path:
    """Return the owner-only sidecar path holding restored-value HMAC digests for ``scope_id``."""
    return state_dir / "sessions" / f"{scope_id}.restored"


def _is_reparse_or_link(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _current_uid() -> int | None:
    geteuid = getattr(os, "geteuid", None)
    if not callable(geteuid):
        return None
    uid = geteuid()
    return uid if isinstance(uid, int) else None


def _valid_open_stat(info: os.stat_result, max_bytes: int) -> bool:
    """Return True if an opened file descriptor belongs to an owner-only regular file."""
    if not stat.S_ISREG(info.st_mode) or info.st_size > max_bytes:
        return False
    uid = _current_uid()
    return uid is None or (info.st_uid == uid and stat.S_IMODE(info.st_mode) == 0o600)


def _read_owned_bytes(path: Path, max_bytes: int) -> bytes | None:
    """Safely read up to ``max_bytes`` from a regular owner-only non-link file."""
    try:
        linfo = path.lstat()
    except OSError:
        return None
    if _is_reparse_or_link(linfo) or not stat.S_ISREG(linfo.st_mode) or linfo.st_size > max_bytes:
        return None
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        if not _valid_open_stat(os.fstat(fd), max_bytes):
            return None
        raw = os.read(fd, max_bytes + 1)
    except OSError:
        return None
    finally:
        os.close(fd)
    return raw if len(raw) <= max_bytes else None


def _read_owned_json(path: Path) -> dict[str, object] | None:
    raw = _read_owned_bytes(path, MAX_SESSION_RECORD_BYTES)
    if raw is None:
        return None
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _valid_sessions_dir(directory: Path) -> bool:
    try:
        info = directory.lstat()
    except OSError:
        return False
    if _is_reparse_or_link(info) or not stat.S_ISDIR(info.st_mode):
        return False
    uid = _current_uid()
    return uid is None or (info.st_uid == uid and stat.S_IMODE(info.st_mode) == 0o700)


def _extract_scope_token(username: str | None, password: str | None) -> tuple[str, str] | None:
    """Extract and validate ``(scope_id, token)`` from parsed proxy credentials."""
    if not username or not password:
        return None
    user = unquote(username)
    token = unquote(password)
    if not user.startswith(SESSION_USER_PREFIX):
        return None
    scope_id = user.removeprefix(SESSION_USER_PREFIX)
    return (scope_id, token) if SCOPE_ID_RE.fullmatch(scope_id) and token else None


def _parse_proxy_credentials(env: Mapping[str, str], expected_port: int) -> tuple[str, str] | None:
    """Extract ``(scope_id, token)`` from loopback proxy env vars matching ``expected_port``."""
    raw_url = env.get("HTTPS_PROXY") or env.get("https_proxy") or env.get("HTTP_PROXY") or env.get("http_proxy")
    if not raw_url:
        return None
    try:
        parsed = urlsplit(raw_url.strip())
        port = parsed.port
    except ValueError:
        return None
    if parsed.scheme.lower() != "http" or parsed.hostname not in ("127.0.0.1", "localhost") or port != expected_port:
        return None
    return _extract_scope_token(parsed.username, parsed.password)


def _stack_dlp_ready(processes_path: Path) -> bool:
    """Return True if the checkout's process registry records a READY DLP-enabled stack."""
    try:
        raw = processes_path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return False
    if not isinstance(data, dict):
        return False
    return data.get("phase") == "READY" and data.get("mode") in ("combined", "dlp-only")


def _valid_registry_id(directory: Path) -> str | None:
    """Read and validate the owner-only session registry marker, returning ``registry_id``."""
    marker = _read_owned_json(directory / REGISTRY_MARKER)
    if marker is None or marker.get("kind") != REGISTRY_KIND or marker.get("schema_version") != SESSION_SCHEMA_VERSION:
        return None
    registry_id = marker.get("registry_id")
    return registry_id if isinstance(registry_id, str) and SCOPE_ID_RE.fullmatch(registry_id) else None


def _valid_session_token_hash(directory: Path, registry_id: str, scope_id: str) -> str | None:
    """Read and validate the owner-only session record, returning its hex ``token_hash``."""
    record = _read_owned_json(directory / f"{scope_id}.json")
    if record is None or record.get("kind") != SESSION_RECORD_KIND or record.get("schema_version") != SESSION_SCHEMA_VERSION:
        return None
    if record.get("registry_id") != registry_id or record.get("scope_id") != scope_id:
        return None
    token_hash = record.get("token_hash")
    return token_hash if isinstance(token_hash, str) and TOKEN_HASH_RE.fullmatch(token_hash) else None


def verify_active_proxy_session(
    *,
    trusted_state_dir: Path,
    trusted_proxy_port: int,
    processes_path: Path,
    env: Mapping[str, str],
) -> ActiveProxySession | None:
    """Verify an active proxy session strictly against trusted config paths, never env paths."""
    creds = _parse_proxy_credentials(env, trusted_proxy_port)
    if creds is None or not _stack_dlp_ready(processes_path):
        return None
    scope_id, token = creds
    directory = trusted_state_dir / "sessions"
    registry_id = _valid_registry_id(directory) if _valid_sessions_dir(directory) else None
    if registry_id is None:
        return None
    expected_hash = _valid_session_token_hash(directory, registry_id, scope_id)
    if expected_hash is None:
        return None
    actual_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    if not hmac.compare_digest(actual_hash, expected_hash):
        return None
    return ActiveProxySession(
        scope_id=scope_id,
        restore_key=derive_restore_key(token),
        restored_path=restored_proof_path(trusted_state_dir, scope_id),
    )


def load_restored_digests(session: ActiveProxySession) -> frozenset[bytes]:
    """Load owner-only 32-byte restored-value HMAC digests recorded for ``session``."""
    raw = _read_owned_bytes(session.restored_path, MAX_RESTORED_FILE_BYTES)
    if not raw or len(raw) % RESTORED_DIGEST_SIZE != 0:
        return frozenset()
    return frozenset(
        raw[offset : offset + RESTORED_DIGEST_SIZE]
        for offset in range(0, len(raw), RESTORED_DIGEST_SIZE)
    )
