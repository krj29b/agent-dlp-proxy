"""Local session identity registry for isolating DLP restoration vaults.

Issues per-run Basic proxy credentials, stores only SHA-256 token hashes with
owner-only permissions on POSIX, and validates incoming ``Proxy-Authorization``
headers with constant-time digest comparison.
"""

import base64
import binascii
from contextlib import suppress
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
from tempfile import NamedTemporaryFile


SESSION_USER_PREFIX = "dlp-"
SESSION_DIR_NAME = "sessions"
SCOPE_ID_RE = re.compile(r"^[0-9a-f]{32}$")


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


def create_session(state_dir: Path) -> SessionCredentials:
    """Create and persist a hashed local session record, returning bearer credentials."""
    directory = sessions_dir(state_dir)
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    _chmod_owner(directory, 0o700)
    scope_id = secrets.token_hex(16)
    token = secrets.token_urlsafe(24)
    token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
    payload = json.dumps({"scope_id": scope_id, "token_hash": token_hash, "pid": os.getpid()}, sort_keys=True)
    target = directory / f"{scope_id}.json"
    temporary: Path | None = None
    try:
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=directory, prefix=f".{scope_id}.", suffix=".tmp", delete=False,
        ) as file:
            temporary = Path(file.name)
            _chmod_owner(temporary, 0o600)
            file.write(payload)
        temporary.replace(target)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return SessionCredentials(scope_id=scope_id, token=token)


def delete_session(state_dir: Path, scope_id: str) -> None:
    """Delete a local session record if present."""
    path = _session_path(state_dir, scope_id)
    if path is not None:
        path.unlink(missing_ok=True)


def clear_sessions(state_dir: Path) -> None:
    """Remove all local session records for a stopped or starting stack."""
    directory = sessions_dir(state_dir)
    if not directory.is_dir():
        return
    for entry in directory.glob("*.json"):
        entry.unlink(missing_ok=True)
    with suppress(OSError):
        directory.rmdir()


def session_exists(state_dir: Path, scope_id: str) -> bool:
    """Return whether a valid, non-symlink session record exists for scope_id."""
    path = _session_path(state_dir, scope_id)
    return path is not None and not path.is_symlink() and path.is_file()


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


def verify_proxy_authorization(state_dir: Path, header: str | None) -> str | None:
    """Validate Proxy-Authorization Basic credentials against the local session registry."""
    parsed = _parse_basic_auth(header)
    if parsed is None:
        return None
    scope_id, token = parsed
    path = _session_path(state_dir, scope_id)
    if path is None or path.is_symlink() or not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or data.get("scope_id") != scope_id:
        return None
    stored_hash = data.get("token_hash")
    if not isinstance(stored_hash, str):
        return None
    actual_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    return scope_id if hmac.compare_digest(actual_hash, stored_hash) else None
