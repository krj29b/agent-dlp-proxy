"""mitmproxy integration addon orchestrating DLP request/response pipelines.

Keeps ``DLP`` focused on mitmproxy hook dispatch, flow state, and session scope
lifecycle while delegating classification, scanning, codecs, budgeting,
restoration, and telemetry to dedicated sibling modules.
"""

import asyncio
from collections.abc import Callable, Mapping
from contextlib import suppress
from dataclasses import dataclass
import math
import os
from pathlib import Path
import time
from typing import Any, Literal
from urllib.parse import urlsplit

from mitmproxy import connection, ctx, exceptions, http
from mitmproxy.proxy.server_hooks import ServerConnectionHookData

from agent_dlp.config import DEFAULT_CONFIG, LOOPBACK, Mode, RoutePolicy, RuntimeConfig, VaultScope, child_runtime_config
from agent_dlp.dlp.engine import DEFAULT_SCOPE, RequestScanTelemetry, Scanner, mapping_bytes
from agent_dlp.dlp.policy import POLICY_FINGERPRINT_ENV, PolicyError, load_policy
from agent_dlp.dlp.sse import MAX_BODY, OutputLimit, StreamProtocol
from agent_dlp.proxy.events import FlowEvent, RequestOutcome, is_restorable_mime
from agent_dlp.proxy.request_handler import (
    classify_protection_failure,
    classify_request_for_port,
    prepare_compression_only,
    rejection_reason,
    scan_request,
    unmapped_outcome,
)
from agent_dlp.proxy.resource_budget import (
    MAX_ACTIVE_SCANS,
    MAX_INFLIGHT_MAPPING_BYTES,
    MAX_PENDING_SCAN_BYTES,
    MAX_QUEUED_SCANS,
    MAX_RESTORATION_SNAPSHOT_BYTES,
    CapacityExceeded,
    ResourceBudget,
    ScanAdmission,
    format_resource_metrics,
)
from agent_dlp.proxy.response_handler import (
    attach_sse_stream,
    finish_stream,
    restore_flow_response,
    terminal_at_disconnect,
)
from agent_dlp.proxy.routes import DEFAULT_ROUTES, RouteMatchError, RoutePathTooLongError, RouteRegistry, RouteSpec
from agent_dlp.proxy import session as session_registry
from agent_dlp.proxy.session import OwnerStatus, SessionRecord, delete_session, session_exists
from agent_dlp.proxy.telemetry import (
    STATS_FILE,
    DLPStats,
    Restoration,
    TransportOutcome,
    build_flow_meta,
    build_terminal_event,
)
from agent_dlp.proxy.transport import (
    write_restoration_error,
    client_http_version,
    content_type,
    declared_content_length,
    endpoint_label,
    message_encoding,
    prepare_forwarding,
    prepare_origin,
    response_framing,
    stream_protocol,
)


FLOW_EVENT_META = "agent_dlp_flow_event"
COMPRESSION_FLOW = "agent_dlp_compression_only"
PROTECTED_FLOW = "agent_dlp_protected"
STREAM_PROTOCOL = "dlp_stream_protocol"
CODEX_SSE_REQUEST = "dlp_codex_sse_request"
SNAPSHOT_LIMIT_FLOW = "agent_dlp_snapshot_limit"
SCOPE_SWEEP_SECONDS = 0.5
OWNER_CHECK_INTERVAL_SECONDS = 1.0
MAX_OWNER_CHECKS_PER_SWEEP = 32
UNVERIFIED_RETRY_LIMIT = 3
UNVERIFIED_RETIRE_SECONDS = 15.0


@dataclass(frozen=True)
class DiscardedFlow:
    """Per-flow state released by ``DLP._discard_protection``."""

    owned: bool
    scope: str | None
    meta: Mapping[str, Any] | None


def _client_conn_id(flow: http.HTTPFlow) -> str | None:
    client_conn = getattr(flow, "client_conn", None)
    conn_id = getattr(client_conn, "id", None)
    return conn_id if isinstance(conn_id, str) and conn_id else None


def _response_status(response: http.Response | None) -> int:
    return int(getattr(response, "status_code", 0)) if response is not None else 0


def _response_mime(flow: http.HTTPFlow) -> str:
    """Codex can omit Content-Type on successful subscription streams."""
    response = flow.response
    if response is None:
        return ""
    if "content-type" in response.headers:
        return content_type(response)
    if _response_status(response) == 200 and flow.metadata.get(CODEX_SSE_REQUEST):
        return "text/event-stream"
    return ""


def _codex_stream(flow: http.HTTPFlow, stream_requested: bool) -> bool:
    request = flow.request
    return (
        stream_requested
        and flow.metadata.get(STREAM_PROTOCOL) == StreamProtocol.RESPONSES
        and request.host == "chatgpt.com"
        and request.path.partition("?")[0] == "/backend-api/codex/responses"
    )


def _disable_script_reload() -> None:
    """Stop mitmproxy from hot-reloading addon.py against stale sys.modules."""
    addons = getattr(getattr(ctx, "master", None), "addons", None)
    if addons is None:
        return
    loader = addons.get("scriptloader")
    for script in getattr(loader, "addons", ()):
        task = getattr(script, "reloadtask", None)
        if task is not None and not task.done():
            task.cancel()


class DLP:
    """mitmproxy addon enforcing request DLP sanitization and response restoration."""

    def __init__(
        self,
        stats_file: Path | None = None,
        routes: RouteRegistry | None = None,
        *,
        event_log_file: Path | None = None,
        max_active_scans: int = MAX_ACTIVE_SCANS,
        max_queued_scans: int = MAX_QUEUED_SCANS,
        max_pending_scan_bytes: int = MAX_PENDING_SCAN_BYTES,
        max_inflight_mapping_bytes: int = MAX_INFLIGHT_MAPPING_BYTES,
        max_restoration_snapshot_bytes: int = MAX_RESTORATION_SNAPSHOT_BYTES,
    ) -> None:
        self.scanner: Scanner | None = None
        self.mappings: dict[str, dict[str, str]] = {}
        self._sweep_timer: asyncio.TimerHandle | None = None
        self._conn_scopes: dict[str, str] = {}
        self._flow_scopes: dict[str, str | None] = {}
        self._scope_restore_keys: dict[str, bytes] = {}
        self._scope_restored_digests: dict[str, set[bytes]] = {}
        self._owner_checked_at: dict[str, float] = {}
        self._unverified_scopes: dict[str, tuple[float, int]] = {}
        self._record_cache: dict[str, tuple[int, int, str, SessionRecord]] = {}
        self._sweep_cursor = 0
        self._clock: Callable[[], float] = time.monotonic
        self._flow_mapping_bytes: dict[str, int] = {}
        self._stream_snapshot_bytes: dict[str, int] = {}
        self._admission = ScanAdmission(
            max_active=max_active_scans,
            max_queued=max_queued_scans,
            max_pending_bytes=max_pending_scan_bytes,
        )
        self._inflight_budget = ResourceBudget(max_inflight_mapping_bytes)
        self._snapshot_budget = ResourceBudget(max_restoration_snapshot_bytes)
        self.config: RuntimeConfig = DEFAULT_CONFIG
        self._injected_routes: RouteRegistry | None = routes
        self.routes: RouteRegistry = routes if routes is not None else DEFAULT_ROUTES
        self.forward: Callable[[http.Request, int, bytes, RouteSpec | None], None] = prepare_forwarding
        self.stats_file: Path | None = stats_file
        self.event_log_file: Path | None = event_log_file
        self.stats: DLPStats = DLPStats(
            stats_file if stats_file is not None else STATS_FILE,
            event_log=event_log_file,
        )
        self.stats._resources_provider = self.resource_metrics

    def resource_metrics(self) -> dict[str, int]:
        """Return current, peak, limit, and rejection counters for all DLP budgets."""
        return format_resource_metrics(self._admission, self._inflight_budget, self._snapshot_budget)

    # mitmproxy dispatches these hooks by name.
    def configure(self, updated: set[str]) -> None:
        """Reject ``stream_large_bodies`` because DLP requires buffered request bodies."""
        if "stream_large_bodies" in updated and ctx.options.stream_large_bodies:
            raise exceptions.OptionsError("DLP requires buffered request bodies")

    def running(self) -> None:
        """Initialize configuration, policy, scanner, and stats when mitmproxy starts."""
        self._cancel_sweep()
        self.scanner = None
        self._conn_scopes.clear()
        self._flow_scopes.clear()
        self._scope_restore_keys.clear()
        self._scope_restored_digests.clear()
        self._owner_checked_at.clear()
        self._unverified_scopes.clear()
        self._record_cache.clear()
        self._sweep_cursor = 0
        self._flow_mapping_bytes.clear()
        self._stream_snapshot_bytes.clear()
        self._admission.reset()
        self._inflight_budget.reset()
        self._snapshot_budget.reset()
        config = child_runtime_config()
        self.routes = self._injected_routes if self._injected_routes is not None else config.routes
        self.forward = prepare_origin if config.mode == Mode.DLP_ONLY else prepare_forwarding
        if config.mode.dlp_enabled:
            policy = load_policy(config.policy_path)
            expected = os.environ.get(POLICY_FINGERPRINT_ENV)
            if expected and policy.fingerprint() != expected:
                raise PolicyError("Policy changed during stack startup; restart the stack.")
            self.stats = DLPStats(
                self.stats_file if self.stats_file is not None else config.stats_file,
                event_log=self._resolve_event_log_path(config),
            )
            scanner = Scanner(policy)
            scanner.evaluate_text("Przykładowe zdanie. Sample sentence.")
            scanner.clear_vault()
            scanner.reset_metrics()
            self.stats.reset(policy=policy, scanner=scanner, resources=self.resource_metrics)
            self.scanner = scanner
        self.config = config
        if config.mode.dlp_enabled and config.vault_scope == VaultScope.SESSION:
            with suppress(RuntimeError):
                self._schedule_sweep()
        _disable_script_reload()
        print(config.mode.proxy_ready_message, flush=True)

    def _resolve_event_log_path(self, config: RuntimeConfig) -> Path | None:
        if self.event_log_file is not None:
            return self.event_log_file
        return config.event_log_file if config.event_log else None

    def _reject_oversize_headers(self, flow: http.HTTPFlow, spec: RouteSpec | None, declared: int) -> None:
        prefix = b"DLP" if self.config.mode.dlp_enabled else b"Proxy"
        flow.response = http.Response.make(413, prefix + b" request body exceeds the size limit")
        if self.config.mode.dlp_enabled:
            event = FlowEvent(
                outcome=RequestOutcome.FAILED.value,
                endpoint=endpoint_label(flow.request, spec, self.routes),
                status=413,
                reason="request_too_large",
                request_bytes=declared,
            )
            self.stats.record_outcome_deferred(
                RequestOutcome.FAILED, reason="request_too_large", status=413, event=event,
            )

    def requestheaders(self, flow: http.HTTPFlow) -> None:
        """Early-reject strict unmapped hosts and oversized declared Content-Length bodies."""
        request = flow.request
        try:
            spec = self.routes.match(request.host, request.path)
        except RouteMatchError:
            return  # The request hook rejects requests that cannot be routed safely.
        if spec is None:
            if unmapped_outcome(request.host, self.config, self.routes) == RequestOutcome.UNMAPPED_BLOCKED:
                self._handle_unmapped(flow, RequestOutcome.UNMAPPED_BLOCKED)
            return
        declared = declared_content_length(request)
        if declared is None or declared <= MAX_BODY:
            return
        self._reject_oversize_headers(flow, spec, declared)

    def _handle_unmapped(self, flow: http.HTTPFlow, outcome: RequestOutcome) -> None:
        if outcome == RequestOutcome.UNSUPPORTED:
            return
        if outcome == RequestOutcome.UNMAPPED_BLOCKED:
            flow.response = http.Response.make(403, b"DLP strict route policy blocks unregistered API routes")
        self.stats.record_outcome_deferred(outcome)

    async def request(self, flow: http.HTTPFlow) -> None:
        """Classify, sanitize, and forward intercepted requests or reject unsupported traffic."""
        if flow.response is not None:
            return
        request = flow.request
        try:
            spec = self.routes.match(request.host, request.path)
        except RoutePathTooLongError:
            await self._reject(
                flow,
                RequestOutcome.REJECTED,
                414,
                b"Proxy request path exceeds the route length limit",
                reason="path_length",
            )
            return
        except RouteMatchError:
            await self._reject(
                flow,
                RequestOutcome.FAILED,
                503,
                b"Proxy route configuration is ambiguous",
                reason="ambiguous_route",
            )
            return
        port = self.config.headroom[spec.backend] if spec is not None else None
        outcome, port = classify_request_for_port(request, self.config, self.routes, port)
        if port is None:
            self._handle_unmapped(flow, outcome)
            return
        if outcome is RequestOutcome.REJECTED:
            component = b"DLP" if self.config.mode.dlp_enabled else b"Proxy"
            await self._reject(
                flow,
                outcome,
                415,
                component + b" requires HTTPS POST with JSON (identity/gzip/deflate/zstd) and no trailers",
                reason=rejection_reason(request),
                endpoint=endpoint_label(request, spec, self.routes),
            )
            return
        if outcome is RequestOutcome.COMPRESSION_ONLY:
            await self._compress(flow, port, spec)
            return
        if self.scanner is None:
            await self._reject(
                flow,
                RequestOutcome.FAILED,
                503,
                b"DLP scanner unavailable",
                reason="scanner_unavailable",
                endpoint=endpoint_label(request, spec, self.routes),
            )
            return
        await self._protect(flow, port, self.scanner, spec)

    async def _compress(self, flow: http.HTTPFlow, port: int, spec: RouteSpec | None) -> None:
        error_response = await prepare_compression_only(flow.request, port, spec, self.forward)
        if error_response is not None:
            flow.response = error_response
            return
        flow.metadata[COMPRESSION_FLOW] = True
        flow.response = None

    async def _protect(self, flow: http.HTTPFlow, port: int, scanner: Scanner, spec: RouteSpec | None) -> None:
        # mitmproxy forwards when the request hook returns without a response.
        flow.response = http.Response.make(422, b"DLP could not sanitize the request")
        flow.metadata[STREAM_PROTOCOL] = stream_protocol(spec, flow.request.path)
        flow.metadata[PROTECTED_FLOW] = True
        self.stats.begin_flow(scanner)
        try:
            await self._forward_protected(flow, port, scanner, spec)
        except asyncio.CancelledError:
            discarded = self._discard_protection(flow)
            if discarded.owned:
                endpoint = (
                    str(discarded.meta.get("endpoint", ""))
                    if discarded.meta is not None
                    else endpoint_label(flow.request, spec, self.routes)
                )
                event = FlowEvent(outcome=RequestOutcome.FAILED.value, endpoint=endpoint, status=0, reason="cancelled")
                self.stats.record_terminal("", Restoration(), event=event)
            raise

    def server_connect(self, data: ServerConnectionHookData) -> None:
        """Route non-loopback upstream connections through ``upstream_proxy`` when Headroom is active."""
        upstream = self.config.upstream_proxy
        if upstream is None or not self.config.mode.uses_headroom:
            return
        target = data.server.address
        if not target or target[0].lower() in (LOOPBACK, "localhost", "::1"):
            return
        parsed = urlsplit(upstream)
        scheme: Literal["http", "https"] = "https" if parsed.scheme == "https" else "http"
        if parsed.hostname and parsed.port:
            data.server.via = (scheme, (parsed.hostname, parsed.port))

    def http_connect(self, flow: http.HTTPFlow) -> None:
        """Authenticate Proxy-Authorization on CONNECT tunnels and bind session vault scope."""
        auth = flow.request.headers.pop("proxy-authorization", None)
        conn_id = _client_conn_id(flow)
        if conn_id is None or not self.config.mode.dlp_enabled or self.config.vault_scope != VaultScope.SESSION:
            return
        authed = session_registry.authenticate_proxy_authorization(self.config.state_dir, auth)
        if authed is not None:
            scope_id, restore_key = authed
            self._conn_scopes[conn_id] = scope_id
            self._scope_restore_keys[scope_id] = restore_key
            self._scope_restored_digests.setdefault(scope_id, set())
        else:
            self._conn_scopes.pop(conn_id, None)

    def client_disconnected(self, client: connection.Client) -> None:
        """Check only the disconnecting session. The timer handles unrelated scopes."""
        _, evicted = self._evict_dead_scope(self._conn_scopes.pop(client.id, None))
        if evicted:
            self.stats.refresh_deferred()

    def done(self) -> None:
        """Clear all vaults, active flow mappings, scope maps, and capacity budgets on shutdown."""
        self._cancel_sweep()
        if self.scanner is not None:
            self.scanner.clear_vault()
        for mapping in self.mappings.values():
            mapping.clear()
        self.mappings.clear()
        self._flow_scopes.clear()
        self._conn_scopes.clear()
        self._scope_restore_keys.clear()
        self._scope_restored_digests.clear()
        self._owner_checked_at.clear()
        self._unverified_scopes.clear()
        self._record_cache.clear()
        self._sweep_cursor = 0
        self._flow_mapping_bytes.clear()
        self._stream_snapshot_bytes.clear()
        self._admission.reset()
        self._inflight_budget.reset()
        self._snapshot_budget.reset()

    def _cancel_sweep(self) -> None:
        if self._sweep_timer is not None:
            self._sweep_timer.cancel()
            self._sweep_timer = None

    def _schedule_sweep(self) -> None:
        if self._sweep_timer is None:
            self._sweep_timer = asyncio.get_running_loop().call_later(SCOPE_SWEEP_SECONDS, self._on_sweep)

    def _on_sweep(self) -> None:
        self._sweep_timer = None
        try:
            self._sweep_deleted_scopes()
        finally:
            self._schedule_sweep()

    def _drop_conn_scopes(self, scope_id: str) -> None:
        dead_conns = [conn_id for conn_id, bound in self._conn_scopes.items() if bound == scope_id]
        for conn_id in dead_conns:
            self._conn_scopes.pop(conn_id, None)

    def _clear_scope_proof(self, scope_id: str) -> None:
        self._scope_restore_keys.pop(scope_id, None)
        self._scope_restored_digests.pop(scope_id, None)

    def _on_restore_callback(self, scope: str | None) -> Callable[[str], None] | None:
        if scope is None or scope == DEFAULT_SCOPE:
            return None
        restore_key = self._scope_restore_keys.get(scope)
        if restore_key is None:
            return None
        seen = self._scope_restored_digests.setdefault(scope, set())
        state_dir = self.config.state_dir
        return lambda original: session_registry.record_restored_value(
            state_dir, scope, restore_key, original, seen,
        )

    def _evict_dead_scope(self, scope: str | None) -> tuple[bool, bool]:
        if scope is None or scope == DEFAULT_SCOPE:
            return True, False
        if scope in self._unverified_scopes:
            return False, False
        if session_exists(self.config.state_dir, scope):
            return True, False
        evicted = self.scanner is not None and self.scanner.delete_scope(scope)
        self._owner_checked_at.pop(scope, None)
        self._clear_scope_proof(scope)
        return False, evicted

    def _scope_live(self, scope: str | None) -> bool:
        return self._evict_dead_scope(scope)[0]

    def _check_scope_owner(self, record: SessionRecord, now: float) -> bool:
        """Verify one session owner and retire or withhold ONLY the affected scope."""
        scope_id = record.scope_id
        status = session_registry.check_owner_liveness(record.pid, record.created, start_id=record.start_id)
        self._owner_checked_at[scope_id] = now
        if status == OwnerStatus.ALIVE:
            self._unverified_scopes.pop(scope_id, None)
            return False
        if status == OwnerStatus.DEAD:
            delete_session(self.config.state_dir, scope_id)
            evicted = self.scanner is not None and self.scanner.delete_scope(scope_id)
            self._drop_conn_scopes(scope_id)
            self._owner_checked_at.pop(scope_id, None)
            self._unverified_scopes.pop(scope_id, None)
            self._record_cache.pop(scope_id, None)
            self._clear_scope_proof(scope_id)
            return evicted
        first_ts, failures = self._unverified_scopes.get(scope_id, (now, 0))
        failures += 1
        self._unverified_scopes[scope_id] = (first_ts, failures)
        if failures >= UNVERIFIED_RETRY_LIMIT or (now - first_ts) >= UNVERIFIED_RETIRE_SECONDS:
            evicted = self.scanner is not None and self.scanner.delete_scope(scope_id)
            self._drop_conn_scopes(scope_id)
            return evicted
        return False

    def _due_owner_records(self, records: list[SessionRecord], now: float) -> list[SessionRecord]:
        """Select a bounded round-robin batch of session records due for owner verification."""
        due = [
            rec for rec in records
            if rec.scope_id in self._unverified_scopes
            or (now - self._owner_checked_at.get(rec.scope_id, -math.inf)) >= OWNER_CHECK_INTERVAL_SECONDS
        ]
        if len(due) <= MAX_OWNER_CHECKS_PER_SWEEP:
            self._sweep_cursor = 0
            return due
        start = self._sweep_cursor % len(due)
        batch = [due[(start + idx) % len(due)] for idx in range(MAX_OWNER_CHECKS_PER_SWEEP)]
        self._sweep_cursor = (start + MAX_OWNER_CHECKS_PER_SWEEP) % len(due)
        return batch

    def _prune_owner_tracking(self, known_scopes: set[str]) -> None:
        for table in (self._owner_checked_at, self._unverified_scopes):
            for stale in [scope for scope in table if scope not in known_scopes]:
                table.pop(stale, None)

    def _sweep_deleted_scopes(self) -> None:
        if self.scanner is None or self.config.vault_scope != VaultScope.SESSION:
            return
        records = session_registry.scan_owned_sessions(self.config.state_dir, self._record_cache)
        live_disk = {rec.scope_id for rec in records}
        evicted = False
        for scope_id in self.scanner.active_scopes():
            if scope_id in live_disk:
                continue
            evicted = self.scanner.delete_scope(scope_id) or evicted
            self._drop_conn_scopes(scope_id)
            self._owner_checked_at.pop(scope_id, None)
            self._unverified_scopes.pop(scope_id, None)
            self._clear_scope_proof(scope_id)
        now = self._clock()
        for record in self._due_owner_records(records, now):
            evicted = self._check_scope_owner(record, now) or evicted
        self._prune_owner_tracking(live_disk | set(self.scanner.active_scopes()))
        if evicted:
            self.stats.refresh_deferred()

    def _resolve_flow_scope(self, flow: http.HTTPFlow) -> str | None:
        if self.config.vault_scope == VaultScope.SHARED:
            return DEFAULT_SCOPE
        conn_id = _client_conn_id(flow)
        if conn_id is None:
            return None
        scope_id = self._conn_scopes.get(conn_id)
        if scope_id is None:
            return None
        if scope_id in self._unverified_scopes:
            return None
        if self._scope_live(scope_id):
            return scope_id
        self._conn_scopes.pop(conn_id, None)
        return None

    def _release_flow_budgets(self, flow_id: str) -> None:
        self._inflight_budget.release(self._flow_mapping_bytes.pop(flow_id, 0))
        self._snapshot_budget.release(self._stream_snapshot_bytes.pop(flow_id, 0))

    def _discard_protection(self, flow: http.HTTPFlow) -> DiscardedFlow:
        scope = self._flow_scopes.pop(flow.id, None)
        meta = flow.metadata.pop(FLOW_EVENT_META, None)
        self._release_flow_budgets(flow.id)
        mapping = self.mappings.pop(flow.id, None)
        if mapping is not None:
            mapping.clear()
        owned = bool(flow.metadata.pop(PROTECTED_FLOW, False))
        if owned:
            self.stats.end_flow()
        return DiscardedFlow(owned=owned, scope=scope, meta=meta if isinstance(meta, Mapping) else None)

    async def _fail_protected(
        self,
        flow: http.HTTPFlow,
        status: int,
        message: bytes | None = None,
        *,
        reason: str | None = None,
        endpoint: str = "",
        request_bytes: int = 0,
        scan_ms: float = 0.0,
    ) -> None:
        if not self._discard_protection(flow).owned:
            return
        if message is not None:
            await self._reject(
                flow,
                RequestOutcome.FAILED,
                status,
                message,
                reason=reason,
                endpoint=endpoint,
                request_bytes=request_bytes,
                scan_ms=scan_ms,
            )
            return
        event = FlowEvent(
            outcome=RequestOutcome.FAILED.value,
            endpoint=endpoint,
            status=status,
            reason=reason,
            request_bytes=request_bytes,
            scan_ms=scan_ms,
        )
        await self.stats.record_outcome_async(RequestOutcome.FAILED, reason=reason, status=status, event=event)

    async def _forward_protected(
        self,
        flow: http.HTTPFlow,
        port: int,
        scanner: Scanner,
        spec: RouteSpec | None,
    ) -> None:
        request = flow.request
        request.headers.pop("proxy-authorization", None)
        mapping: dict[str, str] = {}
        endpoint = endpoint_label(request, spec, self.routes)
        req_bytes = len(request.raw_content or b"")
        started = time.perf_counter()
        telemetry = RequestScanTelemetry()
        try:
            scope = self._resolve_flow_scope(flow)
            if scope is not None and scope != DEFAULT_SCOPE:
                self._schedule_sweep()
            result = await scan_request(
                scanner,
                request.raw_content,
                message_encoding(request),
                scope=scope,
                admission=self._admission,
                strict=self.config.route_policy == RoutePolicy.STRICT,
                telemetry=telemetry,
            )
            mapping = result.mapping
            req_bytes = result.decoded_size
            flow.metadata[CODEX_SSE_REQUEST] = _codex_stream(flow, result.stream_requested)
            scan_ms = (time.perf_counter() - started) * 1000
            self.stats.record_scan(req_bytes, scan_ms)
            if not flow.metadata.get(PROTECTED_FLOW):
                mapping.clear()
                await self.stats.record_terminal_async()
                return
            map_bytes = mapping_bytes(mapping)
            if not self._inflight_budget.reserve(map_bytes):
                raise CapacityExceeded("In-flight mapping byte budget exceeded")
            self._flow_mapping_bytes[flow.id] = map_bytes
            self.forward(request, port, result.content, spec)
            if self._scope_live(scope):
                scanner.commit_mappings(mapping, scope=scope)
            self.mappings[flow.id] = mapping
            self._flow_scopes[flow.id] = scope
            flow.metadata[FLOW_EVENT_META] = build_flow_meta(
                endpoint=endpoint,
                request_bytes=req_bytes,
                scan_ms=scan_ms,
                mapping=mapping,
            )
            flow.response = None
        except Exception as exc:
            mapping.clear()
            self.stats.record_incomplete(exc)
            status, body, reason = classify_protection_failure(exc)
            await self._fail_protected(
                flow,
                status,
                body,
                reason=reason,
                endpoint=endpoint,
                request_bytes=req_bytes,
                scan_ms=(time.perf_counter() - started) * 1000,
            )
        else:
            await self.stats.record_request_async(
                mapping,
                endpoint=endpoint,
                client_http=client_http_version(request),
                normalized_detections=telemetry.normalized_detections,
                encoded_detections=telemetry.encoded_detections,
                encoded_scan_skipped=telemetry.encoded_scan_skipped,
                embedded_json_skipped=telemetry.embedded_json_skipped,
            )

    async def _reject(
        self,
        flow: http.HTTPFlow,
        outcome: RequestOutcome,
        status: int,
        message: bytes,
        *,
        reason: str | None = None,
        endpoint: str = "",
        request_bytes: int = 0,
        scan_ms: float = 0.0,
    ) -> None:
        flow.response = http.Response.make(status, message)
        if self.config.mode.dlp_enabled:
            event = FlowEvent(
                outcome=outcome.value,
                endpoint=endpoint,
                status=status,
                reason=reason,
                request_bytes=request_bytes,
                scan_ms=scan_ms,
            )
            await self.stats.record_outcome_async(outcome, reason=reason, status=status, event=event)

    def responseheaders(self, flow: http.HTTPFlow) -> None:
        """Attach streaming SSE restoration before body bytes arrive when eligible."""
        if flow.response is None or _response_mime(flow) != "text/event-stream":
            return
        if not self.config.mode.dlp_enabled and flow.metadata.get(COMPRESSION_FLOW):
            flow.response.stream = True
            return
        if flow.id in self.mappings and message_encoding(flow.response) == "identity":
            scope = self._flow_scopes.get(flow.id)
            protocol = flow.metadata.get(STREAM_PROTOCOL, StreamProtocol.GENERIC)
            try:
                snap_bytes = attach_sse_stream(
                    flow.response,
                    scanner=self.scanner,
                    flow_mapping=self.mappings[flow.id],
                    snapshot_budget=self._snapshot_budget,
                    scope=scope,
                    protocol=protocol,
                    is_scope_live=lambda: self._scope_live(scope),
                    on_restore=self._on_restore_callback(scope),
                )
            except OutputLimit:
                flow.metadata[SNAPSHOT_LIMIT_FLOW] = True
                return
            if snap_bytes is not None:
                self._stream_snapshot_bytes[flow.id] = snap_bytes

    async def _restore_flow_response(
        self,
        response: http.Response,
        mime: str,
        flow_mapping: dict[str, str],
        *,
        scope: str | None,
        protocol: StreamProtocol,
    ) -> Restoration:
        return await restore_flow_response(
            response,
            mime,
            flow_mapping,
            scanner=self.scanner,
            snapshot_budget=self._snapshot_budget,
            scope=scope,
            protocol=protocol,
            is_scope_live=lambda: self._scope_live(scope),
            on_restore=self._on_restore_callback(scope),
        )

    async def response(self, flow: http.HTTPFlow) -> None:
        """Restore placeholders on buffered responses, release budgets, and record telemetry."""
        owned = bool(flow.metadata.pop(PROTECTED_FLOW, False))
        meta = flow.metadata.pop(FLOW_EVENT_META, None)
        snapshot_limited = bool(flow.metadata.pop(SNAPSHOT_LIMIT_FLOW, False))
        flow_mapping = self.mappings.pop(flow.id, None)
        flow_scope = self._flow_scopes.pop(flow.id, None)
        if not owned and flow_mapping is None:
            return
        response = flow.response
        mime = _response_mime(flow)
        result = Restoration()
        if snapshot_limited:
            mime = "text/event-stream"
            if response is not None:
                # mitmproxy buffered the upstream body after responseheaders() wrote the error.
                write_restoration_error(response, "restoration_limit")
            result = Restoration(sse_abort=True, output_limit=True)
        try:
            if response is not None and not snapshot_limited:
                protocol = flow.metadata.get(STREAM_PROTOCOL, StreamProtocol.GENERIC)
                result = await self._response_result(response, mime, flow_mapping, scope=flow_scope, protocol=protocol)
        finally:
            self._release_flow_budgets(flow.id)
            if flow_mapping is not None:
                flow_mapping.clear()
            if owned:
                self.stats.end_flow()
            event = build_terminal_event(owned, meta, status=_response_status(response), mime=mime, result=result)
            await self.stats.record_terminal_async(
                mime,
                result,
                scope=flow_scope,
                transport=TransportOutcome(response_framing=response_framing(response)),
                event=event,
            )

    async def _response_result(
        self,
        response: http.Response,
        mime: str,
        mapping: dict[str, str] | None,
        *,
        scope: str | None,
        protocol: StreamProtocol,
    ) -> Restoration:
        if response.stream:
            return finish_stream(response)
        if mapping is not None and is_restorable_mime(mime):
            return await self._restore_flow_response(response, mime, mapping, scope=scope, protocol=protocol)
        return Restoration()

    def error(self, flow: http.HTTPFlow) -> None:
        """Clean up protection state and record transport errors when a flow aborts."""
        tracked = flow.id in self.mappings
        discarded = self._discard_protection(flow)
        if discarded.owned or tracked:
            response = flow.response
            mime = _response_mime(flow) if tracked else ""
            transport = TransportOutcome(
                response_framing=response_framing(response),
                flow_error=True,
                terminal_at_disconnect=terminal_at_disconnect(response),
            )
            restoration = finish_stream(response)
            event = build_terminal_event(
                discarded.owned,
                discarded.meta,
                status=_response_status(response),
                mime=mime,
                result=restoration,
                reason="flow_error",
            )
            self.stats.record_terminal(mime, restoration, scope=discarded.scope, transport=transport, event=event)


addons = [DLP()]

if __name__ == "__main__":
    addons[0].running()
