"""Structured audit logging: one JSONL event per gateway decision (S1).

Events record WHAT was decided (server, tool, decision, rule/pattern id) and
never WHY-payloads (argument or content values). M3 makes the log tamper-
evident (R8): every event carries a monotonic `seq` and a `prev` field holding
the SHA-256 hash of the preceding event line, so edits, deletions, and
reordering break the chain.
"""

import hashlib
import hmac
import json
import os
import re
import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TextIO

# v3 (R16): decision events may carry `observed` — what enforce mode WOULD have
# done when the gateway ran in observe mode. `decision` still records what
# actually happened (allow), so the record never disagrees with enforcement.
SCHEMA_VERSION = 3
OBSERVED_OUTCOMES = ("deny", "require-approval", "redact", "withhold")
# `prev` of the first event in a file. A chain truncated back to its first
# event still verifies — end-truncation is detected by comparing the chain
# head reported by `verify` against an externally recorded head.
GENESIS = "genesis"


# json.loads on a hostile line raises more than JSONDecodeError: ValueError for
# an integer over 4300 digits, RecursionError for deep nesting. Every reader of
# a log catches (ValueError, RecursionError) — JSONDecodeError is a ValueError.


def _split_lines(text: str) -> list[str]:
    """Frame events on '\\n' ONLY — the writer's framing. str.splitlines()
    also splits on U+2028/U+2029/U+0085, which json.dumps(ensure_ascii=False)
    leaves raw inside strings, so an upstream-controlled value containing one
    would make a self-written log unverifiable (section-2 review finding)."""
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()  # trailing newline, not an empty record
    return lines


class AuditError(Exception):
    """Audit trail problem (unreadable/invalid log). Messages carry the path
    and location, never line contents — a log fed back to us is external
    input that may embed payloads (Pattern 11)."""


def _read_lines(path: Path) -> list[str | None]:
    """Every line of a log, framed exactly as the writer's tail reader frames
    it: split the BYTES on '\\n', decode each line on its own. None marks a
    line that is not UTF-8 — damage to report, not a reason to crash."""
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise AuditError(f"cannot read audit log {path}: {exc.strerror or exc}") from exc
    raw = data.split(b"\n")
    if raw and raw[-1] == b"":
        raw.pop()  # trailing newline, not an empty record
    lines: list[str | None] = []
    for chunk in raw:
        try:
            lines.append(chunk.decode("utf-8"))
        except UnicodeDecodeError:
            lines.append(None)
    return lines


# Bytes read from the END of the log to find the chain head. The window grows
# only when a single line (a full-mode payload) or a run of damage is longer.
TAIL_CHUNK = 64 * 1024
# Written by a logger that found damage at the tail and started a new chain
# segment after it (review B3). `verify_chain` accepts unparseable lines ONLY
# when such an event follows them and links to the last valid event — and
# reports them, so a recovery is never a silent repair.
RECOVERY_EVENT = "chain-recovery"
# Written by the hook when this session's config digest differs from the one it
# last recorded: the policy in force changed mid-session (review B1).
CONFIG_CHANGE_EVENT = "config-change"


def _event_seq(line: str) -> int | None:
    """The seq of a resumable event line, or None if the line is not one —
    the SAME test `verify_chain` applies (an object with `seq` and `prev`)."""
    try:
        event = json.loads(line)
        seq = event["seq"]
        _ = event["prev"], event.get
    except (ValueError, RecursionError, KeyError, TypeError, AttributeError):
        return None
    # bool is an int subclass — a tampered `"seq": true` must not resume.
    return seq if isinstance(seq, int) and not isinstance(seq, bool) else None


@dataclass(frozen=True)
class _Tail:
    """What the end of a non-empty log looks like to a writer about to append."""

    seq: int | None  # last valid event; None when the log holds no valid event
    line: str | None
    corrupt: int  # unparseable lines after that event
    unterminated: bool  # the file does not end in a newline (torn write)


def _read_tail(path: Path) -> _Tail | None:
    """Find the last valid event by reading BACKWARDS from the end of the log,
    so the cost does not grow with the log. None: missing or empty."""
    try:
        with open(path, "rb") as handle:
            size = handle.seek(0, os.SEEK_END)
            if size == 0:
                return None
            window = TAIL_CHUNK
            while True:
                start = max(0, size - window)
                handle.seek(start)
                data = handle.read(size - start)
                unterminated = not data.endswith(b"\n")
                if start > 0:
                    # The window opens mid-line: drop that partial first line.
                    _, newline, data = data.partition(b"\n")
                    if not newline:
                        window *= 4
                        continue
                lines = data.split(b"\n")
                if not unterminated:
                    lines.pop()  # trailing newline, not an empty record
                for corrupt, raw in enumerate(reversed(lines)):
                    try:
                        line = raw.decode("utf-8")
                    except UnicodeDecodeError:
                        continue
                    seq = _event_seq(line)
                    if seq is not None:
                        return _Tail(seq, line, corrupt, unterminated)
                if start == 0:
                    return _Tail(None, None, len(lines), unterminated)
                window *= 4
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise AuditError(f"cannot read audit log {path}: {exc.strerror or exc}") from exc


def tail_state(path: str | Path) -> tuple[int, str] | None:
    """(seq, raw line) of the last event in an existing log, or None if the
    file is missing or empty. Strict: raises when the log does not END in a
    valid event (a file-aware AuditLogger recovers from that by itself)."""
    path = Path(path)
    tail = _read_tail(path)
    if tail is None:
        return None
    if tail.seq is None or tail.line is None or tail.corrupt:
        # Path only — never the line itself (Pattern 11).
        raise AuditError(
            f"cannot resume audit chain: the last line of {path} is not a valid audit event"
        )
    return tail.seq, tail.line


@dataclass(frozen=True)
class Recovery:
    """A run of unparseable lines the chain was restarted after (review B3)."""

    line: int  # 1-based line number of the first unparseable line
    skipped_lines: int


@dataclass(frozen=True)
class ChainHead:
    """Where a verified chain ends. Record (seq, digest) externally to detect
    end-truncation — a chain cut back to any earlier event still verifies."""

    events: int
    seq: int | None  # None for an empty log
    digest: str
    # Damage the chain was restarted after. The links hold, but events may be
    # missing where each run sits — callers must surface these, never hide them.
    recovered: tuple[Recovery, ...] = ()
    # Keyed verification only: leading lines written before tollbooth signed each
    # line (0.4.0 and earlier). Their content is covered by the chain only up to
    # the first signed line.
    unsigned_legacy: int = 0


def verify_chain(path: str | Path, key: bytes | None = None) -> ChainHead:
    """Validate the audit chain (R8): every line parses, seq is gapless, and
    each `prev` matches the digest of the preceding line. Raises AuditError at
    the first break — naming path/line/seq only, never event contents.

    Unparseable lines are tolerated only when a `chain-recovery` event follows
    them and continues seq/prev from the last valid event; each such run is
    returned in `ChainHead.recovered`.
    """
    path = Path(path)
    lines = _read_lines(path)
    prev = GENESIS
    expected_seq = 0
    events = 0
    recovered: list[Recovery] = []
    damaged: list[int] = []  # line numbers of a run not (yet) followed by a recovery
    signed_seen = False
    unsigned_legacy = 0

    def invalid(lineno: int) -> AuditError:
        return AuditError(
            f"audit chain invalid: {path} line {lineno} is not a valid audit event"
        )

    for lineno, line in enumerate(lines, start=1):
        try:
            event = json.loads(line)  # a None (undecodable) line raises TypeError
            seq = event["seq"]
            claimed_prev = event["prev"]
            kind = event.get("event")
        except (ValueError, RecursionError, KeyError, TypeError, AttributeError):
            damaged.append(lineno)
            continue
        assert line is not None
        if damaged:
            if kind != RECOVERY_EVENT:
                raise invalid(damaged[0])
            recovered.append(Recovery(line=damaged[0], skipped_lines=len(damaged)))
            damaged = []
        events += 1
        if not isinstance(seq, int) or isinstance(seq, bool):
            raise AuditError(
                f"audit chain invalid: {path} line {lineno} has an invalid sequence number"
            )
        if seq != expected_seq:
            raise AuditError(
                f"audit chain broken: {path} line {lineno} — expected seq "
                f"{expected_seq}, found {seq} (event deleted or reordered?)"
            )
        if claimed_prev != prev:
            raise AuditError(
                f"audit chain broken: {path} line {lineno} — prev hash mismatch "
                "(an earlier event was modified, deleted, or reordered)"
            )
        if key is not None:
            # Review W4: the chain authenticates a line only through the NEXT
            # line's `prev`, so the newest line needs its own signature. Lines
            # from before signing existed are accepted only as a leading run.
            if _MAC_SUFFIX.search(line) is not None:
                if not _mac_ok(line, key):
                    raise AuditError(
                        f"audit chain broken: {path} line {lineno} — line signature mismatch "
                        "(the event was modified, or signed with another key)"
                    )
                signed_seen = True
            elif signed_seen:
                raise AuditError(
                    f"audit chain broken: {path} line {lineno} — line is not signed "
                    "(the event was modified after it was written)"
                )
            else:
                unsigned_legacy += 1
        prev = _line_digest(line, key)
        expected_seq = seq + 1
    if damaged:
        raise invalid(damaged[0])
    return ChainHead(
        events=events,
        seq=expected_seq - 1 if events else None,
        digest=prev,
        recovered=tuple(recovered),
        unsigned_legacy=unsigned_legacy,
    )


def _read_events(path: str | Path) -> list[dict]:
    """Parse a JSONL audit log. Loud on malformed lines — line number only,
    never content (Pattern 11). Does NOT verify the chain; use verify_chain."""
    path = Path(path)
    parsed: list[dict] = []
    damaged: int | None = None  # first unparseable line not yet followed by a recovery
    for lineno, line in enumerate(_read_lines(path), start=1):
        try:
            event = json.loads(line)  # type: ignore[arg-type]
            if not isinstance(event, dict):
                raise TypeError("not an object")
        except (ValueError, RecursionError, TypeError):
            damaged = damaged or lineno
            continue
        if damaged is not None and event.get("event") != RECOVERY_EVENT:
            break
        damaged = None  # damage a writer recovered from is skipped
        parsed.append(event)
    if damaged is not None:
        raise AuditError(
            f"audit log invalid: {path} line {damaged} is not a valid audit event"
        )
    return parsed


def _event_ts(event: dict) -> datetime | None:
    """Best-effort event timestamp. The log is external input even though we
    wrote it: a naive ts (foreign tool, tampering) is normalized to UTC so
    time filters can't crash; unparseable ts → None (excluded by filters —
    verify_chain is the integrity backstop)."""
    try:
        ts = datetime.fromisoformat(event["ts"])
    except (KeyError, TypeError, ValueError):
        return None
    return ts if ts.tzinfo is not None else ts.replace(tzinfo=UTC)


def _as_utc(bound: datetime) -> datetime:
    # Naive bounds are operator shorthand for UTC; event ts are always aware.
    return bound if bound.tzinfo is not None else bound.replace(tzinfo=UTC)


def query_events(
    path: str | Path,
    *,
    server: str | None = None,
    tool: str | None = None,
    decision: str | None = None,
    session: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
) -> list[dict]:
    """Filter audit events (R11). Field filters are exact matches; events
    lacking a filtered field (e.g. session-start has no decision) are excluded
    by that filter. since/until are inclusive; events without a parseable ts
    are excluded by time filters — run `audit verify` for integrity."""
    matched = []
    for event in _read_events(path):
        if server is not None and event.get("server") != server:
            continue
        if tool is not None and event.get("tool") != tool:
            continue
        if decision is not None and event.get("decision") != decision:
            continue
        if session is not None and event.get("session") != session:
            continue
        if since is not None or until is not None:
            ts = _event_ts(event)
            if ts is None:
                continue
            if since is not None and ts < _as_utc(since):
                continue
            if until is not None and ts > _as_utc(until):
                continue
        matched.append(event)
    return matched


# Escape C0 controls + DEL in rendered fields: tool names and (full-mode)
# content are upstream-controlled, and replay is read mid-incident — raw
# ANSI/newlines could fabricate or hide timeline lines (section-4 review).
_CONTROL_ESCAPES = {c: f"\\x{c:02x}" for c in (*range(0x20), *range(0x7F, 0xA0))}
# Bidi embeddings/overrides/isolates and directional marks can visually reorder
# a rendered line (a finding next to the wrong tool name) — escape them too.
_CONTROL_ESCAPES.update(
    {c: f"\\u{c:04x}" for c in (0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A))}
)


def _safe(value: object) -> str:
    return str(value).translate(_CONTROL_ESCAPES)


def _render_event(event: dict) -> list[str]:
    ts = _safe(event.get("ts", "?"))
    kind = event.get("event", "?")
    if kind == "session-start":
        version = _safe(event.get("gateway_version", "?"))
        digest = _safe(event.get("config_digest", "?"))
        return [f"{ts}  session started — gateway {version}, config {digest[:12]}…"]
    if kind == CONFIG_CHANGE_EVENT:
        digest = _safe(event.get("config_digest", "?"))
        return [f"{ts}  config changed mid-session — now {digest[:12]}…"]
    if kind == RECOVERY_EVENT:
        skipped = _safe(event.get("skipped_lines", "?"))
        return [f"{ts}  audit chain recovered after {skipped} damaged line(s)"]
    target = f"{_safe(event.get('server', '?'))}/{_safe(event.get('tool', '?'))}"
    reason = event.get("reason_id")
    suffix = f" ({_safe(reason)})" if reason else ""
    call_id = event.get("call_id")
    call = f" [call {_safe(str(call_id)[:8])}]" if call_id else ""
    lines = [
        f"{ts}  {_safe(event.get('path', '?')):7s} {target} → "
        f"{_safe(event.get('decision', '?'))}{suffix}{call}"
    ]
    if "args" in event:
        # json.dumps escapes all C0 controls on its own.
        lines.append(f"        args: {json.dumps(event['args'], ensure_ascii=False)}")
    if "content" in event:
        lines.append(f"        content: {_safe(event['content'])}")
    return lines


def replay_session(path: str | Path, session_id: str) -> str:
    """Chronological timeline of one session (R11). Renders recorded payloads
    when present; a metadata-only session renders as a decision timeline."""
    events = query_events(path, session=session_id)
    if not events:
        raise AuditError(f"no events for session {session_id!r} in {path}")
    lines = [f"session {session_id} — {len(events)} event(s)"]
    for event in events:
        lines.extend(_render_event(event))
    return "\n".join(lines)


def audit_key_from_env() -> bytes | None:
    """Chain key from TOLLBOOTH_AUDIT_KEY (env, never a CLI flag). With a key,
    chain hashes are HMAC-SHA-256 — a rewritten file can't forge a valid chain
    without it. The key itself is never logged or echoed."""
    raw = os.environ.get("TOLLBOOTH_AUDIT_KEY")
    return raw.encode("utf-8") if raw else None


_MAC_SUFFIX = re.compile(r',"mac":"([0-9a-f]{64})"\}$')


def _mac_key(key: bytes) -> bytes:
    """A key of its own for per-line signatures, derived from the audit key, so
    the two uses (chain links, line signatures) never share one."""
    return hmac.new(key, b"tollbooth audit line signature", hashlib.sha256).digest()


def _sign(line: str, key: bytes | None) -> str:
    """With a key, append the line's own HMAC as its last field (review W4)."""
    if key is None:
        return line
    mac = hmac.new(_mac_key(key), line.encode("utf-8"), hashlib.sha256).hexdigest()
    return f'{line[:-1]},"mac":"{mac}"}}'


def _mac_ok(line: str, key: bytes) -> bool:
    """Whether the line ends in a signature that matches it."""
    match = _MAC_SUFFIX.search(line)
    if match is None:
        return False
    body = line[: match.start()] + "}"
    expected = hmac.new(_mac_key(key), body.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, match.group(1))


def _line_digest(line: str, key: bytes | None) -> str:
    """Chain hash of one event line (no trailing newline), over UTF-8 bytes."""
    data = line.encode("utf-8")
    if key is not None:
        return hmac.new(key, data, hashlib.sha256).hexdigest()
    return hashlib.sha256(data).hexdigest()


class AuditLogger:
    """Writes one JSON object per line to a text stream; lines form a hash
    chain (R8). seq/prev state is guarded by the same lock that serializes
    writes — concurrent tool calls share one stream (Pattern 8).

    With `path` set (M4/R15), the logger is file-aware: every emit takes an
    exclusive flock and re-seeds seq/prev from the file tail when another
    writer appended since our last write — so a long-running gateway and
    short-lived `tollbooth hook` processes can share one log without breaking
    the chain. POSIX-only (flock); tollbooth targets macOS/Linux.
    """

    def __init__(
        self,
        stream: TextIO,
        *,
        key: bytes | None = None,
        resume: tuple[int, str] | None = None,
        record: str = "metadata",
        session_id: str | None = None,
        path: str | Path | None = None,
    ):
        if record not in ("metadata", "full"):
            # Enum-like options raise on unknown values at construction —
            # a typo'd mode must not silently fall back (lessons.md).
            raise ValueError(f"unknown audit record mode {record!r}")
        self._stream = stream
        self._lock = threading.Lock()
        self._key = key  # read once here; never logged (R8)
        self._record = record
        self._path = Path(path) if path is not None else None
        # Byte size of the file after our last write; None = never written,
        # which forces a tail re-seed on the first file-aware emit.
        self._offset: int | None = None
        # One logger per gateway run, so this IS the session id (R9) — unless
        # the caller correlates to an external session (hook adapter, R15).
        self.session_id = session_id or uuid.uuid4().hex
        if resume is None:
            self._seq = 0
            self._prev = GENESIS
        else:
            last_seq, last_line = resume
            self._seq = last_seq + 1
            self._prev = _line_digest(last_line, key)

    def _write_event(self, fields: dict) -> None:
        # Chain/identity keys are spread LAST so no caller-supplied field
        # can ever shadow them (matters once M4 plugins emit events).
        event = {
            **fields,
            "v": SCHEMA_VERSION,
            "ts": datetime.now(UTC).isoformat(),
            "seq": self._seq,
            "prev": self._prev,
            "session": self.session_id,
        }
        # default=str: a payload value that isn't JSON-native must not
        # crash the trail (full mode records arbitrary tool args).
        line = _sign(json.dumps(event, ensure_ascii=False, default=str), self._key)
        self._stream.write(line + "\n")
        self._stream.flush()
        self._prev = _line_digest(line, self._key)
        self._seq += 1

    def _reseed_from_tail(self) -> None:
        """Re-seed seq/prev from the log's tail. If the tail is damaged (a torn
        or foreign line), start a new segment instead of failing every call
        (review B3): keep the damage, terminate it, and write a `chain-recovery`
        event that links to the last VALID event — which `audit verify` reports.
        """
        tail = _read_tail(self._path)
        if tail is None or tail.line is None or tail.seq is None:
            self._seq, self._prev = 0, GENESIS
        else:
            self._seq = tail.seq + 1
            self._prev = _line_digest(tail.line, self._key)
        if tail is None:
            return
        if tail.unterminated:
            # Never append an event onto a torn line — that would lose it too.
            self._stream.write("\n")
            # Flushed under the flock: a buffered newline left behind when this
            # emit then writes nothing would be written twice (cold review).
            self._stream.flush()
        if tail.corrupt:
            self._write_event({"event": RECOVERY_EVENT, "skipped_lines": tail.corrupt})

    def _emit(
        self,
        fields: dict | Callable[[], dict | None],
        *,
        only_if: Callable[[], bool] | None = None,
    ) -> None:
        # only_if — and `fields` when it is a callable (None = write nothing) —
        # is evaluated under the write lock and, in file-aware mode, under the
        # flock and AFTER re-seed, so a check-then-write stays atomic against
        # concurrent hook processes (ensure_session_start).
        with self._lock:
            if self._path is None:
                if only_if is not None and not only_if():
                    return
                resolved = fields() if callable(fields) else fields
                if resolved is not None:
                    self._write_event(resolved)
                return
            import fcntl  # POSIX-only; deferred so import of this module isn't

            fd = self._stream.fileno()
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                if os.fstat(fd).st_size != self._offset:
                    # Another writer appended (or this is our first write):
                    # cached seq/prev are stale — re-seed from the tail (R8).
                    self._reseed_from_tail()
                if only_if is not None and not only_if():
                    return
                resolved = fields() if callable(fields) else fields
                if resolved is None:
                    return
                self._write_event(resolved)
                self._offset = os.fstat(fd).st_size
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)

    def session_start(self, *, gateway_version: str, config_digest: str) -> None:
        """Open a session in the trail (R9): which gateway, under WHICH config
        — recorded as a digest so env-block secrets never reach the log."""
        self._emit(
            {
                "event": "session-start",
                "gateway_version": gateway_version,
                "config_digest": config_digest,
            }
        )

    def _session_digest(self) -> str | None:
        """The config digest this session last recorded (its session-start, or
        a later config-change), or None if the session has no session-start.

        File-aware mode only; called under the write lock+flock so concurrent
        hook processes serialize on the check and exactly one wins the write."""
        if self._path is None:
            return None
        try:
            # errors="replace": a damaged (non-UTF-8) line must not crash the scan.
            text = self._path.read_text(encoding="utf-8", errors="replace")
        except FileNotFoundError:
            return None
        digest: str | None = None
        for line in _split_lines(text):
            try:
                event = json.loads(line)
            except (ValueError, RecursionError):
                continue  # verify_chain is the integrity backstop, not this scan
            if not isinstance(event, dict) or event.get("session") != self.session_id:
                continue
            kind = event.get("event")
            if kind == "session-start" or (kind == CONFIG_CHANGE_EVENT and digest is not None):
                digest = str(event.get("config_digest", ""))
        return digest

    def ensure_session_start(self, *, gateway_version: str, config_digest: str) -> None:
        """Emit session-start once per session id (R15 hook path).

        The gateway generates a fresh session id per run and calls
        session_start() directly. The hook adapter instead runs as N short-lived
        processes that share one client session id and one log (backlog D3:
        Bash/Read/Write traffic recorded no config_digest at all). Idempotent:
        writes only if this session has no session-start yet — the check runs
        inside the same flock as the write, so parallel hooks emit exactly one.

        A config that changes mid-session (an enforce → observe flip, say) is
        recorded where it happens as a `config-change` event (review B1): the
        session-start digest alone would describe a policy no longer in force."""

        def fields() -> dict | None:
            recorded = self._session_digest()
            if recorded is None:
                return {
                    "event": "session-start",
                    "gateway_version": gateway_version,
                    "config_digest": config_digest,
                }
            if recorded != config_digest:
                return {"event": CONFIG_CHANGE_EVENT, "config_digest": config_digest}
            return None

        self._emit(fields)

    @property
    def records_content(self) -> bool:
        """True in full mode (R10) — callers may emit clean-pass events too."""
        return self._record == "full"

    def decision(
        self,
        *,
        path: str,
        server: str,
        tool: str,
        decision: str,
        reason_id: str | None,
        call_id: str | None = None,
        args: dict | None = None,
        content: str | None = None,
        observed: str | None = None,
    ) -> None:
        if observed is not None:
            # Enum-like value at the trail's only writer: a typo must raise,
            # never land in the tamper-evident log (lessons.md). And an observed
            # event was forwarded by definition — `decision` records that.
            if observed not in OBSERVED_OUTCOMES:
                raise ValueError(
                    f"unknown observed outcome {observed!r}; expected one of {OBSERVED_OUTCOMES}"
                )
            if decision != "allow":
                raise ValueError(f"observed events must record decision 'allow', got {decision!r}")
        fields: dict = {
            "event": "decision",
            "call_id": call_id,
            "path": path,
            "server": server,
            "tool": tool,
            "decision": decision,
            "reason_id": reason_id,
        }
        if observed is not None:
            fields["observed"] = observed
        # R10: payloads land in the trail only in full mode and only for
        # post-enforcement content — enforced HERE, not just at call sites,
        # so no caller can record blocked traffic by accident. R16: an
        # observed event's payload is exactly the unblocked/unredacted value
        # enforce mode would have stopped, so it is never recorded either.
        if self._record == "full" and decision == "allow" and observed is None:
            if args is not None:
                fields["args"] = args
            if content is not None:
                fields["content"] = content
        self._emit(fields)
