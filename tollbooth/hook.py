"""Claude Code hook adapter (R15): policy + DLP for the client's own tools.

`tollbooth hook pre|post` is wired into Claude Code's PreToolUse/PostToolUse
hooks: it reads the hook event JSON from stdin, runs the SAME pipeline the
gateway uses (policy → DLP → plugins), and answers in hook JSON on stdout —
pre: deny / ask, or silence to defer to the client's native permission flow
(tollbooth never auto-approves); post: redacted output via
`updatedToolOutput`, or a withholding message when a result is blocked.

Fail-closed (R4): in enforce mode ANY internal error — malformed stdin, broken
config, pipeline crash — emits a blocking response. Hook stdin is external
input: tool arguments and results may carry secrets, so errors name only the
exception type, or a file path and its fix, never values (Patterns 11, 13).

Observe mode never blocks (review B3): the same errors are reported to the user
as a `systemMessage` and the call proceeds. The mode lives in the config, so a
config that cannot be read at all cannot claim observe mode and fails closed.
A config that stops loading falls back to the last version that did.
"""

import json
import logging
import os
import shlex
import sys
import uuid
from pathlib import Path
from typing import Any, TextIO

import yaml
from pydantic import BaseModel, ConfigDict, ValidationError

from tollbooth.audit import AuditError, AuditLogger, audit_key_from_env
from tollbooth.config import (
    VIRTUAL_SERVER,
    ConfigError,
    GatewayConfig,
    _gateway_command,
    config_digest,
    gateway_version,
    last_good_path,
    load_config,
    load_config_or_last_good,
)
from tollbooth.pipeline import Pipeline, ToolCall
from tollbooth.plugins import build_interceptors
from tollbooth.policy import Decision
from tollbooth.selfprotect import Verdict
from tollbooth.selfprotect import check as self_protection_check

log = logging.getLogger(__name__)

_MCP_PREFIX = "mcp__"
_EVENT_NAMES = {"pre": "PreToolUse", "post": "PostToolUse"}


class HookInputError(Exception):
    """Malformed hook event on stdin; message is location info, never values."""


class PreToolUseEvent(BaseModel):
    """The PreToolUse fields we consume. extra="ignore": hook payloads grow
    with the client (cwd, permission_mode, ...) and new fields must not make
    a security hook reject every event."""

    model_config = ConfigDict(extra="ignore")

    session_id: str = ""
    tool_name: str
    tool_input: dict[str, Any] = {}


class PostToolUseEvent(PreToolUseEvent):
    # Shape varies by tool: string, dict, or list of content blocks.
    tool_response: Any = None


def parse_event(raw_text: str, kind: str) -> PreToolUseEvent:
    model = PostToolUseEvent if kind == "post" else PreToolUseEvent
    try:
        raw = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        # JSONDecodeError messages are coordinates only — safe to interpolate.
        raise HookInputError(f"hook stdin is not valid JSON: {exc}") from exc
    try:
        return model.model_validate(raw)
    except ValidationError as exc:
        details = "; ".join(
            f"{'.'.join(str(part) for part in err['loc'])}: {err['msg']}"
            for err in exc.errors(include_input=False, include_url=False)
        )
        raise HookInputError(f"invalid hook event: {details}") from exc


def resolve_tool(tool_name: str) -> tuple[str, str]:
    """Map a hook tool_name to (server, tool) for policy purposes.

    MCP tools arrive as `mcp__{server}__{tool}`; we split on the FIRST `__`
    after the prefix, so a server name that itself contains `__` would
    mis-attribute — a documented limitation (MCP's naming convention is
    ambiguous there). Everything else routes as the virtual `claude` server.
    """
    if tool_name.startswith(_MCP_PREFIX):
        server, sep, tool = tool_name.removeprefix(_MCP_PREFIX).partition("__")
        if sep and server and tool:
            return server, tool
    return VIRTUAL_SERVER, tool_name


def _hook_output(kind: str, fields: dict) -> dict:
    return {"hookSpecificOutput": {"hookEventName": _EVENT_NAMES[kind], **fields}}


def handle_pre(event: PreToolUseEvent, pipeline: Pipeline) -> dict | None:
    """Request path. Returns the hook JSON, or None to defer: an ALLOW from
    tollbooth must not auto-approve a call the user expects the client's own
    permission system to prompt for."""
    server, tool = resolve_tool(event.tool_name)
    call = ToolCall(server=server, tool=tool, args=event.tool_input, call_id=uuid.uuid4().hex)
    result = pipeline.evaluate_request(call)
    if result.decision is Decision.ALLOW:
        return None
    if result.decision is Decision.DENY:
        decision = "deny"
    elif result.decision is Decision.REQUIRE_APPROVAL:
        decision = "ask"
    else:
        # Exhaustive over the Decision enum: an unmapped member must fail
        # (and be caught by the fail-closed wrapper), never silently defer.
        raise ValueError(f"unmapped decision {result.decision!r}")
    return _hook_output(
        kind="pre",
        fields={"permissionDecision": decision, "permissionDecisionReason": result.message},
    )


def handle_post(event: PostToolUseEvent, pipeline: Pipeline) -> dict | None:
    """Result path. Redactions come back via updatedToolOutput; a blocked
    result replaces the output entirely with the withholding message. The whole
    tool_response is one structured result — the SAME pipeline walker the gateway
    uses scans it, decides, and records in one place (D1)."""
    server, tool = resolve_tool(event.tool_name)
    call = ToolCall(server=server, tool=tool, args=event.tool_input, call_id=uuid.uuid4().hex)
    # R16: the post hook can't see the pre verdict. If observe mode let through
    # a call enforce mode would have stopped, its result must not be recorded
    # (full mode) — re-decide the request, unaudited, only when that matters.
    request_observed = (
        pipeline.observe
        and pipeline.audit is not None
        and pipeline.audit.records_content
        and pipeline.request_would_block(call)
    )
    verdict = pipeline.process_result_tree(
        call, event.tool_response, request_observed=request_observed
    )
    if verdict.decision is not Decision.ALLOW:
        # Withheld — tree is None. (A None here means DENY only; an ALLOW with a
        # None tree is a legitimately empty response and must defer, not withhold.)
        return _hook_output(kind="post", fields={"updatedToolOutput": verdict.message})
    if verdict.tree == event.tool_response:
        return None  # nothing redacted — defer, emit no updatedToolOutput
    return _hook_output(kind="post", fields={"updatedToolOutput": verdict.tree})


def _failure_reason(exc: Exception, config_path: str) -> str:
    """ConfigError/AuditError messages are path-and-location only by contract;
    anything else may echo stdin values, so only its TYPE is named (Pattern 11)."""
    if isinstance(exc, ConfigError):
        return (
            f"tollbooth: hook failed ({exc}). Check it with "
            f"`tollbooth validate -c {shlex.quote(config_path)}`."
        )
    if isinstance(exc, AuditError):
        return f"tollbooth: hook failed ({exc}). Make that file writable, or change `audit.log`."
    return f"tollbooth: hook failed ({type(exc).__name__})"


def _declares_observe(config_path: str) -> bool:
    """Does a config that failed to LOAD still plainly say `mode: observe`?
    Read leniently: the answer only decides whether a broken config blocks."""
    try:
        raw = yaml.safe_load(Path(config_path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return False
    return isinstance(raw, dict) and raw.get("mode") == "observe"


def _declared_audit_log(config_path: str) -> str | None:
    """`audit.log` of a config that failed to LOAD, read leniently, so
    self-protection still covers the audit log while the config is broken."""
    try:
        raw = yaml.safe_load(Path(config_path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return None
    audit = raw.get("audit") if isinstance(raw, dict) else None
    log_path = audit.get("log") if isinstance(audit, dict) else None
    if not isinstance(log_path, str) or not log_path:
        log_path = raw.get("audit_log") if isinstance(raw, dict) else None
    return log_path if isinstance(log_path, str) and log_path else None


def _failure_output(kind: str, exc: Exception, *, observe: bool, config_path: str) -> dict:
    reason = _failure_reason(exc, config_path)
    if observe:
        # Observe mode never blocks — but never fails silently either (review B3).
        return {"systemMessage": f"{reason} Observe mode: this call went ahead unchecked."}
    reason = f"{reason} — failed closed"
    if kind == "post":
        return _hook_output(kind, {"updatedToolOutput": f"{reason} — result withheld"})
    return _hook_output(
        kind, {"permissionDecision": "deny", "permissionDecisionReason": reason}
    )


def _self_protection(raw_text: str, config_path: str, audit_log: str | None) -> Verdict | None:
    """Review B1: may the agent's call touch what keeps tollbooth running?
    Never lets a crash through silently — a check that cannot finish asks."""
    try:
        event = json.loads(raw_text)
    except (ValueError, RecursionError):
        return None  # malformed stdin: the normal path reports it
    if not isinstance(event, dict):
        return None
    try:
        config = Path(config_path).absolute()
        protected = [config, last_good_path(config)]
        if audit_log is not None:
            protected.append(Path(audit_log).absolute())
        return self_protection_check(event, Path.home(), os.environ, protected)
    except Exception as exc:  # noqa: BLE001 — a crash must not allow silently
        log.error("self-protection check failed: %s", type(exc).__name__)
        return Verdict(
            "ask",
            "tollbooth: self-protection could not finish checking this call, so you are "
            "asked instead.",
        )


def _verdict_output(verdict: Verdict) -> dict:
    return _hook_output(
        "pre", {"permissionDecision": verdict.decision, "permissionDecisionReason": verdict.reason}
    )


def _build_pipeline(config: GatewayConfig, event: PreToolUseEvent, stack) -> Pipeline:
    request_interceptors, result_interceptors = build_interceptors(config)
    if config.audit.log is not None:
        try:
            # A missing directory is not a reason to block (review B3).
            Path(config.audit.log).parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            stream: TextIO = stack.enter_context(
                open(config.audit.log, "a", encoding="utf-8")  # noqa: SIM115
            )
        except OSError as exc:
            raise AuditError(
                f"the audit log {config.audit.log} cannot be opened "
                f"({(exc.strerror or 'unknown error').lower()})"
            ) from exc
        path: str | None = config.audit.log
    else:
        stream, path = sys.stderr, None
    audit = AuditLogger(
        stream,
        key=audit_key_from_env(),
        record=config.audit.record,
        # Correlate to the client's session; file-aware path mode keeps the
        # chain intact across concurrent hook processes and a live gateway.
        session_id=event.session_id or None,
        path=path,
    )
    return Pipeline(
        request_interceptors=request_interceptors,
        result_interceptors=result_interceptors,
        fail_open=(config.policy.failure_mode == "open"),
        # R16: in observe mode the pipeline hands back ALLOW + original
        # content, so handle_pre/handle_post defer (print nothing).
        observe=(config.mode == "observe"),
        audit=audit,
    )


def emit_hooks_config(config_path: str | Path) -> dict:
    """The `.claude/settings.json` hooks block wiring Claude Code to the
    adapter. Validates the gateway config first — never emit a pointer to a
    broken setup. Paths are absolute and shell-quoted: hook commands run via
    the shell in the client's environment, not ours (lessons.md)."""
    config_path = Path(config_path)
    load_config(config_path)
    return {"hooks": hook_entries(_gateway_command(), config_path.resolve())}


def hook_entries(binary: str, config_path: Path) -> dict[str, list[dict]]:
    """PreToolUse/PostToolUse matcher groups running the adapter — the ONE
    construction site shared by `emit-config --claude-hooks` and `init` (R17),
    so `uninstall` can recognize exactly what was installed."""

    def entry(kind: str) -> list[dict]:
        command = f"{shlex.quote(binary)} hook {kind} -c {shlex.quote(str(config_path))}"
        return [{"matcher": "*", "hooks": [{"type": "command", "command": command}]}]

    return {"PreToolUse": entry("pre"), "PostToolUse": entry("post")}


def parse_hook_command(command: object) -> tuple[str, Path, str] | None:
    """(kind, config path, binary) if `command` is a tollbooth adapter
    invocation as `hook_entries` writes it (`<bin> hook pre|post -c <path>`)."""
    if not isinstance(command, str):
        return None
    try:
        tokens = shlex.split(command)
    except ValueError:
        return None
    if (
        len(tokens) == 5
        and Path(tokens[0]).name == "tollbooth"  # someone else's `hook` tool isn't ours
        and tokens[1] == "hook"
        and tokens[2] in _EVENT_NAMES
        and tokens[3] == "-c"
    ):
        return tokens[2], Path(tokens[4]), tokens[0]
    return None


def run_hook(kind: str, config_path: str, stdin: TextIO, stdout: TextIO) -> int:
    """Process one hook invocation end to end. Always exits 0: the verdict is
    the JSON on stdout, and in enforce mode an internal failure IS a blocking
    verdict. In observe mode it is a warning to the user (review B3)."""
    from contextlib import ExitStack

    if kind not in _EVENT_NAMES:
        raise ValueError(f"unknown hook kind {kind!r}")  # CLI bug, not input
    observe = False
    notice: str | None = None
    guard: Verdict | None = None  # self-protection's answer (pre only); wins over all
    try:
        try:
            # A config that stops loading falls back to the last version that
            # did — a typo must not block (or unguard) every call.
            config, stale = load_config_or_last_good(Path(config_path))
        except ConfigError:
            observe = _declares_observe(config_path)
            if kind == "pre":
                raw_text = stdin.read()
                guard = _self_protection(raw_text, config_path, _declared_audit_log(config_path))
            raise
        observe = config.mode == "observe"
        # Read after the mode is known: unreadable stdin must not deny in observe mode.
        raw_text = stdin.read()
        if kind == "pre":
            # Before anything else, in every mode: observe mode must not be a
            # way to switch enforcement off (review B1).
            guard = _self_protection(raw_text, config_path, config.audit.log)
        if stale is not None and kind == "pre":  # once per call, not twice
            notice = (
                f"tollbooth: {stale}, so the last version that loaded is in use. Check it "
                f"with `tollbooth validate -c {shlex.quote(config_path)}`."
            )
        observe = config.mode == "observe"
        event = parse_event(raw_text, kind)
        with ExitStack() as stack:
            pipeline = _build_pipeline(config, event, stack)
            # D3: open the session in the trail on the first hook invocation of
            # this client session — otherwise the hook surface (Claude's own
            # Bash/Read/Write, the larger one) records no config_digest and a
            # swapped policy is invisible for it. Idempotent per session id; a
            # missing session id can't be correlated, so there's nothing to open.
            if event.session_id and pipeline.audit is not None:
                pipeline.audit.ensure_session_start(
                    gateway_version=gateway_version(),
                    config_digest=config_digest(config),
                )
            if guard is not None:
                server, tool = resolve_tool(event.tool_name)
                call = ToolCall(server=server, tool=tool, args={}, call_id=uuid.uuid4().hex)
                decision = Decision.DENY if guard.decision == "deny" else Decision.REQUIRE_APPROVAL
                pipeline._audit("request", call, decision, "self-protection")
                output = _verdict_output(guard)
            else:
                handler = handle_pre if kind == "pre" else handle_post
                output = handler(event, pipeline)
    except Exception as exc:
        log.error(
            "hook %s failed %s: %s",
            kind, "(observe mode: not blocking)" if observe else "closed", type(exc).__name__,
        )
        output = _failure_output(kind, exc, observe=observe, config_path=config_path)
        if guard is not None:
            output = _verdict_output(guard)
    if notice is not None:
        # Joined, never replaced: a failure notice must not be lost.
        earlier = (output or {}).get("systemMessage")
        output = {**(output or {}), "systemMessage": f"{notice} {earlier}" if earlier else notice}
    if output is not None:
        json.dump(output, stdout)
        stdout.write("\n")
    return 0
