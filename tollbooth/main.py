"""tollbooth -- security gateway for AI agent tool traffic."""

import argparse
import json
import logging
import os
import sys
from contextlib import ExitStack
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, TextIO

from tollbooth.audit import (
    AuditError,
    AuditLogger,
    audit_key_from_env,
    query_events,
    replay_session,
    tail_state,
    verify_chain,
)
from tollbooth.config import (
    ConfigError,
    GatewayConfig,
    HttpUpstreamConfig,
    config_digest,
    default_audit_log,
    default_config_dir,
    emit_client_config,
    gateway_version,
    import_client_config,
    load_config,
    render_starter_yaml,
)
from tollbooth.hook import emit_hooks_config, run_hook
from tollbooth.pipeline import Pipeline
from tollbooth.plugins import build_interceptors, load_plugins

# The MCP SDK (and anyio/httpx under it) is imported lazily, inside the
# commands that use it: `tollbooth hook` runs as a fresh process twice per
# Claude Code tool call and must not pay ~110 ms for an SDK it never touches
# (R20). Module-level imports here are restricted to the hook path's needs.
if TYPE_CHECKING:
    from tollbooth.proxy import Gateway

log = logging.getLogger(__name__)

DESCRIPTION = (
    "A security gateway for AI agents: a transparent MCP proxy that "
    "enforces policy, DLP, and audit on every tool call and result."
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="tollbooth", description=DESCRIPTION)
    subparsers = parser.add_subparsers(dest="command", required=True)

    run_parser = subparsers.add_parser("run", help="Run the gateway (stdio MCP server)")
    run_parser.add_argument("-c", "--config", required=True, help="Path to tollbooth.yaml")

    validate_parser = subparsers.add_parser("validate", help="Validate a gateway config")
    validate_parser.add_argument("-c", "--config", required=True, help="Path to tollbooth.yaml")

    emit_parser = subparsers.add_parser(
        "emit-config", help="Emit the MCP client config pointing at the gateway"
    )
    emit_parser.add_argument("-c", "--config", required=True, help="Path to tollbooth.yaml")
    emit_parser.add_argument(
        "--claude-hooks",
        action="store_true",
        help="Emit the Claude Code settings.json hooks block instead (R15)",
    )

    hook_parser = subparsers.add_parser(
        "hook", help="Claude Code hook adapter: evaluate one PreToolUse/PostToolUse event"
    )
    hook_sub = hook_parser.add_subparsers(dest="hook_command", required=True)
    for kind, event_name in (("pre", "PreToolUse"), ("post", "PostToolUse")):
        kind_parser = hook_sub.add_parser(
            kind, help=f"Handle a {event_name} event (JSON on stdin)"
        )
        kind_parser.add_argument(
            "-c", "--config", required=True, help="Path to tollbooth.yaml"
        )

    import_parser = subparsers.add_parser(
        "import", help="Bootstrap tollbooth.yaml from an existing MCP client config"
    )
    import_parser.add_argument(
        "client_config", help="Path to mcp.json / claude_desktop_config.json"
    )
    import_parser.add_argument(
        "-o", "--output", default="tollbooth.yaml", help="Where to write the gateway config"
    )

    audit_parser = subparsers.add_parser(
        "audit", help="Inspect the audit log: verify the chain, query, replay"
    )
    audit_sub = audit_parser.add_subparsers(dest="audit_command", required=True)

    verify_parser = audit_sub.add_parser(
        "verify", help="Verify the audit chain (uses TOLLBOOTH_AUDIT_KEY if set)"
    )
    verify_parser.add_argument("--log", required=True, help="Path to the audit JSONL log")

    query_parser = audit_sub.add_parser(
        "query", help="Filter audit events; matching events emitted as JSONL"
    )
    query_parser.add_argument("--log", required=True, help="Path to the audit JSONL log")
    query_parser.add_argument("--server", help="Exact upstream server name")
    query_parser.add_argument("--tool", help="Exact (un-namespaced) tool name")
    query_parser.add_argument(
        "--decision", choices=["allow", "deny", "require-approval"]
    )
    query_parser.add_argument("--session", help="Session id")
    query_parser.add_argument(
        "--since", type=datetime.fromisoformat, metavar="ISO8601",
        help="Inclusive lower bound (naive = UTC)",
    )
    query_parser.add_argument(
        "--until", type=datetime.fromisoformat, metavar="ISO8601",
        help="Inclusive upper bound (naive = UTC)",
    )

    replay_parser = audit_sub.add_parser(
        "replay", help="Render one session's chronological call/result timeline"
    )
    replay_parser.add_argument("session", help="Session id to replay")
    replay_parser.add_argument("--log", required=True, help="Path to the audit JSONL log")

    for name, help_text in (
        ("init", "Protect your installed agents: Claude Code, Claude Desktop, Cursor"),
        ("uninstall", "Undo `tollbooth init` (keeps your configs and audit log)"),
    ):
        onboard_parser = subparsers.add_parser(name, help=help_text)
        onboard_parser.add_argument(
            "--client", choices=["claude-code", "claude-desktop", "cursor"],
            help="Only this client",
        )
        consent = onboard_parser.add_mutually_exclusive_group()
        consent.add_argument("--yes", action="store_true", help="Apply without asking")
        consent.add_argument("--dry-run", action="store_true", help="Only show the plan")

    report_parser = subparsers.add_parser(
        "report", help="Summarize what tollbooth saw — and what it would have stopped"
    )
    source = report_parser.add_mutually_exclusive_group()
    source.add_argument("--log", help="Audit JSONL log (default: the shared log `init` writes)")
    source.add_argument("-c", "--config", help="Use this gateway config's audit.log")
    report_parser.add_argument("--json", action="store_true", help="Emit one JSON object")

    auth_parser = subparsers.add_parser(
        "auth", help="Manage OAuth credentials for HTTP upstreams (N2)"
    )
    auth_sub = auth_parser.add_subparsers(dest="auth_command", required=True)

    login_parser = auth_sub.add_parser(
        "login", help="Interactively authenticate an OAuth HTTP upstream (browser)"
    )
    login_parser.add_argument("server", help="Server name declared in the config")
    login_parser.add_argument("-c", "--config", required=True, help="Path to tollbooth.yaml")

    status_parser = auth_sub.add_parser(
        "status", help="Show stored OAuth credential status (never token values)"
    )
    status_parser.add_argument("-c", "--config", required=True, help="Path to tollbooth.yaml")

    logout_parser = auth_sub.add_parser(
        "logout", help="Delete stored OAuth credentials for a server"
    )
    logout_parser.add_argument("server", help="Server name")

    return parser


def build_gateway(
    config: GatewayConfig,
    audit_stream: TextIO,
    *,
    audit_key: bytes | None = None,
    audit_resume: tuple[int, str] | None = None,
) -> "Gateway":
    """Wire config into the runtime object graph (pipeline, upstreams, gateway).

    Stage order lives in build_interceptors — shared with the hook adapter.
    A broken plugin raises ConfigError here, before any upstream starts (R13).
    """
    from tollbooth.proxy import Gateway
    from tollbooth.upstream import build_upstream

    request_interceptors, result_interceptors = build_interceptors(config)
    pipeline = Pipeline(
        request_interceptors=request_interceptors,
        result_interceptors=result_interceptors,
        fail_open=(config.policy.failure_mode == "open"),
        observe=(config.mode == "observe"),
        audit=AuditLogger(
            audit_stream,
            key=audit_key,
            resume=audit_resume,
            record=config.audit.record,
            # File-aware mode: re-seed under flock if hook processes (R15)
            # appended since our last write, so one log stays one chain.
            path=config.audit.log,
        ),
    )
    upstreams = {name: build_upstream(name, spec) for name, spec in config.servers.items()}
    return Gateway(upstreams=upstreams, pipeline=pipeline)


async def _serve(
    config: GatewayConfig,
    audit_stream: TextIO,
    audit_key: bytes | None,
    audit_resume: tuple[int, str] | None,
) -> None:
    gateway = build_gateway(
        config, audit_stream, audit_key=audit_key, audit_resume=audit_resume
    )
    gateway.pipeline.audit.session_start(
        gateway_version=gateway_version(), config_digest=config_digest(config)
    )
    try:
        await gateway.start_upstreams()
        log.info("gateway up: %d upstream(s), %d rule(s)",
                 len(config.servers), len(config.policy.rules))
        if config.mode == "observe":
            # R16: never let an observe-mode deploy pass for an enforcing one.
            log.warning(
                "observe mode: nothing is blocked or redacted — decisions are only recorded"
            )
        # Make a misconfigured deploy visible: keyed vs unkeyed chain (key
        # itself is never logged).
        log.info(
            "audit chain mode: %s",
            "keyed (hmac-sha256)" if audit_key else "unkeyed (sha256)",
        )
        await gateway.run_stdio()
    finally:
        await gateway.aclose()


def _open_audit_stream(config: GatewayConfig, stack: ExitStack) -> TextIO:
    """Audit destination: append-mode JSONL file, or stderr when unset."""
    if config.audit.log is None:
        return sys.stderr
    try:
        return stack.enter_context(open(config.audit.log, "a", encoding="utf-8"))  # noqa: SIM115
    except OSError as exc:
        # Path-only message; OSError on open never echoes file contents.
        raise ConfigError(f"cannot open audit log {config.audit.log}: {exc}") from exc


def cmd_run(config_path: str) -> int:
    import anyio

    from tollbooth.upstream import UpstreamError

    config = load_config(config_path)
    # Seed the chain from an existing log BEFORE opening it for append, so the
    # chain spans gateway restarts (R8).
    audit_resume = tail_state(config.audit.log) if config.audit.log else None
    with ExitStack() as stack:
        audit_stream = _open_audit_stream(config, stack)
        try:
            anyio.run(_serve, config, audit_stream, audit_key_from_env(), audit_resume)
        except UpstreamError as exc:
            print(f"tollbooth: {exc}", file=sys.stderr)
            return 1
    return 0


def cmd_validate(config_path: str) -> int:
    config = load_config(config_path)
    # Validation covers plugins too: a config that imports is one that runs.
    load_plugins(config.plugins)
    dlp_state = (
        f"on ({len(config.dlp.overrides)} override(s))" if config.dlp.enabled else "off"
    )
    print(
        f"OK: mode={config.mode}, {len(config.servers)} server(s), "
        f"{len(config.policy.rules)} rule(s), default={config.policy.default}, "
        f"failure_mode={config.policy.failure_mode}, "
        f"dlp={dlp_state}, plugins={len(config.plugins)}"
    )
    return 0


def cmd_emit_config(config_path: str, claude_hooks: bool = False) -> int:
    emitted = emit_hooks_config(config_path) if claude_hooks else emit_client_config(config_path)
    print(json.dumps(emitted, indent=2))
    return 0


def cmd_import(client_config_path: str, output: str) -> int:
    out_path = Path(output)
    if out_path.exists():
        # Never clobber an existing gateway config — it IS the security boundary.
        raise ConfigError(f"refusing to overwrite existing {out_path}; move it first")
    config, skipped = import_client_config(client_config_path)
    try:
        # O_EXCL closes the check-then-write race; 0600 because the file may
        # carry env-block secrets copied from the client config.
        fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(render_starter_yaml(config))
    except OSError as exc:
        # Path-only message; OSError on open/write never echoes file contents.
        raise ConfigError(f"cannot write {out_path}: {exc}") from exc
    print(f"wrote {out_path}: {len(config.servers)} upstream server(s), dlp=on")
    for name in skipped:
        print(f"skipped {name!r}: entry has neither 'command' nor 'url'", file=sys.stderr)
    return 0


def cmd_audit_verify(log_path: str) -> int:
    key = audit_key_from_env()
    try:
        head = verify_chain(log_path, key=key)
    except AuditError as exc:
        # Tampered/unreadable log is a finding (exit 1), not a usage error (2).
        print(f"tollbooth: {exc}", file=sys.stderr)
        return 1
    if head.recovered:
        # Review B3: the links hold, but the log was damaged and a writer
        # restarted the chain after it — events may be missing at each point.
        # A finding (exit 1), never an OK. Line numbers only, never contents.
        for run in head.recovered:
            print(
                f"tollbooth: audit log has a gap: {run.skipped_lines} damaged line(s) at "
                f"line {run.line} of {log_path} were skipped and logging carried on; "
                "anything recorded in them is lost",
                file=sys.stderr,
            )
        print(
            f"tollbooth: the other {head.events} event(s) verify; to start a clean log, "
            "move this file aside",
            file=sys.stderr,
        )
        return 1
    mode = "hmac-sha256 (keyed)" if key else "sha256 (unkeyed)"
    if head.unsigned_legacy:
        print(
            f"tollbooth: note: the first {head.unsigned_legacy} event(s) predate per-line "
            "signatures (tollbooth 0.4.0 and earlier); they verify through the chain only",
            file=sys.stderr,
        )
    if head.seq is None:
        print(f"OK: 0 events, mode={mode}")
    else:
        print(
            f"OK: {head.events} event(s), head seq={head.seq} hash={head.digest}, "
            f"mode={mode}"
        )
        print(
            "record the head externally: a log truncated back to an earlier "
            "event still verifies",
            file=sys.stderr,
        )
    return 0


def cmd_audit_query(args: argparse.Namespace) -> int:
    try:
        matched = query_events(
            args.log,
            server=args.server,
            tool=args.tool,
            decision=args.decision,
            session=args.session,
            since=args.since,
            until=args.until,
        )
    except AuditError as exc:
        print(f"tollbooth: {exc}", file=sys.stderr)
        return 1
    for event in matched:
        print(json.dumps(event, ensure_ascii=False))
    return 0


def cmd_audit_replay(args: argparse.Namespace) -> int:
    try:
        print(replay_session(args.log, args.session))
    except AuditError as exc:
        print(f"tollbooth: {exc}", file=sys.stderr)
        return 1
    return 0


def _report_log_path(args: argparse.Namespace) -> Path:
    """--log, else the config's audit.log, else the shared default (R18)."""
    if args.log:
        return Path(args.log)
    if args.config:
        log_path = load_config(args.config).audit.log
        if log_path is None:
            raise ConfigError(
                f"{args.config} has no audit.log (events go to stderr) — nothing to report on"
            )
        return Path(log_path)
    return default_audit_log()


def _report_config_hint(
    args: argparse.Namespace, digests: tuple[str, ...]
) -> tuple[str | None, bool]:
    """(config path(s) to name, whether to show the enforce hint at all).

    With -c: that config, hinted only while it is still in observe mode — once
    the user flips to enforce, the log's observe-era findings are history.
    Without: configs in the default dir whose digest matches a session that had
    observed findings (the log records digests, never paths); failing a match,
    any config there still in observe mode. If every config there already
    enforces, no hint. With no configs there at all, a generic hint."""
    from tollbooth.onboard import show

    if args.config:
        path = Path(args.config)
        return show(path.resolve(), Path.home()), load_config(path).mode == "observe"
    matches, observing, loadable = [], [], 0
    for candidate in sorted(default_config_dir().glob("*.yaml")):
        if not candidate.is_file():
            continue  # a FIFO/dir named *.yaml would block or fail the read
        try:
            config = load_config(candidate)
        except ConfigError:
            continue  # a broken config can't be the one that produced the events
        loadable += 1
        if config.mode == "observe":
            observing.append(show(candidate, Path.home()))
            if config_digest(config) in digests:
                matches.append(show(candidate, Path.home()))
    # Falling back to "whatever observes" is only a fair guess when the log is
    # the shared default one those configs write to (Opus I3).
    using_default_log = not args.log or Path(args.log).resolve() == default_audit_log().resolve()
    named = matches or (observing if using_default_log else [])
    if named:
        return ", ".join(named), True
    if not using_default_log:
        return None, True  # a foreign log: generic hint, no guessing
    return None, loadable == 0


def cmd_report(args: argparse.Namespace) -> int:
    from dataclasses import replace

    from tollbooth.report import (
        Integrity,
        read_events_tolerant,
        render_json,
        render_text,
        summarize,
    )

    log_path = _report_log_path(args)
    if not log_path.exists():
        raise AuditError(
            f"no audit log at {log_path} — run your agent through tollbooth first"
        )
    try:
        head = verify_chain(log_path, key=audit_key_from_env())
        lost = sum(run.skipped_lines for run in head.recovered)
        detail = f"{head.events} event(s), head seq={head.seq}"
        if lost:
            detail += f"; {lost} damaged line(s) skipped where logging recovered (events lost)"
        integrity = Integrity(ok=not head.recovered, detail=detail)
    except AuditError as exc:
        # Location-only message (path/line/seq) — never event contents.
        integrity = Integrity(ok=False, detail=str(exc))
    # Tolerant read: a corrupted log is exactly when the report must still
    # speak (R18) — skipped lines are counted into the integrity section.
    events, unparsed = read_events_tolerant(log_path)
    integrity = replace(integrity, unparsed_lines=unparsed)
    summary = summarize(events)
    hint, show_hint = _report_config_hint(args, summary.observed_digests)
    rendered = (render_json if args.json else render_text)(
        summary, integrity, hint, show_hint=show_hint
    )
    sys.stdout.write(rendered if rendered.endswith("\n") else rendered + "\n")
    return 0 if integrity.ok else 1


def _consent(args: argparse.Namespace, question: str) -> bool | None:
    """True to apply; False if declined; None for a non-interactive refusal.
    These commands edit files outside the project, so the user always sees the
    plan first and must agree (or pass --yes)."""
    if args.yes:
        return True
    sys.stdout.flush()  # the plan must appear before any prompt or refusal
    if not sys.stdin.isatty():
        print("Re-run with --yes to apply (or --dry-run to only preview).", file=sys.stderr)
        return None
    answer = input(f"{question} [y/N] ")
    return answer.strip().lower() in ("y", "yes")


def cmd_init(args: argparse.Namespace) -> int:
    from tollbooth.onboard import (
        OnboardError,
        apply_plan,
        build_init_plan,
        render_plan,
        resolve_binary,
    )

    try:
        binary, install = resolve_binary(version=gateway_version())
        plan = build_init_plan(
            Path.home(), os.environ, binary=binary, install_cmd=install, only=args.client
        )
        print(render_plan(plan), end="")
        todo = [cp for cp in plan.clients if cp.status == "install"]
        # A refused client is something the user asked for that didn't happen:
        # the run exits 1 so scripts notice, even when other clients succeed.
        refused = any(cp.status in ("refuse", "broken") for cp in plan.clients)
        if not todo:
            print("Nothing to do.")
            return 1 if refused else 0
        if args.dry_run:
            return 0
        agreed = _consent(args, "Apply these changes?")
        if not agreed:
            if agreed is False:
                print("Nothing changed.")
            return 1
        for message in apply_plan(plan):
            print(message)
    except OnboardError as exc:
        for message in getattr(exc, "done", []):
            print(message)  # these clients WERE changed — never hide that
        print(f"tollbooth: {exc}", file=sys.stderr)
        return 2
    names = ", ".join(cp.client.name for cp in todo)
    print(
        f"\nNext: restart {names} so the change takes effect. Everything runs in "
        "observe mode — nothing is blocked yet.\nUse your agent for a while, then run "
        "`tollbooth report` to see what tollbooth would have caught."
    )
    return 1 if refused else 0


def cmd_uninstall(args: argparse.Namespace) -> int:
    from tollbooth.onboard import (
        OnboardError,
        apply_uninstall,
        build_uninstall_plan,
        render_uninstall_plan,
    )

    try:
        plan = build_uninstall_plan(Path.home(), os.environ, only=args.client)
        print(render_uninstall_plan(plan), end="")
        # Exit 1 whenever tollbooth may still be wired: a refused client, or
        # stale hooks from an earlier init that this run couldn't remove.
        refused = any(
            cp.status == "refuse" or cp.leftover_stale for cp in plan.clients
        )
        if not any(cp.status == "remove" for cp in plan.clients):
            print("Nothing to remove.")
            return 1 if refused else 0
        if args.dry_run:
            return 0
        agreed = _consent(args, "Remove tollbooth from these clients?")
        if not agreed:
            if agreed is False:
                print("Nothing changed.")
            return 1
        for message in apply_uninstall(plan):
            print(message)
    except OnboardError as exc:
        for message in getattr(exc, "done", []):
            print(message)
        print(f"tollbooth: {exc}", file=sys.stderr)
        return 2
    print("Restart those clients so the change takes effect.")
    return 1 if refused else 0


def _oauth_upstream(config: GatewayConfig, server: str) -> HttpUpstreamConfig:
    """Resolve an OAuth-configured HTTP upstream by name, or raise ConfigError."""
    spec = config.servers.get(server)
    if spec is None:
        raise ConfigError(f"no server named {server!r} in the config")
    if not isinstance(spec, HttpUpstreamConfig) or spec.auth is None:
        raise ConfigError(f"server {server!r} is not an OAuth HTTP upstream")
    return spec


def cmd_auth_login(server: str, config_path: str) -> int:
    import anyio

    from tollbooth.oauth import OAuthFlowError, perform_login

    config = load_config(config_path)
    spec = _oauth_upstream(config, server)
    try:
        anyio.run(perform_login, server, spec.url, spec.auth)
    except OAuthFlowError as exc:
        # OAuthFlowError messages are sanitized (no codes/tokens) — safe to show.
        print(f"tollbooth: login failed for {server!r}: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001 - type only; never echo a raw error
        print(
            f"tollbooth: login failed for {server!r} ({type(exc).__name__})",
            file=sys.stderr,
        )
        return 1
    print(f"tollbooth: authenticated {server!r}; token stored.")
    return 0


def cmd_auth_status(config_path: str) -> int:
    from tollbooth.oauth import FileTokenStorage

    config = load_config(config_path)
    oauth_servers = [
        name
        for name, spec in config.servers.items()
        if isinstance(spec, HttpUpstreamConfig) and spec.auth is not None
    ]
    if not oauth_servers:
        print("No OAuth-configured upstreams.")
        return 0
    for name in oauth_servers:
        info = FileTokenStorage(name, strict=False).describe()
        if info is None:
            print(f"{name}: not authenticated (run `tollbooth auth login {name}`)")
        else:
            refresh = "yes" if info["has_refresh_token"] else "no"
            print(
                f"{name}: token stored (obtained {info['obtained_at']}, "
                f"expires_in {info['expires_in']}s, refresh: {refresh})"
            )
    return 0


def cmd_auth_logout(server: str) -> int:
    from tollbooth.oauth import FileTokenStorage

    removed = FileTokenStorage(server, strict=False).delete()
    if removed:
        print(f"tollbooth: removed stored credentials for {server!r}.")
    else:
        print(f"tollbooth: no stored credentials for {server!r}.")
    return 0


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        # Gateway logs go to stderr: stdout is the MCP transport.
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    try:
        if args.command == "import":
            code = cmd_import(args.client_config, args.output)
        elif args.command == "hook":
            # run_hook handles its own failures: any error becomes a blocking
            # JSON verdict on stdout (fail-closed), never a bare exit code.
            code = run_hook(args.hook_command, args.config, sys.stdin, sys.stdout)
        elif args.command == "emit-config":
            code = cmd_emit_config(args.config, claude_hooks=args.claude_hooks)
        elif args.command == "audit":
            audit_commands = {
                "verify": lambda a: cmd_audit_verify(a.log),
                "query": cmd_audit_query,
                "replay": cmd_audit_replay,
            }
            code = audit_commands[args.audit_command](args)
        elif args.command == "init":
            code = cmd_init(args)
        elif args.command == "uninstall":
            code = cmd_uninstall(args)
        elif args.command == "report":
            code = cmd_report(args)
        elif args.command == "auth":
            auth_commands = {
                "login": lambda a: cmd_auth_login(a.server, a.config),
                "status": lambda a: cmd_auth_status(a.config),
                "logout": lambda a: cmd_auth_logout(a.server),
            }
            code = auth_commands[args.auth_command](args)
        else:
            commands = {"run": cmd_run, "validate": cmd_validate}
            code = commands[args.command](args.config)
    except (ConfigError, AuditError) as exc:
        print(f"tollbooth: {exc}", file=sys.stderr)
        sys.exit(2)
    sys.exit(code)


if __name__ == "__main__":
    main()
