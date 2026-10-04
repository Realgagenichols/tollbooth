"""`tollbooth init` / `uninstall` (R17, R19): wire installed clients to tollbooth.

Claude Code is wired with PreToolUse/PostToolUse hooks — they see its built-in
tools AND every MCP tool — and its `~/.claude.json` is never touched (Claude
Code rewrites that file constantly, and wrapping its servers would rename
every MCP tool). Claude Desktop and Cursor have no tool-call hook surface, so
their `mcpServers` move behind the gateway.

These functions write users' real config files, so every write is: previewed
(the plan), consented to (the CLI), backed up, atomic, symlink-preserving, and
compare-and-swap against concurrent writers. `uninstall` is an inverse
transform — it removes exactly what `init` added and keeps later user edits.
Every function takes `home`/`env` explicitly so tests drive a sandbox.
"""

import contextlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from tollbooth.audit import _safe
from tollbooth.config import (
    UpstreamConfig,
    _gateway_command,
    _route_server_entry,
    config_dir_for,
)
from tollbooth.hook import hook_entries, parse_hook_command
from tollbooth.starter import render_starter_config

GATEWAY_KEY = "tollbooth"
DISTRIBUTION = "mcp-tollbooth"


class OnboardError(Exception):
    """A user-facing init/uninstall failure. Messages carry paths and names,
    never file contents (client configs hold env-block secrets)."""


class PartialApplyError(OnboardError):
    """Some clients were changed before another failed: `done` says which, so
    the user is never told "failed" about a client that is now live."""

    def __init__(self, message: str, done: list[str]):
        super().__init__(message)
        self.done = done


def _private_dir(path: Path) -> None:
    """Create (or tighten) a directory holding secret-bearing files to 0700."""
    try:
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(path, 0o700)
    except OSError as exc:
        raise OnboardError(f"cannot prepare {path}: {exc.strerror}") from exc


@dataclass(frozen=True)
class Client:
    name: str  # claude-code | claude-desktop | cursor
    kind: Literal["hooks", "gateway"]
    path: Path  # settings.json (hooks) or the MCP config (gateway)


def detect_clients(
    home: Path, env: Mapping[str, str], platform: str = sys.platform
) -> list[Client]:
    """Clients present on this machine. Claude Code counts as present when its
    config DIRECTORY exists — a missing settings.json is created on init."""
    clients: list[Client] = []
    claude_dir = home / ".claude"
    override = env.get("CLAUDE_CONFIG_DIR") or ""
    if override.startswith("~/"):
        claude_dir = home / override[2:]
    elif os.path.isabs(override):
        claude_dir = Path(override)
    elif override:
        # Relative: we can't know what Claude Code resolves it against. Report
        # the client (planners refuse it) rather than silently wiring ~/.claude.
        clients.append(Client("claude-code", "hooks", Path(override) / "settings.json"))
        claude_dir = None
    if claude_dir is not None and claude_dir.is_dir():
        clients.append(Client("claude-code", "hooks", claude_dir / "settings.json"))
    desktop = None
    if platform == "darwin":
        desktop = (
            home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
        )
    elif platform.startswith("linux"):
        # Official Linux beta since 2026-06-30. The path isn't in Anthropic's
        # docs; detection is existence-gated, so a wrong guess means "not found".
        xdg = env.get("XDG_CONFIG_HOME") or ""
        base = Path(xdg) if os.path.isabs(xdg) else home / ".config"
        desktop = base / "Claude" / "claude_desktop_config.json"
    if desktop is not None and desktop.is_file():
        clients.append(Client("claude-desktop", "gateway", desktop))
    cursor = home / ".cursor" / "mcp.json"
    if cursor.is_file():
        clients.append(Client("cursor", "gateway", cursor))
    return clients


# -- safe writes -------------------------------------------------------------------


def _load_json_object(raw: bytes, path: Path) -> dict:
    if not raw.strip():
        return {}
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError) as exc:  # incl. UnicodeDecodeError
        raise OnboardError(f"{path} is not valid JSON; leaving it untouched") from exc
    if not isinstance(data, dict):
        raise OnboardError(f"{path} is not a JSON object; leaving it untouched")
    try:
        json.dumps(data, allow_nan=False)
    except ValueError as exc:  # 1e400 parses as inf: we could never write it back
        raise OnboardError(f"{path} holds a number JSON can't represent") from exc
    return data


def _same_json(raw: bytes, data: dict) -> bool:
    try:
        return json.loads(raw.decode("utf-8")) == data
    except (ValueError, RecursionError):
        return False


def _read_bytes(path: Path) -> bytes | None:
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise OnboardError(f"cannot read {path}: {exc.strerror}") from exc


def write_json_atomic(
    path: Path,
    transform: Callable[[dict], dict],
    *,
    retries: int = 3,
    exact_bytes: bytes | None = None,
) -> None:
    """Apply `transform` to the JSON object in `path`, safely.

    Writes go to the symlink's real target (dotfile managers keep their link),
    via a temp file in the target's own directory + os.replace (atomic),
    preserving mode bits. Immediately before the replace the file is re-read:
    if another writer changed it, we start over (compare-and-swap, P8) and give
    up after `retries` attempts, leaving the file untouched.

    exact_bytes (uninstall): when the transformed object equals the JSON in
    these bytes, write them verbatim — the user's original formatting comes
    back, not our re-serialization.
    """
    target = path.resolve()
    for _ in range(retries):
        before = _read_bytes(target)
        data = transform(_load_json_object(before or b"", target))
        try:
            text = json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False)
        except ValueError as exc:  # a non-finite number would write invalid JSON
            raise OnboardError(f"{path} holds a number JSON can't represent") from exc
        payload = (text + "\n").encode("utf-8")
        if exact_bytes is not None and _same_json(exact_bytes, data):
            payload = exact_bytes
        tmp = None
        try:
            mode = target.stat().st_mode & 0o7777 if before is not None else 0o600
            target.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(
                dir=target.parent, prefix=f".{target.name}.", suffix=".tmp"
            )
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
            os.chmod(tmp, mode)
            if _read_bytes(target) != before:
                continue  # someone else wrote since we read — redo on their version
            os.replace(tmp, target)
            tmp = None
            return
        except FileNotFoundError:
            continue  # vanished mid-flight (concurrent delete): re-read and retry
        except OSError as exc:
            raise OnboardError(f"cannot write {path}: {exc.strerror}") from exc
        finally:
            if tmp is not None:
                with contextlib.suppress(OSError):
                    os.unlink(tmp)
    raise OnboardError(
        f"{path} changed while tollbooth was updating it ({retries} attempts); "
        "close the client and try again"
    )


def backup(path: Path, client: str, backup_dir: Path) -> Path:
    """Copy `path` to `backup_dir/<client>-<UTC timestamp>.json`, mode 0600
    (client configs carry env-block secrets). Never overwrites a backup."""
    _private_dir(backup_dir)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    data = _read_bytes(path.resolve())
    if data is None:
        raise OnboardError(f"cannot back up {path}: it no longer exists")
    for n in range(100):
        # Fixed-width counter: names sort chronologically, ties included.
        name = f"{client}-{stamp}-{n:02d}.json"
        dest = backup_dir / name
        try:
            fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            continue
        except OSError as exc:
            raise OnboardError(f"cannot back up {path}: {exc.strerror}") from exc
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        return dest
    raise OnboardError(f"cannot create a backup of {path} in {backup_dir}")


def _latest_backup(client: str, backup_dir: Path) -> Path | None:
    # `<client>-<stamp>-<NN>.json` sorts chronologically (fixed widths).
    candidates = sorted(backup_dir.glob(f"{client}-*.json")) if backup_dir.is_dir() else []
    return candidates[-1] if candidates else None


# -- the binary the client will run ------------------------------------------------


def resolve_binary(
    *,
    prefix: Path | str = sys.prefix,
    env: Mapping[str, str] = os.environ,
    version: str,
    run: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> tuple[str, list[str] | None]:
    """(absolute tollbooth binary for client configs, install command or None).

    A hook whose binary has vanished is a NON-blocking error in Claude Code, so
    tollbooth would silently stop working. `uvx` runs from the uv cache, which
    `uv cache clean` deletes — so from there, plan a persistent
    `uv tool install` of this exact version and point clients at its bin dir.
    """
    uv = env.get("UV") or shutil.which("uv")
    cache = None
    if uv:
        try:
            out = run(
                [uv, "cache", "dir"], capture_output=True, text=True, check=True, env=dict(env)
            )
            cache = Path(out.stdout.strip())
        except (OSError, subprocess.CalledProcessError):
            cache = None
    if cache is None:
        cache = Path(env.get("UV_CACHE_DIR") or Path.home() / ".cache" / "uv")
    if not Path(prefix).resolve().is_relative_to(cache.resolve()):
        binary = _gateway_command()
        if not os.path.isabs(binary):
            # A bare name would depend on the client's PATH (GUI apps have a
            # minimal one) — R17 requires a stable absolute path.
            raise OnboardError(
                "cannot find an absolute path to the tollbooth binary; install it with "
                "`uv tool install mcp-tollbooth` and run `tollbooth init` again"
            )
        return binary, None
    if not uv:
        raise OnboardError("running from the uv cache but `uv` was not found to install tollbooth")
    if version in ("", "unknown"):
        raise OnboardError("cannot determine the running tollbooth version to install")
    try:
        out = run(
            [uv, "tool", "dir", "--bin"], capture_output=True, text=True, check=True,
            env=dict(env),
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        raise OnboardError(f"`uv tool dir --bin` failed ({type(exc).__name__})") from exc
    bin_dir = Path(out.stdout.strip())
    installed = _installed_tool_version(uv, env, run)
    if installed is not None and _version_key(installed) > _version_key(version):
        # A pinned old `uvx --from mcp-tollbooth==X` would otherwise silently
        # replace the newer tool every client points at (adjudicated D2).
        raise OnboardError(
            f"tollbooth {installed} is already installed, newer than this {version}; "
            "run `tollbooth init` with the installed one instead"
        )
    install = [uv, "tool", "install", "--compile-bytecode", f"{DISTRIBUTION}=={version}"]
    return str(bin_dir / "tollbooth"), install


def _installed_tool_version(
    uv: str, env: Mapping[str, str], run: Callable[..., subprocess.CompletedProcess]
) -> str | None:
    """Version of an existing `uv tool install mcp-tollbooth`, or None."""
    try:
        out = run([uv, "tool", "list"], capture_output=True, text=True, check=True,
                  env=dict(env))
    except (OSError, subprocess.CalledProcessError):
        return None  # can't tell: fall through to the pinned install
    match = re.search(rf"^{re.escape(DISTRIBUTION)} v(\S+)", out.stdout or "", re.MULTILINE)
    return match.group(1) if match else None


def _version_key(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in re.findall(r"\d+", version))


# -- init --------------------------------------------------------------------------

Status = Literal["install", "already", "broken", "skip", "refuse"]


@dataclass
class ClientPlan:
    client: Client
    status: Status
    reason: str
    config_path: Path
    servers: dict[str, UpstreamConfig] = field(default_factory=dict)  # to gateway
    wrapped: list[str] = field(default_factory=list)
    kept: list[tuple[str, str]] = field(default_factory=list)  # (name, why)
    # A config from an earlier init (uninstall keeps it) is reused, never
    # overwritten — it may hold the user's policy edits.
    reuse_config: bool = False


def show(path: Path, home: Path) -> str:
    """Display form: `~/...` under the home directory (plans are read by people)."""
    try:
        return f"~/{path.relative_to(home)}"
    except ValueError:
        return str(path)


@dataclass
class InitPlan:
    home: Path
    binary: str
    install_cmd: list[str] | None
    config_dir: Path
    audit_log: Path
    clients: list[ClientPlan]


def _gateway_target(entry: object) -> tuple[str, Path] | None:
    """(binary, config path) of a `tollbooth` gateway entry (`run -c <path>`)."""
    if not isinstance(entry, dict) or not isinstance(entry.get("args"), list):
        return None
    args = entry["args"]
    if len(args) == 3 and args[:2] == ["run", "-c"] and isinstance(args[2], str):
        command = entry.get("command")
        return (command if isinstance(command, str) else ""), Path(args[2])
    return None


def _tollbooth_hooks(settings: dict) -> list[tuple[str, Path, str]]:
    """Every tollbooth adapter hook in settings: (kind, config path, binary)."""
    found = []
    hooks = settings.get("hooks")
    for groups in hooks.values() if isinstance(hooks, dict) else []:
        for group in groups if isinstance(groups, list) else []:
            inner = group.get("hooks") if isinstance(group, dict) else None
            for hook in inner if isinstance(inner, list) else []:
                parsed = parse_hook_command(hook.get("command") if isinstance(hook, dict) else None)
                if parsed:
                    found.append(parsed)
    return found


def _load_existing(config_path: Path, home: Path):
    """(GatewayConfig, "") for a loadable existing config, else (None, why)."""
    from tollbooth.config import ConfigError, load_config

    where = show(config_path, home)
    if not config_path.exists():
        return None, f"{where} is missing"
    try:
        return load_config(config_path), ""
    except ConfigError as exc:
        return None, f"{where} exists but can't be loaded ({exc}); fix or rename it"


_REPAIR = "; to repair, run `tollbooth uninstall`, then `tollbooth init`"


def _is_init_style(path: Path, client: str) -> bool:
    """A `<dir>/tollbooth/<client>.yaml` path — what SOME init wrote, possibly
    under a different XDG_CONFIG_HOME. Anything else was wired by hand."""
    return path.parent.name == "tollbooth" and path.name == f"{client}.yaml"


def _not_ours_reason(paths: list[Path], client: str, home: Path) -> str:
    stale = [p for p in paths if _is_init_style(p, client)]
    if stale:
        where = ", ".join(sorted({show(p, home) for p in stale}))
        return (
            f"already wired by an earlier `tollbooth init` to {where} (a different "
            "XDG_CONFIG_HOME); run `tollbooth uninstall` with that XDG_CONFIG_HOME first"
        )
    where = ", ".join(sorted({show(p, home) for p in paths}))
    return f"already wired by hand to {where}; remove those hooks first, or leave it as is"


def _wiring_problem(binary: str, config_path: Path, home: Path) -> str | None:
    """Why an already-wired client would NOT actually work, or None. A hook
    whose config doesn't load fails closed on every tool call; a hook whose
    binary is gone is a silent no-op — neither is "already protected"."""
    if not (os.path.isabs(binary) and os.access(binary, os.X_OK)):
        return f"the tollbooth binary it runs ({binary}) is missing or not executable"
    config, why = _load_existing(config_path, home)
    return None if config is not None else why


# Client-side interpolation the gateway does not perform (Cursor/VS Code style).
# tollbooth itself only expands `${NAME}` in HTTP header values.
_CLIENT_VAR = re.compile(r"\$\{")
_TOLLBOOTH_HEADER_VAR = re.compile(r"^\$\{[A-Za-z_]\w*\}$")


def _uses_client_interpolation(entry: dict) -> bool:
    for key in ("command", "url"):
        value = entry.get(key)
        if isinstance(value, str) and _CLIENT_VAR.search(value):
            return True
    for value in entry.get("args") or []:
        if isinstance(value, str) and _CLIENT_VAR.search(value):
            return True
    env = entry.get("env")
    for value in env.values() if isinstance(env, dict) else []:
        if isinstance(value, str) and _CLIENT_VAR.search(value):
            return True
    headers = entry.get("headers")
    for value in headers.values() if isinstance(headers, dict) else []:
        if isinstance(value, str):
            refs = re.findall(r"\$\{[^}]*\}", value)
            if any(not _TOLLBOOTH_HEADER_VAR.match(ref) for ref in refs):
                return True
    return False


def _plan_hooks_client(client: Client, config_path: Path, home: Path) -> ClientPlan:
    raw = _read_bytes(client.path)
    settings = _load_json_object(raw or b"", client.path)
    hooks = settings.get("hooks")
    if hooks is not None and (
        not isinstance(hooks, dict) or not all(isinstance(v, list) for v in hooks.values())
    ):
        # Rewriting it would drop content we don't understand.
        return ClientPlan(
            client, "refuse",
            f"the hooks block in {show(client.path, home)} isn't the expected shape; "
            "fix it or wire tollbooth by hand", config_path,
        )
    found = _tollbooth_hooks(settings)
    ours = [h for h in found if h[1] == config_path]
    others = [path for _, path, _ in found if path != config_path]
    if others:
        # Stacking a second pair would evaluate every tool call twice under
        # two policies — and a stale pair would survive our uninstall.
        return ClientPlan(
            client, "refuse", _not_ours_reason(others, client.name, home), config_path
        )
    kinds = {kind for kind, _, _ in ours}
    if kinds == {"pre", "post"}:
        for _, _, binary in ours:
            problem = _wiring_problem(binary, config_path, home)
            if problem:
                return ClientPlan(client, "broken", problem + _REPAIR, config_path)
        return ClientPlan(client, "already", "already protected", config_path)
    plan = ClientPlan(client, "install", "hooks on every tool call (built-in and MCP)",
                      config_path)
    if config_path.exists():
        config, why = _load_existing(config_path, home)
        if config is None:
            plan.status, plan.reason = "refuse", why
        else:
            plan.reuse_config = True  # hooks need no servers: any loadable config fits
    return plan


def _plan_gateway_client(client: Client, config_path: Path, home: Path) -> ClientPlan:
    data = _load_json_object(_read_bytes(client.path) or b"", client.path)
    entries = data.get("mcpServers")
    entries = entries if isinstance(entries, dict) else {}
    existing = entries.get(GATEWAY_KEY)
    if existing is not None:
        target = _gateway_target(existing)
        if target is not None and target[1] == config_path:
            problem = _wiring_problem(target[0], config_path, home)
            if problem:
                return ClientPlan(client, "broken", problem + _REPAIR, config_path)
            return ClientPlan(client, "already", "already protected", config_path)
        return ClientPlan(
            client, "refuse",
            f"a server named {GATEWAY_KEY!r} already exists in {show(client.path, home)} "
            "and doesn't point at this setup", config_path,
        )
    plan = ClientPlan(client, "install", "", config_path)
    plan.servers, plan.kept = _classify_entries(entries)
    plan.wrapped = list(plan.servers)
    if not plan.wrapped:
        plan.status, plan.reason = "skip", "no MCP servers that the gateway can wrap"
        return plan
    plan.reason = f"{len(plan.wrapped)} MCP server(s) move behind the gateway"
    if config_path.exists():
        config, why = _load_existing(config_path, home)
        if config is None:
            plan.status, plan.reason = "refuse", why
        elif _same_servers(config.servers, plan.servers):
            plan.reuse_config = True
        else:
            # Reusing it would drop tools the client has now, or relaunch stale
            # definitions (an old binary, a rotated-away token).
            plan.status = "refuse"
            plan.reason = (
                f"{show(config_path, home)} is from an earlier setup whose servers are "
                f"different from what {client.name} has now; rename or delete it to start fresh"
            )
    return plan


_HTTP_TYPES = ("http", "streamable-http", "streamableHttp")


def _classify_entries(
    entries: Mapping[str, object],
) -> tuple[dict[str, UpstreamConfig], list[tuple[str, str]]]:
    """Split client server entries into (gateway-able servers, kept + why).
    The ONE classifier: init uses it to decide what moves, and uninstall falls
    back to it to know what init moved when the gateway config is unreadable."""
    servers: dict[str, UpstreamConfig] = {}
    kept: list[tuple[str, str]] = []
    for name, entry in entries.items():
        if name == GATEWAY_KEY:
            continue
        if not isinstance(entry, dict):
            kept.append((name, "not a server entry"))
        elif entry.get("disabled") is True:
            kept.append((name, "disabled"))
        elif entry.get("type") == "sse":
            kept.append((name, "SSE transport is not supported by the gateway"))
        elif _uses_client_interpolation(entry):
            # The gateway would pass `${env:X}` through literally — a silent
            # auth/launch failure. Leave it with the client, which expands it.
            kept.append((name, "uses client-side ${...} interpolation"))
        elif "url" in entry and entry.get("type") not in _HTTP_TYPES:
            # Cursor doesn't document how it picks SSE vs streamable HTTP for
            # an untyped url, and the gateway only speaks the latter
            # (adjudicated D1): leave it with the client unless declared.
            kept.append((name, 'transport not declared; add "type": "http" to protect it'))
        else:
            # `type` is the client's transport hint; the gateway classifies by
            # field presence and rejects unknown keys.
            spec = {k: v for k, v in entry.items() if k != "type"}
            try:
                servers[name] = _route_server_entry(name, spec)
            except ValueError as exc:
                # Sanitized (no values): _route_server_entry renders location/type only.
                kept.append((name, f"cannot gateway it ({exc})"))
    return servers, kept


def _same_servers(a: Mapping[str, UpstreamConfig], b: Mapping[str, UpstreamConfig]) -> bool:
    """Same names AND same validated definitions (command, args, env, url, ...)."""
    return set(a) == set(b) and all(
        a[name].model_dump(mode="json") == b[name].model_dump(mode="json") for name in a
    )


def build_init_plan(
    home: Path,
    env: Mapping[str, str],
    *,
    binary: str,
    install_cmd: list[str] | None = None,
    only: str | None = None,
    platform: str = sys.platform,
) -> InitPlan:
    config_dir = config_dir_for(home, env)
    clients = detect_clients(home, env, platform)
    if only is not None:
        clients = [c for c in clients if c.name == only]
        if not clients:
            raise OnboardError(f"client {only!r} was not found on this machine")
    plans = []
    for client in clients:
        config_path = config_dir / f"{client.name}.yaml"
        planner = _plan_hooks_client if client.kind == "hooks" else _plan_gateway_client
        if not client.path.is_absolute():
            plans.append(ClientPlan(
                client, "refuse",
                "CLAUDE_CONFIG_DIR is a relative path; set it to an absolute path", config_path,
            ))
            continue
        try:
            plans.append(planner(client, config_path, home))
        except OnboardError as exc:
            # One unreadable client file must not cost the OTHER clients
            # their protection: refuse just this one (it is left untouched).
            plans.append(ClientPlan(client, "refuse", str(exc), config_path))
    return InitPlan(
        home=home,
        binary=binary,
        install_cmd=install_cmd if any(p.status == "install" for p in plans) else None,
        config_dir=config_dir,
        audit_log=config_dir / "audit.jsonl",
        clients=plans,
    )


def render_plan(plan: InitPlan) -> str:
    lines = []
    if not plan.clients:
        return "No supported clients found (Claude Code, Claude Desktop, Cursor).\n"
    if plan.install_cmd:
        lines.append(f"Install tollbooth persistently: {' '.join(plan.install_cmd)}")
    for cp in plan.clients:
        name = cp.client.name
        wrapped = ", ".join(_safe(n) for n in cp.wrapped)
        if cp.status == "install":
            suffix = " (experimental: not yet verified against Cursor itself)" if (
                name == "cursor") else ""
            lines.append(f"{name}: {cp.reason}{suffix}")
            if cp.reuse_config:
                lines.append(f"  reuse   {show(cp.config_path, plan.home)}  (your existing config)")
            else:
                lines.append(f"  create  {show(cp.config_path, plan.home)}  (observe mode)")
            lines.append(f"  modify  {show(cp.client.path, plan.home)}  (backed up first)")
            if cp.wrapped:
                lines.append(f"  protect {wrapped}")
        else:
            label = {
                "already": "already protected", "broken": "wired but broken",
                "skip": "skipped", "refuse": "refused",
            }
            detail = "" if cp.status == "already" else f" — {cp.reason}"
            lines.append(f"{name}: {label[cp.status]}{detail}")
        for kept, why in cp.kept:
            # Server names come from the user's file: escape before showing them
            # in the plan they are approving (Pattern 13).
            lines.append(f"  not protected: {_safe(kept)} ({why})")
    if any(cp.status == "install" for cp in plan.clients):
        lines.append(f"Audit log: {show(plan.audit_log, plan.home)}")
    if any(cp.client.name == "cursor" for cp in plan.clients):
        lines.append(
            "Note: Cursor also runs Claude Code's hooks (~/.claude/settings.json). "
            "tollbooth's Claude Code rules don't recognize Cursor's tool names yet, "
            "so for Cursor count on the gateway only."
        )
    return "\n".join(lines) + "\n"


def _write_new_private(path: Path, text: str) -> None:
    _private_dir(path.parent)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as exc:
        # Never clobber a gateway config — it IS the security boundary.
        raise OnboardError(f"{path} already exists; refusing to overwrite it") from exc
    except OSError as exc:
        raise OnboardError(f"cannot create {path}: {exc.strerror}") from exc
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)


def _add_hooks(settings: dict, binary: str, config_path: Path) -> dict:
    hooks = settings.get("hooks")
    hooks = dict(hooks) if isinstance(hooks, dict) else {}
    present = {kind for kind, path, _ in _tollbooth_hooks(settings) if path == config_path}
    for event, groups in hook_entries(binary, config_path).items():
        kind = "pre" if event == "PreToolUse" else "post"
        if kind in present:
            continue  # a partial earlier install: add only what's missing
        current = hooks.get(event)
        hooks[event] = (list(current) if isinstance(current, list) else []) + groups
    return {**settings, "hooks": hooks}


def _move_servers(data: dict, plan: ClientPlan, binary: str) -> dict:
    entries = data.get("mcpServers")
    entries = entries if isinstance(entries, dict) else {}
    if GATEWAY_KEY in entries:
        raise OnboardError(f"{plan.client.path} gained a {GATEWAY_KEY!r} server meanwhile")
    kept = {k: v for k, v in entries.items() if k not in plan.wrapped}
    kept[GATEWAY_KEY] = {"command": binary, "args": ["run", "-c", str(plan.config_path)]}
    return {**data, "mcpServers": kept}


def apply_plan(
    plan: InitPlan, *, run: Callable[..., object] = subprocess.run
) -> list[str]:
    """Execute an InitPlan. Returns user-facing messages. Per client: write the
    gateway config (O_EXCL), back up the client file, then transform it; if the
    client write fails, the just-created config is removed so a re-run works."""
    todo = [cp for cp in plan.clients if cp.status == "install"]
    if not todo:
        return ["Nothing to do."]
    if plan.install_cmd:
        try:
            run(plan.install_cmd, check=True)
        except (OSError, subprocess.CalledProcessError) as exc:
            raise OnboardError(f"installing tollbooth failed ({type(exc).__name__})") from exc
    messages: list[str] = []
    backups = plan.config_dir / "backups"
    for cp in todo:
        try:
            _apply_client(plan, cp, backups)
        except OnboardError as exc:
            if messages:
                raise PartialApplyError(f"{cp.client.name}: {exc}", messages) from exc
            raise
        messages.append(f"{cp.client.name}: protected")
    return messages


def _apply_client(plan: InitPlan, cp: ClientPlan, backups: Path) -> None:
    """Write the gateway config (unless reused), back up, transform the client
    file. A failure removes a config WE just created, so a re-run works."""
    if not cp.reuse_config:
        servers = cp.servers if cp.client.kind == "gateway" else {}
        _write_new_private(
            cp.config_path, render_starter_config(servers=servers, audit_log=plan.audit_log)
        )
    try:
        if cp.client.path.exists():
            backup(cp.client.path, cp.client.name, backups)
        if cp.client.kind == "hooks":
            write_json_atomic(
                cp.client.path, lambda d, cp=cp: _add_hooks(d, plan.binary, cp.config_path)
            )
        else:
            write_json_atomic(
                cp.client.path, lambda d, cp=cp: _move_servers(d, cp, plan.binary)
            )
    except Exception:
        if not cp.reuse_config:  # only ever remove a config WE just created
            cp.config_path.unlink(missing_ok=True)
        raise


# -- uninstall ---------------------------------------------------------------------

UninstallStatus = Literal["remove", "absent", "refuse"]


@dataclass
class UninstallClientPlan:
    client: Client
    status: UninstallStatus
    reason: str
    restore: dict[str, object] = field(default_factory=dict)  # gateway: entries to put back
    # Hooks from an earlier init under another XDG_CONFIG_HOME that this run
    # can't safely remove: reported after removal, and the command exits 1.
    leftover_stale: list[Path] = field(default_factory=list)
    note: str = ""  # e.g. hand-wired hooks left alone


@dataclass
class UninstallPlan:
    home: Path
    config_dir: Path
    clients: list[UninstallClientPlan]


def _ours(command: object, config_dir: Path) -> bool:
    parsed = parse_hook_command(command)
    return parsed is not None and parsed[1].parent == config_dir


def _outside_reason(paths: list[Path], config_dir: Path, home: Path) -> str:
    where = ", ".join(sorted({show(p, home) for p in paths}))
    return (
        f"wired to a tollbooth config outside {show(config_dir, home)} ({where}); "
        "set XDG_CONFIG_HOME back to what it was at init, or remove it by hand"
    )


def _remove_hooks(settings: dict, config_dir: Path) -> dict:
    hooks = settings.get("hooks")
    if not isinstance(hooks, dict):
        return settings
    cleaned: dict = {}
    for event, groups in hooks.items():
        if not isinstance(groups, list):
            cleaned[event] = groups
            continue
        new_groups = []
        for group in groups:
            inner = group.get("hooks") if isinstance(group, dict) else None
            if not isinstance(inner, list):
                new_groups.append(group)
                continue
            kept = [
                h for h in inner
                if not (isinstance(h, dict) and _ours(h.get("command"), config_dir))
            ]
            if kept:
                new_groups.append({**group, "hooks": kept} if len(kept) != len(inner) else group)
        if new_groups or not groups:
            cleaned[event] = new_groups
    result = dict(settings)
    if cleaned:
        result["hooks"] = cleaned
    else:
        result.pop("hooks", None)
    return result


def build_uninstall_plan(
    home: Path, env: Mapping[str, str], platform: str = sys.platform, *, only: str | None = None
) -> UninstallPlan:
    config_dir = config_dir_for(home, env)
    clients = detect_clients(home, env, platform)
    if only is not None:
        clients = [c for c in clients if c.name == only]
        if not clients:
            raise OnboardError(f"client {only!r} was not found on this machine")
    plans = []
    for client in clients:
        if not client.path.is_absolute():
            plans.append(UninstallClientPlan(
                client, "refuse",
                "CLAUDE_CONFIG_DIR is a relative path; set it to an absolute path"))
            continue
        try:
            data = _load_json_object(_read_bytes(client.path) or b"", client.path)
        except OnboardError as exc:
            plans.append(UninstallClientPlan(client, "refuse", str(exc)))
            continue
        if client.kind == "hooks":
            after = _remove_hooks(data, config_dir)
            left = [path for _, path, _ in _tollbooth_hooks(after)]
            stale = sorted({p for p in left if _is_init_style(p, client.name)})
            hand = sorted({p for p in left if not _is_init_style(p, client.name)})
            note = (
                "also wired by hand to " + ", ".join(show(p, home) for p in hand)
                + " (left alone)" if hand else ""
            )
            if after != data:
                plans.append(UninstallClientPlan(
                    client, "remove", "remove tollbooth hooks", leftover_stale=stale, note=note))
            elif stale:  # e.g. XDG_CONFIG_HOME changed since init: say so, loudly
                plans.append(UninstallClientPlan(
                    client, "refuse", _outside_reason(stale, config_dir, home)))
            else:
                plans.append(UninstallClientPlan(
                    client, "absent",
                    f"not installed by init; {note}" if note else "not installed"))
            continue
        entries = data.get("mcpServers") if isinstance(data.get("mcpServers"), dict) else {}
        target = _gateway_target(entries.get(GATEWAY_KEY))
        if target is None:
            plans.append(UninstallClientPlan(client, "absent", "not installed"))
            continue
        if target[1].parent != config_dir:
            if _is_init_style(target[1], client.name):
                plans.append(UninstallClientPlan(
                    client, "refuse", _outside_reason([target[1]], config_dir, home)))
            else:
                plans.append(UninstallClientPlan(
                    client, "absent",
                    "not installed by init; wired by hand to "
                    f"{show(target[1], home)} (left alone)"))
            continue
        latest = _latest_backup(client.name, config_dir / "backups")
        if latest is None:
            plans.append(UninstallClientPlan(
                client, "refuse", f"no backup found in {show(config_dir / 'backups', home)}"))
            continue
        try:
            original = _load_json_object(latest.read_bytes(), latest).get("mcpServers")
        except (OSError, OnboardError) as exc:
            plans.append(UninstallClientPlan(client, "refuse", f"cannot read backup ({exc})"))
            continue
        original = original if isinstance(original, dict) else {}
        config, why = _load_existing(target[1], home)
        # Only servers init MOVED come back — never ones it left in place that
        # the user has since deleted. The gateway config lists them; if it's
        # missing or broken, re-run init's own classifier on the backup.
        moved = set(config.servers) if config is not None else set(_classify_entries(original)[0])
        restore = {k: original[k] for k in original if k in moved and k not in entries}
        plans.append(UninstallClientPlan(
            client, "remove", f"restore {', '.join(map(_safe, restore)) or 'no servers'}",
            restore))
    return UninstallPlan(home=home, config_dir=config_dir, clients=plans)


def render_uninstall_plan(plan: UninstallPlan) -> str:
    if not plan.clients:
        return "No supported clients found.\n"
    lines = []
    for cp in plan.clients:
        if cp.status == "remove":
            lines.append(f"{cp.client.name}: {cp.reason}")
            lines.append(f"  modify  {show(cp.client.path, plan.home)}  (backed up first)")
            if cp.leftover_stale:
                lines.append("  still wired afterwards: " + _outside_reason(
                    cp.leftover_stale, plan.config_dir, plan.home))
            if cp.note:
                lines.append(f"  {cp.note}")
        else:
            lines.append(f"{cp.client.name}: {cp.reason}")
    return "\n".join(lines) + "\n"


def apply_uninstall(plan: UninstallPlan) -> list[str]:
    messages: list[str] = []
    for cp in plan.clients:
        if cp.status != "remove":
            continue
        try:
            _uninstall_client(plan, cp)
        except OnboardError as exc:
            if messages:
                raise PartialApplyError(f"{cp.client.name}: {exc}", messages) from exc
            raise
        if cp.leftover_stale:
            messages.append(
                f"{cp.client.name}: tollbooth removed, but still wired — "
                + _outside_reason(cp.leftover_stale, plan.config_dir, plan.home)
            )
        else:
            messages.append(f"{cp.client.name}: tollbooth removed")
    if messages:
        messages.append(
            f"Kept your gateway configs and audit log in {show(plan.config_dir, plan.home)} "
            "(delete them yourself if you no longer need the history)."
        )
    else:
        messages.append("Nothing to remove.")
    return messages


def _uninstall_client(plan: UninstallPlan, cp: UninstallClientPlan) -> None:
    # Own prefix: must never match `<client>-*.json`, the init backups that a
    # later uninstall restores from.
    backup(cp.client.path, f"uninstall.{cp.client.name}", plan.config_dir / "backups")
    # If the result matches what init backed up, restore those exact bytes.
    latest = _latest_backup(cp.client.name, plan.config_dir / "backups")
    original = _read_bytes(latest) if latest is not None else None
    if cp.client.kind == "hooks":
        write_json_atomic(
            cp.client.path, lambda d: _remove_hooks(d, plan.config_dir), exact_bytes=original
        )
        return

    def restore_servers(data: dict) -> dict:
        entries = data.get("mcpServers")
        entries = dict(entries) if isinstance(entries, dict) else {}
        entries.pop(GATEWAY_KEY, None)
        for name, entry in cp.restore.items():
            entries.setdefault(name, entry)  # a server the user re-added wins
        return {**data, "mcpServers": entries}

    write_json_atomic(cp.client.path, restore_servers, exact_bytes=original)
