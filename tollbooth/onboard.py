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
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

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
    claude_override = env.get("CLAUDE_CONFIG_DIR")
    claude_dir = Path(claude_override) if claude_override else home / ".claude"
    if claude_dir.is_dir():
        clients.append(Client("claude-code", "hooks", claude_dir / "settings.json"))
    if platform == "darwin":
        desktop = (
            home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
        )
        if desktop.is_file():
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
        payload = (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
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
        name = f"{client}-{stamp}{'' if n == 0 else f'-{n}'}.json"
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
    # Timestamp names sort chronologically; a -N suffix sorts after its base.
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
        return _gateway_command(), None
    if not uv:
        raise OnboardError("running from the uv cache but `uv` was not found to install tollbooth")
    if version in ("", "unknown"):
        raise OnboardError("cannot determine the running tollbooth version to install")
    out = run(
        [uv, "tool", "dir", "--bin"], capture_output=True, text=True, check=True, env=dict(env)
    )
    bin_dir = Path(out.stdout.strip())
    install = [uv, "tool", "install", "--compile-bytecode", f"{DISTRIBUTION}=={version}"]
    return str(bin_dir / "tollbooth"), install


# -- init --------------------------------------------------------------------------

Status = Literal["install", "already", "skip", "refuse"]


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


def _is_our_gateway_entry(entry: object, config_path: Path) -> bool:
    return (
        isinstance(entry, dict)
        and isinstance(entry.get("args"), list)
        and str(config_path) in entry["args"]
    )


def _hook_paths(settings: dict) -> dict[str, set[Path]]:
    """Config paths our hook commands already point at, per hook kind."""
    found: dict[str, set[Path]] = {"pre": set(), "post": set()}
    hooks = settings.get("hooks")
    if not isinstance(hooks, dict):
        return found
    for groups in hooks.values():
        for group in groups if isinstance(groups, list) else []:
            inner = group.get("hooks") if isinstance(group, dict) else None
            for hook in inner if isinstance(inner, list) else []:
                parsed = parse_hook_command(hook.get("command") if isinstance(hook, dict) else None)
                if parsed:
                    found[parsed[0]].add(parsed[1])
    return found


def _existing_servers(config_path: Path, home: Path) -> tuple[set[str] | None, str]:
    """(server names, "") for a loadable existing config, else (None, why)."""
    from tollbooth.config import ConfigError, load_config

    try:
        return set(load_config(config_path).servers), ""
    except ConfigError as exc:
        where = show(config_path, home)
        return None, f"{where} exists but can't be loaded ({exc}); fix or rename it"


def _plan_hooks_client(client: Client, config_path: Path, home: Path) -> ClientPlan:
    raw = _read_bytes(client.path)
    settings = _load_json_object(raw or b"", client.path)
    paths = _hook_paths(settings)
    if config_path in paths["pre"] and config_path in paths["post"]:
        return ClientPlan(client, "already", "already protected", config_path)
    plan = ClientPlan(client, "install", "hooks on every tool call (built-in and MCP)",
                      config_path)
    if config_path.exists():
        servers, why = _existing_servers(config_path, home)
        if servers is None:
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
        if _is_our_gateway_entry(existing, config_path):
            return ClientPlan(client, "already", "already protected", config_path)
        return ClientPlan(
            client, "refuse",
            f"a server named {GATEWAY_KEY!r} already exists in {client.path}", config_path,
        )
    plan = ClientPlan(client, "install", "", config_path)
    for name, entry in entries.items():
        if not isinstance(entry, dict):
            plan.kept.append((name, "not a server entry"))
        elif entry.get("disabled") is True:
            plan.kept.append((name, "disabled"))
        elif entry.get("type") == "sse":
            plan.kept.append((name, "SSE transport is not supported by the gateway"))
        else:
            try:
                plan.servers[name] = _route_server_entry(name, entry)
            except ValueError as exc:
                # Sanitized (no values): _route_server_entry renders location/type only.
                plan.kept.append((name, f"cannot gateway it ({exc})"))
                continue
            plan.wrapped.append(name)
    if not plan.wrapped:
        plan.status, plan.reason = "skip", "no MCP servers that the gateway can wrap"
        return plan
    plan.reason = f"{len(plan.wrapped)} MCP server(s) move behind the gateway"
    if config_path.exists():
        servers, why = _existing_servers(config_path, home)
        if servers is None:
            plan.status, plan.reason = "refuse", why
        elif servers == set(plan.wrapped):
            plan.reuse_config = True
        else:
            # Reusing it would silently drop tools the client has now.
            plan.status = "refuse"
            plan.reason = (
                f"{show(config_path, home)} is from an earlier setup with different servers "
                f"({', '.join(sorted(servers)) or 'none'}) than {client.name} has now "
                f"({', '.join(sorted(plan.wrapped))}); rename or delete it to start fresh"
            )
    return plan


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
        if cp.status == "install":
            lines.append(f"{name}: {cp.reason}")
            if cp.reuse_config:
                lines.append(f"  reuse   {show(cp.config_path, plan.home)}  (your existing config)")
            else:
                lines.append(f"  create  {show(cp.config_path, plan.home)}  (observe mode)")
            lines.append(f"  modify  {show(cp.client.path, plan.home)}  (backed up first)")
            if cp.wrapped:
                lines.append(f"  protect {', '.join(cp.wrapped)}")
        else:
            label = {"already": "already protected", "skip": "skipped", "refuse": "refused"}
            detail = "" if cp.status == "already" else f" — {cp.reason}"
            lines.append(f"{name}: {label[cp.status]}{detail}")
        for kept, why in cp.kept:
            lines.append(f"  not protected: {kept} ({why})")
    if any(cp.status == "install" for cp in plan.clients):
        lines.append(f"Audit log: {show(plan.audit_log, plan.home)}")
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
    for event, groups in hook_entries(binary, config_path).items():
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


@dataclass
class UninstallPlan:
    home: Path
    config_dir: Path
    clients: list[UninstallClientPlan]


def _ours(command: object, config_dir: Path) -> bool:
    parsed = parse_hook_command(command)
    return parsed is not None and parsed[1].parent == config_dir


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
    plans = []
    for client in clients:
        try:
            data = _load_json_object(_read_bytes(client.path) or b"", client.path)
        except OnboardError as exc:
            plans.append(UninstallClientPlan(client, "refuse", str(exc)))
            continue
        if client.kind == "hooks":
            if _remove_hooks(data, config_dir) == data:
                plans.append(UninstallClientPlan(client, "absent", "not installed"))
            else:
                plans.append(UninstallClientPlan(client, "remove", "remove tollbooth hooks"))
            continue
        entries = data.get("mcpServers") if isinstance(data.get("mcpServers"), dict) else {}
        ours = entries.get(GATEWAY_KEY)
        if not (isinstance(ours, dict) and isinstance(ours.get("args"), list)
                and any(str(config_dir) in str(a) for a in ours["args"])):
            plans.append(UninstallClientPlan(client, "absent", "not installed"))
            continue
        latest = _latest_backup(client.name, config_dir / "backups")
        if latest is None:
            plans.append(UninstallClientPlan(
                client, "refuse", f"no backup found in {config_dir / 'backups'}"))
            continue
        original = _load_json_object(latest.read_bytes(), latest).get("mcpServers")
        original = original if isinstance(original, dict) else {}
        restore = {k: v for k, v in original.items() if k not in entries and k != GATEWAY_KEY}
        plans.append(UninstallClientPlan(
            client, "remove", f"restore {', '.join(restore) or 'no servers'}", restore))
    return UninstallPlan(home=home, config_dir=config_dir, clients=plans)


def render_uninstall_plan(plan: UninstallPlan) -> str:
    if not plan.clients:
        return "No supported clients found.\n"
    lines = []
    for cp in plan.clients:
        if cp.status == "remove":
            lines.append(f"{cp.client.name}: {cp.reason}")
            lines.append(f"  modify  {show(cp.client.path, plan.home)}  (backed up first)")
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
