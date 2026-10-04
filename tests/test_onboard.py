"""Tests for R17 (`tollbooth init`) and R19 (`tollbooth uninstall`).

Everything here runs against a SANDBOX home. The autouse guard below is a
control that does not depend on any test's cooperation (P56): it fingerprints
the real user's client config files and fails the test if any of them change.
"""

import hashlib
import json
import os
import stat
import tempfile
from pathlib import Path

import pytest

from tollbooth import onboard
from tollbooth.onboard import (
    OnboardError,
    apply_plan,
    apply_uninstall,
    backup,
    build_init_plan,
    build_uninstall_plan,
    detect_clients,
    render_plan,
    resolve_binary,
    write_json_atomic,
)

# A real executable stand-in: init verifies the wired binary exists (W6).
_BIN_DIR = tempfile.mkdtemp(prefix="tb-bin-")
BIN = os.path.join(_BIN_DIR, "tollbooth")
with open(BIN, "w", encoding="utf-8") as _fh:
    _fh.write("#!/bin/sh\n")
os.chmod(BIN, 0o755)

_REAL_HOME = Path(os.path.expanduser("~"))
_REAL_FILES = [
    _REAL_HOME / ".claude" / "settings.json",
    _REAL_HOME / ".claude.json",
    _REAL_HOME / ".cursor" / "mcp.json",
    _REAL_HOME / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
]


def _fingerprint():
    out = {}
    for path in _REAL_FILES:
        try:
            out[str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError:
            out[str(path)] = None
    real_dir = _REAL_HOME / ".config" / "tollbooth"
    out["dir"] = sorted(p.name for p in real_dir.iterdir()) if real_dir.is_dir() else None
    return out


@pytest.fixture(autouse=True)
def real_home_untouched():
    before = _fingerprint()
    yield
    assert _fingerprint() == before, "a test modified the REAL user's client config"


# -- sandbox factory -----------------------------------------------------------

USER_HOOK = {"matcher": "Bash", "hooks": [{"type": "command", "command": "~/bin/my-guard"}]}
CURSOR_SERVERS = {
    "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"],
               "env": {"GITHUB_TOKEN": "ghp_sandboxsandboxsandboxsandbox000000"}},
    "linear": {"type": "http", "url": "https://mcp.linear.example/mcp"},
    "legacy": {"type": "sse", "url": "https://old.example/sse"},
}
DESKTOP_SERVERS = {"fs": {"command": "npx", "args": ["-y", "server-filesystem", "/tmp"]}}


@pytest.fixture
def sandbox(tmp_path):
    """A home with all three clients. Returns (home, env, platform)."""
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text(
        json.dumps({"model": "opus", "hooks": {"PreToolUse": [USER_HOOK]}}, indent=2) + "\n",
        encoding="utf-8",
    )
    (home / ".claude.json").write_text('{"numStartups": 7, "mcpServers": {}}', encoding="utf-8")
    (home / ".cursor").mkdir()
    (home / ".cursor" / "mcp.json").write_text(
        json.dumps({"mcpServers": CURSOR_SERVERS}, indent=2) + "\n", encoding="utf-8"
    )
    desktop = home / "Library" / "Application Support" / "Claude"
    desktop.mkdir(parents=True)
    (desktop / "claude_desktop_config.json").write_text(
        json.dumps({"mcpServers": DESKTOP_SERVERS}), encoding="utf-8"
    )
    return home, {}, "darwin"


def snapshot(root):
    return {
        str(p.relative_to(root)): p.read_bytes()
        for p in sorted(root.rglob("*")) if p.is_file() and not p.is_symlink()
    }


def init(home, env, platform, **kwargs):
    plan = build_init_plan(home, env, binary=BIN, platform=platform, **kwargs)
    return plan, apply_plan(plan)


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


# -- detection -------------------------------------------------------------------

class TestDetect:
    def test_all_three(self, sandbox):
        home, env, platform = sandbox
        clients = {c.name: c for c in detect_clients(home, env, platform)}
        assert set(clients) == {"claude-code", "claude-desktop", "cursor"}
        assert clients["claude-code"].kind == "hooks"
        assert clients["claude-code"].path == home / ".claude" / "settings.json"
        assert clients["cursor"].kind == "gateway"

    def test_absent_clients_not_detected(self, tmp_path):
        assert detect_clients(tmp_path, {}, "darwin") == []

    def test_claude_code_dir_without_settings_is_detected(self, tmp_path):
        (tmp_path / ".claude").mkdir()
        [client] = detect_clients(tmp_path, {}, "darwin")
        assert client.name == "claude-code"

    def test_claude_config_dir_env_honored(self, tmp_path):
        custom = tmp_path / "cc"
        custom.mkdir()
        [client] = detect_clients(tmp_path, {"CLAUDE_CONFIG_DIR": str(custom)}, "linux")
        assert client.path == custom / "settings.json"

    def test_desktop_only_on_macos(self, sandbox):
        home, env, _ = sandbox
        names = {c.name for c in detect_clients(home, env, "linux")}
        assert "claude-desktop" not in names


# -- safe writes ------------------------------------------------------------------

class TestWriteJsonAtomic:
    def test_symlink_survives_and_target_updates(self, tmp_path):
        target = tmp_path / "dotfiles" / "mcp.json"
        target.parent.mkdir()
        target.write_text('{"a": 1}', encoding="utf-8")
        link = tmp_path / "mcp.json"
        link.symlink_to(target)
        write_json_atomic(link, lambda d: {**d, "b": 2})
        assert link.is_symlink()
        assert read_json(target) == {"a": 1, "b": 2}

    def test_mode_preserved_and_key_order_kept(self, tmp_path):
        path = tmp_path / "c.json"
        path.write_text('{"z": 1, "a": 2}', encoding="utf-8")
        path.chmod(0o640)
        write_json_atomic(path, lambda d: {**d, "m": 3})
        assert stat.S_IMODE(path.stat().st_mode) == 0o640
        assert list(read_json(path)) == ["z", "a", "m"]
        assert path.read_text(encoding="utf-8").endswith("}\n")

    def test_missing_file_created_private(self, tmp_path):
        path = tmp_path / "settings.json"
        write_json_atomic(path, lambda d: {**d, "hooks": {}})
        assert read_json(path) == {"hooks": {}}
        assert stat.S_IMODE(path.stat().st_mode) == 0o600

    def test_concurrent_change_is_retried_and_preserved(self, tmp_path):
        path = tmp_path / "c.json"
        path.write_text('{"a": 1}', encoding="utf-8")
        calls = []

        def racing(data):
            calls.append(dict(data))
            if len(calls) == 1:  # someone else writes between our read and replace
                path.write_text('{"a": 1, "theirs": true}', encoding="utf-8")
            return {**data, "ours": True}

        write_json_atomic(path, racing)
        assert read_json(path) == {"a": 1, "theirs": True, "ours": True}
        assert len(calls) == 2

    def test_persistent_race_gives_up_untouched(self, tmp_path):
        path = tmp_path / "c.json"
        path.write_text('{"n": 0}', encoding="utf-8")
        counter = {"n": 0}

        def always_racing(data):
            counter["n"] += 1
            path.write_text(json.dumps({"n": counter["n"]}), encoding="utf-8")
            return {**data, "ours": True}

        with pytest.raises(OnboardError, match="changed while"):
            write_json_atomic(path, always_racing, retries=3)
        assert "ours" not in read_json(path)
        assert counter["n"] == 3

    def test_non_json_file_is_refused_untouched(self, tmp_path):
        path = tmp_path / "c.json"
        path.write_text("{ not json", encoding="utf-8")
        with pytest.raises(OnboardError, match="not valid JSON"):
            write_json_atomic(path, lambda d: d)
        assert path.read_text(encoding="utf-8") == "{ not json"

    def test_backup_equals_original_and_is_private(self, tmp_path):
        path = tmp_path / "mcp.json"
        path.write_text('{"mcpServers": {"x": {"command": "y"}}}', encoding="utf-8")
        first = backup(path, "cursor", tmp_path / "backups")
        second = backup(path, "cursor", tmp_path / "backups")
        assert first != second
        for b in (first, second):
            assert b.read_bytes() == path.read_bytes()
            assert stat.S_IMODE(b.stat().st_mode) == 0o600


# -- init: plan + apply --------------------------------------------------------------

class TestInit:
    def test_claude_code_gets_hooks_and_claude_json_untouched(self, sandbox):
        home, env, platform = sandbox
        claude_json = (home / ".claude.json").read_bytes()
        init(home, env, platform, only="claude-code")
        settings = read_json(home / ".claude" / "settings.json")
        cfg = home / ".config" / "tollbooth" / "claude-code.yaml"
        pre = settings["hooks"]["PreToolUse"]
        assert pre[0] == USER_HOOK  # the user's hook stays first, untouched
        assert pre[1]["hooks"][0]["command"] == f"{BIN} hook pre -c {cfg}"
        assert settings["hooks"]["PostToolUse"][0]["hooks"][0]["command"] == (
            f"{BIN} hook post -c {cfg}"
        )
        assert settings["model"] == "opus"
        assert (home / ".claude.json").read_bytes() == claude_json
        from tollbooth.config import load_config

        config = load_config(cfg)
        assert config.mode == "observe" and config.servers == {}
        assert config.audit.log == str(home / ".config" / "tollbooth" / "audit.jsonl")
        assert stat.S_IMODE(cfg.stat().st_mode) == 0o600

    def test_cursor_servers_moved_behind_gateway(self, sandbox):
        home, env, platform = sandbox
        original = (home / ".cursor" / "mcp.json").read_bytes()
        plan, _ = init(home, env, platform, only="cursor")
        cfg = home / ".config" / "tollbooth" / "cursor.yaml"
        servers = read_json(home / ".cursor" / "mcp.json")["mcpServers"]
        assert servers == {
            "legacy": CURSOR_SERVERS["legacy"],
            "tollbooth": {"command": BIN, "args": ["run", "-c", str(cfg)]},
        }
        from tollbooth.config import load_config

        assert set(load_config(cfg).servers) == {"github", "linear"}
        assert "not protected: legacy (SSE transport is not supported" in render_plan(plan)
        [bak] = (home / ".config" / "tollbooth" / "backups").glob("cursor-*.json")
        assert bak.read_bytes() == original

    def test_rerun_is_idempotent(self, sandbox):
        home, env, platform = sandbox
        init(home, env, platform)
        before = snapshot(home)
        plan, _ = init(home, env, platform)
        assert {c.status for c in plan.clients} == {"already"}
        assert snapshot(home) == before

    def test_existing_yaml_with_different_servers_is_refused(self, sandbox):
        home, env, platform = sandbox
        cfg_dir = home / ".config" / "tollbooth"
        cfg_dir.mkdir(parents=True)
        (cfg_dir / "cursor.yaml").write_text("servers: {}\n", encoding="utf-8")
        before = (home / ".cursor" / "mcp.json").read_bytes()
        plan, _ = init(home, env, platform, only="cursor")
        assert plan.clients[0].status == "refuse"
        assert "rename or delete it" in plan.clients[0].reason
        assert (cfg_dir / "cursor.yaml").read_text(encoding="utf-8") == "servers: {}\n"
        assert (home / ".cursor" / "mcp.json").read_bytes() == before

    def test_reinit_after_uninstall_reuses_kept_configs(self, sandbox):
        # uninstall keeps configs (they may hold policy edits); init must then
        # reuse them, not dead-end on "already exists".
        home, env, platform = sandbox
        init(home, env, platform)
        cfg = home / ".config" / "tollbooth" / "claude-code.yaml"
        edited = cfg.read_text(encoding="utf-8").replace("mode: observe", "mode: enforce")
        cfg.write_text(edited, encoding="utf-8")
        apply_uninstall(build_uninstall_plan(home, env, platform))
        plan, _ = init(home, env, platform)
        assert {c.client.name: (c.status, c.reuse_config) for c in plan.clients} == {
            "claude-code": ("install", True),
            "claude-desktop": ("install", True),
            "cursor": ("install", True),
        }
        assert cfg.read_text(encoding="utf-8") == edited  # the user's edit survives
        assert "reuse" in render_plan(plan)
        assert "tollbooth" in read_json(home / ".cursor" / "mcp.json")["mcpServers"]

    def test_failed_write_never_deletes_a_reused_config(self, sandbox, monkeypatch):
        home, env, platform = sandbox
        init(home, env, platform, only="cursor")
        apply_uninstall(build_uninstall_plan(home, env, platform, only="cursor"))
        plan = build_init_plan(home, env, binary=BIN, platform=platform, only="cursor")
        assert plan.clients[0].reuse_config

        def boom(*a, **k):
            raise OnboardError("simulated")

        monkeypatch.setattr(onboard, "write_json_atomic", boom)
        with pytest.raises(OnboardError):
            apply_plan(plan)
        assert (home / ".config" / "tollbooth" / "cursor.yaml").exists()

    def test_unloadable_existing_config_is_refused(self, sandbox):
        home, env, platform = sandbox
        cfg_dir = home / ".config" / "tollbooth"
        cfg_dir.mkdir(parents=True)
        (cfg_dir / "claude-code.yaml").write_text("mode: [\n", encoding="utf-8")
        plan, _ = init(home, env, platform, only="claude-code")
        assert plan.clients[0].status == "refuse"
        assert "can't be loaded" in plan.clients[0].reason

    def test_foreign_tollbooth_entry_is_refused(self, sandbox):
        home, env, platform = sandbox
        path = home / ".cursor" / "mcp.json"
        path.write_text(json.dumps({"mcpServers": {
            "tollbooth": {"command": "something-else"}, **CURSOR_SERVERS}}), encoding="utf-8")
        before = path.read_bytes()
        plan, _ = init(home, env, platform, only="cursor")
        assert plan.clients[0].status == "refuse"
        assert path.read_bytes() == before

    def test_client_with_nothing_to_gateway_is_skipped(self, sandbox):
        home, env, platform = sandbox
        path = home / ".cursor" / "mcp.json"
        path.write_text(json.dumps({"mcpServers": {
            "legacy": CURSOR_SERVERS["legacy"],
            "off": {"command": "x", "disabled": True}}}), encoding="utf-8")
        before = path.read_bytes()
        plan, _ = init(home, env, platform, only="cursor")
        assert plan.clients[0].status == "skip"
        assert path.read_bytes() == before
        assert not (home / ".config" / "tollbooth" / "cursor.yaml").exists()

    def test_failed_client_write_rolls_back_its_yaml(self, sandbox, monkeypatch):
        home, env, platform = sandbox
        plan = build_init_plan(home, env, binary=BIN, platform=platform, only="cursor")

        def boom(*a, **k):
            raise OnboardError("simulated")

        monkeypatch.setattr(onboard, "write_json_atomic", boom)
        with pytest.raises(OnboardError):
            apply_plan(plan)
        assert not (home / ".config" / "tollbooth" / "cursor.yaml").exists()

    def test_install_command_runs_first_and_failure_writes_nothing(self, sandbox):
        home, env, platform = sandbox
        before = snapshot(home)
        plan = build_init_plan(
            home, env, binary=BIN, platform=platform, install_cmd=["uv", "tool", "install", "x"]
        )
        assert "uv tool install x" in render_plan(plan)

        def failing_run(cmd, **kwargs):
            raise OnboardError("install failed")

        with pytest.raises(OnboardError):
            apply_plan(plan, run=failing_run)
        assert snapshot(home) == before


# -- stable binary ------------------------------------------------------------------

class FakeRun:
    def __init__(self, outputs):
        self.outputs = outputs
        self.calls = []

    def __call__(self, cmd, **kwargs):
        self.calls.append(cmd)
        import subprocess

        return subprocess.CompletedProcess(cmd, 0, stdout=self.outputs[tuple(cmd[1:])], stderr="")


class TestResolveBinary:
    def test_uvx_environment_plans_persistent_install(self, tmp_path):
        cache = tmp_path / "cache" / "uv"
        prefix = cache / "archive-v0" / "abc123"
        prefix.mkdir(parents=True)
        run = FakeRun({("cache", "dir"): f"{cache}\n", ("tool", "dir", "--bin"): "/u/bin\n",
                       ("tool", "list"): ""})
        binary, install = resolve_binary(
            prefix=prefix, env={"UV": "/u/uv"}, version="0.4.0", run=run
        )
        assert binary == "/u/bin/tollbooth"
        assert install == [
            "/u/uv", "tool", "install", "--compile-bytecode", "mcp-tollbooth==0.4.0"
        ]

    def test_normal_install_uses_running_binary(self, tmp_path, monkeypatch):
        monkeypatch.setattr(onboard, "_gateway_command", lambda: "/usr/local/bin/tollbooth")
        run = FakeRun({("cache", "dir"): f"{tmp_path / 'cache'}\n"})
        binary, install = resolve_binary(
            prefix=tmp_path / "venv", env={"UV": "/u/uv"}, version="0.4.0", run=run
        )
        assert (binary, install) == ("/usr/local/bin/tollbooth", None)

    def test_uvx_without_known_version_refuses(self, tmp_path):
        cache = tmp_path / "cache"
        prefix = cache / "archive-v0" / "x"
        prefix.mkdir(parents=True)
        run = FakeRun({("cache", "dir"): f"{cache}\n"})
        with pytest.raises(OnboardError, match="version"):
            resolve_binary(prefix=prefix, env={"UV": "/u/uv"}, version="unknown", run=run)


# -- uninstall -----------------------------------------------------------------------

class TestUninstall:
    def test_round_trip_restores_servers_and_keeps_user_additions(self, sandbox):
        home, env, platform = sandbox
        init(home, env, platform, only="cursor")
        path = home / ".cursor" / "mcp.json"
        write_json_atomic(path, lambda d: {
            **d, "mcpServers": {**d["mcpServers"], "notes": {"command": "notes-mcp"}}})
        apply_uninstall(build_uninstall_plan(home, env, platform, only="cursor"))
        servers = read_json(path)["mcpServers"]
        assert "tollbooth" not in servers
        assert servers == {**CURSOR_SERVERS, "notes": {"command": "notes-mcp"}}

    def test_user_hooks_survive_and_hooks_restored_exactly(self, sandbox):
        home, env, platform = sandbox
        path = home / ".claude" / "settings.json"
        original = read_json(path)
        init(home, env, platform, only="claude-code")
        apply_uninstall(build_uninstall_plan(home, env, platform, only="claude-code"))
        assert read_json(path) == original

    def test_hooks_key_removed_when_init_created_it(self, sandbox):
        home, env, platform = sandbox
        path = home / ".claude" / "settings.json"
        path.write_text('{"model": "opus"}', encoding="utf-8")
        init(home, env, platform, only="claude-code")
        apply_uninstall(build_uninstall_plan(home, env, platform, only="claude-code"))
        assert read_json(path) == {"model": "opus"}

    def test_keeps_yaml_and_audit_log(self, sandbox):
        home, env, platform = sandbox
        init(home, env, platform)
        cfg_dir = home / ".config" / "tollbooth"
        (cfg_dir / "audit.jsonl").write_text("{}\n", encoding="utf-8")
        plan = build_uninstall_plan(home, env, platform)
        messages = "\n".join(apply_uninstall(plan))
        assert (cfg_dir / "cursor.yaml").exists() and (cfg_dir / "audit.jsonl").exists()
        assert "~/.config/tollbooth" in messages

    def test_nothing_installed(self, sandbox):
        home, env, platform = sandbox
        before = snapshot(home)
        plan = build_uninstall_plan(home, env, platform)
        assert {c.status for c in plan.clients} == {"absent"}
        apply_uninstall(plan)
        assert snapshot(home) == before

    def test_full_round_trip_restores_every_client_file(self, sandbox):
        home, env, platform = sandbox
        files = [home / ".claude" / "settings.json", home / ".cursor" / "mcp.json",
                 home / "Library/Application Support/Claude/claude_desktop_config.json"]
        before = {f: read_json(f) for f in files}
        init(home, env, platform)
        apply_uninstall(build_uninstall_plan(home, env, platform))
        assert {f: read_json(f) for f in files} == before


class TestUninstallEdges:
    def test_user_readded_server_keeps_their_version(self, sandbox):
        home, env, platform = sandbox
        init(home, env, platform, only="cursor")
        path = home / ".cursor" / "mcp.json"
        mine = {"command": "my-own-github-mcp"}
        write_json_atomic(path, lambda d: {**d, "mcpServers": {**d["mcpServers"], "github": mine}})
        apply_uninstall(build_uninstall_plan(home, env, platform, only="cursor"))
        servers = read_json(path)["mcpServers"]
        assert servers["github"] == mine  # not clobbered by the backup's version
        assert servers["linear"] == CURSOR_SERVERS["linear"]

    def test_two_full_cycles_restore_the_original(self, sandbox):
        home, env, platform = sandbox
        path = home / ".cursor" / "mcp.json"
        original = read_json(path)
        for _ in range(2):
            init(home, env, platform, only="cursor")
            apply_uninstall(build_uninstall_plan(home, env, platform, only="cursor"))
            (home / ".config" / "tollbooth" / "cursor.yaml").unlink()  # user cleans up
        assert read_json(path) == original

    def test_server_readded_between_plan_and_apply_is_kept(self, sandbox):
        # The user confirms at a prompt; the file can change in between.
        home, env, platform = sandbox
        init(home, env, platform, only="cursor")
        path = home / ".cursor" / "mcp.json"
        plan = build_uninstall_plan(home, env, platform, only="cursor")
        mine = {"command": "my-own-github-mcp"}
        write_json_atomic(path, lambda d: {**d, "mcpServers": {**d["mcpServers"], "github": mine}})
        apply_uninstall(plan)
        assert read_json(path)["mcpServers"]["github"] == mine


# -- CLI (R17/R19 consent rules) --------------------------------------------------------

class TestCli:
    @pytest.fixture
    def cli_home(self, sandbox, monkeypatch):
        home, _, _ = sandbox
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
        monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
        monkeypatch.setattr(onboard, "resolve_binary", lambda **kw: (BIN, None))
        assert Path.home() == home  # vacuity guard: the CLI really sees the sandbox
        return home

    @staticmethod
    def run_cli(monkeypatch, capsys, *argv, tty=False, answer=None):
        import io as _io
        import sys as _sys

        from tollbooth.main import main

        stdin = _io.StringIO()
        stdin.isatty = lambda: tty
        monkeypatch.setattr(_sys, "stdin", stdin)
        if answer is not None:
            monkeypatch.setattr("builtins.input", lambda prompt: answer)
        monkeypatch.setattr("sys.argv", ["tollbooth", *argv])
        with pytest.raises(SystemExit) as excinfo:
            main()
        out, err = capsys.readouterr()
        return excinfo.value.code, out, err

    def test_non_tty_without_yes_previews_and_changes_nothing(self, cli_home, monkeypatch, capsys):
        before = snapshot(cli_home)
        code, out, err = self.run_cli(monkeypatch, capsys, "init", "--client", "cursor")
        assert code == 1
        assert "cursor:" in out and "--yes" in err
        assert snapshot(cli_home) == before

    def test_dry_run_changes_nothing(self, cli_home, monkeypatch, capsys):
        before = snapshot(cli_home)
        code, out, _ = self.run_cli(monkeypatch, capsys, "init", "--dry-run")
        assert code == 0 and "create" in out
        assert snapshot(cli_home) == before

    def test_tty_decline_changes_nothing(self, cli_home, monkeypatch, capsys):
        before = snapshot(cli_home)
        code, out, _ = self.run_cli(monkeypatch, capsys, "init", "--client", "cursor",
                                    tty=True, answer="n")
        assert (code, "Nothing changed." in out) == (1, True)
        assert snapshot(cli_home) == before

    def test_tty_accept_applies(self, cli_home, monkeypatch, capsys):
        code, out, _ = self.run_cli(monkeypatch, capsys, "init", "--client", "cursor",
                                    tty=True, answer="y")
        assert code == 0
        assert "tollbooth" in read_json(cli_home / ".cursor" / "mcp.json")["mcpServers"]
        assert "tollbooth report" in out

    def test_yes_with_client_limits_the_run(self, cli_home, monkeypatch, capsys):
        settings = (cli_home / ".claude" / "settings.json").read_bytes()
        code, out, _ = self.run_cli(monkeypatch, capsys, "init", "--client", "cursor", "--yes")
        assert code == 0
        assert (cli_home / ".claude" / "settings.json").read_bytes() == settings
        assert "restart cursor" in out

    def test_uninstall_round_trip_via_cli(self, cli_home, monkeypatch, capsys):
        cursor = read_json(cli_home / ".cursor" / "mcp.json")
        self.run_cli(monkeypatch, capsys, "init", "--client", "cursor", "--yes")
        code, out, _ = self.run_cli(monkeypatch, capsys, "uninstall", "--client", "cursor",
                                    "--yes")
        assert code == 0 and "tollbooth removed" in out
        assert read_json(cli_home / ".cursor" / "mcp.json") == cursor

    def test_refused_client_exits_nonzero_but_others_apply(self, cli_home, monkeypatch, capsys):
        (cli_home / ".cursor" / "mcp.json").write_text("{ broken", encoding="utf-8")
        code, out, _ = self.run_cli(monkeypatch, capsys, "init", "--yes")
        assert code == 1  # scripts must notice that a client was not protected
        assert "cursor: refused" in out and "not valid JSON" in out
        assert "claude-code: protected" in out

    def test_partial_failure_prints_done_and_exits_two(self, cli_home, monkeypatch, capsys):
        real = onboard.write_json_atomic
        calls = {"n": 0}

        def second_fails(*args, **kwargs):
            calls["n"] += 1
            if calls["n"] == 2:
                raise OnboardError("simulated")
            return real(*args, **kwargs)

        monkeypatch.setattr(onboard, "write_json_atomic", second_fails)
        code, out, err = self.run_cli(monkeypatch, capsys, "init", "--yes")
        assert code == 2
        assert "claude-code: protected" in out and "simulated" in err


class TestPresentation:
    def test_uninstall_restores_original_bytes(self, sandbox):
        home, env, platform = sandbox
        files = [home / ".claude" / "settings.json", home / ".cursor" / "mcp.json",
                 home / "Library/Application Support/Claude/claude_desktop_config.json"]
        for f in files:  # hand formatting the re-serializer would never produce
            f.write_text(json.dumps(read_json(f), indent=4, sort_keys=True), encoding="utf-8")
        before = {f: f.read_bytes() for f in files}
        init(home, env, platform)
        apply_uninstall(build_uninstall_plan(home, env, platform))
        assert {f: f.read_bytes() for f in files} == before

    def test_edited_after_init_is_not_byte_restored(self, sandbox):
        # Control: when content differs from the backup, our serialization is used
        # (the user's later edit must survive, not be swapped for old bytes).
        home, env, platform = sandbox
        path = home / ".cursor" / "mcp.json"
        init(home, env, platform, only="cursor")
        write_json_atomic(path, lambda d: {**d, "extra": 1})
        apply_uninstall(build_uninstall_plan(home, env, platform, only="cursor"))
        assert read_json(path)["extra"] == 1

    def test_plan_shows_home_relative_paths(self, sandbox):
        home, env, platform = sandbox
        text = render_plan(build_init_plan(home, env, binary=BIN, platform=platform))
        assert "~/.cursor/mcp.json" in text and "~/.config/tollbooth/cursor.yaml" in text
        assert str(home) not in text


class TestEngineReviewFixes:
    """Section 2-5 review: C1, W2, W3, W4, I1, I2, I3."""

    def test_one_bad_client_file_does_not_block_the_others(self, sandbox):
        home, env, platform = sandbox
        (home / ".cursor" / "mcp.json").write_text(
            '{\n  // a JSONC comment\n  "mcpServers": {}\n}', encoding="utf-8"
        )
        plan, _ = init(home, env, platform)
        status = {c.client.name: c.status for c in plan.clients}
        assert status == {
            "claude-code": "install", "claude-desktop": "install", "cursor": "refuse",
        }
        assert "not valid JSON" in render_plan(plan)
        assert "tollbooth" in read_json(
            home / "Library/Application Support/Claude/claude_desktop_config.json"
        )["mcpServers"]

    def test_bad_client_file_does_not_block_uninstall_of_others(self, sandbox):
        home, env, platform = sandbox
        init(home, env, platform)
        (home / ".cursor" / "mcp.json").write_text("{ broken", encoding="utf-8")
        plan = build_uninstall_plan(home, env, platform)
        status = {c.client.name: c.status for c in plan.clients}
        assert status["cursor"] == "refuse" and status["claude-code"] == "remove"

    def test_partial_failure_reports_what_was_done(self, sandbox, monkeypatch):
        home, env, platform = sandbox
        plan = build_init_plan(home, env, binary=BIN, platform=platform)
        real = onboard.write_json_atomic
        calls = {"n": 0}

        def second_fails(*args, **kwargs):
            calls["n"] += 1
            if calls["n"] == 2:
                raise OnboardError("simulated")
            return real(*args, **kwargs)

        monkeypatch.setattr(onboard, "write_json_atomic", second_fails)
        with pytest.raises(onboard.PartialApplyError) as excinfo:
            apply_plan(plan)
        assert excinfo.value.done == ["claude-code: protected"]

    def test_hook_command_must_be_tollbooth(self):
        from tollbooth.hook import parse_hook_command

        assert parse_hook_command("/opt/x/tollbooth hook pre -c /c/a.yaml") is not None
        assert parse_hook_command("/opt/x/other-tool hook pre -c /c/a.yaml") is None

    def test_os_errors_become_onboard_errors(self, tmp_path, monkeypatch):
        path = tmp_path / "c.json"
        path.write_text("{}", encoding="utf-8")

        def deny(*a, **k):
            raise PermissionError(13, "Permission denied")

        monkeypatch.setattr(onboard.os, "replace", deny)
        with pytest.raises(OnboardError, match="cannot write"):
            write_json_atomic(path, lambda d: {**d, "x": 1})
        assert read_json(path) == {}
        assert sorted(p.name for p in tmp_path.iterdir()) == ["c.json"]  # no temp litter

    def test_resolve_binary_passes_env_to_uv(self, tmp_path):
        seen = []

        def run(cmd, **kwargs):
            import subprocess

            seen.append(kwargs.get("env", {}).get("UV_CACHE_DIR"))
            return subprocess.CompletedProcess(cmd, 0, stdout=f"{tmp_path}\n", stderr="")

        resolve_binary(prefix=tmp_path / "x", env={"UV": "uv", "UV_CACHE_DIR": "/c"},
                       version="1", run=run)
        assert seen == ["/c", "/c", "/c"]  # every uv call (cache dir, tool dir, tool list)

    def test_existing_loose_config_dir_is_tightened(self, sandbox):
        home, env, platform = sandbox
        cfg_dir = home / ".config" / "tollbooth"
        cfg_dir.mkdir(parents=True, mode=0o755)
        cfg_dir.chmod(0o755)
        init(home, env, platform, only="cursor")
        assert stat.S_IMODE(cfg_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE((cfg_dir / "backups").stat().st_mode) == 0o700

    def test_uninstall_restores_from_the_latest_backup(self, sandbox):
        home, env, platform = sandbox
        path = home / ".cursor" / "mcp.json"
        cfg = home / ".config" / "tollbooth" / "cursor.yaml"
        init(home, env, platform, only="cursor")
        apply_uninstall(build_uninstall_plan(home, env, platform, only="cursor"))
        cfg.unlink()  # start fresh: the server set is about to change
        write_json_atomic(path, lambda d: {
            **d, "mcpServers": {**d["mcpServers"], "new": {"command": "new-mcp"}}})
        second_original = read_json(path)
        init(home, env, platform, only="cursor")
        apply_uninstall(build_uninstall_plan(home, env, platform, only="cursor"))
        assert read_json(path) == second_original  # the OLDER backup lacks "new"


class TestOpusO2Fixes:
    """Opus O2 review: W1-W7, the surviving-mutation test gaps, cheap INFOs."""

    # W1
    def test_uninstall_does_not_resurrect_servers_init_never_moved(self, sandbox):
        home, env, platform = sandbox
        path = home / ".cursor" / "mcp.json"
        init(home, env, platform, only="cursor")
        write_json_atomic(path, lambda d: {**d, "mcpServers": {
            k: v for k, v in d["mcpServers"].items() if k != "legacy"}})  # user deletes it
        apply_uninstall(build_uninstall_plan(home, env, platform, only="cursor"))
        assert set(read_json(path)["mcpServers"]) == {"github", "linear"}

    # W2
    def test_uninstall_with_drifted_config_dir_refuses_loudly(self, sandbox):
        home, env, platform = sandbox
        init(home, {"XDG_CONFIG_HOME": str(home / "xdg1")}, platform)
        plan = build_uninstall_plan(home, {}, platform)
        status = {c.client.name: c.status for c in plan.clients}
        assert set(status.values()) == {"refuse"}
        assert all("outside" in c.reason for c in plan.clients)

    def test_uninstall_leaves_a_users_own_tollbooth_hook_elsewhere(self, sandbox):
        # mutation gap `ours-parent`: only hooks pointing into OUR config dir go.
        home, env, platform = sandbox
        path = home / ".claude" / "settings.json"
        own = {"matcher": "*", "hooks": [
            {"type": "command", "command": "/opt/tollbooth hook pre -c /etc/mine.yaml"}]}
        write_json_atomic(path, lambda d: {**d, "hooks": {
            **d["hooks"], "PreToolUse": d["hooks"]["PreToolUse"] + [own]}})
        init(home, env, platform, only="claude-code")
        apply_uninstall(build_uninstall_plan(home, env, platform, only="claude-code"))
        assert own in read_json(path)["hooks"]["PreToolUse"]

    def test_foreign_gateway_entry_with_args_is_refused(self, sandbox):
        # mutation gap `is-our-gw`: a pre-O2 emit-config entry is not ours.
        home, env, platform = sandbox
        path = home / ".cursor" / "mcp.json"
        path.write_text(json.dumps({"mcpServers": {"tollbooth": {
            "command": BIN, "args": ["run", "-c", "/elsewhere/tollbooth.yaml"]}}}),
            encoding="utf-8")
        plan, _ = init(home, env, platform, only="cursor")
        assert plan.clients[0].status == "refuse"

    # W4
    def test_reuse_refused_when_server_definitions_changed(self, sandbox):
        home, env, platform = sandbox
        path = home / ".cursor" / "mcp.json"
        init(home, env, platform, only="cursor")
        apply_uninstall(build_uninstall_plan(home, env, platform, only="cursor"))
        write_json_atomic(path, lambda d: {**d, "mcpServers": {**d["mcpServers"], "github": {
            "command": "/new/gh", "env": {"GITHUB_TOKEN": "rotated"}}}})
        before = path.read_bytes()
        plan, _ = init(home, env, platform, only="cursor")
        assert plan.clients[0].status == "refuse"
        assert "different" in plan.clients[0].reason
        assert path.read_bytes() == before

    # W5
    @pytest.mark.parametrize("xdg", ["~/.config", "relative/dir"])
    def test_non_absolute_xdg_config_home_is_ignored(self, sandbox, xdg):
        home, _, platform = sandbox
        plan = build_init_plan(home, {"XDG_CONFIG_HOME": xdg}, binary=BIN, platform=platform)
        assert plan.config_dir == home / ".config" / "tollbooth"

    def test_tilde_claude_config_dir_resolves_against_home(self, tmp_path):
        (tmp_path / "cc").mkdir()
        [client] = detect_clients(tmp_path, {"CLAUDE_CONFIG_DIR": "~/cc"}, "linux")
        assert client.path == tmp_path / "cc" / "settings.json"

    # W6
    def test_broken_config_is_reported_not_already_protected(self, sandbox):
        home, env, platform = sandbox
        init(home, env, platform, only="claude-code")
        cfg = home / ".config" / "tollbooth" / "claude-code.yaml"
        cfg.write_text(cfg.read_text(encoding="utf-8") + "bogus_key: 1\n", encoding="utf-8")
        plan = build_init_plan(home, env, binary=BIN, platform=platform, only="claude-code")
        assert plan.clients[0].status == "broken"
        assert "can't be loaded" in plan.clients[0].reason
        assert "wired but broken" in render_plan(plan)

    def test_missing_binary_is_reported_broken(self, sandbox, tmp_path):
        home, env, platform = sandbox
        gone = str(tmp_path / "gone" / "tollbooth")
        plan = build_init_plan(home, env, binary=gone, platform=platform, only="cursor")
        apply_plan(plan)
        again = build_init_plan(home, env, binary=gone, platform=platform, only="cursor")
        assert again.clients[0].status == "broken" and "binary" in again.clients[0].reason

    # W7
    @pytest.mark.parametrize("entry", [
        {"command": "gh-mcp", "env": {"TOKEN": "${env:GITHUB_TOKEN}"}},
        {"command": "${userHome}/bin/mcp"},
        {"url": "https://x.example/mcp", "headers": {"A": "Bearer ${env:TOKEN}"}},
    ])
    def test_client_side_interpolation_is_not_wrapped(self, sandbox, entry):
        home, env, platform = sandbox
        path = home / ".cursor" / "mcp.json"
        path.write_text(json.dumps({"mcpServers": {"x": entry, "plain": {"command": "p"}}}),
                        encoding="utf-8")
        plan = build_init_plan(home, env, binary=BIN, platform=platform, only="cursor")
        assert plan.clients[0].wrapped == ["plain"]
        assert any(n == "x" and "interpolation" in why for n, why in plan.clients[0].kept)

    def test_tollbooth_style_header_ref_is_still_wrapped(self, sandbox):
        home, env, platform = sandbox
        path = home / ".cursor" / "mcp.json"
        path.write_text(json.dumps({"mcpServers": {"x": {
            "type": "http", "url": "https://x.example/mcp",
            "headers": {"A": "Bearer ${TOKEN}"}}}}),
            encoding="utf-8")
        plan = build_init_plan(home, env, binary=BIN, platform=platform, only="cursor")
        assert plan.clients[0].wrapped == ["x"]

    # W3
    def test_uninstall_cli_exits_one_on_refusal(self, sandbox, monkeypatch, capsys):
        home, _, _ = sandbox
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
        monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
        monkeypatch.setattr(onboard, "resolve_binary", lambda **kw: (BIN, None))
        code, _, _ = TestCli.run_cli(monkeypatch, capsys, "init", "--client", "cursor", "--yes")
        assert code == 0
        (home / ".config" / "tollbooth" / "backups").rename(home / "moved-backups")
        code, out, _ = TestCli.run_cli(monkeypatch, capsys, "uninstall", "--client", "cursor",
                                       "--yes")
        assert code == 1 and "no backup" in out

    # test gaps
    def test_disabled_entries_are_kept_and_listed(self, sandbox):
        home, env, platform = sandbox
        path = home / ".cursor" / "mcp.json"
        path.write_text(json.dumps({"mcpServers": {
            "off": {"command": "x", "disabled": True}, "on": {"command": "y"}}}),
            encoding="utf-8")
        plan, _ = init(home, env, platform, only="cursor")
        assert plan.clients[0].kept == [("off", "disabled")]
        assert read_json(path)["mcpServers"]["off"] == {"command": "x", "disabled": True}

    def test_uninstall_backs_up_first(self, sandbox):
        home, env, platform = sandbox
        init(home, env, platform, only="cursor")
        wired = (home / ".cursor" / "mcp.json").read_bytes()
        apply_uninstall(build_uninstall_plan(home, env, platform, only="cursor"))
        [bak] = (home / ".config" / "tollbooth" / "backups").glob("uninstall.cursor-*.json")
        assert bak.read_bytes() == wired

    def test_write_never_overwrites_existing_config(self, tmp_path):
        path = tmp_path / "c.yaml"
        path.write_text("mine\n", encoding="utf-8")
        with pytest.raises(OnboardError, match="refusing to overwrite"):
            onboard._write_new_private(path, "theirs\n")
        assert path.read_text(encoding="utf-8") == "mine\n"

    def test_move_refuses_if_gateway_key_appeared(self, sandbox):
        home, env, platform = sandbox
        plan = build_init_plan(home, env, binary=BIN, platform=platform, only="cursor")
        with pytest.raises(OnboardError, match="meanwhile"):
            onboard._move_servers({"mcpServers": {"tollbooth": {}}}, plan.clients[0], BIN)

    # INFOs
    def test_backup_tie_break_picks_the_newest(self, tmp_path, monkeypatch):
        path = tmp_path / "m.json"
        path.write_text("1", encoding="utf-8")

        class Frozen:
            @staticmethod
            def now(tz):
                from datetime import datetime as real

                return real(2026, 1, 1, tzinfo=tz)

        monkeypatch.setattr(onboard, "datetime", Frozen)
        backup(path, "c", tmp_path / "b")
        path.write_text("2", encoding="utf-8")
        newest = backup(path, "c", tmp_path / "b")
        assert onboard._latest_backup("c", tmp_path / "b") == newest

    def test_non_finite_number_refuses_instead_of_writing_invalid_json(self, tmp_path):
        path = tmp_path / "c.json"
        path.write_text('{"x": 1e400}', encoding="utf-8")
        with pytest.raises(OnboardError):
            write_json_atomic(path, lambda d: d)
        assert path.read_text(encoding="utf-8") == '{"x": 1e400}'

    def test_relative_binary_is_refused(self, tmp_path, monkeypatch):
        monkeypatch.setattr(onboard, "_gateway_command", lambda: "tollbooth")
        run = FakeRun({("cache", "dir"): f"{tmp_path / 'cache'}\n"})
        with pytest.raises(OnboardError, match="absolute"):
            resolve_binary(prefix=tmp_path / "venv", env={"UV": "uv"}, version="1", run=run)

    def test_plan_escapes_control_characters_in_names(self, sandbox):
        home, env, platform = sandbox
        path = home / ".cursor" / "mcp.json"
        path.write_text(json.dumps({"mcpServers": {"x\x1b[2Jevil": {"command": "y"}}}),
                        encoding="utf-8")
        text = render_plan(build_init_plan(home, env, binary=BIN, platform=platform))
        assert "\x1b" not in text and "\\x1b[2J" in text

    def test_partial_hook_install_adds_only_the_missing_kind(self, sandbox):
        home, env, platform = sandbox
        init(home, env, platform, only="claude-code")
        path = home / ".claude" / "settings.json"
        write_json_atomic(path, lambda d: {**d, "hooks": {
            k: v for k, v in d["hooks"].items() if k != "PostToolUse"}})
        init(home, env, platform, only="claude-code")
        hooks = read_json(path)["hooks"]
        assert len(hooks["PreToolUse"]) == 2 and len(hooks["PostToolUse"]) == 1

    def test_malformed_hooks_block_refuses_untouched(self, sandbox):
        home, env, platform = sandbox
        path = home / ".claude" / "settings.json"
        path.write_text('{"hooks": {"PreToolUse": "not-a-list"}}', encoding="utf-8")
        before = path.read_bytes()
        plan, _ = init(home, env, platform, only="claude-code")
        assert plan.clients[0].status == "refuse"
        assert path.read_bytes() == before


class TestOpusReverifyFixes:
    """Opus re-verification: R1-R3, the R4 untested guards, INFOs 1-3."""

    HAND = "/opt/tb/tollbooth hook {kind} -c /home/me/proj/tb.yaml"

    @staticmethod
    def _add_hand_hooks(path, cmd):
        def add(d):
            hooks = dict(d.get("hooks", {}))
            for event, kind in (("PreToolUse", "pre"), ("PostToolUse", "post")):
                hooks[event] = list(hooks.get(event, [])) + [{"matcher": "*", "hooks": [
                    {"type": "command", "command": cmd.format(kind=kind)}]}]
            return {**d, "hooks": hooks}
        write_json_atomic(path, add)

    # R1
    def test_uninstall_does_not_claim_removed_while_stale_init_hooks_live(self, sandbox):
        home, env, platform = sandbox
        init(home, {"XDG_CONFIG_HOME": str(home / "xdg1")}, platform, only="claude-code")
        plan, _ = init(home, env, platform, only="claude-code")
        assert plan.clients[0].status == "refuse"  # init won't stack a second pair
        assert "earlier" in plan.clients[0].reason

    def test_uninstall_reports_leftover_stale_hooks(self, sandbox):
        home, env, platform = sandbox
        path = home / ".claude" / "settings.json"
        init(home, env, platform, only="claude-code")
        stale = str(home / "xdg1" / "tollbooth" / "claude-code.yaml")
        self._add_hand_hooks(path, f"{BIN} hook {{kind}} -c {stale}")
        plan = build_uninstall_plan(home, env, platform, only="claude-code")
        [cp] = plan.clients
        assert cp.status == "remove" and cp.leftover_stale
        messages = "\n".join(apply_uninstall(plan))
        assert "still wired" in messages

    # R2
    def test_hand_wired_hooks_are_left_alone_without_nagging(self, sandbox):
        home, env, platform = sandbox
        self._add_hand_hooks(home / ".claude" / "settings.json", self.HAND)
        plan = build_uninstall_plan(home, env, platform, only="claude-code")
        assert plan.clients[0].status == "absent"
        assert "by hand" in plan.clients[0].reason and "XDG" not in plan.clients[0].reason

    def test_init_refuses_to_stack_on_hand_wired_hooks(self, sandbox):
        home, env, platform = sandbox
        path = home / ".claude" / "settings.json"
        self._add_hand_hooks(path, self.HAND)
        before = path.read_bytes()
        plan, _ = init(home, env, platform, only="claude-code")
        assert plan.clients[0].status == "refuse" and "by hand" in plan.clients[0].reason
        assert path.read_bytes() == before

    def test_hand_wired_gateway_entry_is_absent_not_refused(self, sandbox):
        home, env, platform = sandbox
        path = home / ".cursor" / "mcp.json"
        path.write_text(json.dumps({"mcpServers": {"tollbooth": {
            "command": BIN, "args": ["run", "-c", "/home/me/proj/tb.yaml"]}}}), encoding="utf-8")
        plan = build_uninstall_plan(home, env, platform, only="cursor")
        assert plan.clients[0].status == "absent" and "by hand" in plan.clients[0].reason

    # R3
    @pytest.mark.parametrize("damage", ["rename", "typo"])
    def test_uninstall_works_when_gateway_config_is_broken(self, sandbox, damage):
        home, env, platform = sandbox
        path = home / ".cursor" / "mcp.json"
        original = read_json(path)
        init(home, env, platform, only="cursor")
        cfg = home / ".config" / "tollbooth" / "cursor.yaml"
        if damage == "rename":
            cfg.rename(cfg.with_suffix(".bak"))
        else:
            cfg.write_text(cfg.read_text(encoding="utf-8") + "bogus_key: 1\n", encoding="utf-8")
        plan = build_uninstall_plan(home, env, platform, only="cursor")
        assert plan.clients[0].status == "remove"
        apply_uninstall(plan)
        assert read_json(path) == original

    def test_missing_config_message_says_missing_and_how_to_repair(self, sandbox):
        home, env, platform = sandbox
        init(home, env, platform, only="cursor")
        (home / ".config" / "tollbooth" / "cursor.yaml").unlink()
        plan = build_init_plan(home, env, binary=BIN, platform=platform, only="cursor")
        reason = plan.clients[0].reason
        assert plan.clients[0].status == "broken"
        assert "missing" in reason and "exists" not in reason
        assert "tollbooth uninstall" in reason

    # R4 guards
    def test_uninstall_exits_one_when_one_refused_and_one_removed(
        self, sandbox, monkeypatch, capsys
    ):
        home, _, _ = sandbox
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
        monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
        monkeypatch.setattr(onboard, "resolve_binary", lambda **kw: (BIN, None))
        TestCli.run_cli(monkeypatch, capsys, "init", "--yes")
        (home / ".cursor" / "mcp.json").write_text("{ broken", encoding="utf-8")
        code, out, _ = TestCli.run_cli(monkeypatch, capsys, "uninstall", "--yes")
        assert code == 1 and "claude-code: tollbooth removed" in out

    def test_relative_claude_config_dir_is_refused_not_silently_ignored(self, tmp_path):
        (tmp_path / ".claude").mkdir()
        plan = build_init_plan(tmp_path, {"CLAUDE_CONFIG_DIR": "rel/cc"}, binary=BIN,
                               platform="linux")
        [cp] = plan.clients
        assert cp.status == "refuse" and "CLAUDE_CONFIG_DIR" in cp.reason

    def test_gateway_entry_must_have_exact_run_shape(self, sandbox):
        home, env, platform = sandbox
        cfg = home / ".config" / "tollbooth" / "cursor.yaml"
        path = home / ".cursor" / "mcp.json"
        path.write_text(json.dumps({"mcpServers": {"tollbooth": {
            "command": BIN, "args": ["serve", "-c", str(cfg)]}}}), encoding="utf-8")
        plan = build_init_plan(home, env, binary=BIN, platform=platform, only="cursor")
        assert plan.clients[0].status == "refuse"

    def test_kept_names_are_escaped(self, sandbox):
        home, env, platform = sandbox
        (home / ".cursor" / "mcp.json").write_text(json.dumps({"mcpServers": {
            "ok": {"command": "x"}, "e\x1b[2Jvil": {"type": "sse", "url": "https://x"}}}),
            encoding="utf-8")
        text = render_plan(build_init_plan(home, env, binary=BIN, platform=platform))
        assert "\x1b" not in text and "not protected: e\\x1b[2Jvil" in text

    def test_uv_tool_dir_failure_is_a_clean_error(self, tmp_path):
        import subprocess

        cache = tmp_path / "cache"
        prefix = cache / "archive-v0" / "x"
        prefix.mkdir(parents=True)

        def run(cmd, **kwargs):
            if cmd[1:] == ["tool", "dir", "--bin"]:
                raise subprocess.CalledProcessError(2, cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout=f"{cache}\n", stderr="")

        with pytest.raises(OnboardError, match="uv tool dir"):
            resolve_binary(prefix=prefix, env={"UV": "uv"}, version="1", run=run)

    def test_relative_hook_binary_is_broken(self, sandbox):
        home, env, platform = sandbox
        init(home, env, platform, only="claude-code")
        path = home / ".claude" / "settings.json"
        path.write_text(path.read_text(encoding="utf-8").replace(BIN, "tollbooth"),
                        encoding="utf-8")
        plan = build_init_plan(home, env, binary=BIN, platform=platform, only="claude-code")
        assert plan.clients[0].status == "broken"

    # INFOs
    def test_uninstall_unknown_client_errors_like_init(self, sandbox):
        home, env, _ = sandbox
        with pytest.raises(OnboardError, match="not found"):
            build_uninstall_plan(home, env, "linux", only="claude-desktop")

    def test_non_finite_number_refused_at_plan_time(self, sandbox):
        home, env, platform = sandbox
        (home / ".cursor" / "mcp.json").write_text(
            '{"mcpServers": {"a": {"command": "x"}}, "n": 1e400}', encoding="utf-8")
        plan = build_init_plan(home, env, binary=BIN, platform=platform)
        status = {c.client.name: c.status for c in plan.clients}
        assert status["cursor"] == "refuse" and status["claude-code"] == "install"

    def test_uninstall_cli_exits_one_when_stale_hooks_remain(
        self, sandbox, monkeypatch, capsys
    ):
        home, _, _ = sandbox
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
        monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
        monkeypatch.setattr(onboard, "resolve_binary", lambda **kw: (BIN, None))
        TestCli.run_cli(monkeypatch, capsys, "init", "--client", "claude-code", "--yes")
        stale = str(home / "xdg1" / "tollbooth" / "claude-code.yaml")
        self._add_hand_hooks(home / ".claude" / "settings.json",
                             f"{BIN} hook {{kind}} -c {stale}")
        code, out, _ = TestCli.run_cli(monkeypatch, capsys, "uninstall", "--client",
                                       "claude-code", "--yes")
        assert code == 1 and "still wired" in out

    # Pins from the final Opus check.
    def test_missing_config_fallback_still_never_resurrects_deleted_servers(self, sandbox):
        home, env, platform = sandbox
        path = home / ".cursor" / "mcp.json"
        init(home, env, platform, only="cursor")
        (home / ".config" / "tollbooth" / "cursor.yaml").unlink()
        write_json_atomic(path, lambda d: {**d, "mcpServers": {
            k: v for k, v in d["mcpServers"].items() if k != "legacy"}})
        apply_uninstall(build_uninstall_plan(home, env, platform, only="cursor"))
        assert set(read_json(path)["mcpServers"]) == {"github", "linear"}

    def test_hand_wired_tollbooth_dir_with_other_name_is_not_stale(self, sandbox):
        home, env, platform = sandbox
        self._add_hand_hooks(home / ".claude" / "settings.json",
                             f"{BIN} hook {{kind}} -c /home/me/tollbooth/mine.yaml")
        plan = build_uninstall_plan(home, env, platform, only="claude-code")
        assert plan.clients[0].status == "absent" and "by hand" in plan.clients[0].reason


class TestAdjudicated:
    """/adjudicate verdicts (2026-10-03): D1 Cursor, D2 uvx downgrade, plus the
    no-panel decisions (Linux Desktop detection)."""

    # D1: an untyped url entry's transport is unknown (Cursor doesn't document
    # its inference) — leave it with the client.
    def test_untyped_url_stays_with_the_client(self, sandbox):
        home, env, platform = sandbox
        (home / ".cursor" / "mcp.json").write_text(json.dumps({"mcpServers": {
            "untyped": {"url": "https://a.example/mcp"},
            "typed": {"type": "http", "url": "https://b.example/mcp"},
            "stdio": {"command": "x"}}}), encoding="utf-8")
        plan = build_init_plan(home, env, binary=BIN, platform=platform, only="cursor")
        assert plan.clients[0].wrapped == ["typed", "stdio"]
        assert any(n == "untyped" and "transport" in why for n, why in plan.clients[0].kept)

    def test_typed_http_entry_type_key_is_accepted_by_the_gateway(self, sandbox):
        home, env, platform = sandbox
        (home / ".cursor" / "mcp.json").write_text(json.dumps({"mcpServers": {
            "typed": {"type": "http", "url": "https://b.example/mcp"}}}), encoding="utf-8")
        plan, _ = init(home, env, platform, only="cursor")
        from tollbooth.config import load_config

        cfg = home / ".config" / "tollbooth" / "cursor.yaml"
        assert load_config(cfg).servers["typed"].url == "https://b.example/mcp"

    def test_cursor_is_labelled_experimental(self, sandbox):
        home, env, platform = sandbox
        text = render_plan(build_init_plan(home, env, binary=BIN, platform=platform))
        cursor_line = next(line for line in text.splitlines() if line.startswith("cursor:"))
        assert "experimental" in cursor_line

    def test_warns_that_cursor_also_runs_claude_code_hooks(self, sandbox):
        home, env, platform = sandbox
        text = render_plan(build_init_plan(home, env, binary=BIN, platform=platform))
        assert "Cursor also runs Claude Code's hooks" in text

    def test_no_cursor_warning_without_cursor(self, sandbox):
        home, env, platform = sandbox
        (home / ".cursor" / "mcp.json").unlink()
        text = render_plan(build_init_plan(home, env, binary=BIN, platform=platform))
        assert "Cursor also runs" not in text

    # D2: a pinned old uvx run must not replace a newer tool install.
    def test_refuses_to_downgrade_a_newer_tool_install(self, tmp_path):
        cache = tmp_path / "cache"
        prefix = cache / "archive-v0" / "x"
        prefix.mkdir(parents=True)
        run = FakeRun({
            ("cache", "dir"): f"{cache}\n",
            ("tool", "dir", "--bin"): "/u/bin\n",
            ("tool", "list"): "mcp-tollbooth v0.4.0\n- tollbooth\nruff v0.6.0\n- ruff\n",
        })
        with pytest.raises(OnboardError, match="newer"):
            resolve_binary(prefix=prefix, env={"UV": "/u/uv"}, version="0.3.0", run=run)

    @pytest.mark.parametrize("listing", ["", "ruff v0.6.0\n- ruff\n", "mcp-tollbooth v0.2.1\n"])
    def test_installs_when_absent_or_older(self, tmp_path, listing):
        cache = tmp_path / "cache"
        prefix = cache / "archive-v0" / "x"
        prefix.mkdir(parents=True)
        run = FakeRun({
            ("cache", "dir"): f"{cache}\n",
            ("tool", "dir", "--bin"): "/u/bin\n",
            ("tool", "list"): listing,
        })
        binary, install = resolve_binary(
            prefix=prefix, env={"UV": "/u/uv"}, version="0.4.0", run=run)
        assert install is not None and install[-1] == "mcp-tollbooth==0.4.0"

    # Measured: Claude Desktop shipped an official Linux beta (2026-06-30).
    # Detection is existence-gated, so a wrong guess can only mean "not found".
    def test_desktop_detected_on_linux(self, tmp_path):
        cfg = tmp_path / ".config" / "Claude" / "claude_desktop_config.json"
        cfg.parent.mkdir(parents=True)
        cfg.write_text("{}", encoding="utf-8")
        [client] = detect_clients(tmp_path, {}, "linux")
        assert (client.name, client.path) == ("claude-desktop", cfg)

    def test_desktop_linux_honors_xdg_config_home(self, tmp_path):
        cfg = tmp_path / "xdg" / "Claude" / "claude_desktop_config.json"
        cfg.parent.mkdir(parents=True)
        cfg.write_text("{}", encoding="utf-8")
        [client] = detect_clients(tmp_path, {"XDG_CONFIG_HOME": str(tmp_path / "xdg")}, "linux")
        assert client.path == cfg
