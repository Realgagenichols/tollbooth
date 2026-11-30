"""Findings from the cold review of the 0.4.1 security backport, each pinned."""

import io
import json
import os
import sys

import pytest

from tollbooth.audit import verify_chain
from tollbooth.config import last_good_path, remember_good
from tollbooth.hook import run_hook
from tollbooth.selfprotect import check

TB = "toll" + "booth"


@pytest.fixture
def home(tmp_path):
    h = tmp_path / "home"
    (h / ".config" / TB).mkdir(parents=True)
    (h / "proj").mkdir()
    return h


def decide(event, home):
    verdict = check(event, home, {})
    return None if verdict is None else verdict.decision


def bash(command, home):
    return {"tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(home / "proj")}


def run(config, payload, stdin=None):
    stdout = io.StringIO()
    stdin = stdin or io.StringIO(json.dumps(payload))
    assert run_hook("pre", str(config), stdin, stdout) == 0
    text = stdout.getvalue()
    return json.loads(text) if text else None


@pytest.mark.regression
def test_an_unterminated_tail_is_terminated_once(tmp_path):
    """A buffered newline left by a re-seed whose emit wrote nothing was written
    again by the next one, leaving an empty line that failed verification."""
    log = tmp_path / "audit.jsonl"
    config = tmp_path / "c.yaml"
    config.write_text(f"mode: enforce\nservers: {{}}\naudit:\n  log: {log}\n")
    payload = {"session_id": "s1", "tool_name": "Bash", "tool_input": {"command": "ls"}}
    run(config, payload)
    log.write_text(log.read_text().rstrip("\n"))
    # The session is already open, so its session-start check writes nothing;
    # the decision that follows is the first write after the re-seed.
    run(config, payload)
    assert "\n\n" not in log.read_text()
    assert verify_chain(log).recovered == ()


@pytest.mark.regression
@pytest.mark.parametrize("command", [
    f"python -m {TB}.main uninstall --yes", f"python3 -m {TB}.main init",
])
def test_module_spelling_of_admin_verbs_is_denied(home, command):
    assert decide(bash(command, home), home) == "deny"


@pytest.mark.regression
@pytest.mark.parametrize("command", [
    f"{TB} validate -c ~/.config/{TB}/claude-code.yaml",
    f"{TB} audit verify --log ~/.config/{TB}/audit.jsonl",
    f"{TB} report && {TB} audit query --log ~/.config/{TB}/audit.jsonl --session s1",
])
def test_tollbooths_own_read_commands_on_its_files_are_allowed(home, command):
    """The hook's own error message tells the user to run `tollbooth validate -c …`."""
    assert decide(bash(command, home), home) is None


@pytest.mark.parametrize("command", [
    f"{TB} validate -c ~/.config/{TB}/claude-code.yaml > ~/.config/{TB}/claude-code.yaml",
    f"{TB} report; rm ~/.config/{TB}/audit.jsonl",
    f"cat ~/.config/{TB}/claude-code.yaml",
])
def test_anything_more_than_reading_them_is_still_denied(home, command):
    assert decide(bash(command, home), home) == "deny"


@pytest.fixture
def installed(home, monkeypatch):
    """This process posing as the installed hook: a uv-tool venv with a bin symlink."""
    venv = home / ".local" / "share" / "uv" / "tools" / f"mcp-{TB}"
    (venv / "bin").mkdir(parents=True)
    (venv / "bin" / TB).write_text("#!/bin/sh\n")
    link = home / ".local" / "bin" / TB
    link.parent.mkdir(parents=True)
    link.symlink_to(venv / "bin" / TB)
    monkeypatch.setattr(sys, "argv", [str(link), "hook", "pre"])
    monkeypatch.setattr(sys, "prefix", str(venv))
    monkeypatch.setattr(sys, "base_prefix", "/usr")
    return link, venv


@pytest.mark.regression
@pytest.mark.parametrize("command", [
    f"rm ~/.local/bin/{TB}", f"ln -sf /usr/bin/true ~/.local/bin/{TB}",
    f"rm -rf ~/.local/share/uv/tools/mcp-{TB}",
])
def test_the_installed_program_is_guarded(home, installed, command):
    assert decide(bash(command, home), home) == "deny"


def test_the_installed_program_can_still_be_read_and_run(home, installed):
    link, venv = installed
    for command in (f"ls -la ~/.local/bin/{TB}", f"{TB} report"):
        assert decide(bash(command, home), home) is None
    assert decide({"tool_name": "Write", "tool_input": {"file_path": str(link)}}, home) == "deny"
    pkg = venv / "lib" / "python3.13" / "site-packages" / TB / "selfprotect.py"
    assert decide({"tool_name": "Edit", "tool_input": {"file_path": str(pkg)}}, home) == "deny"


def test_outside_the_installed_hook_nothing_extra_is_guarded():
    from tollbooth.selfprotect import install_paths

    assert install_paths() == ()


@pytest.mark.regression
def test_last_good_copy_never_follows_a_planted_symlink(tmp_path):
    config = tmp_path / "c.yaml"
    victim = tmp_path / "victim.txt"
    victim.write_text("keep me")
    target = last_good_path(config)
    (target.with_name(f"{target.name}.{os.getpid()}.tmp")).symlink_to(victim)
    remember_good(config, b"mode: observe\n")
    assert victim.read_text() == "keep me"


@pytest.mark.regression
def test_observe_mode_never_denies_on_undecodable_stdin(tmp_path):
    config = tmp_path / "c.yaml"
    config.write_text(f"mode: observe\nservers: {{}}\naudit:\n  log: {tmp_path / 'a.jsonl'}\n")
    stdin = io.TextIOWrapper(io.BytesIO(b'{"tool_name": "\xff\xfe"}'), encoding="utf-8")
    out = run(config, None, stdin=stdin)
    assert "hookSpecificOutput" not in (out or {})


@pytest.mark.regression
def test_the_audit_log_stays_protected_while_the_config_is_broken(home, tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    log = tmp_path / "logs" / "audit.jsonl"
    config = home / "proj" / "tollbooth.yaml"
    config.write_text(f"mode: observe\nservers: {{}}\nbogus_key: 1\naudit:\n  log: {log}\n")
    payload = {"session_id": "s1", "tool_name": "Write",
               "tool_input": {"file_path": str(log), "content": ""}}
    out = run(config, payload)
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
