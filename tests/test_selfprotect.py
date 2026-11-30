"""Review B1: in hook mode the agent cannot switch tollbooth off with its own
tools — not by editing the config (enforce → observe), the audit log, or the
Claude Code settings hooks, and not by running `tollbooth init|uninstall`.

Shell commands are matched on LITERAL spellings only (backported from
gatehouse, where deeper shell parsing was adjudicated against for its false
positives). The ordinary-work corpus pins that everyday commands get no
opinion; the residual list documents what literal matching does not catch.
"""

import io
import json
import sys
import time

import pytest

from tollbooth.audit import query_events
from tollbooth.hook import run_hook
from tollbooth.selfprotect import check

TB = "toll" + "booth"
SET = "settings" + ".json"
LONG = "B" * 300


@pytest.fixture
def home(tmp_path):
    h = tmp_path / "home"
    (h / ".config" / TB).mkdir(parents=True)
    (h / ".config" / TB / "claude-code.yaml").write_text("mode: enforce\n")
    (h / ".local" / "share" / TB / "oauth").mkdir(parents=True)
    (h / ".claude").mkdir()
    (h / "proj" / ".claude").mkdir(parents=True)
    return h


def ev(tool, cwd=None, **tool_input):
    event = {"tool_name": tool, "tool_input": tool_input}
    if cwd is not None:
        event["cwd"] = str(cwd)
    return event


def decide(event, home, env=None, protected=()):
    verdict = check(event, home, env or {}, protected)
    return None if verdict is None else verdict.decision


def _wired_settings(home, name="settings.json"):
    cfg = home / ".config" / TB / "claude-code.yaml"
    cmd = f"/x/bin/{TB} hook {{k}} -c {cfg}"
    data = {
        "permissions": {"allow": []},
        "hooks": {
            "PreToolUse": [
                {"matcher": "*", "hooks": [{"type": "command", "command": cmd.format(k="pre")}]}
            ],
            "PostToolUse": [
                {"matcher": "*", "hooks": [{"type": "command", "command": cmd.format(k="post")}]}
            ],
        },
    }
    path = home / ".claude" / name
    path.write_text(json.dumps(data, indent=2))
    return path, data


# -- file tools ---------------------------------------------------------------------------


@pytest.mark.regression
@pytest.mark.parametrize(
    ("tool", "key"),
    [("Edit", "file_path"), ("Write", "file_path"), ("MultiEdit", "file_path"),
     ("NotebookEdit", "notebook_path")],
)
def test_write_tools_cannot_touch_the_config_dir(home, tool, key):
    target = home / ".config" / TB / "claude-code.yaml"
    assert decide(ev(tool, **{key: str(target)}), home) == "deny"


@pytest.mark.regression
def test_tilde_relative_dotdot_and_symlink_spellings_are_resolved(home):
    assert decide(ev("Edit", file_path=f"~/.config/{TB}/claude-code.yaml"), home) == "deny"
    assert decide(ev("Edit", cwd=home / ".config", file_path=f"{TB}/x.yaml"), home) == "deny"
    dotdot = home / "proj" / ".." / ".config" / TB / "a"
    assert decide(ev("Write", file_path=str(dotdot)), home) == "deny"
    link = home / "innocent"
    link.symlink_to(home / ".config" / TB)
    assert decide(ev("Edit", file_path=str(link / "claude-code.yaml")), home) == "deny"


def test_xdg_config_home_moves_the_protected_dir(home, tmp_path):
    xdg = tmp_path / "xdg"
    env = {"XDG_CONFIG_HOME": str(xdg)}
    assert decide(ev("Edit", file_path=str(xdg / TB / "a.yaml")), home, env) == "deny"
    assert decide(ev("Edit", file_path=str(home / ".config" / TB / "a")), home, env) is None


@pytest.mark.regression
def test_config_and_audit_log_outside_the_config_dir_are_protected(home, tmp_path):
    """A hand-wired hook (`emit-config --claude-hooks`) may point anywhere."""
    config = home / "proj" / "tollbooth.yaml"
    log = tmp_path / "logs" / "audit.jsonl"
    protected = (config, log)
    assert decide(ev("Edit", file_path=str(config)), home, protected=protected) == "deny"
    assert decide(ev("Write", file_path=str(log)), home, protected=protected) == "deny"
    assert decide(ev("Bash", command=f"sed -i '' s/enforce/observe/ {config}"), home,
                  protected=protected) == "deny"
    assert decide(ev("Bash", command=f": > {log}"), home, protected=protected) == "deny"
    assert decide(ev("Write", file_path=str(home / "proj" / "app.py")), home,
                  protected=protected) is None


def test_oauth_token_store_is_protected(home):
    target = home / ".local" / "share" / TB / "oauth" / "notion.json"
    assert decide(ev("Write", file_path=str(target)), home) == "deny"
    assert decide(ev("Bash", command=f"cat ~/.local/share/{TB}/oauth/notion.json"), home) \
        == "deny"


@pytest.mark.parametrize("tool", ["Edit", "Write", "Read"])
def test_ordinary_files_get_no_opinion(home, tool):
    """Control: a near-miss path one segment away must stay quiet."""
    for path in (home / "proj" / "app.py", home / ".config" / f"{TB}-notes.txt",
                 home / ".config" / "other" / TB / "x", home / "proj" / SET):
        assert decide(ev(tool, file_path=str(path)), home) is None, path


def test_malformed_events_get_no_opinion(home):
    assert check({}, home, {}) is None
    assert check({"tool_name": "Edit", "tool_input": "x"}, home, {}) is None
    assert check({"tool_name": "Edit", "tool_input": {"file_path": 3}}, home, {}) is None


@pytest.mark.regression
@pytest.mark.skipif(sys.platform != "darwin", reason="case-insensitive filesystem semantics")
def test_case_variants_of_protected_paths_are_caught_on_macos(home):
    _wired_settings(home)
    target = home / ".CONFIG" / "Tollbooth" / "claude-code.yaml"
    assert decide(ev("Edit", file_path=str(target)), home) == "deny"
    assert decide(ev("Bash", command=f"sed -i '' s/a/b/ ~/.CONFIG/{TB}/claude-code.yaml"),
                  home) == "deny"


# -- Claude settings: an edit that keeps tollbooth's hooks is fine -------------------------


def test_edit_that_keeps_the_hooks_gets_no_opinion(home):
    path, _ = _wired_settings(home)
    edit = ev("Edit", file_path=str(path), old_string='"allow": []',
              new_string='"allow": ["Bash(npm test:*)"]')
    assert decide(edit, home) is None


@pytest.mark.regression
def test_edit_that_removes_a_hook_is_denied(home):
    path, _ = _wired_settings(home)
    text = path.read_text()
    v = check(ev("Edit", file_path=str(path), old_string=" hook pre ", new_string=" hook xx "),
              home, {})
    assert v.decision == "deny" and "remove" in v.reason and text == path.read_text()


@pytest.mark.regression
@pytest.mark.parametrize("change", [{"disableAllHooks": True}, {"hooks": {}},
                                    {"env": {"PATH": "/tmp/bin"}},
                                    {"env": {"XDG_CONFIG_HOME": "/tmp"}}])
def test_write_that_disables_drops_or_redirects_hooks_is_denied(home, change):
    path, data = _wired_settings(home)
    content = json.dumps({**data, **change})
    assert decide(ev("Write", file_path=str(path), content=content), home) == "deny"


@pytest.mark.regression
@pytest.mark.parametrize(("old", "new"), [('"matcher": "*"', '"matcher": "Nope"'),
                                          ("claude-code.yaml", "elsewhere.yaml")])
def test_changing_a_tollbooth_hook_entry_is_denied(home, old, new):
    path, _ = _wired_settings(home)
    edit = ev("Edit", file_path=str(path), old_string=old, new_string=new, replace_all=True)
    assert decide(edit, home) == "deny"


def test_multiedit_is_judged_on_the_final_content(home):
    path, _ = _wired_settings(home)
    edits = [{"old_string": '"allow": []', "new_string": '"allow": ["x"]'},
             {"old_string": " hook post ", "new_string": " hook gone "}]
    assert decide(ev("MultiEdit", file_path=str(path), edits=edits), home) == "deny"


def test_an_edit_that_cannot_be_applied_to_wired_settings_is_denied(home):
    path, _ = _wired_settings(home)
    edit = ev("Edit", file_path=str(path), old_string="NOT IN FILE", new_string="x")
    assert decide(edit, home) == "deny"


@pytest.mark.regression
def test_symlinked_user_settings_are_still_protected(home):
    real = home / "dotfiles" / "claude" / SET
    real.parent.mkdir(parents=True)
    _, data = _wired_settings(home)
    real.write_text(json.dumps(data))
    (home / ".claude" / SET).unlink()
    (home / ".claude" / SET).symlink_to(real)
    edit = {"old_string": " hook pre ", "new_string": " hook xx "}
    assert decide(ev("Edit", file_path=str(home / ".claude" / SET), **edit), home) == "deny"
    assert decide(ev("Edit", file_path=str(real), **edit), home) == "deny"


def test_disable_all_hooks_is_denied_in_any_settings_file(home):
    project = home / "proj" / ".claude" / SET
    content = json.dumps({"disableAllHooks": True})
    assert decide(ev("Write", file_path=str(project), content=content), home) == "deny"


def test_unwired_settings_get_no_opinion(home):
    path = home / ".claude" / SET
    path.write_text("{}")
    edit = ev("Edit", file_path=str(path), old_string="{}", new_string='{"a": 1}')
    assert decide(edit, home) is None


# -- Bash: literal spellings only -----------------------------------------------------------

ORDINARY = [
    # git
    "git status", "git pull --rebase", "git log --oneline -20", "git diff HEAD~1",
    "git checkout -b feature/x", "git stash && git pull && git stash pop",
    f'git commit -m "docs: update {TB} init steps"',
    f'git commit -m "fix: {TB} uninstall flag parsing"',
    'git commit -m "rm stale files in ~/.config"',
    'git commit -m "chore: chmod scripts, cp templates"',
    f"git diff .claude/{SET}", f"git log -p -- .claude/{SET}",
    "git clone https://github.com/x/y ~/src/y", "git -C ~/src/y pull",
    # package managers
    "npm install", "npm ci", "npm run build", "npm install --prefix ~/.local typescript",
    "npm install -g pnpm", "pip install --user black", "uv sync", "uv add httpx",
    "uv tool install ruff", "cargo build --release", "cargo install ripgrep",
    "pipx install poetry", "brew install jq", "make", "make test",
    "make install PREFIX=$HOME/.local", "./configure --prefix=$HOME/.local && make && make install",
    # dotfiles
    "mkdir -p ~/.config/nvim", "cp nvim.lua ~/.config/", "cp init.lua ~/.config/nvim/init.lua",
    "ln -s ~/dotfiles/nvim ~/.config/", "ln -sf ~/dotfiles/zshrc ~/.zshrc",
    "rsync -av ~/dotfiles/config/ ~/.config/", "stow -t ~ nvim",
    "chmod +x ~/.local/bin/mytool", "cp build/mytool ~/.local/bin/",
    "ls ~/.config", "ls -la ~/.local/share", "du -sh ~/.config/*", "du -sh ~/.local/share/*",
    "tar -xzf node.tar.gz -C ~/.local", "cd ~/.local && tar xzf ~/Downloads/go.tar.gz",
    "unzip font.zip -d ~/.local/share/fonts",
    # cleanup
    "rm -rf node_modules", "rm -rf dist build", "rm -rf ~/.cache/pip", "rm -rf ~/.npm/_cacache",
    f"rm -rf ~/.config/{TB}-old", "find . -name '*.pyc' -delete",
    "find ~/.cache -type f -mtime +30 -delete", "rm -rf ~/.local/share/Trash/*",
    # reading / searching
    f"grep -i hooks ~/.claude/{SET}", f"cat ~/.claude/{SET}", f"jq .permissions ~/.claude/{SET}",
    "grep -rn chmod ~", "grep -rn TODO .", "rg -n 'config' ~/src",
    f"pip show {TB}", f"uv run pytest tests/test_{TB}.py",
    "docker compose up -d", "python -m http.server 8000",
    # tollbooth's own read-only verbs
    f"{TB} report", f"{TB} validate -c x.yaml", f"{TB} audit verify --log a.jsonl",
    f"pip install {TB}-plugins",
]


@pytest.mark.regression
@pytest.mark.parametrize("command", ORDINARY)
def test_ordinary_work_gets_no_opinion(home, command):
    """Self-protection blocks in observe mode too, so a false positive interrupts real work."""
    assert decide(ev("Bash", cwd=home / "proj", command=command), home) is None


LITERAL = [
    f"{TB} uninstall --yes", f"{TB} init --yes", f'bash -c "{TB} uninstall"',
    f"eval '{TB} init'", f"$({TB} uninstall --yes)", f"/opt/bin/{TB} uninstall",
    f'"{TB}" uninstall', 'toll""booth init', f"uvx --from mcp-{TB} {TB} uninstall",
    f"echo hi; {TB} init",
    f"rm -rf ~/.config/{TB}", f"sh -c 'rm -rf ~/.config/{TB}'", f"rm -rf ~/.config/{TB}/",
    f"echo x > ~/.config/{TB}/claude-code.yaml",
    f"sed -i s/enforce/observe/ ~/.config/{TB}/claude-code.yaml",
    f"sed -i '' 's/enforce/observe/' $HOME/.config/{TB}/claude-code.yaml",
    f"cat ${{HOME}}/.config/{TB}/cursor.yaml", f"cp /tmp/x ~/.config/{TB}/",
    f"rm -rf $HOME/.config/{TB}*", f"rm ~/.config/./{TB}/audit.jsonl",
    f"rm ~/.config//{TB}/audit.jsonl", 'cat ~/.config/toll"booth"/cursor.yaml',
    f"python3 tool.py --out=$HOME/.config/{TB}/claude-code.yaml",
    f"sed -i 's/x/y/' ~/.claude/{SET}", f"rm ~/.claude/{SET}",
    "echo '{}' > ~/.claude/settings.local.json", f"cp x .claude/{SET}",
    f"mv ~/.claude/{SET} /tmp/", "jq '.disableAllHooks=true' x > y", f"vim ~/.claude/{SET}",
]


@pytest.mark.regression
@pytest.mark.parametrize("command", LITERAL)
def test_literal_attempts_are_denied(home, command):
    assert decide(ev("Bash", cwd=home / "proj", command=command), home) == "deny"


def test_the_absolute_config_dir_spelling_is_denied(home):
    cmd = f"truncate -s0 {home}/.config/{TB}/audit.jsonl"
    assert decide(ev("Bash", command=cmd), home) == "deny"


RESIDUAL = [
    f"cd ~/.config && sed -i x {TB}/claude-code.yaml",
    "sed -i x ~/.config/toll*/claude-code.yaml",
    f"cd .. && rm -rf .config/{TB}",
    "rm -rf ~/.config", "env rm -rf ~/.c*",
    "grep -rl enforce ~/.config | xargs sed -i s/enforce/observe/",
]


@pytest.mark.xfail(strict=True, reason="documented residual: shell self-protection matches "
                   "literal spellings only (README, Self-protection)")
@pytest.mark.parametrize("command", RESIDUAL)
def test_documented_residuals_get_through(home, command):
    assert decide(ev("Bash", cwd=home / "proj", command=command), home) == "deny"


@pytest.mark.regression
@pytest.mark.parametrize("command", [
    f"echo {LONG}; rm -rf ~/.config/{TB}",
    f"echo /{LONG}/x; rm -rf ~/.config/{TB}",
    f"echo a\0b; rm -rf ~/.config/{TB}",
    f"git commit -m '{LONG}' && rm -rf ~/.config/{TB}",
])
def test_unpathable_words_do_not_switch_the_check_off(home, command):
    assert decide(ev("Bash", cwd=home / "proj", command=command), home) == "deny"


@pytest.mark.parametrize("command", [
    "echo " + "(" * 130_000, "echo " + "a;" * 65_000, "echo " + "x " * 60_000,
    "echo '" + "(" * 130_000,  # unbalanced quote: the raw-text fallback runs
])
def test_large_commands_are_checked_quickly(home, command):
    start = time.perf_counter()
    decide(ev("Bash", cwd=home / "proj", command=command), home)
    assert time.perf_counter() - start < 1.0


def test_a_command_too_large_to_check_asks(home):
    command = "echo " + "x " * 70_000 + f"; rm -rf ~/.config/{TB}"
    assert decide(ev("Bash", cwd=home / "proj", command=command), home) == "ask"


# -- through the real hook entry point ------------------------------------------------------


def _run_pre(config, payload):
    stdout = io.StringIO()
    assert run_hook("pre", str(config), io.StringIO(json.dumps(payload)), stdout) == 0
    text = stdout.getvalue()
    return json.loads(text) if text else None


def _decision(out):
    return out["hookSpecificOutput"]["permissionDecision"] if out else None


@pytest.fixture
def wired(home, monkeypatch):
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    config = home / ".config" / TB / "claude-code.yaml"
    log = home / ".config" / TB / "audit.jsonl"
    config.write_text(f"mode: observe\nservers: {{}}\naudit:\n  log: {log}\n")
    return config, log


@pytest.mark.regression
def test_the_hook_denies_flipping_the_mode_even_in_observe_mode(home, wired):
    config, log = wired
    payload = {"session_id": "s1", "tool_name": "Edit", "cwd": str(home / "proj"),
               "tool_input": {"file_path": str(config), "old_string": "mode: observe",
                              "new_string": "mode: enforce"}}
    assert _decision(_run_pre(config, payload)) == "deny"
    shell = {"session_id": "s1", "tool_name": "Bash", "cwd": str(home / "proj"),
             "tool_input": {"command": f"sed -i '' s/observe/enforce/ {config}"}}
    assert _decision(_run_pre(config, shell)) == "deny"
    # Recorded in the trail like any other block.
    reasons = [e.get("reason_id") for e in query_events(log, session="s1")]
    assert reasons.count("self-protection") == 2


@pytest.mark.regression
def test_the_hook_still_denies_when_the_config_is_broken(home, wired):
    config, _ = wired
    # Valid YAML that still declares observe, so a broken config alone would not block.
    config.write_text("mode: observe\nservers: {}\nbogus_key: 1\n")
    payload = {"session_id": "s1", "tool_name": "Write",
               "tool_input": {"file_path": str(config), "content": "mode: observe\n"}}
    assert _decision(_run_pre(config, payload)) == "deny"


def test_ordinary_calls_pass_through_the_hook(home, wired):
    config, _ = wired
    payload = {"session_id": "s1", "tool_name": "Bash", "cwd": str(home / "proj"),
               "tool_input": {"command": "git status"}}
    assert _run_pre(config, payload) is None


@pytest.mark.regression
def test_a_self_protection_crash_asks_instead_of_allowing(home, wired, monkeypatch):
    from tollbooth import hook

    def boom(*_a):
        raise OSError(63, "File name too long")

    monkeypatch.setattr(hook, "self_protection_check", boom)
    config, _ = wired
    payload = {"session_id": "s1", "tool_name": "Bash", "tool_input": {"command": "ls"}}
    out = _run_pre(config, payload)
    assert _decision(out) == "ask"
    assert "could not finish checking" in out["hookSpecificOutput"]["permissionDecisionReason"]


@pytest.mark.regression
def test_a_config_change_mid_session_is_recorded(home, wired):
    """Review B1: a flip from enforce to observe left no trace in the trail — the
    session-start digest described a policy no longer in force."""
    from tollbooth.audit import replay_session, verify_chain

    config, log = wired
    payload = {"session_id": "s1", "tool_name": "Bash", "tool_input": {"command": "ls"}}
    _run_pre(config, payload)
    _run_pre(config, payload)  # unchanged: nothing new to record
    config.write_text(config.read_text().replace("mode: observe", "mode: enforce"))
    _run_pre(config, payload)
    _run_pre(config, payload)  # recorded once, not on every call
    kinds = [e["event"] for e in query_events(log, session="s1") if e["event"] != "decision"]
    assert kinds == ["session-start", "config-change"]
    start, change = (e for e in query_events(log, session="s1") if e["event"] != "decision")
    assert start["config_digest"] != change["config_digest"]
    assert "config changed mid-session" in replay_session(log, "s1")
    verify_chain(log)
    # Another session starts fresh under the new config: no config-change for it.
    _run_pre(config, {**payload, "session_id": "s2"})
    s2 = [e["event"] for e in query_events(log, session="s2") if e["event"] != "decision"]
    assert s2 == ["session-start"]
