"""Self-protection for hook mode (review B1): the agent must not be able to
switch tollbooth off with its own tools.

The config (which sets `mode: enforce|observe`), its last-good copy, the audit
log, the OAuth token store, and the Claude Code settings hooks that run
tollbooth are all files the agent could otherwise edit. This check runs first
in `tollbooth hook pre`, in every mode — observe mode must not be a way to
disable enforcement later in the session.

It is deliberately conservative about what it claims. File-tool targets are
resolved exactly (`~`, relative paths, `..`, symlinks). A Bash command is only
matched on the paths and verbs it SPELLS OUT: changing directory first, globs,
wrappers, operations on a parent directory and paths built at run time get
past it. Parsing shell more deeply was tried in gatehouse and rejected — each
round closed bypasses and opened false positives that interrupt ordinary work,
and this check blocks in observe mode too. The audit log's hash chain remains
the backstop for what gets through.

Ported from gatehouse's `selfprotect.py`, trimmed to what applies to
tollbooth's hook mode. Standard library only (hook import budget, R20).
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shlex
import sys
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

NAME = "tollbooth"
# Tools whose input names a file they will write.
WRITE_TOOLS = {
    "Write": "file_path",
    "Edit": "file_path",
    "MultiEdit": "file_path",
    "NotebookEdit": "notebook_path",
}
# `tollbooth init|uninstall` rewire what protects the session: the human runs them.
_ADMIN_VERBS = ("init", "uninstall")
# Fallback for commands that do not split into shell words. The path prefix may
# not cross a separator, which keeps the scan linear on hostile input.
_ADMIN_VERB = re.compile(
    r"(?:^|[\s;&|(`$])(?:[^\s;&|(`$]*/)?tollbooth\s+(init|uninstall)\b"
)
# Words whose content is itself a script the shell will run.
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "eval"})
# A settings key that turns every hook off without touching our entries.
_DISABLE_HOOKS = re.compile(r"disableAllHooks", re.IGNORECASE)
# Any Claude Code settings file named in a shell command (user or project).
_SETTINGS_IN_TEXT = re.compile(r"\.claude/settings(?:\.local)?\.json", re.IGNORECASE)
_SETTINGS_NAMES = ("settings.json", "settings.local.json")
# macOS (APFS/HFS+) and Windows match file names case-insensitively:
# `~/.CONFIG/Tollbooth` IS the protected directory there.
_CASE_INSENSITIVE = sys.platform in ("darwin", "win32")
# Bytes of shell command checked within the hook's time budget.
_MAX_COMMAND = 128 * 1024
# Settings env vars that change where or how tollbooth runs: HOME/XDG move its
# config dir, PATH picks which `tollbooth` runs, the rest steer it or Python.
_RISKY_ENV = re.compile(
    r"^(HOME|PATH|XDG_\w+|CLAUDE_CONFIG_DIR|TOLLBOOTH_\w+|PYTHON\w*|VIRTUAL_ENV|UV_\w+)$"
)


@dataclass(frozen=True)
class Verdict:
    decision: Literal["deny", "ask"]
    reason: str


def config_dir(home: Path, env: Mapping[str, str]) -> Path:
    """`$XDG_CONFIG_HOME/tollbooth`, else `~/.config/tollbooth` — the rule
    `tollbooth init` uses (a relative XDG value is invalid and ignored)."""
    base = env.get("XDG_CONFIG_HOME") or ""
    return (Path(base) if os.path.isabs(base) else home / ".config") / NAME


def data_dir(home: Path, env: Mapping[str, str]) -> Path:
    """`$XDG_DATA_HOME/tollbooth`, else `~/.local/share/tollbooth`: where the
    gateway keeps OAuth tokens for upstream servers."""
    base = env.get("XDG_DATA_HOME") or ""
    return (Path(base) if os.path.isabs(base) else home / ".local" / "share") / NAME


def claude_dir(home: Path, env: Mapping[str, str]) -> Path:
    override = env.get("CLAUDE_CONFIG_DIR") or ""
    if override.startswith("~/"):
        return home / override[2:]
    return Path(override) if os.path.isabs(override) else home / ".claude"


def _absolute(raw: str, cwd: Path | None, home: Path) -> Path:
    path = Path(home / raw[2:]) if raw.startswith("~/") else Path(raw)
    if not path.is_absolute():
        path = (cwd or Path.cwd()) / path
    return Path(os.path.normpath(path))


def _resolve(raw: str, cwd: Path | None, home: Path) -> Path:
    # resolve() follows symlinks: `ln -s ~/.config/tollbooth x; edit x/…` is caught.
    path = _absolute(raw, cwd, home)
    try:
        return path.resolve(strict=False)
    except (OSError, ValueError):  # a name too long or with a NUL byte
        return path


def _fold(text: str) -> str:
    return text.casefold() if _CASE_INSENSITIVE else text


def _same_file(a: Path, b: Path) -> bool:
    try:
        return os.path.samefile(a, b)
    except (OSError, ValueError):  # ValueError: a NUL byte in an agent-supplied path
        return False


def _exists(path: Path) -> bool:
    try:
        return path.exists()
    except (OSError, ValueError):
        return False


def _under(path: Path, root: Path) -> bool:
    """`path` is `root` or inside it, by name (case folded where the filesystem folds)."""
    p, r = _fold(str(path)), _fold(str(root))
    return p == r or p.startswith(r.rstrip(os.sep) + os.sep)


def _is_within(path: Path, root: Path) -> bool:
    """True if `path` is `root` or inside it — by name, and by identity: an
    existing ancestor that IS root on disk counts (case variants, hard links)."""
    with contextlib.suppress(OSError, ValueError):
        root = root.resolve(strict=False)
    if _under(path, root):
        return True
    if _exists(root):
        return any(_same_file(a, root) for a in (path, *path.parents) if _exists(a))
    return False


def _is_claude_settings(path: Path) -> bool:
    return _fold(path.name) in _SETTINGS_NAMES and _fold(path.parent.name) == ".claude"


def _is_user_settings(raw: Path, target: Path, user_dir: Path) -> bool:
    """The user-level settings files — however reached: the literal path, a
    case variant, or the dotfiles file a symlinked settings.json points to."""
    for name in _SETTINGS_NAMES:
        settings = user_dir / name
        if _fold(str(target)) == _fold(str(settings.resolve(strict=False))):
            return True
        if _exists(settings) and (_same_file(target, settings) or _same_file(raw, settings)):
            return True
    return _is_claude_settings(raw) and _is_within(raw.parent, user_dir)


def check(
    event: Mapping[str, object],
    home: Path,
    env: Mapping[str, str],
    protected: Iterable[Path] = (),
) -> Verdict | None:
    """The self-protection verdict for one PreToolUse event, or None when it
    has no opinion. `protected` adds files outside the config dir that must
    not be touched — the config passed with `-c`, its last-good copy, and the
    audit log it names."""
    tool = event.get("tool_name")
    tool_input = event.get("tool_input")
    if not isinstance(tool, str) or not isinstance(tool_input, Mapping):
        return None
    cwd_raw = event.get("cwd")
    cwd = Path(cwd_raw) if isinstance(cwd_raw, str) and os.path.isabs(cwd_raw) else None
    roots = (config_dir(home, env), data_dir(home, env), *protected)
    installed = install_paths()
    user_settings_dir = claude_dir(home, env)

    if tool in WRITE_TOOLS:
        raw = tool_input.get(WRITE_TOOLS[tool])
        if not isinstance(raw, str) or not raw:
            return None
        target = _resolve(raw, cwd, home)
        literal = _absolute(raw, cwd, home)
        if any(_is_within(target, root) or _is_within(literal, root) for root in roots):
            return Verdict(
                "deny",
                f"tollbooth: {tool} of tollbooth's own config, audit log or stored "
                "credentials is not allowed from the agent; edit it yourself if you mean to.",
            )
        if _is_user_settings(literal, target, user_settings_dir) or _is_claude_settings(target):
            return _settings_edit_verdict(tool, tool_input, target, home)
        if any(_is_within(target, p) or _is_within(literal, p) for p in installed):
            return Verdict(
                "deny",
                f"tollbooth: {tool} of the installed tollbooth program is not allowed from "
                "the agent; it runs every check.",
            )
        return None

    if tool == "Bash":
        command = tool_input.get("command")
        if not isinstance(command, str):
            return None
        if len(command) > _MAX_COMMAND:
            # Padding a command must not be a way past the check: the user decides.
            return Verdict(
                "ask",
                f"tollbooth: this shell command is too large to check (over "
                f"{_MAX_COMMAND // 1024} KB). Allow it?",
            )
        verb = _admin_verb(command)
        if verb:
            return Verdict(
                "deny",
                f"tollbooth: `{verb}` changes what protects this session; run it "
                "yourself in a terminal.",
            )
        texts = _command_texts(command)
        names_settings = any(_SETTINGS_IN_TEXT.search(t) for t in texts) or any(
            _names_path(texts, user_settings_dir / n, home) for n in _SETTINGS_NAMES
        )
        if any(_DISABLE_HOOKS.search(t) for t in texts) or (
            names_settings and not _read_only(command)
        ):
            return Verdict(
                "deny",
                "tollbooth: the agent may not change Claude Code's settings files from the "
                "shell — they carry the hooks that run tollbooth. Make the change yourself.",
            )
        if not _own_read_verbs(command) and any(_names_path(texts, root, home) for root in roots):
            return Verdict(
                "deny",
                "tollbooth: this command touches tollbooth's own config, audit log or "
                "stored credentials; run it yourself if you mean to.",
            )
        if not _read_only(command) and any(_names_path(texts, p, home) for p in installed):
            return Verdict(
                "deny",
                "tollbooth: this command changes the installed tollbooth program, which runs "
                "every check; run it yourself if you mean to.",
            )
    return None


def install_paths() -> tuple[Path, ...]:
    """The running tollbooth program and the virtualenv it runs from — when this
    process IS the installed `tollbooth` (the hook), not a test or a library
    import. Deleting either, or replacing the program, turns every check off:
    Claude Code lets a call proceed when a hook's command is missing."""
    argv0 = sys.argv[0] if sys.argv else ""
    if os.path.basename(argv0) != NAME:
        return ()
    paths = [Path(os.path.abspath(argv0))]
    if sys.prefix != sys.base_prefix:
        paths.append(Path(sys.prefix))
    return tuple(paths)


# tollbooth's own commands that only read: the agent may check a config or the
# trail (`tollbooth validate -c ~/.config/tollbooth/…` is what errors suggest).
_OWN_READ_VERBS = frozenset({"validate", "report", "audit"})


def _own_read_verbs(command: str) -> bool:
    """Every part of the command is `tollbooth validate|report|audit …`, with no
    redirection or substitution."""
    if re.search(r">|\btee\b|\$\(|`", command):
        return False
    parts = [p.split() for p in re.split(r"&&|\|\||[;|&\n]", command)]
    parts = [w for w in parts if w]
    return bool(parts) and all(
        os.path.basename(w[0]) == NAME and len(w) > 1 and w[1] in _OWN_READ_VERBS
        for w in parts
    )


def _after_edit(tool: str, tool_input: Mapping[str, object], current: str | None) -> str | None:
    """The settings file's content after this edit, or None when it cannot be worked out."""
    if tool == "Write":
        content = tool_input.get("content")
        return content if isinstance(content, str) else None
    if current is None:
        return None
    edits = tool_input.get("edits") if tool == "MultiEdit" else [tool_input]
    if not isinstance(edits, list):
        return None
    text = current
    for edit in edits:
        if not isinstance(edit, Mapping):
            return None
        old, new = edit.get("old_string"), edit.get("new_string")
        if not isinstance(old, str) or not isinstance(new, str) or not old or old not in text:
            return None
        text = text.replace(old, new) if edit.get("replace_all") else text.replace(old, new, 1)
    return text


def _our_groups(settings: object) -> str:
    """Every hook group that runs tollbooth, canonically serialised — the exact
    thing an edit must leave alone (matcher, command, config path, timeout)."""
    if not isinstance(settings, dict) or not isinstance(settings.get("hooks"), dict):
        return ""
    from tollbooth.hook import parse_hook_command

    picked: dict[str, list] = {}
    for event, groups in settings["hooks"].items():
        for group in groups if isinstance(groups, list) else []:
            hooks = group.get("hooks") if isinstance(group, dict) else None
            for hook in hooks if isinstance(hooks, list) else []:
                command = hook.get("command") if isinstance(hook, dict) else None
                if parse_hook_command(command):
                    picked.setdefault(str(event), []).append(group)
                    break
    return json.dumps(picked, sort_keys=True) if picked else ""


def _switches_hooks_off(settings: object) -> bool:
    return isinstance(settings, dict) and (
        settings.get("disableAllHooks") is True or settings.get("allowManagedHooksOnly") is True
    )


def _risky_env_change(before: object, after: object) -> list[str]:
    def env(d: object) -> dict:
        e = d.get("env") if isinstance(d, dict) else None
        return e if isinstance(e, dict) else {}

    b, a = env(before), env(after)
    return sorted(
        k for k in set(b) | set(a) if _RISKY_ENV.match(str(k)) and b.get(k) != a.get(k)
    )


def _settings_edit_verdict(
    tool: str, tool_input: Mapping[str, object], target: Path, home: Path
) -> Verdict | None:
    """The agent editing a Claude settings file: no opinion while tollbooth's
    hooks survive the edit (users routinely have Claude add a permission), but
    deny when the result would drop or alter a tollbooth hook, switch hooks
    off, or redirect where tollbooth runs."""
    shown = _show(target, home)
    deny = Verdict(
        "deny",
        f"tollbooth: this change to {shown} would remove, alter or switch off the hooks "
        "that run tollbooth, so the agent may not make it. Make the change yourself if "
        "you mean to.",
    )
    try:
        current: str | None = target.read_text(encoding="utf-8")
    except (OSError, ValueError):
        current = None
    try:
        before = json.loads(current) if current is not None else {}
    except ValueError:
        before = {}
    after_text = _after_edit(tool, tool_input, current)
    try:
        after = json.loads(after_text) if after_text is not None else None
    except ValueError:
        after = None
    ours_before = _our_groups(before)
    if after is None:
        # Cannot tell what the file would become: only harmless if tollbooth is not in it.
        return deny if ours_before else None
    if _switches_hooks_off(after) or _risky_env_change(before, after):
        return deny
    if ours_before and _our_groups(after) != ours_before:
        return deny
    return None


def _shell_words(command: str) -> list[str] | None:
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        return list(lexer)
    except ValueError:
        return None


def _admin_verb(command: str, depth: int = 0) -> str | None:
    """`tollbooth init|uninstall` in command position, however it is quoted.

    Checked on shell WORDS, not joined text: `"tollbooth" init` is the command,
    while `git commit -m 'docs: tollbooth init'` is one quoted word that merely
    contains the phrase. A quoted word handed to a shell (`bash -c '…'`,
    `eval '…'`) or holding a substitution (`"$(…)"`) is read again."""
    words = _shell_words(command)
    if words is None:
        match = _ADMIN_VERB.search(command)
        return f"{NAME} {match.group(1)}" if match else None
    for word, following in zip(words, words[1:], strict=False):
        program = os.path.basename(word.lstrip("$(`"))
        if program in (NAME, f"{NAME}.main") and following in _ADMIN_VERBS:
            return f"{NAME} {following}"
    if depth < 3:
        for i, word in enumerate(words):
            script = " " in word and (
                "$(" in word
                or "`" in word
                or any(
                    os.path.basename(w) in _SHELLS or w.startswith("-c")
                    for w in words[max(0, i - 2) : i]
                )
            )
            if script and (verb := _admin_verb(word, depth + 1)):
                return verb
    return None


_READ_ONLY = {
    "cat", "less", "more", "head", "tail", "grep", "egrep", "rg", "jq", "bat", "wc",
    "file", "stat", "ls", "diff", "cmp", "md5", "shasum", "sha256sum",
}
_GIT_READ = frozenset({"diff", "log", "show", "status", "blame"})


def _read_only(command: str) -> bool:
    """Every part of the command is a plain read: no redirection, no writing tool."""
    if re.search(r">|\btee\b|--in-place|--output|\$\(|`", command):
        return False
    for part in re.split(r"&&|\|\||[;|&\n]", command):
        words = part.split()
        if not words:
            continue
        name = os.path.basename(words[0])
        if name == "git" and len(words) > 1 and words[1] in _GIT_READ:
            continue
        if name not in _READ_ONLY:
            return False
    return True


def _command_texts(command: str) -> list[str]:
    """The command as written, as the shell will see it after unquoting
    (`toll""booth`), and both with redundant path segments collapsed (`//`, `/./`)."""
    texts = [command]
    with contextlib.suppress(ValueError):  # unbalanced quotes: the raw text is still checked
        texts.append(" ".join(shlex.split(command, posix=True)))
    collapsed = [re.sub(r"/{2,}", "/", re.sub(r"/(?:\./)+", "/", t)) for t in texts]
    return [_fold(t) for t in dict.fromkeys(texts + collapsed)]


def _names_path(texts: list[str], target: Path, home: Path) -> bool:
    """True if any form of the command literally names `target` in a common spelling."""
    spellings = {str(target)}
    with contextlib.suppress(OSError, ValueError):
        spellings.add(str(target.resolve(strict=False)))
    try:
        rel = target.relative_to(home)
    except ValueError:
        rel = None
    if rel is not None:
        spellings |= {f"~/{rel}", f"$HOME/{rel}", f"${{HOME}}/{rel}"}
    if target.name == NAME:
        spellings |= {
            f"{var}/{NAME}"
            for name in ("XDG_CONFIG_HOME", "XDG_DATA_HOME")
            for var in (f"${name}", f"${{{name}}}")
        }
    folded = {_fold(sp) for sp in spellings}
    # The spelling must end where the path does: `tollbooth-old` is another
    # directory. Glob and brace characters still count as an ending.
    return any(
        re.search(re.escape(sp) + r"(?![^/\s'\";&|)`*?\[{])", t) for sp in folded for t in texts
    )


def _show(path: Path, home: Path) -> str:
    try:
        return "~/" + str(path.relative_to(home.resolve(strict=False)))
    except ValueError:
        return str(path)
