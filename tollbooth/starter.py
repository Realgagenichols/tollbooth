"""The starter config `tollbooth init` writes (R17).

Rendered as commented YAML — not hidden in code — so the user can see and own
every rule. The rules are TRIPWIRES for the risky things agents actually do,
not a boundary: a shell can compose around any regex (limitation L7). They
target the virtual `claude` server, i.e. Claude Code's built-in tools via the
hook adapter; in a gateway-only (Desktop/Cursor) config they are inert.
Every rule is proven to fire on a realistic event and to stay silent on a
benign near-miss (tests/test_starter.py).
"""

from pathlib import Path

import yaml

from tollbooth.config import StdioUpstreamConfig, UpstreamConfig

# (name, action, tool, field, regex, comment). Regexes are YAML single-quoted
# below (backslashes literal; a ' is escaped as '' by the renderer).

# The rest of ONE shell command: quoted strings are skipped whole (a `;` in a
# quoted header or an `&` in a URL stays inside the command), and an unquoted
# `&&`, `||`, `;` or `|` ends it. Rules use this instead of `.*` so a flag in
# the NEXT command cannot complete a match (`git push … && uv tool install
# --force` is not a force-push).
_SAME_COMMAND = r"""(?:'[^']*'|"[^"]*"|(?!&&|\|\||;|\|)[^'"])*"""

_RULES: tuple[tuple[str, str, str, str, str, str], ...] = (
    (
        "no-pipe-to-shell", "deny", "Bash", "command",
        r"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(\S*/)?(ba|z|da)?sh\b"
        r"|\b(ba|z|da)?sh\s+-c\s+[\"']?\$\(\s*(curl|wget)\b"
        r"|\b(ba|z|da)?sh\s+<\(\s*(curl|wget)\b",
        "Running a downloaded script: curl|sh, sh -c \"$(curl ...)\", bash <(curl ...).",
    ),
    (
        "credential-file-read", "require-approval", "Read", "file_path",
        # (?i): macOS filesystems are case-insensitive — /.AWS/Credentials is
        # the same file.
        r"(?i)(/\.ssh/id_[a-z0-9_]+$|/\.aws/credentials$"
        r"|(^|/)\.env(\.(?!example$|sample$|template$)[A-Za-z0-9_-]+)?$"
        r"|/\.netrc$|/\.pgpass$|/\.docker/config\.json$|/\.kube/config$)",
        "Reading a credential file (SSH key, AWS creds, .env, ...).",
    ),
    (
        "credential-file-cat", "require-approval", "Bash", "command",
        # The reader must be a COMMAND (line start, or after ; & | ( or a
        # backtick, optionally behind sudo) and the path on the same line,
        # starting like a path: the word "more" in a heredoc's prose followed
        # by Python's `o.env[...]` lines later is not `more .env`.
        r"(?im)(?:^|[;&|(`])\s*(?:sudo\s+)?(cat|less|more|head|tail|bat|cp|scp)\b[^|;&\n]*"
        r"(?<![\w.])(\.ssh/id_[a-z0-9_]+\b(?!\.pub)|\.aws/credentials"
        r"|\.env\b(?!\.(example|sample|template))|\.netrc|\.pgpass|\.kube/config)",
        "The same credential files, read through the shell.",
    ),
    (
        "destructive-rm", "require-approval", "Bash", "command",
        r"\brm\s+(-[a-zA-Z]*[rR][a-zA-Z]*\s+|--recursive\s+)(-{1,2}[a-zA-Z-]+\s+)*"
        r"[\"']?(/|~|\$HOME)[\"']?(/\*?)?(\s|$)",
        "Recursive delete of /, ~ or $HOME.",
    ),
    (
        "force-push", "require-approval", "Bash", "command",
        r"\bgit\s+(-\S+(\s+[^-\s]\S*)?\s+)*push\b" + _SAME_COMMAND
        + r"(\s--force\b|\s-f\b|\s\+\S)",
        "Rewriting remote history.",
    ),
    (
        "curl-upload", "require-approval", "Bash", "command",
        # Loopback targets are excluded: posting a fixture to a local dev server
        # is everyday testing, and a noisy first report gets tollbooth removed.
        # The exclusion applies only when nothing after `curl` names another
        # host by URL: "localhost" before the command, in a URL path, or beside
        # a remote URL does not silence the rule, and `localhost:x@evil.com`
        # is not loopback. (A remote host written WITHOUT a scheme next to a
        # quoted "localhost" still slips through — a tripwire, not a boundary.)
        # (?s): continuations and multi-line scripts are one command string.
        # Every look-ahead stays inside the curl command itself (_SAME_COMMAND):
        # `curl … && tar -T list` is not an upload.
        r"(?is)\bcurl\b(?=" + _SAME_COMMAND
        + r"(\s(-d|--data(-binary|-raw|-urlencode)?)\s*@|\s-F\s*\S*=@|\s(-T|--upload-file)\s))"
        r"((?=" + _SAME_COMMAND
        + r"https?://(?!(localhost|127\.0\.0\.1|\[::1\])(:\d+)?([/?#'\"\s]|$)))"
        r"|(?!" + _SAME_COMMAND
        + r"[\s'\"](https?://)?(localhost|127\.0\.0\.1|\[::1\])(:\d+)?([/?#'\"\s]|$)))",
        "Uploading a local file with curl to a remote host (an exfiltration shape).",
    ),
)

STARTER_RULE_NAMES: tuple[str, ...] = tuple(rule[0] for rule in _RULES)


def _servers_block(servers: dict[str, UpstreamConfig]) -> str:
    if not servers:
        return "servers: {}\n"
    data: dict[str, dict] = {}
    for name, spec in servers.items():
        if isinstance(spec, StdioUpstreamConfig):
            entry: dict[str, object] = {"command": spec.command}
            if spec.args:
                entry["args"] = spec.args
            if spec.env:
                entry["env"] = spec.env
        else:
            entry = {"url": spec.url}
            if spec.headers:
                entry["headers"] = spec.headers
        data[name] = entry
    return yaml.safe_dump({"servers": data}, sort_keys=False, default_flow_style=False)


def render_starter_config(*, servers: dict[str, UpstreamConfig], audit_log: Path) -> str:
    rules = []
    for name, action, tool, field, regex, comment in _RULES:
        rules.append(
            f"    # {comment}\n"
            f"    - name: {name}\n"
            f"      action: {action}\n"
            f"      server: claude\n"
            f"      tool: {tool}\n"
            f"      where:\n"
            f"        {field}:\n"
            f"          regex: '{regex.replace(chr(39), chr(39) * 2)}'\n"
        )
    audit = yaml.safe_dump(
        {"audit": {"log": str(audit_log), "record": "metadata"}},
        sort_keys=False, default_flow_style=False,
    )
    return (
        "# tollbooth.yaml — written by `tollbooth init`.\n"
        "#\n"
        "# OBSERVE MODE: every tool call and result is checked and recorded, but\n"
        "# nothing is blocked or redacted. Use your agent for a while, run\n"
        "# `tollbooth report`, then change `mode: observe` to `mode: enforce`.\n"
        "mode: observe\n"
        "\n"
        + _servers_block(servers)
        + "\n"
        "# The rules below are tripwires for risky agent behavior, not a sandbox:\n"
        "# a shell can always compose around a regex. `require-approval` becomes\n"
        "# Claude Code's own \"ask\" prompt once enforcing. Edit freely.\n"
        "policy:\n"
        "  default: allow\n"
        "  failure_mode: closed\n"
        "  rules:\n"
        + "".join(rules)
        + "\n"
        "# Secrets/PAN/PII: blocked when they leave in tool arguments, redacted\n"
        "# when they come back in results.\n"
        "dlp:\n"
        "  enabled: true\n"
        "\n"
        + audit
    )
