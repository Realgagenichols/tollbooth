"""DLP detection engine (R6): span-based scanning with overlap suppression.

Detections carry only a pattern id and character span — never the matched
value. Nothing in this module logs, stores, or interpolates scanned content;
callers redact/block by slicing with the spans (R7).

Regexes are adapted from claude-dlp-guard's rule packs. Its engine controls
false positives with document-level signals (min match counts, nearby context
keywords) that don't exist in a single tool call, so patterns here are tighter
and use per-match validators instead (Luhn for PANs, placeholder rejection for
key=value assignments).
"""

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from tollbooth.pipeline import BlockResult, ResultEdit, ToolCall
from tollbooth.policy import Decision, PolicyResult


@dataclass(frozen=True)
class Detection:
    """One finding: which pattern fired and the span to redact. The value itself
    is never stored. start/end cover the sensitive VALUE only — for a key=value
    pattern that names a `value` group, the key, delimiter, and quotes are left
    outside the span so in-place redaction keeps structured text parseable (D5).
    """

    pattern_id: str
    start: int
    end: int


@dataclass(frozen=True)
class Pattern:
    """A detection pattern. Higher specificity suppresses overlapping lower (R6)."""

    id: str
    regex: re.Pattern[str]
    specificity: int
    # Receives the regex match; False drops it (placeholders, references).
    validator: Callable[[re.Match[str]], bool] | None = None


def luhn_check(number: str) -> bool:
    """Luhn checksum over the digits in `number` (separators ignored)."""
    digits = [int(d) for d in number if d.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    checksum = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


_PLACEHOLDER = re.compile(
    r"^(?:\$\{[A-Za-z_][A-Za-z0-9_]*\}|<.*>|\{\{.*\}\}|\[redacted[^\]]*\]|change_?me|todo|placeholder|dummy"
    r"|(?:redacted)+|your_.*_here|(?:example_?(?:key)?)+|x{4,}|\*{4,}|•{4,})$",
    re.IGNORECASE,
)
_PLACEHOLDER_WORDS = re.compile(r"(?i)your|example|placeholder|redacted|change_?me|x{6,}")
# Review B4: a REFERENCE to a secret is not the secret. Each exemption is as
# narrow as its syntax, because every one of them is a way for a real value to pass:
#  - shell/template expansion: `${…}`, `$(…)`, `{{ … }}`, or a whole `$NAME`
#    (env-style capitals, or a plain lowercase word) — never inside single
#    quotes, where a shell does not expand;
#  - and, for UNQUOTED values only (a quoted value is a literal):
#    a call or subscript on a digit-free name (`os.environ[`, `getenv(`),
#    a dotted path ending in a constant or a secret's name
#    (`process.env.DB_PASSWORD`, `self.password`), or an identifier that names
#    a secret (`password`, `db_password`, `dbPassword`).
_SECRET_WORD = r"(?:password|passwd|pwd|secret|token|key)"
_REFERENCE = re.compile(r"^(?:\$\{|\$\(|\{\{|\$(?:[A-Z_][A-Z0-9_]*|[a-z_]+)[),;]*$)")
_CODE_EXPRESSION = re.compile(
    # A WHOLE call or subscript on a digit-free name: `getenv(KEY)`, or one cut off at a quote
    # or space (`os.environ[`, `os.environ.get(`) whose arguments _call_default_is_real reads.
    # `Summer(2024)Pass` continues past its bracket, so it is a value, not a call.
    r"^(?:[A-Za-z_][A-Za-z_.]*[\[(](?:[^()\[\]]*[\])][),;]*)?$"
    r"|[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*\.(?:[A-Z][A-Z0-9_]*|(?i:[a-z_]*" + _SECRET_WORD
    + r"[a-z_]*))[),;]*$"
    r"|(?i:" + _SECRET_WORD + r"|api_?key)[),;]*$"
    r"|(?=[A-Za-z]*_)(?i:[a-z_]*" + _SECRET_WORD + r"[a-z_]*)[),;]*$"
    r"|[a-z]+(?:Password|Passwd|Pwd|Secret|Token|Key)[A-Za-z]*[),;]*$)"
)
# `${NAME:-default}`, `${NAME-default}`, `${NAME:=default}`, `${NAME=default}`: the default is
# a literal the shell uses when NAME is unset — a secret written into a reference.
_SHELL_DEFAULT = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*:?[-=?+](?P<default>[^}]*)\}")
_QUOTED = re.compile(r"""(['"])(?P<text>(?:(?!\1).)*)\1""")
# Regex syntax after `password=`: a command that FINDS or HIDES passwords (sed/grep/perl), not
# one that contains a password.
_REGEX_SYNTAX = re.compile(
    r"^\)|\[\^|\[\[:|\[[^\]]*[A-Za-z0-9]-[A-Za-z0-9][^\]]*\][+*?{]|\\[sSdDwWbB1-9]"
)


def _literal_is_real(text: str) -> bool:
    return len(text) >= 4 and not _PLACEHOLDER.match(text) and not _REFERENCE.match(text)


def _call_default_is_real(match: re.Match[str]) -> bool:
    """`os.environ.get("X", "Sup3rS3cret")`: the reference's own first argument is a name; any
    further quoted argument is a default VALUE, read from the rest of the line."""
    rest = match.string[match.start("value"):].split("\n", 1)[0]
    depth, end = 0, len(rest)
    for i, ch in enumerate(rest):
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
            if depth == 0:
                end = i
                break
    literals = [m.group("text") for m in _QUOTED.finditer(rest[:end])]
    return any(_literal_is_real(text) for text in literals[1:])


def _assignment_value_is_real(match: re.Match[str]) -> bool:
    """For key=value matches: reject masked/placeholder values and references
    to a secret held elsewhere (FP control; review B4)."""
    value = match.group("value")
    if _REGEX_SYNTAX.search(value):
        return False
    # The character just before the value says whether (and how) it was quoted.
    quote = match.string[match.start("value") - 1 : match.start("value")]
    if _PLACEHOLDER.match(value):
        return False
    default = _SHELL_DEFAULT.match(value)
    if default and quote != "'":
        return _literal_is_real(default.group("default"))
    if quote != "'" and _REFERENCE.match(value):
        return False
    if quote in ("'", '"'):
        return True
    if _CODE_EXPRESSION.match(value):
        return _call_default_is_real(match)
    return True


def _token_is_real(match: re.Match[str]) -> bool:
    """For prefixed provider tokens: documentation stand-ins (`sk-xxxx…`,
    `sk-your-key-here`) share the prefix but not the entropy — a real token
    mixes digits with at least 8 distinct characters and names no placeholder."""
    token = match.group()
    return (
        any(c.isdigit() for c in token)
        and len(set(token)) >= 8
        and not _PLACEHOLDER_WORDS.search(token)
    )


def _bearer_is_real(match: re.Match[str]) -> bool:
    return _token_is_real(match) and not _REFERENCE.match(match.group("value"))


# PAN brand formats (Visa / Mastercard incl. 2-series / Amex / Discover), Luhn-gated.
_PAN = (
    r"\b(?:"
    r"4\d{3}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}"
    r"|5[1-5]\d{2}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}"
    r"|2(?:22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}"
    r"|6(?:011|5\d{2})[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}"
    r"|3[47]\d{2}[\s-]?\d{6}[\s-]?\d{5}"
    r")\b"
)

# The optional body group makes a full PEM block one detection, so redaction
# covers the key material, not just the header line.
_PEM_KIND = r"(?:RSA\s+|DSA\s+|EC\s+|OPENSSH\s+|ENCRYPTED\s+)?"
_PRIVATE_KEY = (
    rf"-----BEGIN\s+{_PEM_KIND}PRIVATE\s+KEY-----"
    rf"(?:[\s\S]*?-----END\s+{_PEM_KIND}PRIVATE\s+KEY-----)?"
)

# After a key name: an optional closing quote (JSON/YAML-quoted keys; escaped
# as `\"` when the JSON sits inside a shell string), the delimiter, and the
# value's optional opening quote.
_KEY_END = r"""\\?['"]?\s*[=:]\s*\\?['"]?"""

PATTERNS: list[Pattern] = [
    # Exact-format secrets — specificity 3.
    Pattern("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), 3),
    Pattern(
        "github-token",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b"),
        3,
        validator=_token_is_real,
    ),
    Pattern(
        "anthropic-api-key",
        re.compile(r"(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{32,}"),
        3,
        validator=_token_is_real,
    ),
    Pattern(
        "openai-api-key",
        # Legacy keys are one alphanumeric run; scoped keys carry a named
        # prefix. `sk-ant-…` matches neither branch, so the two ids never tie.
        re.compile(
            r"(?<![A-Za-z0-9_-])sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{32,}"
            r"|[A-Za-z0-9]{32,})"
        ),
        3,
        validator=_token_is_real,
    ),
    Pattern(
        "slack-token", re.compile(r"\bxox[abpr]-[A-Za-z0-9-]{20,}"), 3, validator=_token_is_real
    ),
    Pattern(
        "stripe-key", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{20,}"), 3, validator=_token_is_real
    ),
    Pattern(
        "google-api-key",
        re.compile(r"\bAIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])"),
        3,
        validator=_token_is_real,
    ),
    Pattern(
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
        3,
        validator=_token_is_real,
    ),
    Pattern("private-key-pem", re.compile(_PRIVATE_KEY), 3),
    # Structured formats with validation/required context — specificity 2.
    Pattern(
        "aws-secret-key",
        re.compile(
            r"(?i)(?:aws_secret_access_key|aws_secret)" + _KEY_END
            + r"(?P<value>[A-Za-z0-9/+=]{40})"
        ),
        2,
        validator=_assignment_value_is_real,
    ),
    Pattern("pan", re.compile(_PAN), 2, validator=lambda m: luhn_check(m.group())),
    Pattern(
        "connection-string",
        # Credentials (user:pass@) required: a plain DB URL is not sensitive.
        re.compile(
            r"(?i)\b(?:jdbc:)?(?:mongodb(?:\+srv)?|mysql|postgres(?:ql)?|redis|amqp|mssql)"
            r"://[^\s/@:]*:[^\s@]+@\S+"
        ),
        2,
    ),
    Pattern("ssn", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"), 2),
    Pattern(
        "us-phone",
        # Separators are mandatory: 10 bare digits are more often ids than phones.
        re.compile(r"(?<!\d)(?:\+1[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?!\d)"),
        2,
    ),
    # Generic key=value assignments — specificity 1, suppressed by anything above.
    Pattern(
        "api-key-assignment",
        re.compile(
            r"(?i)(?:api[_-]?key|apikey|api[_-]?secret|api[_-]?token)" + _KEY_END
            + r"(?P<value>[A-Za-z0-9_-]{20,})"
        ),
        1,
        validator=_assignment_value_is_real,
    ),
    Pattern(
        "password-assignment",
        # `pwd:` is shell-output noise (the command, working dirs) — pwd only
        # counts with `=`; password/passwd accept `=` or `:`.
        # The value may not END in a backslash: inside a shell string the closing
        # quote arrives escaped (`\"`), and that escape is not part of the secret.
        re.compile(
            r"(?i)(?:(?:password|passwd)" + _KEY_END
            + r"|pwd\s*=\s*['\"]?)(?P<value>[^\s'\"]{7,}[^\s'\"\\])"
        ),
        1,
        validator=_assignment_value_is_real,
    ),
    Pattern(
        # Same finding, second spelling: a command substitution that just prints a literal
        # (`password=$(echo Sup3r…)`) is that literal. Other substitutions stay references.
        "password-assignment",
        re.compile(
            r"(?i)(?:password|passwd)" + _KEY_END
            + r"\$\(\s*(?:echo|printf)\s+(?:-[a-z]+\s+)*['\"]?(?P<value>[^\s'\")]{8,})"
        ),
        1,
        validator=lambda m: not _PLACEHOLDER.match(m.group("value")),
    ),
    Pattern(
        "bearer-token",
        # Generic: a JWT or provider key carried as a bearer wins the overlap.
        re.compile(r"(?i)\bBearer\s+(?P<value>[A-Za-z0-9._~+/-]{20,}=*)"),
        1,
        validator=_bearer_is_real,
    ),
]

PATTERN_IDS = frozenset(p.id for p in PATTERNS)

# Redaction marker. The "-IN-TRANSIT" suffix is provenance (backlog D4): a bare
# `[REDACTED:x]` reads to a language model as "already handled / safe", so it
# will describe a file still holding the plaintext value as safe to read —
# observed as an escalating, unsafe confabulation. Naming that the value was
# removed *in transit* by the gateway (never present-and-cleaned) distinguishes
# "removed here" from "never there" and heads off that failure.
REDACTED_MARKER = "REDACTED-IN-TRANSIT"


def redaction_marker(pattern_id: str) -> str:
    """The in-place replacement for a redacted span. One construction site so
    the marker text and provenance stay consistent everywhere (R7)."""
    return f"[{REDACTED_MARKER}:{pattern_id}]"


# Characters that render as nothing: every Unicode format character (category Cf: zero-width
# space and joiners, bidi controls, tag characters), variation selectors, and the fillers that
# display blank. One inside a key splits it for the regexes while the key still works once
# cleaned. Generated from the Unicode 15 database; tests/test_dlp_keys.py checks it still
# covers every Cf character.
_INVISIBLE = re.compile(
    "[\u00ad\u034f\u0600-\u0605\u061c\u06dd\u070f\u0890-\u0891\u08e2\u115f-\u1160"
    "\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\u3164\ufe00-\ufe0f"
    "\ufeff\uffa0\ufff9-\ufffb\U000110bd\U000110cd\U00013430-\U0001343f"
    "\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0001\U000e0020-\U000e007f"
    "\U000e0100-\U000e01ef]"
)


def scan(text: str, patterns: list[Pattern] | None = None) -> list[Detection]:
    """Scan `text` as if invisible characters were not there; spans index `text` as given
    and cover any invisible characters inside the value, so redaction removes them too."""
    if _INVISIBLE.search(text) is None:
        return _scan(text, patterns)
    # One pass over the invisible runs: the kept index list maps each character of the
    # cleaned text back to its place in `text`.
    keep: list[int] = []
    last = 0
    for run in _INVISIBLE.finditer(text):
        keep.extend(range(last, run.start()))
        last = run.end()
    keep.extend(range(last, len(text)))
    found = _scan(_INVISIBLE.sub("", text), patterns)
    return [Detection(d.pattern_id, keep[d.start], keep[d.end - 1] + 1)
            for d in found if d.end > d.start]


def _scan(text: str, patterns: list[Pattern] | None = None) -> list[Detection]:
    """Scan `text`, returning non-overlapping detections ordered by position (R6).

    Overlap suppression: a more-specific match claims its span; overlapping
    less-specific matches are dropped (cross-cutting Pattern 1). Offsets index
    `text` exactly as given — no normalization — so spans stay valid for
    in-place redaction (R7).
    """
    if patterns is None:
        patterns = PATTERNS
    # (specificity, match_start, match_end, redact_start, redact_end, pattern_id).
    # Overlap suppression runs on the MATCH span; redaction on the (possibly
    # narrower) value span — so a key=value pattern redacts the value only (D5)
    # yet still claims its whole match against overlapping generic patterns.
    candidates: list[tuple[int, int, int, int, int, str]] = []
    for pattern in patterns:
        has_value = "value" in pattern.regex.groupindex
        for match in pattern.regex.finditer(text):
            if pattern.validator is not None and not pattern.validator(match):
                continue
            if has_value and match.group("value") is not None:
                rstart, rend = match.start("value"), match.end("value")
            else:
                rstart, rend = match.start(), match.end()
            candidates.append(
                (pattern.specificity, match.start(), match.end(), rstart, rend, pattern.id)
            )
    # Most specific first; ties broken by longer match, then position.
    candidates.sort(key=lambda c: (-c[0], -(c[2] - c[1]), c[1]))
    accepted: list[Detection] = []
    claimed: list[tuple[int, int]] = []  # match spans already accepted
    for _, mstart, mend, rstart, rend, pattern_id in candidates:
        if any(cs < mend and mstart < ce for cs, ce in claimed):
            continue
        claimed.append((mstart, mend))
        accepted.append(Detection(pattern_id, rstart, rend))
    accepted.sort(key=lambda d: d.start)
    return accepted


# -- direction-aware interceptors (R7) ---------------------------------------
# Defaults: detections in requests (egress) block the call; detections in
# results are redacted in place. Both overridable per pattern via config.

REQUEST_ACTIONS = ("block", "allow")
# Review B4: personal data that is not a secret — a phone number in a README, a
# contact page, a search result — is allowed in requests and left visible in
# results by default. `dlp.overrides` turns either direction back on.
PII_PATTERN_IDS = frozenset({"us-phone"})
RESULT_ACTIONS = ("redact", "block", "allow")


def _validate_overrides(overrides: dict[str, str], allowed: tuple[str, ...], where: str) -> None:
    # Fail-closed invariant: an unrecognized action must raise at construction,
    # never silently degrade to allow (dict.get(key, default) hides typos).
    for pattern_id, action in overrides.items():
        if pattern_id not in PATTERN_IDS:
            raise ValueError(f"unknown DLP pattern id {pattern_id!r} in {where} overrides")
        if action not in allowed:
            raise ValueError(
                f"invalid {where} action {action!r} for pattern {pattern_id!r}; "
                f"expected one of {allowed}"
            )


def _iter_strings(value: object) -> Iterator[str]:
    """Yield every scannable leaf in a tool-call argument tree.

    Non-bool numeric leaves are scanned via str(): a PAN arriving as a JSON
    number must not slip past a string-only walk.
    """
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            # Keys are scannable too: results keyed by account number or
            # token are plausible shapes (section-3 review W2).
            if isinstance(k, str):
                yield k
            yield from _iter_strings(v)
    elif isinstance(value, list | tuple):
        for v in value:
            yield from _iter_strings(v)
    elif isinstance(value, int | float) and not isinstance(value, bool):
        yield str(value)


class DlpRequestInterceptor:
    """Blocks calls whose arguments carry sensitive data (R7 egress default)."""

    name = "dlp-request"

    def __init__(self, overrides: dict[str, str] | None = None):
        self.overrides = overrides or {}
        _validate_overrides(self.overrides, REQUEST_ACTIONS, "request")

    def check_request(self, call: ToolCall) -> PolicyResult:
        found: set[str] = set()
        for text in _iter_strings(call.args):
            for det in scan(text):
                default = "allow" if det.pattern_id in PII_PATTERN_IDS else "block"
                if self.overrides.get(det.pattern_id, default) == "block":
                    found.add(det.pattern_id)
        if found:
            names = ",".join(sorted(found))
            return PolicyResult(
                decision=Decision.DENY,
                rule_name=f"dlp:{names}",
                # Names the pattern(s), NEVER the matched values (R6, S1).
                message=(
                    f"tollbooth: {call.server}/{call.tool} blocked — sensitive data "
                    f"detected in arguments ({names}). The flagged values were not "
                    "forwarded upstream."
                ),
            )
        return PolicyResult(
            decision=Decision.ALLOW,
            rule_name=None,
            message=f"tollbooth: {call.server}/{call.tool} passed DLP.",
        )


class DlpResultInterceptor:
    """Redacts sensitive data in results (R7 ingress default); blocks on override."""

    name = "dlp-result"

    def __init__(self, overrides: dict[str, str] | None = None):
        self.overrides = overrides or {}
        _validate_overrides(self.overrides, RESULT_ACTIONS, "result")

    def _action(self, pattern_id: str) -> str:
        default = "allow" if pattern_id in PII_PATTERN_IDS else "redact"
        return self.overrides.get(pattern_id, default)

    def check_result(self, call: ToolCall, content: str) -> ResultEdit:
        detections = scan(content)
        blocked = sorted(
            {d.pattern_id for d in detections if self._action(d.pattern_id) == "block"}
        )
        if blocked:
            # Intentional verdict: survives fail-open (BlockResult contract).
            raise BlockResult(",".join(blocked))
        redactions = [d for d in detections if self._action(d.pattern_id) == "redact"]
        # Right-to-left so earlier spans stay valid as the text shrinks/grows.
        for det in reversed(redactions):
            marker = redaction_marker(det.pattern_id)
            content = f"{content[: det.start]}{marker}{content[det.end :]}"
        return ResultEdit(
            content=content,
            reason_ids=tuple(sorted({d.pattern_id for d in redactions})),
        )
