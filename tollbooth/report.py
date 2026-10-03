"""`tollbooth report` (R18): a plain-language summary of an audit log.

`summarize` is pure — events in, Summary out — so all counting is testable
without files. The renderers only format. Audit logs are external input even
though we wrote them: every rendered field is control-character-escaped
(Pattern 13), and nothing here can show a matched value because the trail
never holds one (S1).
"""

import json
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import UTC, datetime

from tollbooth.audit import _event_ts, _safe

TOP_TOOLS = 5

# `observed` value / enforced decision -> finding kind.
_OBSERVED_KINDS = {
    "deny": "block",
    "require-approval": "approval",
    "redact": "redact",
    "withhold": "withhold",
}
_KIND_ORDER = ("block", "approval", "redact", "withhold")
_VERBS = {
    # kind: (observed wording, enforced wording)
    "block": ("would have blocked", "blocked"),
    "approval": ("would have required approval", "required approval"),
    "redact": ("would have redacted", "redacted"),
    "withhold": ("would have withheld", "withheld"),
}
# reason_id prefixes whose remainder is a comma-joined list of pattern ids.
# Policy rule names are never split — a rule name may itself contain a comma.
_ID_LIST_PREFIXES = ("redacted:", "withheld:")


@dataclass(frozen=True)
class Finding:
    kind: str  # block | approval | redact | withhold
    observed: bool  # True = would have happened (observe mode); False = did happen
    id: str  # rule name, pattern id, or interceptor-failure:<stage>
    count: int


@dataclass(frozen=True)
class Summary:
    events: int
    calls: int
    sessions: int
    first_ts: str | None
    last_ts: str | None
    top_tools: tuple[tuple[str, int], ...]
    findings: tuple[Finding, ...]
    # Config digests of sessions holding observed findings: lets the CLI name
    # the config(s) that need `mode: enforce` without the log naming paths.
    observed_digests: tuple[str, ...]


@dataclass(frozen=True)
class Integrity:
    ok: bool
    detail: str  # verify_chain head summary, or its (location-only) error


def _finding_ids(kind: str, reason: object) -> list[str]:
    if not isinstance(reason, str) or not reason:
        return ["(default policy)"] if kind in ("block", "approval") else ["(unknown)"]
    if reason.startswith("interceptor-failure:"):
        return [reason]
    if reason.startswith("dlp:"):
        # DLP request blocks: one finding per pattern, keeping the dlp: marker
        # so a pattern id can't be mistaken for a policy rule of the same name.
        return [f"dlp:{p}" for p in reason.removeprefix("dlp:").split(",") if p]
    for prefix in _ID_LIST_PREFIXES:
        if reason.startswith(prefix):
            return [p for p in reason.removeprefix(prefix).split(",") if p]
    if kind in ("redact", "withhold"):
        # Result-path reasons are pattern ids (observed redact is the bare,
        # comma-joined list; a BlockResult withhold is too).
        return [p for p in reason.split(",") if p]
    return [reason]


def _classify(event: dict) -> tuple[str, bool] | None:
    """(kind, observed?) for a finding event, or None for a non-finding."""
    observed = event.get("observed")
    if isinstance(observed, str):
        kind = _OBSERVED_KINDS.get(observed)
        return (kind, True) if kind else None
    decision = event.get("decision")
    reason = event.get("reason_id")
    if decision == "require-approval":
        return "approval", False
    if decision == "deny":
        return ("block", False) if event.get("path") == "request" else ("withhold", False)
    if decision == "allow" and isinstance(reason, str) and reason.startswith("redacted:"):
        return "redact", False
    return None


def summarize(events: list[dict]) -> Summary:
    decisions = [e for e in events if e.get("event") == "decision"]
    requests = [e for e in decisions if e.get("path") == "request"]
    tools = Counter(f"{e.get('server', '?')}/{e.get('tool', '?')}" for e in requests)
    stamped = sorted(
        ((ts, e) for e in events if (ts := _event_ts(e)) is not None), key=lambda p: p[0]
    )

    counts: Counter[tuple[str, bool, str]] = Counter()
    observed_sessions: set[str] = set()
    for event in decisions:
        classified = _classify(event)
        if classified is None:
            continue
        kind, observed = classified
        if observed:
            observed_sessions.add(event.get("session"))
        for finding_id in _finding_ids(kind, event.get("reason_id")):
            counts[(kind, observed, finding_id)] += 1

    findings = tuple(
        Finding(kind=kind, observed=observed, id=fid, count=n)
        for (kind, observed, fid), n in sorted(
            counts.items(),
            # Observed first (the point of an observe run), then most frequent.
            key=lambda item: (not item[0][1], -item[1], _KIND_ORDER.index(item[0][0]), item[0][2]),
        )
    )
    digests = sorted(
        {
            e["config_digest"]
            for e in events
            if e.get("event") == "session-start"
            and e.get("session") in observed_sessions
            and isinstance(e.get("config_digest"), str)
        }
    )
    return Summary(
        events=len(events),
        calls=len(requests),
        sessions=len({e.get("session") for e in events if e.get("session")}),
        first_ts=stamped[0][1].get("ts") if stamped else None,
        last_ts=stamped[-1][1].get("ts") if stamped else None,
        top_tools=tuple(tools.most_common(TOP_TOOLS)),
        findings=findings,
        observed_digests=tuple(digests),
    )


def _finding_rows(findings: list[Finding]) -> list[str]:
    rows = [(_VERBS[f.kind][0 if f.observed else 1], _safe(f.id), f.count) for f in findings]
    verb_w = max(len(r[0]) for r in rows)
    id_w = max(len(r[1]) for r in rows)
    return [f"  {verb.ljust(verb_w)}  {fid.ljust(id_w)}  ×{n}" for verb, fid, n in rows]


def _minute_utc(ts: str | None) -> str:
    """`2026-10-03 19:28` (UTC) for display; the raw value, escaped, if unparseable."""
    try:
        parsed = datetime.fromisoformat(ts) if isinstance(ts, str) else None
    except ValueError:
        parsed = None
    if parsed is None:
        return _safe(ts)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC).strftime("%Y-%m-%d %H:%M")


def _enforce_hint(config_hint: str | None) -> str:
    where = f"in {_safe(config_hint)}" if config_hint else "in your tollbooth config"
    return f"To enforce: set `mode: enforce` {where}, then restart your client."


def render_text(
    summary: Summary, integrity: Integrity, config_hint: str | None, *, show_hint: bool = True
) -> str:
    """show_hint=False when the producing config already enforces: the log's
    observe-era findings are history, not a to-do."""
    lines: list[str] = []
    if integrity.ok:
        lines.append(f"Audit chain verified ({_safe(integrity.detail)}).")
    else:
        lines.append(f"⚠ Audit chain BROKEN — {_safe(integrity.detail)}")
        lines.append("  The summary below is built from a log that may have been altered.")
    if summary.calls == 0 and not summary.findings:
        lines.append("No tool calls recorded yet. Use your agent, then run `tollbooth report`.")
        return "\n".join(lines) + "\n"

    window = f"{_minute_utc(summary.first_ts)} → {_minute_utc(summary.last_ts)} UTC"
    lines.append(f"{summary.calls} tool call(s) across {summary.sessions} session(s), {window}")
    lines.append("")
    lines.append("Most-used tools:")
    width = max((len(_safe(name)) for name, _ in summary.top_tools), default=0)
    lines.extend(f"  {_safe(name).ljust(width)}  {n}" for name, n in summary.top_tools)
    lines.append("")

    observed = [f for f in summary.findings if f.observed]
    enforced = [f for f in summary.findings if not f.observed]
    if not summary.findings:
        lines.append(f"Nothing flagged across {summary.calls} tool call(s).")
        return "\n".join(lines) + "\n"
    if observed:
        lines.append("Observe mode — these were recorded, not stopped:")
        lines.extend(_finding_rows(observed))
        lines.append("")
    if enforced:
        lines.append("Enforced:")
        lines.extend(_finding_rows(enforced))
        lines.append("")
    if observed and show_hint:
        lines.append(_enforce_hint(config_hint))
    return "\n".join(lines).rstrip("\n") + "\n"


def render_json(
    summary: Summary, integrity: Integrity, config_hint: str | None, *, show_hint: bool = True
) -> str:
    data = asdict(summary)
    data["top_tools"] = [{"tool": name, "calls": n} for name, n in summary.top_tools]
    data["integrity"] = asdict(integrity)
    data["enforce_hint"] = (
        {"config": config_hint, "set": {"mode": "enforce"}}
        if show_hint and any(f.observed for f in summary.findings)
        else None
    )
    return json.dumps(data, ensure_ascii=False)
