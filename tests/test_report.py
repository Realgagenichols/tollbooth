"""Tests for R18: `tollbooth report` — plain-language audit summary."""

import json

import pytest

from tollbooth.report import Integrity, render_json, render_text, summarize


def make_event(decision="allow", path="request", server="claude", tool="Bash", **extra):
    """Factory for a decision event as the AuditLogger writes it."""
    event = {
        "event": "decision",
        "call_id": "c",
        "path": path,
        "server": server,
        "tool": tool,
        "decision": decision,
        "reason_id": None,
        "v": 3,
        "ts": "2026-10-01T10:00:00+00:00",
        "seq": 0,
        "prev": "genesis",
        "session": "s1",
    }
    event.update(extra)
    return event


def session_start(session="s1", digest="d" * 64, ts="2026-10-01T09:59:00+00:00"):
    return {
        "event": "session-start", "gateway_version": "0.4.0", "config_digest": digest,
        "v": 3, "ts": ts, "seq": 0, "prev": "genesis", "session": session,
    }


OK = Integrity(ok=True, detail="12 event(s), head seq=11")


def finding_lines(text):
    return [line.strip() for line in text.splitlines() if "×" in line]


class TestSummarize:
    def test_observe_findings_counted_by_id(self):
        events = [
            session_start(),
            make_event(),  # a clean call
            make_event(tool="Read"),
            make_event(path="result", tool="Read", reason_id="aws-access-key", observed="redact"),
            make_event(path="result", tool="Bash", reason_id="aws-access-key", observed="redact"),
            make_event(reason_id="no-curl-pipe-sh", observed="deny"),
        ]
        summary = summarize(events)
        assert summary.calls == 3  # request events only; result events are not calls
        assert summary.sessions == 1
        assert [(f.kind, f.observed, f.id, f.count) for f in summary.findings] == [
            ("redact", True, "aws-access-key", 2),
            ("block", True, "no-curl-pipe-sh", 1),
        ]

    def test_enforced_findings_classified_from_decision_and_reason(self):
        events = [
            make_event(decision="deny", reason_id="dlp:aws-access-key,pan"),
            make_event(decision="require-approval", reason_id="force-push"),
            make_event(decision="deny", reason_id=None),  # default deny
            make_event(path="result", reason_id="redacted:pan"),
            make_event(path="result", decision="deny", reason_id="withheld:pan"),
            make_event(path="result", decision="deny", reason_id="interceptor-failure:dlp-result"),
            # A degraded allow IS a finding: checks were skipped (Opus W5).
            make_event(path="result", reason_id="fail-open:dlp-result"),
        ]
        found = {(f.kind, f.id): f.count for f in summarize(events).findings}
        assert found == {
            ("block", "dlp:aws-access-key"): 1,
            ("block", "dlp:pan"): 1,
            ("approval", "force-push"): 1,
            ("block", "(default policy)"): 1,
            ("redact", "pan"): 1,
            ("withhold", "pan"): 1,
            ("withhold", "interceptor-failure:dlp-result"): 1,
            ("skip", "dlp-result"): 1,
        }
        assert all(not f.observed for f in summarize(events).findings)

    def test_rule_name_containing_comma_is_not_split(self):
        events = [make_event(decision="deny", reason_id="no rm, ever")]
        [finding] = summarize(events).findings
        assert finding.id == "no rm, ever"

    def test_top_tools_and_window(self):
        events = [
            make_event(ts="2026-10-01T10:00:00+00:00"),
            make_event(ts="2026-10-02T10:00:00+00:00"),
            make_event(tool="Read", ts="2026-10-03T08:30:00+00:00", session="s2"),
        ]
        summary = summarize(events)
        assert summary.top_tools == (("claude/Bash", 2), ("claude/Read", 1))
        assert (summary.first_ts, summary.last_ts) == (
            "2026-10-01T10:00:00+00:00", "2026-10-03T08:30:00+00:00"
        )
        assert summary.sessions == 2

    def test_observed_digests_only_from_sessions_with_observed_findings(self):
        events = [
            session_start("s1", digest="a" * 64),
            session_start("s2", digest="b" * 64),
            make_event(session="s1", reason_id="r", observed="deny"),
            make_event(session="s2", decision="deny", reason_id="r"),
        ]
        assert summarize(events).observed_digests == ("a" * 64,)


class TestRenderText:
    def test_spec_example_lines(self):
        events = [
            session_start(),
            make_event(path="result", reason_id="aws-access-key", observed="redact"),
            make_event(path="result", reason_id="aws-access-key", observed="redact"),
            make_event(reason_id="no-curl-pipe-sh", observed="deny"),
        ]
        text = render_text(summarize(events), OK, config_hint="/home/u/.config/tollbooth/c.yaml")
        assert finding_lines(text) == [
            "would have redacted  aws-access-key   ×2",
            "would have blocked   no-curl-pipe-sh  ×1",
        ]
        last = text.rstrip().splitlines()[-1]
        assert "mode: enforce" in last
        assert "/home/u/.config/tollbooth/c.yaml" in last

    def test_enforced_findings_use_past_tense(self):
        events = [make_event(decision="deny", reason_id="dlp:pan")]
        text = render_text(summarize(events), OK, config_hint=None)
        assert finding_lines(text) == ["blocked  dlp:pan  ×1"]
        assert "would have" not in text
        assert "mode: enforce" not in text

    def test_clean_log_says_nothing_flagged_and_no_hint(self):
        events = [make_event(), make_event(), make_event(path="result")]
        text = render_text(summarize(events), OK, config_hint="/x.yaml")
        assert "Nothing flagged across 2 tool call(s)." in text
        assert "mode: enforce" not in text

    def test_empty_log(self):
        text = render_text(summarize([]), Integrity(ok=True, detail="0 events"), None)
        assert "No tool calls recorded yet" in text

    def test_generic_hint_without_config_path(self):
        events = [make_event(reason_id="r", observed="deny")]
        last = render_text(summarize(events), OK, None).rstrip().splitlines()[-1]
        assert "mode: enforce" in last

    def test_broken_chain_is_prominent_and_summary_still_printed(self):
        events = [make_event(decision="deny", reason_id="r")]
        broken = Integrity(ok=False, detail="audit chain broken: /x line 3 — prev hash mismatch")
        text = render_text(summarize(events), broken, None)
        first = text.splitlines()[0]
        assert "BROKEN" in first and "line 3" in first
        assert finding_lines(text) == ["blocked  r  ×1"]

    @pytest.mark.parametrize("field", ["tool", "server", "reason_id"])
    def test_control_characters_escaped(self, field):
        hostile = "x\x1b[31mRED\x1b[0m"
        kwargs = {field: hostile}
        if field == "reason_id":
            kwargs["decision"] = "deny"
        text = render_text(summarize([make_event(**kwargs)]), OK, None)
        assert "\x1b" not in text
        assert "\\x1b[31mRED" in text


class TestRenderJson:
    def test_json_round_trips_with_findings_and_integrity(self):
        events = [make_event(reason_id="r", observed="deny")]
        data = json.loads(render_json(summarize(events), OK, config_hint="/c.yaml"))
        assert data["calls"] == 1
        assert data["integrity"] == {
            "ok": True, "detail": "12 event(s), head seq=11", "unparsed_lines": 0,
        }
        assert data["findings"] == [
            {"kind": "block", "observed": True, "id": "r", "count": 1}
        ]
        assert data["enforce_hint"]["config"] == "/c.yaml"


class TestWindowFormatting:
    def test_window_is_minute_precision_utc(self):
        events = [
            make_event(ts="2026-10-03T19:28:26.726396+00:00"),
            make_event(ts="2026-10-03T21:05:59.1+02:00"),
        ]
        text = render_text(summarize(events), OK, None)
        assert "2026-10-03 19:05 → 2026-10-03 19:28 UTC" in text

    def test_hint_suppressed_when_not_needed(self):
        events = [make_event(reason_id="r", observed="deny")]
        text = render_text(summarize(events), OK, "/c.yaml", show_hint=False)
        assert "mode: enforce" not in text
        data = json.loads(render_json(summarize(events), OK, "/c.yaml", show_hint=False))
        assert data["enforce_hint"] is None


class TestHostileLog:
    """R18 + Pattern 13: a log we wrote is still external input. Tampering in
    any shape must produce a loud report, never a crash or a silent drop."""

    @pytest.mark.parametrize(
        "field, value",
        [("session", ["a", "list"]), ("session", {"a": 1}), ("server", ["x"]),
         ("tool", 7), ("reason_id", 42), ("path", None), ("ts", 1)],
    )
    def test_wrong_typed_fields_do_not_crash(self, field, value):
        event = make_event(decision="deny", reason_id="r")
        event[field] = value
        text = render_text(summarize([event, make_event()]), OK, None)
        assert "×" in text or "Nothing flagged" in text

    @pytest.mark.parametrize("observed", ["withold", True, 3, ["deny"]])
    def test_unrecognized_observed_is_counted_as_malformed_not_dropped(self, observed):
        events = [make_event(reason_id="r", observed=observed), make_event()]
        summary = summarize(events)
        assert summary.malformed == 1
        text = render_text(summary, OK, None)
        assert "1 event(s) could not be interpreted" in text

    def test_non_dict_events_counted_as_malformed(self):
        summary = summarize([make_event(), ["not", "an", "event"], "str", 5])
        assert summary.malformed == 3
        assert summary.calls == 1


class TestReadTolerant:
    def test_corrupt_lines_skipped_and_counted(self, tmp_path):
        from tollbooth.report import read_events_tolerant

        log = tmp_path / "a.jsonl"
        good = json.dumps(make_event())
        log.write_text(f"{good}\nTHIS IS NOT JSON {{{{\n{good}\n[1,2]\n", encoding="utf-8")
        events, bad = read_events_tolerant(log)
        assert len(events) == 3  # the JSON array line is kept for summarize to judge
        assert bad == 1


class TestOpusReportFindings:
    # W5: skipped checks must never read as all-clear.
    def test_fail_open_skips_are_findings(self):
        events = [make_event(reason_id="fail-open:dlp-request"),
                  make_event(path="result", reason_id="fail-open:dlp-result,inj")]
        summary = summarize(events)
        assert {(f.kind, f.id): f.count for f in summary.findings} == {
            ("skip", "dlp-request"): 1, ("skip", "dlp-result"): 1, ("skip", "inj"): 1,
        }
        text = render_text(summary, OK, None)
        assert "Nothing flagged" not in text
        assert "skipped (fail-open)" in text

    # I2: C1 controls and bidi overrides are escaped too.
    @pytest.mark.parametrize("hostile", ["x\x9b31mRED", "a‮evil", "b⁦c"])
    def test_c1_and_bidi_escaped(self, hostile):
        text = render_text(summarize([make_event(tool=hostile)]), OK, None)
        assert hostile not in text
        for ch in ("\x9b", "‮", "⁦"):
            assert ch not in text
