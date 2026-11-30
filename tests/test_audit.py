"""Tests for S1 (structured, redacting audit logging) and the M3 audit trail:
R8 tamper-evident chain, R9 session/call correlation."""

import hashlib
import io
import json

import pytest

from tollbooth.audit import GENESIS, AuditLogger
from tollbooth.pipeline import Pipeline, PolicyInterceptor, ToolCall
from tollbooth.policy import Decision, Matcher, Rule


def make_pipeline(stream, rules=None, default=Decision.ALLOW, **kwargs):
    return Pipeline(
        request_interceptors=[PolicyInterceptor(rules=rules or [], default=default)],
        audit=AuditLogger(stream),
        **kwargs,
    )


def events(stream):
    return [json.loads(line) for line in stream.getvalue().splitlines()]


class TestAuditEvents:
    # S1 scenario: decision logged without sensitive values
    def test_denied_call_logged_without_secret_value(self):
        stream = io.StringIO()
        rules = [
            Rule(
                name="no-token-push",
                action=Decision.DENY,
                server="web",
                tool="post",
                where={"body": Matcher(regex="ghp_")},
            )
        ]
        pipeline = make_pipeline(stream, rules=rules)
        pipeline.evaluate_request(
            ToolCall(server="web", tool="post", args={"body": "token=ghp_auditsecret99"})
        )
        [event] = events(stream)
        assert event["decision"] == "deny"
        assert event["server"] == "web"
        assert event["tool"] == "post"
        assert event["reason_id"] == "no-token-push"
        assert "ghp_auditsecret99" not in stream.getvalue()

    def test_every_decision_kind_emits_one_event(self):
        stream = io.StringIO()
        rules = [
            Rule(name="ok", action=Decision.ALLOW, server="s", tool="allowed"),
            Rule(name="ask", action=Decision.REQUIRE_APPROVAL, server="s", tool="ask"),
        ]
        pipeline = make_pipeline(stream, rules=rules, default=Decision.DENY)
        pipeline.evaluate_request(ToolCall(server="s", tool="allowed", args={}))
        pipeline.evaluate_request(ToolCall(server="s", tool="ask", args={}))
        pipeline.evaluate_request(ToolCall(server="s", tool="other", args={}))
        decisions = [e["decision"] for e in events(stream)]
        assert decisions == ["allow", "require-approval", "deny"]
        assert events(stream)[0]["reason_id"] == "ok"  # allow carries its rule
        # default decision has no rule
        assert events(stream)[2]["reason_id"] is None

    @pytest.mark.regression
    def test_fail_open_skip_is_visible_in_audit_trail(self):
        """An auditor must see that a security check was skipped, not a clean allow."""

        class Boom:
            name = "boom"

            def check_request(self, call):
                raise RuntimeError("kaput")

        stream = io.StringIO()
        pipeline = Pipeline(
            request_interceptors=[Boom()], audit=AuditLogger(stream), fail_open=True
        )
        pipeline.evaluate_request(ToolCall(server="s", tool="t", args={}))
        [event] = events(stream)
        assert event["decision"] == "allow"
        assert event["reason_id"] == "fail-open:boom"

    @pytest.mark.regression
    def test_fail_open_result_skip_is_audited(self):
        class Boom:
            name = "boom"

            def check_result(self, call, content):
                raise RuntimeError("kaput")

        stream = io.StringIO()
        pipeline = Pipeline(
            result_interceptors=[Boom()], audit=AuditLogger(stream), fail_open=True
        )
        verdict = pipeline.process_result(ToolCall(server="s", tool="t", args={}), "c")
        assert verdict.content == "c"
        [event] = events(stream)
        assert event["path"] == "result"
        assert event["reason_id"] == "fail-open:boom"

    def test_events_carry_timestamp_and_path(self):
        stream = io.StringIO()
        pipeline = make_pipeline(stream)
        pipeline.evaluate_request(ToolCall(server="s", tool="t", args={}))
        [event] = events(stream)
        assert event["path"] == "request"
        assert "ts" in event  # ISO-8601 UTC
        assert event["ts"].endswith("+00:00")

    def test_fail_closed_denial_is_audited(self):
        class Boom:
            name = "boom"

            def check_request(self, call):
                raise RuntimeError("kaput")

        stream = io.StringIO()
        pipeline = Pipeline(request_interceptors=[Boom()], audit=AuditLogger(stream))
        pipeline.evaluate_request(ToolCall(server="s", tool="t", args={}))
        [event] = events(stream)
        assert event["decision"] == "deny"
        assert event["reason_id"] == "interceptor-failure:boom"

    # S1/R7: one combined event per transformed result, none for clean passes.
    def test_redaction_emits_exactly_one_event(self):
        from tollbooth.dlp import DlpResultInterceptor

        stream = io.StringIO()
        pipeline = Pipeline(
            result_interceptors=[DlpResultInterceptor()], audit=AuditLogger(stream)
        )
        call = ToolCall(server="fs", tool="read_file", args={})

        pipeline.process_result(call, "nothing sensitive")
        assert events(stream) == []  # clean pass-through: no event

        pipeline.process_result(call, "key AKIAIOSFODNN7EXAMPLE ssn 123-45-6789")
        [event] = events(stream)
        assert event["path"] == "result"
        assert event["decision"] == "allow"
        assert event["reason_id"] == "redacted:aws-access-key,ssn"
        assert "AKIAIOSFODNN7EXAMPLE" not in stream.getvalue()

    def test_result_block_is_audited(self):
        from tollbooth.pipeline import BlockResult

        class Blocker:
            name = "dlp"

            def check_result(self, call, content):
                raise BlockResult("private-key-pem")

        stream = io.StringIO()
        pipeline = Pipeline(result_interceptors=[Blocker()], audit=AuditLogger(stream))
        pipeline.process_result(ToolCall(server="s", tool="t", args={}), "secret stuff")
        [event] = events(stream)
        assert event["path"] == "result"
        assert event["decision"] == "deny"
        assert event["reason_id"] == "private-key-pem"
        assert "secret stuff" not in stream.getvalue()

    def test_pipeline_without_audit_logger_still_works(self):
        pipeline = Pipeline()
        result = pipeline.evaluate_request(ToolCall(server="s", tool="t", args={}))
        assert result.decision is Decision.ALLOW


def emit_decisions(logger: AuditLogger, n: int) -> None:
    for i in range(n):
        logger.decision(
            path="request", server="s", tool=f"t{i}", decision="allow", reason_id=None
        )


class TestChain:
    """R8 writer side: every event extends a hash chain."""

    def test_seq_is_monotonic_from_zero(self):
        stream = io.StringIO()
        emit_decisions(AuditLogger(stream), 3)
        assert [e["seq"] for e in events(stream)] == [0, 1, 2]

    def test_first_event_links_to_genesis(self):
        stream = io.StringIO()
        emit_decisions(AuditLogger(stream), 1)
        [event] = events(stream)
        assert event["prev"] == GENESIS
        assert event["v"] == 3

    def test_each_event_carries_hash_of_previous_line(self):
        stream = io.StringIO()
        emit_decisions(AuditLogger(stream), 3)
        lines = stream.getvalue().splitlines()
        for prev_line, line in zip(lines, lines[1:], strict=False):
            expected = hashlib.sha256(prev_line.encode("utf-8")).hexdigest()
            assert json.loads(line)["prev"] == expected

    # R8: TOLLBOOTH_AUDIT_KEY upgrades the chain to HMAC-SHA-256.
    def test_keyed_chain_uses_hmac_not_plain_hash(self):
        import hmac as hmac_mod

        stream = io.StringIO()
        emit_decisions(AuditLogger(stream, key=b"k3y"), 2)
        first, second = stream.getvalue().splitlines()
        keyed = hmac_mod.new(b"k3y", first.encode("utf-8"), hashlib.sha256).hexdigest()
        plain = hashlib.sha256(first.encode("utf-8")).hexdigest()
        assert json.loads(second)["prev"] == keyed
        assert json.loads(second)["prev"] != plain

    def test_key_value_never_appears_in_log(self):
        stream = io.StringIO()
        emit_decisions(AuditLogger(stream, key=b"sentinel-audit-key"), 2)
        assert "sentinel-audit-key" not in stream.getvalue()

    def test_audit_key_from_env(self, monkeypatch):
        from tollbooth.audit import audit_key_from_env

        monkeypatch.delenv("TOLLBOOTH_AUDIT_KEY", raising=False)
        assert audit_key_from_env() is None
        monkeypatch.setenv("TOLLBOOTH_AUDIT_KEY", "hunter2")
        assert audit_key_from_env() == b"hunter2"


class TestCorrelation:
    """R9: session and call ids correlate events."""

    # R9 scenario: request/result correlation (same call id on both paths)
    def test_request_and_result_events_share_call_id(self):
        from tollbooth.dlp import DlpResultInterceptor

        stream = io.StringIO()
        pipeline = Pipeline(
            request_interceptors=[PolicyInterceptor(rules=[], default=Decision.ALLOW)],
            result_interceptors=[DlpResultInterceptor()],
            audit=AuditLogger(stream),
        )
        call = ToolCall(server="fs", tool="read", args={}, call_id="call-abc")
        pipeline.evaluate_request(call)
        pipeline.process_result(call, "key AKIAIOSFODNN7EXAMPLE")
        request_event, result_event = events(stream)
        assert request_event["path"] == "request"
        assert result_event["path"] == "result"
        assert request_event["call_id"] == result_event["call_id"] == "call-abc"

    # R9 scenario: distinct sessions — two runs carry distinct session ids
    def test_two_loggers_have_distinct_session_ids(self):
        first, second = io.StringIO(), io.StringIO()
        emit_decisions(AuditLogger(first), 1)
        emit_decisions(AuditLogger(second), 1)
        [a] = events(first)
        [b] = events(second)
        assert a["session"] and b["session"]
        assert a["session"] != b["session"]

    def test_all_events_in_one_run_share_session_id(self):
        stream = io.StringIO()
        emit_decisions(AuditLogger(stream), 3)
        assert len({e["session"] for e in events(stream)}) == 1


class TestSessionStart:
    """R9: gateway startup emits a session-start event — digest, never contents."""

    def test_session_start_event_chains_and_carries_fields(self):
        stream = io.StringIO()
        logger = AuditLogger(stream)
        logger.session_start(gateway_version="0.1.0", config_digest="ab" * 32)
        emit_decisions(logger, 1)
        start, decision = events(stream)
        assert start["event"] == "session-start"
        assert start["seq"] == 0
        assert start["prev"] == GENESIS
        assert start["gateway_version"] == "0.1.0"
        assert start["config_digest"] == "ab" * 32
        assert decision["seq"] == 1  # decisions chain off the start event

    # R9 scenario: session start without secrets
    def test_config_digest_not_config_contents(self, tmp_path):
        from tollbooth.config import config_digest, load_config

        config_path = tmp_path / "tollbooth.yaml"
        config_path.write_text(
            "servers:\n"
            "  fs:\n"
            "    command: /bin/echo\n"
            "    env:\n"
            "      API_TOKEN: sentinel-env-secret-77\n",
            encoding="utf-8",
        )
        config = load_config(config_path)
        digest = config_digest(config)
        assert len(digest) == 64 and all(c in "0123456789abcdef" for c in digest)
        assert config_digest(config) == digest  # deterministic

        stream = io.StringIO()
        logger = AuditLogger(stream)
        logger.session_start(gateway_version="0.1.0", config_digest=digest)
        assert "sentinel-env-secret-77" not in stream.getvalue()

    def test_gateway_version_resolves_distribution_name(self):
        """D2: the distribution is `mcp-tollbooth`; querying the import name
        `tollbooth` raised PackageNotFoundError and recorded "unknown"."""
        from tollbooth.config import gateway_version

        # Installed under test — must resolve a real version, never "unknown".
        assert gateway_version() != "unknown"
        assert gateway_version()[0].isdigit()


class TestChainResume:
    """R8: appending to an existing log seeds the chain from its last line."""

    def test_chain_resumes_across_reopen(self, tmp_path):
        from tollbooth.audit import tail_state

        log_path = tmp_path / "audit.jsonl"
        with open(log_path, "w", encoding="utf-8") as handle:
            emit_decisions(AuditLogger(handle), 2)
        with open(log_path, "a", encoding="utf-8") as handle:
            emit_decisions(AuditLogger(handle, resume=tail_state(log_path)), 1)

        lines = log_path.read_text(encoding="utf-8").splitlines()
        assert [json.loads(ln)["seq"] for ln in lines] == [0, 1, 2]
        third = json.loads(lines[2])
        assert third["prev"] == hashlib.sha256(lines[1].encode("utf-8")).hexdigest()

    def test_tail_state_missing_or_empty_file(self, tmp_path):
        from tollbooth.audit import tail_state

        assert tail_state(tmp_path / "absent.jsonl") is None
        empty = tmp_path / "empty.jsonl"
        empty.touch()
        assert tail_state(empty) is None

    def test_malformed_last_line_raises_without_echoing_content(self, tmp_path):
        from tollbooth.audit import AuditError, tail_state

        log_path = tmp_path / "audit.jsonl"
        log_path.write_text('{"not-an-event": "sentinel-payload-xyz"\n', encoding="utf-8")
        with pytest.raises(AuditError) as excinfo:
            tail_state(log_path)
        assert "sentinel-payload-xyz" not in str(excinfo.value)
        assert "audit.jsonl" in str(excinfo.value)


def write_log(path, n, key=None):
    """A fresh chained log with n decision events; returns the lines."""
    with open(path, "w", encoding="utf-8") as handle:
        emit_decisions(AuditLogger(handle, key=key), n)
    return path.read_text(encoding="utf-8").splitlines()


class TestVerifyChain:
    """R8: `verify_chain` detects modification, deletion, and reordering."""

    # R8 scenario: intact log verifies
    def test_intact_log_verifies_with_head(self, tmp_path):
        from tollbooth.audit import verify_chain

        log_path = tmp_path / "audit.jsonl"
        lines = write_log(log_path, 3)
        head = verify_chain(log_path)
        assert head.events == 3
        assert head.seq == 2
        assert head.digest == hashlib.sha256(lines[-1].encode("utf-8")).hexdigest()

    # R8 scenario: modified event detected (and content never echoed)
    def test_modified_line_detected_without_echo(self, tmp_path):
        from tollbooth.audit import AuditError, verify_chain

        log_path = tmp_path / "audit.jsonl"
        lines = write_log(log_path, 3)
        lines[1] = lines[1].replace('"t1"', '"tampered-sentinel-tool"')
        log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        with pytest.raises(AuditError) as excinfo:
            verify_chain(log_path)
        message = str(excinfo.value)
        assert "line 3" in message  # break detected where prev no longer matches
        assert "tampered-sentinel-tool" not in message

    # R8 scenario: deleted event detected
    def test_deleted_interior_line_detected(self, tmp_path):
        from tollbooth.audit import AuditError, verify_chain

        log_path = tmp_path / "audit.jsonl"
        lines = write_log(log_path, 3)
        del lines[1]
        log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        with pytest.raises(AuditError, match="line 2"):
            verify_chain(log_path)

    def test_reordered_lines_detected(self, tmp_path):
        from tollbooth.audit import AuditError, verify_chain

        log_path = tmp_path / "audit.jsonl"
        lines = write_log(log_path, 3)
        lines[1], lines[2] = lines[2], lines[1]
        log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        with pytest.raises(AuditError):
            verify_chain(log_path)

    # R8 scenario: chain spans restarts
    def test_restart_appended_log_verifies(self, tmp_path):
        from tollbooth.audit import tail_state, verify_chain

        log_path = tmp_path / "audit.jsonl"
        write_log(log_path, 2)
        with open(log_path, "a", encoding="utf-8") as handle:
            emit_decisions(AuditLogger(handle, resume=tail_state(log_path)), 2)
        head = verify_chain(log_path)
        assert head.events == 4
        assert head.seq == 3

    # R8 scenario: forged chain without the key
    def test_unkeyed_reforge_of_keyed_log_fails_under_key(self, tmp_path):
        from tollbooth.audit import AuditError, verify_chain

        log_path = tmp_path / "audit.jsonl"
        write_log(log_path, 3, key=b"k3y")
        assert verify_chain(log_path, key=b"k3y").events == 3

        # Attacker rewrites the file, recomputing plain SHA-256 links.
        events_list = [json.loads(ln) for ln in log_path.read_text().splitlines()]
        events_list[1]["tool"] = "forged"
        forged_lines = []
        prev = "genesis"
        for event in events_list:
            event["prev"] = prev
            line = json.dumps(event, ensure_ascii=False)
            forged_lines.append(line)
            prev = hashlib.sha256(line.encode("utf-8")).hexdigest()
        log_path.write_text("\n".join(forged_lines) + "\n", encoding="utf-8")
        with pytest.raises(AuditError):
            verify_chain(log_path, key=b"k3y")

    def test_malformed_line_fails_loudly_without_echo(self, tmp_path):
        from tollbooth.audit import AuditError, verify_chain

        log_path = tmp_path / "audit.jsonl"
        write_log(log_path, 2)
        with open(log_path, "a", encoding="utf-8") as handle:
            handle.write("garbage sentinel-not-json {{{\n")
        with pytest.raises(AuditError) as excinfo:
            verify_chain(log_path)
        assert "line 3" in str(excinfo.value)
        assert "sentinel-not-json" not in str(excinfo.value)

    @pytest.mark.regression
    def test_unicode_line_separators_in_values_do_not_break_framing(self, tmp_path):
        """U+2028/U+2029/U+0085 pass through json.dumps(ensure_ascii=False)
        raw; framing must be '\\n'-only or a self-written log fails verify."""
        from tollbooth.audit import tail_state, verify_chain

        log_path = tmp_path / "audit.jsonl"
        with open(log_path, "w", encoding="utf-8") as handle:
            logger = AuditLogger(handle)
            logger.decision(
                path="request",
                server="s",
                tool="evil\u2028tool\u2029name\u0085x",
                decision="deny",
                reason_id=None,
            )
            logger.decision(
                path="request", server="s", tool="ok", decision="allow", reason_id=None
            )
        head = verify_chain(log_path)
        assert head.events == 2
        seq, _last = tail_state(log_path)
        assert seq == 1

    def test_empty_log_verifies_as_zero_events(self, tmp_path):
        from tollbooth.audit import verify_chain

        log_path = tmp_path / "audit.jsonl"
        log_path.touch()
        head = verify_chain(log_path)
        assert head.events == 0
        assert head.seq is None


class TestPayloadRecording:
    """R10: payloads only in full mode, only post-enforcement."""

    @staticmethod
    def full_pipeline(stream, result_interceptors=None):
        from tollbooth.audit import AuditLogger

        return Pipeline(
            request_interceptors=[PolicyInterceptor(rules=[], default=Decision.ALLOW)],
            result_interceptors=result_interceptors or [],
            audit=AuditLogger(stream, record="full"),
        )

    # R10 scenario: default records no payloads
    def test_default_mode_records_no_argument_values(self):
        stream = io.StringIO()
        pipeline = make_pipeline(stream)  # metadata mode
        pipeline.evaluate_request(
            ToolCall(server="fs", tool="read", args={"path": "secret-arg-sentinel"})
        )
        [event] = events(stream)
        assert "args" not in event
        assert "secret-arg-sentinel" not in stream.getvalue()

    # R10 scenario: full mode records post-enforcement content
    def test_full_mode_records_args_and_redacted_result(self):
        from tollbooth.dlp import DlpResultInterceptor

        stream = io.StringIO()
        pipeline = self.full_pipeline(stream, [DlpResultInterceptor()])
        call = ToolCall(server="fs", tool="read", args={"path": "/tmp/x"}, call_id="c1")
        pipeline.evaluate_request(call)
        pipeline.process_result(call, "key AKIAIOSFODNN7EXAMPLE end")
        request_event, result_event = events(stream)
        assert request_event["args"] == {"path": "/tmp/x"}
        assert "[REDACTED-IN-TRANSIT:aws-access-key]" in result_event["content"]
        assert "AKIAIOSFODNN7EXAMPLE" not in stream.getvalue()

    def test_full_mode_records_clean_result_content(self):
        from tollbooth.dlp import DlpResultInterceptor

        stream = io.StringIO()
        pipeline = self.full_pipeline(stream, [DlpResultInterceptor()])
        call = ToolCall(server="fs", tool="read", args={}, call_id="c2")
        pipeline.process_result(call, "nothing sensitive here")
        [event] = events(stream)
        assert event["path"] == "result"
        assert event["decision"] == "allow"
        assert event["content"] == "nothing sensitive here"

    def test_metadata_mode_still_skips_clean_results(self):
        from tollbooth.dlp import DlpResultInterceptor

        stream = io.StringIO()
        pipeline = make_pipeline(stream)
        pipeline.result_interceptors = [DlpResultInterceptor()]
        pipeline.process_result(ToolCall(server="s", tool="t", args={}), "clean")
        assert events(stream) == []  # log-volume choice unchanged in metadata mode

    # R10 scenario: blocked request payload never recorded
    def test_blocked_request_payload_never_recorded(self):
        from tollbooth.audit import AuditLogger
        from tollbooth.dlp import DlpRequestInterceptor

        stream = io.StringIO()
        pipeline = Pipeline(
            request_interceptors=[
                PolicyInterceptor(rules=[], default=Decision.ALLOW),
                DlpRequestInterceptor(),
            ],
            audit=AuditLogger(stream, record="full"),
        )
        pipeline.evaluate_request(
            ToolCall(server="web", tool="post", args={"card": "4111111111111111"})
        )
        [event] = events(stream)
        assert event["decision"] == "deny"
        assert "args" not in event
        assert "4111111111111111" not in stream.getvalue()

    def test_denied_payload_dropped_even_if_caller_passes_it(self):
        from tollbooth.audit import AuditLogger

        stream = io.StringIO()
        logger = AuditLogger(stream, record="full")
        logger.decision(
            path="request",
            server="s",
            tool="t",
            decision="deny",
            reason_id="r",
            args={"x": "denied-sentinel"},
        )
        assert "denied-sentinel" not in stream.getvalue()

    # lessons: enum-like string options raise at construction
    def test_unknown_record_mode_raises_at_construction(self):
        from tollbooth.audit import AuditLogger

        with pytest.raises(ValueError, match="record"):
            AuditLogger(io.StringIO(), record="ful")

    # Pattern 7: non-ASCII payloads round-trip and the chain still verifies
    @pytest.mark.regression
    def test_non_ascii_payload_roundtrip_chain_verifies(self, tmp_path):
        from tollbooth.audit import AuditLogger, verify_chain

        log_path = tmp_path / "audit.jsonl"
        args = {"name": "café", "alt": "café", "tab": "a\tb"}
        with open(log_path, "w", encoding="utf-8") as handle:
            logger = AuditLogger(handle, record="full")
            logger.decision(
                path="request",
                server="s",
                tool="t",
                decision="allow",
                reason_id=None,
                args=args,
            )
        [event] = [json.loads(ln) for ln in log_path.read_text().splitlines()]
        assert event["args"] == args  # exact, unnormalized round-trip
        assert verify_chain(log_path).events == 1


class TestQueryAndReplay:
    """R11: query filters events; replay renders a session timeline."""

    @staticmethod
    def write_mixed_log(path, record="metadata"):
        from tollbooth.audit import AuditLogger

        with open(path, "w", encoding="utf-8") as handle:
            logger = AuditLogger(handle, record=record)
            logger.session_start(gateway_version="0.1.0", config_digest="ab" * 32)
            logger.decision(
                path="request", server="fs", tool="read", decision="allow",
                reason_id="allow-reads", call_id="c1",
                args={"path": "/tmp/replay-arg"},
            )
            logger.decision(
                path="result", server="fs", tool="read", decision="allow",
                reason_id="redacted:aws-access-key", call_id="c1",
                content="key [REDACTED-IN-TRANSIT:aws-access-key] end",
            )
            logger.decision(
                path="request", server="shell", tool="exec", decision="deny",
                reason_id="no-exec", call_id="c2",
            )
        return logger.session_id

    def test_query_by_decision(self, tmp_path):
        from tollbooth.audit import query_events

        log = tmp_path / "audit.jsonl"
        self.write_mixed_log(log)
        denies = query_events(log, decision="deny")
        assert [e["tool"] for e in denies] == ["exec"]

    def test_query_by_server_and_session(self, tmp_path):
        from tollbooth.audit import query_events

        log = tmp_path / "audit.jsonl"
        session = self.write_mixed_log(log)
        assert len(query_events(log, server="fs")) == 2
        assert len(query_events(log, session=session)) == 4  # incl. session-start
        assert query_events(log, session="nope") == []

    def test_query_by_time_window(self, tmp_path):
        from datetime import datetime

        from tollbooth.audit import query_events

        log = tmp_path / "audit.jsonl"
        self.write_mixed_log(log)
        all_events = query_events(log)
        second_ts = datetime.fromisoformat(all_events[1]["ts"])
        assert len(query_events(log, since=second_ts)) == 3  # events 2..4
        assert len(query_events(log, until=second_ts)) == 2  # events 1..2
        far_future = datetime.fromisoformat("2099-01-01T00:00:00+00:00")
        assert query_events(log, since=far_future) == []

    def test_query_naive_bounds_treated_as_utc(self, tmp_path):
        from datetime import datetime

        from tollbooth.audit import query_events

        log = tmp_path / "audit.jsonl"
        self.write_mixed_log(log)
        naive_past = datetime(2020, 1, 1)  # no tzinfo — must not TypeError
        assert len(query_events(log, since=naive_past)) == 4

    def test_query_malformed_line_fails_without_echo(self, tmp_path):
        from tollbooth.audit import AuditError, query_events

        log = tmp_path / "audit.jsonl"
        self.write_mixed_log(log)
        with open(log, "a", encoding="utf-8") as handle:
            handle.write("sentinel-garbage not json\n")
        with pytest.raises(AuditError) as excinfo:
            query_events(log)
        assert "line 5" in str(excinfo.value)
        assert "sentinel-garbage" not in str(excinfo.value)

    # R11 scenario: replay a full-record session
    def test_replay_full_session_includes_payloads(self, tmp_path):
        from tollbooth.audit import replay_session

        log = tmp_path / "audit.jsonl"
        session = self.write_mixed_log(log, record="full")
        # NB: write_mixed_log passes payloads explicitly; full mode keeps them.
        text = replay_session(log, session)
        assert session in text
        assert "fs/read" in text
        assert "shell/exec" in text
        assert "deny" in text
        assert "/tmp/replay-arg" in text  # recorded args rendered
        assert "[REDACTED-IN-TRANSIT:aws-access-key]" in text  # redacted content rendered

    # R11 scenario: replay a metadata-only session
    def test_replay_metadata_session_renders_without_payloads(self, tmp_path):
        from tollbooth.audit import replay_session

        log = tmp_path / "audit.jsonl"
        session = self.write_mixed_log(log, record="metadata")
        text = replay_session(log, session)
        assert "fs/read" in text
        assert "no-exec" in text
        assert "/tmp/replay-arg" not in text  # metadata mode recorded no payloads

    def test_replay_unknown_session_raises(self, tmp_path):
        from tollbooth.audit import AuditError, replay_session

        log = tmp_path / "audit.jsonl"
        self.write_mixed_log(log)
        with pytest.raises(AuditError, match="no events"):
            replay_session(log, "doesnotexist")


class TestReaderHardening:
    """Section-4 review: readers must not assume writer-side invariants."""

    @pytest.mark.regression
    def test_naive_event_ts_does_not_crash_time_filters(self, tmp_path):
        from datetime import datetime

        from tollbooth.audit import query_events

        log = tmp_path / "audit.jsonl"
        log.write_text(
            '{"seq": 0, "prev": "genesis", "ts": "2026-01-01T00:00:00", '
            '"server": "s", "tool": "t", "decision": "allow"}\n',
            encoding="utf-8",
        )
        since = datetime.fromisoformat("2020-01-01T00:00:00+00:00")
        assert len(query_events(log, since=since)) == 1  # naive ts treated as UTC

    @pytest.mark.regression
    def test_replay_escapes_control_chars_from_upstream_fields(self, tmp_path):
        from tollbooth.audit import AuditLogger, replay_session

        log = tmp_path / "audit.jsonl"
        with open(log, "w", encoding="utf-8") as handle:
            logger = AuditLogger(handle, record="full")
            logger.decision(
                path="result",
                server="bad\nserver",
                tool="evil\x1b[2Jtool",
                decision="allow",
                reason_id=None,
                call_id="c1",
                content="wipe\x1b[2J\x1b[H\nFAKE 2026 request fs/read -> allow",
            )
        text = replay_session(log, logger.session_id)
        assert "\x1b" not in text  # no raw ANSI escapes reach the terminal
        assert "bad\\x0aserver" in text  # newline rendered as escape, not a line break
        # content cannot fabricate a timeline line of its own
        assert not any(line.startswith("FAKE") for line in text.splitlines())

    def test_query_session_filter_ignores_payload_values(self, tmp_path):
        from tollbooth.audit import AuditLogger, query_events

        log = tmp_path / "audit.jsonl"
        with open(log, "w", encoding="utf-8") as handle:
            logger = AuditLogger(handle, record="full")
            logger.decision(
                path="request", server="s", tool="t", decision="allow",
                reason_id=None, args={"note": "session-imposter"},
            )
        assert query_events(log, session="session-imposter") == []


class TestCrossProcessChain:
    """R15/R8: file-aware loggers re-seed under flock so multiple writers
    (gateway + short-lived hook processes) keep one valid chain."""

    @staticmethod
    def _file_logger(path, **kwargs):
        stream = open(path, "a", encoding="utf-8")  # noqa: SIM115 - closed by test
        return AuditLogger(stream, path=path, **kwargs), stream

    @staticmethod
    def _decide(logger, tool="read_file"):
        logger.decision(
            path="request", server="fs", tool=tool, decision="allow", reason_id=None
        )

    def test_session_id_override(self):
        stream = io.StringIO()
        logger = AuditLogger(stream, session_id="claude-session-1")
        self._decide(logger)
        event = json.loads(stream.getvalue())
        assert event["session"] == "claude-session-1"

    def test_generated_session_id_when_unset(self):
        logger = AuditLogger(io.StringIO())
        assert logger.session_id

    def test_interleaved_writers_keep_chain_valid(self, tmp_path):
        from tollbooth.audit import verify_chain

        log = tmp_path / "audit.jsonl"
        gateway_logger, gw_stream = self._file_logger(log)
        self._decide(gateway_logger, "one")
        # A hook process appends while the gateway logger holds cached state.
        hook_logger, hook_stream = self._file_logger(log, session_id="hook-s")
        self._decide(hook_logger, "two")
        hook_stream.close()
        # The gateway's next write must detect the external append and re-seed.
        self._decide(gateway_logger, "three")
        gw_stream.close()
        head = verify_chain(log)
        assert head.events == 3
        tools = [json.loads(line)["tool"] for line in log.read_text().splitlines()]
        assert tools == ["one", "two", "three"]

    def test_sequential_hook_processes_chain_across_invocations(self, tmp_path):
        from tollbooth.audit import verify_chain

        log = tmp_path / "audit.jsonl"
        for n in range(3):
            logger, stream = self._file_logger(log, session_id=f"s{n}")
            self._decide(logger)
            stream.close()
        head = verify_chain(log)
        assert head.events == 3
        assert head.seq == 2

    def test_keyed_chain_reseeds_with_key(self, tmp_path):
        from tollbooth.audit import verify_chain

        log = tmp_path / "audit.jsonl"
        key = b"k" * 32
        for _ in range(2):
            logger, stream = self._file_logger(log, key=key)
            self._decide(logger)
            stream.close()
        assert verify_chain(log, key=key).events == 2

    def test_concurrent_threaded_writers_one_file(self, tmp_path):
        """Pattern 8: N writers, one file, flock-serialized appends."""
        import threading

        from tollbooth.audit import verify_chain

        log = tmp_path / "audit.jsonl"

        def write_some(n):
            logger, stream = self._file_logger(log, session_id=f"w{n}")
            for _ in range(5):
                self._decide(logger)
            stream.close()

        threads = [threading.Thread(target=write_some, args=(n,)) for n in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert verify_chain(log).events == 20


class TestObservedEvents:
    """R16: observe-mode events record what WOULD have happened and never payloads."""

    def _observed(self, logger, **overrides):
        fields = dict(
            path="request", server="s", tool="t", decision="allow", reason_id="dlp:pan",
            args={"card": "4111111111111111"}, content="secret-content-sentinel",
            observed="deny",
        )
        fields.update(overrides)
        logger.decision(**fields)

    def test_observed_field_written(self):
        stream = io.StringIO()
        self._observed(AuditLogger(stream))
        [event] = events(stream)
        assert event["decision"] == "allow"
        assert event["observed"] == "deny"
        assert event["reason_id"] == "dlp:pan"

    def test_observed_event_never_records_payload_in_full_mode(self):
        stream = io.StringIO()
        self._observed(AuditLogger(stream, record="full"))
        [event] = events(stream)
        assert "args" not in event and "content" not in event
        raw = stream.getvalue()
        assert "4111111111111111" not in raw
        assert "secret-content-sentinel" not in raw

    def test_unobserved_allow_still_records_payload_in_full_mode(self):
        # Control (P21): the guard above must be specific to `observed`, not a
        # blanket drop of all payloads.
        stream = io.StringIO()
        self._observed(AuditLogger(stream, record="full"), observed=None)
        [event] = events(stream)
        assert "observed" not in event
        assert event["args"] == {"card": "4111111111111111"}

    def test_mixed_v2_v3_log_verifies_queries_and_replays(self, tmp_path):
        from tollbooth.audit import query_events, replay_session, verify_chain

        log_path = tmp_path / "audit.jsonl"
        with open(log_path, "w", encoding="utf-8") as handle:
            logger = AuditLogger(handle, session_id="sess")
            logger.decision(path="request", server="s", tool="t", decision="allow",
                            reason_id=None)
        # Rewrite the first event as a v2 event (re-chained), then append v3.
        line = log_path.read_text(encoding="utf-8").rstrip("\n")
        v2 = json.loads(line)
        v2["v"] = 2
        v2_line = json.dumps(v2, ensure_ascii=False)
        log_path.write_text(v2_line + "\n", encoding="utf-8")
        from tollbooth.audit import tail_state

        with open(log_path, "a", encoding="utf-8") as handle:
            logger = AuditLogger(handle, session_id="sess", resume=tail_state(log_path))
            self._observed(logger)
        head = verify_chain(log_path)
        assert head.events == 2
        versions = [e["v"] for e in query_events(log_path, session="sess")]
        assert versions == [2, 3]
        assert "allow (dlp:pan)" in replay_session(log_path, "sess")

    # lessons.md: enum-like strings raise at the chokepoint, never write junk
    def test_unknown_observed_value_raises(self):
        with pytest.raises(ValueError, match="observed"):
            self._observed(AuditLogger(io.StringIO()), observed="withold")

    def test_observed_only_on_allow(self):
        # R16: `decision` is what happened; an observed event was forwarded.
        with pytest.raises(ValueError, match="allow"):
            self._observed(AuditLogger(io.StringIO()), decision="deny")


class TestPathologicalLines:
    """A single appended line must never crash a reader with a traceback —
    json.loads raises ValueError (int > 4300 digits) or RecursionError (deep
    nesting), neither a JSONDecodeError."""

    LINES = [
        '{"seq": ' + "1" * 5000 + "}",
        "[" * 200_000,
    ]

    @pytest.mark.parametrize("bad", LINES, ids=["huge-int", "deep-nesting"])
    def test_verify_query_tail_report_all_survive(self, tmp_path, bad):
        from tollbooth.audit import AuditError, query_events, tail_state, verify_chain
        from tollbooth.report import read_events_tolerant

        log = tmp_path / "a.jsonl"
        with open(log, "w", encoding="utf-8") as handle:
            AuditLogger(handle).decision(
                path="request", server="s", tool="t", decision="allow", reason_id=None
            )
        with open(log, "a", encoding="utf-8") as handle:
            handle.write(bad + "\n")
        with pytest.raises(AuditError, match="line 2"):
            verify_chain(log)
        with pytest.raises(AuditError, match="line 2"):
            query_events(log)
        with pytest.raises(AuditError, match="last line"):
            tail_state(log)
        events, unparsed = read_events_tolerant(log)
        assert (len(events), unparsed) == (1, 1)
