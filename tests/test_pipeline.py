"""Tests for R4 scenarios: fail-closed pipeline behavior."""

import logging

import pytest

from tollbooth.pipeline import Pipeline, ResultEdit, ToolCall
from tollbooth.policy import Decision, PolicyResult


class StubInterceptor:
    """Request interceptor with a scripted verdict, recording invocations."""

    def __init__(self, name, decision=Decision.ALLOW, error=None):
        self.name = name
        self.decision = decision
        self.error = error
        self.calls = []

    def check_request(self, call):
        self.calls.append(call)
        if self.error is not None:
            raise self.error
        return PolicyResult(decision=self.decision, rule_name=self.name, message=self.name)


class StubResultInterceptor:
    def __init__(self, name, transform=None, error=None):
        self.name = name
        self.transform = transform
        self.error = error

    def check_result(self, call, content):
        if self.error is not None:
            raise self.error
        if self.transform is not None:
            return ResultEdit(content=self.transform(content), reason_ids=(self.name,))
        return ResultEdit(content=content)


CALL = ToolCall(server="fs", tool="read_file", args={"path": "/tmp/x"})


class TestRequestPath:
    def test_all_allow_passes(self):
        pipeline = Pipeline(request_interceptors=[StubInterceptor("a"), StubInterceptor("b")])
        result = pipeline.evaluate_request(CALL)
        assert result.decision is Decision.ALLOW

    def test_deny_short_circuits_later_interceptors(self):
        deny = StubInterceptor("deny-er", decision=Decision.DENY)
        after = StubInterceptor("after")
        pipeline = Pipeline(request_interceptors=[deny, after])
        result = pipeline.evaluate_request(CALL)
        assert result.decision is Decision.DENY
        assert after.calls == []  # never reached

    def test_require_approval_short_circuits(self):
        approval = StubInterceptor("appr", decision=Decision.REQUIRE_APPROVAL)
        pipeline = Pipeline(request_interceptors=[approval])
        assert pipeline.evaluate_request(CALL).decision is Decision.REQUIRE_APPROVAL

    # R4 scenario: evaluation error blocks the call
    def test_crashing_interceptor_fails_closed(self, caplog):
        pipeline = Pipeline(
            request_interceptors=[StubInterceptor("boom", error=RuntimeError("kaput"))]
        )
        with caplog.at_level(logging.ERROR):
            result = pipeline.evaluate_request(CALL)
        assert result.decision is Decision.DENY
        assert "boom" in caplog.text  # failure logged with interceptor name
        assert "failed" in result.message.lower()

    # R4 scenario: configurable fail-open
    def test_crashing_interceptor_fails_open_when_configured(self, caplog):
        boom = StubInterceptor("boom", error=RuntimeError("kaput"))
        after = StubInterceptor("after")
        pipeline = Pipeline(request_interceptors=[boom, after], fail_open=True)
        with caplog.at_level(logging.ERROR):
            result = pipeline.evaluate_request(CALL)
        assert result.decision is Decision.ALLOW
        assert "failed open" in caplog.text.lower()
        assert after.calls  # fail-open skips the broken stage, later stages still run

    def test_crash_log_never_contains_argument_values(self, caplog):
        secret_call = ToolCall(server="s", tool="t", args={"token": "ghp_pipelinesecret"})
        pipeline = Pipeline(
            request_interceptors=[StubInterceptor("boom", error=RuntimeError("kaput"))]
        )
        with caplog.at_level(logging.ERROR):
            pipeline.evaluate_request(secret_call)
        assert "ghp_pipelinesecret" not in caplog.text

    @pytest.mark.regression
    def test_crash_log_never_echoes_exception_message(self, caplog):
        """An interceptor exception that quotes an arg value must not reach logs."""
        secret_call = ToolCall(server="s", tool="t", args={"token": "ghp_pipelinesecret"})
        leaky = StubInterceptor("leaky", error=RuntimeError("bad arg: ghp_pipelinesecret"))
        pipeline = Pipeline(request_interceptors=[leaky])
        with caplog.at_level(logging.ERROR):
            result = pipeline.evaluate_request(secret_call)
        assert result.decision is Decision.DENY
        assert "ghp_pipelinesecret" not in caplog.text
        assert "RuntimeError" in caplog.text  # type stays for debugging


class TestResultPath:
    def test_no_interceptors_passes_content_unchanged(self):
        pipeline = Pipeline()
        verdict = pipeline.process_result(CALL, "hello")
        assert verdict.decision is Decision.ALLOW
        assert verdict.content == "hello"

    def test_transforms_chain_in_order(self):
        pipeline = Pipeline(
            result_interceptors=[
                StubResultInterceptor("upper", transform=str.upper),
                StubResultInterceptor("exclaim", transform=lambda c: c + "!"),
            ]
        )
        verdict = pipeline.process_result(CALL, "hello")
        assert verdict.content == "HELLO!"

    # R4: a result that can't be processed is blocked, not passed through
    def test_crashing_result_interceptor_fails_closed(self, caplog):
        pipeline = Pipeline(
            result_interceptors=[StubResultInterceptor("boom", error=RuntimeError("kaput"))]
        )
        with caplog.at_level(logging.ERROR):
            verdict = pipeline.process_result(CALL, "content")
        assert verdict.decision is Decision.DENY
        assert verdict.content is None  # original content withheld

    def test_crashing_result_interceptor_fails_open_when_configured(self, caplog):
        pipeline = Pipeline(
            result_interceptors=[StubResultInterceptor("boom", error=RuntimeError("kaput"))],
            fail_open=True,
        )
        with caplog.at_level(logging.ERROR):
            verdict = pipeline.process_result(CALL, "content")
        assert verdict.decision is Decision.ALLOW
        assert verdict.content == "content"
        assert "failed open" in caplog.text.lower()  # loud even when open

    def test_intentional_block_survives_fail_open(self):
        """BlockResult is a verdict, not a failure — fail-open must not bypass it."""
        from tollbooth.pipeline import BlockResult

        blocker = StubResultInterceptor("dlp", error=BlockResult("private-key-pem"))
        pipeline = Pipeline(result_interceptors=[blocker], fail_open=True)
        verdict = pipeline.process_result(CALL, "-----BEGIN PRIVATE KEY-----")
        assert verdict.decision is Decision.DENY
        assert verdict.content is None
        assert "private-key-pem" in verdict.message


class TestResultTree:
    """D1: process_result_tree is the ONE walker the gateway and hook share —
    it decides AND records, so a withheld structured result can never be logged
    as an allow. These assert the AUDIT record, which the client-facing tests
    (test_proxy/test_hook) don't reach."""

    def _pipeline_with_audit(self, **kw):
        import io

        from tollbooth.audit import AuditLogger
        from tollbooth.dlp import DlpResultInterceptor

        stream = io.StringIO()
        pipeline = Pipeline(
            result_interceptors=[DlpResultInterceptor(**kw.pop("dlp", {}))],
            audit=AuditLogger(stream),
            **kw,
        )
        return pipeline, stream

    def _events(self, stream):
        import json

        return [json.loads(x) for x in stream.getvalue().splitlines()]

    def test_string_leaves_redacted_and_shape_preserved(self):
        pipeline, stream = self._pipeline_with_audit()
        tree = {"note": "key AKIAIOSFODNN7EXAMPLE", "ok": True, "items": [1, 2]}
        verdict = pipeline.process_result_tree(CALL, tree)
        assert verdict.decision is Decision.ALLOW
        assert verdict.tree["note"] == "key [REDACTED-IN-TRANSIT:aws-access-key]"
        assert verdict.tree["ok"] is True and verdict.tree["items"] == [1, 2]
        # One audit event for the whole tree, naming the redaction.
        [event] = self._events(stream)
        assert event["decision"] == "allow"
        assert event["reason_id"] == "redacted:aws-access-key"

    def test_clean_tree_emits_no_audit(self):
        pipeline, stream = self._pipeline_with_audit()
        verdict = pipeline.process_result_tree(CALL, {"a": "fine", "n": 3, "b": False})
        assert verdict.decision is Decision.ALLOW
        assert self._events(stream) == []  # clean pass, metadata mode → silent

    # THE D1 regression: a numeric leaf that can't carry a marker withholds the
    # result — and the log must say DENY, never allow/redacted.
    def test_unredactable_numeric_leaf_audits_as_deny(self):
        pipeline, stream = self._pipeline_with_audit()
        verdict = pipeline.process_result_tree(CALL, {"card": 4111111111111111})
        assert verdict.decision is Decision.DENY
        assert verdict.tree is None
        assert "withheld" in verdict.message
        [event] = self._events(stream)
        assert event["decision"] == "deny"  # NOT "allow"
        assert not event["reason_id"].startswith("redacted:")  # NOT redacted:pan
        # No second, disagreeing event — one place decided, one place recorded.
        assert len(self._events(stream)) == 1

    def test_unredactable_dict_key_audits_as_deny(self):
        pipeline, stream = self._pipeline_with_audit()
        verdict = pipeline.process_result_tree(CALL, {"AKIAIOSFODNN7EXAMPLE": "balance"})
        assert verdict.decision is Decision.DENY
        [event] = self._events(stream)
        assert event["decision"] == "deny"
        # The secret that triggered the withhold never reaches the log (S1).
        assert "AKIAIOSFODNN7EXAMPLE" not in stream.getvalue()

    def test_block_override_on_tree_leaf_audits_as_deny(self):
        pipeline, stream = self._pipeline_with_audit(dlp={"overrides": {"pan": "block"}})
        verdict = pipeline.process_result_tree(CALL, {"note": "card 4111111111111111"})
        assert verdict.decision is Decision.DENY
        [event] = self._events(stream)
        assert event["decision"] == "deny"
        assert event["reason_id"] == "pan"


class TestDlpInPipeline:
    """R7 interceptors running on the real pipeline (R4 interactions)."""

    # R7 scenario (per-pattern override) + lesson: fail-open must not bypass
    # intentional verdicts — a configured DLP block is a decision, not a failure.
    def test_dlp_block_override_survives_fail_open(self):
        from tollbooth.dlp import DlpResultInterceptor

        dlp = DlpResultInterceptor(overrides={"private-key-pem": "block"})
        pipeline = Pipeline(result_interceptors=[dlp], fail_open=True)
        verdict = pipeline.process_result(CALL, "-----BEGIN RSA PRIVATE KEY-----")
        assert verdict.decision is Decision.DENY
        assert verdict.content is None
        assert "private-key-pem" in verdict.message

    # R4 scenario: redaction failure blocks the result
    def test_redaction_failure_blocks_result(self, monkeypatch, caplog):
        import tollbooth.dlp
        from tollbooth.dlp import DlpResultInterceptor

        def broken_scan(text, patterns=None):
            raise RuntimeError("redaction backend down")

        monkeypatch.setattr(tollbooth.dlp, "scan", broken_scan)
        pipeline = Pipeline(result_interceptors=[DlpResultInterceptor()])
        with caplog.at_level(logging.ERROR):
            verdict = pipeline.process_result(CALL, "key AKIAIOSFODNN7EXAMPLE here")
        assert verdict.decision is Decision.DENY
        assert verdict.content is None  # never passed through unredacted

    @pytest.mark.regression
    def test_sentinel_secret_never_leaks_anywhere(self, caplog):
        """Cross-cutting Pattern 11: run a sentinel secret through the request-
        block and result-redact paths; it must not surface in any log record,
        audit line, error message, or returned content."""
        import io

        from tollbooth.audit import AuditLogger
        from tollbooth.dlp import DlpRequestInterceptor, DlpResultInterceptor

        sentinel = "AKIASENTINELSENTINEL"  # matches aws-access-key
        stream = io.StringIO()
        pipeline = Pipeline(
            request_interceptors=[DlpRequestInterceptor()],
            result_interceptors=[DlpResultInterceptor()],
            audit=AuditLogger(stream),
        )
        with caplog.at_level(logging.DEBUG):
            request_verdict = pipeline.evaluate_request(
                ToolCall(server="s", tool="t", args={"note": f"key {sentinel}"})
            )
            result_verdict = pipeline.process_result(CALL, f"found {sentinel} in env")
        assert request_verdict.decision is Decision.DENY
        assert result_verdict.content == "found [REDACTED-IN-TRANSIT:aws-access-key] in env"
        for surface in (
            request_verdict.message,
            result_verdict.message,
            result_verdict.content,
            caplog.text,
            stream.getvalue(),
        ):
            assert sentinel not in surface
        # The audit trail stays actionable: pattern ids present.
        assert "dlp:aws-access-key" in stream.getvalue()
        assert "redacted:aws-access-key" in stream.getvalue()


@pytest.mark.regression
def test_policy_interceptor_integrates(tmp_path):
    """Policy engine plugs into the pipeline as the first request interceptor."""
    from tollbooth.pipeline import PolicyInterceptor
    from tollbooth.policy import Matcher, Rule

    rules = [
        Rule(
            name="no-etc",
            action=Decision.DENY,
            server="fs",
            tool="read_file",
            where={"path": Matcher(prefix="/etc/")},
        )
    ]
    pipeline = Pipeline(
        request_interceptors=[PolicyInterceptor(rules=rules, default=Decision.ALLOW)]
    )
    denied = pipeline.evaluate_request(
        ToolCall(server="fs", tool="read_file", args={"path": "/etc/passwd"})
    )
    assert denied.decision is Decision.DENY
    assert denied.rule_name == "no-etc"
    allowed = pipeline.evaluate_request(CALL)
    assert allowed.decision is Decision.ALLOW
