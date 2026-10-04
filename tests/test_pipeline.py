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


class TestObserveMode:
    """R16: observe mode evaluates everything, blocks/modifies nothing, and
    records what enforce mode would have done — in ONE place (the pipeline)."""

    AWS_KEY = "AKIAIOSFODNN7EXAMPLE"

    def _pipeline(self, stream, **kwargs):
        from tollbooth.audit import AuditLogger

        record = kwargs.pop("record", "metadata")
        return Pipeline(audit=AuditLogger(stream, record=record), observe=True, **kwargs)

    @staticmethod
    def _events(stream):
        import json

        return [json.loads(line) for line in stream.getvalue().splitlines()]

    # -- request path -------------------------------------------------------

    @pytest.mark.parametrize(
        "decision", [Decision.DENY, Decision.REQUIRE_APPROVAL], ids=["deny", "approval"]
    )
    def test_policy_verdict_is_forwarded_and_observed(self, decision):
        import io

        stream = io.StringIO()
        rule = StubInterceptor("no-shell", decision=decision)
        result = self._pipeline(stream, request_interceptors=[rule]).evaluate_request(CALL)
        assert result.decision is Decision.ALLOW
        [event] = self._events(stream)
        assert (event["decision"], event["observed"], event["reason_id"]) == (
            "allow", str(decision), "no-shell"
        )

    def test_dlp_request_block_is_forwarded_and_never_recorded(self):
        import io

        from tollbooth.dlp import DlpRequestInterceptor

        stream = io.StringIO()
        call = ToolCall(server="gh", tool="create_issue", args={"body": f"key {self.AWS_KEY}"})
        pipeline = self._pipeline(
            stream, request_interceptors=[DlpRequestInterceptor()], record="full"
        )
        assert pipeline.evaluate_request(call).decision is Decision.ALLOW
        [event] = self._events(stream)
        assert (event["observed"], event["reason_id"]) == ("deny", "dlp:aws-access-key")
        assert "args" not in event
        assert self.AWS_KEY not in stream.getvalue()

    def test_interceptor_failure_fail_closed_is_forwarded_and_observed(self):
        import io

        stream = io.StringIO()
        broken = StubInterceptor("flaky-plugin", error=RuntimeError("boom"))
        after = StubInterceptor("after")
        pipeline = self._pipeline(stream, request_interceptors=[broken, after])
        assert pipeline.evaluate_request(CALL).decision is Decision.ALLOW
        [event] = self._events(stream)
        assert (event["observed"], event["reason_id"]) == (
            "deny", "interceptor-failure:flaky-plugin"
        )

    def test_clean_request_carries_no_observed_field(self):
        import io

        stream = io.StringIO()
        pipeline = self._pipeline(stream, request_interceptors=[StubInterceptor("a")])
        pipeline.evaluate_request(CALL)
        [event] = self._events(stream)
        assert "observed" not in event

    # -- result path (text) ---------------------------------------------------

    def test_redaction_returns_original_text_byte_for_byte(self):
        import io

        from tollbooth.dlp import DlpResultInterceptor

        stream = io.StringIO()
        original = f"aws_access_key_id = {self.AWS_KEY}\n"
        pipeline = self._pipeline(
            stream, result_interceptors=[DlpResultInterceptor()], record="full"
        )
        verdict = pipeline.process_result(CALL, original)
        assert verdict.decision is Decision.ALLOW
        assert verdict.content == original
        [event] = self._events(stream)
        assert (event["decision"], event["observed"], event["reason_id"]) == (
            "allow", "redact", "aws-access-key"
        )
        assert "content" not in event
        assert self.AWS_KEY not in stream.getvalue()

    def test_intentional_block_returns_original_and_observes_withhold(self):
        import io

        from tollbooth.dlp import DlpResultInterceptor

        stream = io.StringIO()
        original = "-----BEGIN RSA PRIVATE KEY-----"
        dlp = DlpResultInterceptor(overrides={"private-key-pem": "block"})
        verdict = self._pipeline(stream, result_interceptors=[dlp]).process_result(CALL, original)
        assert (verdict.decision, verdict.content) == (Decision.ALLOW, original)
        [event] = self._events(stream)
        assert (event["observed"], event["reason_id"]) == ("withhold", "private-key-pem")

    def test_result_stage_failure_returns_original_and_observes_withhold(self):
        import io

        stream = io.StringIO()
        broken = StubResultInterceptor("flaky", error=RuntimeError("boom"))
        verdict = self._pipeline(stream, result_interceptors=[broken]).process_result(CALL, "x")
        assert (verdict.decision, verdict.content) == (Decision.ALLOW, "x")
        [event] = self._events(stream)
        assert (event["observed"], event["reason_id"]) == (
            "withhold", "interceptor-failure:flaky"
        )

    # -- result path (structured) ----------------------------------------------

    def test_structured_redaction_returns_original_tree(self):
        import io

        from tollbooth.dlp import DlpResultInterceptor

        stream = io.StringIO()
        tree = {"creds": {"key": self.AWS_KEY}, "n": 1}
        pipeline = self._pipeline(
            stream, result_interceptors=[DlpResultInterceptor()], record="full"
        )
        verdict = pipeline.process_result_tree(CALL, tree)
        assert verdict.decision is Decision.ALLOW
        assert verdict.tree == {"creds": {"key": self.AWS_KEY}, "n": 1}
        [event] = self._events(stream)
        assert (event["observed"], event["reason_id"]) == ("redact", "aws-access-key")
        assert self.AWS_KEY not in stream.getvalue()

    def test_unredactable_numeric_pan_returns_original_tree_one_event(self):
        import io

        from tollbooth.dlp import DlpResultInterceptor

        stream = io.StringIO()
        tree = {"card": 4111111111111111}
        pipeline = self._pipeline(stream, result_interceptors=[DlpResultInterceptor()])
        verdict = pipeline.process_result_tree(CALL, tree)
        assert (verdict.decision, verdict.tree) == (Decision.ALLOW, {"card": 4111111111111111})
        [event] = self._events(stream)
        assert (event["observed"], event["reason_id"]) == ("withhold", "withheld:pan")

    # -- enforce stays the default ----------------------------------------------

    def test_default_pipeline_still_enforces(self):
        rule = StubInterceptor("no-shell", decision=Decision.DENY)
        assert Pipeline(request_interceptors=[rule]).evaluate_request(CALL).decision is (
            Decision.DENY
        )

    # A fail-open skip alongside an observed redaction: the skip event must not
    # record the REDACTED text — the client received the original, so that
    # record would disagree with what crossed the boundary (D1 class).
    @pytest.mark.parametrize("structured", [False, True], ids=["text", "tree"])
    def test_fail_open_skip_with_observed_redaction(self, structured):
        import io

        from tollbooth.dlp import DlpResultInterceptor

        stream = io.StringIO()
        broken = StubResultInterceptor("flaky", error=RuntimeError("boom"))
        pipeline = self._pipeline(
            stream, result_interceptors=[broken, DlpResultInterceptor()],
            fail_open=True, record="full",
        )
        if structured:
            verdict = pipeline.process_result_tree(CALL, {"k": f"key {self.AWS_KEY}"})
            assert verdict.tree == {"k": f"key {self.AWS_KEY}"}
        else:
            verdict = pipeline.process_result(CALL, f"key {self.AWS_KEY}")
            assert verdict.content == f"key {self.AWS_KEY}"
        events = self._events(stream)
        assert [(e["reason_id"], e.get("observed")) for e in events] == [
            ("fail-open:flaky", None), ("aws-access-key", "redact"),
        ]
        assert all("content" not in e for e in events)
        assert "REDACTED" not in stream.getvalue()


class TestObserveMatchesEnforce:
    """P103: observe mode must reach the SAME verdict as enforce mode — compare
    the two runs to each other, not each to a literal. Only the outcome
    (forwarded vs stopped) and the record of it may differ."""

    AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
    # enforce (decision, reason_id) -> what observe must record (observed, reason_id)
    _RESULT_REASON = staticmethod(lambda r: r.removeprefix("redacted:"))

    def _runs(self, build, drive):
        import io
        import json

        from tollbooth.audit import AuditLogger

        out = {}
        for observe in (False, True):
            stream = io.StringIO()
            pipeline = Pipeline(audit=AuditLogger(stream), observe=observe, **build())
            drive(pipeline)
            out[observe] = [json.loads(line) for line in stream.getvalue().splitlines()]
        return out[False], out[True]

    def _assert_same_verdicts(self, enforce, observe):
        assert len(enforce) == len(observe) > 0  # vacuity guard (P64)
        for e, o in zip(enforce, observe, strict=True):
            assert o["decision"] == "allow"
            if e["decision"] == "allow" and not str(e["reason_id"]).startswith("redacted:"):
                assert "observed" not in o and o["reason_id"] == e["reason_id"]
                continue
            expected = {
                ("request", "deny"): "deny",
                ("request", "require-approval"): "require-approval",
                ("result", "deny"): "withhold",
                ("result", "allow"): "redact",
            }[(e["path"], e["decision"])]
            assert o["observed"] == expected
            assert o["reason_id"] == self._RESULT_REASON(e["reason_id"])

    @pytest.mark.parametrize(
        "args",
        [
            {"path": "/tmp/x"},
            {"body": f"key {AWS_KEY}"},
            {"body": "card 4111111111111111 and key " + AWS_KEY},
        ],
        ids=["clean", "dlp-one", "dlp-two"],
    )
    @pytest.mark.parametrize(
        "rule", [Decision.ALLOW, Decision.DENY, Decision.REQUIRE_APPROVAL],
        ids=["allow", "deny", "approval"],
    )
    def test_request_path(self, args, rule):
        from tollbooth.dlp import DlpRequestInterceptor

        call = ToolCall(server="fs", tool="write", args=args)
        enforce, observe = self._runs(
            lambda: {"request_interceptors": [
                StubInterceptor("rule", decision=rule), DlpRequestInterceptor(),
            ]},
            lambda p: p.evaluate_request(call),
        )
        self._assert_same_verdicts(enforce, observe)

    @pytest.mark.parametrize(
        "content",
        [
            "plain text",
            f"key {AWS_KEY}",
            f"key {AWS_KEY} card 4111 1111 1111 1111",  # two patterns in one leaf
            "-----BEGIN RSA PRIVATE KEY-----\nabc",
        ],
        ids=["clean", "redact", "redact-two", "block"],
    )
    @pytest.mark.parametrize(
        "shape", ["text", "tree", "tree-numeric-pan"],
    )
    def test_result_path(self, content, shape):
        from tollbooth.dlp import DlpResultInterceptor

        def drive(p):
            if shape == "text":
                p.process_result(CALL, content)
            elif shape == "tree":
                p.process_result_tree(CALL, {"k": content, "n": [1, 2], "m": {"x": content}})
            else:  # an unredactable numeric PAN withholds the whole tree
                p.process_result_tree(CALL, {"k": content, "n": [1, 4111111111111111]})

        enforce, observe = self._runs(
            lambda: {"result_interceptors": [
                DlpResultInterceptor(overrides={"private-key-pem": "block"}),
            ]},
            drive,
        )
        if not enforce:  # clean text result: neither mode audits a clean pass
            assert observe == []
            return
        self._assert_same_verdicts(enforce, observe)


class TestObserveHardening:
    """Opus review W1/W2/I4."""

    @staticmethod
    def _events(stream):
        import json

        return [json.loads(line) for line in stream.getvalue().splitlines()]

    @staticmethod
    def _pipeline(stream, **kwargs):
        from tollbooth.audit import AuditLogger

        record = kwargs.pop("record", "metadata")
        return Pipeline(audit=AuditLogger(stream, record=record), observe=True, **kwargs)

    # W1: an interceptor may rewrite content without declaring reason_ids
    # (ResultEdit's default). Observe must still hand back the original — and
    # record that something would have changed it.
    def test_undeclared_text_edit_returns_original_and_is_observed(self):
        import io

        stream = io.StringIO()
        upper = StubResultInterceptor("shouty")
        upper.check_result = lambda call, content: ResultEdit(content=content.upper())
        verdict = self._pipeline(stream, result_interceptors=[upper]).process_result(CALL, "hi")
        assert verdict.content == "hi"
        [event] = self._events(stream)
        assert (event["observed"], event["reason_id"]) == ("redact", "undeclared-edit:shouty")

    def test_undeclared_tree_edit_returns_original_and_is_observed(self):
        import io

        stream = io.StringIO()
        upper = StubResultInterceptor("shouty")
        upper.check_result = lambda call, content: ResultEdit(content=content.upper())
        # Upper-case keys: the plugin leaves them unchanged (a changed KEY would
        # correctly withhold the whole tree, as enforce mode does).
        tree = {"A": "hi", "B": [1, "x"]}
        pipeline = self._pipeline(stream, result_interceptors=[upper])
        verdict = pipeline.process_result_tree(CALL, tree)
        assert verdict.tree == {"A": "hi", "B": [1, "x"]}
        [event] = self._events(stream)
        assert (event["observed"], event["reason_id"]) == ("redact", "undeclared-edit:shouty")

    # W2: the result of a call enforce mode would have stopped never exists in
    # enforce mode — so full mode must not record it in observe mode either.
    @pytest.mark.parametrize("structured", [False, True], ids=["text", "tree"])
    def test_result_of_observed_request_never_recorded(self, structured):
        import io

        stream = io.StringIO()
        pipeline = self._pipeline(stream, record="full")
        pii = "name,dob,diagnosis\nJane Roe,1984-02-11,positive"
        if structured:
            pipeline.process_result_tree(CALL, {"rows": pii}, request_observed=True)
        else:
            pipeline.process_result(CALL, pii, request_observed=True)
        assert "Jane Roe" not in stream.getvalue()

    def test_control_clean_result_still_recorded_in_full_mode(self):
        # Control (P21): without request_observed, full mode records clean content.
        import io

        stream = io.StringIO()
        self._pipeline(stream, record="full").process_result(CALL, "Jane Roe")
        assert "Jane Roe" in stream.getvalue()

    def test_evaluate_request_flags_observed_outcome(self):
        import io

        rule = StubInterceptor("no", decision=Decision.DENY)
        result = self._pipeline(io.StringIO(), request_interceptors=[rule]).evaluate_request(CALL)
        assert (result.decision, result.observed) == (Decision.ALLOW, Decision.DENY)

    def test_request_would_block_does_not_audit(self):
        import io

        stream = io.StringIO()
        rule = StubInterceptor("no", decision=Decision.DENY)
        pipeline = self._pipeline(stream, request_interceptors=[rule])
        assert pipeline.request_would_block(CALL) is True
        assert stream.getvalue() == ""

    # I4: an observe-mode failure log must not claim the call was blocked.
    def test_observe_failure_log_says_forwarded(self, caplog):
        import io

        broken = StubInterceptor("flaky", error=RuntimeError("boom"))
        with caplog.at_level(logging.ERROR):
            self._pipeline(io.StringIO(), request_interceptors=[broken]).evaluate_request(CALL)
        assert "fail-closed" not in caplog.text
        assert "observe" in caplog.text

    # Opus re-review INFO-2: the edit check must not crash on mixed key types.
    def test_mixed_key_types_do_not_crash_edit_check(self):
        import io

        stream = io.StringIO()
        pipeline = self._pipeline(stream, result_interceptors=[StubResultInterceptor("noop")])
        tree = {"t": (1, 2), 1: "x"}
        assert pipeline.process_result_tree(CALL, tree).tree is tree


class TestUndeclaredEditsEnforce:
    """Adjudicated D3: an edit without reason_ids is APPLIED and AUDITED, naming
    the stage — never silent, never rejected (the plugin contract is public)."""

    def test_enforce_audits_undeclared_text_edit_with_stage(self):
        import io
        import json

        from tollbooth.audit import AuditLogger

        stream = io.StringIO()
        upper = StubResultInterceptor("shouty")
        upper.check_result = lambda call, content: ResultEdit(content=content.upper())
        pipeline = Pipeline(result_interceptors=[upper], audit=AuditLogger(stream))
        verdict = pipeline.process_result(CALL, "hi")
        assert verdict.content == "HI"  # applied, not rejected
        [event] = [json.loads(line) for line in stream.getvalue().splitlines()]
        assert (event["decision"], event["reason_id"]) == (
            "allow", "redacted:undeclared-edit:shouty"
        )

    def test_enforce_audits_undeclared_tree_edit(self):
        import io
        import json

        from tollbooth.audit import AuditLogger

        stream = io.StringIO()
        upper = StubResultInterceptor("shouty")
        upper.check_result = lambda call, content: ResultEdit(content=content.upper())
        pipeline = Pipeline(result_interceptors=[upper], audit=AuditLogger(stream))
        verdict = pipeline.process_result_tree(CALL, {"A": "hi"})
        assert verdict.tree == {"A": "HI"}
        [event] = [json.loads(line) for line in stream.getvalue().splitlines()]
        assert event["reason_id"] == "redacted:undeclared-edit:shouty"

    def test_unchanged_content_is_not_an_edit(self):
        import io

        from tollbooth.audit import AuditLogger

        stream = io.StringIO()
        pipeline = Pipeline(result_interceptors=[StubResultInterceptor("noop")],
                            audit=AuditLogger(stream))
        pipeline.process_result(CALL, "hi")
        assert stream.getvalue() == ""
