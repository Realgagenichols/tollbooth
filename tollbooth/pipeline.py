"""Interceptor pipeline: ordered checks on the request and result paths.

Policy (M1) and DLP (M2) are both interceptors on this chain; M4's plugin API
formalizes these protocols. Fail-closed is enforced HERE, once, so individual
interceptors never need their own error policy (R4).
"""

import json
import logging
from dataclasses import dataclass
from typing import Protocol

from tollbooth.audit import AuditLogger
from tollbooth.policy import Decision, PolicyResult, Rule, evaluate

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class ToolCall:
    """One tool invocation, in upstream terms (server + original tool name).

    call_id correlates the request- and result-path audit events of one
    invocation (R9); the proxy assigns it per incoming call.
    """

    server: str
    tool: str
    args: dict[str, object]
    call_id: str = ""


@dataclass(frozen=True)
class ResultVerdict:
    """Outcome of the result path. content is None when the result is withheld."""

    decision: Decision
    content: str | None
    message: str


@dataclass(frozen=True)
class TreeVerdict:
    """Outcome of the structured result path. tree is the redacted structure, or
    None when the result is withheld (a numeric leaf or dict key would need
    redaction and can't carry a marker without corrupting shape/type)."""

    decision: Decision
    tree: object | None
    message: str


def _shape(tree: object) -> str:
    """Canonical form for "did the walk change this tree?": the walker rebuilds
    tuples as lists, which is not an edit, so compare serialized forms."""
    # No sort_keys: the walker preserves key order, and sorting would raise on
    # a dict mixing int and str keys.
    return json.dumps(tree, ensure_ascii=False, default=str)


class _ResultWithheld(Exception):
    """Internal: the result chain decided to withhold. Raised where the deciding
    interceptor's name is known and caught by whichever method owns the audit
    event, so a structured result decides and records in ONE place (D1)."""

    def __init__(self, reason_id: str, message: str):
        super().__init__(reason_id)
        self.reason_id = reason_id
        self.message = message


@dataclass(frozen=True)
class ResultEdit:
    """A result interceptor's output: content plus what it changed.

    reason_ids is non-empty when the interceptor transformed the content
    (e.g. DLP redaction pattern ids) — the pipeline turns them into one audit
    event. Carried in the return value, not interceptor state, so concurrent
    calls through a shared interceptor can't cross-contaminate (Pattern 8).
    """

    content: str
    reason_ids: tuple[str, ...] = ()


class BlockResult(Exception):
    """Raised by a result interceptor to INTENTIONALLY withhold a result.

    Distinct from stage failure: an intentional security verdict is honored
    even in fail-open mode (fail-open bypasses broken stages, never deliberate
    blocks). M2's DLP per-pattern `block` override uses this.
    """

    def __init__(self, reason_id: str):
        # reason_id is a rule/pattern identifier — never detected content.
        super().__init__(reason_id)
        self.reason_id = reason_id


class RequestInterceptor(Protocol):
    name: str

    def check_request(self, call: ToolCall) -> PolicyResult: ...


class ResultInterceptor(Protocol):
    name: str

    def check_result(self, call: ToolCall, content: str) -> ResultEdit:
        """Return the (possibly transformed) content; raise BlockResult to
        withhold it intentionally, anything else to signal stage failure."""
        ...


class PolicyInterceptor:
    """Adapts the policy engine (R2) to the request-interceptor protocol."""

    name = "policy"

    def __init__(self, rules: list[Rule], default: Decision):
        self.rules = rules
        self.default = default

    def check_request(self, call: ToolCall) -> PolicyResult:
        return evaluate(call.server, call.tool, call.args, self.rules, self.default)


class Pipeline:
    """Runs interceptors in order; any non-ALLOW verdict short-circuits.

    failure handling (R4): an interceptor exception denies the call (fail-closed)
    unless fail_open=True, in which case the broken stage is skipped and logged.
    Failure logs name the interceptor and call, NEVER argument values.

    observe (R16): every verdict is still computed by the same code, but a
    non-ALLOW outcome is audited as `allow` + `observed=<would-be>` and the
    caller gets ALLOW with the ORIGINAL input back. Decided here, once — the
    proxy and hook adapter have no observe branch that could drift (D1).
    """

    def __init__(
        self,
        request_interceptors: list[RequestInterceptor] | None = None,
        result_interceptors: list[ResultInterceptor] | None = None,
        fail_open: bool = False,
        audit: AuditLogger | None = None,
        observe: bool = False,
    ):
        self.request_interceptors = request_interceptors or []
        self.result_interceptors = result_interceptors or []
        self.fail_open = fail_open
        self.audit = audit
        self.observe = observe

    def _audit(
        self,
        path: str,
        call: ToolCall,
        decision: Decision,
        reason_id: str | None,
        *,
        args: dict | None = None,
        content: str | None = None,
        observed: str | None = None,
    ):
        if self.audit is None:
            return
        try:
            self.audit.decision(
                path=path,
                server=call.server,
                tool=call.tool,
                decision=str(decision),
                reason_id=reason_id,
                call_id=call.call_id or None,
                args=args,
                content=content,
                observed=observed,
            )
        except Exception as exc:
            # Review B3: observe mode never blocks, so a trail that cannot be
            # written must not turn into a failed call. Enforce mode keeps the
            # failure loud — the caller fails closed. Type only (Pattern 11).
            if not self.observe:
                raise
            log.error(
                "audit write failed in observe mode (%s); %s/%s forwarded unrecorded",
                type(exc).__name__, call.server, call.tool,
            )

    def _on_failure(self, stage_name: str, call: ToolCall, exc: Exception) -> bool:
        """Log a stage failure; return True if processing may continue (fail-open)."""
        if self.observe:
            mode = "failed (observe mode: recorded, call forwarded)"
        else:
            mode = "failed open" if self.fail_open else "fail-closed"
        log.error(
            "interceptor %r %s on %s/%s: %s",
            stage_name,
            mode,
            call.server,
            call.tool,
            # Exception TYPE only: arbitrary interceptor exceptions may echo
            # argument/content values (e.g. ValidationError input_value) —
            # same leak class as the config.py lesson.
            type(exc).__name__,
        )
        return self.fail_open

    def evaluate_request(self, call: ToolCall) -> PolicyResult:
        verdict, reason = self._decide_request(call)
        if verdict.decision is Decision.ALLOW:
            # Post-enforcement payload (R10): these args are what the upstream
            # will receive; the logger drops them unless record="full".
            self._audit("request", call, Decision.ALLOW, reason, args=call.args)
            return verdict
        if not self.observe:
            self._audit("request", call, verdict.decision, reason)
            return verdict
        # R16: forward the call; the trail says what enforce mode would have done.
        self._audit("request", call, Decision.ALLOW, reason, observed=str(verdict.decision))
        # rule_name stays None: on an ALLOW it would read as the allowing rule.
        # The would-be rule lives in the audit event and the message.
        by = f" by {verdict.rule_name!r}" if verdict.rule_name else ""
        return PolicyResult(
            decision=Decision.ALLOW,
            rule_name=None,
            message=(
                f"tollbooth: {call.server}/{call.tool} allowed (observe mode; "
                f"would have been {verdict.decision}{by})."
            ),
            observed=verdict.decision,
        )

    def request_would_block(self, call: ToolCall) -> bool:
        """Re-run the request chain WITHOUT auditing: would enforce mode stop
        this call? For the hook adapter's post path, which can't see the pre
        verdict but must keep a would-be-denied call's result out of full-mode
        payload recording (R16)."""
        return self._decide_request(call)[0].decision is not Decision.ALLOW

    def _decide_request(self, call: ToolCall) -> tuple[PolicyResult, str | None]:
        """Run the request chain WITHOUT auditing. Returns the enforce-mode
        verdict and the audit reason_id for it (rule name, fail-open marker, or
        interceptor-failure marker); evaluate_request owns the one audit event."""
        allow_reasons: list[str] = []  # naming allows, in chain order (for audit)
        skipped: list[str] = []  # stages skipped by fail-open — must reach the audit trail
        for interceptor in self.request_interceptors:
            try:
                result = interceptor.check_request(call)
            except Exception as exc:
                if self._on_failure(interceptor.name, call, exc):
                    skipped.append(interceptor.name)
                    continue
                return PolicyResult(
                    decision=Decision.DENY,
                    rule_name=None,
                    message=(
                        f"tollbooth: {call.server}/{call.tool} denied — security check "
                        f"{interceptor.name!r} failed and the gateway is fail-closed."
                    ),
                ), f"interceptor-failure:{interceptor.name}"
            if result.decision is not Decision.ALLOW:
                return result, result.rule_name
            if result.rule_name is not None:
                allow_reasons.append(result.rule_name)
        # Interceptor names are collision-checked at load, so the joined
        # reasons stay attributable to one stage each (R13).
        allowed_by = ",".join(allow_reasons) or None
        # A degraded (fail-open) allow outranks the rule names in the audit
        # trail: an auditor must be able to see that checks were skipped.
        reason = f"fail-open:{','.join(skipped)}" if skipped else allowed_by
        return PolicyResult(
            decision=Decision.ALLOW,
            rule_name=allowed_by,
            message=f"tollbooth: {call.server}/{call.tool} allowed.",
        ), reason

    def _run_result_chain(
        self, call: ToolCall, content: str
    ) -> tuple[str, list[str], list[str]]:
        """Run the result interceptors over ONE string. Returns
        (content, transformed_reason_ids, skipped_stages). Raises _ResultWithheld
        for an intentional block or a fail-closed stage error — with the message
        the deciding interceptor's name is only in scope HERE. Does NOT audit:
        the caller owns the event so a whole structured result records once (D1).
        """
        skipped: list[str] = []
        transformed: list[str] = []  # reason ids for content edits (e.g. redactions)
        for interceptor in self.result_interceptors:
            try:
                edit = interceptor.check_result(call, content)
                reason_ids = edit.reason_ids
                if edit.content != content and not reason_ids:
                    # An edit with no declared reason still changed what the
                    # client gets: never silent (adjudicated 2026-10-03), and
                    # still applied — `reason_ids` is optional in the public API.
                    reason_ids = (f"undeclared-edit:{interceptor.name}",)
                content = edit.content
                transformed.extend(r for r in reason_ids if r not in transformed)
            except BlockResult as block:
                # Intentional verdict — honored regardless of fail_open.
                raise _ResultWithheld(
                    block.reason_id,
                    f"tollbooth: result of {call.server}/{call.tool} blocked by "
                    f"security check {interceptor.name!r} ({block.reason_id}).",
                ) from block
            except _ResultWithheld:
                raise
            except Exception as exc:
                if self._on_failure(interceptor.name, call, exc):
                    skipped.append(interceptor.name)
                    continue
                raise _ResultWithheld(
                    f"interceptor-failure:{interceptor.name}",
                    f"tollbooth: result of {call.server}/{call.tool} withheld — "
                    f"security check {interceptor.name!r} failed and the gateway "
                    "is fail-closed.",
                ) from exc
        return content, transformed, skipped

    def process_result(
        self, call: ToolCall, content: str, *, request_observed: bool = False
    ) -> ResultVerdict:
        """request_observed: the request was forwarded only because of observe
        mode. Enforce mode would never have produced this result, so no event
        records its content (R16) — whatever the record mode."""
        original = content
        record = not request_observed
        try:
            content, transformed, skipped = self._run_result_chain(call, content)
        except _ResultWithheld as withheld:
            if self.observe:  # R16: hand back the original; record the would-be withhold
                self._audit(
                    "result", call, Decision.ALLOW, withheld.reason_id, observed="withhold"
                )
                return ResultVerdict(decision=Decision.ALLOW, content=original, message="ok")
            self._audit("result", call, Decision.DENY, withheld.reason_id)
            return ResultVerdict(
                decision=Decision.DENY, content=None, message=withheld.message
            )
        # Clean pass-throughs are not audited (log volume); fail-open skips and
        # content edits are — an auditor must see skipped checks and redactions.
        # Full mode (R10) audits clean passes too: replay needs every result,
        # and this content is post-enforcement (it's what the client receives).
        # In observe mode a transformed result goes back ORIGINAL, so no event
        # may record the transformed text as what crossed the boundary (R16).
        observed_edit = self.observe and (bool(transformed) or content != original)
        if skipped:
            self._audit(
                "result", call, Decision.ALLOW, f"fail-open:{','.join(skipped)}",
                content=content if record and not observed_edit else None,
            )
        if observed_edit and not transformed:
            # An interceptor rewrote content without declaring reason_ids
            # (ResultEdit's default) — observe still returns the original, and
            # the trail says something would have changed it.
            self._audit(
                "result", call, Decision.ALLOW, "undeclared-edit", observed="redact"
            )
            return ResultVerdict(decision=Decision.ALLOW, content=original, message="ok")
        if observed_edit:
            # R16: nothing was redacted, so the reason is the bare pattern ids —
            # `redacted:` would claim an edit that never happened.
            self._audit(
                "result", call, Decision.ALLOW, ",".join(transformed), observed="redact"
            )
            return ResultVerdict(decision=Decision.ALLOW, content=original, message="ok")
        if transformed:
            self._audit(
                "result", call, Decision.ALLOW, f"redacted:{','.join(transformed)}",
                content=content if record else None,
            )
        clean = not skipped and not transformed
        if clean and record and self.audit is not None and self.audit.records_content:
            self._audit("result", call, Decision.ALLOW, None, content=content)
        return ResultVerdict(decision=Decision.ALLOW, content=content, message="ok")

    def process_result_tree(
        self, call: ToolCall, tree: object, *, request_observed: bool = False
    ) -> TreeVerdict:
        """Run the result path over a structured result (structuredContent, a
        hook tool_response), preserving shape and types. THE single walker that
        both the gateway and hook adapter share (D1): it decides AND records in
        one place, so a withheld result can never be logged as an allow.

        Leaves are scanned RAW, never as serialized JSON — an escaping layer
        (\\t -> backslash-t) defeats patterns written for raw text. String leaves
        redact in place; a numeric leaf or dict KEY that would need redaction
        withholds the whole result, because rewriting digits or renaming a key
        hands the client a corrupted response it would treat as correct (R4/R7).
        """
        reasons: list[str] = []  # accumulated redaction reason ids, chain order
        skips: list[str] = []  # accumulated fail-open skips

        def note(transformed: list[str], skipped: list[str]) -> None:
            for r in transformed:
                if r not in reasons:
                    reasons.append(r)
            for s in skipped:
                if s not in skips:
                    skips.append(s)

        def unredactable(where: str, ids: list[str]) -> _ResultWithheld:
            # Log names the location kind + pattern ids, NEVER the value (S1).
            log.error(
                "%s in structured result of %s/%s needs redaction", where, call.server, call.tool
            )
            return _ResultWithheld(
                f"withheld:{','.join(ids) or where}",
                f"tollbooth: result of {call.server}/{call.tool} withheld — "
                "sensitive data in structured content could not be redacted.",
            )

        def walk(node: object) -> object:
            if isinstance(node, bool) or node is None:
                return node  # not scannable; bool must not be treated as int
            if isinstance(node, str):
                content, transformed, skipped = self._run_result_chain(call, node)
                note(transformed, skipped)
                return content
            if isinstance(node, int | float):
                text = str(node)
                content, transformed, skipped = self._run_result_chain(call, text)
                note([], skipped)
                if content != text:
                    raise unredactable("numeric leaf", transformed)
                return node
            if isinstance(node, dict):
                scanned: dict = {}
                for key, value in node.items():
                    if isinstance(key, str):
                        kcontent, _ktransformed, kskipped = self._run_result_chain(call, key)
                        note([], kskipped)
                        if kcontent != key:
                            raise unredactable("dict key", _ktransformed)
                    scanned[key] = walk(value)
                return scanned
            if isinstance(node, list | tuple):
                return [walk(v) for v in node]
            return node

        try:
            new_tree = walk(tree)
        except _ResultWithheld as withheld:
            if self.observe:  # R16: hand back the original; record the would-be withhold
                self._audit(
                    "result", call, Decision.ALLOW, withheld.reason_id, observed="withhold"
                )
                return TreeVerdict(decision=Decision.ALLOW, tree=tree, message="ok")
            self._audit("result", call, Decision.DENY, withheld.reason_id)
            return TreeVerdict(decision=Decision.DENY, tree=None, message=withheld.message)
        record = not request_observed
        if self.observe and not reasons and _shape(new_tree) != _shape(tree):
            # Undeclared edit (see process_result) — original back, recorded.
            if skips:
                self._audit("result", call, Decision.ALLOW, f"fail-open:{','.join(skips)}")
            self._audit("result", call, Decision.ALLOW, "undeclared-edit", observed="redact")
            return TreeVerdict(decision=Decision.ALLOW, tree=tree, message="ok")
        if reasons and self.observe:
            # R16: the ORIGINAL tree goes back untouched, so no event records
            # the redacted tree as what crossed the boundary (and the observed
            # event never records content at all — see AuditLogger).
            if skips:
                self._audit("result", call, Decision.ALLOW, f"fail-open:{','.join(skips)}")
            self._audit("result", call, Decision.ALLOW, ",".join(reasons), observed="redact")
            return TreeVerdict(decision=Decision.ALLOW, tree=tree, message="ok")
        # One audit event for the whole structured result — the walk decided
        # once, so it records once. Content (full mode only) is the redacted tree.
        dumped = json.dumps(new_tree, ensure_ascii=False, default=str) if record else None
        if skips:
            self._audit(
                "result", call, Decision.ALLOW, f"fail-open:{','.join(skips)}", content=dumped
            )
        if reasons:
            self._audit(
                "result", call, Decision.ALLOW, f"redacted:{','.join(reasons)}", content=dumped
            )
        clean = not skips and not reasons
        if clean and record and self.audit is not None and self.audit.records_content:
            self._audit("result", call, Decision.ALLOW, None, content=dumped)
        # Observe mode hands back the caller's exact object — the strongest form
        # of "unchanged" (the walker rebuilds tuples as lists, harmless but not
        # literally the input).
        return TreeVerdict(
            decision=Decision.ALLOW, tree=tree if self.observe else new_tree, message="ok"
        )
