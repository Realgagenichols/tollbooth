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
    """

    def __init__(
        self,
        request_interceptors: list[RequestInterceptor] | None = None,
        result_interceptors: list[ResultInterceptor] | None = None,
        fail_open: bool = False,
        audit: AuditLogger | None = None,
    ):
        self.request_interceptors = request_interceptors or []
        self.result_interceptors = result_interceptors or []
        self.fail_open = fail_open
        self.audit = audit

    def _audit(
        self,
        path: str,
        call: ToolCall,
        decision: Decision,
        reason_id: str | None,
        *,
        args: dict | None = None,
        content: str | None = None,
    ):
        if self.audit is not None:
            self.audit.decision(
                path=path,
                server=call.server,
                tool=call.tool,
                decision=str(decision),
                reason_id=reason_id,
                call_id=call.call_id or None,
                args=args,
                content=content,
            )

    def _on_failure(self, stage_name: str, call: ToolCall, exc: Exception) -> bool:
        """Log a stage failure; return True if processing may continue (fail-open)."""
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
        allow_reasons: list[str] = []  # naming allows, in chain order (for audit)
        skipped: list[str] = []  # stages skipped by fail-open — must reach the audit trail
        for interceptor in self.request_interceptors:
            try:
                result = interceptor.check_request(call)
            except Exception as exc:
                if self._on_failure(interceptor.name, call, exc):
                    skipped.append(interceptor.name)
                    continue
                self._audit(
                    "request", call, Decision.DENY, f"interceptor-failure:{interceptor.name}"
                )
                return PolicyResult(
                    decision=Decision.DENY,
                    rule_name=None,
                    message=(
                        f"tollbooth: {call.server}/{call.tool} denied — security check "
                        f"{interceptor.name!r} failed and the gateway is fail-closed."
                    ),
                )
            if result.decision is not Decision.ALLOW:
                self._audit("request", call, result.decision, result.rule_name)
                return result
            if result.rule_name is not None:
                allow_reasons.append(result.rule_name)
        # Interceptor names are collision-checked at load, so the joined
        # reasons stay attributable to one stage each (R13).
        allowed_by = ",".join(allow_reasons) or None
        # A degraded (fail-open) allow outranks the rule names in the audit
        # trail: an auditor must be able to see that checks were skipped.
        reason = f"fail-open:{','.join(skipped)}" if skipped else allowed_by
        # Post-enforcement payload (R10): these args are what the upstream
        # will receive; the logger drops them unless record="full".
        self._audit("request", call, Decision.ALLOW, reason, args=call.args)
        return PolicyResult(
            decision=Decision.ALLOW,
            rule_name=allowed_by,
            message=f"tollbooth: {call.server}/{call.tool} allowed.",
        )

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
                content = edit.content
                transformed.extend(r for r in edit.reason_ids if r not in transformed)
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

    def process_result(self, call: ToolCall, content: str) -> ResultVerdict:
        try:
            content, transformed, skipped = self._run_result_chain(call, content)
        except _ResultWithheld as withheld:
            self._audit("result", call, Decision.DENY, withheld.reason_id)
            return ResultVerdict(
                decision=Decision.DENY, content=None, message=withheld.message
            )
        # Clean pass-throughs are not audited (log volume); fail-open skips and
        # content edits are — an auditor must see skipped checks and redactions.
        # Full mode (R10) audits clean passes too: replay needs every result,
        # and this content is post-enforcement (it's what the client receives).
        if skipped:
            self._audit(
                "result", call, Decision.ALLOW, f"fail-open:{','.join(skipped)}",
                content=content,
            )
        if transformed:
            self._audit(
                "result", call, Decision.ALLOW, f"redacted:{','.join(transformed)}",
                content=content,
            )
        clean = not skipped and not transformed
        if clean and self.audit is not None and self.audit.records_content:
            self._audit("result", call, Decision.ALLOW, None, content=content)
        return ResultVerdict(decision=Decision.ALLOW, content=content, message="ok")

    def process_result_tree(self, call: ToolCall, tree: object) -> TreeVerdict:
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
            self._audit("result", call, Decision.DENY, withheld.reason_id)
            return TreeVerdict(decision=Decision.DENY, tree=None, message=withheld.message)
        # One audit event for the whole structured result — the walk decided
        # once, so it records once. Content (full mode only) is the redacted tree.
        dumped = json.dumps(new_tree, ensure_ascii=False, default=str)
        if skips:
            self._audit(
                "result", call, Decision.ALLOW, f"fail-open:{','.join(skips)}", content=dumped
            )
        if reasons:
            self._audit(
                "result", call, Decision.ALLOW, f"redacted:{','.join(reasons)}", content=dumped
            )
        clean = not skips and not reasons
        if clean and self.audit is not None and self.audit.records_content:
            self._audit("result", call, Decision.ALLOW, None, content=dumped)
        return TreeVerdict(decision=Decision.ALLOW, tree=new_tree, message="ok")
