"""Tests for R1/R2/R5 proxy scenarios: aggregation, routing, isolation, enforcement."""

import anyio
import mcp.types as types
import pytest
from mcp.shared.memory import create_connected_server_and_client_session

from tollbooth.pipeline import Pipeline, PolicyInterceptor
from tollbooth.policy import Decision, Rule
from tollbooth.proxy import Gateway
from tollbooth.upstream import UpstreamError

pytestmark = pytest.mark.anyio


class FakeUpstream:
    """In-process UpstreamTransport double; records forwarded calls."""

    def __init__(self, name, tools, dead=False):
        self.name = name
        self.tools = tools  # dict tool_name -> callable(args) -> str
        self.dead = dead
        self.calls = []

    async def start(self):
        pass

    async def list_tools(self):
        return [
            types.Tool(name=tool, inputSchema={"type": "object", "additionalProperties": True})
            for tool in self.tools
        ]

    async def call_tool(self, tool, args):
        if self.dead:
            raise UpstreamError(f"upstream {self.name!r} is not running")
        self.calls.append((tool, args))
        text = self.tools[tool](args)
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=text)], isError=False
        )

    async def aclose(self):
        pass


def make_gateway(upstreams, rules=None, default=Decision.ALLOW):
    pipeline = Pipeline(
        request_interceptors=[PolicyInterceptor(rules=rules or [], default=default)]
    )
    return Gateway(upstreams={u.name: u for u in upstreams}, pipeline=pipeline)


def fs_upstream(**kwargs):
    return FakeUpstream(
        "fs",
        {
            "read_file": lambda args: f"contents of {args['path']}",
            "write_file": lambda args: "ok",
        },
        **kwargs,
    )


def github_upstream():
    return FakeUpstream("github", {"create_issue": lambda args: "issue #1"})


# R1 scenario: pass-through of an allowed tool call
async def test_allowed_call_passes_through_unchanged():
    fs = fs_upstream()
    gateway = make_gateway([fs])
    async with create_connected_server_and_client_session(gateway.server) as client:
        result = await client.call_tool("fs_read_file", {"path": "/tmp/x"})
    assert result.isError is False
    assert result.content[0].text == "contents of /tmp/x"
    assert fs.calls == [("read_file", {"path": "/tmp/x"})]  # original tool name upstream


# R1 scenario: tool discovery is aggregated and namespaced
async def test_discovery_aggregates_and_namespaces():
    gateway = make_gateway([fs_upstream(), github_upstream()])
    async with create_connected_server_and_client_session(gateway.server) as client:
        listed = await client.list_tools()
    assert {t.name for t in listed.tools} == {
        "fs_read_file",
        "fs_write_file",
        "github_create_issue",
    }


# R1 scenario: underscore in server name routes correctly
async def test_underscore_server_name_routes_via_mapping_table():
    my_api = FakeUpstream("my_api", {"get_user": lambda args: "user-42"})
    gateway = make_gateway([my_api])
    async with create_connected_server_and_client_session(gateway.server) as client:
        result = await client.call_tool("my_api_get_user", {})
    assert result.isError is False
    assert my_api.calls == [("get_user", {})]


# R1 scenario: upstream dies mid-session — isolated, others keep working
async def test_dead_upstream_isolated():
    fs = fs_upstream(dead=True)
    github = github_upstream()
    gateway = make_gateway([fs, github])
    async with create_connected_server_and_client_session(gateway.server) as client:
        dead = await client.call_tool("fs_read_file", {"path": "/tmp/x"})
        alive = await client.call_tool("github_create_issue", {"title": "t"})
    assert dead.isError is True
    assert "fs" in dead.content[0].text
    assert alive.isError is False


# R2 scenario: deny by tool name — upstream never contacted
async def test_denied_call_never_reaches_upstream():
    fs = fs_upstream()
    rules = [Rule(name="no-writes", action=Decision.DENY, server="fs", tool="write_file")]
    gateway = make_gateway([fs], rules=rules)
    async with create_connected_server_and_client_session(gateway.server) as client:
        result = await client.call_tool("fs_write_file", {"path": "/tmp/x"})
    assert result.isError is True
    assert "no-writes" in result.content[0].text
    assert fs.calls == []  # never forwarded


# R5 scenario: approvable message distinct from deny
async def test_approval_blocked_with_approvable_message():
    fs = fs_upstream()
    rules = [
        Rule(name="ask-first", action=Decision.REQUIRE_APPROVAL, server="fs", tool="write_file")
    ]
    gateway = make_gateway([fs], rules=rules)
    async with create_connected_server_and_client_session(gateway.server) as client:
        result = await client.call_tool("fs_write_file", {"path": "/tmp/x"})
    assert result.isError is True
    text = result.content[0].text
    assert "approval" in text.lower()
    assert "ask-first" in text
    assert fs.calls == []


async def test_unknown_tool_returns_clear_error():
    gateway = make_gateway([fs_upstream()])
    async with create_connected_server_and_client_session(gateway.server) as client:
        result = await client.call_tool("fs_no_such_tool", {})
    assert result.isError is True
    assert "unknown tool" in result.content[0].text.lower()


async def test_namespaced_name_collision_is_clear_error():
    """server 'a' tool 'b_c' vs server 'a_b' tool 'c' — same namespaced name.

    GatewayError raised server-side; the SDK surfaces it to the client as an
    McpError carrying the collision message.
    """
    from mcp.shared.exceptions import McpError

    a = FakeUpstream("a", {"b_c": lambda args: "x"})
    a_b = FakeUpstream("a_b", {"c": lambda args: "y"})
    gateway = make_gateway([a, a_b])
    async with create_connected_server_and_client_session(gateway.server) as client:
        with pytest.raises(McpError, match="collision"):
            await client.list_tools()


@pytest.mark.regression
async def test_dead_upstream_does_not_poison_discovery():
    """One upstream failing list_tools must not break the others' catalogs."""

    class DeadCatalog(FakeUpstream):
        async def list_tools(self):
            raise UpstreamError("upstream 'fs' list_tools failed (ClosedResourceError)")

    fs = DeadCatalog("fs", {})
    github = github_upstream()
    gateway = make_gateway([fs, github])
    async with create_connected_server_and_client_session(gateway.server) as client:
        listed = await client.list_tools()
        alive = await client.call_tool("github_create_issue", {"title": "t"})
    assert {t.name for t in listed.tools} == {"github_create_issue"}
    assert alive.isError is False


async def test_start_upstreams_rollback_on_partial_failure():
    """If the 2nd upstream fails to start, the 1st is closed, the 3rd never starts."""

    class TrackedUpstream(FakeUpstream):
        def __init__(self, name, fail=False):
            super().__init__(name, {})
            self.fail = fail
            self.started = False
            self.closed = False

        async def start(self):
            if self.fail:
                raise UpstreamError(f"upstream {self.name!r} failed to start")
            self.started = True

        async def aclose(self):
            self.closed = True

    first = TrackedUpstream("a")
    second = TrackedUpstream("b", fail=True)
    third = TrackedUpstream("c")
    gateway = make_gateway([first, second, third])
    with pytest.raises(UpstreamError, match="'b'"):
        await gateway.start_upstreams()
    assert first.started and first.closed  # rolled back
    assert third.started is False  # never reached


# Pattern 8: concurrent calls through one gateway map to the right responses
async def test_concurrent_calls_no_cross_talk():
    echo = FakeUpstream("echo", {"echo": lambda args: f"reply-{args['n']}"})
    gateway = make_gateway([echo])
    results: dict[int, str] = {}

    async with create_connected_server_and_client_session(gateway.server) as client:

        async def one_call(n):
            result = await client.call_tool("echo_echo", {"n": n})
            results[n] = result.content[0].text

        async with anyio.create_task_group() as tg:
            for n in range(20):
                tg.start_soon(one_call, n)

    assert results == {n: f"reply-{n}" for n in range(20)}


# Pattern 8 / R8: concurrent calls must not corrupt the hash chain
@pytest.mark.regression
async def test_concurrent_calls_leave_verifiable_chain(tmp_path):
    from tollbooth.audit import AuditLogger, verify_chain

    echo = FakeUpstream("echo", {"echo": lambda args: "ok"})
    log_path = tmp_path / "audit.jsonl"
    with open(log_path, "w", encoding="utf-8") as stream:
        pipeline = Pipeline(
            request_interceptors=[PolicyInterceptor(rules=[], default=Decision.ALLOW)],
            audit=AuditLogger(stream),
        )
        gateway = Gateway(upstreams={"echo": echo}, pipeline=pipeline)
        async with (
            create_connected_server_and_client_session(gateway.server) as client,
            anyio.create_task_group() as tg,
        ):
            for n in range(20):
                tg.start_soon(client.call_tool, "echo_echo", {"n": n})

    head = verify_chain(log_path)
    assert head.events == 20
    assert head.seq == 19


# R9 scenario: concurrent calls carry distinct call ids
async def test_concurrent_calls_get_distinct_call_ids():
    import io
    import json

    from tollbooth.audit import AuditLogger

    echo = FakeUpstream("echo", {"echo": lambda args: "ok"})
    stream = io.StringIO()
    pipeline = Pipeline(
        request_interceptors=[PolicyInterceptor(rules=[], default=Decision.ALLOW)],
        audit=AuditLogger(stream),
    )
    gateway = Gateway(upstreams={"echo": echo}, pipeline=pipeline)

    async with (
        create_connected_server_and_client_session(gateway.server) as client,
        anyio.create_task_group() as tg,
    ):
        for n in range(5):
            tg.start_soon(client.call_tool, "echo_echo", {"n": n})

    call_ids = [
        json.loads(line)["call_id"] for line in stream.getvalue().splitlines()
    ]
    assert len(call_ids) == 5
    assert all(call_ids)  # every event carries one
    assert len(set(call_ids)) == 5  # all distinct


class StructuredFake:
    """Upstream double returning structuredContent alongside empty content."""

    def __init__(self, structured):
        self.name = "api"
        self.structured = structured

    async def start(self):
        pass

    async def list_tools(self):
        return [
            types.Tool(name="fetch", inputSchema={"type": "object", "additionalProperties": True})
        ]

    async def call_tool(self, tool, args):
        return types.CallToolResult(content=[], structuredContent=self.structured, isError=False)

    async def aclose(self):
        pass


def make_dlp_gateway(upstream):
    from tollbooth.dlp import DlpResultInterceptor

    pipeline = Pipeline(
        request_interceptors=[PolicyInterceptor(rules=[], default=Decision.ALLOW)],
        result_interceptors=[DlpResultInterceptor()],
    )
    return Gateway(upstreams={upstream.name: upstream}, pipeline=pipeline)


class TestStructuredContent:
    # R7: structuredContent gets its own scanning pass
    async def test_secret_in_structured_content_redacted(self):
        fake = StructuredFake({"note": "key AKIAIOSFODNN7EXAMPLE", "ok": True})
        gateway = make_dlp_gateway(fake)
        async with create_connected_server_and_client_session(gateway.server) as client:
            result = await client.call_tool("api_fetch", {})
        assert result.isError is False
        assert result.structuredContent["note"] == "key [REDACTED-IN-TRANSIT:aws-access-key]"
        assert result.structuredContent["ok"] is True

    # R4: a numeric leaf can't carry a redaction marker — result is withheld
    async def test_unredactable_structured_content_blocked(self):
        fake = StructuredFake({"card": 4111111111111111})
        gateway = make_dlp_gateway(fake)
        async with create_connected_server_and_client_session(gateway.server) as client:
            result = await client.call_tool("api_fetch", {})
        assert result.isError is True
        message = result.content[0].text
        assert "withheld" in message
        assert "4111111111111111" not in message

    async def test_clean_structured_content_untouched(self):
        fake = StructuredFake({"items": [1, 2, 3], "status": "fine"})
        gateway = make_dlp_gateway(fake)
        async with create_connected_server_and_client_session(gateway.server) as client:
            result = await client.call_tool("api_fetch", {})
        assert result.isError is False
        assert result.structuredContent == {"items": [1, 2, 3], "status": "fine"}

    # Section-3 review C1: leaves must be scanned RAW. Scanning the serialized
    # JSON let escape sequences (\t -> backslash-t) defeat \s-based patterns,
    # delivering a tab-separated PAN raw while the text block was redacted.
    @pytest.mark.regression
    async def test_whitespace_separated_secret_in_leaf_still_redacted(self):
        pan_with_tabs = "card 4111\t1111\t1111\t1111 ok"
        fake = StructuredFake({"note": pan_with_tabs, "nested": [{"deep": pan_with_tabs}]})
        gateway = make_dlp_gateway(fake)
        async with create_connected_server_and_client_session(gateway.server) as client:
            result = await client.call_tool("api_fetch", {})
        assert result.isError is False
        assert result.structuredContent["note"] == "card [REDACTED-IN-TRANSIT:pan] ok"
        assert result.structuredContent["nested"][0]["deep"] == "card [REDACTED-IN-TRANSIT:pan] ok"

    # Section-3 review W2: dict KEYS are scannable surface too. A key that
    # needs redaction withholds the result (renaming would mutate API shape).
    @pytest.mark.regression
    async def test_secret_as_dict_key_withholds_result(self):
        fake = StructuredFake({"AKIAIOSFODNN7EXAMPLE": "balance"})
        gateway = make_dlp_gateway(fake)
        async with create_connected_server_and_client_session(gateway.server) as client:
            result = await client.call_tool("api_fetch", {})
        assert result.isError is True
        message = result.content[0].text
        assert "withheld" in message
        assert "AKIAIOSFODNN7EXAMPLE" not in message

    # Section-3 review W1: in-leaf redaction can't break JSON structure, so a
    # connection string is redacted (usable result), not false-blocked.
    @pytest.mark.regression
    async def test_connection_string_in_leaf_redacted_not_blocked(self):
        fake = StructuredFake({"db": "postgres://user:hunter22@db.example.com/prod"})
        gateway = make_dlp_gateway(fake)
        async with create_connected_server_and_client_session(gateway.server) as client:
            result = await client.call_tool("api_fetch", {})
        assert result.isError is False
        assert result.structuredContent["db"] == "[REDACTED-IN-TRANSIT:connection-string]"


class EmbeddedFake:
    """Upstream double returning an EmbeddedResource content block."""

    def __init__(self, resource):
        self.name = "docs"
        self.resource = resource

    async def start(self):
        pass

    async def list_tools(self):
        return [
            types.Tool(name="fetch", inputSchema={"type": "object", "additionalProperties": True})
        ]

    async def call_tool(self, tool, args):
        return types.CallToolResult(
            content=[types.EmbeddedResource(type="resource", resource=self.resource)],
            isError=False,
        )

    async def aclose(self):
        pass


class TestEmbeddedResources:
    # R12 scenario: secret in embedded text resource is redacted
    async def test_secret_in_embedded_text_redacted(self):
        fake = EmbeddedFake(
            types.TextResourceContents(
                uri="file:///tmp/creds.txt",
                mimeType="text/plain",
                text="key AKIAIOSFODNN7EXAMPLE end",
            )
        )
        gateway = make_dlp_gateway(fake)
        async with create_connected_server_and_client_session(gateway.server) as client:
            result = await client.call_tool("docs_fetch", {})
        assert result.isError is False
        [block] = result.content
        assert block.resource.text == "key [REDACTED-IN-TRANSIT:aws-access-key] end"
        assert str(block.resource.uri) == "file:///tmp/creds.txt"  # rest intact

    # R12 scenario: per-pattern block override withholds the result
    async def test_block_override_withholds_embedded_result(self):
        from tollbooth.dlp import DlpResultInterceptor

        pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
        fake = EmbeddedFake(
            types.TextResourceContents(uri="file:///tmp/id_rsa", text=pem)
        )
        pipeline = Pipeline(
            request_interceptors=[PolicyInterceptor(rules=[], default=Decision.ALLOW)],
            result_interceptors=[DlpResultInterceptor({"private-key-pem": "block"})],
        )
        gateway = Gateway(upstreams={fake.name: fake}, pipeline=pipeline)
        async with create_connected_server_and_client_session(gateway.server) as client:
            result = await client.call_tool("docs_fetch", {})
        assert result.isError is True
        message = result.content[0].text
        assert "private-key-pem" in message
        assert "BEGIN RSA" not in message  # never echo the detected content

    # R12 scenario: blob resource passes through (never scan base64 — Pattern 12)
    async def test_blob_resource_passes_through_unmodified(self):
        blob = types.BlobResourceContents(
            uri="file:///tmp/blob.bin", blob="QUtJQUlPU0ZPRE5ON0VYQU1QTEU="
        )
        fake = EmbeddedFake(blob)
        gateway = make_dlp_gateway(fake)
        async with create_connected_server_and_client_session(gateway.server) as client:
            result = await client.call_tool("docs_fetch", {})
        assert result.isError is False
        [block] = result.content
        assert block.resource.blob == "QUtJQUlPU0ZPRE5ON0VYQU1QTEU="


# Section-5 review hardening: mixed content lists — every surface scanned
async def test_mixed_text_and_embedded_blocks_both_scanned():
    class MixedFake:
        name = "docs"

        async def start(self):
            pass

        async def list_tools(self):
            return [
                types.Tool(
                    name="fetch",
                    inputSchema={"type": "object", "additionalProperties": True},
                )
            ]

        async def call_tool(self, tool, args):
            return types.CallToolResult(
                content=[
                    types.TextContent(type="text", text="a AKIAIOSFODNN7EXAMPLE"),
                    types.EmbeddedResource(
                        type="resource",
                        resource=types.TextResourceContents(
                            uri="file:///tmp/x", text="b AKIAIOSFODNN7EXAMPLE"
                        ),
                    ),
                ],
                isError=False,
            )

        async def aclose(self):
            pass

    gateway = make_dlp_gateway(MixedFake())
    async with create_connected_server_and_client_session(gateway.server) as client:
        result = await client.call_tool("docs_fetch", {})
    assert result.isError is False
    text_block, embedded = result.content
    assert text_block.text == "a [REDACTED-IN-TRANSIT:aws-access-key]"
    assert embedded.resource.text == "b [REDACTED-IN-TRANSIT:aws-access-key]"
