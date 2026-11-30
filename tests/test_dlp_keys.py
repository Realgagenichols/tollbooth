"""Review B2: quoted assignments, provider keys, bearer/JWT, invisible characters
(backported from gatehouse).

Every credential here is synthetic and assembled from parts, so no scanner
(ours included) sees a literal key in this source file.
"""

import json

import pytest

from tollbooth.dlp import Detection, scan

_BODY = "q7Rk2ZmP9xLw4TnB8vYc3HdJ6sFg1AeU5oXi0NbM"  # 40 mixed chars, not a real key
_B64 = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYq7Rk2ZmP9x"  # 40 chars, aws-secret charset
_JWT = ".".join(
    ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", _BODY[:32])
)
PASSWORD = "hunter2-Zq9!x"

PROVIDER_KEYS = {
    "anthropic-api-key": "sk-" + "ant-api03-" + _BODY + _BODY,
    "openai-api-key": "sk-" + _BODY + "T3BlbkFJ",
    "openai-api-key/proj": "sk-" + "proj-" + _BODY + "_-" + _BODY,
    "github-token/ghp": "gh" + "p_" + _BODY[:36],
    "github-token/gho": "gh" + "o_" + _BODY[:36],
    "github-token/ghs": "gh" + "s_" + _BODY[:36],
    "github-token/pat": "github_" + "pat_" + _BODY[:22] + "_" + _BODY + _BODY[:20],
    "slack-token/b": "xox" + "b-2401234567-2401234567890-" + _BODY[:24],
    "slack-token/p": "xox" + "p-2401234567-2401234567890-" + _BODY[:24],
    "stripe-key/sk": "sk_" + "live_" + _BODY[:24],
    "stripe-key/rk": "rk_" + "live_" + _BODY[:24],
    "google-api-key": "AI" + "za" + _BODY[:35],
    "jwt": _JWT,
}


def ids(detections: list[Detection]) -> list[str]:
    return [d.pattern_id for d in detections]


@pytest.mark.regression
class TestProviderKeys:
    @pytest.mark.parametrize("case", sorted(PROVIDER_KEYS))
    def test_key_detected_with_exact_span(self, case):
        value = PROVIDER_KEYS[case]
        text = f"export TOKEN_THING='{value}' # set"
        (d,) = scan(text)
        assert d.pattern_id == case.split("/")[0]
        assert text[d.start : d.end] == value

    @pytest.mark.parametrize("case", sorted(PROVIDER_KEYS))
    def test_key_detected_inside_json(self, case):
        value = PROVIDER_KEYS[case]
        text = json.dumps({"api_key": value, "n": 1})
        (d,) = scan(text)  # P1: the specific id wins over api-key-assignment
        assert d.pattern_id == case.split("/")[0]
        assert text[d.start : d.end] == value

    @pytest.mark.parametrize(
        "text",
        [
            "sk-" + "ant-api03-" + "x" * 80,
            "sk-" + "ant-<your-key>",
            "sk-" + "ant-api03-your-anthropic-api-key-goes-here-ok",
            "sk-" + "x" * 48,
            "sk-" + "proj-your-openai-project-api-key-here",
            "OPENAI_API_KEY=sk-...",
            "gh" + "p_" + "x" * 36,
            "xox" + "b-your-slack-bot-token-goes-here",
            "xox" + "b-xxxxxxxxxxxx-xxxxxxxxxxxx-xxxxxxxxxxxxxxxxxxxxxxxx",
            "sk_" + "live_" + "x" * 24,
            "sk_" + "live_REDACTEDREDACTEDREDACTED",
            "sk_" + "test_" + _BODY[:24],  # test-mode keys are not live secrets
            "AI" + "za" + "X" * 35,
            "eyJ...",
            "eyJxxxxxxxxxxxx.eyJxxxxxxxxxxxx.xxxxxxxxxxxxxxxx",
            "Authorization: Bearer <token>",
            "Authorization: Bearer ${API_TOKEN}",
            "Authorization: Bearer $API_TOKEN",
            "Authorization: Bearer YOUR_ACCESS_TOKEN_GOES_HERE",
            "Authorization: Bearer xxxxxxxxxxxxxxxxxxxxxxxxxxxx",
            "the task-force-reviewed-everything-carefully-twice memo",
        ],
    )
    def test_placeholders_not_flagged(self, text):
        assert scan(text) == []

    def test_bearer_token_detected_value_only(self):
        text = f"curl -H 'Authorization: Bearer {_BODY}' https://api.example.io"
        (d,) = scan(text)
        assert d.pattern_id == "bearer-token"
        assert text[d.start : d.end] == _BODY

    def test_bearer_jwt_reports_jwt(self):
        # P1: the JWT inside a bearer header is the more specific finding.
        assert ids(scan(f"Authorization: Bearer {_JWT}")) == ["jwt"]

    def test_anthropic_key_is_not_reported_as_openai(self):
        assert ids(scan(PROVIDER_KEYS["anthropic-api-key"])) == ["anthropic-api-key"]


@pytest.mark.regression
class TestQuotedAssignments:
    @pytest.mark.parametrize(
        ("pattern_id", "text", "value"),
        [
            ("password-assignment", f'{{"password": "{PASSWORD}"}}', PASSWORD),
            ("password-assignment", f"{{'password': '{PASSWORD}'}}", PASSWORD),
            ("password-assignment", f'"password":"{PASSWORD}"', PASSWORD),
            ("password-assignment", f'db:\n  "password": {PASSWORD}\n', PASSWORD),
            # JSON embedded in a shell string: the quotes arrive escaped.
            ("password-assignment", rf'echo "{{\"password\": \"{PASSWORD}\"}}"', PASSWORD),
            ("api-key-assignment", f'{{"api_key": "{_BODY}"}}', _BODY),
            ("api-key-assignment", f"{{'apiKey': '{_BODY}'}}", _BODY),
            ("aws-secret-key", f'{{"aws_secret_access_key": "{_B64}"}}', _B64),
            ("aws-secret-key", f'"AWS_SECRET_ACCESS_KEY":"{_B64}"', _B64),
        ],
    )
    def test_quoted_key_detected_value_only(self, pattern_id, text, value):
        (d,) = scan(text)
        assert d.pattern_id == pattern_id
        assert text[d.start : d.end] == value

    @pytest.mark.parametrize(
        "text",
        [
            '{"password": "changeme"}',
            '{"password": "<your-key>"}',
            '{"password": "${API_KEY}"}',
            '{"password": "xxxxxxxx"}',
            '{"password": "REDACTED"}',
            '{"password": "[REDACTED-IN-TRANSIT:password-assignment]"}',
            '{"api_key": "<your-key>"}',
            '{"api_key": "${API_KEY}"}',
            '{"api_key": "xxxxxxxxxxxxxxxxxxxxxxxx"}',
            '{"api_key": "your_api_key_goes_right_here"}',
            '{"api_key": "REDACTEDREDACTEDREDACTED"}',
            '{"aws_secret_access_key": "<your-key>"}',
            '{"aws_secret_access_key": "%s"}' % ("x" * 40),
            '{"password_hint": "your first pet"}',
        ],
    )
    def test_quoted_placeholder_not_flagged(self, text):
        assert scan(text) == []


@pytest.mark.regression
@pytest.mark.parametrize("invisible", ["\u200b", "\u200d", "\u2060", "\ufeff", "\u00ad",
                                       "\ufe0f", "\U000e0020", "\u2066", "\u202c", "\u034f",
                                       "\u3164"])
def test_an_invisible_character_inside_a_key_does_not_hide_it(invisible):
    """Review B2: one zero-width character split a key for every pattern."""
    key = PROVIDER_KEYS["github-token/ghp"]
    split = key[:10] + invisible + key[10:]
    text = f"token is {split} ok"
    [found] = scan(text)
    assert found.pattern_id == "github-token"
    assert text[found.start:found.end] == split  # the span covers the invisible char too
    assert scan(f"plain{invisible}text, nothing secret") == []


def test_the_invisible_set_covers_every_format_character():
    """The class is generated, not hand-picked: a Unicode update that adds a Cf character
    must show up here, not as a key that slips past."""
    import sys
    import unicodedata

    from tollbooth.dlp import _INVISIBLE

    missing = [hex(c) for c in range(sys.maxunicode + 1)
               if unicodedata.category(chr(c)) == "Cf" and not _INVISIBLE.match(chr(c))]
    assert missing == []
