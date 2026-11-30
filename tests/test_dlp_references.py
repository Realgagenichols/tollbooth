"""Review B4: enforce mode must not deny ordinary edits — a reference to a secret
is not the secret, and a phone number is not blocked or masked by default
(backported from gatehouse). Hook-level tests run through `run_hook`."""

import io
import json

import pytest

from tollbooth.dlp import Detection, scan
from tollbooth.hook import run_hook

PASSWORD = "hunter2-Zq9!x"
PHONE = "(415) 555-0134"


def ids(detections: list[Detection]) -> list[str]:
    return [d.pattern_id for d in detections]


@pytest.mark.regression
class TestSecretReferences:
    @pytest.mark.parametrize(
        "text",
        [
            'password = os.environ["DB_PASSWORD"]',
            "password = os.environ['DB_PASSWORD']",
            'password = os.environ.get("DB_PASSWORD", "")',
            'password = os.getenv("DB_PASSWORD")',
            'password=getenv("DB_PASSWORD")',
            "password: ${DB_PASSWORD}",
            'password="${DB_PASSWORD}"',
            "password=$DB_PASSWORD",
            "password=$(pass show db/prod)",
            "const password = process.env.DB_PASSWORD;",
            "password: process.env.DB_PASSWORD,",
            "password: import.meta.env.VITE_DB_PASSWORD",
            'password = System.getenv("DB_PASSWORD");',
            'password = ENV["DB_PASSWORD"]',
            'password = ENV.fetch("DB_PASSWORD")',
            "password: {{ .Values.db.password }}",
            "password: ${{ secrets.DB_PASSWORD }}",
            "connect(user=user, password=password)",
            "conn = connect(password=db_password, host=h)",
            "password=self.password,",
            "password = settings.DATABASE_PASSWORD",
            "password = getpass.getpass()",
            'password = config["db"]["password_value"]',
            'api_key = os.environ["OPENAI_API_KEY"]',
            "api_key=settings_openai_api_key_value",
            "api_key: process.env.OPENAI_API_KEY",
            'aws_secret_access_key = os.environ["AWS_SECRET_ACCESS_KEY"]',
        ],
    )
    def test_reference_not_flagged(self, text):
        assert scan(text) == []

    @pytest.mark.parametrize(
        "text",
        [
            f'password = "{PASSWORD}"',
            f"password={PASSWORD}",
            f'password = os.environ.get("DB_PASSWORD")\npassword = "{PASSWORD}"',
            # Quoted, so a literal — even though it LOOKS like a reference.
            'password = "process.env.hunter2"',
            'password = "db_password_value"',
            "password=password123",
        ],
    )
    def test_literal_still_flagged(self, text):
        assert ids(scan(text)) == ["password-assignment"]


@pytest.mark.regression
@pytest.mark.parametrize(
    "text",
    [
        "password=$(echo Sup3rS3cretPw)",
        'password="${DB_PASSWORD:-Sup3rS3cretPw}"',
        'password = os.environ.get("DB_PASSWORD", "Sup3rS3cretPw")',
    ],
)
def test_a_literal_hidden_in_a_reference_is_still_flagged(text):
    assert ids(scan(text)) == ["password-assignment"]


def write_config(tmp_path, mode="enforce", extra=""):
    path = tmp_path / "tollbooth.yaml"
    log = tmp_path / "audit" / "audit.jsonl"
    log.parent.mkdir(exist_ok=True)
    path.write_text(
        f"mode: {mode}\nservers: {{}}\naudit:\n  log: {log}\n{extra}", encoding="utf-8"
    )
    return path


def run(kind, config_path, payload):
    stdout = io.StringIO()
    assert run_hook(kind, str(config_path), io.StringIO(json.dumps(payload)), stdout) == 0
    text = stdout.getvalue()
    return json.loads(text) if text else None


def pre(tool, tool_input):
    return {"session_id": "sess-1", "tool_name": tool, "tool_input": tool_input}


def post(tool, tool_input, response):
    return {**pre(tool, tool_input), "tool_response": response}


def decision(out):
    return out["hookSpecificOutput"]["permissionDecision"] if out else None


@pytest.mark.regression
class TestEnforceModeFalseDenials:
    def test_edit_with_env_reference_allowed(self, tmp_path):
        edit = {
            "file_path": "/repo/db.py",
            "old_string": "password = None",
            "new_string": 'password = os.environ["DB_PASSWORD"]',
        }
        assert run("pre", write_config(tmp_path), pre("Edit", edit)) is None

    @pytest.mark.parametrize(
        ("tool", "tool_input"),
        [
            ("Write", {"file_path": "/repo/README.md", "content": f"Call us: {PHONE}\n"}),
            ("Edit", {"file_path": "/repo/README.md", "old_string": "x", "new_string": PHONE}),
            ("Bash", {"command": f"curl -d 'tel={PHONE}' https://x.example"}),
        ],
    )
    def test_phone_number_allowed_by_default(self, tmp_path, tool, tool_input):
        assert run("pre", write_config(tmp_path), pre(tool, tool_input)) is None

    def test_phone_number_in_a_result_is_left_visible(self, tmp_path):
        out = run("post", write_config(tmp_path),
                  post("WebSearch", {"query": "plumber"}, f"Acme Plumbing {PHONE}"))
        assert out is None or PHONE in json.dumps(out)

    def test_phone_blocking_and_masking_can_be_turned_back_on(self, tmp_path):
        config = write_config(tmp_path, extra=(
            "dlp:\n  overrides:\n    us-phone:\n      requests: block\n      results: redact\n"))
        assert decision(run("pre", config, pre("mcp__crm__write", {"content": PHONE}))) == "deny"
        out = run("post", config, post("WebSearch", {"query": "plumber"}, f"Acme {PHONE}"))
        assert PHONE not in json.dumps(out)

    def test_real_secret_in_same_write_still_denied(self, tmp_path):
        content = f"Call us: {PHONE}\npassword = \"{PASSWORD}\"\n"
        out = run("pre", write_config(tmp_path),
                  pre("Write", {"file_path": "/repo/README.md", "content": content}))
        assert decision(out) == "deny"
        reason = out["hookSpecificOutput"]["permissionDecisionReason"]
        assert "password-assignment" in reason and "us-phone" not in reason
        assert PASSWORD not in reason
