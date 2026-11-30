"""Review W4: with TOLLBOOTH_AUDIT_KEY set, the chain authenticates a line only
through the NEXT line's `prev`, so the newest event could be rewritten and the
log still verified. Each line now carries its own HMAC (backported from
gatehouse). Logs written before 0.4.1 keep verifying: unsigned lines are
accepted only as a leading run, never after a signed line."""

import hashlib
import hmac
import json
import re

import pytest

from tollbooth.audit import AuditError, AuditLogger, verify_chain
from tollbooth.main import cmd_audit_verify

KEY = b"k3y"


def write_log(path, n, key=None):
    with open(path, "a", encoding="utf-8") as handle:
        logger = AuditLogger(handle, key=key, path=path)
        for i in range(n):
            logger.decision(
                path="request", server="s", tool=f"t{i}", decision="allow", reason_id=None
            )
    return path.read_text(encoding="utf-8").splitlines()


def legacy_log(path, n, key):
    """A keyed log as 0.4.0 wrote it: HMAC chain links, no per-line signature."""
    prev, lines = "genesis", []
    for i in range(n):
        line = json.dumps({"event": "decision", "tool": f"t{i}", "v": 3, "seq": i,
                           "prev": prev, "session": "old"})
        lines.append(line)
        prev = hmac.new(key, line.encode(), hashlib.sha256).hexdigest()
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


@pytest.mark.regression
@pytest.mark.parametrize("strip_mac", [False, True])
def test_the_newest_event_cannot_be_rewritten_under_a_key(tmp_path, strip_mac):
    log = tmp_path / "audit.jsonl"
    lines = write_log(log, 3, key=KEY)
    assert verify_chain(log, key=KEY).events == 3
    last = lines[-1].replace('"tool": "t2"', '"tool": "forged"')
    assert last != lines[-1]
    if strip_mac:
        last = re.sub(r',"mac":"[0-9a-f]{64}"\}$', "}", last)
    log.write_text("\n".join([*lines[:-1], last]) + "\n", encoding="utf-8")
    with pytest.raises(AuditError, match="line 3"):
        verify_chain(log, key=KEY)


def test_a_wrong_key_or_uppercased_signature_does_not_verify(tmp_path):
    log = tmp_path / "audit.jsonl"
    lines = write_log(log, 2, key=KEY)
    with pytest.raises(AuditError):
        verify_chain(log, key=b"other")
    lines[-1] = re.sub(r'"mac":"([0-9a-f]{64})"', lambda m: f'"mac":"{m.group(1).upper()}"',
                       lines[-1])
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(AuditError):
        verify_chain(log, key=KEY)


def test_unkeyed_logs_carry_no_signature(tmp_path):
    log = tmp_path / "audit.jsonl"
    assert all('"mac"' not in line for line in write_log(log, 2))
    assert verify_chain(log).events == 2


def test_a_log_from_before_signing_still_verifies_and_says_so(tmp_path, monkeypatch, capsys):
    log = tmp_path / "audit.jsonl"
    legacy_log(log, 3, KEY)
    write_log(log, 2, key=KEY)  # upgraded: new events are signed and chain on
    head = verify_chain(log, key=KEY)
    assert (head.events, head.unsigned_legacy) == (5, 3)
    monkeypatch.setenv("TOLLBOOTH_AUDIT_KEY", KEY.decode())
    assert cmd_audit_verify(str(log)) == 0
    assert "predate per-line signatures" in capsys.readouterr().err


@pytest.mark.regression
def test_an_unsigned_line_after_a_signed_one_fails(tmp_path):
    log = tmp_path / "audit.jsonl"
    legacy_log(log, 1, KEY)
    lines = write_log(log, 2, key=KEY)
    last = re.sub(r',"mac":"[0-9a-f]{64}"\}$', "}", lines[-1])
    log.write_text("\n".join([*lines[:-1], last]) + "\n", encoding="utf-8")
    with pytest.raises(AuditError, match="line 3"):
        verify_chain(log, key=KEY)
