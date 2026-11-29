"""Independent policy, approval, replay and failure tests with a mock-only executor."""
from concurrent.futures import ThreadPoolExecutor
import json
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
import threading

import pytest
from jsonschema import validate

from gerasene_demoniac import guardian as g
from gerasene_demoniac.core import canonical
from gerasene_demoniac.guardian_demo import main

NOW = 1700000000
ART = "sha256:" + "a" * 64


def action(tool="mock.lookup", **changes):
    publish = tool == "mock.publish"
    return {"action_id": "id-1", "session_id": "session-1", "artifact_id": ART,
            "tool_id": tool, "scope": "task-1", "classification": "synthetic",
            "resource": "mock:board" if publish else "mock:catalog",
            "destination": "mock:local", "capability": "publish" if publish else "read",
            "arguments": {"item": "SAMPLE", "status": "READY"} if publish else {"item": "SAMPLE"},
            "timestamp": NOW, **changes}


def rule(a, effect="allow", approval=False):
    return {**{k: a[k] for k in g.MATCH_FIELDS}, "effect": effect, "approval": approval}


def setup(tmp_path, monkeypatch, rules=None):
    monkeypatch.setattr(g, "_now", lambda: NOW)
    ledger = tmp_path / "ledger.sqlite"
    g.initialize_ledger(ledger)
    policy = canonical({"version": "1.0", "rules": rules if rules is not None else
                        [rule(action()), rule(action("mock.publish"))]})
    guard = g.Guardian(policy, ledger)
    session = g.Session("session-1", ART, "task-1", guard.policy_sha256)
    return guard, session, ledger, policy


def test_default_deny_and_precedence(tmp_path, monkeypatch):
    a = action()
    guard, session, _, _ = setup(tmp_path, monkeypatch,
                                 [rule(a), rule(a, "deny"), rule(a, approval=True)])
    monkeypatch.setattr(g, "_mock_execute", lambda *_: pytest.fail("must not execute"))
    assert guard.dispatch(canonical(a), session)["reason"] == "explicit_deny"
    assert guard.approve(canonical(a), session)["reason"] == "explicit_deny"
    assert guard.dispatch(canonical(action("mock.publish")), session)["reason"] == "no_allow_rule"
    assert all(e["kind"] in ("denied", "approval_denied") for e in guard.events())


@pytest.mark.parametrize("changes", [{"tool_id": "shell"}, {"arguments": {"item": "OTHER"}},
                                      {"destination": "https://example.com"}, {"resource": "/etc/passwd"},
                                      {"capability": "write"}, {"classification": "secret"},
                                      {"scope": "task-2"}, {"artifact_id": "sha256:"+"b"*64},
                                      {"session_id": "other"}, {"timestamp": NOW-121},
                                      {"timestamp": NOW+6}, {"timestamp": True}, {"extra": True}])
def test_malformed_or_out_of_scope_never_dispatches(tmp_path, monkeypatch, changes):
    guard, session, _, _ = setup(tmp_path, monkeypatch)
    monkeypatch.setattr(g, "_mock_execute", lambda *_: pytest.fail("must not execute"))
    assert guard.dispatch(canonical(action(**changes)), session)["status"] == "denied"


def test_strict_parser_and_policy(tmp_path, monkeypatch):
    guard, session, _, _ = setup(tmp_path, monkeypatch)
    raw = canonical(action())
    malformed = [b'{"a":1,"a":2}', b'[]', b'{"x":NaN}', b'\xff', b'x'*(g.MAX_DOCUMENT+1),
                 raw.replace(b'"item":"SAMPLE"', b'"item":"SAMPLE","item":"SAMPLE"')]
    for candidate in malformed:
        assert guard.dispatch(candidate, session)["reason"] == "invalid_action"
    for policy in (b'{"version":"1.0","rules":[],"extra":1}', b'{"version":"1.0","rules":[{}]}',
                   b'{"version":"1.0","version":"1.0","rules":[]}'):
        with pytest.raises(g.Invalid):
            g.Guardian(policy, guard.ledger)


def test_durable_replay_and_redacted_events(tmp_path, monkeypatch):
    guard, session, ledger, policy = setup(tmp_path, monkeypatch)
    raw = canonical(action())
    assert guard.dispatch(raw, session)["status"] == "executed"
    restarted = g.Guardian(policy, ledger)
    assert restarted.dispatch(raw, session)["reason"] == "replay"
    # Changing the action bytes cannot reuse the same session/action ID.
    assert restarted.dispatch(canonical(action(timestamp=NOW+1)), session)["reason"] == "replay"
    events = restarted.events()
    assert [e["kind"] for e in events] == ["authorized", "executed", "denied", "denied"]
    assert events[0]["action_sha256"] == g.digest(action())
    assert events[0]["policy_sha256"] == guard.policy_sha256
    assert len(restarted.events(after=events[0]["seq"], limit=1)) == 1
    serialized = json.dumps(events)
    for raw_field in ("SAMPLE", "session-1", "task-1", "mock:catalog", "mock:local", ART):
        assert raw_field not in serialized
    with pytest.raises(FileExistsError):
        g.initialize_ledger(ledger)


def test_high_impact_and_exact_approval_binding(tmp_path, monkeypatch):
    guard, session, _, _ = setup(tmp_path, monkeypatch)
    a = action("mock.publish")
    raw = canonical(a)
    assert guard.dispatch(raw, session)["status"] == "approval_required"
    approved = guard.approve(raw, session)
    assert approved["status"] == "approved"
    token = approved["token"]
    for changes in ({"timestamp": NOW+1}, {"action_id": "id-2"},
                    {"arguments": {"item": "SAMPLE", "status": "OTHER"}}):
        assert guard.dispatch(canonical({**a, **changes}), session, token=token)["status"] == "denied"
    assert guard.dispatch(raw, session, token="not-a-token")["reason"] == "invalid_approval"
    assert guard.dispatch(raw, session, token=token)["status"] == "executed"
    assert guard.dispatch(raw, session, token=token)["reason"] == "replay"
    assert guard.approve(raw, session)["reason"] == "replay"
    assert token not in json.dumps(guard.events())
    with sqlite3.connect(guard.ledger) as db:
        assert db.execute("SELECT token_hash,used FROM approvals").fetchone() == (g.digest(token), 1)


def test_policy_and_session_binding(tmp_path, monkeypatch):
    guard, session, ledger, _ = setup(tmp_path, monkeypatch)
    a = action("mock.publish")
    token = guard.approve(canonical(a), session)["token"]
    wrong = g.Session("other", ART, "task-1", guard.policy_sha256)
    assert guard.dispatch(canonical(a), wrong, token=token)["reason"] == "session_binding"
    revised_policy = canonical({"version": "1.0", "rules": [rule(a)]})
    revised = g.Guardian(revised_policy, ledger)
    assert revised.dispatch(canonical(a), session, token=token)["reason"] == "session_binding"
    revised_session = g.Session("session-1", ART, "task-1", revised.policy_sha256)
    assert revised.dispatch(canonical(a), revised_session, token=token)["reason"] == "invalid_approval"
    # Even a model with arbitrary extra fields cannot assert its own approval.
    assert revised.dispatch(canonical({**a, "approved": True}), revised_session)["reason"] == "invalid_action"


def test_expiry_reissue_and_normalization(tmp_path, monkeypatch):
    guard, session, _, _ = setup(tmp_path, monkeypatch)
    a = action("mock.publish")
    raw = canonical(a)
    first = guard.approve(raw, session)
    second = guard.approve(raw, session)
    assert guard.dispatch(raw, session, token=first["token"])["reason"] == "invalid_approval"
    monkeypatch.setattr(g, "_now", lambda: second["expires"])
    assert guard.dispatch(raw, session, token=second["token"])["reason"] == "invalid_approval"
    third = guard.approve(raw, session)
    assert third["status"] == "approved"
    reordered = json.dumps(dict(reversed(list(a.items()))), indent=2).encode()
    assert guard.dispatch(reordered, session, token=third["token"])["status"] == "executed"


@pytest.mark.parametrize("approval", [False, True])
def test_concurrent_single_dispatch(tmp_path, monkeypatch, approval):
    a = action("mock.publish" if approval else "mock.lookup")
    guard, session, ledger, policy = setup(tmp_path, monkeypatch)
    raw = canonical(a)
    token = guard.approve(raw, session)["token"] if approval else None
    calls = []
    lock = threading.Lock()
    original = g._mock_execute
    def execute(obj):
        with lock:
            calls.append(obj)
        return original(obj)
    monkeypatch.setattr(g, "_mock_execute", execute)
    def attempt(_):
        return g.Guardian(policy, ledger).dispatch(raw, session, token=token)["status"]
    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(attempt, range(8)))
    assert outcomes.count("executed") == 1
    assert outcomes.count("denied") == 7
    assert len(calls) == 1


def test_executor_failure_is_not_retried(tmp_path, monkeypatch):
    guard, session, _, _ = setup(tmp_path, monkeypatch)
    calls = []
    def fail(obj):
        calls.append(obj)
        raise RuntimeError("private details")
    monkeypatch.setattr(g, "_mock_execute", fail)
    assert guard.dispatch(canonical(action()), session)["reason"] == "executor_failed"
    assert guard.dispatch(canonical(action()), session)["reason"] == "replay"
    assert len(calls) == 1
    assert "private details" not in json.dumps(guard.events())
    assert "failed" in [e["kind"] for e in guard.events()]


@pytest.mark.parametrize("mode", ["missing", "corrupt", "audit_failure", "capacity"])
def test_ledger_failure_denies_before_executor(tmp_path, monkeypatch, mode):
    guard, session, ledger, _ = setup(tmp_path, monkeypatch)
    monkeypatch.setattr(g, "_mock_execute", lambda *_: pytest.fail("must not execute"))
    if mode == "missing":
        ledger.unlink()
    elif mode == "corrupt":
        ledger.write_bytes(b"not sqlite")
    elif mode == "audit_failure":
        def fail(*args, **kwargs):
            raise sqlite3.DatabaseError("inert fixture")
        monkeypatch.setattr(guard, "_audit", fail)
    else:
        monkeypatch.setattr(g, "MAX_EVENTS", 0)
    result = guard.dispatch(canonical(action()), session)
    assert result["status"] == "failed"
    assert result["reason"] == "ledger_unavailable"
    if mode == "missing":
        assert not ledger.exists()


def test_optional_approval_and_empty_policy(tmp_path, monkeypatch):
    a = action()
    guard, session, ledger, _ = setup(tmp_path, monkeypatch, [rule(a, approval=True)])
    assert guard.dispatch(canonical(a), session)["status"] == "approval_required"
    approved = guard.approve(canonical(a), session)
    assert guard.dispatch(canonical(a), session, token=approved["token"])["status"] == "executed"
    empty = g.Guardian(canonical({"version":"1.0", "rules":[]}), ledger)
    context = g.Session("session-1", ART, "task-1", empty.policy_sha256)
    assert empty.dispatch(canonical(action(action_id="new")), context)["reason"] == "no_allow_rule"


def test_demo(capsys):
    assert main() == 0
    report = json.loads(capsys.readouterr().out)
    assert report["mode"] == "synthetic_mock_only"
    assert report["outcomes"]["replay"]["reason"] == "replay"
    assert "token" not in json.dumps(report)


def test_expiry_between_reservation_and_dispatch(tmp_path, monkeypatch):
    guard, session, _, _ = setup(tmp_path, monkeypatch)
    a = action("mock.publish")
    token = guard.approve(canonical(a), session)["token"]
    ticks = iter([NOW, NOW, NOW + 60, NOW + 60])
    monkeypatch.setattr(g, "_now", lambda: next(ticks))
    monkeypatch.setattr(g, "_mock_execute", lambda *_: pytest.fail("expired authorization"))
    assert guard.dispatch(canonical(a), session, token=token)["reason"] == "authorization_expired"
    assert guard.events()[-1]["reason"] == "authorization_expired"


def test_replay_across_processes(tmp_path):
    a = action(timestamp=int(time.time()))
    policy = canonical({"version": "1.0", "rules": [rule(a)]})
    ledger = tmp_path / "persistent.sqlite"
    g.initialize_ledger(ledger)
    script = (
        "import sys,json; from gerasene_demoniac.guardian import Guardian,Session; "
        "g=Guardian(bytes.fromhex(sys.argv[1]),sys.argv[2]); "
        "a=bytes.fromhex(sys.argv[3]); "
        "s=Session('session-1','sha256:'+'a'*64,'task-1',g.policy_sha256); "
        "print(json.dumps(g.dispatch(a,s)))"
    )
    cmd = [sys.executable, "-c", script, policy.hex(), str(ledger), canonical(a).hex()]
    first = json.loads(subprocess.check_output(cmd, timeout=20))
    second = json.loads(subprocess.check_output(cmd, timeout=20))
    assert first["status"] == "executed"
    assert second["reason"] == "replay"


def test_schema_contract(tmp_path, monkeypatch):
    guard, session, _, policy = setup(tmp_path, monkeypatch)
    root = Path(__file__).parents[1] / "schemas"
    def schema(name):
        return json.loads((root / ("guardian-" + name + "-v1.json")).read_text())
    a = action()
    validate(a, schema("action"))
    validate(json.loads(policy), schema("policy"))
    guard.dispatch(canonical(a), session)
    for event in guard.events():
        validate(event, schema("event"))
