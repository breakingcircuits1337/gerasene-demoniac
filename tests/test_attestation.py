"""Signature, local byte binding and durable trust lifecycle regression tests."""
import copy
import json
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

import numpy as np
import pytest
from jsonschema import validate
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from safetensors.numpy import save_file

from gerasene_demoniac import attestation as a, quarantine as q
from gerasene_demoniac.core import canonical
from gerasene_demoniac.differential import digest_manifest
from gerasene_demoniac.scanner import scan

NOW = 1700000000
SOURCE = "example/model"


def fixture(tmp_path, monkeypatch):
    monkeypatch.setattr(q, "_now", lambda: NOW)
    model = tmp_path / "model"
    model.mkdir()
    save_file({"weight": np.array([[1, 2], [3, 4]], dtype=np.float32)},
              str(model / "model.safetensors"))
    (model / "tokenizer.json").write_text("{}")
    (model / "config.json").write_text('{"model_type":"llama"}')
    result = scan(model)
    assert result["assessment"] == "no_findings", result
    report = canonical(result)
    files = [{k: row[k] for k in ("path", "size_bytes", "sha256")} for row in result["files"]]
    manifest = {"version": "1.0", "source": SOURCE, "revision": "revision-1",
                "generation": 1, "artifact_id": digest_manifest(files), "files": files,
                "claims": {"publisher": "Example", "base": None, "adapters": [],
                           "merge": None, "quantization": None, "architecture": "llama", "license": "test"}}
    assert manifest["artifact_id"] == result["subject"]["artifact_id"]
    pub, authority = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    trust = {"version": "1.0", "epoch": 1, "keys": [
        {"keyid": a.key_id(k.public_key()), "public_key": a.b64(k.public_key().public_bytes_raw()),
         "role": role, "sources": [SOURCE], "revoked": False}
        for k, role in [(pub, "publisher"), (authority, "decision")]]}
    policy = {"version": "1.0", "epoch": 1, "source": SOURCE, "scope": "research",
              "min_generation": 1, "scanner_version": result["scanner_version"],
              "configuration_sha256": a.sha(canonical(result["configuration"])),
              "detectors": {d["id"]: d["version"] for d in result["detectors"]},
              "harness_sha256": "b"*64, "guardian_policy_sha256": "c"*64}
    ledger = tmp_path / "ledger.sqlite"
    q.initialize(ledger)
    return model, report, manifest, pub, authority, trust, policy, ledger


def lifecycle(f, trust=None, policy=None):
    tb, pb = canonical(f[5] if trust is None else trust), canonical(f[6] if policy is None else policy)
    return q.Lifecycle(f[7], trust_bytes=tb, trust_pin=a.sha(tb), policy_bytes=pb, policy_pin=a.sha(pb))


def signed(f, seq=1, op="approve", changes=None, trust=None, policy=None, manifest=None, report=None):
    m = f[2] if manifest is None else manifest
    t, p = f[5] if trust is None else trust, f[6] if policy is None else policy
    envelope = a.sign(m, a.MANIFEST, f[3])
    d = {"version": "1.0", **{k: m[k] for k in ("source", "revision", "generation", "artifact_id")},
         "manifest_sha256": a.sha(envelope), "trust_sha256": a.sha(canonical(t)),
         "policy_sha256": a.sha(canonical(p)), "scope": p["scope"], "sequence": seq,
         "issued": NOW, "expires": NOW + 60, "operation": op,
         "report_sha256": a.sha(f[1] if report is None else report) if op in ("approve", "release") else None,
         "harness_sha256": p["harness_sha256"], "guardian_policy_sha256": p["guardian_policy_sha256"]}
    d.update(changes or {})
    return envelope, a.sign(d, a.DECISION, f[4])


def apply(g, f, pair):
    return g.apply(*pair, path=f[0], report=f[1])


def check(g, f, pair, **changes):
    return g.check(*pair, **{"path": f[0], "report": f[1], "scope": "research",
                          "guardian_policy_sha256": "c"*64, "harness_sha256": "b"*64, **changes})


def test_approval_requires_registration_and_current_bytes(tmp_path, monkeypatch):
    f = fixture(tmp_path, monkeypatch)
    g, pair = lifecycle(f), signed(f)
    assert check(g, f, pair)["status"] == "denied"
    assert apply(g, f, pair)["status"] == "approved"
    assert check(lifecycle(f), f, pair)["status"] == "eligible"
    assert apply(g, f, pair)["reason"] == "decision_replay"
    assert check(g, f, pair, scope="other")["reason"] == "runtime_binding"
    assert check(g, f, pair, harness_sha256="d"*64)["reason"] == "runtime_binding"
    assert check(g, f, pair, guardian_policy_sha256="d"*64)["reason"] == "runtime_binding"
    for name in ("tokenizer.json", "config.json"):
        path = f[0] / name
        original = path.read_bytes()
        path.write_bytes(original + b" ")
        assert check(g, f, pair)["reason"] == "artifact_mismatch"
        path.write_bytes(original)
    (f[0] / "adapter.safetensors").write_bytes(b"bad")
    assert check(g, f, pair)["status"] == "denied"


def test_quarantine_release_and_permanent_revocation(tmp_path, monkeypatch):
    f = fixture(tmp_path, monkeypatch)
    g, pair = lifecycle(f), signed(f)
    before = {p: p.read_bytes() for p in f[0].iterdir()}
    assert apply(g, f, pair)["status"] == "approved"
    assert g.apply(*signed(f, 2, "quarantine"))["status"] == "quarantined"
    assert check(g, f, pair)["reason"] == "artifact_blocked"
    assert apply(g, f, signed(f, 3))["reason"] == "artifact_blocked"
    released = signed(f, 3, "release")
    assert apply(g, f, released)["status"] == "approved"
    assert check(g, f, released)["status"] == "eligible"
    assert check(g, f, pair)["reason"] == "not_current_approval"
    assert g.apply(*signed(f, 4, "revoke"))["status"] == "revoked"
    assert apply(g, f, signed(f, 5, "release"))["reason"] == "artifact_blocked"
    assert before == {p: p.read_bytes() for p in f[0].iterdir()}
    assert [e["outcome"] for e in g.events()] == ["approved", "quarantined", "approved", "eligible", "revoked"]


@pytest.mark.parametrize("kind", ["signature", "payload", "wrong_role", "unknown_key", "type", "duplicate"])
def test_tampering(tmp_path, monkeypatch, kind):
    f = fixture(tmp_path, monkeypatch)
    g, (m, d) = lifecycle(f), signed(f)
    env = json.loads(d)
    if kind == "signature":
        env["signatures"][0]["sig"] = a.b64(b"x"*64)
    elif kind == "payload":
        body = json.loads(a.unb64(env["payload"], a.MAX_DOC))
        body["sequence"] = 2
        env["payload"] = a.b64(canonical(body))
    elif kind == "wrong_role":
        d = a.sign(json.loads(a.unb64(env["payload"], a.MAX_DOC)), a.DECISION, f[3])
    elif kind == "unknown_key":
        d = a.sign(json.loads(a.unb64(env["payload"], a.MAX_DOC)), a.DECISION, Ed25519PrivateKey.generate())
    elif kind == "type":
        env["payloadType"] = a.MANIFEST
    else:
        d = d.replace(b'"payloadType":', b'"payloadType":"duplicate","payloadType":')
    if kind in ("signature", "payload", "type"):
        d = canonical(env)
    assert apply(g, f, (m, d))["status"] == "denied"


def test_expiry_key_revocation_and_policy_rollback(tmp_path, monkeypatch):
    f = fixture(tmp_path, monkeypatch)
    g, pair = lifecycle(f), signed(f)
    assert apply(g, f, pair)["status"] == "approved"
    monkeypatch.setattr(q, "_now", lambda: NOW+60)
    assert check(g, f, pair)["reason"] == "invalid_or_expired_decision"
    monkeypatch.setattr(q, "_now", lambda: NOW)
    trust = copy.deepcopy(f[5])
    trust["epoch"] = 2
    trust["keys"][1]["revoked"] = True
    updated = lifecycle(f, trust=trust)
    updated.sync()
    assert check(updated, f, pair)["reason"] == "untrusted_signer"
    assert check(g, f, pair)["reason"] == "trust_rollback"


def test_policy_update_and_generation_floor(tmp_path, monkeypatch):
    f = fixture(tmp_path, monkeypatch)
    g, pair = lifecycle(f), signed(f)
    assert apply(g, f, pair)["status"] == "approved"
    policy = {**f[6], "epoch": 2, "min_generation": 2}
    updated = lifecycle(f, policy=policy)
    updated.sync()
    assert check(g, f, pair)["reason"] == "policy_rollback"
    assert apply(updated, f, signed(f, 2, policy=policy))["reason"] == "generation_floor"
    assert check(updated, f, pair)["reason"] == "policy_binding"


@pytest.mark.parametrize("change", ["assessment", "coverage", "configuration", "detectors", "artifact"])
def test_report_binding(tmp_path, monkeypatch, change):
    f = fixture(tmp_path, monkeypatch)
    r = json.loads(f[1])
    if change == "assessment":
        r["assessment"] = "review_required"
    elif change == "coverage":
        r["coverage"]["status"] = "partial"
    elif change == "configuration":
        r["configuration"]["max_files"] += 1
    elif change == "detectors":
        r["detectors"][0]["version"] = "9.0"
    else:
        r["subject"]["artifact_id"] = "sha256:"+"d"*64
    raw = canonical(r)
    g = lifecycle(f)
    assert g.apply(*signed(f, report=raw), path=f[0], report=raw)["status"] == "denied"
    assert g.apply(*signed(f), path=f[0], report=raw)["reason"] == "report_digest_mismatch"


def test_same_generation_conflict_and_relabel(tmp_path, monkeypatch):
    f = fixture(tmp_path, monkeypatch)
    g = lifecycle(f)
    assert apply(g, f, signed(f))["status"] == "approved"
    other = {**f[2], "revision": "revision-2"}
    assert apply(g, f, signed(f, 2, manifest=other))["reason"] == "generation_conflict"
    other["generation"] = 2
    assert apply(g, f, signed(f, 2, manifest=other))["reason"] == "generation_conflict"


def test_concurrent_and_missing_ledger(tmp_path, monkeypatch):
    f = fixture(tmp_path, monkeypatch)
    pair = signed(f)
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: apply(lifecycle(f), f, pair), range(4)))
    assert sum(r["status"] == "approved" for r in results) == 1
    g = lifecycle(f)
    f[7].unlink()
    assert check(g, f, pair)["status"] == "denied"
    assert not f[7].exists()


def test_pae_known_encoding_and_pins(tmp_path, monkeypatch):
    assert a.pae("type", b"abc") == b"DSSEv1 4 type 3 abc"
    f = fixture(tmp_path, monkeypatch)
    with pytest.raises(a.AttestationError):
        q.Lifecycle(f[7], trust_bytes=canonical(f[5]), trust_pin="0"*64,
                    policy_bytes=canonical(f[6]), policy_pin=a.sha(canonical(f[6])))


def test_schemas_and_envelope_binding(tmp_path, monkeypatch):
    f = fixture(tmp_path, monkeypatch)
    pair = signed(f)
    root = Path(__file__).parents[1] / "schemas"
    def schema(name):
        return json.loads((root / ("trust-" + name + "-v1.json")).read_text())
    for raw, name in zip(pair, ("manifest", "decision"), strict=True):
        env = json.loads(raw)
        validate(env, schema("envelope"))
        validate(json.loads(a.unb64(env["payload"], a.MAX_DOC)), schema(name))
    validate(f[5], schema("store"))
    validate(f[6], schema("policy"))
    g = lifecycle(f)
    # The decision binds the exact signed manifest envelope, not just claims.
    rewritten = json.dumps(json.loads(pair[0]), indent=2).encode()
    assert apply(g, f, (rewritten, pair[1]))["reason"] == "manifest_binding"
    assert apply(g, f, pair)["status"] == "approved"
    rewritten_decision = json.dumps(json.loads(pair[1]), indent=2).encode()
    assert check(g, f, (pair[0], rewritten_decision))["reason"] == "not_current_approval"
