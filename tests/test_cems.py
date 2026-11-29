"""Graph evidence projection, source claims, idempotent receiver and boundaries."""
import copy
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path

import numpy as np
import pytest
from safetensors.numpy import save_file
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jsonschema import validate

from gerasene_demoniac import artex, attestation, cems
from gerasene_demoniac.core import canonical
from gerasene_demoniac.differential import digest_manifest
from gerasene_demoniac.scanner import scan
from test_artex import report, guard_event, trust_event, STREAM, WHEN

SCOPE = "d"*64
SCHEMAS = Path(__file__).parents[1] / "schemas"


def records():
    return artex.export_events(canonical(report()), "report", STREAM, observed_at=WHEN)


def packet(rows=None, scope=SCOPE):
    return cems.graph(scope, "soc", records() if rows is None else rows)


def graph_store(tmp_path, scope=SCOPE):
    path = tmp_path / "graph.sqlite"
    cems.initialize(path)
    return cems.LocalGraph(path, scope)


def test_scan_graph_and_schema():
    rows = records()
    p = packet(rows)
    assert p == packet(list(reversed(rows)))
    assert p == cems.verify_packet(canonical(p), SCOPE)
    labels = {n["label"] for n in p["nodes"]}
    assert labels == {"ScanRun", "Finding", "ArtifactDigest", "Evidence", "EventObservation"}
    types = {e["type"] for e in p["edges"]}
    assert {"SCANNED", "PRODUCED", "SUPPORTED_BY"} <= types
    assert {e["basis"] for e in p["edges"]} == {"structural", "reported_observation"}
    assert all(e["confidence"] == "not_calibrated" for e in p["edges"])
    assert not any(s in json.dumps(p) for s in ("secret prompt", "private_tensor", "/secret/path"))
    validate(p, json.loads((SCHEMAS / "cems-graph-v1.json").read_text()))


def test_guardian_and_trust_do_not_invent_relationships():
    g = artex.export_events(canonical([guard_event()]), "guardian", STREAM)
    t = artex.export_events(canonical([trust_event()]), "trust", STREAM)
    p = packet(g+t)
    labels = {n["label"] for n in p["nodes"]}
    assert {"PolicyDecision", "AgentAction", "Session", "TrustObservation", "ArtifactDigest",
            "SignedDecisionDigest", "PolicyDigest"} <= labels
    assert not {"Deployment", "Incident", "Attacker"} & labels
    assert {"EVALUATED", "OBSERVED_IN", "REFERENCES_POLICY", "CONCERNS_ARTIFACT"} <= {
        e["type"] for e in p["edges"]}
    action = next(n for n in p["nodes"] if n["label"] == "AgentAction")
    assert action["properties"]["mode"] == "mock"
    row = {**guard_event(), "action_sha256": None, "session_sha256": None}
    p = packet(artex.export_events(canonical([row]), "guardian", STREAM))
    assert not {"AgentAction", "Session", "ArtifactDigest"} & {n["label"] for n in p["nodes"]}


def test_signed_lineage_redacted(tmp_path):
    key = Ed25519PrivateKey.generate()
    source = "private/model"
    files = [{"path": "secret/weights.safetensors", "size_bytes": 8, "sha256": "1"*64}]
    m = {"version": "1.0", "source": source, "revision": "private-revision", "generation": 2,
         "artifact_id": digest_manifest(files), "files": files,
         "claims": {"publisher": "private-person", "architecture": "llama", "license": "private-license",
                    "merge": None, "quantization": None,
                    "base": {"source": "private/base", "revision": "r1", "artifact_id": "sha256:"+"2"*64},
                    "adapters": [{"source": "private/adapter", "revision": "a1", "artifact_id": "sha256:"+"3"*64}]}}
    signer = attestation.key_id(key.public_key())
    trust = canonical({"version": "1.0", "epoch": 1, "keys": [{
        "keyid": signer, "public_key": attestation.b64(key.public_key().public_bytes_raw()),
        "role": "publisher", "sources": [source], "revoked": False}]})
    pin = attestation.sha(trust)
    envelope = attestation.sign(m, attestation.MANIFEST, key)
    row = cems.signed_lineage(envelope, trust, pin, WHEN)
    p = cems.graph(SCOPE, "lineage", [row])
    assert p == cems.verify_packet(canonical(p), SCOPE)
    assert {"HAS_ARTIFACT", "DERIVED_FROM", "USES_ADAPTER"} <= {e["type"] for e in p["edges"]}
    assert all(e["basis"] == "publisher_claim" for e in p["edges"]
               if e["type"] in ("HAS_ARTIFACT", "DERIVED_FROM", "USES_ADAPTER"))
    assert "private" not in json.dumps(p)
    assert "secret/weights" not in json.dumps(p)
    assert row["manifest_sha256"] == attestation.sha(envelope)
    assert row["signer_keyid"] == signer
    validate(p, json.loads((SCHEMAS / "cems-graph-v1.json").read_text()))
    with pytest.raises(cems.GraphError):
        cems.signed_lineage(envelope, trust, "0"*64, WHEN)
    env = json.loads(envelope)
    env["signatures"][0]["sig"] = attestation.b64(b"x"*64)
    with pytest.raises(cems.GraphError):
        cems.signed_lineage(canonical(env), trust, pin, WHEN)
    store = graph_store(tmp_path)
    assert store.ingest(canonical(p))["status"] == "ingested"


@pytest.mark.parametrize("change", ["edge", "node", "packet", "scope", "raw", "rule", "time", "severity"])
def test_tampering_and_validation(change):
    p = packet()
    if change == "edge":
        p["edges"][0]["type"] = "ATTACKED"
    elif change == "node":
        p["nodes"][0]["properties"]["raw"] = "private"
    elif change == "packet":
        p["packet_id"] = "gp:"+"0"*64
    elif change == "scope":
        p["scope_id"] = "e"*64
    elif change == "raw":
        p["records"][0]["summary"] = "secret"
    elif change == "rule":
        next(r for r in p["records"] if r["category"] == "finding")["rule_id"] = "unknown"
    elif change == "time":
        p["records"][0]["timestamp"] = "2025-99-99T00:00:00Z"
    else:
        p["records"][0]["severity"] = True
    with pytest.raises(cems.GraphError):
        cems.verify_packet(canonical(p), SCOPE)


def test_idempotent_overlap_and_concurrency(tmp_path):
    store = graph_store(tmp_path)
    p = packet()
    raw = canonical(p)
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: cems.LocalGraph(store.path, SCOPE).ingest(raw), range(4)))
    assert sum(x["status"] == "ingested" for x in results) == 1
    assert sum(x["status"] == "duplicate" for x in results) == 3
    # Different packet, overlapping nodes and edges, no duplicate graph facts.
    subset = packet([records()[0]])
    result = store.ingest(canonical(subset))
    assert result["status"] == "ingested" and result["nodes_added"] == result["edges_added"] == 0
    assert store.page("nodes", limit=1000) == p["nodes"]
    assert store.page("edges", limit=1000) == p["edges"]
    first = store.page("nodes", limit=1)
    assert store.page("nodes", after=first[0]["id"], limit=1000) == p["nodes"][1:]


def test_conflict_rollback_scope_and_capacity(tmp_path, monkeypatch):
    store = graph_store(tmp_path)
    p = packet()
    store.ingest(canonical(p))
    changed = [copy.deepcopy(records()[0])]
    changed[0]["timestamp"] = "2024-01-01T00:00:00Z"
    with pytest.raises(cems.GraphError):
        store.ingest(canonical(packet(changed)))
    assert store.page("nodes", limit=1000) == p["nodes"]
    other = "e"*64
    p2 = packet(scope=other)
    with pytest.raises(cems.GraphError):
        store.ingest(canonical(p2))
    isolated = cems.LocalGraph(store.path, other)
    assert isolated.page("nodes") == []
    assert isolated.ingest(canonical(p2))["status"] == "ingested"
    assert {n["id"] for n in p["nodes"]}.isdisjoint(n["id"] for n in p2["nodes"])
    assert store.page("nodes", limit=1000) == p["nodes"]
    monkeypatch.setattr(cems, "MAX_RECORDS", 1)
    with pytest.raises(cems.GraphError):
        store.ingest(canonical(packet(artex.export_events(canonical([guard_event()]), "guardian", STREAM))))
    assert store.page("nodes", limit=1000) == p["nodes"]


def test_cli_local_and_failure(tmp_path, capsys):
    raw = tmp_path / "soc.json"
    raw.write_bytes(canonical({"version": artex.VERSION, "events": records()}))
    p = tmp_path / "graph.json"
    ledger = tmp_path / "graph.sqlite"
    args = ["export", str(raw), "--scope-id", SCOPE, "--output", str(p)]
    assert cems.main(args) == 0
    before = p.read_bytes()
    assert cems.main(args) == 4 and p.read_bytes() == before
    assert cems.main(["init", str(ledger)]) == 0
    ingest = ["ingest", str(p), "--scope-id", SCOPE, "--ledger", str(ledger)]
    assert cems.main(ingest) == 0
    assert cems.main(ingest) == 0
    assert "duplicate" in capsys.readouterr().out
    ledger.unlink()
    assert cems.main(ingest) == 4
    assert not ledger.exists()
    link = tmp_path / "link"
    link.symlink_to(raw)
    assert cems.main(["export", str(link), "--scope-id", SCOPE,
                      "--output", str(tmp_path / "bad.json")]) == 4
    assert not (tmp_path / "bad.json").exists()


def test_duplicate_and_malformed_source():
    rows = records()
    for raw in (b'{"x":1,"x":2}', b'{"x":NaN}', b'[]',
                canonical({"version": artex.VERSION, "events": [rows[0], rows[0]]})):
        with pytest.raises(cems.GraphError):
            cems.soc_records(raw)


def test_actual_scanner_to_graph_and_guardian_ledger(tmp_path, monkeypatch):
    from test_guardian import setup, action
    model = tmp_path / "model"
    model.mkdir()
    save_file({"weight": np.ones((2, 2), dtype=np.float32)}, str(model / "model.safetensors"))
    raw = canonical(scan(model))
    rows = artex.export_events(raw, "report", STREAM, observed_at=WHEN)
    p = packet(rows)
    assert any(n["label"] == "ArtifactDigest" for n in p["nodes"])
    assert not any(n["label"] == "Finding" for n in p["nodes"])
    store = graph_store(tmp_path)
    assert store.ingest(canonical(p))["status"] == "ingested"
    (model / "opaque.pt").write_bytes(b"inert fixture")
    rows = artex.export_events(canonical(scan(model)), "report", STREAM, observed_at=WHEN)
    p2 = packet(rows)
    assert any(n["label"] == "Finding" for n in p2["nodes"])
    assert store.ingest(canonical(p2))["status"] == "ingested"
    guard, session, _, _ = setup(tmp_path, monkeypatch)
    assert guard.dispatch(canonical(action()), session)["status"] == "executed"
    g = packet(artex.export_events(canonical(guard.events()), "guardian", STREAM))
    assert store.ingest(canonical(g))["status"] == "ingested"
    assert len([n for n in g["nodes"] if n["label"] == "AgentAction"]) == 1
    assert len([n for n in g["nodes"] if n["label"] == "PolicyDecision"]) == 2
