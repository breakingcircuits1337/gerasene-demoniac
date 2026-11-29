"""Redacted, stable evidence projection, real scanner and ledger contracts."""
import json
from pathlib import Path

import numpy as np
import pytest
from jsonschema import validate
from safetensors.numpy import save_file

from gerasene_demoniac import artex
from gerasene_demoniac.core import canonical, finding
from gerasene_demoniac.scanner import scan

STREAM = "a"*64
WHEN = 1700000000
ART = "sha256:" + "b"*64
SCHEMAS = Path(__file__).parents[1] / "schemas"


def report():
    return {"schema_version": "1.0", "mode": "static-reference-free",
            "subject": {"artifact_id": ART}, "coverage": {"status": "partial"},
            "assessment": "quarantine_recommended",
            "detectors": [{"id": "structure.v1"}],
            "findings": [finding("GD-LOAD-001", "high", "/secret/path", "secret prompt",
                                 {"raw": "SECRET_RAW_DATA"}, "private_tensor")],
            "configuration": {"credentials": "secret credential"},
            "tensors": [{"name": "private_tensor", "raw": [0.11111]}]}


def guard_event():
    return {"seq": 1, "timestamp": WHEN, "kind": "denied", "reason": "replay",
            "action_sha256": "1"*64, "session_sha256": "2"*64, "policy_sha256": "3"*64}


def trust_event():
    return {"seq": 2, "timestamp": WHEN, "source_hash": "4"*64, "artifact": ART,
            "decision_digest": "5"*64, "operation": "revoke", "outcome": "revoked"}


def test_report_redaction_and_stable_identity():
    raw = canonical(report())
    rows = artex.export_events(raw, "report", STREAM, observed_at=WHEN)
    assert len(rows) == 2
    assert rows[0]["assessment"] == "quarantine_recommended"
    assert rows[1]["observation_sha256"] == report()["findings"][0]["evidence_id"]
    assert all(e["evidence_sha256"] == artex.sha(raw) for e in rows)
    assert rows == artex.export_events(raw, "report", STREAM, observed_at=WHEN)
    assert [r["event_id"] for r in rows] == [
        r["event_id"] for r in artex.export_events(raw, "report", STREAM, observed_at=WHEN+1)]
    assert rows[0]["event_id"] != artex.export_events(raw, "report", "c"*64, observed_at=WHEN)[0]["event_id"]
    for row in rows:
        projected = artex.artex_projection(row)
        assert set(projected) == {"event_id","timestamp","kind","action","outcome","signature","severity"}
        assert projected["kind"] == "other" and projected["outcome"] == "unknown"
        assert len(projected["signature"].encode()) <= 512
        assert row["evidence_sha256"] in projected["signature"]
        for forbidden in ("secret", "SECRET_RAW_DATA", "private_tensor", "0.11111", "credentials"):
            assert forbidden not in json.dumps([row, projected])
    schema = json.loads((SCHEMAS / "soc-event-v1.json").read_text())
    validate({"version": artex.VERSION, "events": rows}, schema)


def test_actual_scan_and_no_findings(tmp_path):
    folder = tmp_path / "model"
    folder.mkdir()
    save_file({"weight": np.ones((2,2), dtype=np.float32)}, str(folder / "model.safetensors"))
    result = scan(folder)
    rows = artex.export_events(canonical(result), "report", STREAM, observed_at=WHEN)
    assert rows[0]["assessment"] == "no_findings"
    assert rows[0]["severity"] == 0 and len(rows) == 1
    (folder / "opaque.pt").write_bytes(b"inert fixture")
    result = scan(folder)
    rows = artex.export_events(canonical(result), "report", STREAM, observed_at=WHEN)
    assert rows[0]["assessment"] == "quarantine_recommended"
    assert any(e["rule_id"] == "GD-LOAD-001" for e in rows)


@pytest.mark.parametrize("kind,detector", list(artex.REPORT_TYPES.items()))
def test_report_types(kind, detector):
    r = report()
    r.update(report_type=kind, detector=detector)
    r.pop("mode")
    r.pop("detectors")
    if kind == "behavioral-sandbox":
        r["activation"] = {"id": "activation.v1"}
    rows = artex.export_events(canonical(r), "report", STREAM, observed_at=WHEN)
    assert detector in rows[0]["detectors"]
    assert rows[0]["source"] == kind


def test_ledger_pages_and_correlation():
    for source, raw in [("guardian", guard_event()), ("trust", trust_event())]:
        rows = artex.export_events(canonical([raw]), source, STREAM)
        row = rows[0]
        assert row["source_sequence"] == raw["seq"]
        assert row["evidence_sha256"] == artex.digest(raw)
        assert row["assessment"] is None and row["coverage"] is None
        assert rows == artex.export_events(canonical([raw]), source, STREAM)
        p = artex.artex_projection(row)
        assert len(p["signature"]) <= 512
        assert p["event_id"] == row["event_id"]
        if source == "guardian":
            assert row["artifact_id"] is None
            assert raw["action_sha256"] in p["signature"]
            assert raw["session_sha256"] in p["signature"]
        else:
            assert row["artifact_id"] == ART
            assert raw["decision_digest"] in p["signature"]
        validate({"version": artex.VERSION, "events": rows},
                 json.loads((SCHEMAS / "soc-event-v1.json").read_text()))


@pytest.mark.parametrize("kind", ["assessment", "coverage", "unknown_rule", "bad_hash",
                                    "unknown_detector", "too_many", "bad_artifact"])
def test_refuses_invalid_report(kind):
    r = report()
    if kind == "assessment":
        r["assessment"] = "no_findings"
    elif kind == "coverage":
        r["coverage"]["status"] = "unknown"
    elif kind == "unknown_rule":
        r["findings"][0]["rule_id"] = "GD-PRIVATE"
    elif kind == "bad_hash":
        r["findings"][0]["evidence_id"] = "secret"
    elif kind == "unknown_detector":
        r["detectors"] = [{"id": "secret"}]
    elif kind == "too_many":
        r["findings"] *= artex.MAX_FINDINGS + 1
    else:
        r["subject"]["artifact_id"] = "private/path"
    with pytest.raises(artex.ExportError):
        artex.export_events(canonical(r), "report", STREAM, observed_at=WHEN)


def test_rejects_bad_pages_and_timestamps():
    row = guard_event()
    for page in ([row, row], [{**row, "token": "secret"}],
                 [{**row, "reason": "secret"}], [{**row, "timestamp": True}], []):
        with pytest.raises(artex.ExportError):
            artex.export_events(canonical(page), "guardian", STREAM)
    for raw in (b'{"a":1,"a":2}', b'{"a":NaN}', b'[]', b'\xff'):
        with pytest.raises(artex.ExportError):
            artex.export_events(raw, "report", STREAM, observed_at=WHEN)
    with pytest.raises(artex.ExportError):
        artex.export_events(canonical(report()), "report", STREAM)
    with pytest.raises(artex.ExportError):
        artex.export_events(canonical([row]), "guardian", STREAM, observed_at=WHEN)


def test_cli_atomic_output_and_no_overwrite(tmp_path, capsys):
    path = tmp_path / "report.json"
    path.write_bytes(canonical(report()))
    original = path.read_bytes()
    out = tmp_path / "events.jsonl"
    args = [str(path), "--source", "report", "--stream-id", STREAM,
            "--observed-at", str(WHEN), "--format", "artex-jsonl", "--output", str(out)]
    assert artex.main(args) == 0
    assert "no network delivery attempted" in capsys.readouterr().out
    saved = out.read_bytes()
    assert len(saved.splitlines()) == 2 and saved.endswith(b"\n")
    assert artex.main(args) == 4 and out.read_bytes() == saved
    assert path.read_bytes() == original
    assert artex.main(args[:-1] + [str(path)]) == 4
    link = tmp_path / "link.json"
    link.symlink_to(path)
    assert artex.main([str(link), *args[1:-1], str(tmp_path / "new.jsonl")]) == 4
    assert not (tmp_path / "new.jsonl").exists()
    bad = tmp_path / "bad.json"
    bad.write_text("{}")
    assert artex.main([str(bad), *args[1:-1], str(tmp_path / "new.jsonl")]) == 4
    assert not (tmp_path / "new.jsonl").exists()
