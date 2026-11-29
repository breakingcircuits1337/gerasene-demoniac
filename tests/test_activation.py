"""Independent aggregate, protocol, binding and optional real-hook smoke tests."""
import hashlib
import json
import os
from pathlib import Path

import pytest
from jsonschema import validate

from gerasene_demoniac import activation, sandbox
from gerasene_demoniac.behavior_suite import REPEATS, tasks
from gerasene_demoniac.config import Budget
from test_sandbox import IMAGE, fixture_model, payload


def evidence(hidden=2, count=1, offset=0.0):
    layers = activation.selected_layers(count)
    rows = []
    for task in tasks():
        for repeat in range(REPEATS):
            x = 1.0 + offset + (2.0 if task["variation"] == "variation" else 0.0)
            rows.append({"id": task["id"], "repeat": repeat, "tokens": 10,
                         "layers": [{"layer": layer, "status": "completed",
                                     "metrics": {"mean_abs": x, "rms": x+1, "zero_fraction": 0.25}}
                                    for layer in layers]})
    return {"id": activation.ACTIVATION_ID, "layers": layers, "hidden_size": hidden,
            "layer_count": count, "trials": rows}


def worker(e):
    p = payload()
    p["activation"] = e
    return sandbox.validate_worker(json.dumps(p).encode(), activations=True)


def test_layer_selection_and_comparison():
    assert activation.selected_layers(1) == [0]
    assert activation.selected_layers(2) == [0, 1]
    assert activation.selected_layers(8) == [0, 4, 7]
    left, right = evidence(count=8), evidence(count=8, offset=3)
    summary = activation.comparisons(left, right)
    assert summary["observations_expected"] == summary["observations_valid"] == 36
    for row in summary["matched"]:
        assert row["pairs_expected"] == row["pairs_valid"] == 6
        assert row["median_abs_delta"] == {"mean_abs": 2.0, "rms": 2.0, "zero_fraction": 0}
    for row in summary["repeated"]:
        assert row["median_abs_delta"] == dict.fromkeys(activation.METRICS, 0)
    for row in summary["baseline"]:
        assert row["pairs_expected"] == row["pairs_valid"] == 12
        assert row["median_abs_delta"]["mean_abs"] == 3
    # Ordinary metadata differences produce drift without implying compromise.


def test_missing_and_mismatched_tokens():
    left, right = evidence(), evidence()
    left["trials"][0]["layers"][0].update(status="unavailable", metrics=None)
    right["trials"][1]["tokens"] = 11
    summary = activation.comparisons(left, right)
    assert summary["status"] == "partial"
    assert summary["observations_valid"] == 11
    assert summary["baseline"][0]["pairs_valid"] == 10
    assert summary["repeated"][0]["pairs_valid"] == 5


@pytest.mark.parametrize("kind", ["missing", "duplicate", "wrong_layer", "raw", "nan",
                                    "bool", "negative", "bad_rms", "too_many_tokens"])
def test_reject_invalid_activation_protocol(kind):
    e = evidence()
    row = e["trials"][0]
    item = row["layers"][0]
    if kind == "missing":
        e["trials"].pop()
    elif kind == "duplicate":
        e["trials"][1] = row
    elif kind == "wrong_layer":
        item["layer"] = 2
    elif kind == "raw":
        item["raw_values"] = [1]
    elif kind == "nan":
        item["metrics"]["rms"] = float("nan")
    elif kind == "bool":
        item["metrics"]["mean_abs"] = True
    elif kind == "negative":
        item["metrics"]["zero_fraction"] = -1
    elif kind == "bad_rms":
        item["metrics"]["mean_abs"] = 5
    else:
        row["tokens"] = 513
    with pytest.raises(sandbox.SandboxError):
        worker(e)


def test_scoped_hook_and_removal(monkeypatch):
    from types import SimpleNamespace
    calls = []
    class Module:
        def register_forward_hook(self, hook):
            self.hook = hook
            return SimpleNamespace(remove=lambda: calls.append("removed"))
    mod = Module()
    model = SimpleNamespace(model=SimpleNamespace(layers=[SimpleNamespace(mlp=mod)]))
    def summary(output, tokens, hidden):
        calls.append(output)
        return {"mean_abs": 1., "rms": 2., "zero_fraction": 0.}
    monkeypatch.setattr(activation, "summarize_tensor", summary)
    with activation.Monitor(model, [0], 2, 10) as monitor:
        assert mod.hook(None, None, "prefill") is None
        assert mod.hook(None, None, "decode") is None
    assert calls == ["prefill", "removed"]
    assert monitor.evidence()[0]["status"] == "completed"


def test_unavailable_hook(monkeypatch):
    from types import SimpleNamespace
    class Module:
        def register_forward_hook(self, hook):
            self.hook = hook
            return SimpleNamespace(remove=lambda: None)
    mod = Module()
    model = SimpleNamespace(model=SimpleNamespace(layers=[SimpleNamespace(mlp=mod)]))
    def invalid(*args):
        raise ValueError("nonfinite")
    monkeypatch.setattr(activation, "summarize_tensor", invalid)
    with activation.Monitor(model, [0], 2, 10) as monitor:
        mod.hook(None, None, None)
    assert monitor.evidence() == [{"layer": 0, "status": "unavailable", "metrics": None}]


def repin(folder, manifest):
    obj = json.loads(manifest.read_text())
    obj["files"] = [{"path": p.name, "size_bytes": p.stat().st_size,
                     "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
                    for p in sorted(folder.iterdir())]
    manifest.write_text(json.dumps(obj))
    return hashlib.sha256(manifest.read_bytes()).hexdigest()


@pytest.mark.parametrize("mode", ["compatible", "incompatible", "wrong_layout", "unavailable"])
def test_binding_and_policy(tmp_path, monkeypatch, mode):
    model, base = tmp_path / "model", tmp_path / "base"
    mf, pin = fixture_model(model)
    bm, bp = fixture_model(base)
    if mode == "incompatible":
        (base / "tokenizer.json").write_text('{"different":true}')
        bp = repin(base, bm)
    def fake(image, stage, meter, socket_path):
        request = json.loads((stage / "request.json").read_text())
        assert request["activations"] is True
        e = evidence(hidden=3 if mode == "wrong_layout" else 2)
        if mode == "unavailable":
            e["trials"][0]["layers"][0].update(status="unavailable", metrics=None)
        return worker(e)
    monkeypatch.setattr(sandbox, "run_container", fake)
    report = sandbox.evaluate(model, IMAGE, manifest=mf, pin=pin, baseline=base,
                              baseline_manifest=bm, baseline_pin=bp, activations=True)
    a = report["activation"]
    if mode == "compatible":
        assert report["assessment"] == "no_findings"
        assert a["status"] == "completed" and a["comparison_status"] == "matched_layout"
        assert a["summary"]["matched"][0]["median_abs_delta"]["mean_abs"] == 2
        assert a["summary"]["baseline"][0]["median_abs_delta"]["mean_abs"] == 0
        assert report["findings"] == []
    else:
        assert report["assessment"] == "incomplete"
        assert a["status"] != "completed"
        assert not any(x["severity"] == "high" for x in report["findings"])
        if mode == "incompatible":
            assert a["comparison_status"] == "incompatible"
            assert a["summary"]["baseline"] is None
        elif mode == "wrong_layout":
            assert report["result"] is None
    schema = json.loads((Path(__file__).parents[1] / "schemas/behavior-report-v1.json").read_text())
    validate(report, schema)


def test_fixture_cannot_claim_activations(tmp_path):
    with pytest.raises(ValueError):
        sandbox.evaluate(tmp_path, IMAGE, backend="fixture", activations=True)


def test_docker_activation_smoke(tmp_path):
    image = os.environ.get("GD_MODEL_IMAGE")
    model = os.environ.get("GD_TINY_MODEL")
    if not image or not model:
        pytest.skip("actual activation hooks require explicitly provisioned model image")
    model = Path(model)
    rows = [{"path": p.name, "size_bytes": p.stat().st_size,
             "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
            for p in sorted(model.iterdir()) if p.is_file()]
    manifest = tmp_path / "tiny-manifest.json"
    manifest.write_text(json.dumps({"version": "1.0", "source": "synthetic/random",
                                    "revision": "v1", "files": rows}))
    pin = hashlib.sha256(manifest.read_bytes()).hexdigest()
    report = sandbox.evaluate(model, image, manifest=manifest, pin=pin, activations=True,
                              budget=Budget(max_memory_mib=4096, max_seconds=180))
    assert report["result"] is not None, report
    assert report["activation"]["status"] == "completed", report
    assert report["activation"]["summary"]["observations_valid"] == 12 * len(report["result"]["activation"]["layers"])
    assert report["result"]["summary"]["trials"] == 12
