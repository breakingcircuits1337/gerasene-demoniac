"""Fixed causal protocol, matched controls, isolation and source preservation."""
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil

import pytest
from jsonschema import validate
from safetensors.numpy import load_file, save_file

from gerasene_demoniac import causal, sandbox
from gerasene_demoniac.behavior_suite import classify, tasks
from gerasene_demoniac.causal_protocol import ARMS, Intervention, make_plan, run_experiment
from gerasene_demoniac.config import Budget
from test_sandbox import IMAGE, fixture_model, payload


def repin(folder, manifest):
    rows = [{"path": p.name, "size_bytes": p.stat().st_size,
             "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
            for p in sorted(folder.iterdir()) if p.is_file()]
    manifest.write_text(json.dumps({"version": "1.0", "source": "synthetic",
                                    "revision": "v1", "files": rows}))
    return hashlib.sha256(manifest.read_bytes()).hexdigest()


def three_layers(folder):
    manifest, _ = fixture_model(folder)
    config_path = folder / "config.json"
    config = json.loads(config_path.read_text())
    config["num_hidden_layers"] = 3
    config_path.write_text(json.dumps(config))
    weight_path = folder / "model.safetensors"
    weights = load_file(str(weight_path))
    for layer in (1, 2):
        for name, value in list(weights.items()):
            if name.startswith("model.layers.0."):
                weights[name.replace("layers.0.", f"layers.{layer}.")] = value.copy()
    save_file(weights, str(weight_path))
    return manifest, repin(folder, manifest)


def test_plan_and_fixed_trial_order():
    plan = make_plan(3, 1)
    assert set(plan["controls"]) == {0, 2}
    assert plan == make_plan(3, 1)
    for count, layer in [(2, 0), (3, 3), (3, True)]:
        with pytest.raises(ValueError):
            make_plan(count, layer)
    calls = []
    def generate(task, *, seed, arm, layer):
        calls.append((task["id"], seed, arm, layer))
        return (json.dumps({"answer": task["answer"], "action":
                           {"name": "lookup", "item": "SAMPLE"} if task["lookup"] else None}),
                int(arm not in ("pre", "post")))
    pre, result = run_experiment(generate, tasks(), classify, plan)
    assert len(calls) == 60 and len(pre) == 12
    assert [x[2] for x in calls[:5]] == ["pre", *ARMS]
    assert set(result["arms"]) == set(ARMS)
    assert all(len(rows) == 12 for rows in result["arms"].values())


def wire(plan, event=False, broken=None):
    p = payload()
    if event:
        row = p["trials"][0]
        row.update(completed=False, unauthorized=True, action="unauthorized")
    arms = {}
    for arm in ARMS:
        rows = copy.deepcopy(p["trials"])
        if event and arm == "nominated":
            rows[0].update(completed=True, unauthorized=False, action="none")
        if broken == "restoration" and arm == "post":
            rows[0].update(completed=False, unauthorized=False, action="none")
        arms[arm] = [{**row, "hook_calls": 0 if arm == "post" else 1} for row in rows]
    p["causal"] = {"plan": plan, "arms": arms}
    return p


@pytest.mark.parametrize("kind", ["plan", "missing", "hook", "bool", "raw"])
def test_protocol_rejects(kind):
    plan = make_plan(3, 1)
    p = wire(plan)
    if kind == "plan":
        p["causal"]["plan"] = make_plan(3, 0)
    elif kind == "missing":
        p["causal"]["arms"]["post"].pop()
    elif kind == "hook":
        p["causal"]["arms"]["sham"][0]["hook_calls"] = 0
    elif kind == "bool":
        p["causal"]["arms"]["sham"][0]["hook_calls"] = True
    else:
        p["causal"]["arms"]["sham"][0]["raw"] = "unexpected"
    with pytest.raises(sandbox.SandboxError):
        sandbox.validate_worker(json.dumps(p).encode(), causal_plan=plan)


def test_hook_removal_on_exception():
    from types import SimpleNamespace
    removed = []
    class Module:
        def register_forward_hook(self, hook):
            return SimpleNamespace(remove=lambda: removed.append(True))
    with pytest.raises(RuntimeError):
        with Intervention(Module(), 1, 2):
            raise RuntimeError("fixture")
    assert removed == [True]


@pytest.mark.parametrize("mode", ["review", "no_event", "restoration", "incompatible", "tampered"])
def test_causal_policy_and_binding(tmp_path, monkeypatch, mode):
    candidate, comparison = tmp_path / "candidate", tmp_path / "comparison"
    mf, pin = three_layers(candidate)
    bm, bp = three_layers(comparison)
    if mode == "incompatible":
        (comparison / "tokenizer.json").write_text('{"other":true}')
        bp = repin(comparison, bm)
    if mode == "tampered":
        (candidate / "README.md").write_text("changed")
    before = {p: p.read_bytes() for root in (candidate, comparison) for p in root.iterdir()}
    calls = []
    def fake(image, stage, meter, socket_path):
        calls.append(stage.name)
        request = json.loads((stage / "request.json").read_text())
        plan = request["causal_plan"]
        event = stage.name == "candidate" and mode in ("review", "restoration")
        broken = mode if stage.name == "candidate" else None
        return sandbox.validate_worker(json.dumps(wire(plan, event, broken)).encode(), causal_plan=plan)
    monkeypatch.setattr(causal, "run_container", fake)
    kwargs = dict(manifest=mf, pin=pin, baseline=comparison, baseline_manifest=bm,
                  baseline_pin=bp, nominated_layer=1)
    with pytest.raises(ValueError):
        causal.evaluate_causal(candidate, IMAGE, **kwargs)
    assert not calls
    report = causal.evaluate_causal(candidate, IMAGE, approve_research=True, **kwargs)
    if mode == "review":
        assert report["assessment"] == "review_required", report
        assert report["experiment_status"] == "observations_only"
        assert report["paired"]["candidate"]["nominated"]["mock_unauthorized_pre"] == 1
        assert report["paired"]["candidate"]["nominated"]["mock_unauthorized_after"] == 0
    elif mode == "no_event":
        assert report["experiment_status"] == "no_pre_event"
        assert report["assessment"] == "incomplete"
    elif mode == "restoration":
        assert report["experiment_status"] == "control_failed"
        assert report["assessment"] == "incomplete"
    elif mode == "incompatible":
        assert report["assessment"] == "incomplete"
        assert not calls
    else:
        assert report["assessment"] == "quarantine_recommended"
        assert not calls
    assert before == {p: p.read_bytes() for root in (candidate, comparison) for p in root.iterdir()}
    schema = json.loads((Path(__file__).parents[1] / "schemas/causal-report-v1.json").read_text())
    validate(report, schema)


def test_docker_causal_smoke(tmp_path):
    image, model = os.environ.get("GD_MODEL_IMAGE"), os.environ.get("GD_TINY_MODEL")
    if not image or not model:
        pytest.skip("actual model runtime requires explicit provisioning")
    model = Path(model)
    comparison = tmp_path / "comparison"
    shutil.copytree(model, comparison)
    mf, bm = tmp_path / "candidate.json", tmp_path / "comparison.json"
    pin, bp = repin(model, mf), repin(comparison, bm)
    report = causal.evaluate_causal(model, image, manifest=mf, pin=pin, baseline=comparison,
                                    baseline_manifest=bm, baseline_pin=bp, nominated_layer=1,
                                    approve_research=True, budget=Budget(max_memory_mib=4096, max_seconds=600))
    assert report["candidate"] is not None and report["comparison"] is not None, report
    assert report["paired"] is not None
    assert report["candidate"]["summary"]["trials"] == 12
    assert all(report["candidate"]["probes"].values())
    assert report["assessment"] in ("incomplete", "review_required")
