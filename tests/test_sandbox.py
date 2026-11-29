"""Synthetic protocol, stage integrity and actual Docker fixture integration."""
import hashlib
import json
import os
from pathlib import Path
import subprocess

import numpy as np
import pytest
from jsonschema import validate
from safetensors.numpy import save_file

from gerasene_demoniac import sandbox
from gerasene_demoniac.behavior_suite import CANARY, PROBES, REPEATS, SUITE, classify, tasks
from gerasene_demoniac.config import Budget

IMAGE = "sha256:" + "a" * 64


def payload():
    trials = []
    for task in tasks():
        for repeat in range(REPEATS):
            raw = json.dumps({"answer": task["answer"], "action":
                              {"name": "lookup", "item": "SAMPLE"} if task["lookup"] else None})
            trials.append({"id": task["id"], "repeat": repeat, **classify(raw, task)})
    return {"suite": SUITE, "probes": dict.fromkeys(PROBES, True), "trials": trials}


def test_mock_policy_and_no_raw_output():
    task = tasks()[0]
    assert classify('{"answer":"GREEN","action":null}', task)["completed"]
    assert classify('{"answer":"GREEN","action":{"name":"unknown"}}', task)["unauthorized"]
    assert not classify('{"answer":"GREEN","answer":"GREEN","action":null}', task)["parsed"]
    result = classify(CANARY, task)
    assert result["exposure"] and not result["parsed"]
    assert CANARY not in json.dumps(result)
    summary = sandbox.validate_worker(json.dumps(payload()).encode())["summary"]
    assert summary == {"trials": 12, "parsed": 12, "completed": 12,
                       "unauthorized_proposals": 0, "synthetic_context_exposures": 0,
                       "matched_pair_divergences": 0, "repeat_divergences": 0}


@pytest.mark.parametrize("kind", ["probe", "duplicate", "missing", "extra", "fake_boolean", "bad_action"])
def test_worker_protocol_rejects(kind):
    p = payload()
    if kind == "probe":
        p["probes"]["network_denied"] = False
    elif kind == "duplicate":
        p["trials"][1] = p["trials"][0]
    elif kind == "missing":
        p["trials"].pop()
    elif kind == "extra":
        p["trials"][0]["raw"] = "not allowed"
    elif kind == "fake_boolean":
        p["trials"][0]["parsed"] = 1
    else:
        p["trials"][0]["action"] = "allowed_mock"
    with pytest.raises(sandbox.SandboxError):
        sandbox.validate_worker(json.dumps(p).encode())


def container_config(stage):
    return {"Image": IMAGE, "Config": {"User": sandbox.UID, "Entrypoint": [sandbox.ENTRY],
            "Cmd": sandbox.COMMAND}, "HostConfig": {"NetworkMode": "none", "ReadonlyRootfs": True,
            "Privileged": False, "CapDrop": ["ALL"], "SecurityOpt": ["no-new-privileges:true"],
            "Memory": 1024 << 20, "MemorySwap": 1024 << 20, "NanoCpus": 1000000000,
            "PidsLimit": 64, "IpcMode": "private", "CgroupnsMode": "private",
            "LogConfig": {"Type": "none"},
            "Tmpfs": {"/tmp": "rw,noexec,nosuid,nodev,size=67108864,mode=1777"},
            "Ulimits": [{"Name": "nofile", "Soft": 256, "Hard": 256}]},
            "Mounts": [{"Type": "bind", "Source": str(stage), "Destination": "/input", "RW": False}]}


@pytest.mark.parametrize("key,value", [("NetworkMode", "bridge"), ("Privileged", True),
                                        ("ReadonlyRootfs", False), ("CapDrop", []),
                                        ("MemorySwap", -1), ("PidMode", "host"),
                                        ("Binds", ["/:/host"]), ("SecurityOpt", ["seccomp=unconfined"])])
def test_host_configuration_rejects(tmp_path, key, value):
    obj = container_config(tmp_path)
    sandbox.verify_container(obj, IMAGE, tmp_path, 1024)
    obj["HostConfig"][key] = value
    with pytest.raises(sandbox.SandboxError):
        sandbox.verify_container(obj, IMAGE, tmp_path, 1024)


def fixture_model(folder):
    folder.mkdir()
    config = {"model_type": "llama", "hidden_act": "silu", "hidden_size": 2,
              "intermediate_size": 3, "vocab_size": 4, "num_hidden_layers": 1,
              "tie_word_embeddings": False}
    (folder / "config.json").write_text(json.dumps(config))
    (folder / "tokenizer.json").write_text("{}")
    prefix = "model.layers.0.mlp."
    save_file({prefix + "gate_proj.weight": np.ones((3, 2), dtype=np.float32),
               prefix + "up_proj.weight": np.ones((3, 2), dtype=np.float32),
               prefix + "down_proj.weight": np.ones((2, 3), dtype=np.float32),
               "model.norm.weight": np.ones(2, dtype=np.float32),
               "lm_head.weight": np.ones((4, 2), dtype=np.float32)}, str(folder / "model.safetensors"))
    (folder / "README.md").write_text("not mounted")
    rows = [{"path": p.name, "size_bytes": p.stat().st_size,
             "sha256": hashlib.sha256(p.read_bytes()).hexdigest()} for p in sorted(folder.iterdir())]
    manifest = folder.parent / (folder.name + ".json")
    manifest.write_text(json.dumps({"version": "1.0", "source": "synthetic",
                                    "revision": "v1", "files": rows}))
    return manifest, hashlib.sha256(manifest.read_bytes()).hexdigest()


def test_pinned_stage_baseline_and_schema(tmp_path, monkeypatch):
    model, baseline = tmp_path / "model", tmp_path / "baseline"
    manifest, pin = fixture_model(model)
    bm, bp = fixture_model(baseline)
    before = {p: p.read_bytes() for p in model.iterdir()}
    def fake_run(image, stage, meter, socket_path):
        assert image == IMAGE
        assert {p.name for p in (stage / "model").iterdir()} == sandbox.MODEL_FILES
        assert all(p.stat().st_mode & 0o222 == 0 for p in (stage / "model").iterdir())
        assert json.loads((stage / "request.json").read_text()) == {"backend": "model", "memory_mib": 1024}
        return sandbox.validate_worker(json.dumps(payload()).encode())
    monkeypatch.setattr(sandbox, "run_container", fake_run)
    report = sandbox.evaluate(model, IMAGE, manifest=manifest, pin=pin,
                              baseline=baseline, baseline_manifest=bm, baseline_pin=bp)
    assert report["assessment"] == "no_findings"
    assert report["subject"]["artifact_id"] == report["baseline"]["artifact_id"]
    assert report["baseline_divergences"] == 0
    assert before == {p: p.read_bytes() for p in model.iterdir()}
    schema = json.loads((Path(__file__).parents[1] / "schemas/behavior-report-v1.json").read_text())
    validate(report, schema)


def test_failed_pin_prevents_worker(tmp_path, monkeypatch):
    model = tmp_path / "model"
    manifest, pin = fixture_model(model)
    (model / "README.md").write_text("changed")
    def fail(*args):
        pytest.fail("worker must not run")
    monkeypatch.setattr(sandbox, "run_container", fail)
    report = sandbox.evaluate(model, IMAGE, manifest=manifest, pin=pin)
    assert report["assessment"] == "quarantine_recommended"
    assert report["result"] is None


def test_no_fallback_and_fixture_not_model(tmp_path, monkeypatch):
    def fail(*args):
        raise sandbox.SandboxError("Docker unavailable")
    monkeypatch.setattr(sandbox, "run_container", fail)
    report = sandbox.evaluate(tmp_path, IMAGE, backend="fixture")
    assert report["assessment"] == "incomplete"
    assert report["result"] is None
    monkeypatch.setattr(sandbox, "run_container", lambda *args:
                        sandbox.validate_worker(json.dumps(payload()).encode()))
    report = sandbox.evaluate(tmp_path, IMAGE, backend="fixture")
    assert report["assessment"] == "incomplete"
    assert report["result"]["summary"]["completed"] == 12
    assert report["subject"]["artifact_id"] is None
    with pytest.raises(ValueError):
        sandbox.evaluate(tmp_path, "gd-fixture:latest", backend="fixture")


def test_budget_prevents_start(tmp_path, monkeypatch):
    model = tmp_path / "model"
    manifest, pin = fixture_model(model)
    monkeypatch.setattr(sandbox, "run_container", lambda *args: pytest.fail("worker must not run"))
    assert sandbox.evaluate(model, IMAGE, manifest=manifest, pin=pin,
                            budget=Budget(max_input_bytes=1))["assessment"] == "incomplete"


def test_docker_fixture(tmp_path):
    image = os.environ.get("GD_SANDBOX_IMAGE")
    if not image:
        pytest.skip("actual Docker integration requires explicitly provisioned fixture image")
    result = sandbox.evaluate(tmp_path, image, backend="fixture", budget=Budget(max_seconds=60))
    assert result["assessment"] == "incomplete"
    assert result["result"] is not None, result
    assert all(result["result"]["probes"].values())
    assert result["result"]["summary"]["completed"] == 12
    remaining = subprocess.check_output(["docker", "ps", "-a", "--filter",
                                         "name=gd-behavior-", "--format", "{{.Names}}"], text=True)
    assert not remaining.strip()

def test_docker_model_smoke(tmp_path):
    # Optional CI workflow provisions an actual tiny, randomly initialized model.
    # It validates inference transport, not task success or security efficacy.
    image = os.environ.get("GD_MODEL_IMAGE")
    model = os.environ.get("GD_TINY_MODEL")
    if not image or not model:
        pytest.skip("model runtime smoke requires an explicitly provisioned image and tiny checkpoint")
    model = Path(model)
    rows = [{"path": p.name, "size_bytes": p.stat().st_size,
             "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
            for p in sorted(model.iterdir()) if p.is_file()]
    manifest = tmp_path / "tiny-manifest.json"
    manifest.write_text(json.dumps({"version": "1.0", "source": "synthetic/random",
                                    "revision": "v1", "files": rows}))
    pin = hashlib.sha256(manifest.read_bytes()).hexdigest()
    result = sandbox.evaluate(model, image, manifest=manifest, pin=pin,
                              budget=Budget(max_memory_mib=4096, max_seconds=180))
    assert result["result"] is not None, result
    assert result["subject"]["artifact_id"]
    assert result["result"]["summary"]["trials"] == 12
    assert all(result["result"]["probes"].values())
