"""Read-only adapter screening and independent tiny numerical controls."""
import hashlib
import json
from pathlib import Path

import numpy as np
import pytest
from jsonschema import validate
from safetensors.numpy import save_file

from gerasene_demoniac.adapters import factor_metrics, screen
from gerasene_demoniac.cli import main
from gerasene_demoniac.config import Budget, Meter


def fixture(tmp_path, *, change=None, a=None, b=None, attention=False, zero_base=False,
            missing=False, extra=False, sharded=False):
    adapter, base = tmp_path / "adapter", tmp_path / "base"
    adapter.mkdir()
    base.mkdir()
    cfg = {"model_type": "llama", "hidden_act": "silu", "hidden_size": 3,
           "intermediate_size": 4, "vocab_size": 5, "num_hidden_layers": 1,
           "tie_word_embeddings": False, "num_attention_heads": 1,
           "num_key_value_heads": 1}
    (base / "config.json").write_text(json.dumps(cfg))
    prefix = "model.layers.0."
    weights = {prefix + "mlp.gate_proj.weight": np.ones((4, 3), dtype=np.float32),
               prefix + "mlp.up_proj.weight": np.ones((4, 3), dtype=np.float32),
               prefix + "mlp.down_proj.weight": np.ones((3, 4), dtype=np.float32),
               "model.norm.weight": np.ones(3, dtype=np.float32),
               "lm_head.weight": np.ones((5, 3), dtype=np.float32)}
    module = prefix + ("self_attn.q_proj" if attention else "mlp.gate_proj")
    if attention:
        weights[module + ".weight"] = np.ones((3, 3), dtype=np.float32)
    if zero_base:
        weights[module + ".weight"][:] = 0
    save_file(weights, str(base / "model.safetensors"))
    rows = [{"path": p.name, "size_bytes": p.stat().st_size,
             "sha256": hashlib.sha256(p.read_bytes()).hexdigest()} for p in sorted(base.iterdir())]
    manifest = tmp_path / "base-manifest.json"
    manifest.write_text(json.dumps({"version": "1.0", "source": "example/base",
                                    "revision": "fixture-v1", "files": rows}))
    pin = hashlib.sha256(manifest.read_bytes()).hexdigest()
    config = {"peft_type": "LORA", "task_type": "CAUSAL_LM", "r": 2, "lora_alpha": 4,
              "target_modules": [module.split(".")[-1]], "base_model_name_or_path": "example/base",
              "revision": "fixture-v1", "bias": "none", "fan_in_fan_out": False}
    config.update(change or {})
    (adapter / "adapter_config.json").write_text(json.dumps(config))
    a = np.array([[1, 2, 0], [0, 1, 2]], dtype=np.float32) if a is None else a
    b = np.array([[1, 0], [0, 2], [1, 1], [2, 1]][:3 if attention else 4],
                 dtype=np.float32) if b is None else b
    key = "base_model.model." + module
    factors = {key + ".lora_A.weight": a}
    if not missing:
        factors[key + ".lora_B.weight"] = b
    if extra:
        factors[key + ".bias"] = np.ones(4, dtype=np.float32)
    if sharded:
        mapping = {}
        for i, (name, value) in enumerate(factors.items()):
            filename = f"adapter-{i}.safetensors"
            save_file({name: value}, str(adapter / filename))
            mapping[name] = filename
        (adapter / "adapter_model.safetensors.index.json").write_text(json.dumps({"weight_map": mapping}))
    else:
        save_file(factors, str(adapter / "adapter_model.safetensors"))
    return (adapter, base, manifest, pin), a, b


@pytest.mark.parametrize("attention,sharded", [(False, False), (True, False), (False, True)])
def test_effective_metrics_schema_and_read_only(tmp_path, attention, sharded):
    args, a, b = fixture(tmp_path, attention=attention, sharded=sharded)
    before = {p: p.read_bytes() for root in args[:2] for p in root.iterdir()}
    report = screen(*args, budget=Budget(chunk_bytes=8))
    assert report["assessment"] == "no_findings", report
    assert report["base"]["verified"] and report["subject"]["artifact_id"]
    assert report["coverage"]["targets_analyzed"] == 1
    metrics = report["targets"][0]["metrics"]
    delta = 2 * b.astype(float) @ a.astype(float)
    singular = np.linalg.svd(delta, compute_uv=False)
    assert metrics["factor_a_l2"] == pytest.approx(np.linalg.norm(a))
    assert metrics["factor_b_l2"] == pytest.approx(np.linalg.norm(b))
    assert metrics["effective_l2"] == pytest.approx(np.linalg.norm(delta))
    assert metrics["effective_spectral_norm"] == pytest.approx(singular[0])
    assert metrics["effective_stable_rank"] == pytest.approx(np.sum((singular / singular[0]) ** 2))
    assert metrics["relative_l2"] == pytest.approx(np.linalg.norm(delta) / np.sqrt(delta.size))
    assert metrics == screen(*args, budget=Budget(chunk_bytes=64))["targets"][0]["metrics"]
    assert before == {p: p.read_bytes() for root in args[:2] for p in root.iterdir()}
    schema = json.loads((Path(__file__).parents[1] / "schemas/adapter-report-v1.json").read_text())
    validate(report, schema)


def test_equivalent_factorization_and_zero_update():
    a = np.array([[1, 2, 0], [0, 1, 2]], dtype=float)
    b = np.array([[1, 0], [0, 2], [1, 1], [2, 1]], dtype=float)
    meter = Meter(Budget(chunk_bytes=8))
    first = factor_metrics(a.copy(), b.copy(), 2, meter)
    d = np.diag([2.0, 0.5])
    second = factor_metrics(d @ a, b @ np.linalg.inv(d), 2, meter)
    for key in ("effective_l2", "effective_spectral_norm", "effective_stable_rank"):
        assert first[key] == pytest.approx(second[key])
    assert first["factor_a_l2"] != pytest.approx(second["factor_a_l2"])
    zero = factor_metrics(a.copy(), np.zeros_like(b), 2, meter)
    assert zero["effective_l2"] == zero["effective_spectral_norm"] == 0
    assert zero["effective_stable_rank"] is None


@pytest.mark.parametrize("change", [{"peft_type": "IA3"}, {"use_dora": True},
                                    {"use_rslora": True}, {"fan_in_fan_out": True},
                                    {"rank_pattern": {"gate_proj": 1}}, {"r": 0},
                                    {"r": 3}, {"lora_alpha": -1}, {"target_modules": "all-linear"},
                                    {"target_modules": ["up_proj"]}, {"revision": "wrong"},
                                    {"base_model_name_or_path": "other/base"}, {"unknown": True}])
def test_unsupported_metadata(tmp_path, change):
    args, _, _ = fixture(tmp_path, change=change)
    report = screen(*args)
    assert report["assessment"] == "incomplete"
    assert not report["targets"]


@pytest.mark.parametrize("kwargs", [{"missing": True}, {"extra": True},
                                    {"a": np.ones((2, 2), dtype=np.float32)},
                                    {"b": np.full((4, 2), np.nan, dtype=np.float32)}])
def test_invalid_factors(tmp_path, kwargs):
    args, _, _ = fixture(tmp_path, **kwargs)
    report = screen(*args)
    assert report["assessment"] == "incomplete"
    assert not report["targets"]


def test_missing_revision_and_zero_base(tmp_path):
    args, _, _ = fixture(tmp_path, change={"revision": None}, zero_base=True)
    report = screen(*args)
    assert report["assessment"] == "incomplete"
    assert report["base"]["verified"]
    assert report["targets"][0]["metrics"]["relative_l2"] is None
    assert report["targets"][0]["metrics"]["relative_status"] == "zero_base"


@pytest.mark.parametrize("kind", ["manifest", "base", "unsafe", "symlink"])
def test_integrity_failure(tmp_path, kind):
    args, _, _ = fixture(tmp_path)
    if kind == "manifest":
        args[2].write_text("{}")
    elif kind == "base":
        (args[1] / "config.json").write_text("{}")
    elif kind == "unsafe":
        (args[0] / "unsafe.bin").write_bytes(b"inert")
    else:
        (args[0] / "link").symlink_to(args[2])
    result = screen(*args)
    assert result["assessment"] == "quarantine_recommended"
    assert not result["base"]["verified"]
    assert result["subject"]["artifact_id"] is None
    assert not result["targets"]


def test_budget_and_ancillary(tmp_path):
    args, _, _ = fixture(tmp_path)
    assert screen(*args, budget=Budget(max_input_bytes=10))["assessment"] == "incomplete"
    (args[0] / "tokenizer.json").write_text("{}")
    result = screen(*args)
    assert result["assessment"] == "incomplete"
    assert result["base"]["verified"]


def test_cli_protected_paths(tmp_path, capsys):
    args, _, _ = fixture(tmp_path)
    adapter, base, manifest, pin = args
    argv = ["adapter", str(adapter), "--base", str(base), "--base-manifest", str(manifest),
            "--manifest-sha256", pin, "--format", "json"]
    assert main(argv) == 0
    assert json.loads(capsys.readouterr().out)["base"]["verified"]
    assert main(argv + ["--output", str(base / "report.json")]) == 4
    assert not (base / "report.json").exists()
    assert main(argv + ["--output", str(tmp_path / "report.json")]) == 0
    assert (tmp_path / "report.json").is_file()
