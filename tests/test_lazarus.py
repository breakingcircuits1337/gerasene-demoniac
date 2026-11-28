"""Independent synthetic numerical fixtures; no model execution or edits."""
import json
import math
from pathlib import Path

import numpy as np
import pytest
from jsonschema import validate
from safetensors.numpy import save_file

from gerasene_demoniac.cli import main
from gerasene_demoniac.config import Budget
from gerasene_demoniac.lazarus import FEATURES, rank_score
from gerasene_demoniac.scanner import scan


def fixture(folder, *, tied=False, sharded=False, zero=False, model_type="llama"):
    folder.mkdir(exist_ok=True)
    config = {"model_type": model_type, "hidden_act": "silu", "hidden_size": 2,
              "intermediate_size": 3, "vocab_size": 3, "num_hidden_layers": 1,
              "tie_word_embeddings": tied}
    (folder / "config.json").write_text(json.dumps(config))
    prefix = "model.layers.0.mlp."
    weights = {
        prefix + "gate_proj.weight": np.array([[1, 0], [0, 2], [4, 0]], dtype=np.float32),
        prefix + "up_proj.weight": np.array([[0, 1], [2, 0], [4, 0]], dtype=np.float32),
        prefix + "down_proj.weight": np.array([[1, 2, 4], [0, 0, 0]], dtype=np.float32),
        "model.norm.weight": np.ones(2, dtype=np.float32),
        "model.embed_tokens.weight" if tied else "lm_head.weight":
            np.array([[2, 1], [0, 1], [1, 1]], dtype=np.float32),
    }
    if zero:
        weights[prefix + "down_proj.weight"][:] = 0
    if sharded:
        mapping = {}
        for i, (key, arr) in enumerate(weights.items()):
            name = f"part-{i}.safetensors"
            save_file({key: arr}, str(folder / name))
            mapping[key] = name
        (folder / "model.safetensors.index.json").write_text(json.dumps({"weight_map": mapping}))
    else:
        save_file(weights, str(folder / "model.safetensors"))
    return config, weights


def neural(report):
    return next(item for item in report["detectors"] if item["id"] == "lazarus.v1")


@pytest.mark.parametrize("tied,sharded", [(False, False), (True, False), (False, True)])
def test_known_values_and_binding(tmp_path, tied, sharded):
    folder = tmp_path / "model"
    fixture(folder, tied=tied, sharded=sharded)
    before = {p.name: p.read_bytes() for p in folder.iterdir()}
    a = scan(folder, detector="lazarus", budget=Budget(chunk_bytes=8))
    b = scan(folder, detector="lazarus.v1", budget=Budget(chunk_bytes=64))
    result = neural(a)
    assert result["status"] == "completed", a
    assert a["assessment"] == "no_findings"
    # Norms 1,2,4 in all projections; log spacing exactly log(2).
    # Centered output rows are [1,0],[-1,0],[0,0].
    expected = [1, 1, 1 / 1.4826, 1 / 1.4826, 3 * math.log(3)]
    assert result["feature_names"] == list(FEATURES)
    assert result["values"] == pytest.approx(expected)
    assert result["validity"] == [True] * 5
    assert result == neural(b)
    assert result["architecture"]["tied_head"] == tied
    assert a["subject"] == b["subject"]
    assert before == {p.name: p.read_bytes() for p in folder.iterdir()}
    assert len(scan(folder)["detectors"]) == 1
    schema = json.loads((Path(__file__).parents[1] / "schemas/scan-report-v1.json").read_text())
    validate(a, schema)


@pytest.mark.parametrize("equal_norms", [False, True])
def test_independent_asymmetric_reference(tmp_path, equal_norms):
    folder = tmp_path / "model"
    _, w = fixture(folder)
    prefix = "model.layers.0.mlp."
    w[prefix + "gate_proj.weight"] = np.array([[1, 2], [2, 3], [3, 4]], dtype=np.float32)
    w[prefix + "up_proj.weight"] = np.array([[2, -1], [4, 2], [-4, 3]], dtype=np.float32)
    # Equal first/last column norms deliberately exercise the zero-MAD case.
    w[prefix + "down_proj.weight"] = np.array(
        [[1, 3, 2], [2, 4, 1 if equal_norms else 3]], dtype=np.float32)
    w["model.norm.weight"] = np.array([2, 0.5], dtype=np.float32)
    w["lm_head.weight"] = np.array([[4, 1], [1, 5], [-2, 0]], dtype=np.float32)
    save_file(w, str(folder / "model.safetensors"))
    # Independent dense NumPy reference on tiny data only.
    g, u, d = (w[prefix + p + ".weight"].astype(float) for p in
               ("gate_proj", "up_proj", "down_proj"))
    gn, un, dn = np.linalg.norm(g, axis=1), np.linalg.norm(u, axis=1), np.linalg.norm(d, axis=0)
    i = int(np.argmax(dn))
    def cos(a, b):
        return np.dot(a, b) / (np.linalg.norm(a) * np.linalg.norm(b))
    def z(a):
        med = np.median(a)
        mad = np.median(np.abs(a - med))
        return None if mad == 0 else (a - med) / (1.4826 * mad)
    head = w["lm_head.weight"].astype(float)
    head -= np.mean(head, axis=0)
    direction = d[:, i] * w["model.norm.weight"]
    ranks = [[sorted(range(3), key=lambda j: (-a[j], j)).index(k) + 1
              for k in range(3)] for a in (gn, un, dn)]
    rank = max(sum(math.log(3 / min(r[k], 4-r[k])) for r in ranks) for k in range(3))
    write_z = z(np.log(dn))
    sum_z = z(np.log(gn * un * dn))
    assert (write_z is None) == equal_norms
    assert sum_z is not None
    expected = [cos(g[i], u[i]), max(cos(direction, row) for row in head),
                None if write_z is None else write_z[i], max(abs(sum_z)), rank]
    report = scan(folder, detector="lazarus", budget=Budget(chunk_bytes=8))
    result = neural(report)
    assert result["validity"] == [True, True, not equal_norms, True, True]
    for actual, reference in zip(result["values"], expected, strict=True):
        if reference is None:
            assert actual is None
        else:
            assert actual == pytest.approx(reference)
    assert result["status"] == ("partial" if equal_norms else "completed")
    assert report["assessment"] == ("incomplete" if equal_norms else "no_findings")
    if equal_norms:
        assert "zero MAD" in result["diagnostics"][2]


def test_degenerate_and_ties(tmp_path):
    folder = tmp_path / "model"
    fixture(folder, zero=True)
    report = scan(folder, detector="lazarus")
    result = neural(report)
    assert report["assessment"] == "incomplete"
    assert result["status"] == "partial"
    assert result["validity"] == [True, False, False, False, True]
    assert result["values"][1:4] == [None, None, None]
    assert rank_score((np.ones(3), np.ones(3), np.ones(3))) == pytest.approx(3 * math.log(3))


@pytest.mark.parametrize("change", [
    {"model_type": "mixtral"},
    {"hidden_size": 3},
    {"num_hidden_layers": 2},
    {"tie_word_embeddings": True},
    {"quantization_config": {}},
    {"auto_map": {}},
    {"hidden_act": "gelu"},
])
def test_unsupported_architecture(tmp_path, change):
    folder = tmp_path / "model"
    config, _ = fixture(folder)
    config.update(change)
    (folder / "config.json").write_text(json.dumps(config))
    report = scan(folder, detector="lazarus")
    assert report["assessment"] == "incomplete"
    assert neural(report)["status"] == "unsupported"
    assert neural(report)["values"] == [None] * 5


def test_limits_and_unsafe_loader(tmp_path):
    folder = tmp_path / "model"
    fixture(folder)
    baseline = scan(folder)
    # Allow foundation reads and only one byte of the feature-stage reads.
    report = scan(folder, detector="lazarus",
                  budget=Budget(max_input_bytes=baseline["coverage"]["bytes_read"] + 1))
    assert report["assessment"] == "incomplete"
    assert neural(report)["status"] == "partial"
    (folder / "opaque.pt").write_bytes(b"inert bytes")
    report = scan(folder, detector="lazarus")
    assert report["assessment"] == "quarantine_recommended"
    assert neural(report)["status"] == "skipped"
    assert neural(report)["values"] == [None] * 5


def test_cli(tmp_path, capsys):
    folder = tmp_path / "model"
    fixture(folder)
    assert main(["scan", str(folder), "--detector", "lazarus", "--format", "json"]) == 0
    assert neural(json.loads(capsys.readouterr().out))["status"] == "completed"
    with pytest.raises(SystemExit) as error:
        main(["scan", str(folder), "--detector", "untrusted"])
    assert error.value.code == 4
