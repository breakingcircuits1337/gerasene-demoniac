"""Independent tiny numerical controls for experimental anomaly evidence."""
import json
import math
from pathlib import Path

import numpy as np
import pytest
from jsonschema import validate
from safetensors.numpy import save_file

from gerasene_demoniac.anomaly import METRICS, cohort_scores, describe
from gerasene_demoniac.cli import main
from gerasene_demoniac.config import Budget, Meter
from gerasene_demoniac.scanner import scan


class ArrayReader:
    def __init__(self, array):
        self.array = np.asarray(array, dtype=np.float64)

    def row(self, index, width):
        assert width == self.array.shape[1]
        return self.array[index].copy()


@pytest.mark.parametrize("matrix", [[[3, 0], [0, 4]], [[1, 2], [3, 4]], [[1, 0, 0], [0, 0, 0]]])
def test_descriptors_against_dense_reference(matrix):
    a = np.asarray(matrix, dtype=np.float64)
    raw, distribution = describe(ArrayReader(a), *a.shape, Meter(Budget(chunk_bytes=8)))
    e = np.sum(a * a)
    singular = np.linalg.svd(a, compute_uv=False)
    stable = e / singular[0] ** 2
    assert raw["log_rms"] == pytest.approx(math.log(np.sqrt(e / a.size)))
    assert raw["row_energy_max_fraction"] == pytest.approx(np.max(np.sum(a*a, axis=1)) / e)
    assert raw["column_energy_max_fraction"] == pytest.approx(np.max(np.sum(a*a, axis=0)) / e)
    assert raw["stable_rank_lower"] <= stable + 1e-12
    assert raw["stable_rank_upper"] >= stable - 1e-12
    if a.shape == (2, 2) and a[0, 1] == a[1, 0] == 0:
        assert raw["stable_rank_lower"] == pytest.approx(25 / 16)
        assert raw["stable_rank_upper"] == pytest.approx(25 / 16)
    assert distribution["zero_rows"] == int(np.count_nonzero(np.all(a == 0, axis=1)))
    assert distribution["zero_columns"] == int(np.count_nonzero(np.all(a == 0, axis=0)))


def test_zero_and_benign_scaling():
    a = np.array([[1, 2], [3, 4]], dtype=float)
    meter = Meter(Budget(chunk_bytes=8))
    raw, _ = describe(ArrayReader(a), *a.shape, meter)
    scaled, _ = describe(ArrayReader(a * 10), *a.shape, meter)
    assert scaled["log_rms"] - raw["log_rms"] == pytest.approx(math.log(10))
    for key in METRICS[1:]:
        assert scaled[key] == pytest.approx(raw[key])
    raw, info = describe(ArrayReader(np.zeros((2, 3))), 2, 3, meter)
    assert all(v is None for v in raw.values())
    assert info["zero_matrix"]


def test_cohort_math_and_abstention():
    def member(value, role="gate_proj", dtype="F32"):
        return {"role": role, "shape": [2, 2], "dtype": dtype,
                "metrics": dict.fromkeys(METRICS, value),
                "scores": dict.fromkeys(METRICS), "score_status": {}}
    rows = [member(x) for x in (1, 2, 3, 8)]
    rows += [member(4, "up_proj") for _ in range(4)]
    rows += [member(5, dtype="F16")]
    missing = [member(x, "down_proj") for x in (1, 2, 3, None)]
    rows += missing
    cohort_scores(rows)
    assert rows[3]["scores"]["log_rms"] == pytest.approx(5.5 / 1.4826)
    assert rows[4]["score_status"]["log_rms"] == "zero_mad"
    assert rows[4]["scores"]["log_rms"] is None
    assert rows[8]["score_status"]["log_rms"] == "insufficient_cohort"
    assert missing[0]["score_status"]["log_rms"] == "missing_metric"


def fixture(folder, *, factors=(1, 2, 3, 8), scale=1, sharded=False, missing=False,
            model_type="llama", nonfinite=False):
    folder.mkdir()
    config = {"model_type": model_type, "hidden_act": "silu", "hidden_size": 2,
              "intermediate_size": 2, "vocab_size": 3, "num_hidden_layers": len(factors),
              "tie_word_embeddings": False}
    (folder / "config.json").write_text(json.dumps(config))
    weights = {}
    for i, factor in enumerate(factors):
        for role in ("gate_proj", "up_proj", "down_proj"):
            if missing and i == 0 and role == "gate_proj":
                continue
            a = np.diag([factor, 1]).astype(np.float32) * scale
            if nonfinite and i == 0 and role == "gate_proj":
                a[0, 0] = np.nan
            weights[f"model.layers.{i}.mlp.{role}.weight"] = a
    weights["model.norm.weight"] = np.ones(2, dtype=np.float32)
    weights["lm_head.weight"] = np.ones((3, 2), dtype=np.float32)
    if sharded:
        mapping = {}
        for i, (key, tensor) in enumerate(weights.items()):
            name = f"part-{i}.safetensors"
            save_file({key: tensor}, str(folder / name))
            mapping[key] = name
        (folder / "model.safetensors.index.json").write_text(json.dumps({"weight_map": mapping}))
    else:
        save_file(weights, str(folder / "model.safetensors"))


def anomaly(report):
    return next(x for x in report["detectors"] if x["id"] == "anomaly.v1")


@pytest.mark.parametrize("sharded", [False, True])
def test_scan_policy_schema_and_read_only(tmp_path, sharded):
    folder = tmp_path / "model"
    fixture(folder, sharded=sharded)
    before = {p.name: p.read_bytes() for p in folder.iterdir()}
    a = scan(folder, detector="anomaly", budget=Budget(chunk_bytes=8))
    b = scan(folder, detector="anomaly.v1", budget=Budget(chunk_bytes=64))
    assert a["assessment"] == "no_findings"
    assert anomaly(a)["status"] == "completed", anomaly(a)
    assert anomaly(a) == anomaly(b)
    assert len(anomaly(a)["projections"]) == 12
    assert len(anomaly(a)["cohorts"]) == 3
    assert a["findings"] == []
    assert a["subject"] == b["subject"]
    review = scan(folder, detector="anomaly", anomaly_review_z=1)
    assert review["assessment"] == "review_required"
    assert review["findings"] and all(f["severity"] == "low" for f in review["findings"])
    assert len(scan(folder)["detectors"]) == 1
    assert before == {p.name: p.read_bytes() for p in folder.iterdir()}
    schema = json.loads((Path(__file__).parents[1] / "schemas/scan-report-v1.json").read_text())
    validate(a, schema)
    validate(review, schema)


def test_uniform_model_rescaling_control(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    fixture(a)
    fixture(b, scale=4)
    x, y = anomaly(scan(a, detector="anomaly")), anomaly(scan(b, detector="anomaly"))
    for left, right in zip(x["projections"], y["projections"], strict=True):
        assert left["scores"] == pytest.approx(right["scores"])
        assert right["metrics"]["log_rms"] - left["metrics"]["log_rms"] == pytest.approx(math.log(4))


@pytest.mark.parametrize("kwargs,expected", [
    ({"factors": (1, 2)}, "partial"),
    ({"factors": (1, 1, 1, 1)}, "partial"),
    ({"missing": True}, "unsupported"),
    ({"model_type": "mixtral"}, "unsupported"),
    ({"nonfinite": True}, "partial"),
])
def test_abstention(tmp_path, kwargs, expected):
    folder = tmp_path / "model"
    fixture(folder, **kwargs)
    report = scan(folder, detector="anomaly")
    assert report["assessment"] == "incomplete"
    assert anomaly(report)["status"] == expected


def test_budget_and_unsafe_input(tmp_path):
    folder = tmp_path / "model"
    fixture(folder)
    baseline = scan(folder)
    report = scan(folder, detector="anomaly",
                  budget=Budget(max_input_bytes=baseline["coverage"]["bytes_read"] + 1))
    assert report["assessment"] == "incomplete"
    assert anomaly(report)["status"] == "partial"
    assert anomaly(report)["projections"] == []
    (folder / "opaque.pt").write_bytes(b"inert fixture")
    report = scan(folder, detector="anomaly", anomaly_review_z=1)
    assert report["assessment"] == "quarantine_recommended"
    assert anomaly(report)["status"] == "skipped"
    assert not anomaly(report)["projections"]


def test_mutation_discards_evidence(tmp_path, monkeypatch):
    from gerasene_demoniac import anomaly as module
    folder = tmp_path / "model"
    fixture(folder)
    original = module.describe
    def mutate(*args):
        out = original(*args)
        with (folder / "model.safetensors").open("ab") as stream:
            stream.write(b"x")
        return out
    monkeypatch.setattr(module, "describe", mutate)
    report = scan(folder, detector="anomaly")
    assert report["assessment"] == "quarantine_recommended"
    assert report["subject"]["artifact_id"] is None
    assert not anomaly(report)["projections"]


def test_cli_and_invalid_policy(tmp_path, capsys):
    folder = tmp_path / "model"
    fixture(folder)
    assert main(["scan", str(folder), "--detector", "anomaly", "--format", "json"]) == 0
    assert anomaly(json.loads(capsys.readouterr().out))["status"] == "completed"
    for threshold in ("nan", "inf", "0", "-1"):
        assert main(["scan", str(folder), "--detector", "anomaly", "--anomaly-review-z", threshold]) == 4
    assert main(["scan", str(folder), "--anomaly-review-z", "1"]) == 4
