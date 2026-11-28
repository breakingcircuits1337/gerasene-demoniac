"""Synthetic reference comparison and trust-boundary regression tests."""
import hashlib
import json
from pathlib import Path

import numpy as np
import pytest
from jsonschema import validate
from safetensors.numpy import save_file

from gerasene_demoniac.cli import main
from gerasene_demoniac.config import Budget
from gerasene_demoniac.differential import compare


def checkpoint(folder, weights, *, model_type="llama", tokenizer="{}"):
    folder.mkdir()
    (folder / "config.json").write_text(json.dumps({"model_type": model_type}))
    (folder / "tokenizer.json").write_text(tokenizer)
    save_file(weights, str(folder / "model.safetensors"))


def pair(tmp_path, candidate=None, reference=None, **config):
    ref = tmp_path / "reference"
    cand = tmp_path / "candidate"
    if reference is None:
        reference = {"layer.weight": np.array([[1, 2], [3, 4]], dtype=np.float32)}
    if candidate is None:
        candidate = reference
    checkpoint(ref, reference)
    checkpoint(cand, candidate, **config)
    rows = [{"path": p.name, "size_bytes": p.stat().st_size,
             "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
            for p in sorted(ref.iterdir())]
    manifest = tmp_path / "trusted.json"
    manifest.write_text(json.dumps({"version": "1.0", "source": "test/reference",
                                    "revision": "fixture-v1", "files": rows}))
    pin = hashlib.sha256(manifest.read_bytes()).hexdigest()
    return cand, ref, manifest, pin


def test_identical_and_schema(tmp_path):
    args = pair(tmp_path)
    before = {p: p.read_bytes() for root in args[:2] for p in root.iterdir()}
    result = compare(*args)
    assert result["assessment"] == "no_findings"
    assert result["reference"]["verified"]
    assert result["subject"]["artifact_id"] == result["reference"]["artifact_id"]
    assert result["coverage"]["status"] == "complete"
    assert result["tensors"][0]["metrics"]["bit_changed"] == 0
    assert result["tensors"][0]["metrics"]["numeric_status"] == "not_requested"
    assert before == {p: p.read_bytes() for root in args[:2] for p in root.iterdir()}
    schema = json.loads((Path(__file__).parents[1] / "schemas/differential-report-v1.json").read_text())
    validate(result, schema)


@pytest.mark.parametrize("chunk", [8, 64])
def test_numeric_delta_and_release_policy(tmp_path, chunk):
    args = pair(tmp_path, candidate={"layer.weight": np.array([[1, 4], [3, 1]], dtype=np.float32)})
    result = compare(*args, mode="base", derivation="fine-tune", metric_mode="numeric",
                     budget=Budget(chunk_bytes=chunk))
    metrics = result["tensors"][0]["metrics"]
    assert result["assessment"] == "review_required"
    assert result["coverage"]["status"] == "complete"
    assert metrics["bit_changed"] == metrics["numeric_changed"] == 2
    assert metrics["l2_delta"] == pytest.approx(np.sqrt(13))
    assert metrics["reference_l2"] == pytest.approx(np.sqrt(30))
    assert metrics["relative_l2"] == pytest.approx(np.sqrt(13 / 30))
    assert metrics["max_abs_delta"] == 3
    assert compare(*args)["assessment"] == "quarantine_recommended"


def test_broad_change_is_review_not_attribution(tmp_path):
    args = pair(tmp_path, candidate={"layer.weight": np.ones((2, 2), dtype=np.float32) * 9})
    result = compare(*args, mode="base", derivation="merge", metric_mode="numeric")
    assert result["assessment"] == "review_required"
    assert result["tensors"][0]["metrics"]["numeric_changed"] == 4


@pytest.mark.parametrize("kind", ["manifest", "reference", "extra"])
def test_reference_tampering(tmp_path, kind):
    args = pair(tmp_path)
    if kind == "manifest":
        args[2].write_text("{}")
    elif kind == "reference":
        (args[1] / "tokenizer.json").write_text("changed")
    else:
        (args[1] / "extra.txt").write_text("changed")
    result = compare(*args)
    assert result["assessment"] == "quarantine_recommended"
    assert not result["reference"]["verified"]
    assert not result["tensors"]


@pytest.mark.parametrize("kind", ["shape", "dtype", "missing", "tokenizer", "model_type"])
def test_incompatible_abstains(tmp_path, kind):
    candidate = {"layer.weight": np.ones((2, 2), dtype=np.float32)}
    cfg = {}
    if kind == "shape":
        candidate["layer.weight"] = np.ones((1, 4), dtype=np.float32)
    elif kind == "dtype":
        candidate["layer.weight"] = np.ones((2, 2), dtype=np.float16)
    elif kind == "missing":
        candidate = {"other.weight": candidate["layer.weight"]}
    elif kind == "tokenizer":
        cfg["tokenizer"] = '{"changed":true}'
    else:
        cfg["model_type"] = "mistral"
    args = pair(tmp_path, candidate=candidate, **cfg)
    result = compare(*args, mode="base", derivation="other")
    assert result["assessment"] == "incomplete"
    assert result["coverage"]["tensors_compared"] == 0
    assert all(row["metrics"] is None for row in result["tensors"])


def test_signed_zero_and_zero_baseline(tmp_path):
    args = pair(tmp_path, candidate={"layer.weight": np.array([-0.0, 1.0], dtype=np.float32)},
                reference={"layer.weight": np.zeros(2, dtype=np.float32)})
    result = compare(*args, mode="base", derivation="other", metric_mode="numeric")
    metrics = result["tensors"][0]["metrics"]
    assert metrics["bit_changed"] == 2
    assert metrics["numeric_changed"] == 1
    assert metrics["relative_l2"] is None
    assert metrics["numeric_status"] == "zero_baseline"


def test_nonfinite_abstains(tmp_path):
    args = pair(tmp_path, candidate={"layer.weight": np.array([[1, 2], [3, np.nan]], dtype=np.float32)})
    result = compare(*args, mode="base", derivation="other", metric_mode="numeric")
    assert result["assessment"] == "incomplete"
    metrics = result["tensors"][0]["metrics"]
    assert metrics["nonfinite_pairs"] == 1
    assert metrics["l2_delta"] is None
    assert metrics["numeric_status"] == "invalid"


def test_unsafe_and_budget(tmp_path):
    args = pair(tmp_path)
    assert compare(*args, budget=Budget(max_input_bytes=10))["assessment"] == "incomplete"
    (args[0] / "link").symlink_to(args[1] / "tokenizer.json")
    assert compare(*args)["assessment"] == "quarantine_recommended"


def test_cli_and_protected_paths(tmp_path, capsys):
    cand, ref, manifest, pin = pair(tmp_path)
    argv = ["compare", str(cand), "--reference", str(ref), "--reference-manifest",
            str(manifest), "--manifest-sha256", pin, "--format", "json"]
    assert main(argv) == 0
    assert json.loads(capsys.readouterr().out)["reference"]["verified"]
    assert main(argv + ["--output", str(ref / "report.json")]) == 4
    assert not (ref / "report.json").exists()
    assert main(argv + ["--output", str(tmp_path / "report.json")]) == 0
    assert (tmp_path / "report.json").is_file()
    with pytest.raises(ValueError):
        compare(cand, ref, ref / "manifest.json", pin)
    with pytest.raises(ValueError):
        compare(cand, ref, manifest, pin, mode="base")
