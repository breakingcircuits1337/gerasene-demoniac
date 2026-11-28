import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import subprocess

import pytest
from jsonschema import validate

from gerasene_demoniac.artifacts import inventory, intake, open_artifact, UnsafeArtifact
from gerasene_demoniac.cli import main, atomic_output
from gerasene_demoniac.config import Budget, Meter
from gerasene_demoniac.core import ScanContext, Status, run_detectors, canonical
from gerasene_demoniac.scanner import scan


def raw_file(path, header, data=b""):
    if not isinstance(header, bytes):
        header = json.dumps(header).encode()
    path.write_bytes(struct.pack("<Q", len(header)) + header + data)
    return path


def tensor_file(path, name="weight", values=(1., 2., 3., 4.)):
    return raw_file(path, {name: {"dtype": "F32", "shape": [len(values)],
                                  "data_offsets": [0, len(values)*4]}},
                    struct.pack("<" + "f"*len(values), *values))


def test_clean_and_deterministic(tmp_path):
    path = tensor_file(tmp_path / "model.safetensors")
    original = path.read_bytes()
    a = scan(path, budget=Budget(chunk_bytes=8))
    b = scan(path, budget=Budget(chunk_bytes=32))
    assert a["assessment"] == "no_findings", a
    assert a["coverage"]["status"] == "complete"
    assert a["tensors"] == b["tensors"]
    assert a["subject"] == b["subject"]
    assert a["files"][0]["sha256"] == hashlib.sha256(original).hexdigest()
    stats = a["tensors"][0]["statistics"]
    assert (stats["mean"], stats["variance"], stats["min"], stats["max"]) == (2.5, 1.25, 1, 4)
    assert scan(path, budget=Budget(chunk_bytes=8)) == a
    assert path.read_bytes() == original
    assert scan(path, inspect=True)["coverage"]["tensors_with_statistics"] == 0
    schema = json.loads((Path(__file__).parents[1] / "schemas/scan-report-v1.json").read_text())
    validate(a, schema)
    tensor_file(path, values=(1., 2., 3., 5.))
    assert scan(path)["subject"] != a["subject"]


def test_nonfinite_and_empty(tmp_path):
    path = tensor_file(tmp_path / "model.safetensors", values=(1., float("nan"), float("inf")))
    report = scan(path)
    assert report["assessment"] == "review_required", report
    assert report["tensors"][0]["statistics"]["nonfinite_count"] == 2
    canonical(report)
    tensor_file(path, values=())
    report = scan(path)
    assert report["tensors"][0]["statistics"]["mean"] is None


@pytest.mark.parametrize("header,data", [
    (b"{", b""),
    (b'{"x":{},"x":{}}', b""),
    ({"x":{"dtype":"F32","shape":[-1],"data_offsets":[0,0]}}, b""),
    ({"x":{"dtype":"F32","shape":[2**62,4],"data_offsets":[0,0]}}, b""),
    ({"x":{"dtype":"F32","shape":[1],"data_offsets":[0,3]}}, b"000"),
    ({"x":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}, b"00"),
    ({"x":{"dtype":"F32","shape":[1],"data_offsets":[0,4]},
      "y":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}, b"0000"),
    ({"x":{"dtype":"F32","shape":[1],"data_offsets":[4,8]}}, b"00000000"),
])
def test_malformed(tmp_path, header, data):
    path = raw_file(tmp_path / "bad.safetensors", header, data)
    report = scan(path)
    assert report["assessment"] == "quarantine_recommended", report
    assert report["coverage"]["status"] == "partial"


def test_header_limits_and_dtype(tmp_path):
    path = tmp_path / "bad.safetensors"
    path.write_bytes(struct.pack("<Q", 1 << 30))
    assert scan(path)["assessment"] == "incomplete"
    raw_file(path, {"x":{"dtype":"UNKNOWN","shape":[1],"data_offsets":[0,1]}}, b"0")
    assert scan(path)["assessment"] == "incomplete"
    path.write_bytes(b"123")
    assert scan(path)["assessment"] == "quarantine_recommended"


def test_shards(tmp_path):
    tensor_file(tmp_path / "a.safetensors", "a")
    tensor_file(tmp_path / "b.safetensors", "b")
    index = tmp_path / "model.safetensors.index.json"
    index.write_text(json.dumps({"weight_map":{"a":"a.safetensors","b":"b.safetensors"}}))
    assert scan(tmp_path)["assessment"] == "no_findings"
    index.write_text(json.dumps({"weight_map":{"a":"../a.safetensors","b":"b.safetensors"}}))
    assert scan(tmp_path)["assessment"] == "quarantine_recommended"
    index.write_text(json.dumps({"weight_map":{"a":"missing.safetensors","b":"b.safetensors"}}))
    assert scan(tmp_path)["assessment"] == "quarantine_recommended"
    index.write_text('{"weight_map":{"a":"a.safetensors","a":"b.safetensors"}}')
    assert scan(tmp_path)["assessment"] == "quarantine_recommended"
    tensor_file(tmp_path / "b.safetensors", "a")
    assert any(f["rule_id"] == "GD-SHARD-002" for f in scan(tmp_path)["findings"])


def test_no_execution_or_network(tmp_path, monkeypatch):
    tensor_file(tmp_path / "ok.safetensors")
    (tmp_path / "opaque.pt").write_bytes(b"not a pickle")
    (tmp_path / "opaque.bin").write_bytes(b"not a model")
    (tmp_path / "model.py").write_text("# inert fixture; never imported")
    def forbidden(*args, **kwargs):
        pytest.fail("unexpected external action")
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    report = scan(tmp_path)
    assert report["assessment"] == "quarantine_recommended"
    assert sum(f["rule_id"] == "GD-LOAD-001" for f in report["findings"]) == 3


def test_paths_and_limits(tmp_path):
    path = tensor_file(tmp_path / "model.safetensors")
    (tmp_path / "link").symlink_to(path)
    os.mkfifo(tmp_path / "fifo")
    assert scan(tmp_path)["assessment"] == "quarantine_recommended"
    assert scan(tmp_path / "link")["assessment"] == "quarantine_recommended"
    assert scan(tmp_path, budget=Budget(max_files=1))["assessment"] == "incomplete"
    assert scan(path, budget=Budget(max_input_bytes=10))["assessment"] == "incomplete"
    child = tmp_path / "child"
    child.mkdir()
    assert scan(tmp_path, budget=Budget(max_depth=0))["coverage"]["status"] == "partial"


def test_changed_file(tmp_path):
    path = tensor_file(tmp_path / "model.safetensors")
    with intake(path) as (root, single):
        entries, _ = inventory(root, single, Meter(Budget()))
        with pytest.raises(UnsafeArtifact):
            with open_artifact(root, single, entries[single]):
                path.write_bytes(b"changed")


def test_cli(tmp_path, capsys):
    folder = tmp_path / "inputs"
    folder.mkdir()
    path = tensor_file(folder / "model.safetensors")
    out = tmp_path / "report.json"
    assert main(["scan", str(folder), "--output", str(out)]) == 0
    assert json.loads(out.read_text())["assessment"] == "no_findings"
    assert main(["scan", str(folder), "--output", str(out)]) == 4
    assert main(["scan", str(folder), "--output", str(folder / "report.json")]) == 4
    alias = tmp_path / "alias"
    os.link(path, alias)
    with pytest.raises(ValueError):
        atomic_output(path, alias, b"invalid")
    assert main(["scan", str(path), "--max-input-bytes", "1"]) == 3
    tensor_file(path, values=(float("nan"),))
    assert main(["scan", str(path)]) == 1
    path.write_bytes(b"invalid")
    assert main(["scan", str(path)]) == 2
    with pytest.raises(SystemExit) as err:
        main(["invalid"])
    assert err.value.code == 4
    assert capsys.readouterr().out


def test_detector_abstention_and_error():
    class Broken:
        detector_id = "broken.v1"
        version = "1"
        def supports(self, context):
            return True
        def scan(self, context):
            raise ValueError("inert fixture")
    context = ScanContext((), ())
    assert run_detectors(context)[0].status == Status.UNSUPPORTED
    assert run_detectors(context, (Broken(),))[0].status == Status.ERROR


def test_platform_and_missing_dependency(tmp_path, monkeypatch):
    import builtins
    from gerasene_demoniac import artifacts
    path = tensor_file(tmp_path / "model.safetensors")
    original_import = builtins.__import__
    def without_safetensors(name, *args, **kwargs):
        if name == "safetensors":
            raise ImportError("fixture")
        return original_import(name, *args, **kwargs)
    monkeypatch.setattr(builtins, "__import__", without_safetensors)
    assert scan(path)["assessment"] == "incomplete"
    monkeypatch.setattr(artifacts, "supported_platform", lambda: False)
    assert scan(path)["assessment"] == "incomplete"
