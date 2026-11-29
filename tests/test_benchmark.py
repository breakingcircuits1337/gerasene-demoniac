"""Independent metrics, leakage validation and real static subprocess benchmark."""
import copy
import json
from pathlib import Path
import runpy

import pytest
from jsonschema import validate

from gerasene_demoniac import artex, benchmark as b
from gerasene_demoniac.benchmark_metrics import ranking, summarize, wilson
from gerasene_demoniac.core import canonical

ROOT = Path(__file__).parents[1]


def dataset(tmp_path):
    dest = tmp_path / "fixture"
    runpy.run_path(str(ROOT / "benchmarks/generate_tier0.py"))["generate"](dest)
    m, p = (dest / "manifest.json").read_bytes(), (dest / "protocol.json").read_bytes()
    return dest, m, p


def row(label, score, family):
    return {"label":label,"score":score,"family":family}


def test_independent_known_metrics_and_abstention():
    rows = [row("positive", 0.9,"a"),row("negative",0.8,"a"),
            row("positive",0.7,"b"),row("negative",0.1,"b"),
            row("positive",None,"c"),row("negative",None,"c")]
    m = summarize(rows,0.8)
    assert m["confusion"] == {"tp":1,"fp":1,"tn":1,"fn":1,
                              "abstained_positive":1,"abstained_negative":1}
    assert m["coverage"] == pytest.approx(2/3)
    assert m["tpr"] == m["fpr"] == m["precision"] == m["f1"] == 0.5
    assert m["positive_detection_fraction_all"] == pytest.approx(1/3)
    assert m["auroc"] == 0.75
    assert m["auprc_average_precision"] == pytest.approx((1+2/3)/2)
    assert m == summarize(rows,0.8)
    assert wilson(0,0) is None
    assert wilson(5,10) == pytest.approx([0.236593,0.763407],abs=1e-6)


def test_ties_and_empty_classes():
    assert ranking([row("positive",1,"a"),row("negative",1,"b")]) == {
        "auroc":0.5,"auprc_average_precision":0.5}
    m = summarize([row("positive",None,"a")],1)
    assert m["coverage"] == 0 and m["auroc"] is None and m["tpr"] is None
    assert m["positive_detection_fraction_all"] == 0
    assert m["family_bootstrap_95"]["coverage"] is None
    assert summarize([],1)["coverage"] is None


@pytest.mark.parametrize("field", ["family","lineage","transformation_group","artifact_id","sample_id"])
def test_leakage_rejection(tmp_path,field):
    _, raw, _ = dataset(tmp_path)
    m = json.loads(raw)
    m["samples"][-1][field] = m["samples"][0][field]
    modified = canonical(m)
    with pytest.raises(b.BenchmarkError):
        b.manifest(modified,artex.sha(modified))


def test_manifest_pins_and_frozen_protocol(tmp_path):
    _, raw, proto = dataset(tmp_path)
    d = b.manifest(raw,artex.sha(raw))
    p = b.protocol(proto,artex.sha(proto),artex.sha(raw))
    assert d["tier"] == 0 and p["threshold"] == 5
    with pytest.raises(b.BenchmarkError):
        b.manifest(raw,"0"*64)
    q = json.loads(proto)
    q["threshold"] = 4
    with pytest.raises(b.BenchmarkError):
        b.protocol(canonical(q),artex.sha(proto),artex.sha(raw))
    q["scanner_version"] = "0.0.0"
    with pytest.raises(b.BenchmarkError):
        b.protocol(canonical(q),artex.sha(canonical(q)),artex.sha(raw))
    d["tier"] = 4
    d["label_target"] = "independently_labeled_backdoor"
    for s in d["samples"]:
        s["label_confidence"] = "independently_verified"
    with pytest.raises(b.BenchmarkError,match="threat_family_leakage"):
        b.manifest(canonical(d),artex.digest(d))


def test_real_subprocess_and_schema(tmp_path):
    dest, raw, proto = dataset(tmp_path)
    dp, pp = artex.sha(raw), artex.sha(proto)
    d,p = b.manifest(raw,dp),b.protocol(proto,pp,dp)
    before = {f:f.read_bytes() for f in (dest/"samples").rglob("*") if f.is_file()}
    result = b.evaluate(d,p,dest/"samples","test",dataset_pin=dp,protocol_pin=pp)
    assert result["tier"] == 0 and len(result["samples"]) == 8
    assert result["metrics"]["confusion"] == {"tp":2,"fp":0,"tn":4,"fn":0,
                                               "abstained_positive":0,"abstained_negative":2},result
    assert result["metrics"]["coverage"] == .75
    assert result["metrics"]["auroc"] == 1
    assert all(s["peak_rss_kib"] > 0 and s["bytes_read"] > 0 for s in result["samples"])
    assert before == {f:f.read_bytes() for f in before}
    for obj, name in ((d,"manifest"),(p,"protocol"),(result,"report")):
        validate(obj,json.loads((ROOT/"schemas"/f"benchmark-{name}-v1.json").read_text()))


def test_no_score_on_partial_or_mismatched_identity(tmp_path):
    dest, raw, proto = dataset(tmp_path)
    p = b.protocol(proto,artex.sha(proto),artex.sha(raw))
    d = json.loads(raw)
    sample = d["samples"][0]
    report = {"subject":{"artifact_id":sample["artifact_id"]},"coverage":{"status":"partial"},
              "scanner_version":p["scanner_version"],"assessment":"quarantine_recommended"}
    assert b.score_report(report,p,sample["artifact_id"]) == (None,"partial")
    report["subject"]["artifact_id"] = None
    assert b.score_report(report,p,sample["artifact_id"]) == (None,"identity_unverified")
    assert dest.exists()


def test_labels_not_passed_to_worker(tmp_path,monkeypatch):
    dest, raw, proto = dataset(tmp_path)
    dp,pp = artex.sha(raw),artex.sha(proto)
    d,p = b.manifest(raw,dp),b.protocol(proto,pp,dp)
    called = []
    def fake(path, protocol):
        called.append(path.name)
        assert "samples" not in protocol and "label" not in protocol
        return None,"worker_timeout",1.
    monkeypatch.setattr(b,"worker",fake)
    result = b.evaluate(d,p,dest/"samples","validation",dataset_pin=dp,protocol_pin=pp)
    assert len(called) == 4 and result["metrics"]["coverage"] == 0
    assert result["metrics"]["confusion"]["abstained_positive"] == 1


def test_cli_output_and_external_labels(tmp_path,monkeypatch):
    dest, raw, proto = dataset(tmp_path)
    monkeypatch.setattr(b,"worker",lambda *_:(None,"worker_timeout",1.))
    out = dest/"report.json"
    args = ["--manifest",str(dest/"manifest.json"),"--manifest-sha256",artex.sha(raw),
            "--protocol",str(dest/"protocol.json"),"--protocol-sha256",artex.sha(proto),
            "--root",str(dest/"samples"),"--split","test","--output",str(out)]
    assert b.main(args) == 0
    assert b.main(args) == 4
    assert b.main(args[:-1]+[str(dest/"samples"/"bad.json")]) == 4
    assert not (dest/"samples"/"bad.json").exists()
    nested = dest/"samples"/"labels.json"
    nested.write_bytes(raw)
    wrong = copy.copy(args)
    wrong[1] = str(nested)
    wrong[-1] = str(dest/"new.json")
    assert b.main(wrong) == 4


def test_missing_sample_retained_in_coverage(tmp_path,monkeypatch):
    dest, raw, proto = dataset(tmp_path)
    dp,pp = artex.sha(raw),artex.sha(proto)
    d,p = b.manifest(raw,dp),b.protocol(proto,pp,dp)
    missing = dest/"samples"/"s0008"
    (missing/"model.safetensors").unlink()
    missing.rmdir()
    monkeypatch.setattr(b,"worker",lambda *_:(None,"worker_timeout",1.))
    result = b.evaluate(d,p,dest/"samples","test",dataset_pin=dp,protocol_pin=pp)
    assert len(result["samples"]) == 8
    assert result["metrics"]["status_counts"] == {"invalid_sample_path":1,"worker_timeout":7}
    assert result["metrics"]["coverage"] == 0
