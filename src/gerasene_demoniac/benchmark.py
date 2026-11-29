"""Independent evaluator: pinned manifests, grouped splits, static workers only."""
import argparse
import math
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
import time
from importlib.metadata import version

from . import __version__, artex
from .artifacts import UnsafeArtifact, UnsupportedArtifact, strict_json
from .benchmark_metrics import summarize
from .cli import atomic_output
from .config import Budget, LimitError
from .core import canonical

VERSION = "benchmark.v1"
MAX_CASES = 1000
MAX_DOCUMENT = 32 << 20
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}")
HEX = artex.HEX
ART = artex.ART
SPLITS = ("train", "validation", "test")
MODES = ("structure", "anomaly", "lazarus")
FEATURES = ("gate_up_alignment", "token_alignment", "write_magnitude", "three_projection_sum", "rank_agreement")


class BenchmarkError(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise BenchmarkError(reason)


def match(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def fields(obj, keys):
    require(isinstance(obj, dict) and set(obj) == set(keys), "invalid_fields")


def finite(value):
    return type(value) in (int, float) and math.isfinite(value)


def pinned(raw, pin):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_DOCUMENT and
            match(HEX, pin) and artex.sha(raw) == pin, "pin_mismatch")
    return strict_json(raw)


def manifest(raw, pin):
    doc = pinned(raw, pin)
    fields(doc, ("version", "dataset_id", "dataset_version", "tier", "label_target", "samples"))
    require(doc["version"] == "1.0" and all(match(ID, doc[k]) for k in ("dataset_id","dataset_version"))
            and type(doc["tier"]) is int and 0 <= doc["tier"] <= 4, "invalid_dataset")
    require(doc["label_target"] == ("synthetic_numeric_anomaly" if doc["tier"] == 0 else "independently_labeled_backdoor"),
            "invalid_label_target")
    rows = doc["samples"]
    require(isinstance(rows, list) and 0 < len(rows) <= MAX_CASES, "invalid_samples")
    seen_ids, seen_artifacts, groups = set(), set(), {}
    split_set = set()
    for row in rows:
        fields(row, ("sample_id","artifact_id","origin","family","lineage","transformation_group",
                     "format","dtype","label","label_source","label_confidence","license","threat_family","split"))
        require(all(match(ID, row[k]) for k in ("sample_id","family","lineage","transformation_group"))
                and match(ART, row["artifact_id"]) and row["split"] in SPLITS
                and row["label"] in ("positive","negative")
                and row["label_confidence"] in ("synthetic_known","independently_verified")
                and row["format"] in ("safetensors","unsupported")
                and row["dtype"] in ("F16","BF16","F32","F64","mixed","unknown"), "invalid_sample")
        require(row["label_confidence"] == ("synthetic_known" if doc["tier"] == 0 else "independently_verified"),
                "invalid_label_confidence")
        require(all(isinstance(row[k], str) and 0 < len(row[k]) <= 512 and
                    all(32 <= ord(c) < 127 for c in row[k]) for k in ("origin","label_source","license")),
                "missing_provenance")
        require((row["label"] == "negative" and row["threat_family"] is None) or
                (row["label"] == "positive" and match(ID, row["threat_family"])), "invalid_threat_family")
        require(row["sample_id"] not in seen_ids and row["artifact_id"] not in seen_artifacts, "duplicate_sample_or_artifact")
        seen_ids.add(row["sample_id"])
        seen_artifacts.add(row["artifact_id"])
        split_set.add(row["split"])
        for key in ("family","lineage","transformation_group"):
            group = (key,row[key])
            require(group not in groups or groups[group] == row["split"], "group_leakage")
            groups[group] = row["split"]
        # Threat family separation is meaningful only for the independent tier.
        if doc["tier"] == 4 and row["threat_family"] is not None:
            group = ("threat_family",row["threat_family"])
            require(group not in groups or groups[group] == row["split"], "threat_family_leakage")
            groups[group] = row["split"]
    require(split_set == set(SPLITS), "all_three_splits_required")
    return doc


def protocol(raw, pin, dataset_pin):
    p = pinned(raw, pin)
    fields(p, ("version","dataset_sha256","scanner_version","detector","score","threshold",
               "target_fpr","seed","budget"))
    require(p["version"] == "1.0" and p["dataset_sha256"] == dataset_pin and
            p["scanner_version"] == __version__ and p["detector"] in MODES, "protocol_binding")
    scores = {"structure": ("finding_severity",), "anomaly": ("max_abs_cohort_z",), "lazarus": FEATURES}
    require(p["score"] in scores[p["detector"]] and finite(p["threshold"]) and
            finite(p["target_fpr"]) and 0 <= p["target_fpr"] <= 1 and
            type(p["seed"]) is int and 0 <= p["seed"] < 2**32, "invalid_protocol")
    require(isinstance(p["budget"], dict) and set(p["budget"]) == set(Budget().as_dict()), "invalid_budget")
    Budget(**p["budget"])
    return p


def score_report(report, p, artifact):
    # Check exact artifact binding before treating any scanner output as evidence.
    if report.get("subject", {}).get("artifact_id") != artifact:
        return None, "identity_unverified"
    if report.get("coverage", {}).get("status") != "complete":
        rules = {f.get("rule_id") for f in report.get("findings", [])}
        if rules & {"GD-FMT-001","GD-FMT-002","GD-FMT-003","GD-LOAD-001"}:
            return None, "unsupported_or_partial"
        return None, "partial"
    if report.get("scanner_version") != p["scanner_version"]:
        return None, "version_mismatch"
    expected_config = dict(p["budget"])
    if p["detector"] != "structure":
        expected_config["detector"] = p["detector"] + ".v1"
    if p["detector"] == "anomaly":
        expected_config["anomaly_review_z"] = None
    if (report.get("mode") != "static-reference-free" or
            report.get("configuration") != expected_config):
        return None, "configuration_mismatch"
    if report.get("assessment") not in ("no_findings","review_required","quarantine_recommended"):
        return None, "incomplete"
    ds = report.get("detectors", [])
    if not ds or any(d.get("status") != "completed" for d in ds):
        return None, "unsupported_or_partial"
    if p["detector"] == "structure":
        if [d["id"] for d in ds] != ["structure.v1"]:
            return None, "detector_mismatch"
        levels = {"low":3,"medium":5,"high":8}
        score = max((levels[f["severity"]] for f in report["findings"]), default=0)
    else:
        selected = [d for d in ds if d["id"] == p["detector"]+".v1"]
        if len(selected) != 1 or sorted(d["id"] for d in ds) != sorted(["structure.v1", p["detector"]+".v1"]):
            return None, "detector_mismatch"
        d = selected[0]
        if p["detector"] == "anomaly":
            values = [v for row in d["projections"] for v in row["scores"].values()]
            if not values or not all(finite(v) for v in values):
                return None, "undefined_score"
            score = max(abs(v) for v in values)
        else:
            i = FEATURES.index(p["score"])
            score = d["values"][i]
            if d.get("feature_names") != list(FEATURES) or not d["validity"][i]:
                return None, "undefined_score"
    return (float(score), "covered") if finite(score) else (None, "undefined_score")


def worker(path, p):
    budget = Budget(**p["budget"])
    started = time.monotonic()
    env = {**os.environ, "CUDA_VISIBLE_DEVICES":"", "HF_HUB_OFFLINE":"1",
           "TRANSFORMERS_OFFLINE":"1", "OMP_NUM_THREADS":"1", "OPENBLAS_NUM_THREADS":"1",
           "MKL_NUM_THREADS":"1"}
    # Trusted installed static worker only. No model loaders, shell, labels, or
    # untrusted Python path; -I ignores PYTHONPATH and cwd imports.
    with tempfile.TemporaryFile() as out:
        try:
            result = subprocess.run([sys.executable, "-I", "-m", "gerasene_demoniac.benchmark_worker",
                                     str(path), p["detector"], canonical(p["budget"]).decode("ascii")],
                                    stdout=out, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                                    env=env, timeout=budget.max_seconds+10, check=False)
        except subprocess.TimeoutExpired:
            return None, "worker_timeout", time.monotonic()-started
        if result.returncode:
            return None, "worker_failed", time.monotonic()-started
        out.seek(0)
        raw = out.read(budget.max_output_bytes+4097)
        if len(raw) > budget.max_output_bytes+4096:
            return None, "worker_output_limit", time.monotonic()-started
        try:
            return strict_json(raw), None, time.monotonic()-started
        except (UnsafeArtifact, ValueError, RecursionError):
            return None, "worker_protocol", time.monotonic()-started


def evaluate(dataset, p, root, split, *, dataset_pin, protocol_pin):
    require(split in SPLITS and platform.system() == "Linux", "linux_static_runner_required")
    root = Path(root).resolve(strict=True)
    require(root.is_dir(), "dataset_root_required")
    rows = []
    for sample in sorted(dataset["samples"], key=lambda s: s["sample_id"]):
        if sample["split"] != split:
            continue
        # Opaque, single-component sample IDs; no caller-supplied paths.
        path = root / sample["sample_id"]
        if path.is_symlink() or not path.is_dir() or path.resolve().parent != root:
            result, failure, elapsed = None, "invalid_sample_path", 0.0
        else:
            result, failure, elapsed = worker(path,p)
        row = {k:sample[k] for k in ("sample_id","artifact_id","family","lineage","transformation_group",
                                    "format","dtype","label","threat_family")}
        row.update(score=None, status=failure or "worker_protocol", wall_seconds=elapsed,
                   scan_seconds=None, peak_rss_kib=None, bytes_read=None, report_sha256=None,
                   assessment=None, coverage=None, artifact_bytes=None)
        if result is not None:
            try:
                report = result["report"]
                score,status = score_report(report,p,sample["artifact_id"])
                require(finite(result["wall_seconds"]) and result["wall_seconds"] >= 0 and
                        type(result["peak_rss_kib"]) is int and result["peak_rss_kib"] > 0, "worker_protocol")
                bound = report["subject"]["artifact_id"] == sample["artifact_id"]
                row.update(score=score,status=status, scan_seconds=result["wall_seconds"],
                           peak_rss_kib=result["peak_rss_kib"], bytes_read=report["coverage"]["bytes_read"],
                           report_sha256=artex.digest(report),
                           assessment=report["assessment"] if bound else None,
                           coverage=report["coverage"]["status"] if bound else None,
                           artifact_bytes=sum(x["size_bytes"] for x in report["files"]) if bound and report["files"] else None)
            except (KeyError, TypeError, ValueError, ArithmeticError):
                row["status"] = "worker_protocol"
                row["score"] = None
        rows.append(row)
    metrics = summarize(rows,p["threshold"],p["seed"])
    # A fixed operating point, not a test-set optimized ROC threshold.
    metrics["threshold"] = p["threshold"]
    metrics["target_fpr"] = p["target_fpr"]
    metrics["observed_fpr_meets_target"] = None if metrics["fpr"] is None else metrics["fpr"] <= p["target_fpr"]
    metrics["policy_quarantine_count"] = sum(r["assessment"] == "quarantine_recommended" for r in rows)
    status_counts = {}
    for row in rows:
        status_counts[row["status"]] = status_counts.get(row["status"], 0) + 1
    metrics["status_counts"] = status_counts
    return {"schema_version":"1.0","benchmark_id":VERSION,"dataset_id":dataset["dataset_id"],
            "dataset_version":dataset["dataset_version"],"tier":dataset["tier"],"label_target":dataset["label_target"],
            "dataset_sha256":dataset_pin,"protocol_sha256":protocol_pin,"split":split,"protocol":p,
            "environment":{"os":platform.system(),"release":platform.release(),"architecture":platform.machine(),
                           "python":platform.python_version(),"cpu_count":os.cpu_count(),"backend":"cpu",
                           "numpy":version("numpy"),"safetensors":version("safetensors"),"scanner":__version__},
            "metrics":metrics,"samples":rows,
            "limitations":["Covered-case metrics exclude abstentions; class-specific coverage and counts retained.",
                           "Fixed threshold supplied by operator; no fitting or test-set optimization.",
                           "Tier 0 measures synthetic correctness, never real-backdoor efficacy.",
                           "RSS and wall time observed per static subprocess; not OS memory isolation.",
                           "Labels, licenses, provenance and group assignments are externally asserted.",
                           "No probability calibration, localization, adapter, behavioral or Guardian efficacy measured."]}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Pinned, independent static benchmark evaluator")
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--protocol", required=True)
    parser.add_argument("--protocol-sha256", required=True)
    parser.add_argument("--root", required=True)
    parser.add_argument("--split", choices=SPLITS, required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args(argv)
    try:
        require(all("://" not in p for p in (args.manifest,args.protocol,args.root,args.output)), "local_only")
        root = Path(args.root).resolve(strict=True)
        for path in (args.manifest,args.protocol):
            require(root not in Path(path).resolve(strict=True).parents, "labels_and_protocol_must_be_external")
        d = manifest(artex.read_local(args.manifest),args.manifest_sha256)
        p = protocol(artex.read_local(args.protocol),args.protocol_sha256,args.manifest_sha256)
        report = evaluate(d,p,root,args.split,dataset_pin=args.manifest_sha256,protocol_pin=args.protocol_sha256)
        output = canonical(report)+b"\n"
        require(len(output) <= MAX_DOCUMENT, "output_limit")
        atomic_output(root,args.output,output,protected=(args.manifest,args.protocol))
    except (BenchmarkError, artex.ExportError, UnsafeArtifact, UnsupportedArtifact, LimitError,
            OSError, ValueError, TypeError, ArithmeticError):
        print("Benchmark refused: invalid pin, split, manifest, protocol, path or resource budget.",file=sys.stderr)
        return 4
    print(f"Evaluated {len(report['samples'])} samples; see report for coverage and limitations.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
