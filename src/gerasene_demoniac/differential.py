"""Offline reference comparisons; independently pinned manifest, no model loading."""
from contextlib import ExitStack
import hashlib
import math
from pathlib import Path, PurePosixPath
import re

import numpy as np

from . import __version__
from .artifacts import (DTYPES, FLOAT_FORMATS, UnsafeArtifact, UnsupportedArtifact,
                        hash_stream, intake, inventory, open_artifact, read_header,
                        read_index, safe_parts, strict_json)
from .config import Budget, LimitError, Meter
from .core import assess, canonical, finding
from .scanner import CODE, UNSAFE, UNSUPPORTED


def sha256(value):
    return hashlib.sha256(value).hexdigest()


def digest_manifest(rows):
    return "sha256:" + sha256(canonical(rows))


def within(path, root):
    p, r = Path(path).resolve(), Path(root).resolve()
    return p == r or r in p.parents


def verify_manifest(path, expected_digest, meter):
    if not re.fullmatch(r"[0-9a-f]{64}", expected_digest):
        raise ValueError("manifest SHA-256 must be 64 lowercase hex characters")
    with intake(path) as (root, single):
        if single is None:
            raise ValueError("manifest must be a regular file")
        entries, rejected = inventory(root, single, meter)
        if rejected:
            raise UnsafeArtifact("unsafe manifest")
        expected = entries[single]
        if expected[3] > meter.budget.max_header_bytes:
            raise LimitError("reference manifest exceeds metadata limit")
        with open_artifact(root, single, expected) as stream:
            raw = meter.read(stream, expected[3])
        if len(raw) != expected[3] or sha256(raw) != expected_digest:
            raise UnsafeArtifact("reference manifest pin mismatch")
        obj = strict_json(raw)
    if (not isinstance(obj, dict) or set(obj) != {"version", "source", "revision", "files"}
            or obj["version"] != "1.0"):
        raise UnsafeArtifact("invalid reference manifest")
    for key in ("source", "revision"):
        if not isinstance(obj[key], str) or not 0 < len(obj[key]) <= 512:
            raise UnsafeArtifact("invalid reference identity metadata")
    rows = obj["files"]
    if not isinstance(rows, list) or not 0 < len(rows) <= meter.budget.max_files:
        raise UnsafeArtifact("invalid reference file inventory")
    seen = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"path", "size_bytes", "sha256"}:
            raise UnsafeArtifact("invalid manifest entry")
        safe_parts(row["path"])
        if (row["path"] in seen or type(row["size_bytes"]) is not int
                or row["size_bytes"] < 0 or not isinstance(row["sha256"], str)
                or not re.fullmatch(r"[0-9a-f]{64}", row["sha256"])):
            raise UnsafeArtifact("invalid or duplicate manifest entry")
        seen.add(row["path"])
    return obj, sorted(rows, key=lambda row: row["path"])


def snapshot(root, single, meter):
    if single is not None:
        raise UnsupportedArtifact("checkpoint directory required")
    entries, rejected = inventory(root, single, meter)
    if rejected:
        raise UnsafeArtifact("symlink or special file in checkpoint")
    rows, specs, shards, indexes = [], {}, {}, {}
    for path, expected in entries.items():
        suffix = PurePosixPath(path).suffix.lower()
        if suffix in UNSAFE or suffix in CODE:
            raise UnsafeArtifact("unsafe serialization or executable in checkpoint")
        if suffix in UNSUPPORTED:
            raise UnsupportedArtifact("unsupported checkpoint format")
        with open_artifact(root, path, expected) as stream:
            rows.append({"path": path, "size_bytes": expected[3],
                         "sha256": hash_stream(stream, meter, expected[3])})
            if suffix == ".safetensors":
                base, tensors = read_header(stream, meter, expected[3])
                if set(specs).intersection(tensors):
                    raise UnsafeArtifact("duplicate tensor across shards")
                shards[path] = set(tensors)
                specs.update({key: (path, base, spec) for key, spec in tensors.items()})
            elif path.lower().endswith(".safetensors.index.json"):
                indexes[path] = read_index(stream, meter, expected[3])
    if not specs:
        raise UnsupportedArtifact("no supported tensors")
    if any(any(marker in key.lower() for marker in (".qweight", ".qzeros", ".weight_scale", ".quant_state", ".experts.")) for key in specs):
        raise UnsupportedArtifact("quantized or expert tensor mapping unsupported")
    indexed = {}
    for path, mapping in indexes.items():
        parent = PurePosixPath(path).parent
        for key, relative in mapping.items():
            shard = str(parent / relative)
            if key in indexed or shard not in shards or key not in shards[shard]:
                raise UnsafeArtifact("shard index disagreement")
            indexed[key] = shard
    if (indexes or len(shards) > 1) and indexed != {key: loc[0] for key, loc in specs.items()}:
        raise UnsafeArtifact("incomplete shard index")
    return entries, rows, specs


def compatibility(root, entries, rows, meter):
    if "config.json" not in entries:
        raise UnsupportedArtifact("root config.json required")
    expected = entries["config.json"]
    if expected[3] > meter.budget.max_header_bytes:
        raise LimitError("config exceeds metadata limit")
    with open_artifact(root, "config.json", expected) as stream:
        config = strict_json(meter.read(stream, expected[3]))
    if not isinstance(config, dict) or not isinstance(config.get("model_type"), str):
        raise UnsupportedArtifact("explicit model_type required")
    if any(key in config for key in ("auto_map", "quantization_config", "compression_config",
                                     "quant_method", "num_local_experts", "num_experts")):
        raise UnsupportedArtifact("custom, expert or quantized mapping unsupported")
    # Exact config and tokenizer-file identities are conservative compatibility gates.
    tokenizer = {row["path"]: row["sha256"] for row in rows
                 if PurePosixPath(row["path"]).name in
                 ("tokenizer.json", "tokenizer.model", "tokenizer_config.json",
                  "special_tokens_map.json", "added_tokens.json", "vocab.json", "merges.txt",
                  "chat_template.jinja", "spiece.model", "vocab.txt")}
    if not any(PurePosixPath(p).name in ("tokenizer.json", "tokenizer.model", "spiece.model",
                                        "vocab.json", "vocab.txt") for p in tokenizer):
        raise UnsupportedArtifact("tokenizer identity unavailable")
    return {"model_type": config["model_type"],
            "config_sha256": next(row["sha256"] for row in rows if row["path"] == "config.json"),
            "tokenizer_files": tokenizer}


def decode(raw, dtype):
    if dtype == "BF16":
        return (np.frombuffer(raw, dtype="<u2").astype("<u4") << 16).view("<f4").astype("float64")
    return np.frombuffer(raw, dtype={"F16": "<f2", "F32": "<f4", "F64": "<f8"}[dtype]).astype("float64")


def tensor_delta(a, b, a_offset, b_offset, spec, meter, metric_mode):
    dtype, count = spec["dtype"], spec["count"]
    width = DTYPES[dtype]
    if metric_mode == "numeric" and dtype not in FLOAT_FORMATS:
        raise UnsupportedArtifact("numeric comparison requires floating dtype")
    # Bound temporary arrays including byte mask, casts and absolute deltas.
    cap = min(meter.budget.chunk_bytes, meter.budget.max_memory_mib * (1 << 20) // 64)
    step = max(1, cap // width)
    a.seek(a_offset)
    b.seek(b_offset)
    bit_changes = numeric_changes = nonfinite = 0
    delta_norm = base_norm = maximum = 0.0
    numeric_valid = metric_mode == "numeric"
    for start in range(0, count, step):
        n = min(step, count - start)
        x, y = meter.read(a, n * width), meter.read(b, n * width)
        if len(x) != n * width or len(y) != n * width:
            raise UnsafeArtifact("truncated tensor during comparison")
        bit_changes += int(np.count_nonzero(np.any(
            np.frombuffer(x, dtype="u1").reshape(n, width) !=
            np.frombuffer(y, dtype="u1").reshape(n, width), axis=1)))
        if metric_mode == "numeric":
            xv, yv = decode(x, dtype), decode(y, dtype)
            valid = np.isfinite(xv) & np.isfinite(yv)
            nonfinite += n - int(np.count_nonzero(valid))
            if not valid.all():
                numeric_valid = False
                continue
            with np.errstate(over="ignore", invalid="ignore"):
                diff = xv - yv
                numeric_changes += int(np.count_nonzero(xv != yv))
                # Scaled local norms followed by stable hypot across chunks.
                for values, baseline in ((diff, False), (yv, True)):
                    scale = float(np.max(np.abs(values)))
                    norm = scale * float(np.linalg.norm(values / scale)) if scale and math.isfinite(scale) else scale
                    if baseline:
                        base_norm = math.hypot(base_norm, norm)
                    else:
                        delta_norm = math.hypot(delta_norm, norm)
                        maximum = max(maximum, scale)
                numeric_valid = numeric_valid and all(map(math.isfinite, (delta_norm, base_norm, maximum)))
        meter.check()
    ratio = delta_norm / base_norm if numeric_valid and base_norm else None
    return {"elements": count, "bit_changed": bit_changes,
            "numeric_changed": numeric_changes if numeric_valid else None,
            "l2_delta": delta_norm if numeric_valid else None,
            "reference_l2": base_norm if numeric_valid else None,
            "relative_l2": ratio if ratio is not None and math.isfinite(ratio) else None,
            "max_abs_delta": maximum if numeric_valid else None,
            "nonfinite_pairs": nonfinite if metric_mode == "numeric" else None,
            "numeric_status": ("not_requested" if metric_mode == "exact" else
                               "invalid" if not numeric_valid else
                               "zero_baseline" if not base_norm else
                               "relative_overflow" if ratio is None or not math.isfinite(ratio) else "completed")}


def compare(candidate, reference, manifest, manifest_sha256, *, mode="release",
            metric_mode="exact", derivation=None, budget=None):
    if mode not in ("release", "base") or metric_mode not in ("exact", "numeric"):
        raise ValueError("invalid comparison mode")
    if mode == "base" and derivation not in ("fine-tune", "merge", "conversion", "other"):
        raise ValueError("base comparison requires declared derivation")
    if mode == "release" and derivation is not None:
        raise ValueError("derivation is only valid in base mode")
    if any("://" in str(p) for p in (candidate, reference, manifest)):
        raise ValueError("local paths only")
    if within(manifest, candidate) or within(manifest, reference):
        raise ValueError("reference manifest must be external to both checkpoints")
    if within(candidate, reference) or within(reference, candidate):
        raise ValueError("candidate and reference must be separate, nonnested directories")
    budget = budget or Budget()
    meter = Meter(budget)
    report = {"schema_version": "1.0", "report_type": "reference-differential",
              "scanner_version": __version__, "detector": "differential.v1",
              "mode": mode, "metric_mode": metric_mode, "declared_derivation": derivation,
              "subject": {"artifact_id": None}, "reference": {"artifact_id": None,
              "manifest_sha256": manifest_sha256, "verified": False, "source": None,
              "revision": None}, "compatibility": None, "files": [], "tensors": [],
              "findings": [], "coverage": {"status": "partial", "bytes_read": 0,
              "tensors_expected": 0, "tensors_compared": 0}, "configuration": budget.as_dict(),
              "limitations": ["Manifest authenticity depends on independent operator pin.",
                              "Matching bytes do not certify model safety.",
                              "Config/tokenizer identity is not proof of semantic equivalence.",
                              "No attacker attribution, calibration, or deployment approval.",
                              "Cooperative budgets; use isolated immutable snapshots."]}
    complete = True
    def add(rule, severity, path, summary, tensor=None):
        report["findings"].append(finding(rule, severity, path, summary, tensor=tensor))
    try:
        obj, expected_rows = verify_manifest(manifest, manifest_sha256, meter)
        with ExitStack() as stack:
            rr, rs = stack.enter_context(intake(reference))
            re, rf, rt = snapshot(rr, rs, meter)
            if rf != expected_rows:
                raise UnsafeArtifact("reference bytes do not match pinned manifest")
            report["reference"].update({"artifact_id": digest_manifest(rf), "verified": True,
                                        "source": obj["source"], "revision": obj["revision"]})
            cr, cs = stack.enter_context(intake(candidate))
            ce, cf, ct = snapshot(cr, cs, meter)
            report["subject"]["artifact_id"] = digest_manifest(cf)
            left, right = ({row["path"]: row for row in rows} for rows in (cf, rf))
            severity = "high" if mode == "release" else "medium"
            for path in sorted(set(left) | set(right)):
                status = ("missing" if path not in left else "added" if path not in right else
                          "unchanged" if left[path] == right[path] else "changed")
                report["files"].append({"path": path, "status": status,
                                        "candidate": left.get(path), "reference": right.get(path)})
                if status != "unchanged":
                    add("GD-REF-FILE", severity, path, "Artifact file differs from reference")
            keys = sorted(set(ct) | set(rt))
            report["coverage"]["tensors_expected"] = len(keys)
            try:
                cmeta, rmeta = compatibility(cr, ce, cf, meter), compatibility(rr, re, rf, meter)
                compatible = cmeta == rmeta
                report["compatibility"] = {"status": "matched" if compatible else "incompatible",
                                           "candidate": cmeta, "reference": rmeta}
            except UnsupportedArtifact as exc:
                compatible = False
                report["compatibility"] = {"status": "unsupported", "reason": str(exc)}
            if not compatible:
                complete = False
                add("GD-REF-COMPAT", "medium", ".", "Config or tokenizer compatibility not established")
            for key in keys:
                meter.check()
                ca, ra = ct.get(key), rt.get(key)
                row = {"name": key, "candidate_path": ca[0] if ca else None,
                       "reference_path": ra[0] if ra else None,
                       "candidate_shape": ca[2]["shape"] if ca else None,
                       "reference_shape": ra[2]["shape"] if ra else None,
                       "candidate_dtype": ca[2]["dtype"] if ca else None,
                       "reference_dtype": ra[2]["dtype"] if ra else None,
                       "status": "skipped", "metrics": None}
                report["tensors"].append(row)
                if not ca or not ra:
                    row["status"] = "added" if ca else "missing"
                elif ca[2]["shape"] != ra[2]["shape"] or ca[2]["dtype"] != ra[2]["dtype"]:
                    row["status"] = "incompatible"
                elif compatible:
                    if ca[2]["dtype"] not in FLOAT_FORMATS:
                        row["status"] = "unsupported"
                    else:
                        with open_artifact(cr, ca[0], ce[ca[0]]) as a, open_artifact(rr, ra[0], re[ra[0]]) as b:
                            metrics = tensor_delta(a, b, ca[1] + ca[2]["offsets"][0],
                                                   ra[1] + ra[2]["offsets"][0], ca[2], meter, metric_mode)
                        row["metrics"] = metrics
                        row["status"] = "changed" if metrics["bit_changed"] else "unchanged"
                        report["coverage"]["tensors_compared"] += 1
                        if metrics["numeric_status"] in ("invalid", "relative_overflow"):
                            complete = False
                            add("GD-REF-NUM", "medium", ca[0], "Numerical metrics unavailable", key)
                if row["status"] not in ("changed", "unchanged"):
                    complete = False
                if row["status"] in ("changed", "added", "missing", "incompatible"):
                    add("GD-REF-TENSOR", severity, row["candidate_path"] or row["reference_path"],
                        "Tensor differs from reference: " + row["status"], key)
            for root, single, before in ((rr, rs, re), (cr, cs, ce)):
                after, rejected = inventory(root, single, meter)
                if after != before or rejected:
                    raise UnsafeArtifact("checkpoint inventory changed during comparison")
    except UnsafeArtifact as exc:
        complete = False
        report["reference"]["verified"] = False
        report["reference"]["artifact_id"] = None
        report["subject"]["artifact_id"] = None
        report["tensors"] = []
        report["files"] = []
        report["coverage"]["tensors_compared"] = 0
        add("GD-REF-INTEGRITY", "high", ".", str(exc))
    except (LimitError, UnsupportedArtifact, OSError) as exc:
        complete = False
        # No final inventory revalidation: do not assert artifact binding.
        report["reference"]["verified"] = False
        report["reference"]["artifact_id"] = None
        report["subject"]["artifact_id"] = None
        report["tensors"] = []
        report["files"] = []
        report["coverage"]["tensors_compared"] = 0
        add("GD-REF-LIMIT", "medium", ".", str(exc) if not isinstance(exc, OSError) else "Local read failed")
    report["coverage"]["status"] = "complete" if complete else "partial"
    report["coverage"]["bytes_read"] = meter.bytes_read
    report["assessment"] = assess(report["findings"], complete)
    if len(canonical(report)) + 1 > budget.max_output_bytes:
        report["coverage"]["status"] = "partial"
        report["assessment"] = assess(report["findings"], False)
        report["files"], report["tensors"], report["findings"] = [], [], []
        add("GD-REF-OUTPUT", "high" if report["assessment"] == "quarantine_recommended" else "medium",
            ".", "Report exceeds output budget; evidence omitted")
    return report
