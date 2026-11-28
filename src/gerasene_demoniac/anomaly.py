"""Experimental architecture-cohort statistics, not a backdoor classifier.

Read-only dense MLP projection summaries. No raw weights or neuron coordinates
are emitted. Spectral bounds use induced matrix norms, not a dense SVD.
"""
import math

import numpy as np

from .architectures import dense_layout
from .artifacts import FLOAT_FORMATS, UnsafeArtifact, UnsupportedArtifact, open_artifact, strict_json
from .config import LimitError
from .core import finding
from .lazarus import Reader

ROLES = ("gate_proj", "up_proj", "down_proj")
METRICS = ("log_rms", "row_energy_max_fraction", "column_energy_max_fraction",
           "stable_rank_lower", "stable_rank_upper")
MIN_COHORT = 4
MAD_SCALE = 1.4826
BENIGN = ["Specialized neurons and attention sinks", "Distillation and pruning",
          "Training or fine-tuning differences", "Architecture and numerical precision",
          "Quantization or format conversion (unsupported in this version)"]


def result(status="unsupported", warnings=()):
    return {"id": "anomaly.v1", "version": "1.0", "status": status,
            "warnings": list(warnings), "architecture": None, "projections": [],
            "cohorts": [], "metrics": list(METRICS), "benign_explanations": list(BENIGN),
            "policy": {"kind": "operator_review_only", "absolute_z_threshold": None},
            "interpretation": "uncalibrated within-checkpoint observations; not a compromise verdict"}


def describe(reader, rows, cols, meter):
    # Conservative estimate for all reduced arrays and transient vectors.
    required = 8 * (12 * rows + 24 * cols) + 4 * min(meter.budget.chunk_bytes, 8 * cols)
    if required > meter.budget.max_memory_mib * (1 << 20):
        raise LimitError("anomaly matrix working set exceeds memory target")
    scale = 0.0
    for i in range(rows):
        scale = max(scale, float(np.max(np.abs(reader.row(i, cols)))))
    if not scale:
        return {key: None for key in METRICS}, {"zero_matrix": True,
                "zero_rows": rows, "zero_columns": cols, "diagnostic": "zero matrix"}
    row_energy = np.zeros(rows)
    col_energy = np.zeros(cols)
    col_abs = np.zeros(cols)
    max_row_abs = 0.0
    for i in range(rows):
        # Dimensionless scaling prevents overflow in squared sums.
        a = np.abs(reader.row(i, cols) / scale)
        squares = a * a
        row_energy[i] = float(np.sum(squares))
        col_energy += squares
        col_abs += a
        max_row_abs = max(max_row_abs, float(np.sum(a)))
    energy = float(np.sum(row_energy))
    row_max = float(np.max(row_energy))
    col_max = float(np.max(col_energy))
    # ||A||_2^2 >= max row/column squared norm.
    # ||A||_2^2 <= min(||A||_F^2, ||A||_1 * ||A||_inf).
    spectral_lower = max(row_max, col_max)
    spectral_upper = min(energy, float(np.max(col_abs)) * max_row_abs)
    limit = float(min(rows, cols))
    lower = min(limit, max(1.0, energy / spectral_upper))
    upper = min(limit, max(lower, energy / spectral_lower))
    metrics = {"log_rms": math.log(scale) + 0.5 * (math.log(energy) - math.log(rows * cols)),
               "row_energy_max_fraction": min(1.0, row_max / energy),
               "column_energy_max_fraction": min(1.0, col_max / energy),
               "stable_rank_lower": lower, "stable_rank_upper": upper}
    if not all(math.isfinite(x) for x in metrics.values()):
        raise UnsupportedArtifact("nonfinite anomaly descriptor")
    return metrics, {"zero_matrix": False, "zero_rows": int(np.count_nonzero(row_energy == 0)),
                     "zero_columns": int(np.count_nonzero(col_energy == 0)),
                     "diagnostic": None}


def cohort_scores(rows):
    # Matching role, exact shape and dtype only. No pooling across architectures
    # or models, no universal threshold, and no imputation of missing values.
    groups = {}
    for row in rows:
        key = (row["role"], tuple(row["shape"]), row["dtype"])
        groups.setdefault(key, []).append(row)
    cohorts = []
    for (role, shape, dtype), members in sorted(groups.items()):
        summary = {"role": role, "shape": list(shape), "dtype": dtype,
                   "count": len(members), "statistics": {}}
        for metric in METRICS:
            stat = {"median": None, "mad": None, "status": "insufficient_cohort"}
            if len(members) >= MIN_COHORT:
                if any(m["metrics"].get(metric) is None for m in members):
                    stat["status"] = "missing_metric"
                else:
                    values = np.array([m["metrics"][metric] for m in members], dtype=np.float64)
                    center = float(np.median(values))
                    mad = float(np.median(np.abs(values - center)))
                    stat.update(median=center, mad=mad)
                    if mad == 0:
                        stat["status"] = "zero_mad"
                    else:
                        with np.errstate(over="ignore", invalid="ignore", divide="ignore"):
                            scores = (values - center) / (MAD_SCALE * mad)
                        if np.isfinite(scores).all():
                            stat["status"] = "completed"
                            for member, score in zip(members, scores, strict=True):
                                member["scores"][metric] = float(score)
                        else:
                            stat["status"] = "numeric_error"
            summary["statistics"][metric] = stat
            for member in members:
                member["score_status"][metric] = stat["status"]
        cohorts.append(summary)
    return cohorts


def extract(root, entries, locations, meter, review_z=None):
    report = result()
    report["policy"]["absolute_z_threshold"] = review_z
    try:
        if "config.json" not in entries:
            raise UnsupportedArtifact("directory with root config.json required")
        expected = entries["config.json"]
        if expected[3] > meter.budget.max_header_bytes:
            raise LimitError("architecture config exceeds metadata cap")
        with open_artifact(root, "config.json", expected) as stream:
            raw = meter.read(stream, expected[3])
            if len(raw) != expected[3]:
                raise UnsafeArtifact("truncated architecture config")
            config = strict_json(raw)
        specs = {key: item[2] for key, item in locations.items()}
        layout = dense_layout(config, specs)
        report["architecture"] = {"model_type": layout.model_type, "layers": layout.layer + 1,
                                  "hidden_size": layout.hidden, "intermediate_size": layout.intermediate,
                                  "scope": "dense gated MLP projections only",
                                  "basis": "untrusted config and validated tensor shapes"}
        # Validate every expected projection before reading any of them.
        plan = []
        for layer in range(layout.layer + 1):
            for role in ROLES:
                key = f"model.layers.{layer}.mlp.{role}.weight"
                shape = ([layout.hidden, layout.intermediate] if role == "down_proj" else
                         [layout.intermediate, layout.hidden])
                spec = specs.get(key)
                if (spec is None or spec["shape"] != shape or spec["dtype"] not in FLOAT_FORMATS
                        or key.removesuffix(".weight") + ".bias" in specs):
                    raise UnsupportedArtifact("missing, incompatible or biased layer projection")
                plan.append((layer, role, key, shape))
        for layer, role, key, shape in plan:
            meter.check()
            path, base, spec = locations[key]
            row = {"layer": layer, "role": role, "name": key, "path": path,
                   "shape": shape, "dtype": spec["dtype"], "metrics": {k: None for k in METRICS},
                   "scores": {k: None for k in METRICS}, "score_status": {},
                   "distribution": None, "status": "partial"}
            with open_artifact(root, path, entries[path]) as stream:
                try:
                    row["metrics"], row["distribution"] = describe(
                        Reader(stream, base, spec, meter), *shape, meter)
                    row["status"] = "completed" if all(v is not None for v in row["metrics"].values()) else "partial"
                except UnsupportedArtifact as exc:
                    row["distribution"] = {"diagnostic": str(exc)}
            report["projections"].append(row)
        report["cohorts"] = cohort_scores(report["projections"])
        full = all(p["status"] == "completed" and all(v is not None for v in p["scores"].values())
                   for p in report["projections"])
        report["status"] = "completed" if full else "partial"
        if not full:
            report["warnings"].append("some descriptors or cohort scores undefined; inspect diagnostics")
    except LimitError as exc:
        report["status"] = "partial"
        report["warnings"].append(str(exc))
        # Never score an incomplete cohort after resource exhaustion.
        report["projections"] = []
    except UnsupportedArtifact as exc:
        report["status"] = "unsupported"
        report["warnings"].append(str(exc))
    except (UnsafeArtifact, OSError):
        raise
    except (ArithmeticError, ValueError, MemoryError):
        report["status"] = "error"
        report["warnings"].append("anomaly extraction failed")
        report["projections"], report["cohorts"] = [], []
    return report


def review_findings(report):
    threshold = report["policy"]["absolute_z_threshold"]
    if threshold is None:
        return []
    items = []
    for row in report["projections"]:
        observed = {key: value for key, value in row["scores"].items()
                    if value is not None and abs(value) >= threshold}
        if observed:
            items.append(finding("GD-ANOM-001", "low", row["path"],
                         "Operator-selected cohort review threshold met; not a compromise verdict",
                         {"scores": observed, "threshold": threshold, "detector": "anomaly.v1"},
                         row["name"]))
    return items
