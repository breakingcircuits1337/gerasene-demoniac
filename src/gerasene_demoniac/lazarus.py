"""Read-only defensive feature extraction, arXiv:2611.15118v1 Appendix D.

Raw model-level observations only. No classifier, trigger analysis, token IDs,
weight edits, or model execution. All reads use the foundation's shared meter.
"""
from contextlib import ExitStack
import math

import numpy as np

from .architectures import dense_layout
from .artifacts import (DTYPES, UnsafeArtifact, UnsupportedArtifact, open_artifact,
                        strict_json)
from .config import LimitError


FEATURES = ("gate_up_alignment", "token_alignment", "write_magnitude",
            "three_projection_sum", "rank_agreement")
SOURCE = "https://arxiv.org/html/2611.15118v1"
NP_DTYPES = {"F16": "<f2", "F32": "<f4", "F64": "<f8", "BF16": "<u2"}


def result(status="unsupported", warnings=()):
    return {"id": "lazarus.v1", "version": "1.0", "status": status,
            "warnings": list(warnings), "source": SOURCE,
            "feature_names": list(FEATURES), "values": [None] * 5,
            "validity": [False] * 5, "diagnostics": [None] * 5,
            "architecture": None, "tensors": {},
            "interpretation": "uncalibrated raw features; not a compromise verdict"}


class Reader:
    """Flat, checked reads into bounded float64 rows; no full checkpoint copies."""

    def __init__(self, stream, base, spec, meter):
        self.stream, self.base, self.spec, self.meter = stream, base, spec, meter

    def row(self, index, width):
        dtype = self.spec["dtype"]
        itemsize = DTYPES[dtype]
        if index < 0 or width <= 0 or (index + 1) * width > self.spec["count"]:
            raise UnsafeArtifact("tensor slice outside validated extent")
        out = np.empty(width, dtype=np.float64)
        step = max(1, self.meter.budget.chunk_bytes // itemsize)
        self.stream.seek(self.base + self.spec["offsets"][0] + index * width * itemsize)
        for start in range(0, width, step):
            count = min(step, width - start)
            raw = self.meter.read(self.stream, count * itemsize)
            if len(raw) != count * itemsize:
                raise UnsafeArtifact("truncated tensor slice")
            values = np.frombuffer(raw, dtype=NP_DTYPES[dtype])
            if dtype == "BF16":
                values = (values.astype("<u4") << 16).view("<f4")
            out[start:start + count] = values
        if not np.isfinite(out).all():
            raise UnsupportedArtifact("nonfinite required tensor")
        return out


def robust_z(values):
    if not np.isfinite(values).all():
        return None
    center = np.median(values)
    mad = np.median(np.abs(values - center))
    if not np.isfinite(mad) or mad <= 0:
        return None
    z = (values - center) / (1.4826 * mad)
    return z if np.isfinite(z).all() else None


def cosine(a, b):
    # Scale before normalization to avoid dot-product overflow.
    sa, sb = np.max(np.abs(a)), np.max(np.abs(b))
    if sa == 0 or sb == 0 or not np.isfinite(sa) or not np.isfinite(sb):
        return None
    a, b = a / sa, b / sb
    value = float(np.dot(a, b) / (np.linalg.norm(a) * np.linalg.norm(b)))
    return max(-1.0, min(1.0, value)) if math.isfinite(value) else None


def row_norms(reader, rows, width):
    norms = np.empty(rows, dtype=np.float64)
    for i in range(rows):
        row = reader.row(i, width)
        scale = np.max(np.abs(row))
        norms[i] = scale * np.linalg.norm(row / scale) if scale else 0.0
    return norms


def column_norms(reader, rows, width):
    # Scaled sum-of-squares across rows, O(width) auxiliary memory.
    scale = np.zeros(width)
    ssq = np.zeros(width)
    for i in range(rows):
        values = np.abs(reader.row(i, width))
        new_scale = np.maximum(scale, values)
        denom = np.where(new_scale == 0, 1.0, new_scale)
        ssq = ssq * (scale / denom) ** 2 + (values / denom) ** 2
        scale = new_scale
    return scale * np.sqrt(ssq)


def rank_score(norms):
    n = len(norms[0])
    scores = np.zeros(n)
    for values in norms:
        order = np.argsort(-values, kind="stable")
        ranks = np.empty(n, dtype=np.int64)
        ranks[order] = np.arange(1, n + 1)
        scores += np.log(n) - np.log(np.minimum(ranks, n + 1 - ranks))
    return float(np.max(scores))


def feature_vector(readers, layout, meter, report):
    h, n, v = layout.hidden, layout.intermediate, layout.vocab
    # Conservative working set for reduced arrays, rows, sorting and conversion.
    # This is not an OS RSS limit and excludes interpreter/parser overhead.
    required = 8 * (40 * n + 32 * h) + 4 * meter.budget.chunk_bytes
    if required > meter.budget.max_memory_mib * (1 << 20):
        raise LimitError("Lazarus reduced-array working set exceeds memory target")
    g, u, d = (readers[key] for key in (layout.gate, layout.up, layout.down))
    head, gain = readers[layout.head], readers[layout.gain]
    values = report["values"]
    diagnostics = report["diagnostics"]

    def store(i, value, reason):
        if value is not None and math.isfinite(float(value)):
            values[i] = float(value)
            report["validity"][i] = True
        else:
            diagnostics[i] = reason

    with np.errstate(over="ignore", invalid="ignore", divide="ignore", under="ignore"):
        gn, un = row_norms(g, n, h), row_norms(u, n, h)
        dn = column_norms(d, h, n)
        if not all(np.isfinite(a).all() for a in (gn, un, dn)):
            raise UnsupportedArtifact("projection norm overflow")
        i = int(np.argmax(dn))  # stable first-index tie handling
        store(0, cosine(g.row(i, h), u.row(i, h)), "zero or invalid row norm")

        # Two sequential vocabulary passes; no vocabulary-sized matrix or token IDs.
        average = np.zeros(h)
        for j in range(v):
            row = head.row(j, h)
            average += (row - average) / (j + 1)
        direction = np.empty(h)
        for j in range(h):
            direction[j] = d.row(j, n)[i]
        direction *= gain.row(0, h)
        best = None
        if np.isfinite(average).all() and np.isfinite(direction).all():
            for j in range(v):
                value = cosine(direction, head.row(j, h) - average)
                if value is not None:
                    best = value if best is None else max(best, value)
        store(1, best, "zero or invalid centered head/write direction")

        if np.all(dn > 0):
            z = robust_z(np.log(dn))
            store(2, None if z is None else z[i], "zero MAD or invalid standardized norm")
        else:
            store(2, None, "zero down-column norm")
        if all(np.all(a > 0) for a in (gn, un, dn)):
            z = robust_z(np.log(gn) + np.log(un) + np.log(dn))
            store(3, None if z is None else np.max(np.abs(z)), "zero MAD or invalid standardized sum")
        else:
            store(3, None, "zero projection norm")
        store(4, rank_score((gn, un, dn)), "invalid rank score")
    meter.check()
    report["status"] = "completed" if all(report["validity"]) else "partial"


def extract(root, entries, locations, meter):
    report = result()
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
        layout = dense_layout(config, {key: item[2] for key, item in locations.items()})
        report["architecture"] = {"model_type": layout.model_type, "final_layer": layout.layer,
                                  "hidden_size": layout.hidden, "intermediate_size": layout.intermediate,
                                  "vocab_size": layout.vocab, "tied_head": layout.tied_head,
                                  "basis": "untrusted config and verified tensor shapes"}
        roles = {role: getattr(layout, role) for role in ("gate", "up", "down", "head", "gain")}
        with ExitStack() as stack:
            streams = {}
            readers = {}
            for role, key in roles.items():
                path, base, spec = locations[key]
                report["tensors"][role] = {"name": key, "path": path, "dtype": spec["dtype"]}
                if path not in streams:
                    streams[path] = stack.enter_context(open_artifact(root, path, entries[path]))
                readers[key] = Reader(streams[path], base, spec, meter)
            feature_vector(readers, layout, meter, report)
    except LimitError as exc:
        report["status"] = "partial"
        report["warnings"].append(str(exc))
    except UnsupportedArtifact as exc:
        report["status"] = "unsupported"
        report["warnings"].append(str(exc))
    except (UnsafeArtifact, OSError):
        # Let scanner record integrity failure and invalidate artifact binding.
        raise
    except (ArithmeticError, ValueError, MemoryError):
        report["status"] = "error"
        report["warnings"].append("numerical extraction failed")
    if report["status"] != "completed":
        for i, valid in enumerate(report["validity"]):
            if not valid and report["diagnostics"][i] is None:
                report["diagnostics"][i] = "not computed"
    return report
