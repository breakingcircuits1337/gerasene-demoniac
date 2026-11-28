"""Deterministic artifact observations; no deployment approval is issued."""
import hashlib
import math
from pathlib import PurePosixPath

from . import __version__
from .artifacts import (UnsafeArtifact, UnsupportedArtifact, hash_stream, intake,
                        inventory, numeric_stats, open_artifact, read_header,
                        read_index)
from .config import Budget, LimitError, Meter
from .core import (ScanContext, Status, assess, canonical, finding, run_detectors)

UNSAFE = {".pt", ".pth", ".bin", ".pkl", ".pickle", ".ckpt", ".joblib"}
CODE = {".py", ".pyc", ".so", ".dll", ".exe", ".sh", ".bat", ".ps1"}
UNSUPPORTED = {".gguf", ".onnx", ".h5", ".hdf5", ".npz", ".npy", ".tflite"}


def scan(path, *, inspect=False, budget=None, detector=None, anomaly_review_z=None):
    if detector not in (None, 'lazarus', 'lazarus.v1', 'anomaly', 'anomaly.v1') or (inspect and detector):
        raise ValueError('unsupported detector selection')
    is_anomaly = detector in ('anomaly', 'anomaly.v1')
    if anomaly_review_z is not None:
        if (not is_anomaly or type(anomaly_review_z) not in (int, float)
                or not math.isfinite(anomaly_review_z) or anomaly_review_z <= 0):
            raise ValueError('positive finite review threshold requires anomaly detector')
    if detector:
        from . import anomaly, lazarus
        engine = anomaly if is_anomaly else lazarus
    neural = None
    locations = {}
    if detector:
        neural = engine.result('skipped', ['Foundation intake not completed'])
    final_inventory_verified = False
    budget = budget or Budget()
    meter = Meter(budget)
    files, tensors, findings, indexes, headers = [], [], [], {}, {}
    complete = True
    inventory_complete = False
    integrity_complete = True
    total_expected = 0
    def add(rule, severity, path, summary):
        findings.append(finding(rule, severity, path, summary))

    try:
        with intake(path) as (root, single):
            entries, rejected = inventory(root, single, meter)
            inventory_complete = not rejected
            total_expected = len(entries)
            for name, reason in rejected:
                add("GD-INT-001", "high", name, reason)
            complete = not rejected
            for name, expected in entries.items():
                meter.check()
                suffix = PurePosixPath(name).suffix.lower()
                size = expected[3]
                row = {"path": name, "size_bytes": size, "sha256": None,
                       "status": "completed"}
                files.append(row)
                try:
                    with open_artifact(root, name, expected) as stream:
                        row["sha256"] = hash_stream(stream, meter, size)
                        if suffix == ".safetensors":
                            base, specs = read_header(stream, meter, size)
                            headers[name] = set(specs)
                            for key in sorted(specs):
                                spec = specs[key]
                                if detector:
                                    locations[key] = (name, base, spec)
                                data = {k: v for k, v in spec.items() if k != "offsets"}
                                data["path"] = name
                                if not inspect:
                                    data["statistics"] = numeric_stats(stream, meter, base, spec)
                                    stats = data["statistics"]
                                    if stats is None or stats["diagnostic"] == "numeric_overflow":
                                        complete = False
                                        row["status"] = "partial"
                                tensors.append(data)
                        elif name.lower().endswith(".safetensors.index.json"):
                            indexes[name] = read_index(stream, meter, size)
                        elif suffix in UNSAFE or suffix in CODE:
                            row["status"] = "unsupported"
                            complete = False
                            add("GD-LOAD-001", "high", name,
                                "Unsafe serialization or executable code; not loaded")
                        elif suffix in UNSUPPORTED:
                            row["status"] = "unsupported"
                            complete = False
                            add("GD-FMT-001", "medium", name, "Unsupported model format")
                except LimitError:
                    row["status"] = "partial"
                    raise
                except UnsupportedArtifact as exc:
                    row["status"] = "unsupported"
                    complete = False
                    add("GD-FMT-002", "medium", name, str(exc))
                except (UnsafeArtifact, OSError) as exc:
                    row["status"] = "error"
                    row["sha256"] = None
                    integrity_complete = False
                    complete = False
                    add("GD-INT-002", "high", name,
                        str(exc) if isinstance(exc, UnsafeArtifact) else "Artifact read failed")
            for name, mapping in sorted(indexes.items()):
                parent = PurePosixPath(name).parent
                actual = {}
                invalid = False
                for tensor_name, relative in mapping.items():
                    shard = str(parent / relative)
                    if shard not in headers or tensor_name not in headers[shard]:
                        invalid = True
                    actual.setdefault(shard, set()).add(tensor_name)
                for shard, names in actual.items():
                    if headers.get(shard) != names:
                        invalid = True
                if invalid:
                    complete = False
                    add("GD-SHARD-001", "high", name, "Missing shard or index/header disagreement")
            if len(headers) > 1:
                seen = set()
                for names in headers.values():
                    if seen.intersection(names):
                        complete = False
                        add("GD-SHARD-002", "high", ".", "Duplicate tensor across shards")
                        break
                    seen.update(names)
                indexed = {str(PurePosixPath(name).parent / relative)
                           for name, mapping in indexes.items() for relative in mapping.values()}
                if indexed != set(headers):
                    complete = False
                    add("GD-SHARD-003", "medium", ".", "Shard inventory not fully indexed")
            if detector and complete and headers and tensors and single is None:
                if is_anomaly:
                    neural = anomaly.extract(root, entries, locations, meter, anomaly_review_z)
                else:
                    neural = lazarus.extract(root, entries, locations, meter)
            elif detector and complete and single is not None:
                neural = engine.result('unsupported', ['Directory with config.json required'])
            after, after_rejected = inventory(root, single, meter)
            if after != entries or after_rejected != rejected:
                integrity_complete = False
                complete = False
                add("GD-INT-003", "high", ".", "Inventory changed during scan")
            else:
                final_inventory_verified = True
    except LimitError as exc:
        complete = False
        add("GD-LIMIT-001", "medium", ".", str(exc))
    except UnsupportedArtifact as exc:
        complete = False
        add("GD-FMT-003", "medium", ".", str(exc))
    except (UnsafeArtifact, OSError) as exc:
        complete = False
        integrity_complete = False
        add("GD-INT-004", "high", ".",
            str(exc) if isinstance(exc, UnsafeArtifact) else "Input path unavailable or unsafe")
    if not headers or not tensors:
        complete = False
        add("GD-COVER-001", "medium", ".", "No supported tensors available")
    digest = None
    if (inventory_complete and integrity_complete and len(files) == total_expected
            and (not is_anomaly or final_inventory_verified)
            and files and all(f["sha256"] is not None for f in files)):
        manifest = [{k: f[k] for k in ("path", "size_bytes", "sha256")} for f in files]
        digest = hashlib.sha256(canonical(manifest)).hexdigest()
    detectors = [] if inspect else run_detectors(ScanContext(tuple(files), tuple(tensors)))
    for result in detectors:
        findings.extend(result.findings)
        if result.status != Status.COMPLETED:
            complete = False
    if neural is not None:
        if not integrity_complete or any(f["severity"] == "high" for f in findings):
            neural = engine.result("skipped", ["Integrity or unsafe-loader check failed"])
        if is_anomaly:
            if not final_inventory_verified and neural["projections"]:
                neural = anomaly.result("partial", ["Final inventory revalidation incomplete"])
            neural["policy"]["absolute_z_threshold"] = anomaly_review_z
            findings.extend(anomaly.review_findings(neural))
        if neural["status"] != "completed":
            complete = False
    findings.sort(key=lambda f: (f["location"]["path"], f["rule_id"],
                                 f["location"].get("tensor", "")))
    assessment = assess(findings, complete)
    report = {
        "schema_version": "1.0", "scanner_version": __version__,
        "subject": {"artifact_id": "sha256:" + digest if digest else None,
                    "format": "safetensors" if headers else "unknown"},
        "mode": "inspect" if inspect else "static-reference-free",
        "assessment": assessment,
        "coverage": {"status": "complete" if complete else "partial",
                     "files_inventoried": total_expected, "files_hashed": sum(
                         f["sha256"] is not None for f in files),
                     "tensors_observed": len(tensors),
                     "tensors_with_statistics": sum(t.get("statistics") is not None for t in tensors),
                     "bytes_read": meter.bytes_read},
        "detectors": [result.summary() for result in detectors] + ([neural] if neural is not None else []),
        "findings": findings, "files": files, "tensors": tensors,
        "configuration": {**budget.as_dict(), **({"detector": neural["id"]} if neural is not None else {}),
                          **({"anomaly_review_z": anomaly_review_z} if is_anomaly else {})},
        "limitations": ["Static observations only; no behavioral detection or calibrated backdoor verdict.",
                        "Hashes identify bytes, not trusted origin or benign behavior.",
                        "Working-memory and wall-time limits are cooperative, not OS-enforced.",
                        "No deployment authorization; use isolated read-only immutable storage.",
                        "Unknown ancillary files are hashed, not semantically analyzed."],
    }
    if len(canonical(report)) > budget.max_output_bytes:
        report["coverage"]["status"] = "partial"
        report["assessment"] = assess(findings, False)
        report["findings"] = [finding("GD-LIMIT-002", "high" if assessment ==
                                      "quarantine_recommended" else "medium", ".",
                                      "Report exceeds output budget; evidence omitted")]
        report["files"] = []
        report["tensors"] = []
        report["detectors"] = []
    return report
