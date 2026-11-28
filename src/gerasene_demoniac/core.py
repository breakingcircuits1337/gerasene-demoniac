"""Versioned evidence and trusted, explicitly registered detectors."""
from dataclasses import dataclass, field
from enum import Enum
from typing import Protocol
import hashlib
import json


class Status(str, Enum):
    COMPLETED = "completed"
    PARTIAL = "partial"
    UNSUPPORTED = "unsupported"
    ERROR = "error"
    SKIPPED = "skipped"


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def finding(rule, severity, path, summary, observed=None, tensor=None):
    location = {"path": path}
    if tensor is not None:
        location["tensor"] = tensor
    item = {
        "rule_id": rule, "severity": severity, "location": location,
        "summary": summary, "observed": observed or {},
        "evidence_type": "artifact_observation",
        "confidence_kind": "direct_observation",
        "limitations": ["Does not establish malicious intent or absence of backdoors."],
        "recommended_action": "Review evidence against trusted provenance.",
    }
    item["evidence_id"] = hashlib.sha256(canonical(item)).hexdigest()
    return item


@dataclass
class DetectorResult:
    id: str
    status: Status
    version: str = "1.0"
    findings: list = field(default_factory=list)
    warnings: list = field(default_factory=list)

    def summary(self):
        return {"id": self.id, "version": self.version, "status": self.status.value,
                "warnings": self.warnings}


@dataclass(frozen=True)
class ScanContext:
    files: tuple
    tensors: tuple


class Detector(Protocol):
    detector_id: str
    version: str

    def supports(self, context: ScanContext) -> bool: ...
    def scan(self, context: ScanContext) -> DetectorResult: ...


class StructureDetector:
    detector_id = "structure.v1"
    version = "1.0"

    def supports(self, context):
        return bool(context.tensors)

    def scan(self, context):
        findings = []
        partial = False
        for tensor in context.tensors:
            stats = tensor.get("statistics")
            if stats is None:
                partial = True
                continue
            if stats["nonfinite_count"]:
                findings.append(finding("GD-NUM-001", "medium", tensor["path"],
                                        "Nonfinite floating-point values",
                                        {"nonfinite_count": stats["nonfinite_count"]},
                                        tensor["name"]))
        return DetectorResult(self.detector_id, Status.PARTIAL if partial else
                              Status.COMPLETED, findings=findings)


def run_detectors(context, registry=None):
    # Only bundled trusted code is registered in the public scanner.
    # The optional injection point is for trusted application/test code.
    registry = (StructureDetector(),) if registry is None else registry
    results = []
    for detector in registry:
        try:
            if not detector.supports(context):
                result = DetectorResult(detector.detector_id, Status.UNSUPPORTED,
                                        detector.version)
            else:
                result = detector.scan(context)
                if (result.id != detector.detector_id or
                        result.version != detector.version or
                        not isinstance(result.status, Status)):
                    raise ValueError("invalid detector result")
        except Exception:
            result = DetectorResult(detector.detector_id, Status.ERROR,
                                    detector.version, warnings=["Detector failed"])
        results.append(result)
    return results


EXIT_CODES = {"no_findings": 0, "review_required": 1,
              "quarantine_recommended": 2, "incomplete": 3}


def assess(findings, complete):
    if any(f["severity"] == "high" for f in findings):
        return "quarantine_recommended"
    if not complete:
        return "incomplete"
    if findings:
        return "review_required"
    return "no_findings"
