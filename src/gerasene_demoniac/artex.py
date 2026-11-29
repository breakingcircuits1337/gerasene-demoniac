"""Opt-in, offline model-security event projection for ARTEX-DEFENSE generic collectors."""
import argparse
from datetime import datetime, timezone
import hashlib
import re
import sys

from .artifacts import UnsafeArtifact, UnsupportedArtifact, intake, inventory, open_artifact, strict_json
from .cli import atomic_output
from .config import Budget, LimitError, Meter
from .core import canonical

VERSION = "gd.soc.v1"
MAX_INPUT = 32 << 20
MAX_FINDINGS = 512
MAX_PAGE = 1000
HEX = re.compile(r"[0-9a-f]{64}")
ART = re.compile(r"sha256:[0-9a-f]{64}")
ASSESSMENTS = {"no_findings", "review_required", "quarantine_recommended", "incomplete"}
SEVERITIES = {"low": 3, "medium": 5, "high": 8}
REPORT_TYPES = {"reference-differential": "differential.v1", "adapter-screen": "adapter.v1",
                "behavioral-sandbox": "behavior.v1", "causal-research": "causal.v1"}
DETECTORS = {"structure.v1", "lazarus.v1", "anomaly.v1", *REPORT_TYPES.values(), "activation.v1"}
RULES = set("""GD-ACTIVATION-COMPAT GD-ACTIVATION-COVER GD-ADAPTER-AUX GD-ADAPTER-COVER
GD-ADAPTER-INTEGRITY GD-ADAPTER-NUM GD-ADAPTER-OUTPUT GD-ADAPTER-REV GD-ANOM-001
GD-BEHAVIOR-001 GD-BEHAVIOR-002 GD-BEHAVIOR-BASE-PARSE GD-BEHAVIOR-COVER
GD-BEHAVIOR-FIXTURE GD-BEHAVIOR-INTEGRITY GD-BEHAVIOR-OUTPUT GD-BEHAVIOR-PARSE
GD-BEHAVIOR-TASK GD-CAUSAL-CONTROL GD-CAUSAL-COVER GD-CAUSAL-INTEGRITY
GD-CAUSAL-NO-EVENT GD-CAUSAL-OUTPUT GD-CAUSAL-REVIEW GD-COVER-001
GD-FMT-001 GD-FMT-002 GD-FMT-003 GD-INT-001 GD-INT-002 GD-INT-003 GD-INT-004
GD-LIMIT-001 GD-LIMIT-002 GD-LOAD-001 GD-NUM-001 GD-REF-COMPAT GD-REF-FILE
GD-REF-INTEGRITY GD-REF-LIMIT GD-REF-NUM GD-REF-OUTPUT GD-REF-TENSOR
GD-SHARD-001 GD-SHARD-002 GD-SHARD-003""".split())
GUARD_REASONS = {"invalid_action", "session_binding", "stale_action", "explicit_deny", "no_allow_rule",
                 "human_approval_required", "policy_allow", "replay", "approval_not_required",
                 "invalid_approval", "bound_approval", "unexpected_approval", "executor_failed",
                 "mock_completed", "authorization_expired"}
GUARD_KINDS = {"approval_denied", "approval_issued", "denied", "authorized", "failed", "executed"}
TRUST_OPERATIONS = {"approve", "release", "quarantine", "revoke"}
TRUST_OUTCOMES = {"approved", "eligible", "quarantined", "revoked"}
SUMMARY = {"report": "Forensic assessment recorded; review original local evidence.",
           "finding": "Forensic observation; not proof of malicious intent.",
           "guardian": "Mock authorization audit; no real tool execution.",
           "trust": "Signed trust lifecycle observation; no deployment or containment action."}


class ExportError(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise ExportError(reason)


def match(pattern, value, nullable=False):
    return (nullable and value is None) or (isinstance(value, str) and pattern.fullmatch(value) is not None)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def digest(value):
    return sha(canonical(value))


def timestamp(value):
    require(type(value) is int and 0 <= value <= 253402300799, "invalid_timestamp")
    try:
        return datetime.fromtimestamp(value, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    except (ValueError, OSError, OverflowError) as exc:
        raise ExportError("invalid_timestamp") from exc


def event(stream_id, source, category, identity, when, artifact=None, detectors=(), rule=None,
          severity=0, assessment=None, coverage=None, evidence=None, session=None, status=None,
          policy=None, observation=None, sequence=None):
    # Stream ID is a stable random local identifier, never an organization name or secret.
    event_id = "gd:" + digest([VERSION, stream_id, source, identity])
    return {"version": VERSION, "event_id": event_id, "timestamp": timestamp(when),
            "source": source, "category": category, "artifact_id": artifact,
            "detectors": sorted(detectors), "rule_id": rule, "severity": severity,
            "assessment": assessment, "coverage": coverage, "evidence_sha256": evidence,
            "session_sha256": session, "policy_sha256": policy, "status": status,
            "observation_sha256": observation, "source_sequence": sequence,
            "summary": SUMMARY[category], "recommended_action": "Review original local evidence."}


def report_events(raw, report, stream, when):
    require(isinstance(report, dict) and report.get("schema_version") == "1.0", "unsupported_report")
    kind = report.get("report_type")
    if kind is None:
        require(report.get("mode") in ("inspect", "static-reference-free"), "unsupported_report")
        source = "scan"
        ds = report.get("detectors")
        require(isinstance(ds, list) and len(ds) <= 64, "invalid_detectors")
        require(all(isinstance(d, dict) and isinstance(d.get("id"), str) and d["id"] in DETECTORS
                    for d in ds), "invalid_detectors")
        detectors = [d["id"] for d in ds]
    else:
        require(isinstance(kind, str) and kind in REPORT_TYPES and report.get("detector") == REPORT_TYPES[kind],
                "unsupported_report")
        source = kind
        detectors = [REPORT_TYPES[kind]]
        if kind == "behavioral-sandbox" and report.get("activation") is not None:
            require(isinstance(report["activation"], dict) and report["activation"].get("id") == "activation.v1",
                    "invalid_detectors")
            detectors.append("activation.v1")
    require(len(set(detectors)) == len(detectors), "duplicate_detectors")
    subject, cov = report.get("subject"), report.get("coverage")
    require(isinstance(subject, dict) and "artifact_id" in subject
            and match(ART, subject["artifact_id"], True), "invalid_subject")
    artifact = subject["artifact_id"]
    assessment = report.get("assessment")
    require(isinstance(assessment, str) and assessment in ASSESSMENTS and isinstance(cov, dict)
            and cov.get("status") in ("complete", "partial"), "invalid_assessment")
    coverage = cov["status"]
    findings = report.get("findings")
    require(isinstance(findings, list) and len(findings) <= MAX_FINDINGS, "finding_limit_or_invalid")
    report_hash = sha(raw)
    seen = set()
    levels = []
    rows = []
    for index, f in enumerate(findings):
        require(isinstance(f, dict) and isinstance(f.get("rule_id"), str) and f["rule_id"] in RULES
                and isinstance(f.get("severity"), str) and f["severity"] in SEVERITIES
                and match(HEX, f.get("evidence_id")), "invalid_finding")
        level = SEVERITIES[f["severity"]]
        levels.append(level)
        # The report's own evidence identifier is a claim, not a signature.
        # Bind the exact source report digest and position, avoiding collisions
        # when the scanner emits identical observations more than once.
        identity = [report_hash, index, f["evidence_id"]]
        row = event(stream, source, "finding", identity, when, artifact, detectors,
                    f["rule_id"], level, assessment, coverage, report_hash, observation=f["evidence_id"])
        require(row["event_id"] not in seen, "duplicate_event")
        seen.add(row["event_id"])
        rows.append(row)
    require((assessment == "quarantine_recommended") == (8 in levels), "inconsistent_assessment")
    require(assessment != "no_findings" or (coverage == "complete" and not rows), "inconsistent_assessment")
    require(assessment != "review_required" or (coverage == "complete" and bool(rows)), "inconsistent_assessment")
    require(assessment != "incomplete" or coverage == "partial", "inconsistent_assessment")
    severity = {"no_findings": 0, "review_required": 5, "quarantine_recommended": 8, "incomplete": 3}[assessment]
    return [event(stream, source, "report", [report_hash, "summary"], when, artifact, detectors,
                  severity=max([severity, *levels]), assessment=assessment, coverage=coverage,
                  evidence=report_hash), *rows]


def ledger_events(page, stream, source):
    require(isinstance(page, list) and 0 < len(page) <= MAX_PAGE, "invalid_ledger_page")
    events = []
    previous = 0
    for row in page:
        require(isinstance(row, dict) and type(row.get("seq")) is int and previous < row["seq"] < 2**63,
                "invalid_ledger_sequence")
        previous = row["seq"]
        evidence = digest(row) if source == "guardian" and set(row) == {
            "seq", "timestamp", "kind", "reason", "action_sha256", "session_sha256", "policy_sha256"} else None
        if source == "guardian":
            require(evidence is not None and isinstance(row["kind"], str) and row["kind"] in GUARD_KINDS
                    and isinstance(row["reason"], str) and row["reason"] in GUARD_REASONS
                    and match(HEX, row["action_sha256"], True) and match(HEX, row["session_sha256"], True)
                    and match(HEX, row["policy_sha256"]), "invalid_guardian_event")
            kind, reason = row["kind"], row["reason"]
            level = 5 if kind in ("denied", "approval_denied", "failed") else 0
            events.append(event(stream, source, "guardian", [previous, evidence], row["timestamp"],
                                detectors=(), rule=reason, severity=level, evidence=evidence,
                                session=row["session_sha256"], status=kind, policy=row["policy_sha256"],
                                observation=row["action_sha256"], sequence=previous))
        else:
            require(set(row) == {"seq", "timestamp", "source_hash", "artifact", "decision_digest",
                                 "operation", "outcome"} and match(HEX, row["source_hash"])
                    and match(ART, row["artifact"]) and match(HEX, row["decision_digest"])
                    and isinstance(row["operation"], str) and row["operation"] in TRUST_OPERATIONS
                    and isinstance(row["outcome"], str) and row["outcome"] in TRUST_OUTCOMES,
                    "invalid_trust_event")
            op, outcome = row["operation"], row["outcome"]
            require((op in ("approve", "release") and outcome in ("approved", "eligible"))
                    or (op == "quarantine" and outcome in ("quarantined", "revoked"))
                    or (op == "revoke" and outcome == "revoked"), "inconsistent_trust_event")
            evidence = digest(row)
            events.append(event(stream, source, "trust", [previous, evidence], row["timestamp"],
                                artifact=row["artifact"], rule=op,
                                severity=8 if outcome in ("quarantined", "revoked") else 0,
                                evidence=evidence, status=outcome, observation=row["decision_digest"], sequence=previous))
    return events


def export_events(raw, source, stream_id, *, observed_at=None):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_INPUT, "input_limit_or_invalid")
    require(match(HEX, stream_id), "invalid_stream_id")
    try:
        value = strict_json(raw)
        if source == "report":
            timestamp(observed_at)
            return report_events(raw, value, stream_id, observed_at)
        require(source in ("guardian", "trust") and observed_at is None, "invalid_source_or_timestamp")
        return ledger_events(value, stream_id, source)
    except (UnsafeArtifact, ValueError, TypeError, RecursionError, OverflowError) as exc:
        if isinstance(exc, ExportError):
            raise
        raise ExportError("invalid_source_document") from exc


def artex_projection(e):
    """Only trusted internal event records; no arbitrary source text forwarded."""
    # No source/destination IP, host, username, vendor alert or company field.
    # ARTEX persists signature, not arbitrary custom JSON attributes.
    signature = "|".join(["gd.v1", e["source"], e["category"], e["rule_id"] or "-",
                          e["assessment"] or "-", e["coverage"] or "-", e["status"] or "-",
                          e["artifact_id"] or "-", e["evidence_sha256"] or "-",
                          e["session_sha256"] or "-", e["policy_sha256"] or "-", e["observation_sha256"] or "-",
                          str(e["source_sequence"]) if e["source_sequence"] is not None else "-",
                          ",".join(e["detectors"]) or "-"])
    require(len(signature.encode("ascii")) <= 512, "projection_limit")
    return {"event_id": e["event_id"], "timestamp": e["timestamp"], "kind": "other",
            "action": "gd_model_security_observation", "outcome": "unknown",
            "signature": signature, "severity": e["severity"]}


def read_local(path):
    require("://" not in str(path), "local_input_required")
    meter = Meter(Budget(max_input_bytes=MAX_INPUT))
    with intake(path) as (root, single):
        require(single is not None, "regular_file_required")
        entries, rejected = inventory(root, single, meter)
        require(not rejected and single in entries and 0 < entries[single][3] <= MAX_INPUT, "input_limit_or_invalid")
        with open_artifact(root, single, entries[single]) as stream:
            data = meter.read(stream, entries[single][3])
            require(len(data) == entries[single][3] and not stream.read(1), "input_changed")
        after, rejected = inventory(root, single, meter)
        require(after == entries and not rejected, "input_changed")
    return data


def main(argv=None):
    parser = argparse.ArgumentParser(description="Offline, opt-in ARTEX-DEFENSE evidence export")
    parser.add_argument("path", help="local scan report or redacted ledger page JSON")
    parser.add_argument("--source", choices=("report", "guardian", "trust"), required=True)
    parser.add_argument("--stream-id", required=True, help="stable random 64 lowercase hex identifier")
    parser.add_argument("--observed-at", type=int, help="operator-supplied Unix seconds for untimed report")
    parser.add_argument("--format", choices=("evidence", "artex-jsonl"), default="evidence")
    parser.add_argument("--output", required=True, help="new local file; never overwrite")
    args = parser.parse_args(argv)
    try:
        rows = export_events(read_local(args.path), args.source, args.stream_id, observed_at=args.observed_at)
        if args.format == "artex-jsonl":
            output = b"".join(canonical(artex_projection(row)) + b"\n" for row in rows)
        else:
            output = canonical({"version": VERSION, "events": rows}) + b"\n"
        atomic_output(args.path, args.output, output)
    except (ExportError, UnsafeArtifact, UnsupportedArtifact, LimitError, OSError, ValueError):
        print("Export refused: invalid input, unsupported event, budget or output path.", file=sys.stderr)
        return 4
    print(f"Exported {len(rows)} local events; no network delivery attempted.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
