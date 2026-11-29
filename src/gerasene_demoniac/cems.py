"""Local graph exchange for CEMS; never connects to a live graph service."""
import argparse
from contextlib import closing
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import sqlite3
import sys

from . import artex, attestation
from .artifacts import UnsafeArtifact, UnsupportedArtifact, strict_json
from .cli import atomic_output
from .config import LimitError
from .core import canonical

VERSION = "gd.cems.v1"
MAX_DOC = 32 << 20
MAX_NODES = 12000
MAX_EDGES = 16000
MAX_RECORDS = 100000
MAX_PAGE = 1000
HEX = artex.HEX
ART = artex.ART
EVENT_ID = re.compile(r"gd:[0-9a-f]{64}")
TS = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
LEDGER = "cems-local.v1"
EVENT_FIELDS = set("""version event_id timestamp source category artifact_id detectors rule_id severity
assessment coverage evidence_sha256 session_sha256 policy_sha256 observation_sha256 source_sequence
status summary recommended_action""".split())


class GraphError(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise GraphError(reason)


def match(regex, value, nullable=False):
    return artex.match(regex, value, nullable)


def fields(value, keys):
    require(isinstance(value, dict) and set(value) == set(keys), "invalid_fields")


def timestamp(value):
    require(match(TS, value), "invalid_timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        require(parsed.tzinfo == timezone.utc, "invalid_timestamp")
    except ValueError as exc:
        raise GraphError("invalid_timestamp") from exc


def parse(raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_DOC, "input_limit")
    try:
        return strict_json(raw)
    except (UnsafeArtifact, ValueError, RecursionError) as exc:
        raise GraphError("invalid_json") from exc


def validate_event(row):
    fields(row, EVENT_FIELDS)
    require(row["version"] == artex.VERSION and match(EVENT_ID, row["event_id"]), "invalid_event")
    timestamp(row["timestamp"])
    cat, src = row["category"], row["source"]
    require(isinstance(cat, str) and cat in artex.SUMMARY and
            row["summary"] == artex.SUMMARY[cat] and
            row["recommended_action"] == "Review original local evidence.", "invalid_event")
    require(match(ART, row["artifact_id"], True) and match(HEX, row["evidence_sha256"]) and
            all(match(HEX, row[k], True) for k in ("session_sha256", "policy_sha256", "observation_sha256")),
            "invalid_digest")
    ds = row["detectors"]
    require(isinstance(ds, list) and len(ds) <= len(artex.DETECTORS) and
            all(isinstance(d, str) and d in artex.DETECTORS for d in ds) and
            ds == sorted(set(ds)), "invalid_detectors")
    require(type(row["severity"]) is int and row["severity"] in (0, 3, 5, 8), "invalid_severity")
    if cat in ("report", "finding"):
        require(isinstance(src, str) and src in {"scan", *artex.REPORT_TYPES} and
                isinstance(row["assessment"], str) and row["assessment"] in artex.ASSESSMENTS and
                row["coverage"] in ("complete", "partial") and
                all(row[k] is None for k in ("session_sha256", "policy_sha256", "source_sequence", "status")),
                "invalid_report_event")
        if src != "scan":
            expected = [artex.REPORT_TYPES[src]]
            if src == "behavioral-sandbox" and "activation.v1" in ds:
                expected.append("activation.v1")
            require(ds == sorted(expected), "invalid_detectors")
        else:
            require(set(ds) <= {"structure.v1", "lazarus.v1", "anomaly.v1"}, "invalid_detectors")
        assessment = row["assessment"]
        require(assessment != "incomplete" or row["coverage"] == "partial", "inconsistent_assessment")
        require(assessment not in ("no_findings", "review_required") or row["coverage"] == "complete",
                "inconsistent_assessment")
        if cat == "report":
            allowed_levels = {"no_findings": (0,), "incomplete": (3, 5),
                              "review_required": (5,), "quarantine_recommended": (8,)}
            require(row["rule_id"] is None and row["observation_sha256"] is None and
                    row["severity"] in allowed_levels[assessment], "invalid_summary")
        else:
            require(isinstance(row["rule_id"], str) and row["rule_id"] in artex.RULES and
                    match(HEX, row["observation_sha256"]) and row["severity"] in (3, 5, 8) and
                    assessment != "no_findings" and (row["severity"] != 8 or assessment == "quarantine_recommended"),
                    "invalid_finding")
    else:
        require(src == cat and not ds and row["assessment"] is None and row["coverage"] is None and
                type(row["source_sequence"]) is int and 0 < row["source_sequence"] < 2**63, "invalid_ledger_event")
        if cat == "guardian":
            require(isinstance(row["status"], str) and row["status"] in artex.GUARD_KINDS and
                    isinstance(row["rule_id"], str) and row["rule_id"] in artex.GUARD_REASONS and
                    row["artifact_id"] is None and match(HEX, row["policy_sha256"]) and
                    row["severity"] == (5 if row["status"] in ("denied", "approval_denied", "failed") else 0),
                    "invalid_guardian")
        else:
            op, status = row["rule_id"], row["status"]
            require(isinstance(op, str) and op in artex.TRUST_OPERATIONS and
                    isinstance(status, str) and status in artex.TRUST_OUTCOMES and
                    ((op in ("approve", "release") and status in ("approved", "eligible")) or
                     (op == "quarantine" and status in ("quarantined", "revoked")) or
                     (op == "revoke" and status == "revoked")) and
                    match(ART, row["artifact_id"]) and match(HEX, row["observation_sha256"]) and
                    row["session_sha256"] is None and row["policy_sha256"] is None and
                    row["severity"] == (8 if status in ("quarantined", "revoked") else 0), "invalid_trust")
    return row


def soc_records(raw):
    doc = parse(raw)
    fields(doc, ("version", "events"))
    require(doc["version"] == artex.VERSION and isinstance(doc["events"], list) and
            0 < len(doc["events"]) <= MAX_PAGE, "invalid_soc_envelope")
    rows = [validate_event(e) for e in doc["events"]]
    require(len({e["event_id"] for e in rows}) == len(rows), "duplicate_event")
    return sorted(rows, key=lambda e: e["event_id"])


def revision(row):
    # Hash structured identifiers rather than leaking repository/revision names.
    return {"source_sha256": artex.digest(row["source"]),
            "revision_sha256": artex.digest([row["source"], row["revision"]]),
            "artifact_id": row["artifact_id"]}


def signed_lineage(raw, trust_raw, pin, observed_at):
    """Check publisher signature offline; lineage remains a claim, not truth."""
    when = artex.timestamp(observed_at)
    try:
        _, keys = attestation.trust_store(trust_raw, pin)
        value, envelope_hash, signer = attestation.verify(raw, attestation.MANIFEST, keys)
        m = attestation.manifest(value)
    except (attestation.AttestationError, TypeError, ValueError) as exc:
        raise GraphError("manifest_verification_failed") from exc
    claims = m["claims"]
    adapters = sorted([revision(a) for a in claims["adapters"]], key=artex.digest)
    require(len({artex.digest(a) for a in adapters}) == len(adapters), "duplicate_adapter_claim")
    return {"manifest_sha256": envelope_hash, "signer_keyid": signer, "trust_sha256": pin,
            "timestamp": when, "model": revision(m), "generation": m["generation"],
            "base": revision(claims["base"]) if claims["base"] else None, "adapters": adapters}


def validate_lineage(row):
    fields(row, ("manifest_sha256", "signer_keyid", "trust_sha256", "timestamp",
                 "model", "generation", "base", "adapters"))
    require(all(match(HEX, row[k]) for k in ("manifest_sha256", "signer_keyid", "trust_sha256")) and
            type(row["generation"]) is int and 0 < row["generation"] < 2**63, "invalid_lineage")
    timestamp(row["timestamp"])
    def ref(value):
        fields(value, ("source_sha256", "revision_sha256", "artifact_id"))
        require(match(HEX, value["source_sha256"]) and match(HEX, value["revision_sha256"]) and
                match(ART, value["artifact_id"]), "invalid_revision")
    ref(row["model"])
    if row["base"] is not None:
        ref(row["base"])
    require(isinstance(row["adapters"], list) and len(row["adapters"]) <= 64, "invalid_adapters")
    for a in row["adapters"]:
        ref(a)
    ids = [artex.digest(a) for a in row["adapters"]]
    require(ids == sorted(set(ids)), "invalid_adapters")
    # Exact self-derivation is nonsensical; no attempt to infer ancestry cycles.
    require(row["base"] != row["model"], "self_derivation")
    return row


def graph(scope, kind, records):
    """Pure deterministic graph projection, typed IDs and provenance per edge."""
    require(match(HEX, scope), "invalid_scope")
    require(isinstance(records, list) and 0 < len(records) <= MAX_PAGE, "invalid_records")
    require(isinstance(kind, str) and kind in ("soc", "lineage"), "invalid_kind")
    if kind == "soc":
        records = sorted([validate_event(e) for e in records], key=lambda e: e["event_id"])
        require(len({e["event_id"] for e in records}) == len(records), "duplicate_event")
        # A report summary and its findings can arrive independently, but they
        # must agree when in the same packet or later in the same ledger.
    else:
        require(len(records) == 1, "one_manifest_per_packet")
        records = [validate_lineage(records[0])]
    nodes, edges = {}, {}

    def node(label, identity, props=None):
        ident = "gn:" + artex.digest([VERSION, scope, label, identity])
        value = {"id": ident, "label": label, "properties": props or {}}
        require(ident not in nodes or nodes[ident] == value, "node_conflict")
        nodes[ident] = value
        return ident

    def edge(a, rel, b, evidence, when, basis):
        ident = "ge:" + artex.digest([VERSION, scope, a, rel, b, evidence])
        value = {"id": ident, "from": a, "type": rel, "to": b, "evidence_sha256": evidence,
                 "timestamp": when, "basis": basis, "confidence": "not_calibrated"}
        require(ident not in edges or edges[ident] == value, "edge_conflict")
        edges[ident] = value

    def artifact(ident):
        return node("ArtifactDigest", ident, {"artifact_id": ident})

    def evidence(ident):
        return node("Evidence", ident, {"sha256": ident})

    def rev(label, value):
        return node(label, value, value)

    for row in records:
        when = row["timestamp"]
        if kind == "lineage":
            ev = row["manifest_sha256"]
            proof = evidence(ev)
            signer = node("PublisherKey", row["signer_keyid"], {"keyid": row["signer_keyid"]})
            m = rev("ModelRevision", row["model"])
            statement = node("ManifestObservation", ev, {"manifest_sha256": ev,
                             "trust_sha256": row["trust_sha256"], "generation": row["generation"],
                             "signature_status": "producer_reports_verified"})
            edge(statement, "SUPPORTED_BY", proof, ev, when, "structural")
            edge(statement, "REPORTS_SIGNER", signer, ev, when, "reported_observation")
            edge(statement, "DESCRIBES", m, ev, when, "publisher_claim")
            edge(m, "HAS_ARTIFACT", artifact(row["model"]["artifact_id"]), ev, when, "publisher_claim")
            if row["base"]:
                base = rev("ModelRevision", row["base"])
                edge(m, "DERIVED_FROM", base, ev, when, "publisher_claim")
                edge(base, "HAS_ARTIFACT", artifact(row["base"]["artifact_id"]), ev, when, "publisher_claim")
            for a in row["adapters"]:
                adapter = rev("AdapterRevision", a)
                edge(m, "USES_ADAPTER", adapter, ev, when, "publisher_claim")
                edge(adapter, "HAS_ARTIFACT", artifact(a["artifact_id"]), ev, when, "publisher_claim")
            continue
        ev, cat = row["evidence_sha256"], row["category"]
        # Evidence identity is a correlator, not authentication.
        proof = evidence(ev)
        if cat in ("report", "finding"):
            run_props = {k: row[k] for k in ("source", "artifact_id", "assessment", "coverage", "detectors")}
            run_props["report_sha256"] = ev
            run = node("ScanRun", ev, run_props)
            # Scan-level relations use report observation time. Replaying the
            # same evidence with a different timestamp is a conflict, not an update.
            edge(run, "SUPPORTED_BY", proof, ev, when, "structural")
            if row["artifact_id"]:
                edge(run, "SCANNED", artifact(row["artifact_id"]), ev, when, "reported_observation")
            if cat == "finding":
                finding = node("Finding", row["event_id"], {k: row[k] for k in
                               ("event_id", "rule_id", "severity", "observation_sha256")})
                edge(run, "PRODUCED", finding, ev, when, "reported_observation")
                edge(finding, "SUPPORTED_BY", proof, ev, when, "reported_observation")
            # Preserve each source event, including summary severity/coverage.
            obs = node("EventObservation", row["event_id"], row)
            edge(obs, "DESCRIBES", finding if cat == "finding" else run, ev, when, "structural")
        elif cat == "guardian":
            decision = node("PolicyDecision", row["event_id"], row)
            edge(decision, "SUPPORTED_BY", proof, ev, when, "structural")
            if row["observation_sha256"]:
                action = node("AgentAction", row["observation_sha256"],
                              {"action_sha256": row["observation_sha256"], "mode": "mock"})
                edge(decision, "EVALUATED", action, ev, when, "reported_observation")
                if row["session_sha256"]:
                    session = node("Session", row["session_sha256"], {"session_sha256": row["session_sha256"]})
                    edge(action, "OBSERVED_IN", session, ev, when, "reported_observation")
            policy = node("PolicyDigest", row["policy_sha256"], {"sha256": row["policy_sha256"]})
            edge(decision, "REFERENCES_POLICY", policy, ev, when, "reported_observation")
        else:
            decision = node("TrustObservation", row["event_id"], row)
            edge(decision, "SUPPORTED_BY", proof, ev, when, "structural")
            edge(decision, "CONCERNS_ARTIFACT", artifact(row["artifact_id"]), ev, when, "reported_observation")
            signed = node("SignedDecisionDigest", row["observation_sha256"], {"sha256": row["observation_sha256"]})
            edge(decision, "REFERENCES_DECISION", signed, ev, when, "reported_observation")
    require(len(nodes) <= MAX_NODES and len(edges) <= MAX_EDGES, "graph_limit")
    body = {"version": VERSION, "scope_id": scope, "source_kind": kind, "records": records,
            "nodes": sorted(nodes.values(), key=lambda n: n["id"]),
            "edges": sorted(edges.values(), key=lambda e: e["id"])}
    return {**body, "packet_id": "gp:" + artex.digest(body)}


def verify_packet(raw, scope):
    doc = parse(raw)
    fields(doc, ("version", "scope_id", "source_kind", "records", "nodes", "edges", "packet_id"))
    require(doc["version"] == VERSION and doc["scope_id"] == scope, "scope_or_version_mismatch")
    # Re-derive graph and require byte-equivalent canonical structure; arbitrary
    # labels, relationships, timestamps, extra properties and forged IDs fail.
    rebuilt = graph(scope, doc["source_kind"], doc["records"])
    require(canonical(doc) == canonical(rebuilt), "projection_mismatch")
    return rebuilt


def initialize(path):
    path = Path(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    os.close(fd)
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            PRAGMA synchronous=FULL;
            CREATE TABLE metadata(version TEXT NOT NULL);
            INSERT INTO metadata VALUES ('cems-local.v1');
            CREATE TABLE packets(id TEXT PRIMARY KEY, scope TEXT NOT NULL);
            CREATE TABLE nodes(id TEXT PRIMARY KEY, scope TEXT NOT NULL, body BLOB NOT NULL);
            CREATE TABLE edges(id TEXT PRIMARY KEY, scope TEXT NOT NULL, body BLOB NOT NULL);
        """)
        db.commit()


class LocalGraph:
    """Reference receiver, not CEMS itself. Trusted private local ledger."""
    def __init__(self, path, scope):
        require(match(HEX, scope), "invalid_scope")
        self.path, self.scope = Path(path).absolute(), scope

    def _connect(self):
        if self.path.is_symlink() or not self.path.is_file() or self.path.stat().st_mode & 0o077:
            raise GraphError("unsafe_or_missing_ledger")
        db = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=5)
        try:
            db.execute("PRAGMA synchronous=FULL")
            require(db.execute("SELECT version FROM metadata").fetchall() == [(LEDGER,)], "ledger_version")
            return db
        except Exception:
            db.close()
            raise

    def ingest(self, raw):
        packet = verify_packet(raw, self.scope)
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM packets WHERE id=? AND scope=?",
                          (packet["packet_id"], self.scope)).fetchone():
                return {"status": "duplicate", "packet_id": packet["packet_id"], "nodes_added": 0, "edges_added": 0}
            counts = {}
            for table in ("nodes", "edges"):
                added = 0
                total = db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                for item in packet[table]:
                    body = canonical(item)
                    old = db.execute(f"SELECT scope,body FROM {table} WHERE id=?", (item["id"],)).fetchone()
                    require(old is None or old == (self.scope, body), "immutable_graph_conflict")
                    if old is None:
                        require(total + added < MAX_RECORDS, "ledger_capacity")
                        db.execute(f"INSERT INTO {table} VALUES(?,?,?)", (item["id"], self.scope, body))
                        added += 1
                counts[table + "_added"] = added
            require(db.execute("SELECT COUNT(*) FROM packets").fetchone()[0] < MAX_RECORDS, "ledger_capacity")
            db.execute("INSERT INTO packets VALUES(?,?)", (packet["packet_id"], self.scope))
        return {"status": "ingested", "packet_id": packet["packet_id"], **counts}

    def page(self, kind, *, after="", limit=100):
        require(kind in ("nodes", "edges") and type(limit) is int and 1 <= limit <= MAX_PAGE and
                (after == "" or match(re.compile(r"g[ne]:[0-9a-f]{64}"), after)), "invalid_page")
        with closing(self._connect()) as db:
            return [parse(row[0]) for row in db.execute(
                f"SELECT body FROM {kind} WHERE scope=? AND id>? ORDER BY id LIMIT ?", (self.scope, after, limit))]


def main(argv=None):
    parser = argparse.ArgumentParser(description="Offline CEMS graph exchange and reference receiver")
    subs = parser.add_subparsers(dest="command", required=True)
    for command in ("export", "lineage", "ingest", "init"):
        sub = subs.add_parser(command)
        sub.add_argument("path")
        if command != "init":
            sub.add_argument("--scope-id", required=True)
        if command in ("export", "lineage"):
            sub.add_argument("--output", required=True)
        if command == "lineage":
            sub.add_argument("--trust-store", required=True)
            sub.add_argument("--trust-sha256", required=True)
            sub.add_argument("--observed-at", required=True, type=int)
        if command == "ingest":
            sub.add_argument("--ledger", required=True)
    args = parser.parse_args(argv)
    try:
        require("://" not in args.path, "local_only")
        if args.command == "init":
            initialize(args.path)
            result = {"status": "initialized"}
        elif args.command == "ingest":
            require("://" not in args.ledger, "local_only")
            result = LocalGraph(args.ledger, args.scope_id).ingest(artex.read_local(args.path))
        else:
            raw = artex.read_local(args.path)
            protected = ()
            if args.command == "lineage":
                records = [signed_lineage(raw, artex.read_local(args.trust_store), args.trust_sha256, args.observed_at)]
                kind, protected = "lineage", (args.trust_store,)
            else:
                records, kind = soc_records(raw), "soc"
            packet = graph(args.scope_id, kind, records)
            output = canonical(packet) + b"\n"
            require(len(output) <= MAX_DOC, "output_limit")
            atomic_output(args.path, args.output, output, protected=protected)
            result = {"status": "exported", "packet_id": packet["packet_id"],
                      "nodes": len(packet["nodes"]), "edges": len(packet["edges"])}
    except (GraphError, artex.ExportError, UnsafeArtifact, UnsupportedArtifact, LimitError,
            OSError, sqlite3.Error, TypeError, ValueError, RecursionError):
        print("Graph operation refused: invalid input, conflict, budget or local ledger failure.", file=sys.stderr)
        return 4
    print(canonical(result).decode("ascii"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
