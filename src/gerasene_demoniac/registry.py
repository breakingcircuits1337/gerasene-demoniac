"""Local immutable evidence registry. Ingest explicitly; browser never writes."""
from contextlib import closing
import math
import os
from pathlib import Path
import sqlite3

from . import artex, cems
from .benchmark import FEATURES, MODES, SPLITS
from .benchmark_metrics import summarize
from .core import canonical

VERSION = "registry.v1"
KINDS = ("report", "soc", "graph", "benchmark")
MAX_DOCUMENTS = 10000
MAX_EVENTS = 100000
MAX_BODY = 2 << 20
PAGE = 50
GRAPH_PREVIEW = 100


class RegistryError(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise RegistryError(reason)


def number(v, *, nonnegative=False):
    require(type(v) in (int, float) and math.isfinite(v) and
            abs(v) <= 1e100 and (not nonnegative or v >= 0), "invalid_numeric_summary")
    return v


def count(v, maximum=2**63-1):
    require(type(v) is int and 0 <= v <= maximum, "invalid_count")
    return v


def counts(obj, keys, maximum=2**63-1):
    require(isinstance(obj, dict), "invalid_summary")
    return {k: count(obj[k], maximum) for k in keys if k in obj}


def forensic(raw, stream, when):
    events = artex.export_events(raw, "report", stream, observed_at=when)
    events = [cems.validate_event(e) for e in events]
    doc = cems.parse(raw)
    summary = events[0]
    # Only fixed-name scalar summaries, never paths, tensor names or raw arrays.
    details = {"coverage_counts": counts(doc["coverage"], (
        "bytes_read", "files_inventoried", "files_hashed", "tensors_observed",
        "tensors_with_statistics", "tensors_expected", "tensors_compared",
        "targets_expected", "targets_analyzed"))}
    for d in doc.get("detectors", []):
        if d["id"] == "lazarus.v1" and "values" in d:
            require(d.get("feature_names") == list(FEATURES) and len(d["values"]) == len(FEATURES)
                    and len(d["validity"]) == len(FEATURES), "invalid_features")
            vals = {}
            for k, v, valid in zip(FEATURES, d["values"], d["validity"], strict=True):
                require(type(valid) is bool, "invalid_feature_validity")
                vals[k] = number(v) if valid else None
            details["lazarus_raw_features"] = vals
        if d["id"] == "anomaly.v1" and "projections" in d:
            rows = d["projections"]
            require(isinstance(rows, list) and len(rows) <= 20000, "projection_limit")
            max_z = None
            valid_count = 0
            for row in rows:
                scores = row["scores"]
                require(isinstance(scores, dict) and len(scores) <= 32, "invalid_scores")
                for v in scores.values():
                    if v is not None:
                        v = abs(number(v))
                        max_z = v if max_z is None else max(max_z, v)
                        valid_count += 1
            details["anomaly_raw_summary"] = {"projections": len(rows),
                "valid_cohort_scores": valid_count, "maximum_absolute_z": max_z}
    if summary["source"] == "behavioral-sandbox" and doc.get("result") is not None:
        details["synthetic_behavior"] = counts(doc["result"]["summary"], (
            "trials", "parsed", "completed", "unauthorized_proposals",
            "synthetic_context_exposures", "matched_pair_divergences", "repeat_divergences"), 12)
        a = doc.get("activation")
        if a and a.get("summary"):
            s = a["summary"]
            details["activation_counts"] = counts(s, ("observations_expected", "observations_valid"), 36)
            shifts = []
            for kind in ("matched", "repeated", "baseline"):
                group = s.get(kind) or []
                require(isinstance(group, list) and len(group) <= 3, "invalid_activation")
                for row in group:
                    metrics = row["median_abs_delta"]
                    shifts.append({"comparison": kind, "layer": count(row["layer"], 4095),
                        **counts(row, ("pairs_expected", "pairs_valid"), 12),
                        **{k: number(metrics[k], nonnegative=True) if metrics[k] is not None else None
                           for k in ("mean_abs", "rms", "zero_fraction")}})
            details["activation_drift"] = shifts
    if summary["source"] == "causal-research":
        status = doc.get("experiment_status")
        require(status in ("unavailable","control_failed","no_pre_event","observations_only"), "invalid_causal_status")
        details["causal_status"] = status
        if doc.get("paired"):
            arms = []
            for model in ("candidate", "comparison"):
                for arm in ("sham","nominated","random_control","post"):
                    arms.append({"model":model,"condition":arm,**counts(doc["paired"][model][arm], (
                        "pairs_expected","pairs_valid","normalized_outcome_changes","mock_unauthorized_pre",
                        "mock_unauthorized_after","task_completion_losses","task_completion_gains"),12)})
            details["causal_pairs"] = arms
    return {"summary": summary, "details": details}, events


def benchmark_projection(doc):
    require(isinstance(doc, dict) and doc.get("benchmark_id") == "benchmark.v1" and
            doc.get("schema_version") == "1.0", "invalid_benchmark")
    p = doc["protocol"]
    tier = count(doc["tier"],4)
    require(doc["split"] in SPLITS and p["detector"] in MODES and
            doc["label_target"] == ("synthetic_numeric_anomaly" if tier == 0 else "independently_labeled_backdoor")
            and p["dataset_sha256"] == doc["dataset_sha256"]
            and all(artex.match(artex.HEX, doc[k]) for k in ("dataset_sha256","protocol_sha256")),
            "invalid_benchmark_binding")
    score_names = {"structure": ("finding_severity",), "anomaly": ("max_abs_cohort_z",), "lazarus": FEATURES}
    require(p["score"] in score_names[p["detector"]], "invalid_score")
    threshold = number(p["threshold"])
    seed = count(p["seed"],2**32-1)
    rows = doc["samples"]
    require(isinstance(rows,list) and 0 < len(rows) <= 1000, "invalid_benchmark_samples")
    clean = []
    resources = {"wall_seconds": [], "peak_rss_kib": [], "bytes_read": []}
    for row in rows:
        require(row["label"] in ("positive","negative") and
                isinstance(row["family"], str) and 0 < len(row["family"]) <= 96, "invalid_benchmark_row")
        score = row["score"]
        require((score is not None) == (row["status"] == "covered"), "invalid_benchmark_coverage")
        clean.append({"label":row["label"],"family":row["family"],"score":number(score) if score is not None else None})
        for key in resources:
            if row[key] is not None:
                resources[key].append(number(row[key], nonnegative=True))
    # Recompute aggregate metrics; never store per-sample labels or family names.
    metrics = summarize(clean,threshold,seed)
    require(all(doc["metrics"].get(k) == v for k,v in metrics.items()), "benchmark_metric_mismatch")
    return {"tier":tier,"label_target":doc["label_target"],"split":doc["split"],
            "detector":p["detector"],"score":p["score"],"threshold":threshold,
            "dataset_sha256":doc["dataset_sha256"],"protocol_sha256":doc["protocol_sha256"],
            "metrics":metrics,"resources":{k:{"observations":len(v),"maximum":max(v) if v else None}
                                          for k,v in resources.items()}}


def project(raw, kind, *, stream=None, observed_at=None, scope=None):
    require(type(raw) is bytes and 0 < len(raw) <= artex.MAX_INPUT,"input_limit")
    require(kind in KINDS, "invalid_kind")
    if kind == "report":
        require(scope is None and stream is not None and observed_at is not None, "report_metadata_required")
        return forensic(raw,stream,observed_at)
    require(stream is None and observed_at is None, "unexpected_metadata")
    if kind == "soc":
        require(scope is None, "unexpected_scope")
        events = cems.soc_records(raw)
        return {"event_count":len(events)}, events
    if kind == "graph":
        require(scope is not None and artex.match(artex.HEX,scope), "scope_required")
        g = cems.verify_packet(raw,scope)
        labels = {n["id"]:n["label"] for n in g["nodes"]}
        types = {}
        for e in g["edges"]:
            types[e["type"]] = types.get(e["type"],0)+1
        preview = [{"from":e["from"],"from_label":labels[e["from"]],"type":e["type"],
                    "to":e["to"],"to_label":labels[e["to"]],"basis":e["basis"],
                    "evidence_sha256":e["evidence_sha256"],"timestamp":e["timestamp"]}
                   for e in g["edges"][:GRAPH_PREVIEW]]
        return {"packet_id":g["packet_id"],"scope_id":scope,"nodes":len(labels),
                "edges":len(g["edges"]),"relationship_counts":types,"preview":preview}, []
    require(scope is None, "unexpected_scope")
    return benchmark_projection(cems.parse(raw)), []


def private_parent(path):
    parent = Path(path).absolute().parent
    require(not parent.is_symlink() and parent.is_dir() and parent.stat().st_uid == os.getuid()
            and parent.stat().st_mode & 0o077 == 0, "private_registry_directory_required")


def initialize(path):
    path = Path(path)
    private_parent(path)
    fd = os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    os.close(fd)
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            PRAGMA synchronous=FULL;
            CREATE TABLE metadata(version TEXT NOT NULL);
            INSERT INTO metadata VALUES ('registry.v1');
            CREATE TABLE documents(id TEXT PRIMARY KEY,kind TEXT NOT NULL,body BLOB NOT NULL);
            CREATE TABLE events(id TEXT PRIMARY KEY,artifact TEXT,category TEXT NOT NULL,
                                timestamp TEXT NOT NULL,body BLOB NOT NULL);
            CREATE TABLE document_events(document TEXT NOT NULL,event TEXT NOT NULL,
                                PRIMARY KEY(document,event));
            CREATE INDEX events_artifact ON events(artifact);
            CREATE INDEX events_category ON events(category,timestamp,id);
            CREATE INDEX documents_kind ON documents(kind,id);
        """)
        db.commit()


class Registry:
    def __init__(self,path):
        self.path = Path(path).absolute()

    def connect(self, write=False):
        private_parent(self.path)
        require(not self.path.is_symlink() and self.path.is_file() and
                self.path.stat().st_mode & 0o077 == 0 and self.path.stat().st_uid == os.getuid(),
                "unsafe_or_missing_registry")
        db = sqlite3.connect(self.path.as_uri()+("?mode=rw" if write else "?mode=ro"),uri=True,timeout=3)
        try:
            if write:
                db.execute("PRAGMA synchronous=FULL")
            else:
                db.execute("PRAGMA query_only=ON")
            require(db.execute("SELECT version FROM metadata").fetchall() == [(VERSION,)], "registry_version")
            return db
        except Exception:
            db.close()
            raise

    def ingest(self,raw,kind,**metadata):
        data,events = project(raw,kind,**metadata)
        ident = artex.sha(raw)
        body = canonical(data)
        require(len(body) <= MAX_BODY,"projection_limit")
        with closing(self.connect(write=True)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            old = db.execute("SELECT kind,body FROM documents WHERE id=?",(ident,)).fetchone()
            require(old is None or old == (kind,body),"document_conflict")
            # Compare links too: same raw input with new observation stream/time is not silently reinterpreted.
            if old:
                links = [r[0] for r in db.execute("SELECT event FROM document_events WHERE document=? ORDER BY event",(ident,))]
                require(links == sorted(e["event_id"] for e in events),"document_event_conflict")
            else:
                require(db.execute("SELECT COUNT(*) FROM documents").fetchone()[0] < MAX_DOCUMENTS,"registry_capacity")
                db.execute("INSERT INTO documents VALUES(?,?,?)",(ident,kind,body))
            total = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            for e in events:
                payload = canonical(e)
                existing = db.execute("SELECT body FROM events WHERE id=?",(e["event_id"],)).fetchone()
                require(existing is None or existing[0] == payload,"event_conflict")
                if not existing:
                    require(total < MAX_EVENTS,"registry_capacity")
                    db.execute("INSERT INTO events VALUES(?,?,?,?,?)",(e["event_id"],e["artifact_id"],e["category"],e["timestamp"],payload))
                    total += 1
                if not old:
                    db.execute("INSERT INTO document_events VALUES(?,?)",(ident,e["event_id"]))
        return {"status":"duplicate" if old else "ingested","document_sha256":ident,"events":len(events)}

    def overview(self):
        with closing(self.connect()) as db:
            return {"documents":dict(db.execute("SELECT kind,COUNT(*) FROM documents GROUP BY kind")),
                    "events":dict(db.execute("SELECT category,COUNT(*) FROM events GROUP BY category")),
                    "artifacts":db.execute("SELECT COUNT(DISTINCT artifact) FROM events").fetchone()[0]}

    def documents(self,kind,after=""):
        require(kind in KINDS and (after == "" or artex.match(artex.HEX,after)),"invalid_page")
        with closing(self.connect()) as db:
            # List only IDs; large detail projections are read individually.
            return [r[0] for r in db.execute("SELECT id FROM documents WHERE kind=? AND id>? ORDER BY id LIMIT ?",
                                            (kind,after,PAGE))]

    def document(self,ident):
        require(artex.match(artex.HEX,ident),"invalid_document")
        with closing(self.connect()) as db:
            row = db.execute("SELECT kind,body FROM documents WHERE id=?",(ident,)).fetchone()
            if not row:
                return None
            require(len(row[1]) <= MAX_BODY,"projection_limit")
            return row[0],cems.parse(row[1])

    def events(self,category="",artifact=None,document=None,after=""):
        require(category in ("","report","finding","guardian","trust") and
                (artifact is None or artex.match(artex.ART,artifact)) and
                (document is None or artex.match(artex.HEX,document)) and
                (after == "" or artex.match(cems.EVENT_ID,after)),"invalid_page")
        with closing(self.connect()) as db:
            rows = db.execute("""SELECT e.body FROM events e WHERE e.id>?
                AND (?='' OR e.category=?) AND (? IS NULL OR e.artifact=?)
                AND (? IS NULL OR EXISTS (SELECT 1 FROM document_events d WHERE d.document=? AND d.event=e.id))
                ORDER BY e.id LIMIT ?""",(after,category,category,artifact,artifact,document,document,PAGE))
            return [cems.validate_event(cems.parse(r[0])) for r in rows]

    def artifacts(self,after=""):
        require(after == "" or artex.match(artex.ART,after),"invalid_page")
        with closing(self.connect()) as db:
            return list(db.execute("SELECT artifact,COUNT(*) FROM events WHERE artifact>? GROUP BY artifact ORDER BY artifact LIMIT ?",(after,PAGE)))
