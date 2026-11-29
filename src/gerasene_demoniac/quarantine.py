"""Persistent offline trust decision lifecycle. No model execution or file quarantine moves."""
from contextlib import closing
import os
from pathlib import Path
import sqlite3
import time

from .artifacts import UnsafeArtifact, UnsupportedArtifact, intake, inventory
from .attestation import (MANIFEST, DECISION, AttestationError, decision, manifest, policy,
                          require, sha, trust_store, verify, verify_report)
from .config import Budget, LimitError, Meter
from .differential import snapshot

VERSION = "trust.v1"
MAX_EVENTS = 100000


def _now():
    return int(time.time())


def initialize(path):
    """Explicit one-time creation; never reset or create on verification."""
    path = Path(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    os.close(fd)
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            PRAGMA synchronous=FULL;
            CREATE TABLE metadata (version TEXT NOT NULL);
            INSERT INTO metadata VALUES ('trust.v1');
            CREATE TABLE trust_epoch (epoch INTEGER NOT NULL, digest TEXT NOT NULL);
            CREATE TABLE policy_epoch (source TEXT PRIMARY KEY, epoch INTEGER NOT NULL, digest TEXT NOT NULL);
            CREATE TABLE current (
                source TEXT PRIMARY KEY, sequence INTEGER NOT NULL, generation INTEGER NOT NULL,
                revision TEXT NOT NULL, artifact TEXT NOT NULL, decision_digest TEXT NOT NULL,
                status TEXT NOT NULL);
            CREATE TABLE history (
                source TEXT NOT NULL, artifact TEXT NOT NULL, generation INTEGER NOT NULL, revision TEXT NOT NULL,
                PRIMARY KEY(source,artifact), UNIQUE(source,revision));
            CREATE TABLE blocked (artifact TEXT PRIMARY KEY, source TEXT NOT NULL, status TEXT NOT NULL);
            CREATE TABLE events (
                seq INTEGER PRIMARY KEY, timestamp INTEGER NOT NULL, source_hash TEXT NOT NULL,
                artifact TEXT NOT NULL, decision_digest TEXT NOT NULL, operation TEXT NOT NULL,
                outcome TEXT NOT NULL);
        """)
        db.commit()


class Lifecycle:
    def __init__(self, ledger, *, trust_bytes, trust_pin, policy_bytes, policy_pin):
        self.ledger = Path(ledger).absolute()
        self.trust_epoch, self.keys = trust_store(trust_bytes, trust_pin)
        self.trust_pin, self.policy_pin = trust_pin, policy_pin
        self.policy = policy(policy_bytes, policy_pin)

    def _connect(self):
        if self.ledger.is_symlink() or not self.ledger.is_file() or self.ledger.stat().st_mode & 0o077:
            raise OSError("unsafe or missing ledger")
        db = sqlite3.connect(self.ledger.as_uri() + "?mode=rw", uri=True, timeout=5)
        try:
            db.execute("PRAGMA synchronous=FULL")
            require(db.execute("SELECT version FROM metadata").fetchall() == [(VERSION,)], "ledger_version")
            return db
        except Exception:
            db.close()
            raise

    def _epochs(self, db):
        """Persist independently supplied trusted epochs before accepting any decision."""
        old = db.execute("SELECT epoch,digest FROM trust_epoch").fetchall()
        require(len(old) <= 1, "ledger_integrity")
        if old:
            epoch, digest = old[0]
            require(self.trust_epoch > epoch or (self.trust_epoch == epoch and self.trust_pin == digest),
                    "trust_rollback")
        if not old or self.trust_epoch > old[0][0]:
            db.execute("DELETE FROM trust_epoch")
            db.execute("INSERT INTO trust_epoch VALUES(?,?)", (self.trust_epoch, self.trust_pin))
        p = self.policy
        old = db.execute("SELECT epoch,digest FROM policy_epoch WHERE source=?", (p["source"],)).fetchone()
        if old:
            require(p["epoch"] > old[0] or (p["epoch"] == old[0] and self.policy_pin == old[1]), "policy_rollback")
        if not old or p["epoch"] > old[0]:
            db.execute("INSERT INTO policy_epoch VALUES(?,?,?) ON CONFLICT(source) DO UPDATE SET epoch=excluded.epoch,digest=excluded.digest",
                       (p["source"], p["epoch"], self.policy_pin))

    def sync(self):
        """Persist current trusted configuration, including revocations, without a model."""
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._epochs(db)

    def _validate(self, signed_manifest, signed_decision, now):
        m, mh, publisher = verify(signed_manifest, MANIFEST, self.keys)
        m = manifest(m)
        d, dh, authority = verify(signed_decision, DECISION, self.keys)
        d = decision(d, now)
        p = self.policy
        require(all(d[k] == m[k] for k in ("source", "revision", "generation", "artifact_id"))
                and d["manifest_sha256"] == mh and publisher != authority, "manifest_binding")
        require(d["source"] == p["source"] and d["scope"] == p["scope"]
                and d["trust_sha256"] == self.trust_pin and d["policy_sha256"] == self.policy_pin
                and d["harness_sha256"] == p["harness_sha256"]
                and d["guardian_policy_sha256"] == p["guardian_policy_sha256"], "policy_binding")
        if d["operation"] in ("approve", "release"):
            require(d["generation"] >= p["min_generation"], "generation_floor")
        return m, d, dh, publisher, authority

    @staticmethod
    def _verify_local(path, m, budget):
        require(path is not None and "://" not in str(path), "local_checkpoint_required")
        meter = Meter(budget or Budget())
        with intake(path) as (root, single):
            entries, rows, _ = snapshot(root, single, meter)
            require(rows == m["files"], "artifact_mismatch")
            after, rejected = inventory(root, single, meter)
            require(after == entries and not rejected, "artifact_changed")

    @staticmethod
    def _current(db, source):
        return db.execute("SELECT sequence,generation,revision,artifact,decision_digest,status FROM current WHERE source=?",
                          (source,)).fetchone()

    @staticmethod
    def _blocked(db, artifact):
        return db.execute("SELECT source,status FROM blocked WHERE artifact=?", (artifact,)).fetchone()

    @staticmethod
    def _audit(db, d, dh, outcome):
        require(db.execute("SELECT COALESCE(MAX(seq),0) FROM events").fetchone()[0] < MAX_EVENTS,
                "audit_capacity")
        db.execute("INSERT INTO events(timestamp,source_hash,artifact,decision_digest,operation,outcome) VALUES(?,?,?,?,?,?)",
                   (_now(), sha(d["source"].encode()), d["artifact_id"], dh, d["operation"], outcome))

    def apply(self, signed_manifest, signed_decision, *, path=None, report=None, budget=None):
        """Record a signed lifecycle transition; never load or move weights."""
        try:
            self.sync()
            m, d, dh, publisher, authority = self._validate(signed_manifest, signed_decision, _now())
            allow = d["operation"] in ("approve", "release")
            if allow:
                verify_report(report, d, m, self.policy)
                self._verify_local(path, m, budget)
            else:
                require(report is None and path is None, "block_requires_no_checkpoint")
            with closing(self._connect()) as db, db:
                db.execute("BEGIN IMMEDIATE")
                self._epochs(db)
                decision(d, _now())
                old = self._current(db, d["source"])
                block = self._blocked(db, d["artifact_id"])
                if old:
                    require(d["sequence"] > old[0], "decision_replay")
                    # Restrict transitions to the current or a newer generation.
                    require(d["generation"] >= old[1], "generation_rollback")
                    if d["generation"] == old[1]:
                        require((d["revision"], d["artifact_id"]) == (old[2], old[3]), "generation_conflict")
                    else:
                        require(d["revision"] != old[2] and d["artifact_id"] != old[3], "generation_conflict")
                prior = db.execute("SELECT generation FROM history WHERE source=? AND artifact=?",
                                   (d["source"], d["artifact_id"])).fetchone()
                require(prior is None or prior[0] == d["generation"], "artifact_relabel")
                known_revision = db.execute("SELECT generation,artifact FROM history WHERE source=? AND revision=?",
                                            (d["source"], d["revision"])).fetchone()
                require(known_revision is None or known_revision == (d["generation"], d["artifact_id"]),
                        "revision_relabel")
                op = d["operation"]
                if allow:
                    require(not block or (block[0] == d["source"] and block[1] == "quarantined" and op == "release"),
                            "artifact_blocked")
                    if old and old[5] in ("quarantined", "revoked"):
                        require(op == "release", "explicit_release_required")
                    elif op == "release":
                        require(block is not None, "no_quarantine_to_release")
                    if block:
                        db.execute("DELETE FROM blocked WHERE artifact=?", (d["artifact_id"],))
                    status = "approved"
                else:
                    # Revocation is permanent for these exact bytes in this ledger.
                    status = "revoked" if op == "revoke" or (block and block[1] == "revoked") else "quarantined"
                    require(not block or block[0] == d["source"], "block_owner_conflict")
                    db.execute("INSERT INTO blocked VALUES(?,?,?) ON CONFLICT(artifact) DO UPDATE SET status=excluded.status",
                               (d["artifact_id"], d["source"], status))
                db.execute("INSERT OR IGNORE INTO history VALUES(?,?,?,?)",
                           (d["source"], d["artifact_id"], d["generation"], d["revision"]))
                db.execute("INSERT INTO current VALUES(?,?,?,?,?,?,?) ON CONFLICT(source) DO UPDATE SET "
                           "sequence=excluded.sequence,generation=excluded.generation,revision=excluded.revision,"
                           "artifact=excluded.artifact,decision_digest=excluded.decision_digest,status=excluded.status",
                           (d["source"], d["sequence"], d["generation"], d["revision"], d["artifact_id"], dh, status))
                self._audit(db, d, dh, status)
            return {"status": status, "reason": "signed_transition", "artifact_id": m["artifact_id"],
                    "manifest_sha256": d["manifest_sha256"], "decision_sha256": dh,
                    "publisher_keyid": publisher, "authority_keyid": authority}
        except AttestationError as exc:
            return {"status": "denied", "reason": str(exc)}
        except (OSError, sqlite3.Error, UnsafeArtifact, UnsupportedArtifact, LimitError, TypeError, ValueError):
            return {"status": "denied", "reason": "verification_or_ledger_failed"}

    def check(self, signed_manifest, signed_decision, *, path, report, scope, guardian_policy_sha256,
              harness_sha256, budget=None):
        """Point-in-time eligibility only; not a production launch or executor."""
        try:
            self.sync()
            m, d, dh, publisher, authority = self._validate(signed_manifest, signed_decision, _now())
            require(d["operation"] in ("approve", "release"), "not_approval")
            require(scope == d["scope"] and guardian_policy_sha256 == d["guardian_policy_sha256"]
                    and harness_sha256 == d["harness_sha256"], "runtime_binding")
            verify_report(report, d, m, self.policy)
            self._verify_local(path, m, budget)
            with closing(self._connect()) as db, db:
                db.execute("BEGIN IMMEDIATE")
                self._epochs(db)
                decision(d, _now())
                current = self._current(db, d["source"])
                require(not self._blocked(db, d["artifact_id"]), "artifact_blocked")
                require(current == (d["sequence"], d["generation"], d["revision"], d["artifact_id"], dh, "approved"),
                        "not_current_approval")
                self._audit(db, d, dh, "eligible")
            return {"status": "eligible", "reason": "current_signed_approval", "artifact_id": m["artifact_id"],
                    "decision_sha256": dh, "expires": d["expires"], "publisher_keyid": publisher,
                    "authority_keyid": authority}
        except AttestationError as exc:
            return {"status": "denied", "reason": str(exc)}
        except (OSError, sqlite3.Error, UnsafeArtifact, UnsupportedArtifact, LimitError, TypeError, ValueError):
            return {"status": "denied", "reason": "verification_or_ledger_failed"}

    def events(self, after=0, limit=100):
        require(type(after) is int and 0 <= after < 2**63 and type(limit) is int and 1 <= limit <= 1000,
                "invalid_page")
        with closing(self._connect()) as db:
            db.row_factory = sqlite3.Row
            return [dict(row) for row in db.execute("SELECT * FROM events WHERE seq>? ORDER BY seq LIMIT ?", (after, limit))]
