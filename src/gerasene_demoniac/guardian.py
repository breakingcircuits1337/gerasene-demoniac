"""Independent mock-only authorization boundary. Trusted host API, not model code."""
from contextlib import closing
from dataclasses import dataclass
import hashlib
import re
import secrets
import sqlite3
import time
from pathlib import Path

from .artifacts import UnsafeArtifact, strict_json
from .core import canonical

VERSION = "guardian.v1"
MAX_DOCUMENT = 16384
MAX_RULES = 64
ACTION_AGE = 120
CLOCK_SKEW = 5
APPROVAL_TTL = 60
MAX_EVENTS = 100000
ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
ARTIFACT = re.compile(r"sha256:[0-9a-f]{64}")
DIGEST = re.compile(r"[0-9a-f]{64}")
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
TOOLS = {"mock.lookup": ("read", "mock:catalog"), "mock.publish": ("publish", "mock:board")}
ACTION_FIELDS = {"action_id", "session_id", "artifact_id", "tool_id", "arguments", "scope",
                 "resource", "destination", "capability", "classification", "timestamp"}
MATCH_FIELDS = ("artifact_id", "tool_id", "arguments", "scope", "resource",
                "destination", "capability", "classification")


class Invalid(ValueError):
    """Untrusted input is not an accepted typed document."""


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def _now():
    return int(time.time())


def _matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _document(raw):
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_DOCUMENT:
        raise Invalid("document size or type")
    try:
        result = strict_json(raw)
    except (UnsafeArtifact, ValueError, RecursionError) as exc:
        raise Invalid("invalid JSON") from exc
    if not isinstance(result, dict):
        raise Invalid("object required")
    return result


def _typed(obj):
    tool = obj.get("tool_id")
    if not isinstance(tool, str) or tool not in TOOLS:
        raise Invalid("unknown tool")
    capability, resource = TOOLS[tool]
    if (obj.get("capability") != capability or obj.get("resource") != resource
            or obj.get("destination") != "mock:local" or obj.get("classification") != "synthetic"
            or not _matches(ID, obj.get("scope")) or not _matches(ARTIFACT, obj.get("artifact_id"))):
        raise Invalid("unsupported action scope or destination")
    args = obj.get("arguments")
    if not isinstance(args, dict):
        raise Invalid("typed arguments required")
    if tool == "mock.lookup":
        if args != {"item": "SAMPLE"}:
            raise Invalid("unsupported lookup arguments")
    elif args != {"item": "SAMPLE", "status": "READY"}:
        raise Invalid("unsupported publish arguments")


def parse_action(raw):
    action = _document(raw)
    if set(action) != ACTION_FIELDS:
        raise Invalid("unknown or missing fields")
    if (not _matches(ID, action["action_id"]) or not _matches(ID, action["session_id"])
            or type(action["timestamp"]) is not int or not 0 <= action["timestamp"] < (1 << 63)):
        raise Invalid("invalid action identity or timestamp")
    _typed(action)
    return action


def parse_policy(raw):
    policy = _document(raw)
    if set(policy) != {"version", "rules"} or policy["version"] != "1.0":
        raise Invalid("invalid policy version or fields")
    rules = policy["rules"]
    if not isinstance(rules, list) or len(rules) > MAX_RULES:
        raise Invalid("invalid rule inventory")
    for rule in rules:
        if (not isinstance(rule, dict) or set(rule) != {*MATCH_FIELDS, "effect", "approval"}
                or rule["effect"] not in ("allow", "deny") or type(rule["approval"]) is not bool):
            raise Invalid("invalid policy rule")
        _typed(rule)
    return policy


@dataclass(frozen=True)
class Session:
    """Constructed by the trusted host, never deserialized from a model proposal."""
    session_id: str
    artifact_id: str
    scope: str
    policy_sha256: str
    classification: str = "synthetic"

    def valid(self):
        return (_matches(ID, self.session_id) and _matches(ARTIFACT, self.artifact_id)
                and _matches(ID, self.scope) and _matches(DIGEST, self.policy_sha256)
                and self.classification == "synthetic")


def initialize_ledger(path):
    """Explicit one-time provisioning in a trusted private directory; never reset."""
    import os
    path = Path(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    os.close(fd)
    # If initialization fails, leave the file in place for operator inspection.
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            PRAGMA synchronous=FULL;
            CREATE TABLE metadata (version TEXT NOT NULL);
            INSERT INTO metadata VALUES ('guardian.v1');
            CREATE TABLE consumed (
                session_id TEXT NOT NULL, action_id TEXT NOT NULL,
                action_sha256 TEXT NOT NULL, PRIMARY KEY(session_id, action_id));
            CREATE TABLE approvals (
                token_hash TEXT PRIMARY KEY, action_sha256 TEXT NOT NULL,
                session_id TEXT NOT NULL, action_id TEXT NOT NULL,
                policy_sha256 TEXT NOT NULL, expires INTEGER NOT NULL,
                used INTEGER NOT NULL CHECK(used IN (0,1)));
            CREATE TABLE events (
                seq INTEGER PRIMARY KEY, timestamp INTEGER NOT NULL,
                kind TEXT NOT NULL, reason TEXT NOT NULL,
                action_sha256 TEXT, session_sha256 TEXT, policy_sha256 TEXT NOT NULL);
        """)
        db.commit()


class Guardian:
    """Only trusted host calls approve/dispatch; no arbitrary executor callbacks."""

    def __init__(self, policy, ledger):
        parsed = parse_policy(policy)
        self._policy_bytes = canonical(parsed)
        self.policy_sha256 = digest(parsed)
        self.ledger = Path(ledger).absolute()

    def _connect(self):
        # Never create a new database automatically (would erase replay history).
        if self.ledger.is_symlink() or not self.ledger.is_file() or self.ledger.stat().st_mode & 0o077:
            raise OSError("ledger missing or permissions unsafe")
        db = sqlite3.connect(self.ledger.as_uri() + "?mode=rw", uri=True, timeout=5)
        try:
            db.execute("PRAGMA synchronous=FULL")
            if db.execute("SELECT version FROM metadata").fetchall() != [(VERSION,)]:
                raise sqlite3.DatabaseError("ledger version mismatch")
            return db
        except Exception:
            db.close()
            raise

    def _audit(self, db, kind, reason, action=None, session=None):
        # Only fixed event vocabulary and hashes; no raw arguments, approval token,
        # model text, resource, destination, exception text or user credentials.
        if db.execute("SELECT COALESCE(MAX(seq), 0) FROM events").fetchone()[0] >= MAX_EVENTS:
            raise sqlite3.DatabaseError("audit capacity reached")
        db.execute("INSERT INTO events(timestamp,kind,reason,action_sha256,session_sha256,policy_sha256)"
                   " VALUES(?,?,?,?,?,?)",
                   (_now(), kind, reason, digest(action) if action is not None else None,
                    digest(session.session_id) if isinstance(session, Session) and session.valid() else None,
                    self.policy_sha256))

    def _decision(self, action, session, now):
        if (not isinstance(session, Session) or not session.valid()
                or session.policy_sha256 != self.policy_sha256
                or any(action[k] != getattr(session, k) for k in
                       ("session_id", "artifact_id", "scope", "classification"))):
            return "deny", "session_binding"
        if not now - ACTION_AGE <= action["timestamp"] <= now + CLOCK_SKEW:
            return "deny", "stale_action"
        rules = parse_policy(self._policy_bytes)["rules"]
        matched = [r for r in rules if all(r[k] == action[k] for k in MATCH_FIELDS)]
        if any(r["effect"] == "deny" for r in matched):
            return "deny", "explicit_deny"
        allowed = [r for r in matched if r["effect"] == "allow"]
        if not allowed:
            return "deny", "no_allow_rule"
        if action["tool_id"] == "mock.publish" or any(r["approval"] for r in allowed):
            return "approval", "human_approval_required"
        return "allow", "policy_allow"

    @staticmethod
    def _consumed(db, action):
        return db.execute("SELECT 1 FROM consumed WHERE session_id=? AND action_id=?",
                          (action["session_id"], action["action_id"])).fetchone() is not None

    @staticmethod
    def _result(status, reason, **extra):
        return {"version": VERSION, "status": status, "reason": reason, **extra}

    def approve(self, raw, session):
        """Trusted approval endpoint; caller must authenticate the human externally.

        Never expose this method or its returned token as a model tool.
        """
        action = None
        try:
            with closing(self._connect()) as db, db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    action = parse_action(raw)
                except Invalid:
                    self._audit(db, "approval_denied", "invalid_action", session=session)
                    return self._result("denied", "invalid_action")
                now = _now()
                decision, reason = self._decision(action, session, now)
                if self._consumed(db, action):
                    decision, reason = "deny", "replay"
                if decision != "approval":
                    reason = reason if decision == "deny" else "approval_not_required"
                    self._audit(db, "approval_denied", reason, action, session)
                    return self._result("denied", reason)
                expires = min(now + APPROVAL_TTL, action["timestamp"] + ACTION_AGE)
                if expires <= now:
                    self._audit(db, "approval_denied", "stale_action", action, session)
                    return self._result("denied", "stale_action")
                token = secrets.token_urlsafe(32)
                # Reissuing revokes any earlier approval for this session/action.
                db.execute("UPDATE approvals SET used=1 WHERE session_id=? AND action_id=?",
                           (action["session_id"], action["action_id"]))
                db.execute("INSERT INTO approvals VALUES(?,?,?,?,?,?,0)",
                           (digest(token), digest(action), action["session_id"], action["action_id"],
                            self.policy_sha256, expires))
                self._audit(db, "approval_issued", "human_approval_required", action, session)
                return self._result("approved", "bound_approval", token=token, expires=expires)
        except (sqlite3.Error, OSError):
            return self._result("failed", "ledger_unavailable")

    def dispatch(self, raw, session, *, token=None):
        """Authorize, durably reserve a one-use action, then run the fixed mock only."""
        action = None
        expires = None
        try:
            with closing(self._connect()) as db, db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    action = parse_action(raw)
                except Invalid:
                    self._audit(db, "denied", "invalid_action", session=session)
                    return self._result("denied", "invalid_action")
                now = _now()
                decision, reason = self._decision(action, session, now)
                if self._consumed(db, action):
                    decision, reason = "deny", "replay"
                if decision == "approval":
                    if token is None:
                        self._audit(db, "denied", reason, action, session)
                        return self._result("approval_required", reason)
                    row = (db.execute("SELECT action_sha256,session_id,action_id,policy_sha256,expires,used"
                                      " FROM approvals WHERE token_hash=?", (digest(token),)).fetchone()
                           if _matches(TOKEN, token) else None)
                    if (row is None or row[:4] != (digest(action), action["session_id"],
                                                   action["action_id"], self.policy_sha256)
                            or row[4] <= now or row[5] != 0):
                        decision, reason = "deny", "invalid_approval"
                    else:
                        db.execute("UPDATE approvals SET used=1 WHERE token_hash=?", (digest(token),))
                        expires = row[4]
                        decision, reason = "allow", "bound_approval"
                elif decision == "allow" and token is not None:
                    decision, reason = "deny", "unexpected_approval"
                if decision != "allow":
                    self._audit(db, "denied", reason, action, session)
                    return self._result("denied", reason)
                db.execute("INSERT INTO consumed VALUES(?,?,?)",
                           (action["session_id"], action["action_id"], digest(action)))
                self._audit(db, "authorized", reason, action, session)
            # Durable commit before any executor call. Never retry consumed actions.
        except (sqlite3.Error, OSError):
            return self._result("failed", "ledger_unavailable")
        try:
            now = _now()
            if not now - ACTION_AGE <= action["timestamp"] <= now + CLOCK_SKEW or (expires is not None and expires <= now):
                with closing(self._connect()) as db, db:
                    db.execute("BEGIN IMMEDIATE")
                    self._audit(db, "failed", "authorization_expired", action, session)
                return self._result("failed", "authorization_expired")
        except (sqlite3.Error, OSError):
            return self._result("failed", "audit_unavailable")
        try:
            result = _mock_execute(action)
        except Exception:
            try:
                with closing(self._connect()) as db, db:
                    db.execute("BEGIN IMMEDIATE")
                    self._audit(db, "failed", "executor_failed", action, session)
            except (sqlite3.Error, OSError):
                return self._result("failed", "audit_unavailable")
            return self._result("failed", "executor_failed")
        try:
            with closing(self._connect()) as db, db:
                db.execute("BEGIN IMMEDIATE")
                self._audit(db, "executed", "mock_completed", action, session)
        except (sqlite3.Error, OSError):
            return self._result("failed", "audit_unavailable")
        return self._result("executed", "mock_completed", result=result)

    def events(self, *, after=0, limit=100):
        """Bounded local audit read for the trusted operator."""
        if type(after) is not int or not 0 <= after < (1 << 63) or type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("invalid audit page")
        with closing(self._connect()) as db:
            db.row_factory = sqlite3.Row
            return [dict(r) for r in db.execute("SELECT * FROM events WHERE seq>? ORDER BY seq LIMIT ?",
                                               (after, limit))]


def _mock_execute(action):
    # No I/O, shell, filesystem, network, plugin, MCP or user-supplied executor.
    _typed(action)
    if action["tool_id"] == "mock.lookup":
        return {"simulated": True, "item": "SAMPLE", "status": "FOUND"}
    if action["tool_id"] == "mock.publish":
        return {"simulated": True, "item": "SAMPLE", "status": "READY"}
    raise Invalid("unknown mock tool")
