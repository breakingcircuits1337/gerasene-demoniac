"""Offline signed provenance and decision verification (strict single-signature DSSE subset)."""
import base64
import binascii
import hashlib
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey, Ed25519PrivateKey

from .artifacts import UnsafeArtifact, safe_parts, strict_json
from .core import canonical
from .differential import digest_manifest

MANIFEST = "application/vnd.breakingcircuits.model-manifest.v1+json"
DECISION = "application/vnd.breakingcircuits.deployment-decision.v1+json"
MAX_DOC = 32 << 20
MAX_AGE = 86400
HEX = re.compile(r"[0-9a-f]{64}")
ART = re.compile(r"sha256:[0-9a-f]{64}")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/@-]{0,255}")
DETECTOR = re.compile(r"[a-z][a-z0-9_.-]{0,63}")
VERSION = re.compile(r"[0-9]+(?:\.[0-9]+){1,3}")


class AttestationError(ValueError):
    pass


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def require(ok, reason):
    if not ok:
        raise AttestationError(reason)


def match(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def integer(value, low=0):
    return type(value) is int and low <= value < 2**63


def obj(raw, limit=MAX_DOC):
    require(type(raw) is bytes and 0 < len(raw) <= limit, "document_size")
    try:
        value = strict_json(raw)
    except (UnsafeArtifact, ValueError, RecursionError) as exc:
        raise AttestationError("invalid_json") from exc
    require(isinstance(value, dict), "object_required")
    return value


def fields(value, keys):
    require(isinstance(value, dict) and set(value) == set(keys), "invalid_fields")


def text(value, nullable=False):
    require((nullable and value is None) or
            (isinstance(value, str) and 0 < len(value) <= 512
             and all(ord(c) >= 32 and ord(c) != 127 for c in value)), "invalid_claim")


def pae(kind, payload):
    t = kind.encode("utf-8")
    return b"DSSEv1 " + str(len(t)).encode("ascii") + b" " + t + b" " + str(len(payload)).encode("ascii") + b" " + payload


def b64(raw):
    return base64.b64encode(raw).decode("ascii")


def unb64(value, maximum):
    require(isinstance(value, str) and len(value) <= ((maximum + 2) // 3) * 4, "invalid_base64")
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise AttestationError("invalid_base64") from exc
    require(len(raw) <= maximum and b64(raw) == value, "invalid_base64")
    return raw


def key_id(public):
    return sha(public.public_bytes_raw())


def sign(payload, kind, private):
    """Trusted offline signing utility. Caller controls key custody and human approval."""
    require(kind in (MANIFEST, DECISION) and isinstance(private, Ed25519PrivateKey), "unsupported_signer")
    body = canonical(payload)
    require(len(body) <= MAX_DOC // 2, "document_size")
    return canonical({"payloadType": kind, "payload": b64(body),
                      "signatures": [{"keyid": key_id(private.public_key()),
                                      "sig": b64(private.sign(pae(kind, body)))}]})


def trust_store(raw, pin):
    require(match(HEX, pin) and sha(raw) == pin, "trust_pin_mismatch")
    value = obj(raw, 1 << 20)
    fields(value, ("version", "epoch", "keys"))
    require(value["version"] == "1.0" and integer(value["epoch"], 1)
            and isinstance(value["keys"], list) and 0 < len(value["keys"]) <= 128, "invalid_trust")
    keys = {}
    for entry in value["keys"]:
        fields(entry, ("keyid", "public_key", "role", "sources", "revoked"))
        raw_key = unb64(entry["public_key"], 32)
        require(len(raw_key) == 32 and entry["keyid"] == sha(raw_key)
                and entry["keyid"] not in keys and entry["role"] in ("publisher", "decision")
                and type(entry["revoked"]) is bool and isinstance(entry["sources"], list)
                and 0 < len(entry["sources"]) <= 128
                and all(match(NAME, s) for s in entry["sources"])
                and len(set(entry["sources"])) == len(entry["sources"]), "invalid_trust_key")
        keys[entry["keyid"]] = (Ed25519PublicKey.from_public_bytes(raw_key), entry)
    return value["epoch"], keys


def verify(raw, kind, keys):
    env = obj(raw)
    fields(env, ("payloadType", "payload", "signatures"))
    require(env["payloadType"] == kind and isinstance(env["signatures"], list)
            and len(env["signatures"]) == 1, "invalid_envelope")
    sig = env["signatures"][0]
    fields(sig, ("keyid", "sig"))
    require(match(HEX, sig["keyid"]) and sig["keyid"] in keys, "unknown_signer")
    public, entry = keys[sig["keyid"]]
    require(not entry["revoked"] and entry["role"] == ("publisher" if kind == MANIFEST else "decision"),
            "untrusted_signer")
    body, signature = unb64(env["payload"], MAX_DOC // 2), unb64(sig["sig"], 64)
    require(len(signature) == 64, "invalid_signature")
    try:
        public.verify(signature, pae(kind, body))
    except InvalidSignature as exc:
        raise AttestationError("invalid_signature") from exc
    value = obj(body)
    require(value.get("source") in entry["sources"], "issuer_scope")
    return value, sha(raw), sig["keyid"]


def manifest(value):
    fields(value, ("version", "source", "revision", "generation", "artifact_id", "files", "claims"))
    require(value["version"] == "1.0" and match(NAME, value["source"])
            and match(NAME, value["revision"]) and integer(value["generation"], 1)
            and match(ART, value["artifact_id"]), "invalid_manifest")
    claims = value["claims"]
    fields(claims, ("publisher", "base", "adapters", "merge", "quantization", "architecture", "license"))
    for key in ("publisher", "architecture", "license"):
        text(claims[key])
    for key in ("merge", "quantization"):
        text(claims[key], True)
    def lineage(row):
        fields(row, ("source", "revision", "artifact_id"))
        require(match(NAME, row["source"]) and match(NAME, row["revision"])
                and match(ART, row["artifact_id"]), "invalid_lineage")
    if claims["base"] is not None:
        lineage(claims["base"])
    require(isinstance(claims["adapters"], list) and len(claims["adapters"]) <= 64, "invalid_lineage")
    for row in claims["adapters"]:
        lineage(row)
    rows = value["files"]
    require(isinstance(rows, list) and 0 < len(rows) <= 10000, "invalid_inventory")
    paths = []
    for row in rows:
        fields(row, ("path", "size_bytes", "sha256"))
        require(isinstance(row["path"], str) and integer(row["size_bytes"])
                and match(HEX, row["sha256"]), "invalid_inventory")
        try:
            safe_parts(row["path"])
        except UnsafeArtifact as exc:
            raise AttestationError("invalid_inventory") from exc
        paths.append(row["path"])
    require(paths == sorted(set(paths)) and digest_manifest(rows) == value["artifact_id"], "manifest_digest")
    return value


def policy(raw, pin):
    require(match(HEX, pin) and sha(raw) == pin, "policy_pin_mismatch")
    p = obj(raw, 1 << 20)
    fields(p, ("version", "epoch", "source", "scope", "min_generation", "scanner_version",
               "configuration_sha256", "detectors", "harness_sha256", "guardian_policy_sha256"))
    require(p["version"] == "1.0" and integer(p["epoch"], 1) and integer(p["min_generation"], 1)
            and match(NAME, p["source"]) and match(NAME, p["scope"])
            and match(VERSION, p["scanner_version"])
            and all(match(HEX, p[k]) for k in ("configuration_sha256", "harness_sha256", "guardian_policy_sha256"))
            and isinstance(p["detectors"], dict) and 0 < len(p["detectors"]) <= 64
            and "structure.v1" in p["detectors"]
            and all(match(DETECTOR, k) and match(VERSION, v) for k, v in p["detectors"].items()), "invalid_policy")
    return p


def decision(value, now):
    fields(value, ("version", "source", "revision", "generation", "artifact_id", "manifest_sha256",
                   "trust_sha256", "policy_sha256", "scope", "sequence", "issued", "expires",
                   "operation", "report_sha256", "harness_sha256", "guardian_policy_sha256"))
    require(value["version"] == "1.0" and all(match(NAME, value[k]) for k in ("source", "revision", "scope"))
            and integer(value["generation"], 1) and integer(value["sequence"], 1)
            and match(ART, value["artifact_id"])
            and all(match(HEX, value[k]) for k in ("manifest_sha256", "trust_sha256", "policy_sha256",
                                                  "harness_sha256", "guardian_policy_sha256"))
            and value["operation"] in ("approve", "quarantine", "revoke", "release")
            and integer(value["issued"]) and integer(value["expires"])
            and value["issued"] <= now < value["expires"]
            and 0 < value["expires"] - value["issued"] <= MAX_AGE, "invalid_or_expired_decision")
    allow = value["operation"] in ("approve", "release")
    require(match(HEX, value["report_sha256"]) if allow else value["report_sha256"] is None, "invalid_report_binding")
    return value


def verify_report(raw, d, m, p):
    require(type(raw) is bytes and sha(raw) == d["report_sha256"], "report_digest_mismatch")
    r = obj(raw)
    require(r.get("schema_version") == "1.0" and r.get("mode") == "static-reference-free"
            and r.get("scanner_version") == p["scanner_version"]
            and isinstance(r.get("subject"), dict) and r["subject"].get("artifact_id") == m["artifact_id"]
            and isinstance(r.get("coverage"), dict) and r["coverage"].get("status") == "complete"
            and r.get("assessment") == "no_findings" and r.get("findings") == []
            and isinstance(r.get("configuration"), dict)
            and sha(canonical(r["configuration"])) == p["configuration_sha256"], "report_not_eligible")
    ds = r.get("detectors")
    require(isinstance(ds, list) and len(ds) == len(p["detectors"]), "detector_binding")
    versions = {}
    for item in ds:
        require(isinstance(item, dict) and match(DETECTOR, item.get("id"))
                and match(VERSION, item.get("version")) and item.get("status") == "completed"
                and item["id"] not in versions, "detector_binding")
        versions[item["id"]] = item["version"]
    require(versions == p["detectors"], "detector_binding")
    rows = r.get("files")
    require(isinstance(rows, list) and len(rows) == len(m["files"]), "report_inventory")
    require(all(isinstance(row, dict) and {"path", "size_bytes", "sha256"}.issubset(row) for row in rows),
            "report_inventory")
    require(canonical([{k: row[k] for k in ("path", "size_bytes", "sha256")} for row in rows])
            == canonical(m["files"]), "report_inventory")
    return True
