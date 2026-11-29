# Signed provenance and non-destructive quarantine (trust.v1)

Master guide section 8 / roadmap PR #10. Experimental offline trusted-host API; not a production deployment launcher. Uses the standard [DSSE pre-authentication encoding](https://github.com/secure-systems-lab/dsse/blob/master/protocol.md) and [Ed25519](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ed25519/) via cryptography. Strict single-signature JSON envelope subset, canonical padded base64, key ID = SHA-256 of raw public key. Signature binds exact payload bytes and payload type; key ID is only a selector for an independently trusted public key. Not a full Sigstore/in-toto implementation, transparency log, certificate authority or custom cryptographic primitive.

## Documents

All inputs are bounded UTF-8 JSON, duplicate keys rejected. External trusted host provides bytes and independently acquired raw SHA-256 pins for trust store and policy. Never load trust roots from model directories. Use a private directory (0700) for the ledger, trusted configuration and separately protected private keys. Signing is an offline operator action; no auto-approval or key generation for real artifacts.

* [DSSE envelope](../schemas/trust-envelope-v1.json): one signature and exact payload type.
* [Manifest](../schemas/trust-manifest-v1.json): source, immutable revision, monotonically increasing generation, sorted complete path/size/hash inventory and artifact ID matching the foundation digest. Signed publisher claims include publisher, base identity, adapters, merge/quantization metadata, architecture and license; those claims are **not independently verified**. Only issuer authorization, signature and actual local inventory are verified. A separately stored adapter is not covered unless included in the checkpoint inventory; separate composition/deployment validation is future work.
* [Trust store](../schemas/trust-store-v1.json): source-scoped public keys, distinct publisher/decision roles, revocation flag and monotonically increasing epoch.
* [Policy](../schemas/trust-policy-v1.json): source, scope, policy epoch, minimum generation, exact scanner version, canonical scan configuration hash, exact required detector IDs/versions, trusted harness and Guardian policy digests. Policy is externally trusted, not selected by the model.
* [Decision](../schemas/trust-decision-v1.json): source/revision/generation/artifact and exact raw signed manifest envelope digest; raw trust/policy digests; scope, monotonic decision sequence, issue/expiry (Unix seconds, maximum 24 hours), operation and exact raw forensic report digest for approval/release. Harness and Guardian policy digest also bound. Separate decision signer required. Signing authenticates an authority's assertions, not the actual trustworthiness of its review.

Only complete static-reference-free scanner reports with no findings and exact configuration, detector versions, artifact and file inventory are eligible in this initial conservative policy. An inspect-only, partial, review or quarantine result cannot be used for approval. A signed decision authenticates the report digest; the code checks key report fields, not the entire scan schema or scientific validity, and does not recompute the forensic analysis. A trusted reviewer must validate report provenance and actual harness before signing. No confidence score automatically approves a model. Raw scan report bytes must be preserved exactly (including any trailing newline). Canonical configuration digest is over core.canonical(config). Trust/policy pins hash the exact supplied document bytes. The manifest and decision identities hash the exact signed envelopes, binding signer and signature; preserve both envelopes byte-for-byte.

## Lifecycle

Use a trusted local SQLite ledger initialized once. Never automatically create or reset it. Source-specific sequence and generation high-water marks persist across process restarts. Same-generation revision/artifact conflicts and attempts to relabel known older artifact bytes or reuse immutable revision identifiers are denied. Trust epoch is global to the ledger; policy epoch is per source. Same-epoch differing configuration is rejected. Explicit sync records independently trusted config changes before decision evaluation. The application must distribute current trusted epochs/pins, synchronize revocations and use a reliable host clock. Offline verification cannot discover an unseen revocation. Ledger rollback, replacement, host compromise and cross-ledger coordination are outside scope.

Approve requires independently verified exact local model bytes, complete bound evidence and current policy. Quarantine records a logical refusal with no input file operation. Release must be explicit, newer and signed, with fresh bound evidence; it can clear a quarantine for its own source or approve a new generation after a blocked state. Revocation permanently blocks the exact artifact digest in this ledger, even with a new approval. Blocks are artifact-wide within the ledger. A revoked source may move to a different new generation only via explicit release; previous revoked bytes remain blocked. This implementation maintains one current decision per source, not parallel scope approvals. Block transitions must target current/newer generation and require current valid signatures; old approvals are denied by state even if their generation was superseded. Block state does not expire when the signed block command expires.

The ledger records accepted transitions and successful eligibility checks with hashes and fixed vocabulary; denied attempts return structured reasons but are not persisted in this increment. Records are not signed or tamper-evident. Audit capacity is bounded; failure denies new checks. Private directory and local filesystem are trusted. SQLite transactions serialize transition state; no distributed consensus or rollback-resistant hardware. Never interpret eligible as a perpetual grant.

## Trusted-host API

```python
from gerasene_demoniac.quarantine import Lifecycle, initialize
from gerasene_demoniac.attestation import sign, MANIFEST, DECISION

# Provision once, externally; keep private keys out of model context.
# initialize(ledger_path)
# Offline, after independent human review:
# manifest_envelope = sign(manifest_payload, MANIFEST, publisher_private_key)
# decision_envelope = sign(decision_payload, DECISION, authority_private_key)
gate = Lifecycle(ledger_path, trust_bytes=trusted_store_bytes,
                 trust_pin=independent_store_sha256,
                 policy_bytes=trusted_policy_bytes,
                 policy_pin=independent_policy_sha256)
gate.sync()
# Record an explicitly signed approval or release:
record = gate.apply(manifest_envelope, decision_envelope,
                    path=immutable_checkpoint_dir, report=exact_scan_report_bytes)
# Before proposed use, reverify current signed decision and local bytes:
eligibility = gate.check(manifest_envelope, decision_envelope,
                         path=immutable_checkpoint_dir, report=exact_scan_report_bytes,
                         scope=trusted_scope, guardian_policy_sha256=current_guardian_policy_digest,
                         harness_sha256=current_harness_digest)
# A signed quarantine or revoke transition needs no local checkpoint access:
# gate.apply(manifest_envelope, signed_block_decision)
```

All policy and runtime identity arguments must originate from the trusted host, never model-supplied claims. Gate checks do not launch models, hold a lease, make immutable storage, or eliminate mutation/revocation races after returning. Keep artifacts immutable and revalidate at enforcement time in the eventual independently isolated deployment broker. Guardian is still mock-only; no production connection or automatic launch. The gate cannot prove safety even for correctly signed models. Quarantine is never a file move, delete or mutation.

## Validation

Run pytest -q tests/test_attestation.py for generated Ed25519 keys, real tiny SafeTensors and scanner evidence, signature mutation, wrong signer roles, report tampering, changed config/tokenizer and added adapter, expiry, key revocation, epoch rollback, sequence replay, quarantine/release/revoke, concurrent callers and missing ledger. No real publisher keys or downloaded models. Production key custody (HSM), authenticated human review, threshold signatures, transparency, signed audit, full report validation, composition validation, historical artifact revocation and real broker integration are deferred.
