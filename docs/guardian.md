# Runtime Guardian (guardian.v1)

Master guide section 11, mock-only first increment. The scanner is not an authority: no forensic score, assessment or model-generated approval is accepted by this interface.

## Trust boundary and deployment limitations

A trusted host must exclusively own the Guardian object, local policy, session identity, durable ledger and approval endpoint. The model must have no direct access to the host interpreter, policy, database, credentials or executor. This package does not install an IPC/HTTP service, authenticate operators, integrate a real agent framework, or enforce system-wide mediation. Do not expose the approval method, approval token, ledger or mock executor as model tools. A trusted application must authenticate the human and display the exact normalized action to that human before calling approve. The demo simulates that trusted approval step; it is not authentication or a real approval UI.

Only two inert, hard-coded synthetic operations exist: mock.lookup (read mock:catalog) and mock.publish (publish mock:board). Both take exact fixed synthetic arguments and destination mock:local. Publish is treated as high-impact and always requires approval even if policy says otherwise. No arbitrary executor callback, external destination, shell, filesystem, network, MCP or plugin tool dispatch. The mock result is an in-memory constant, not a real side effect. Production implementation must put all actual executors behind an independently enforced boundary with no alternate paths, authenticated approval transport, protected credentials, filesystem broker/path-race protection and network broker enforcement at connection time including DNS/redirect controls. Approved production network access is a future explicit capability, not a global network prohibition. Research sandbox isolation remains unchanged.

## Action and policy

[Action schema](../schemas/guardian-action-v1.json) and [policy schema](../schemas/guardian-policy-v1.json) document the wire format. The parser enforces exact fields, duplicate-key rejection (including nested objects), strict bounded UTF-8 JSON (16 KiB), nonfinite rejection and typed exact values. No shell screening by regex. ASCII IDs and exact synthetic resource/destination/classification fields avoid normalization ambiguity in this limited protocol. Canonical sorted-key ASCII JSON binds semantic equivalents despite whitespace/key order.

A trusted Session supplies session ID, model artifact SHA-256 identity, user-authorized scope, data classification and current canonical policy SHA-256. It must be derived from authenticated host context, not constructed from model claims. This milestone does not verify attestations (PR #10). Host policy is trusted input and must be managed outside the model. Rules match exact artifact, tool, arguments, scope, resource, destination, capability and classification. Any matching deny overrides every allow. No match denies. Multiple allows cannot relax an approval requirement. Action timestamp must be within 120 seconds past or five seconds future of trusted host wall clock. Use a reliable clock.

## Persistent API

Provision a private local directory under trusted host ownership (mode 0700), then initialize once. Never initialize a replacement automatically.

```python
from gerasene_demoniac.guardian import Guardian, Session, initialize_ledger

# ledger_path and policy_bytes come from trusted configuration, not the model.
# Call initialize_ledger(ledger_path) only during initial provisioning.
guard = Guardian(policy_bytes, ledger_path)
session = Session(host_session_id, verified_artifact_id, user_scope, guard.policy_sha256)
decision = guard.dispatch(untrusted_action_bytes, session)
# If approval_required, display and obtain explicit approval through an
# authenticated out-of-band operator interface before invoking guard.approve.
# The returned token stays on the trusted host and is supplied to dispatch
# for precisely the same action. Never return it to model context.
```

Approvals use 256 random bits, stored as hashes, and expire after at most 60 seconds or action expiry, whichever is earlier. Bound to canonical action (including arguments, model, scope, resource, destination and timestamp), session, action ID and policy digest. Reissuing revokes prior approval for that session/action. Wrong, stale, replayed or altered approvals are denied. Unknown fields such as approved or policy overrides are rejected. Action IDs are one-use per session across policy revisions within the same ledger, even for actions not requiring approval. Use unique host-issued session IDs and preserve ledger history. Authorization, token consumption, action reservation and pre-execution audit are committed atomically before mock dispatch via SQLite BEGIN IMMEDIATE. Concurrent callers sharing the same ledger cannot both consume an action. Executor failure consumes the reservation; never automatically retry. Approval is evaluated at reservation and expiration is checked again immediately before mock dispatch; no asynchronous queue.

The ledger must be kept on a trusted local filesystem with appropriate access controls, durable backups and a single authoritative history. SQLite is not a distributed consensus service; copying, deleting, restoring old snapshots or modifying its tables can defeat replay protection. Missing, corrupt, inaccessible or full ledger denies new dispatches; do not replace/reset to recover without an explicit security procedure. Audit records are bounded to 100000 events per ledger; plan operator capacity management without deleting replay history. A crash after reservation but before completion leaves a consumed action with an authorization event and no completion event. No claim of exactly-once effects for future real executors. Actual effects and audit completion cannot be atomically guaranteed across independent systems; a production executor requires its own idempotency and reconciliation contract. If completion audit fails, mock result is withheld and failure returned.

## Security events

[Event schema](../schemas/guardian-event-v1.json) defines fixed kinds and reasons for denied, approval denied/issued, authorized, executed and failed. Attempted bypasses (unknown field/tool, session mismatch, wrong token, stale or replayed action) are denied and audited by reason when the ledger is available. Redacted events contain sequence, time, action/session hashes (nullable), policy digest and fixed vocabulary only. No raw arguments, secrets, approval tokens or exception strings are logged; hashes provide correlation, not confidentiality against guessing. Bounded paginated local reads via events(after=..., limit=...). No external telemetry. A broken ledger may prevent recording a failed attempt; return failure instead of claiming audit success. The ledger is not signed or tamper-evident; signed trust and audit enhancements remain future work.

## Validation

CPU regression tests cover strict parser, default deny, deny precedence, trusted scope/model/session, exact approval binding, expiry, reissuance, policy changes, replay across independent Python processes and concurrent callers, ledger failure, executor failure, redaction and mock-only demonstration. No production broker or live tool is tested. Before real tools are attached, validate actual OS/service isolation, authentication, bypass attempts and execution-time path/destination policy with independent integration tests.
