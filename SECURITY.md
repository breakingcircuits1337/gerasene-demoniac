# Security policy

## Supported status

The 0.15.0 research-preview candidate is experimental local evidence software, not a production deployment approval system. There is no declared production-supported release or security-response SLA. Do not deploy against hostile checkpoints without a separately reviewed isolated unprivileged environment, immutable read-only inputs and denied network. Never execute suspect model code or deserialize unsafe files.

## Private disclosure

Use GitHub private vulnerability reporting for this repository if enabled. Its availability has not been independently confirmed. If unavailable, request a private channel from the repository owner using a minimal public message with **no vulnerability details**. A dedicated verified private channel remains pending owner approval and is a release gate; no contact address is fabricated.

Provide affected commit/version, supported environment, impact, minimal harmless reproduction, expected/actual behavior and redacted evidence over the agreed private channel. Do not publicly attach malicious checkpoints, exploit payloads, credentials, personal data or sensitive forensic evidence. Coordinate remediation and disclosure with the maintainer; no response time or disclosure deadline is promised until the owner establishes one.

## Dependency and incident handling

Review new dependency/advisory changes before merging. Run the release-candidate audit for exact installed Python dependency versions; an unavailable advisory service, skipped dependency or known finding is a failed gate, not a clean result. Do not bypass with broad ignore lists. Record affected versions, scope, remediation and retest privately when appropriate. Optional inference image, native libraries, OS and tooling require separate review. If integrity is uncertain, stop use, preserve original evidence, revoke or quarantine through independently authorized procedures, and restore from a verified release; never automatically delete or repair model weights.

See [release gates](docs/release.md) and [security review](docs/release-security-review.md). No automated scanner result establishes absence of a backdoor.
