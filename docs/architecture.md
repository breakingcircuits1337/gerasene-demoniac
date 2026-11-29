# Foundation architecture

CLI -> trusted configuration -> descriptor-relative inventory -> streamed SHA-256 -> bounded metadata validation -> streamed numeric summaries -> trusted bundled detector registry -> evidence and coverage -> deterministic assessment -> JSON/text report.

The scanner accepts only a local file or directory. The official SafeTensors parser validates the already-open file via Linux procfs; it is never used to run inference. Numerical statistics use little-endian scalar Welford accumulation in fixed element order, independent of read block size. Nonfinite values are excluded from finite statistics and counted separately. Unsupported dtypes abstain. Population variance is M2/n. Arithmetic overflow is represented as null and incomplete coverage.

The detector protocol consumes observations, not shell, network or model execution capabilities. The built-in structural detector flags nonfinite values. No discovery of arbitrary external plugins. Detector errors are recorded without silently passing.

The report schema is versioned independently of package version. Manifest digest is SHA-256 over sorted relative-path records of size and file digest, serialized as compact sorted-key ASCII JSON. A digest is not a signature. Finding IDs use the same canonicalization. The CLI does not grant deployment approval.

Future work follows the master guide: Lazarus features, reference differential, broader anomaly evidence, adapters, behavioral isolation, activation and causal verification, runtime guardian, attestations, ARTEX-DEFENSE, CEMS, benchmarks and UI.

PR #2 adds an explicit optional Lazarus feature extractor before final inventory revalidation. It uses the same open-artifact identity checks and resource meter, with local config plus shape validation. It returns five scalar observations and abstention diagnostics, not findings of compromise. See [Lazarus method](lazarus.md).

PR #3 adds a separate reference-differential report and CLI. A single shared resource meter covers the external pinned manifest, both descriptor-relative snapshots, tensor comparisons and final identity checks. No inference or automatic mutation. See [reference differential](differential.md).

PR #4 adds opt-in anomaly.v1 to the same validated descriptor and shared meter path. Matching dense MLP role/shape/dtype cohorts receive raw summaries and median/MAD scores. The optional operator threshold generates low-severity review evidence only; no default threshold, classifier or quarantine. See [anomaly evidence](anomaly.md).

PR #5 adds adapter.v1 as a separate local CLI command and report. It verifies an external pinned base using the PR #3 manifest contract, checks conventional PEFT target mappings against validated dense model metadata and shapes, and computes compact effective-update descriptors without constructing the dense update. See [adapter screening](adapters.md).

PR #6 separates trusted host orchestration from a pinned local image worker. It stages only allowed checkpoint files after manifest and descriptor validation, inspects container isolation before start, verifies worker probes, bounds stdout and wall time, and forcibly removes the container. Synthetic outcomes are structured and no tools execute. See [sandbox](sandbox.md).

PR #7 instruments selected dense MLP modules only inside the existing pinned sandbox worker. Scoped forward hooks collect bounded prompt-prefill scalar aggregates; the host validates trial inventory and binds layout to verified model, tokenizer and runtime identities before computing median absolute shifts. No activation arrays, learned probes or model modification. See [activation monitoring](activation.md).

PR #8 adds causal.v1 with a fixed predeclared experiment plan and operator approval. Both checkpoints are staged and validated before either run. The isolated worker uses a transient whole-MLP prefill hook with sham, random matched control and post conditions. No parameter edits or model export. See [causal research](causal.md).

PR #9 adds a separate trusted-host Guardian API with strict action/policy parsing, exact capability and scope matching, deny-before-allow policy, human approval boundary, transactionally consumed action identifiers and redacted event ledger. Only two fixed synthetic mock operations exist. The guardian never reads scanner confidence. No production transport or real executor is installed. See [Runtime Guardian](guardian.md).

PR #10 adds trust.v1, an offline trusted-host lifecycle separate from the Guardian. Publisher and decision authority have distinct source-scoped Ed25519 keys. A DSSE signed manifest and scoped decision bind independently pinned trust/policy documents, exact checkpoint inventory, complete static scan evidence, harness and Guardian policy digests. SQLite serializes monotonic transitions and maintains artifact blocks. A point-in-time check rehashes input before returning eligibility; no real executor or deployment launcher is installed. See [attestation](attestation.md).

PR #11 adds gd.soc.v1 local evidence events and a generic ARTEX-DEFENSE JSONL projection. The exporter consumes bounded local report or redacted ledger-page JSON, emits fixed-vocabulary hashes and observations, and never sends network traffic. The independent, already-existing ARTEX collector forwarder handles transport. No backchannel into Guardian or trust policy, no live response. See [ARTEX integration](artex-integration.md).

PR #12 adds gd.cems.v1 as a local graph exchange contract, separate from ARTEX transport. It projects gd.soc.v1 records and redacted signed-manifest claims into typed scope-bound nodes and edges, with explicit reported/claimed/structural basis and evidence digests. The reference receiver reconstructs the graph and atomically inserts immutable facts into a private SQLite ledger. No production CEMS API is assumed; deployment/incident links require real independently supplied identities. See [CEMS integration](cems-integration.md).

PR #13 introduces benchmark.v1: independent evaluator metadata and preregistered protocol pins, static label-free subprocess requests, exact artifact binding, grouped leakage checks, per-case resource measurements and abstention-aware binary/ranking summaries. The runner does not execute models, train detectors or optimize test thresholds. See [benchmark protocol](benchmarks.md).

PR #14 adds registry.v1: explicit trusted CLI import of bounded forensic reports, gd.soc.v1 evidence, gd.cems.v1 packets and benchmark.v1 results. Immutable source digest records and deduplicated event IDs are committed transactionally. A separate standard-library HTTP server binds only IPv4 loopback, requires a local analyst secret, opens SQLite read-only/query-only, and renders escaped server-side HTML with a restrictive CSP. No browser writes, uploads, external assets, model execution, real-time lifecycle decisions or outbound integration. See [dashboard](dashboard.md).

PR #15 adds release-candidate validation rather than new detection authority. Package artifacts include documentation and schemas, verified member inventory and wheel RECORD hashes; independent same-environment wheel builds share a fixed source epoch. A separate manually dispatched workflow records installed Python inventory, CycloneDX component SBOM, advisory audit and Tier 0 measurements. It never publishes, signs or tags a release. See [release](release.md).
