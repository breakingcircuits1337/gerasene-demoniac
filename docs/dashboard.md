# Local dashboard and model security registry (registry.v1)

Master guide sections 4.1, 15 and roadmap PR #14. This is a functional server-rendered, read-only local investigation dashboard. No additional web framework, JavaScript, fonts, CDN or external assets. Dark infrastructure-grade Breaking Circuits wordmark; the existing repository banner is invalid (two bytes), so no broken image reference is used. Add the owner-approved valid mechanical griffin asset separately when available.

## Provision and import

Use a dedicated trusted local Linux account, private directory (0700), immutable inputs and protected registry file (0600). Install the package from a vetted checkout. No models are loaded.

```sh
mkdir -m 700 /private/gd-registry
gerasene-dashboard init --registry /private/gd-registry/registry.sqlite
gerasene-dashboard ingest --registry /private/gd-registry/registry.sqlite scan-report.json \
  --kind report --stream-id "$STABLE_EXPORT_STREAM_ID" \
  --observed-at "$REPORT_OBSERVED_UNIX_SECONDS"
```

The stream identifier and observed timestamp are the same trusted metadata as the ARTEX exporter; retain them across re-imports. The source report is not necessarily timestamped. For previously exported SOC evidence use the richer local evidence JSON (not ARTEX JSONL):

```sh
gerasene-dashboard ingest --registry /private/gd-registry/registry.sqlite evidence.json --kind soc
gerasene-dashboard ingest --registry /private/gd-registry/registry.sqlite graph.json --kind graph \
  --scope-id "$INDEPENDENT_GRAPH_SCOPE_ID"
gerasene-dashboard ingest --registry /private/gd-registry/registry.sqlite test-report.json --kind benchmark
```

Use PR #11 to export mock Guardian and trust lifecycle ledger pages into gd.soc.v1. Registry accepts exactly one file per explicit import. Inputs are descriptor-checked, bounded to 32 MiB and parsed strictly. Forensic reports reuse ARTEX's fixed-vocabulary projection and CEMS event validation. Additional scalar details are allowlisted numerical fields only. Graph imports reconstruct and verify the pinned-scope packet structure, then retain relation counts and up to 100 relationship previews (not a graph database or live CEMS API). Benchmark imports recompute the core binary/ranking/coverage/interval metrics from the supplied rows and fixed protocol and reject inconsistent metrics; the registry does not verify the independently pinned original benchmark manifest or protocol or real ground truth. It stores aggregate metrics and resource maxima, not sample labels, family names or full rows. All imports are assertions from a trusted local producer, not independent authentication. Original source SHA-256 identifies exact input bytes; preserve original evidence separately.

Registry stores redacted projections, not raw reports, tensor values, paths, prompts, credentials, model source or arbitrary report messages. It persists event IDs, artifact and other correlating digests, allowed enums and bounded scalar evidence. Digest correlation is not anonymization. Each document and event is immutable; identical imports are idempotent, overlapping events are deduplicated, conflicting identifiers or changed source metadata roll back. Source digest identifies a document even if its stream or timestamp is later changed; reimport with conflicting metadata is refused. Document/event limits 10000/100000, projections 2 MiB, list pages 50. Do not automatically replace/reset a missing or damaged registry. No tamper-evident ledger, distributed replication or authenticated remote ingestion. Private directory and filesystem are part of the trust boundary; use quotas and backups as appropriate.

## Run

Generate a fresh high-entropy token out of band:

```sh
python -c 'import secrets; print(secrets.token_hex(32))'
gerasene-dashboard serve --registry /private/gd-registry/registry.sqlite --port 8765
```

Enter the 64 lowercase hex token at the hidden interactive prompt. Open http://127.0.0.1:8765/ and enter username analyst and that token as password in the browser's authentication dialog. Never place token in URL, command argument, logs or model context. The service binds only 127.0.0.1, with no host override. Use that exact origin, not localhost or a hostname. Port may be changed via --port. Stop with Ctrl-C, close the browser authentication context and use a new token on the next run. Do not expose through public interfaces, tunnels, reverse proxies or port forwarding. HTTP Basic over loopback is not TLS; local malicious software or browser extensions can compromise confidentiality. Authentication is single trusted analyst, not RBAC, session management or enterprise identity. Do not reuse any other password.

Every successful evidence route requires the token. Host is checked against exact loopback authority and port to resist DNS rebinding; unexpected Origin and cross-site fetch metadata are refused. No CORS, scripts, browser storage, forms, uploads, execution, file serving or arbitrary paths. GET-only application routes, fixed parameter allowlists and bounded pagination. Static CSS hash CSP, escaped HTML, no-store, no-referrer, frame-deny and nosniff headers. No request logging or credential echo. Server opens registry read-only with SQLite query_only; CLI is separate and can add imports while dashboard is running. No browser route mutates database or triggers detector, model, Guardian, quarantine, CEMS or ARTEX action. Local server is single-threaded with socket inactivity timeout; not a hardened HTTP service or defense against malicious local denial of service.

## Views

| View | Evidence |
| --- | --- |
| Overview | Imported documents, unique event counts, observed artifact digests |
| Reports | Assessment, coverage, ordinal severity, source digest, findings, detector IDs; available scalar Lazarus/anomaly, synthetic behavior, activation drift, causal control and inventory summaries |
| Artifacts | Digests observed in report/trust events, linked historical observations; not live model filesystem inventory |
| Guardian | Mock-only authorization events; session/action/policy digests available in the source redacted evidence |
| Trust history | Historical accepted quarantine/revocation/approval/eligibility observations; not current lifecycle state |
| SOC events | Bounded pages of imported observations with artifact and source-document filters |
| Benchmarks | Tier and split, score and fixed threshold, confusion/abstention, covered-case AUROC/AP, rates, class coverage, intervals and observed resource maxima |
| Graphs | Packet/scope IDs, node/edge counts, relationship counts and bounded directional relationship previews with basis and evidence hash |

All views carry an explicit evidence-only disclaimer. No generic safety badge, risk probability, live approval indicator or claim of real attack detection. No auto-refresh, scan scheduler, deployment launcher, quarantine release, real executor, dataset acquisition or external export from browser. A Tier 0 result is numerical correctness only. Registry does not join Guardian events to an artifact when the original event lacks that identity; no inferred incident/deployment links. Graph previews are not a complete interactive network layout. For full reports and audit detail consult original trusted local files.

## Validation

Default CPU CI tests real loopback HTTP with valid/missing/wrong credentials, forbidden Host/Origin/fetch-site, mutation methods, route/parameter validation, security headers, HTML escaping, read-only connections, unchanged database after requests, concurrent imports, dedup/conflict rollback, scope binding, benchmark recomputation, graph rendering, capacity and pagination. Packaging smoke checks the new CLI. These are application-level tests, not independent penetration testing, browser compatibility/visual review or OS isolation certification. Remote hosting, authenticated multi-user roles, actual live trust-state checks, interactive graph layout, verified evidence ingestion and external assessment are future work. No production use beyond trusted local inspection is implied.
