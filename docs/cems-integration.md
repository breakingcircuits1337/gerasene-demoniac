# CEMS threat and provenance graph exchange (gd.cems.v1)

Master guide section 15 / roadmap PR #12. CEMS = Continuous Exposure Mapping System. No accessible CEMS repository or native ingestion contract was located during this increment. This is a proposed, versioned exchange format and working local reference receiver, **not** a claim of compatibility with a deployed CEMS API or graph database. It is independent of ARTEX-DEFENSE and does not change either repository's network or response policy.

## Trusted local workflow

Create a stable random graph scope identifier per independently managed graph namespace and retain it in trusted configuration:

```sh
python -c 'import secrets; print(secrets.token_hex(32))'
```

Use a private directory (0700) and immutable evidence from [PR #11](artex-integration.md), with format evidence rather than the lossy ARTEX JSONL projection.

```sh
gerasene-cems export /private/evidence.json \
  --scope-id "$GRAPH_SCOPE_ID" --output /private/graph.json

# Once, in the private graph receiver directory:
gerasene-cems init /private/graph.sqlite

# May be replayed safely, including after a lost acknowledgment:
gerasene-cems ingest /private/graph.json \
  --scope-id "$GRAPH_SCOPE_ID" --ledger /private/graph.sqlite
```

The ledger is a reference ingestion implementation, not a graph query engine or native Neo4j/CEMS adapter. Trusted host code can use LocalGraph(path, scope).page("nodes" or "edges", after=last_id, limit=100) to retrieve a bounded sorted page. No remote connection, server, arbitrary Cypher, model-facing tools or automatic transmission. Scope must be supplied independently of the packet. Scope namespaces prevent accidental graph identity merging but are not authentication, authorization or tenant RBAC. Do not expose the ledger to untrusted users or models.

## Signed provenance claims

```sh
gerasene-cems lineage /private/signed-manifest.json \
  --trust-store /trusted/keys.json --trust-sha256 "$INDEPENDENT_TRUST_PIN" \
  --observed-at "$OBSERVED_UNIX_SECONDS" --scope-id "$GRAPH_SCOPE_ID" \
  --output /private/lineage-graph.json
```

Uses PR #10 Ed25519/DSSE publisher verification, source-scoped trusted keys and manifest inventory-digest validation. It does not open or rehash model files, establish current deployment eligibility, consult revocation ledger epochs or verify training lineage. Use current independently vetted trust configuration. A publisher signature authenticates a claim, not its truth. The redacted packet retains manifest envelope hash, signer key ID, trust hash, generation, and hashes of structured source/revision identifiers. It excludes publisher names, repositories, file paths, license strings, raw claims, key material and signature envelope. Source identifiers can be guessed and hashes are not anonymization. Recipient cannot reverify the original signature from the redacted packet; signature_status explicitly reports the producer's check, not independent verification at ingest.

## Graph semantics

| Node / relation | Meaning |
| --- | --- |
| ScanRun - SCANNED - ArtifactDigest | Reported observation of scan subject, only if known |
| ScanRun - PRODUCED - Finding | Reported forensic finding, not a confirmed attack |
| Finding / ScanRun - SUPPORTED_BY - Evidence | Correlation to report digest |
| EventObservation - DESCRIBES - Finding / ScanRun | Structural projection of the original redacted event |
| ModelRevision - HAS_ARTIFACT - ArtifactDigest | Publisher claim (not independent local byte verification) |
| ModelRevision - DERIVED_FROM - ModelRevision | Publisher-claimed base lineage |
| ModelRevision - USES_ADAPTER - AdapterRevision | Publisher-claimed composition |
| ManifestObservation - REPORTS_SIGNER - PublisherKey | Producer reports signature verification |
| PolicyDecision - EVALUATED - AgentAction | Mock Guardian observation, only if action digest exists |
| AgentAction - OBSERVED_IN - Session | Reported session correlation, not deployment identity |
| PolicyDecision - REFERENCES_POLICY - PolicyDigest | Reported Guardian policy identity |
| TrustObservation - CONCERNS_ARTIFACT - ArtifactDigest | Accepted trust lifecycle observation |
| TrustObservation - REFERENCES_DECISION - SignedDecisionDigest | Digest correlation, not reverified authority |

Evidence basis is structural (deterministic projection), reported_observation (source report/ledger assertion), or publisher_claim (signed claim). All confidence values are not_calibrated; severity is not a compromise probability. No independently verified external relations are asserted by the receiver. Hashes connect evidence, not people. No inferred attacker, MITRE mapping, incident, deployment, host or live authorization is created; those require real identities and separately validated integration. Do not equate Session with Deployment or quarantine with incident. Contradictory publisher claims can remain separate evidence-backed edges; no claim adjudication or ancestry-cycle analysis.

## Contract and ingestion

[Packet schema](../schemas/cems-graph-v1.json) describes a fixed version, scope, source kind, bounded redacted records, typed nodes and evidence-backed edges. The receiver strictly validates records and reconstructs the entire deterministic graph; caller-supplied arbitrary labels, types, properties, edge endpoints or IDs are rejected. Packet/node/edge IDs are SHA-256 over canonical structured identity with scope and version. Packet digest and reconstruction are consistency checks, **not authentication or signature verification**. An attacker who can supply a fabricated but consistent packet can invent observations; accept only trusted local producer output. No automatic graph export from scanner.

Identical packets return duplicate, overlapping facts across packets are reused, and immutable ID/body conflicts roll back the entire transaction. Node IDs include artifact digest or exact redacted source identity; report digest identifies ScanRun within a scope. Preserve original timestamps and same source evidence bytes: re-exporting an existing report/manifest with a different observation time can conflict deliberately rather than overwrite earlier evidence. Identical reports from separate export streams share the ScanRun; stream-specific observation nodes remain distinct. Source record sorting gives deterministic packets regardless of arrival order. Concurrent imports serialize via SQLite BEGIN IMMEDIATE. The ledger records packet IDs and canonical graph facts, not original full reports or signatures. Preserve source packets and evidence separately for audit. No reset or replacement on ledger loss. Database capacity is bounded by 100000 rows per table; packets capped to 32 MiB, 1000 source records, 12000 nodes and 16000 edges, reads to 1000 rows. Use filesystem quotas/backups as needed; no distributed consensus or cryptographic audit. Output publication is atomic and non-overwriting in trusted directories; exit 4 means refused, exit 0 means local export/ingest completed only.

## Validation and remaining work

CPU tests exercise real scanner and existing redacted evidence, signed synthetic manifests, malformed/tampered packets, missing identities, graph structure and schema, scope separation, replay, overlapping imports, concurrent transactions, rollback, capacity and local file protections. No CEMS endpoint was contacted. When the actual CEMS repository/API is available, map this contract to its native graph types and constraints, independently verify ingestion/authentication and tenant boundaries, and test against staging. Native incident/deployment links, live delivery, verified relation enrichment and taxonomy mapping remain deferred. No claim of detection efficacy or response permission.
