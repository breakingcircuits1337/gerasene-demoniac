# Capability matrix — v0.15.0 research-preview candidate

This matrix describes implemented paths, not proof of detection efficacy. Supported configurations are narrow and incomplete/unsupported is explicit. No scanner assessment certifies safety.

| Engine | Current scope | Key unsupported or unvalidated scope |
| --- | --- | --- |
| structure.v1 | Linux, local regular files, SHA-256, bounded SafeTensors headers/shards, F16/BF16/F32/F64 numerical stats | Unsafe serialization never loaded; GGUF/custom quantized formats and nonfloating numerical statistics incomplete; no OS sandbox for static parser |
| lazarus.v1 | Five raw features, explicitly validated dense Llama/Mistral final gated MLP/output mapping | No trained paper classifier, calibrated thresholds, unsupported architectures or real replication |
| differential.v1 | Independently pinned exact-release or declared-base comparisons; same-shaped compatible floating tensors, exact bit/numeric deltas | No arbitrary cross-architecture/quantized comparison; legitimate transformations can change bytes |
| anomaly.v1 | Experimental dense gated MLP cohort statistics and bounded descriptors | No calibrated compromise probability or universal threshold; benign specialization/pruning/distillation can be outliers |
| adapter.v1 | Conventional LoRA SafeTensors, pinned base, rank/shape/scaling and compact descriptors | Other PEFT modes, quantized/fused/custom layouts and full composition verification unsupported |
| behavior.v1 | Optional isolated local CPU model harness, fixed synthetic mock-action suite | Real tools disabled; no general task coverage, no production sandbox certification, actual model smoke separate |
| activation.v1 | Selected dense MLP prefill scalar aggregates; matched/repeat/baseline comparison | No trained probes, raw vector export or validated real-model detection |
| causal.v1 | Explicitly approved, fixed temporary whole-MLP intervention with sham, matched and restoration controls | No external Weight Surgeon integration, adaptive search, parameter edits, repair or proof of attacker identity |
| guardian.v1 | Independent typed policy, exact mock operations, durable replay and short-lived approvals | No production executor, genuine operator authentication, OS/process mediation or bypass-proof real brokers |
| trust.v1 | Ed25519/DSSE publisher and decision signatures, pinned policy, local bytes, monotonic lifecycle and logical block state | No production launch, HSM, transparency, rollback-resistant ledger or full composition verification |
| gd.soc.v1 | Redacted local evidence export, mapped ARTEX generic collector contract | No automatic egress, native model-specific alert/incident correlation or confirmed live staging |
| gd.cems.v1 | Local graph exchange, publisher claims, idempotent reference receiver | No verified native CEMS API or live ingestion; no invented deployment/incident identity |
| benchmark.v1 | Pinned grouped static evaluator, covered-case metrics and abstention; synthetic Tier 0 generator | External corpora, independent labels, trained calibration and broader engine efficacy pending |
| registry.v1 | Explicit local imports and authenticated read-only loopback HTML evidence views | No public service, live trust authorization, enterprise identity or independent penetration testing |

## Interpretations

- No findings: no findings observed within completed configured scope, not safe.
- Review required: investigate reported observations and benign alternative explanations.
- Incomplete: unsupported, failed or insufficient coverage; never silently pass.
- Quarantine recommended: deterministic policy or integrity findings warrant review/refusal; not a confirmed attacker.
- Trust eligibility: point-in-time signed policy check, not a deployment lease or safety claim.
- Reported publisher lineage: assertions authenticated at export where documented, not independently established derivation.
- Tier 0 metrics: harmless synthetic numerical engineering validation, not real backdoor sensitivity or false-positive rate.

Reference: [master build guide](../BC_GERASENE_DEMONIAC_MASTER_BUILD_GUIDE.md), [threat model](threat-model.md), [benchmark protocol](benchmarks.md), [release gates](release.md). See engine-specific docs for exact prerequisites and limits.
