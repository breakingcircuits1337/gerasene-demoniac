# Generalized anomaly evidence (anomaly.v1)

Roadmap PR #4, master guide section 9.4. This is a new engineering method, not a reproduction of the Lazarus paper, a trained classifier or a benchmarked security detector.

## Supported scope

Opt-in CPU-only dense Llama/Mistral SiLU gated MLP, validated against the existing architecture adapter plus every expected layer's gate/up/down projection name, shape and floating dtype. Missing or biased projections abstain. Config is untrusted metadata; this does not verify family identity or full graph completeness. Attention, embeddings, other architectures, adapters, fused/expert and quantized mappings are not scored. Same checkpoint only; cohorts match role, shape and dtype across layers. At least four members required. Depth-related differences can be normal; model-specific baselines and held-out calibration are future work.

## Raw descriptors

Two row-wise passes: global max absolute value, then scaled row/column energy and absolute sums. For nonzero A, let E = ||A||_F^2, R = max row squared L2 norm, C = max column squared L2 norm. All dimensionless quantities are computed after a common scaling.

* log_rms: natural log of RMS magnitude in the original units.
* row_energy_max_fraction: R / E.
* column_energy_max_fraction: C / E.
* stable_rank_lower: E / min(E, ||A||_1 ||A||_inf).
* stable_rank_upper: E / max(R,C).

Stable rank = E / ||A||_2^2. The reported bounds are clipped to [1,min(rows,cols)] with floating-point rounding; no SVD, exact singular values or certified interval arithmetic. Zero matrices have undefined descriptors and explicit abstention. Counts of zero energy rows/columns are numerical observations after scaling and may include underflow in extreme dynamic ranges. The two-pass approach uses O(rows+columns) reduced storage and shared cooperative budgets, not a dense copy. No coordinates or raw tensor values are exported. Spectral descriptors are approximate floating-point bounds; real-model resource benchmarking remains pending.

## Robust cohort scores and policy

For each descriptor and cohort, score = (x - median) / (1.4826 MAD). Cohorts with fewer than four members, missing values, zero MAD or nonfinite scores abstain with a null and diagnostic, never impute a score. If any requested descriptor/score is unavailable, detector and scan coverage are partial. Internal cohort scores are neither p-values nor probabilities.

Default: no anomaly-based findings; raw evidence is present in the report. Optional --anomaly-review-z is a positive finite operator-selected absolute score threshold. A matching projection emits a low-severity review observation with tensor path and scores; no threshold can issue a high-severity or quarantine recommendation. Partial coverage still takes precedence over review, and independent integrity findings retain their original precedence. This is an investigation prioritization knob, not a validated threshold. No model approval. Legitimate causes include specialized neurons, attention sinks, distillation, pruning, training differences, architecture and numerical precision. Uniformly shifted or compromised cohorts may look ordinary.

## Validation and future work

Synthetic known-value spectral bounds, rescaling invariance, cohort math, zero-MAD/short/missing cohorts, unsupported layouts, resource and integrity failures, sharding, CLI and schema regression tests. These tests validate arithmetic and contracts, not false-positive rates or detection efficacy. Generalized reference-differential row/column ranks and layer contribution, richer cohort definitions, calibrated detection and full model-family coverage remain future work.
