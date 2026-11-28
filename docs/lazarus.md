# Lazarus neural forensics (lazarus.v1)

Source: Zeng et al., [Lazare, veni foras, arXiv:2611.15118v1](https://arxiv.org/html/2611.15118v1), Section 6, Table 6 and Appendix D. PR #2 implements the five model-level defensive scalar features, not the fitted logistic classifier or attack. No published detection rate is claimed for this implementation.

| Ordered feature | Definition |
|---|---|
| gate_up_alignment | Cosine of gate and up rows at the maximum down-column norm |
| token_alignment | Maximum cosine of gain-scaled down direction against vocabulary-mean-centered output rows |
| write_magnitude | Median/MAD standardized log down-column norm at the maximum |
| three_projection_sum | Maximum absolute robust z-score of summed log projection norms |
| rank_agreement | Maximum sum of log(N/min(rank,N+1-rank)) across projections |

Median absolute deviation scale is 1.4826. Stable descending ranks break exact ties by original index. Zero projection norms make log-based features undefined; zero MAD is undefined. Zero centered output rows are excluded from cosine comparisons; if no valid row exists the token feature is undefined. A zero gain-scaled direction abstains. Nonfinite required values, overflow, resource failure and unsupported structure are explicit noncomplete statuses. Values are float64 with stable scaled norm accumulation; results may differ slightly across BLAS or architectures. No per-neuron or token identifiers are exported.

Supported adapter: config model_type llama or mistral, hidden_act silu, positive explicit hidden/intermediate/vocabulary/layer dimensions, explicit tie_word_embeddings, final dense gate/up/down shapes, final norm gain and output head shape. A tied head uses input embeddings only if explicitly declared and no separate head exists. This is layout compatibility, not verified model family identity or evidence of full model completeness. Fused, expert, quantized, custom, biased or ambiguous layouts abstain. Real checkpoint validation is still pending. The detector currently requires a directory and root config.json. No model downloads.

CPU path reads one vector at a time, caches reduced norm arrays, and scans the vocabulary twice. Reads share the original input-byte and time meter; conservative working-set estimates precede allocation. No vocabulary-by-neuron matrix, no checkpoint copy, no accelerator requirement. Scalar foundation statistics still precede extraction and can be slow on large checkpoints. External isolation and immutable input are required for hostile artifacts; budgets are not hard RSS/time limits.

The schema v1 detector entry adds ordered names, nullable scalar values, boolean validity, diagnostics, source, architecture metadata and tensor provenance. Assessment is incomplete for any requested detector abstention; completed raw features do not change severity or constitute a compromise verdict. No thresholds or probabilities are assigned. Independent synthetic math tests verify extraction, not security efficacy. No attack builders or real modified checkpoint fixtures.
