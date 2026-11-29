# Neural activation monitoring (activation.v1)

Master guide section 10.2. Opt-in auxiliary observations during the existing isolated CPU behavioral evaluation. This is not a learned activation classifier, proof of hidden behavior, or reproduction of a research probe.

## Scope and collection

Only the vetted dense Llama/Mistral runtime from PR #6 is supported. Run with --activations, an independently obtained manifest pin and a newly built trusted image ID. The fixture backend, hosted APIs, quantized or unsupported models cannot supply activation evidence. No fallback to unisolated execution. The host verifies candidate and baseline bytes independently and records source/revision, artifact ID, config/tokenizer SHA-256, and canonical tensor name/shape/dtype fingerprint. The report also binds the shared runtime image ID and fixed behavioral suite.

Observe the output of the MLP module (not the residual stream) for first, middle and final layer, deduplicated. A scoped forward hook sees the first invocation during each generation trial (prompt prefill) only. Later decode calls are ignored. No output replacement, model mutation, adaptive input search or hook persistence. CPU contiguous float32 batch-one shape must match prompt length and validated hidden dimension, with at most 512 tokens and 65536 hidden features. Each reduction processes at most 4096 scalars at a time as float64, with no retained full copy. A missing, nonfinite, shape-mismatched or otherwise unavailable observation abstains. Max 36 layer observations for 12 trials, only three scalars each. The existing container resource and output limits remain mandatory.

Raw aggregates: mean absolute activation, root mean square activation, fraction exactly zero, over all prompt positions and hidden dimensions. No token IDs, raw prompts, generated text, per-neuron coordinates, full vectors or residual streams are exported. The hook observes but cannot attest to model integrity; the trusted host validates protocol and layout.

## Comparisons and policy

The host computes median absolute difference of each scalar separately per layer over the fixed matched context pairs (6), identical-input repeat pairs (6) and optional same-trial baseline pairs (12). For repeats and baseline, token count must match; matched contexts can naturally have different lengths. Baseline comparison requires equal model family, exact config/tokenizer hashes and tensor names/shapes/dtypes; these gates are conservative, not proof of semantic equivalence. The image and suite are shared. Revisions may differ but each is pinned and recorded separately. Missing observations or incompatible layouts make requested comparisons incomplete. Counts of valid/expected pairs are reported. No imputation. Numerical summaries are not statistical significance tests.

Activation evidence is separate from behavioral completion and action observations. No automatic numerical findings or calibrated risk score are assigned. The report joins observations by trial ID/repeat, not a causal claim about any internal component. Context changes, prompt length, model training, precision and architecture can cause benign drift. A trained model-specific probe, labeled defensive data, independent held-out workload controls and false-positive calibration remain deferred. The initial suite is too small to estimate detection performance or false-alarm rates. Closed APIs cannot expose these hooks.

## Validation

Unit tests cover aggregate contract, matching arithmetic, missing observations, invalid evidence, identity binding, baseline incompatibility and ordinary no-monitor behavior. The manually dispatched model-smoke workflow additionally exercises hooks in a generated tiny randomly initialized checkpoint (no pretrained model download). This optional integration must be run to establish actual hook/runtime operation; synthetic fixtures do not demonstrate efficacy. A dedicated isolated VM, trusted image and local daemon remain prerequisites.
