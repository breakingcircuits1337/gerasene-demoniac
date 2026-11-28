# Reference differential (differential.v1)

Master guide section 9.3 / roadmap PR #3. All inputs must be local immutable read-only directories. The operator supplies a trusted external reference manifest and a SHA-256 pin acquired through an independent trusted channel. This verifies bytes against the pinned manifest; it does not establish publisher authenticity or verify a signature. Source and revision are manifest assertions. Do not derive the trust pin from candidate-supplied data. Signed trust policy is a later milestone.

## Manifest format

The exact raw JSON bytes are pinned. Entries must cover every regular file in the reference directory, with relative path, integer byte length and lowercase SHA-256. Use the foundation inspect output's files list to prepare entries on an independently vetted reference, removing status and retaining only path, size_bytes and sha256. No manifest stored inside either checkpoint is accepted. Example shape (illustrative only; not a usable trust pin):

```json
{"version":"1.0","source":"publisher/model","revision":"immutable-release-id","files":[{"path":"model.safetensors","size_bytes":123,"sha256":"<64 lowercase hex digits>"}]}
```

## Modes

* release: exact release identity; any changed, added or missing file or tensor recommends quarantine (non-destructive).
* base: explicitly declared fine-tune, merge, conversion or other; differences require review, not attacker attribution. A missing or incompatible tensor makes coverage partial. Declared derivation is not independently verified.
* exact: counts elements with any different representation bits, including signed zero; numerical metrics not requested.
* numeric: additionally counts unequal floating values, absolute L2, reference L2, relative L2, maximum absolute difference. FP64 accumulation with scaled chunk norms; zero baseline gives null relative L2 with explicit diagnostic; nonfinite and overflow abstain. Exact equality is not a behavioral guarantee.

Both metric modes currently require matching F16/BF16/F32/F64 tensors by name, shape and dtype. Quantized or ambiguous conversions abstain; no inferred transpositions, casts or truncation. Config and tokenizer byte identities must match before tensor comparison; custom/expert/quantization config abstains. This conservative policy can refuse otherwise legitimate conversions and fine-tunes with metadata changes. It does not authenticate a model family or fully validate the semantic graph. Tokenizer is not executed. Shard layout can differ if complete valid indexes establish names. Changed ancillary bytes are included in file evidence.

## Output and limits

Separate [report schema](../schemas/differential-report-v1.json), version 1.0; existing scan schema unchanged. Per-tensor paths, shapes, dtypes and counts provide evidence locations without exporting raw values or individual edit coordinates. Robust row/column ranks, localized concentration, top-k coordinate evidence and broader layer aggregation are not implemented in this increment; planned anomaly evidence follow-up. Shared cooperative bytes/time/tensor limits and bounded chunk arrays; no full checkpoint copies. File/metadata caps apply per directory, while byte/time/tensor limits are shared. Outputs cannot be inside either checkpoint or overwrite the manifest. On integrity failure, comparison evidence is discarded. Partial reports are not approval. Exact file changes may still recommend quarantine when numerical compatibility is absent. Independent synthetic tests exercise this implementation, not detection efficacy.
