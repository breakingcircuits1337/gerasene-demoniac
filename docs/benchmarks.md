# Independent benchmark framework (benchmark.v1)

Master guide section 12 / roadmap PR #13. Initial implementation is static-only, CPU and local. It measures a specified review-score operating point, not malicious intent or production safety. Tier 0 is engineering correctness and contains no attack payload or modified real model. No third-party models, attack scripts or research artifacts were obtained.

## Dataset and preregistration

[Manifest schema](../schemas/benchmark-manifest-v1.json) requires dataset ID/version/tier, label target and per-sample opaque ID, artifact hash, origin, family, lineage, transformation group, format, dtype, evaluator-only binary label, label source/confidence, license statement, threat family for positives, and split. Each sample occupies a single directory under a trusted local root, named by the opaque sample ID. Keep manifest/protocol and all labels outside that root, not in model metadata or files. No arbitrary sample paths or remote URLs. Each artifact ID uses the foundation's canonical sorted inventory digest. Supply immutable local files and independently acquired manifest SHA-256. For malformed artifacts whose scanner cannot establish identity, report identity_unverified and abstain; no comparison to a guessed identity.

All three train/validation/test splits must exist. Duplicate sample IDs or artifact IDs and family, lineage or transformation-group overlap across splits fail the manifest. Tier 4 additionally requires threat-family-disjoint positives across splits. Group identifiers and ground truth are supplied by independent evaluator; this cannot detect mislabeled families, undisclosed derivation or near-duplicates. Audit those independently. Only independently verified labels are accepted for nonzero tiers; the string does not establish verification by itself. Document immutable origin, actual license, permissions and independent labeling before use. Do not use the upstream Lazarus replication artifacts without explicit permission. No acquisition or conversion tooling is provided.

[Protocol schema](../schemas/benchmark-protocol-v1.json) binds exact manifest bytes, scanner version, detector, scalar score, fixed finite threshold, target FPR, bootstrap seed and full resource budget. Preregister using train/validation only, freeze and independently pin before test evaluation. The harness does not fit thresholds or normalizers, train a classifier, conceal labels from a trusted OS operator, or enforce a one-time test lock. Retain signed/time-stamped preregistration outside this tool; do not retune on held-out results. The operator chooses which split to run. Every protocol evaluates one score; compare separate runs with identical dataset/split and report differing coverage. Known-family checkpoint splits are deliberately not accepted; leave-one-family-out can be planned manually with separate pinned manifests and protocols. No automated cross-validation or pooled fold estimates yet.

## Score definitions and abstention

Structure: highest finding severity encoded 0 (none), 3 (low), 5 (medium), 8 (high); this is ordinal review evidence, not probability. Anomaly: maximum absolute robust cohort z among complete supported MLP projection descriptors. Lazarus: one explicitly chosen raw feature from PR #2, higher values treated as review signal by convention; not the paper's five-feature trained classifier. No default threshold and no calibrated universal score. The last two score modes require complete supported detector results; undefined features abstain.

Only reports with matching artifact digest, complete coverage, matching scanner version/configuration and completed detector status contribute a score. Missing/unsafe sample directories, incomplete, unsupported, identity-unverified, timeout and worker failures remain in denominators for coverage and abstention. High-severity quarantine recommendations can arise in partial coverage: record bound policy quarantine separately, not a covered neural prediction or proven malicious label. No auto-quarantine from benchmark metrics.

## Metrics

Report confusion counts TP/FP/TN/FN plus abstained positive/negative counts. TPR, FPR, precision, recall, F1 and prevalence are conditional on covered samples; overall positive detection fraction and negative flag fraction include abstention denominators. Coverage, class-specific coverage and per-status counts are always shown. Undefined denominators are null. AUROC uses tied-score trapezoid integration, AUPRC is stepwise average precision (not trapezoid PR), both null without both covered classes. The reported TPR/FPR is at the preregistered threshold; target FPR comparison is descriptive only, not optimized on test data and not a statistically established operating guarantee.

Checkpoint Wilson 95% intervals are descriptive and assume independent Bernoulli cases; correlation can invalidate that assumption. A seeded 200-replicate family-level percentile bootstrap reports TPR/FPR/coverage when there are at least two families and sufficient valid replicates. Small numbers of families give unstable intervals; do not interpret Tier 0 intervals as confidence in real detection. No Brier/calibration, neuron localization, behavioral, Guardian or adapter efficacy metrics in this increment. Those need independent compatible labeled protocols, not artificial scores.

## Reproduce Tier 0

From an installed development checkout, on Linux:

```sh
python benchmarks/generate_tier0.py /private/gd-benchmark
```

The script makes 16 tiny fixtures across four synthetic groups: ordinary finite, legitimate rescale, nonfinite numerical condition, and inert unsupported-format fixture per group. Two groups are held out, one train and one validation. These are synthetic groups, not four real model families. The generator writes manifest.json, protocol.json and pins.json. Read pins.json to set MANIFEST_PIN and PROTOCOL_PIN from pins.json. For real evaluation the pins must come independently from the preregistered evaluator, not simply computed from untrusted input.

```sh
gerasene-benchmark --manifest /private/gd-benchmark/manifest.json \
  --manifest-sha256 "$MANIFEST_PIN" --protocol /private/gd-benchmark/protocol.json \
  --protocol-sha256 "$PROTOCOL_PIN" --root /private/gd-benchmark/samples \
  --split test --output /private/gd-benchmark/test-report.json
```

The generator chooses a fixed structure threshold of 5 as an engineering assertion (nonfinite finding is medium), not learned threshold or product recommendation. Expected synthetic holdout counts are 2 true positives, 4 true negatives and 2 abstained negatives. These are fixture expectations; do not publish them as observed results until executed. Default CI exercises the real static scanner subprocesses on these cases, metrics against independent known examples, grouped leakage, pins, label separation, resource fields and read-only input behavior. No actual result file is bundled.

## Runtime and evidence

Trusted installed static worker receives only local sample path, detector selector and budget. No labels, split or threshold passed to scan. Python isolated import mode and CPU-only thread environment; no model execution, downloads, external plugins, or shell. This is not an OS sandbox: a process running under the same host UID may access evaluator files; operate in a dedicated offline VM with trusted code and private immutable data. Child timeout bounds wall duration with a 10-second startup/cleanup allowance; cooperative scanner memory and byte budgets are not hard RSS caps. Worker output is bounded by a Linux file-size limit. Per-sample observed subprocess wall time, scanner elapsed time, Linux peak RSS KiB (includes interpreter), scanner bytes read, verified inventory size, report digest and assessment. Time/resource fields are nondeterministic. Report environment includes OS, architecture, Python, CPU count and dependency versions. Repeat on selected hardware/budgets, no minimum hardware claims. Per-sample budgets apply sequentially; whole dataset can take up to the sum of time limits. Max 1000 cases; no large corpora fetched. [Report schema](../schemas/benchmark-report-v1.json). Local output must be new, outside dataset and evaluator inputs. Exit 0 is evaluation completion even if all samples abstain; 4 means refused. No implicit release gate.

## Remaining evaluation work

Tier 1–4 manifests are supported as metadata, not bundled datasets. Independent legally authorized real model corpora, blinded family holdouts, legitimate transformation stress sets, learned classifier calibration, localization/behavioral/adapter/Guardian benchmark protocols, external reproduction, and preregistered owner-approved operating targets remain outstanding. Do not label production-ready until these gates are met. No external research claims or paper metrics are reproduced by this PR.
