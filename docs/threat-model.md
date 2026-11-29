# Threat model and coverage

Candidate artifacts, paths, model code, headers and indexes are hostile. The scanner, its dependency environment, operator configuration and output directory are trusted. Use an immutable read-only snapshot; a changing directory is not a stable attestation subject.

Linux descriptor-relative opens reject symlinks and special files, validate file identity around reads and repeat inventory. They reduce path races but do not establish a hardened sandbox. Root or ancestor renames, concurrent changes and memory-mapped parser faults remain residual risks. Do not rely on this scanner against a hostile local administrator. Other OSes explicitly abstain until safe intake is implemented and verified. The output directory must be operator-controlled; reports are published atomically without overwrite.

SafeTensors structure validation does not imply benign weights. Unsafe serialization/code is flagged without deserialization. Unknown ancillary files are inventoried, not content-scanned. No archive extraction, signatures, lineage verification, malicious-code classification, behavioral detection, automated remediation or deployment controls. No telemetry or network calls in scanning code.

Cooperative read/time budgets and per-file metadata caps are not OS-enforced RSS/CPU limits. Large JSON/report objects, mappings and native code require external containment. A report exceeding its output cap is reduced with explicit omitted evidence. Partial coverage never becomes an approval.

The optional Lazarus raw feature extractor trusts neither config assertions nor a filename alone: it validates a narrow layout against tensor shapes, rejects unsupported cases, and never runs model code. Config and architecture identity are not authenticated provenance. A completed feature vector does not establish benign behavior or malicious edits.

Reference comparison requires a manifest external to both inputs and a SHA-256 pin acquired independently by the operator. Matching a pin is not publisher authentication or a signature. Local metadata and derivation labels are assertions; config and tokenizer bytes must match for tensor comparisons. Reference mismatch or unsafe input blocks comparison. Release changes recommend quarantine; base changes require review, not attacker attribution. Signed attestations are deferred to PR #10.

Generalized anomaly evidence is experimental, not calibrated: internal cohort members may all be abnormal or differ legitimately by depth, training or architecture. No universal threshold is applied. An explicit operator threshold can only request review; integrity and unsafe-loader findings remain independent. No weight values or per-neuron coordinates are exported by this engine.

Adapters are separate untrusted artifacts. Conventional LoRA screening checks explicit targets, factor shape, rank and scaling against a local pinned base; unsupported PEFT behavior and ancillary files abstain. The pin is not publisher authentication or proof of training provenance. No adapter is loaded, executed, merged, repaired or cleared for deployment. Raw norms and spectral descriptors do not imply malicious intent.

Behavioral execution is separate and opt-in. A trusted local Docker daemon and independently vetted image are prerequisites. Use a dedicated isolated VM without credentials or host sockets; containers are not a security proof. Only staged copies enter the container, with read-only mounts, non-root UID, no capabilities, denied networking and resource restrictions. The harness executes no live tools and retains no raw generated text. Synthetic task results do not establish absence of hidden behavior.

Activation monitoring is auxiliary experimental evidence. Hooks must not change model outputs or persist after a trial. Raw residual streams, individual neuron values, generated text and token IDs are not exported. Contextual activation shifts can be benign; no default thresholds, probabilities, classifier or activation-based quarantine. Model identity and layout are independently pinned; closed APIs and unsupported layouts abstain. No deployment approval.

Causal research is opt-in and limited to fixed synthetic tasks with no real actions. No arbitrary prompts, adaptive search, weight changes, intervention artifact export or automated repair. Pinned comparison identity is not benignity. Failed controls or missing observed event abstain; human review is required. Restoration from a separately verified release remains the recommended remediation path.
