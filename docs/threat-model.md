# Threat model and coverage

Candidate artifacts, paths, model code, headers and indexes are hostile. The scanner, its dependency environment, operator configuration and output directory are trusted. Use an immutable read-only snapshot; a changing directory is not a stable attestation subject.

Linux descriptor-relative opens reject symlinks and special files, validate file identity around reads and repeat inventory. They reduce path races but do not establish a hardened sandbox. Root or ancestor renames, concurrent changes and memory-mapped parser faults remain residual risks. Do not rely on this scanner against a hostile local administrator. Other OSes explicitly abstain until safe intake is implemented and verified. The output directory must be operator-controlled; reports are published atomically without overwrite.

SafeTensors structure validation does not imply benign weights. Unsafe serialization/code is flagged without deserialization. Unknown ancillary files are inventoried, not content-scanned. No archive extraction, signatures, lineage verification, malicious-code classification, behavioral detection, automated remediation or deployment controls. No telemetry or network calls in scanning code.

Cooperative read/time budgets and per-file metadata caps are not OS-enforced RSS/CPU limits. Large JSON/report objects, mappings and native code require external containment. A report exceeding its output cap is reduced with explicit omitted evidence. Partial coverage never becomes an approval.

The optional Lazarus raw feature extractor trusts neither config assertions nor a filename alone: it validates a narrow layout against tensor shapes, rejects unsupported cases, and never runs model code. Config and architecture identity are not authenticated provenance. A completed feature vector does not establish benign behavior or malicious edits.
