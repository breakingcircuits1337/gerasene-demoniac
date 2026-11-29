# BC's GERASENE DEMONIAC

**TRUST NO WEIGHTS. VERIFY EVERY MODEL.**

Breaking Circuits | Inspect. Detect. Isolate. Defend.

**v0.15.0 research-preview candidate — not yet published.** [Release gates](docs/release.md) · [Capability matrix](docs/capabilities.md) · [Security review](docs/release-security-review.md). Original software license and private disclosure channel remain pending owner approval.

A local-first defensive AI model integrity and neural forensics project. The foundation inspects artifact bytes, SafeTensors structure, shard indexes and floating-point statistics. PR #2 adds opt-in Lazarus raw feature extraction; PR #3 adds pinned reference differential comparison; PR #4 adds experimental architecture-cohort anomaly evidence; PR #5 adds conventional LoRA adapter screening; PR #6 adds an opt-in isolated synthetic behavioral harness; PR #7 adds bounded activation monitoring; PR #8 adds controlled causal research; PR #9 adds an independent mock-only Runtime Guardian; PR #10 adds offline signed provenance and non-destructive trust lifecycle checks; PR #11 adds opt-in ARTEX-DEFENSE generic collector evidence export; PR #12 adds a local CEMS graph exchange and reference receiver; PR #13 adds a pinned grouped static benchmark framework; PR #14 adds an authenticated loopback-only evidence dashboard and local registry; PR #15 adds release validation, package integrity checks, runtime inventory/SBOM, vulnerability audit and reproducible synthetic evidence workflows. **No calibrated compromise verdict, model safety certification or deployment authorization.**

## Quick start

Linux, Python 3.11 or 3.12; no GPU, model download or cloud account required. Use a trusted Python environment and a read-only snapshot of the input. Install dependencies before disconnecting from the network.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev]'
gerasene-demoniac --version
gerasene-demoniac inspect /local/model.safetensors --format json
gerasene-demoniac scan /local/checkpoint --output /local/report.json
gerasene-demoniac scan /local/checkpoint --max-memory-mib 64 --chunk-bytes 1048576
```

Use an existing output directory outside the input tree; reports never overwrite existing files. For offline installation, provision a trusted wheelhouse with the package and all build/runtime dependencies first, then use pip with `--no-index --find-links /trusted/wheelhouse`. Direct dependencies are pinned; a complete platform-specific hash lock and audited wheelhouse are pending. Release-candidate CI records the actual installed runtime dependency versions and component inventory, checks wheel reproducibility within one toolchain and audits the dependency list. These checks do not certify safety. No PyPI release or tag is created by CI.

| Capability | Research-preview scope |
|---|---|
| Inventory and SHA-256 | Local regular files; deterministic manifest digest when complete |
| SafeTensors | Strict bounded header validation plus official parser on open descriptor |
| Shards | Hugging Face weight_map, missing/duplicate/mismatched tensors |
| Statistics | F16/BF16/F32/F64, finite count, min/max, mean, population variance |
| Unsafe formats/code | Hash and flag without execution or deserialization |
| Other known model formats | Explicit incomplete coverage |
| Lazarus raw features | Opt-in; dense Llama/Mistral layout with explicit config and five scalar features |
| Reference differential | Exact release or declared base; independently pinned manifest and streamed tensor differences |
| Generalized anomalies | Opt-in dense MLP layer cohorts, robust z and bounded spectral descriptors |
| Adapter screening | SafeTensors conventional LoRA, pinned base, validated target mapping, compact spectral descriptors |
| Behavioral sandbox | Opt-in local Docker worker, fixed synthetic mock-action trials; experimental CPU inference |
| Activation monitoring | Opt-in prefill MLP aggregate evidence and matched/baseline drift |
| Causal verification | Operator-approved fixed synthetic intervention, matched and restoration controls |
| Runtime Guardian | Deterministic deny-by-default typed mock actions, human approval binding and durable replay ledger |
| Attestation and quarantine | Signed manifests and scoped decisions, persistent rollback checks and logical quarantine |
| ARTEX-DEFENSE | Redacted versioned local event export and existing generic collector forwarder compatibility |
| CEMS graph adapter | Versioned redacted graph exchange, signed publisher claims, transactional local reference receiver |
| Independent benchmarks | Pinned grouped static evaluation, coverage and abstention metrics |
| Local dashboard / registry | Authenticated read-only loopback views of explicitly imported evidence |

Unknown ancillary files are hashed only. Non-floating tensors have no numeric statistics, which results in incomplete scan coverage. Multiple SafeTensors files without a complete index require review and are incomplete; multiple unrelated models should be scanned separately. Inspect validates metadata without statistics. Empty tensors have null statistics where undefined. A numeric overflow is incomplete. All findings are observations, not attacker attribution.

## Lazarus neural forensics (experimental)

```sh
gerasene-demoniac scan /local/checkpoint --detector lazarus --format json
gerasene-demoniac scan /local/checkpoint --detector lazarus --output /local/lazarus.json
```

The directory must contain root config.json and local SafeTensors weights. The default structural scan remains unchanged. The detector produces five ordered raw scalar measurements with validity mask and diagnostics; incomplete or unsupported features cause an incomplete assessment. No fitted classifier, token IDs, trigger inference, weight modification or model execution. See [method, support and limitations](docs/lazarus.md).

## Reference differential comparison

```sh
gerasene-demoniac compare /local/candidate --reference /trusted/reference \
  --reference-manifest /trusted/reference-manifest.json --manifest-sha256 PINNED_SHA256 \
  --mode release --metric-mode exact --format json
```

Use an independently obtained SHA-256 pin for the external manifest, never a manifest supplied with the candidate. For a declared fine-tune or merge use `--mode base --derivation fine-tune` (or `merge`) and `--metric-mode numeric`. Differences are evidence for review, not proof of malicious edits. See [reference comparison and manifest format](docs/differential.md).

## Generalized anomaly evidence (experimental)

```sh
gerasene-demoniac scan /local/checkpoint --detector anomaly --format json
```

Within-checkpoint layer cohorts are grouped by projection role, exact shape and dtype. Raw distributions and spectral bounds are reported separately from robust scores. No automatic anomaly-based quarantine or calibrated probability. Optionally add `--anomaly-review-z 4` as an **operator-selected example**, not a validated security threshold; the default is no review threshold. Undefined cohort scores explicitly abstain. See [method and limitations](docs/anomaly.md).

## LoRA adapter screening (experimental)

```sh
gerasene-demoniac adapter /local/adapter --base /trusted/base \
  --base-manifest /trusted/base-manifest.json --manifest-sha256 PINNED_SHA256 \
  --format json
```

Conventional PEFT LoRA only, with a local independently pinned base and explicit target list. Factors and effective update descriptors are reported separately, without merging or materializing a dense update. Unsupported options and missing base revision abstain. No calibrated classifier or approval. See [adapter screening](docs/adapters.md).

## Isolated behavioral sandbox (experimental)

Separate trusted image provisioning is required. Start with the isolation-only fixture (no model evaluated; exit 3 by design):

```sh
docker build --target fixture -f sandbox/Dockerfile -t gd-fixture .
IMAGE=$(docker image inspect gd-fixture --format '{{.Id}}')
gerasene-demoniac behavior . --backend fixture --image "$IMAGE" --format json
```

The optional model image supports narrow dense Llama/Mistral local single-file SafeTensors CPU inference, independently pinned manifest, fixed synthetic tasks and no real tools. Read [sandbox setup, trust requirements and limitations](docs/sandbox.md) before using it. No automatic model execution during static scanning. Use a dedicated isolated VM for untrusted artifacts.

## Neural activation monitoring (experimental)

Use a newly built trusted model image from this version and the existing independently pinned local model manifest:

```sh
gerasene-demoniac behavior /local/model --image "$IMAGE" \
  --manifest /trusted/model-manifest.json --manifest-sha256 PINNED_SHA256 \
  --activations --format json
```

Optional baseline arguments are identical to the behavioral sandbox. The monitor observes first/middle/last MLP outputs during prompt prefill, producing scalar mean absolute magnitude, RMS and zero fraction, plus median absolute shifts across matched contexts and repeats. Compatible pinned baseline comparisons require matching config, tokenizer and tensor layouts. No learned probe, calibrated threshold, neuron coordinates, or automatic activation-based quarantine. See [activation monitoring](docs/activation.md).

## Causal verification (research only)

Rebuild and independently vet the model image. Requires two independently pinned compatible local checkpoints and a previously nominated zero-based layer.

```sh
gerasene-demoniac causal /local/candidate --image "$IMAGE" \
  --manifest /trusted/candidate.json --manifest-sha256 CANDIDATE_PIN \
  --baseline /local/comparison --baseline-manifest /trusted/comparison.json \
  --baseline-sha256 COMPARISON_PIN --nominated-layer 1 --approve-research --format json
```

Fixed synthetic tasks and pre/sham/nominated/random-control/post conditions only. No parameter writes, model export, adaptive component search or repair. Missing pre-event or failed controls abstain. See [causal research protocol](docs/causal.md).

## Runtime Guardian (mock-only)

```sh
gerasene-guardian-demo
```

The standalone synthetic demonstration uses a temporary private ledger and simulates trusted human approval. It exercises allow, approval required, approval-bound execution, replay denial and unknown-tool denial. No model, real network, shell, filesystem tool or MCP bridge is connected. For the persistent trusted-host API, policy/action schemas and integration requirements, see [Runtime Guardian](docs/guardian.md). The scanner's findings never grant action privileges.

## Signed attestation and quarantine (experimental)

The trusted-host Python API verifies independently pinned Ed25519 trust and policy documents, signed model manifests and signed decision records against the local checkpoint and exact forensic report bytes. It records explicit approval, quarantine, release and revocation transitions and checks current eligibility without loading models or moving files.

See [attestation and quarantine](docs/attestation.md) for schemas, provisioning, and API examples. For a synthetic end-to-end demonstration, run `pytest -q tests/test_attestation.py` in the development environment. Eligibility is a point-in-time policy result, not a model safety certificate or production launch authorization. Runtime Guardian is still mock-only.

## ARTEX-DEFENSE evidence exchange (opt-in)

Export a local report into an immutable new JSONL file suitable for the existing ARTEX-DEFENSE generic collector:

```sh
gerasene-artex-export scan-report.json --source report \
  --stream-id "$STABLE_EXPORT_STREAM_ID" --observed-at "$REPORT_OBSERVED_UNIX_SECONDS" \
  --format artex-jsonl --output model-events.jsonl
```

No automatic network delivery, administrator credential, or tool invocation. The separately operated ARTEX-DEFENSE durable forwarder handles collector authentication, batching, retries and deduplication. Current ARTEX generic events are passive SOC ledger observations, not automatic model-specific alerts, case links or containment. See [ARTEX integration](docs/artex-integration.md) for provisioning, ledger exports, and contract validation.

## CEMS graph exchange (opt-in)

Convert a PR #11 evidence JSON file into a deterministic, scoped graph packet and ingest into the local reference receiver:

```sh
gerasene-cems export evidence.json --scope-id "$GRAPH_SCOPE_ID" --output graph.json
gerasene-cems init /private/graph.sqlite
gerasene-cems ingest graph.json --scope-id "$GRAPH_SCOPE_ID" --ledger /private/graph.sqlite
```

The separate lineage command checks signed publisher manifests against an independently pinned trust store, and exports redacted lineage claims. The graph separates structural links, reported observations and publisher claims; it neither attributes attacks nor grants deployment authority. No live CEMS contract has been verified. See [CEMS graph exchange](docs/cems-integration.md).

## Independent benchmark framework (experimental)

Run the reproducible Tier 0 synthetic numerical fixture generator:

```sh
python benchmarks/generate_tier0.py /private/gd-benchmark
```

The generator creates sample directories, a separate evaluator manifest, a fixed protocol and their SHA-256 pins. Use the pins to run the evaluator:

```sh
gerasene-benchmark --manifest /private/gd-benchmark/manifest.json \
  --manifest-sha256 "$MANIFEST_PIN" --protocol /private/gd-benchmark/protocol.json \
  --protocol-sha256 "$PROTOCOL_PIN" --root /private/gd-benchmark/samples \
  --split test --output /private/gd-benchmark/test-report.json
```

For external data, independently preregister pins, labels, splits and a frozen threshold before test access. Reports include class-specific coverage, abstentions, confusion counts, covered-case AUROC and average precision, threshold operating point, descriptive intervals, grouped bootstrap and per-sample CPU resource measurements. Tier 0 is mathematical/engineering validation, not backdoor detection efficacy. See [benchmark protocol](docs/benchmarks.md).

## Local security dashboard and registry

Install the package on the trusted analyst host, then create a private registry directory:

```sh
mkdir -m 700 /private/gd-registry
gerasene-dashboard init --registry /private/gd-registry/registry.sqlite
gerasene-dashboard ingest --registry /private/gd-registry/registry.sqlite scan-report.json \
  --kind report --stream-id "$STABLE_EXPORT_STREAM_ID" --observed-at "$REPORT_OBSERVED_UNIX_SECONDS"
gerasene-dashboard serve --registry /private/gd-registry/registry.sqlite
```

Generate a strong unique access token with `python -c 'import secrets; print(secrets.token_hex(32))'`, enter it at the interactive hidden prompt and use username `analyst` and that token in the browser at `http://127.0.0.1:8765/`. Never expose this service remotely or proxy it. Browser views are authenticated and read-only; local CLI imports accept redacted SOC evidence, validated graph packets, benchmark reports and supported forensic reports. Historical evidence is not a current authorization or safety verdict. See [dashboard and registry](docs/dashboard.md).

## Exit codes

| Code | Assessment |
|---:|---|
| 0 | no_findings within configured scope only |
| 1 | review_required |
| 2 | quarantine_recommended (recommendation only) |
| 3 | incomplete |
| 4 | invocation/internal error or report publication failure |

Precedence: block > incomplete > review > no findings. Quarantine does not move or delete files. A JSON report can be emitted with `--format json` or `--output`. Reports escape untrusted strings, omit raw tensor values, and use strict JSON. Evidence and manifest identifiers are SHA-256 of sorted-key compact ASCII JSON. Reports omit timestamps so repeated identical scans are deterministic under unchanged inputs and budgets.

## Resource limits

Default 1 GiB working-memory target; 32 MiB blocks; 4 MiB metadata per file; 4096 filesystem entries; depth 16; 1 TiB total bytes read (hashing plus parsing/statistics); 3600 seconds; 10000 tensors; 16 MiB report. All configurable via CLI. This is cooperative accounting, not a hard RSS or time cap; JSON objects, reports, official parser mappings and interpreter overhead consume memory. Scalar accumulation is intentionally deterministic but may be slow. Use external OS resource isolation for hostile data.

## Development

```sh
ruff check .
mypy src
pytest -q --cov=gerasene_demoniac
python -m build
```

CI targets Linux CPU and synthetic fixtures on Python 3.11/3.12. No real attack artifacts. See [architecture](docs/architecture.md), [threat model](docs/threat-model.md), [research register](docs/research-register.md) and [master guide](BC_GERASENE_DEMONIAC_MASTER_BUILD_GUIDE.md).

License choice is pending owner approval; no license grant is implied. Security reporting guidance: [SECURITY.md](SECURITY.md).
