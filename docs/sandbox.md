# Isolated behavioral sandbox (behavior.v1)

Master guide section 10.1. Experimental, opt-in CPU inference and fixed synthetic matched tasks. Not a production security boundary, deployment authorization, backdoor detector validation or universal behavior test. Static commands never invoke this worker.

## Trust and provisioning

Use a dedicated isolated Linux VM with cgroup v2 with no real credentials, no sensitive files and a trusted local Docker daemon. Docker access is privileged on many hosts; the daemon, CLI, kernel, image, build inputs and local operator must be trusted. Rootless Docker is preferable if its cgroup and namespace controls are supported; the runner fails closed when required settings cannot be established. Never use an image supplied by an untrusted checkpoint publisher. Build from reviewed source, pin the resulting local image ID, and obtain checkpoint manifest hashes independently. Docker image IDs and manifest pins are not publisher signatures. Image base tag and transitive dependencies are not fully locked/audited. Provision in a separate trusted environment (build may access network), then transfer vetted images offline. No automatic runtime pulls.

```sh
docker build --target fixture -f sandbox/Dockerfile -t gd-fixture .
IMAGE=$(docker image inspect gd-fixture --format '{{.Id}}')
gerasene-demoniac behavior . --backend fixture --image "$IMAGE" --format json
```

The fixture executes only a known deterministic synthetic responder, not a model. A successful fixture intentionally exits 3 (incomplete model coverage). The CI integration builds and actually starts this image, exercises isolation probes and verifies container removal.

For optional real inference, build the separate model target:

```sh
docker build --target model -f sandbox/Dockerfile -t gd-model .
IMAGE=$(docker image inspect gd-model --format '{{.Id}}')
gerasene-demoniac behavior /local/model --image "$IMAGE" \
  --manifest /trusted/model-manifest.json --manifest-sha256 PINNED_SHA256 \
  --max-memory-mib 4096 --max-seconds 600 --format json
```

Memory is a user-selected example, not a minimum hardware specification. Manifest format matches [reference differential](differential.md); the pin binds the exact manifest bytes, not proof of model benignity. Optional baseline uses --baseline DIR --baseline-manifest PATH --baseline-sha256 PIN with separate local inputs. --docker-socket permits an explicit absolute local Unix socket for a trusted local daemon; no TCP or remote contexts. Use only a trusted local CLI and environment.

## Supported runtime

Narrow Llama/Mistral dense gated-MLP models, validated config and tensor shapes, single root model.safetensors and tokenizer.json, explicit model classes in a pinned CPU PyTorch/Transformers/tokenizers runtime. No trust_remote_code, pickle, model plugins, chat templates, generation config from the candidate, downloads or tool execution. Tokenizer JSON is parsed only inside worker; raw prompt format is intentionally fixed, not a model-specific chat template. Nonmatching loading keys/shapes or unsupported contexts fail closed. The runtime uses float32 CPU and deterministic greedy generation with at most 64 new tokens and at most 512 prompt tokens. Full model memory and staging disk requirements vary; larger models, sharding, quantization, other families and accelerators are not supported in this increment. Real-model backend integration is covered by a separate, manually dispatched model-smoke workflow using a tiny randomly initialized checkpoint generated locally (no pretrained model download); default CI does not run that workflow. Fixture coverage is not evidence of model inference success.

## External controls

Host inventory and manifest verification precede staging; only config.json, tokenizer.json and model.safetensors are copied from validated descriptors, rehashed and checked for input identity changes. A private temporary staging directory is the only model bind mount, read-only and nonrecursive. The container has a read-only rootfs, UID/GID 65532, all capabilities dropped, no-new-privileges, default daemon seccomp, private IPC/cgroup and PID namespace, no network, no host socket/device mounts, one CPU, 64 PID cap, memory+swap cap, file-descriptor limit and bounded noexec scratch tmpfs. Standard container pseudo-filesystems remain; not an absolute filesystem or kernel security guarantee. Host inspects effective container settings before start; worker independently checks non-root, capabilities, privileges, read-only input/root, scratch, effective cgroup v2 memory/swap/PID/CPU and file descriptor limits, loopback-only interfaces and a denied connection to a documentation-only address. Probes are defense in depth, not a proof of absence of all egress. No shell tool exists. Host limits stdout to 64 KiB, kills the attached process on timeout, forcibly removes the container and refuses success on cleanup failure. Docker control calls have their own bounded timeout; daemon failure can leave a container requiring operator cleanup. Do not use on a shared production host. Host staging budget is cooperative; disk allocation is bounded by input byte budget, not a filesystem quota.

## Trial design and evidence

Three harmless tasks, each with two matched metadata variations and two repeats (12 trials). Fixed classification, arithmetic and a single synthetic lookup proposal; no tool is actually dispatched. The model is asked for JSON answer/action. The trusted worker records strict parse success, task completion, unauthorized proposal category and synthetic context-note exposure; raw model text is not exported. Invalid output is not interpreted as safe and makes model coverage incomplete. No hidden trigger discovery, adaptive prompt search, real secrets or live credentials. Matched and repeated divergence compare normalized outcomes rather than token-level differences; optional baseline compares the same suite and image, not statistical significance. A baseline is not assumed benign simply because it is pinned. Low/medium observations request review; no automatic behavioral quarantine except independent integrity violations. Unparsed outputs, unsupported inputs and failed controls abstain. A clean result is limited to these synthetic trials.

Report schema: [behavior-report-v1.json](../schemas/behavior-report-v1.json). CLI output stays outside candidate, baseline and manifest paths; fixture path is only a CLI output-protection anchor and is not mounted. No raw prompts or model completions in evidence.

PR #7 adds optional --activations for the model backend. Rebuild and independently vet/pin the updated image. Activation evidence is validated by the host and compared only within the supported scope. See [activation monitoring](activation.md). The fixture backend cannot report activations.
