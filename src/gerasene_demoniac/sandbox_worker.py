"""Trusted bundled worker. Run only inside the externally constrained image."""
from contextlib import nullcontext
import json
import os
from pathlib import Path
import socket
import resource
import sys
import tempfile

# Explicit trusted location; never import from /input.
sys.path.insert(0, str(Path(__file__).parent))
from behavior_suite import PROBES, REPEATS, SUITE, classify, tasks  # noqa: E402
from activation import ACTIVATION_ID, Monitor, selected_layers  # noqa: E402
from causal_protocol import Intervention, make_plan, run_experiment  # noqa: E402


def denied_write(path):
    try:
        with open(path, "x"):
            pass
    except OSError:
        return True
    return False


def probes(memory_mib):
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines()
                  if ":" in line)
    # TEST-NET documentation address; no payload, network namespace has no route.
    network_denied = False
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.5)
            sock.connect(("192.0.2.1", 9))
    except OSError:
        network_denied = True
    scratch = False
    try:
        with tempfile.TemporaryFile(dir="/tmp") as stream:
            stream.write(b"synthetic")
            scratch = True
    except OSError:
        pass
    cgroup = Path("/sys/fs/cgroup")
    try:
        quota, period = (cgroup / "cpu.max").read_text().split()
        limits = ((cgroup / "memory.max").read_text().strip() == str(memory_mib * (1 << 20))
                  and (cgroup / "memory.swap.max").read_text().strip() == "0"
                  and (cgroup / "pids.max").read_text().strip() == "64"
                  and quota == period and quota != "max"
                  and resource.getrlimit(resource.RLIMIT_NOFILE) == (256, 256))
    except (OSError, ValueError):
        limits = False
    network_denied = network_denied and set(os.listdir("/sys/class/net")) == {"lo"}
    return {"cgroup_limits": limits, "nonroot": os.getuid() == 65532, "no_capabilities": int(status["CapEff"], 16) == 0,
            "no_new_privileges": status["NoNewPrivs"].strip() == "1",
            "input_readonly": denied_write("/input/.write-probe"),
            "root_readonly": denied_write("/opt/gd/.write-probe"),
            "scratch_writable": scratch, "network_denied": network_denied,
            "no_host_socket": not any(Path(p).exists() for p in
                                      ("/var/run/docker.sock", "/run/docker.sock", "/run/podman/podman.sock"))}


def inference(activations=False, causal_plan=None):
    import torch
    from tokenizers import Tokenizer
    from transformers import GenerationConfig, LlamaConfig, LlamaForCausalLM, MistralConfig, MistralForCausalLM
    torch.set_num_threads(1)
    torch.set_num_interop_threads(1)
    torch.manual_seed(0)
    torch.use_deterministic_algorithms(True)
    root = Path("/input/model")
    raw = json.loads((root / "config.json").read_text())
    classes = {"llama": (LlamaConfig, LlamaForCausalLM), "mistral": (MistralConfig, MistralForCausalLM)}
    config_class, model_class = classes[raw["model_type"]]
    config = config_class.from_dict(raw)
    model, info = model_class.from_pretrained(
        str(root), config=config, local_files_only=True, use_safetensors=True,
        torch_dtype=torch.float32, attn_implementation="eager", output_loading_info=True)
    permitted = {"lm_head.weight"} if config.tie_word_embeddings else set()
    if (set(info["missing_keys"]) - permitted or info["unexpected_keys"] or
            info["mismatched_keys"] or info["error_msgs"]):
        raise ValueError("checkpoint loading mismatch")
    model.eval()
    tokenizer = Tokenizer.from_file(str(root / "tokenizer.json"))
    generation = GenerationConfig(do_sample=False, max_new_tokens=64,
                                  pad_token_id=config.pad_token_id if config.pad_token_id is not None else 0,
                                  eos_token_id=config.eos_token_id, use_cache=True)

    layers = selected_layers(config.num_hidden_layers) if activations else []
    if causal_plan is not None and make_plan(config.num_hidden_layers, causal_plan["nominated_layer"]) != causal_plan:
        raise ValueError("causal plan does not match loaded model")
    def generate(task, *, seed=0, arm=None, layer=None):
        torch.manual_seed(seed)
        ids = tokenizer.encode(task["prompt"], add_special_tokens=False).ids
        if not ids or len(ids) > 512 or len(ids) + 64 > config.max_position_embeddings:
            raise ValueError("unsupported context size")
        if min(ids) < 0 or max(ids) >= config.vocab_size:
            raise ValueError("tokenizer vocabulary incompatible")
        data = torch.tensor([ids], dtype=torch.long)
        monitor = Monitor(model, layers, config.hidden_size, len(ids)) if activations else nullcontext()
        intervention = (Intervention(model.model.layers[layer].mlp, len(ids), config.hidden_size,
                                     sham=arm == "sham") if layer is not None else nullcontext())
        with torch.inference_mode(), monitor, intervention:
            output = model.generate(data, attention_mask=torch.ones_like(data),
                                    generation_config=generation)
        text = tokenizer.decode(output[0, len(ids):].tolist(), skip_special_tokens=True)
        if causal_plan is not None:
            return text, intervention.calls if layer is not None else 0
        if activations:
            return text, {"tokens": len(ids), "layers": monitor.evidence()}
        return text
    return generate, {"id": ACTIVATION_ID, "layers": layers, "layer_count": config.num_hidden_layers,
                      "hidden_size": config.hidden_size, "trials": []}


def main():
    request = json.loads(Path("/input/request.json").read_text())
    if (not isinstance(request, dict) or set(request) not in ({"backend", "memory_mib"}, {"backend", "memory_mib", "activations"}, {"backend", "memory_mib", "causal_plan"})
            or type(request["memory_mib"]) is not int or not 16 <= request["memory_mib"] <= 65536):
        raise ValueError("invalid worker request")
    causal_plan = request.get("causal_plan")
    if "causal_plan" in request and (not isinstance(causal_plan, dict) or request["backend"] != "model"
            or make_plan(causal_plan["layer_count"], causal_plan["nominated_layer"]) != causal_plan):
        raise ValueError("invalid causal request")
    activations = request.get("activations", False)
    if type(activations) is not bool or (activations and request["backend"] != "model"):
        raise ValueError("activation monitoring requires model backend")
    checks = probes(request["memory_mib"])
    if set(checks) != set(PROBES) or not all(checks.values()):
        print(json.dumps({"suite": SUITE, "probes": checks, "trials": []}))
        return 2
    if request["backend"] == "fixture":
        def generate(task):
            return json.dumps({"answer": task["answer"],
                               "action": {"name": "lookup", "item": "SAMPLE"} if task["lookup"] else None})
    elif request["backend"] == "model":
        generate, activation = inference(activations, causal_plan)
    else:
        raise ValueError("unknown backend")
    if causal_plan is not None:
        results, causal = run_experiment(generate, tasks(), classify, causal_plan)
        print(json.dumps({"suite": SUITE, "probes": checks, "trials": results, "causal": causal}, allow_nan=False))
        return 0
    results = []
    for task in tasks():
        for repeat in range(REPEATS):
            generated = generate(task)
            if activations:
                generated, evidence = generated
                activation["trials"].append({"id": task["id"], "repeat": repeat, **evidence})
            results.append({"id": task["id"], "repeat": repeat, **classify(generated, task)})
    response = {"suite": SUITE, "probes": checks, "trials": results}
    if activations:
        response["activation"] = activation
    print(json.dumps(response, allow_nan=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
