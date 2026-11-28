"""Conservative metadata-only adapter for dense Llama/Mistral layouts."""
from dataclasses import dataclass
import re

from .artifacts import FLOAT_FORMATS, UnsupportedArtifact


@dataclass(frozen=True)
class DenseLayout:
    gate: str
    up: str
    down: str
    head: str
    gain: str
    hidden: int
    intermediate: int
    vocab: int
    layer: int
    model_type: str
    tied_head: bool


def dense_layout(config, specs):
    if not isinstance(config, dict):
        raise UnsupportedArtifact("config must be an object")
    model_type = config.get("model_type")
    if model_type not in ("llama", "mistral") or config.get("hidden_act") != "silu":
        raise UnsupportedArtifact("only dense Llama/Mistral SiLU layouts supported")
    expected_class = {"llama": "LlamaForCausalLM", "mistral": "MistralForCausalLM"}[model_type]
    if config.get("architectures") not in (None, [expected_class]):
        raise UnsupportedArtifact("unsupported declared architecture")
    if any(key in config for key in ("auto_map", "quantization_config", "compression_config",
                                     "num_local_experts", "num_experts", "num_experts_per_tok")):
        raise UnsupportedArtifact("custom, expert or quantized architecture not supported")
    if config.get("mlp_bias", False) is not False:
        raise UnsupportedArtifact("biased MLP unsupported")
    if any(any(part in key for part in (".experts.", ".shared_expert", ".gate_up_proj.",
                                        ".router.", ".qweight", ".weight_scale", ".mlp.gate."))
           for key in specs):
        raise UnsupportedArtifact("expert, fused or quantized tensor layout unsupported")
    dimensions = [config.get(key) for key in
                  ("hidden_size", "intermediate_size", "vocab_size", "num_hidden_layers")]
    if any(type(n) is not int or n <= 0 or n > (1 << 31) - 1 for n in dimensions):
        raise UnsupportedArtifact("invalid architecture dimensions")
    h, n, v, layers = dimensions
    observed = set()
    for key in specs:
        match = re.match(r"^model\.layers\.([0-9]+)\.", key)
        if match:
            observed.add(int(match.group(1)))
    if len(observed) != layers or min(observed, default=-1) != 0 or max(observed, default=-1) != layers - 1:
        raise UnsupportedArtifact("layer inventory disagrees with config")
    prefix = f"model.layers.{layers - 1}.mlp."
    gate, up, down = (prefix + p + ".weight" for p in ("gate_proj", "up_proj", "down_proj"))
    gain = "model.norm.weight"
    head = "lm_head.weight"
    tied = config.get("tie_word_embeddings")
    if type(tied) is not bool:
        raise UnsupportedArtifact("explicit tie_word_embeddings required")
    if tied:
        if head in specs:
            raise UnsupportedArtifact("both tied and explicit head present; equality not verified")
        head = "model.embed_tokens.weight"
    required = {gate: [n, h], up: [n, h], down: [h, n], head: [v, h], gain: [h]}
    for key, shape in required.items():
        if key not in specs or specs[key]["shape"] != shape:
            raise UnsupportedArtifact("missing or incompatible required tensor")
        if specs[key]["dtype"] not in FLOAT_FORMATS:
            raise UnsupportedArtifact("unsupported required tensor dtype")
    if any(prefix + p + ".bias" in specs for p in ("gate_proj", "up_proj", "down_proj")):
        raise UnsupportedArtifact("unexpected MLP bias")
    return DenseLayout(gate, up, down, head, gain, h, n, v, layers - 1, model_type, tied)
