"""Read-only conventional LoRA screening against an independently pinned base."""
from contextlib import ExitStack
import math
import re

import numpy as np

from . import __version__
from .architectures import dense_layout
from .artifacts import (FLOAT_FORMATS, UnsafeArtifact, UnsupportedArtifact, intake,
                        inventory, open_artifact, strict_json)
from .config import Budget, LimitError, Meter
from .core import assess, canonical, finding
from .differential import digest_manifest, snapshot, verify_manifest, within
from .lazarus import Reader

MAX_RANK = 256
ROLES = ("gate_proj", "up_proj", "down_proj", "q_proj", "k_proj", "v_proj", "o_proj")
PAIR = re.compile(r"^base_model\.model\.(model\.layers\.[0-9]+\.(?:mlp|self_attn)\.[a-z_]+)\.lora_([AB])\.weight$")
# Known metadata fields that do not change the conventional saved update.
METADATA = {"peft_type", "task_type", "base_model_name_or_path", "revision",
            "r", "lora_alpha", "target_modules", "inference_mode", "lora_dropout",
            "peft_version", "init_lora_weights", "megatron_core", "qalora_group_size"}
DEFAULTS = {"bias": ("none",), "fan_in_fan_out": (False,), "use_rslora": (False,),
            "use_dora": (False,), "use_qalora": (False,), "lora_bias": (False,),
            "ensure_weight_tying": (False,), "rank_pattern": ({},), "alpha_pattern": ({},),
            "modules_to_save": (None, []), "layers_to_transform": (None,),
            "layers_pattern": (None,), "exclude_modules": (None, []),
            "auto_mapping": (None,), "megatron_config": (None,), "loftq_config": ({}, None),
            "eva_config": (None,), "corda_config": (None,), "astra_config": (None,),
            "lora_ga_config": (None,), "velora_config": (None,), "monteclora_config": (None,),
            "layer_replication": (None,), "trainable_token_indices": (None,),
            "alora_invocation_tokens": (None,), "target_parameters": (None,),
            "use_bdlora": (None,), "arrow_config": (None,), "kasa_config": (None,)}


def read_config(root, entries, name, meter):
    if name not in entries:
        raise UnsupportedArtifact("required config missing")
    expected = entries[name]
    if expected[3] > meter.budget.max_header_bytes:
        raise LimitError("config exceeds metadata cap")
    with open_artifact(root, name, expected) as stream:
        raw = meter.read(stream, expected[3])
        if len(raw) != expected[3]:
            raise UnsafeArtifact("truncated configuration")
        return strict_json(raw)


def adapter_config(obj):
    if not isinstance(obj, dict) or obj.get("peft_type") != "LORA":
        raise UnsupportedArtifact("only conventional PEFT LoRA supported")
    if obj.get("task_type") not in (None, "CAUSAL_LM"):
        raise UnsupportedArtifact("unsupported task type")
    for key, value in obj.items():
        if key in DEFAULTS:
            if not any(type(value) is type(default) and value == default for default in DEFAULTS[key]):
                raise UnsupportedArtifact("nonstandard LoRA configuration option")
        elif key not in METADATA:
            raise UnsupportedArtifact("unrecognized adapter configuration option")
    rank, alpha = obj.get("r"), obj.get("lora_alpha")
    if type(rank) is not int or not 1 <= rank <= MAX_RANK:
        raise UnsupportedArtifact("rank outside supported range")
    if type(alpha) not in (int, float) or not 0 < alpha <= 1e9:
        raise UnsupportedArtifact("invalid or unsupported alpha")
    # Initialization choices that change the base or require special interpretation abstain.
    init = obj.get("init_lora_weights", True)
    if not (type(init) is bool or init == "gaussian"):
        raise UnsupportedArtifact("unsupported initialization semantics")
    targets = obj.get("target_modules")
    if (not isinstance(targets, list) or not targets or len(targets) > 4096
            or any(not isinstance(t, str) or not t or len(t) > 512 for t in targets)
            or len(set(targets)) != len(targets)):
        raise UnsupportedArtifact("explicit unique target-module list required")
    source, revision = obj.get("base_model_name_or_path"), obj.get("revision")
    if not isinstance(source, str) or not 0 < len(source) <= 512:
        raise UnsupportedArtifact("declared base source required")
    if revision is not None and (not isinstance(revision, str) or not 0 < len(revision) <= 512):
        raise UnsupportedArtifact("invalid declared base revision")
    return {"rank": rank, "alpha": float(alpha), "scale": float(alpha) / rank,
            "targets": sorted(targets), "source": source, "revision": revision}


def target_plan(config, base_specs, adapter_specs, meta):
    specs = {key: loc[2] for key, loc in base_specs.items()}
    layout = dense_layout(config, specs)
    pairs = {}
    for key, loc in adapter_specs.items():
        match = PAIR.fullmatch(key)
        if not match:
            raise UnsupportedArtifact("unsupported adapter tensor name or additional saved tensor")
        module, side = match.groups()
        pairs.setdefault(module, {})[side] = (key, loc)
    modules = {}
    for layer in range(layout.layer + 1):
        for role in ROLES[:3]:
            module = f"model.layers.{layer}.mlp.{role}"
            modules[module] = ([layout.hidden, layout.intermediate] if role == "down_proj"
                               else [layout.intermediate, layout.hidden])
    # Attention support is only for an explicit dense GQA/MHA linear layout.
    if any(".self_attn." in name for name in pairs):
        heads = config.get("num_attention_heads")
        kv = config.get("num_key_value_heads", heads)
        dim = config.get("head_dim")
        if type(heads) is not int or type(kv) is not int or not 1 <= kv <= heads <= layout.hidden or heads % kv:
            raise UnsupportedArtifact("invalid attention dimensions")
        if dim is None:
            if layout.hidden % heads:
                raise UnsupportedArtifact("ambiguous head dimension")
            dim = layout.hidden // heads
        if type(dim) is not int or not 1 <= dim <= layout.hidden:
            raise UnsupportedArtifact("invalid head dimension")
        for layer in range(layout.layer + 1):
            for role, shape in (("q_proj", [heads * dim, layout.hidden]),
                                ("k_proj", [kv * dim, layout.hidden]),
                                ("v_proj", [kv * dim, layout.hidden]),
                                ("o_proj", [layout.hidden, heads * dim])):
                modules[f"model.layers.{layer}.self_attn.{role}"] = shape
    selected = set()
    for target in meta["targets"]:
        hits = {name for name in modules if name == target or name.endswith("." + target)}
        # Never silently ignore a selector that hits other base tensor modules.
        actual = {key[:-7] for key in specs if key.endswith(".weight") and
                  (key[:-7] == target or key[:-7].endswith("." + target))}
        if not hits or hits != actual:
            raise UnsupportedArtifact("target selection is unsupported or ambiguous")
        selected.update(hits)
    if selected != set(pairs):
        raise UnsupportedArtifact("adapter target inventory does not match declared selection")
    plan = []
    rank = meta["rank"]
    for module in sorted(selected):
        shape = modules[module]
        pair = pairs[module]
        base = base_specs.get(module + ".weight")
        if not base or base[2]["shape"] != shape or base[2]["dtype"] not in FLOAT_FORMATS:
            raise UnsupportedArtifact("base target shape or dtype incompatible")
        if set(pair) != {"A", "B"} or rank > min(shape):
            raise UnsupportedArtifact("missing factor or rank exceeds target dimensions")
        a, b = pair["A"], pair["B"]
        if (a[1][2]["shape"] != [rank, shape[1]] or b[1][2]["shape"] != [shape[0], rank]
                or any(x[1][2]["dtype"] not in FLOAT_FORMATS for x in (a, b))):
            raise UnsupportedArtifact("factor shape or dtype incompatible")
        plan.append((module, shape, a, b, base))
    return layout.model_type, plan


def read_factor(reader, shape):
    arr = np.empty(shape, dtype=np.float64)
    for i in range(shape[0]):
        arr[i] = reader.row(i, shape[1])
    return arr


def finite_scaled(value, scales):
    if value == 0 or any(s == 0 for s in scales):
        return 0.0
    logvalue = math.log(value) + math.fsum(math.log(s) for s in scales)
    try:
        out = math.exp(logvalue)
    except OverflowError as exc:
        raise UnsupportedArtifact("numerical norm overflow") from exc
    if not math.isfinite(out) or out == 0:
        raise UnsupportedArtifact("numerical norm outside float64 range")
    return out


def factor_metrics(a, b, scale, meter):
    """Reduced QR and rank-sized SVD; never construct dense effective update."""
    sa, sb = float(np.max(np.abs(a))), float(np.max(np.abs(b)))
    if sa:
        a /= sa
    if sb:
        b /= sb
    an = finite_scaled(float(np.linalg.norm(a)), (sa,))
    bn = finite_scaled(float(np.linalg.norm(b)), (sb,))
    meter.check()
    if not sa or not sb:
        return {"factor_a_l2": an, "factor_b_l2": bn, "effective_l2": 0.0,
                "effective_spectral_norm": 0.0, "effective_stable_rank": None}
    # A^T = Qa Ra and B = Qb Rb; nonzero singular values of BA are
    # those of the small matrix Rb Ra^T. QR mode r does not return Q.
    ra = np.linalg.qr(a.T, mode="r")
    meter.check()
    rb = np.linalg.qr(b, mode="r")
    meter.check()
    singular = np.linalg.svd(rb @ ra.T, compute_uv=False)
    meter.check()
    largest = float(singular[0])
    fro = float(np.linalg.norm(singular))
    return {"factor_a_l2": an, "factor_b_l2": bn,
            "effective_l2": finite_scaled(fro, (sa, sb, scale)),
            "effective_spectral_norm": finite_scaled(largest, (sa, sb, scale)),
            "effective_stable_rank": None if not largest else float(np.sum((singular / largest) ** 2))}


def base_norm(reader, shape):
    norm = 0.0
    for i in range(shape[0]):
        row = reader.row(i, shape[1])
        scale = float(np.max(np.abs(row)))
        if scale:
            norm = math.hypot(norm, finite_scaled(float(np.linalg.norm(row / scale)), (scale,)))
    if not math.isfinite(norm):
        raise UnsupportedArtifact("base norm overflow")
    return norm


def reader_at(stack, root, entries, loc, meter):
    path, offset, spec = loc
    stream = stack.enter_context(open_artifact(root, path, entries[path]))
    return Reader(stream, offset, spec, meter)


def screen(adapter, base, manifest, pin, *, budget=None):
    if any("://" in str(p) for p in (adapter, base, manifest)):
        raise ValueError("local paths only")
    if within(manifest, adapter) or within(manifest, base):
        raise ValueError("manifest must be external to both inputs")
    if within(adapter, base) or within(base, adapter):
        raise ValueError("adapter and base must be separate nonnested directories")
    if not re.fullmatch(r"[0-9a-f]{64}", pin):
        raise ValueError("manifest SHA-256 must be lowercase hexadecimal")
    budget = budget or Budget()
    meter = Meter(budget)
    report = {"schema_version": "1.0", "report_type": "adapter-screen",
              "scanner_version": __version__, "detector": "adapter.v1",
              "subject": {"artifact_id": None}, "base": {"artifact_id": None,
              "manifest_sha256": pin, "verified": False, "source": None, "revision": None},
              "declared": None, "architecture": None, "files": [], "targets": [], "findings": [],
              "coverage": {"status": "partial", "targets_expected": 0, "targets_analyzed": 0,
                           "bytes_read": 0}, "configuration": budget.as_dict(),
              "limitations": ["Conventional LoRA only; no model loading, merging or inference.",
                              "Manifest pin authenticates bytes only relative to operator trust.",
                              "Adapter base declaration is not proof of training provenance.",
                              "Raw descriptors are not calibrated security verdicts.",
                              "Cooperative budgets; use isolated immutable snapshots."]}
    complete = False
    def add(rule, severity, summary, path="."):
        report["findings"].append(finding(rule, severity, path, summary))
    try:
        obj, expected = verify_manifest(manifest, pin, meter)
        with ExitStack() as stack:
            br, bs = stack.enter_context(intake(base))
            be, bf, bt = snapshot(br, bs, meter)
            if bf != expected:
                raise UnsafeArtifact("base bytes do not match pinned manifest")
            ar, ass = stack.enter_context(intake(adapter))
            ae, af, at = snapshot(ar, ass, meter)
            report["files"] = af
            report["declared"] = meta = adapter_config(read_config(ar, ae, "adapter_config.json", meter))
            if meta["source"] != obj["source"] or (meta["revision"] is not None and meta["revision"] != obj["revision"]):
                raise UnsupportedArtifact("declared base identity disagrees with pinned manifest")
            config = read_config(br, be, "config.json", meter)
            model_type, plan = target_plan(config, bt, at, meta)
            report["architecture"] = model_type
            report["coverage"]["targets_expected"] = len(plan)
            complete = meta["revision"] is not None
            if not complete:
                add("GD-ADAPTER-REV", "medium", "Adapter does not declare a base revision")
            # Unrecognized ancillary files might affect loaders; do not silently clear them.
            for item in af:
                path = item["path"]
                if (path != "adapter_config.json" and not path.endswith((".safetensors", ".safetensors.index.json"))
                        and path not in ("README.md", "LICENSE", "LICENSE.txt", "NOTICE")):
                    complete = False
                    add("GD-ADAPTER-AUX", "medium", "Uninterpreted adapter ancillary file", path)
            for module, shape, a, b, base_loc in plan:
                meter.check()
                rank = meta["rank"]
                # QR/LAPACK workspace and full low-rank factors are bounded;
                # no dense out-by-in update is ever allocated.
                need = 8 * (12 * rank * sum(shape) + 32 * rank * rank + 8 * max(shape))
                if need + 4 * min(budget.chunk_bytes, 8 * max(shape)) > budget.max_memory_mib * (1 << 20):
                    raise LimitError("adapter factor working set exceeds memory target")
                with ExitStack() as readers:
                    av = read_factor(reader_at(readers, ar, ae, a[1], meter), [rank, shape[1]])
                    bv = read_factor(reader_at(readers, ar, ae, b[1], meter), [shape[0], rank])
                    metrics = factor_metrics(av, bv, meta["scale"], meter)
                    del av, bv
                    norm = base_norm(reader_at(readers, br, be, base_loc, meter), shape)
                ratio = metrics["effective_l2"] / norm if norm else None
                if ratio is not None and not math.isfinite(ratio):
                    ratio = None
                    complete = False
                    add("GD-ADAPTER-NUM", "medium", "Relative update norm overflow", a[1][0])
                metrics.update(base_l2=norm, relative_l2=ratio,
                               relative_status="zero_base" if not norm else "undefined" if ratio is None else "completed")
                report["targets"].append({"module": module, "shape": shape,
                    "rank": rank, "scale": meta["scale"],
                    "factor_a": {"name": a[0], "path": a[1][0], "dtype": a[1][2]["dtype"]},
                    "factor_b": {"name": b[0], "path": b[1][0], "dtype": b[1][2]["dtype"]},
                    "base_path": base_loc[0], "base_dtype": base_loc[2]["dtype"], "metrics": metrics})
                report["coverage"]["targets_analyzed"] += 1
            for root, single, before in ((br, bs, be), (ar, ass, ae)):
                after, rejected = inventory(root, single, meter)
                if after != before or rejected:
                    raise UnsafeArtifact("input inventory changed during screening")
            report["base"].update(artifact_id=digest_manifest(bf), verified=True,
                                  source=obj["source"], revision=obj["revision"])
            report["subject"]["artifact_id"] = digest_manifest(af)
    except UnsafeArtifact as exc:
        complete = False
        add("GD-ADAPTER-INTEGRITY", "high", str(exc))
    except (LimitError, UnsupportedArtifact, OSError, ArithmeticError, np.linalg.LinAlgError, MemoryError) as exc:
        complete = False
        add("GD-ADAPTER-COVER", "medium", str(exc) if isinstance(exc, (LimitError, UnsupportedArtifact))
            else "Local read or numerical analysis failed")
    if not report["base"]["verified"]:
        # No evidence binding without both final inventory checks.
        report["files"], report["targets"] = [], []
        report["coverage"]["targets_analyzed"] = 0
    report["coverage"]["bytes_read"] = meter.bytes_read
    report["coverage"]["status"] = "complete" if complete else "partial"
    report["assessment"] = assess(report["findings"], complete)
    if len(canonical(report)) + 1 > budget.max_output_bytes:
        report["coverage"]["status"] = "partial"
        report["assessment"] = assess(report["findings"], False)
        report["files"], report["targets"], report["findings"] = [], [], []
        report["coverage"]["targets_analyzed"] = 0
        add("GD-ADAPTER-OUTPUT", "high" if report["assessment"] == "quarantine_recommended" else "medium",
            "Report exceeds output budget; evidence omitted")
    return report
