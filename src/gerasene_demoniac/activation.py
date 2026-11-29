"""Bounded, model-specific activation observations; no learned classifier."""
import math
from statistics import median

ACTIVATION_ID = "activation.v1"
METRICS = ("mean_abs", "rms", "zero_fraction")
MAX_HIDDEN = 65536
MAX_TOKENS = 512
CHUNK = 4096


def selected_layers(count):
    if type(count) is not int or not 1 <= count <= 4096:
        raise ValueError("unsupported layer count")
    return sorted({0, count // 2, count - 1})


def summarize_tensor(output, tokens, hidden):
    """Aggregate a contiguous CPU float32 tensor, never retain it or return coordinates."""
    import torch
    if (not isinstance(output, torch.Tensor) or output.device.type != "cpu"
            or output.dtype != torch.float32 or not output.is_contiguous()
            or tuple(output.shape) != (1, tokens, hidden)
            or not 1 <= tokens <= MAX_TOKENS or not 1 <= hidden <= MAX_HIDDEN):
        raise ValueError("unsupported activation layout")
    flat = output.detach().view(-1)
    total, squares, zeros = 0.0, 0.0, 0
    for start in range(0, flat.numel(), CHUNK):
        a = flat[start:start + CHUNK].to(dtype=torch.float64)
        if not bool(torch.isfinite(a).all()):
            raise ValueError("nonfinite activation")
        total += float(a.abs().sum().item())
        squares += float((a * a).sum().item())
        zeros += int((a == 0).sum().item())
    count = flat.numel()
    return {"mean_abs": total / count, "rms": math.sqrt(squares / count),
            "zero_fraction": zeros / count}


class Monitor:
    """Scoped prefill-only forward hooks; never replace model outputs."""
    def __init__(self, model, layers, hidden, tokens):
        self.model, self.layers, self.hidden, self.tokens = model, layers, hidden, tokens
        self.rows = {}
        self.handles = []

    def __enter__(self):
        try:
            for layer in self.layers:
                module = self.model.model.layers[layer].mlp
                self.handles.append(module.register_forward_hook(self._hook(layer)))
            return self
        except Exception:
            self.__exit__(None, None, None)
            raise

    def _hook(self, layer):
        def observe(_module, _inputs, output):
            # Only first invocation during this trial (prompt prefill).
            if layer in self.rows:
                return
            try:
                metrics = summarize_tensor(output, self.tokens, self.hidden)
                self.rows[layer] = {"layer": layer, "status": "completed", "metrics": metrics}
            except (ValueError, RuntimeError, ArithmeticError):
                self.rows[layer] = {"layer": layer, "status": "unavailable", "metrics": None}
        return observe

    def __exit__(self, *_args):
        for handle in self.handles:
            handle.remove()
        self.handles.clear()

    def evidence(self):
        return [self.rows.get(layer, {"layer": layer, "status": "unavailable", "metrics": None})
                for layer in self.layers]


def validate_activation(obj, trial_keys):
    """Strict aggregate-only wire contract; host verifies layout again against staging."""
    if (not isinstance(obj, dict) or set(obj) != {"id", "layers", "hidden_size", "layer_count", "trials"}
            or obj["id"] != ACTIVATION_ID or type(obj["hidden_size"]) is not int
            or not 1 <= obj["hidden_size"] <= MAX_HIDDEN
            or obj["layers"] != selected_layers(obj["layer_count"])
            or any(type(x) is not int for x in obj["layers"])):
        raise ValueError("invalid activation layout")
    rows = obj["trials"]
    if not isinstance(rows, list) or len(rows) != len(trial_keys):
        raise ValueError("incomplete activation trial inventory")
    seen = set()
    for row in rows:
        if (not isinstance(row, dict) or set(row) != {"id", "repeat", "tokens", "layers"}
                or not isinstance(row["id"], str) or type(row["repeat"]) is not int
                or type(row["tokens"]) is not int or not 1 <= row["tokens"] <= MAX_TOKENS
                or not isinstance(row["layers"], list) or len(row["layers"]) != len(obj["layers"])):
            raise ValueError("invalid activation trial")
        key = (row["id"], row["repeat"])
        if key not in trial_keys or key in seen:
            raise ValueError("duplicate or unexpected activation trial")
        seen.add(key)
        for layer, item in zip(obj["layers"], row["layers"], strict=True):
            if (not isinstance(item, dict) or set(item) != {"layer", "status", "metrics"}
                    or type(item["layer"]) is not int or item["layer"] != layer):
                raise ValueError("invalid activation observation")
            if item["status"] == "unavailable" and item["metrics"] is None:
                continue
            m = item["metrics"]
            if (item["status"] != "completed" or not isinstance(m, dict) or set(m) != set(METRICS)
                    or any(type(v) not in (float, int) or not 0 <= v <= 3.5e38 for v in m.values())
                    or m["zero_fraction"] > 1 or m["mean_abs"] > m["rms"] * (1 + 1e-12)):
                raise ValueError("invalid activation metrics")
    rows.sort(key=lambda row: (row["id"], row["repeat"]))
    return obj


def comparisons(left, right=None):
    """Median absolute scalar differences, without a risk threshold or probability."""
    rows = left["trials"]
    by_id = {(r["id"], r["repeat"]): r for r in rows}
    matched = [(r, by_id[(r["id"].replace(":normal", ":variation"), r["repeat"])])
               for r in rows if r["id"].endswith(":normal")]
    repeated = [(r, by_id[(r["id"], 1)]) for r in rows if r["repeat"] == 0]
    if right is not None:
        other = {(r["id"], r["repeat"]): r for r in right["trials"]}
        baseline = [(r, other[(r["id"], r["repeat"])]) for r in rows]
    else:
        baseline = []

    def group(pairs, require_equal_tokens=False):
        result = []
        for index, layer in enumerate(left["layers"]):
            values = {m: [] for m in METRICS}
            for a, b in pairs:
                x, y = a["layers"][index], b["layers"][index]
                if x["status"] != "completed" or y["status"] != "completed":
                    continue
                if require_equal_tokens and a["tokens"] != b["tokens"]:
                    continue
                for m in METRICS:
                    values[m].append(abs(x["metrics"][m] - y["metrics"][m]))
            count = len(values[METRICS[0]])
            result.append({"layer": layer, "pairs_expected": len(pairs), "pairs_valid": count,
                           "median_abs_delta": {m: median(v) if v else None for m, v in values.items()}})
        return result

    valid = sum(item["status"] == "completed" for r in rows for item in r["layers"])
    expected = len(rows) * len(left["layers"])
    return {"status": "completed" if valid == expected else "partial",
            "observations_expected": expected, "observations_valid": valid,
            "matched": group(matched), "repeated": group(repeated, True),
            "baseline": group(baseline, True) if right is not None else None}
