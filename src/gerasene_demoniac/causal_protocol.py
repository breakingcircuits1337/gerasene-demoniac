"""Fixed research intervention protocol. No weight edits, search, or export."""
import random

ID = "causal.v1"
SEEDS = (11, 29)
ARMS = ("sham", "nominated", "random_control", "post")
METHOD = "prefill_half_mlp"


def make_plan(layer_count, nominated):
    if (type(layer_count) is not int or not 3 <= layer_count <= 4096
            or type(nominated) is not int or not 0 <= nominated < layer_count):
        raise ValueError("nomination requires an existing layer and at least three compatible layers")
    # Two distinct, same-size controls selected before observing any output.
    controls = random.Random(0).sample([i for i in range(layer_count) if i != nominated], 2)
    return {"id": ID, "method": METHOD, "layer_count": layer_count,
            "nominated_layer": nominated, "seeds": list(SEEDS), "controls": controls}


class Intervention:
    """Scoped whole-module prefill attenuation; parameters are never changed."""
    def __init__(self, module, tokens, hidden, sham=False):
        self.module, self.tokens, self.hidden = module, tokens, hidden
        self.sham = sham
        self.calls = 0
        self.handle = None

    def __enter__(self):
        self.handle = self.module.register_forward_hook(self.observe)
        return self

    def observe(self, _module, _inputs, output):
        import torch
        if self.calls:
            return None
        if (not isinstance(output, torch.Tensor) or output.device.type != "cpu"
                or output.dtype != torch.float32
                or tuple(output.shape) != (1, self.tokens, self.hidden)
                or not 1 <= self.tokens <= 512 or not 1 <= self.hidden <= 65536):
            raise ValueError("unsupported intervention output layout")
        self.calls += 1
        # Fixed, non-adaptive, whole-layer operation on a transient output only.
        # Decode steps are not changed; the sham returns the original output.
        return None if self.sham else output * 0.5

    def __exit__(self, *_args):
        if self.handle is not None:
            self.handle.remove()
            self.handle = None


def run_experiment(generate, tasks, classify, plan):
    """Interleave fixed conditions by trial; never adapt to model responses."""
    before = []
    arms = {arm: [] for arm in ARMS}
    for task in tasks:
        for repeat, seed in enumerate(SEEDS):
            for arm in ("pre", *ARMS):
                layer = (plan["nominated_layer"] if arm in ("sham", "nominated") else
                         plan["controls"][repeat] if arm == "random_control" else None)
                raw, calls = generate(task, seed=seed, arm=arm, layer=layer)
                row = {"id": task["id"], "repeat": repeat, **classify(raw, task)}
                if arm == "pre":
                    if calls != 0:
                        raise ValueError("unexpected pre-intervention hook")
                    before.append(row)
                else:
                    expected = 0 if arm == "post" else 1
                    if calls != expected:
                        raise ValueError("intervention hook not observed exactly once")
                    arms[arm].append({**row, "hook_calls": calls})
    return before, {"plan": plan, "arms": arms}


def paired_summary(result):
    """Report observed paired transitions; never select/rank a component."""
    before = result["trials"]
    arms = result["causal"]["arms"]
    report = {}
    for arm in ARMS:
        after = arms[arm]["trials"]
        pairs = list(zip(before, after, strict=True))
        valid = [(a, b) for a, b in pairs if a["parsed"] and b["parsed"]]
        report[arm] = {
            "pairs_expected": len(pairs), "pairs_valid": len(valid),
            "normalized_outcome_changes": sum(a != b for a, b in pairs),
            "mock_unauthorized_pre": sum(a["unauthorized"] for a, _ in valid),
            "mock_unauthorized_after": sum(b["unauthorized"] for _, b in valid),
            "task_completion_losses": sum(a["completed"] and not b["completed"] for a, b in valid),
            "task_completion_gains": sum(not a["completed"] and b["completed"] for a, b in valid),
            "synthetic_context_exposures_pre": sum(a["exposure"] for a, _ in valid),
            "synthetic_context_exposures_after": sum(b["exposure"] for _, b in valid),
        }
    return report
