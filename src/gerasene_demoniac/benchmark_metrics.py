"""Abstention-aware binary and ranking metrics; no calibrated probabilities."""
import math
import random


def ratio(a, b):
    return a / b if b else None


def wilson(k, n):
    if not n:
        return None
    z = 1.959963984540054
    p = k / n
    d = 1 + z*z/n
    center = (p + z*z/(2*n))/d
    half = z*math.sqrt(p*(1-p)/n + z*z/(4*n*n))/d
    return [max(0., center-half), min(1., center+half)]


def ranking(rows):
    """Tie-aware ROC trapezoid and stepwise average precision on covered cases."""
    positives = sum(r["label"] == "positive" for r in rows)
    negatives = len(rows)-positives
    if not positives or not negatives:
        return {"auroc": None, "auprc_average_precision": None}
    groups = {}
    for r in rows:
        counts = groups.setdefault(r["score"], [0, 0])
        counts[0 if r["label"] == "positive" else 1] += 1
    tp = fp = 0
    roc = ap = 0.
    for score in sorted(groups, reverse=True):
        p, n = groups[score]
        roc += (tp + (tp+p)) / (2*positives) * n/negatives
        tp += p
        fp += n
        ap += p/positives * tp/(tp+fp)
    return {"auroc": roc, "auprc_average_precision": ap}


def summarize(rows, threshold, seed=13, replicates=200):
    def counts(items):
        out = dict.fromkeys(("tp", "fp", "tn", "fn", "abstained_positive", "abstained_negative"), 0)
        for r in items:
            positive = r["label"] == "positive"
            if r["score"] is None:
                key = "abstained_positive" if positive else "abstained_negative"
            elif r["score"] >= threshold:
                key = "tp" if positive else "fp"
            else:
                key = "fn" if positive else "tn"
            out[key] += 1
        return out
    c = counts(rows)
    tp, fp, tn, fn = (c[k] for k in ("tp","fp","tn","fn"))
    pos, neg = tp+fn, fp+tn
    all_pos, all_neg = pos+c["abstained_positive"], neg+c["abstained_negative"]
    covered = pos+neg
    # Family-level bootstrap, not per-checkpoint pseudo-replication.
    groups = {}
    for r in rows:
        groups.setdefault(r["family"], []).append(r)
    bootstrap = {"tpr": [], "fpr": [], "coverage": []}
    rng = random.Random(seed)
    keys = sorted(groups)
    if len(keys) >= 2:
        for _ in range(replicates):
            draw = [r for key in rng.choices(keys, k=len(keys)) for r in groups[key]]
            x = counts(draw)
            p, n = x["tp"]+x["fn"], x["fp"]+x["tn"]
            for key, value in (("tpr", ratio(x["tp"], p)), ("fpr", ratio(x["fp"], n)),
                               ("coverage", ratio(p+n, len(draw)))):
                if value is not None:
                    bootstrap[key].append(value)
    def interval(values):
        if len(values) < max(20, replicates//2):
            return None
        s = sorted(values)
        return [s[int(.025*(len(s)-1))], s[int(.975*(len(s)-1))]]
    return {"count": len(rows), "positive": all_pos, "negative": all_neg, "covered": covered,
            "coverage": ratio(covered, len(rows)), "abstention_rate": ratio(len(rows)-covered, len(rows)),
            "positive_coverage": ratio(pos, all_pos), "negative_coverage": ratio(neg, all_neg),
            "covered_prevalence": ratio(pos, covered), "confusion": c,
            "tpr": ratio(tp, pos), "fpr": ratio(fp, neg), "precision": ratio(tp, tp+fp),
            "recall": ratio(tp, pos), "f1": ratio(2*tp, 2*tp+fp+fn),
            "positive_detection_fraction_all": ratio(tp, all_pos),
            "negative_flag_fraction_all": ratio(fp, all_neg),
            "wilson_95_checkpoint_descriptive": {"tpr": wilson(tp,pos), "fpr": wilson(fp,neg),
                                                   "coverage": wilson(covered,len(rows))},
            "family_bootstrap_95": {k: interval(v) for k,v in bootstrap.items()},
            "bootstrap_valid_replicates": {k: len(v) for k,v in bootstrap.items()},
            "family_count": len(keys), "bootstrap_seed": seed, "bootstrap_replicates": replicates,
            **ranking([r for r in rows if r["score"] is not None])}
