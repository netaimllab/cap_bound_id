from __future__ import annotations

import numpy as np
import pandas as pd

from researchkit.metrics import binary_metrics


def comparison(frame, arm):
    y = frame.label.to_numpy(dtype=int)
    w, treatment = frame.W.to_numpy(dtype=bool), frame[arm].to_numpy(dtype=bool)
    baseline, changed = binary_metrics(y, w), binary_metrics(y, treatment)
    malicious, benign = y == 1, y == 0

    def rate(mask, event):
        return float(np.mean(event[mask])) if mask.any() else None

    return {
        "W": baseline,
        "treatment": changed,
        "delta_tpr": None if baseline["tpr"] is None else changed["tpr"] - baseline["tpr"],
        "delta_fpr": None if baseline["fpr"] is None else changed["fpr"] - baseline["fpr"],
        "new_miss_rate": rate(malicious, w & ~treatment),
        "new_miss_given_W_detected": rate(malicious & w, ~treatment),
        "new_false_alert_rate": rate(benign, ~w & treatment),
        "recovered_detection_rate": rate(malicious, ~w & treatment),
        "flip_rate": float(np.mean(w != treatment)) if len(y) else None,
        "new_misses": int(np.sum(malicious & w & ~treatment)),
        "new_false_alerts": int(np.sum(benign & ~w & treatment)),
    }


def macro(frame, arm, metric):
    values = [comparison(g, arm)[metric] for _, g in frame.groupby("capture", sort=True)]
    known = [v for v in values if v is not None]
    return float(np.mean(known)) if known else None


def bootstrap(frame, arm, repetitions=2000, seed=20261010, capture_ids=None):
    """Capture then tuple-cluster bootstrap; preserve duplicate sampled captures/clusters."""
    rng = np.random.default_rng(seed)
    captures = (
        [frame.loc[frame.capture == cap] for cap in capture_ids]
        if capture_ids is not None
        else [g for _, g in frame.groupby("capture", sort=True)]
    )
    metrics = ["delta_tpr", "delta_fpr", "new_miss_rate", "new_false_alert_rate", "flip_rate"]
    results = {k: [] for k in metrics}
    if not captures:
        raise ValueError("No eligible test groups")
    # Aggregate sufficient counts once. Rebuilding millions of pandas rows in
    # every bootstrap replicate would make the full study needlessly expensive.
    clusters = []
    for capture in captures:
        y, w, a = capture.label.to_numpy(), capture.W.to_numpy(bool), capture[arm].to_numpy(bool)
        counts = pd.DataFrame(
            {
                "tuple": capture.tuple_cluster.to_numpy(),
                "positive": y == 1,
                "negative": y == 0,
                "w_tp": (y == 1) & w,
                "a_tp": (y == 1) & a,
                "w_fp": (y == 0) & w,
                "a_fp": (y == 0) & a,
                "new_miss": (y == 1) & w & ~a,
                "new_fp": (y == 0) & ~w & a,
                "flips": w != a,
            }
        )
        clusters.append(counts.groupby("tuple", sort=True).sum().to_numpy(dtype=np.int64))
    for _ in range(repetitions):
        sampled = []
        for index in rng.integers(0, len(captures), len(captures)):
            pool = clusters[index]
            counts = (
                pool[rng.integers(0, len(pool), len(pool))].sum(axis=0)
                if len(pool)
                else np.zeros(9, dtype=np.int64)
            )
            p, n, wtp, atp, wfp, afp, misses, newfp, flips = counts
            # Each sampled capture occurrence contributes separately, including
            # repeated draws of the same source capture and tuple cluster.
            sampled.append(
                [
                    (atp - wtp) / p if p else np.nan,
                    (afp - wfp) / n if n else np.nan,
                    misses / p if p else np.nan,
                    newfp / n if n else np.nan,
                    flips / (p + n) if p + n else np.nan,
                ]
            )
        matrix = np.asarray(sampled)
        for index, metric in enumerate(metrics):
            values = matrix[:, index]
            values = values[np.isfinite(values)]
            if len(values):
                results[metric].append(float(values.mean()))
    minimum = int(np.ceil(0.95 * repetitions))
    return {
        key: {
            "estimate": macro(frame, arm, key),
            "valid_replicates": len(values),
            "ci95": np.quantile(values, [0.025, 0.975]).tolist()
            if len(values) >= minimum
            else None,
        }
        for key, values in results.items()
    }
