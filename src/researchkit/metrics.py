import math
import numpy as np


def retrieval_metrics(ranked, relevant, k=10):
    relevant = set(relevant)
    if not relevant:
        raise ValueError("Query has no judged relevant authorized item")
    if len(ranked) != len(set(ranked)):
        raise ValueError("Retrieval metrics require deduplicated IDs")
    top = ranked[:k]
    hits = [int(i in relevant) for i in top]
    ideal = sum(1 / math.log2(i + 2) for i in range(min(k, len(relevant))))
    return {
        "recall10": sum(hits) / len(relevant),
        "ndcg10": sum(h / math.log2(i + 2) for i, h in enumerate(hits)) / ideal,
    }


def binary_metrics(labels, alerts):
    labels, alerts = np.asarray(labels), np.asarray(alerts, dtype=bool)
    if labels.shape != alerts.shape or not np.isin(labels, [0, 1]).all():
        raise ValueError("Metrics require equally shaped, known binary labels")
    pos, neg = labels == 1, labels == 0
    tp, fp = int(alerts[pos].sum()), int(alerts[neg].sum())
    return {
        "n_positive": int(pos.sum()),
        "n_negative": int(neg.sum()),
        "tp": tp,
        "fp": fp,
        "tpr": tp / int(pos.sum()) if pos.any() else None,
        "fpr": fp / int(neg.sum()) if neg.any() else None,
    }


def empirical_threshold(benign_scores, alpha=0.01):
    scores = np.asarray(benign_scores, dtype=np.float64)
    if scores.ndim != 1 or not len(scores) or not np.isfinite(scores).all():
        raise ValueError("Calibration needs finite benign scores")
    if not 0 <= alpha < 1 or (scores < 0).any() or (scores > 1).any():
        raise ValueError("Invalid probability or FPR target")
    m = math.floor(alpha * len(scores))
    return float(np.nextafter(np.sort(scores)[::-1][m], np.inf))
