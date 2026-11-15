from __future__ import annotations

import warnings

import numpy as np
import pandas as pd
from scipy.special import expit
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.exceptions import ConvergenceWarning
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, OneHotEncoder, StandardScaler

from researchkit.io import stable_seed
from researchkit.metrics import empirical_threshold

CATEGORICAL = ["protocol", "ip_version"]
NUMERIC = [
    "bidirectional_duration_ms",
    "src2dst_duration_ms",
    "dst2src_duration_ms",
    "bidirectional_packets",
    "src2dst_packets",
    "dst2src_packets",
    "bidirectional_bytes",
    "src2dst_bytes",
    "dst2src_bytes",
    "bidirectional_min_ps",
    "bidirectional_mean_ps",
    "bidirectional_max_ps",
    "bidirectional_stddev_ps",
    "bidirectional_min_piat_ms",
    "bidirectional_mean_piat_ms",
    "bidirectional_max_piat_ms",
    "bidirectional_stddev_piat_ms",
    "bidirectional_syn_packets",
    "bidirectional_ack_packets",
    "bidirectional_rst_packets",
    "bidirectional_fin_packets",
]
FEATURES = CATEGORICAL + NUMERIC


def features(frame):
    missing = set(FEATURES) - set(frame)
    if missing:
        raise ValueError(f"Missing classifier fields: {sorted(missing)}")
    out = frame[FEATURES].apply(pd.to_numeric, errors="raise")
    if np.isinf(out.to_numpy()).any() or (out < 0).any().any():
        raise ValueError("Negative/infinite flow feature; do not silently repair it")
    if out[CATEGORICAL].isna().any().any():
        raise ValueError("Missing protocol/IP version")
    return out


def make_model(kind, seed=17, trees=200):
    numeric = [
        ("impute", SimpleImputer(strategy="median", add_indicator=True, keep_empty_features=True))
    ]
    if kind == "lr":
        numeric.extend(
            [
                ("log", FunctionTransformer(np.log1p, feature_names_out="one-to-one")),
                ("scale", StandardScaler()),
            ]
        )
        estimator = LogisticRegression(
            C=1, class_weight="balanced", solver="lbfgs", tol=1e-4, max_iter=2000, random_state=seed
        )
    elif kind == "rf":
        estimator = RandomForestClassifier(
            n_estimators=trees,
            max_depth=12,
            min_samples_leaf=5,
            class_weight="balanced_subsample",
            n_jobs=4,
            random_state=seed,
        )
    else:
        raise ValueError("Unknown model")
    transform = ColumnTransformer(
        [
            ("numeric", Pipeline(numeric), NUMERIC),
            (
                "categorical",
                OneHotEncoder(handle_unknown="ignore", sparse_output=False),
                CATEGORICAL,
            ),
        ],
        remainder="drop",
    )
    return Pipeline([("features", transform), ("classifier", estimator)])


def fit_model(frame, kind, seed=17, trees=200):
    if set(frame.label) != {0, 1}:
        raise ValueError("Training needs confidently labeled examples of both classes")
    model = make_model(kind, seed, trees)
    x, y = features(frame), frame.label.to_numpy()
    iterations = [2000, 5000] if kind == "lr" else [None]
    for limit in iterations:
        if limit:
            model.set_params(classifier__max_iter=limit)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", ConvergenceWarning)
            model.fit(x, y)
        if not any(issubclass(w.category, ConvergenceWarning) for w in caught):
            # Parallel forest reduction sums in worker-completion order. With a
            # nextafter threshold, even an ulp can change an exact-tie decision.
            # Keep parallel fitting, then persist deterministic tree-order inference.
            if kind == "rf":
                model.set_params(classifier__n_jobs=1)
            return model, {
                "kind": kind,
                "seed": seed,
                "max_iter_used": limit,
                "training_rows": len(frame),
                "features": FEATURES,
                "converged": True,
                "fit_n_jobs": 4 if kind == "rf" else None,
                "predict_n_jobs": 1 if kind == "rf" else None,
            }
    raise ValueError("Logistic regression failed to converge even at the preregistered retry limit")


def training_sample(frame, maximum=200000, seed=17):
    if len(frame) <= maximum:
        return frame.copy()
    strata = list(frame.groupby(["capture", "label"], sort=True))
    quota = np.array([len(rows) * maximum / len(frame) for _, rows in strata])
    allocation = np.floor(quota).astype(int)
    remainder = maximum - int(allocation.sum())
    order = sorted(
        range(len(strata)), key=lambda i: (-(quota[i] - allocation[i]), str(strata[i][0]))
    )
    for i in order[:remainder]:
        allocation[i] += 1
    return pd.concat(
        [
            rows.sample(n=int(n), random_state=stable_seed(seed, *key) % (2**32))
            for (key, rows), n in zip(strata, allocation, strict=True)
        ],
        ignore_index=True,
    )


def native_probabilities(model, frame):
    """Binary scores invariant to input batch shape for the study models."""
    classifier = model.named_steps["classifier"]
    if isinstance(classifier, LogisticRegression):
        if list(classifier.classes_) != [0, 1]:
            raise ValueError("Expected the study's binary class ordering")
        x = np.asarray(model.named_steps["features"].transform(features(frame)), dtype=np.float64)
        logits = np.full(len(x), float(classifier.intercept_[0]), dtype=np.float64)
        # BLAS matrix/vector kernels may round identical rows differently. A
        # fixed feature accumulation order avoids spurious nextafter-threshold
        # crossings while retaining the fitted coefficients and calibration rule.
        for column, coefficient in enumerate(classifier.coef_[0]):
            logits += x[:, column] * coefficient
        return expit(logits)
    return model.predict_proba(features(frame))[:, list(model.classes_).index(1)]


def group_scores(model, frame, return_native=False):
    if not len(frame):
        result = pd.Series(dtype=float)
        return (result, np.array([], dtype=float)) if return_native else result
    values = native_probabilities(model, frame)
    result = pd.Series(values, index=frame.group_id).groupby(level=0).max()
    return (result, values) if return_native else result


def calibrate(model, flows, groups, alpha=0.01):
    # Calibration threshold uses only known benign WHOLE-file groups.
    valid = groups.loc[groups.eligible_alignment & (groups.label == 0), "group_id"]
    scores = group_scores(model, flows).reindex(valid)
    if scores.isna().any():
        raise ValueError("Missing whole-file score for eligible calibration group")
    return empirical_threshold(scores.to_numpy(dtype=np.float64), alpha)
