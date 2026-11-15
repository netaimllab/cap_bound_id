"""Regression for the observed two-ULP LR batch-shape threshold artifact.

Constants are the frozen model's coefficients and transformed DNS example;
no fitted model file or dataset download is required to replay this regression.
"""

import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer
from captureids.models import FEATURES, group_scores

VECTOR = np.array(
    [
        -0.06180944021331671,
        0.04594592115252446,
        -0.07594803546872594,
        -2.0222664112586037,
        -1.747489628973947,
        -0.18519030961926947,
        -1.814040916333482,
        -1.489026579759772,
        -0.2323118634086291,
        1.3195797268405707,
        1.0755647928301644,
        0.5340965039232337,
        -0.1797492913287312,
        1.7106428959750253,
        0.8502506348417354,
        0.35423772822106336,
        -4.079707915638665,
        -5.093033195759398,
        -0.12778666013833084,
        -0.16950594830757498,
        -0.04001762122852842,
        0.0,
        1.0,
        1.0,
    ],
    dtype=np.float64,
)
COEFFICIENT = np.array(
    [
        -0.522655574429309,
        0.3379042197783866,
        0.5633561595314175,
        0.18613660302467622,
        1.6847619162992402,
        0.4806310148443049,
        -0.43127324926639027,
        0.588858100378035,
        -3.1632748433938582,
        -1.9387567887062762,
        -0.11773784606061395,
        1.224825448138715,
        -2.632005117470054,
        1.6245854155498511,
        -0.7409308412572537,
        -0.8282281609248991,
        -0.10485372855574468,
        0.1522806186289761,
        -0.33909544306439365,
        -0.14447834631898498,
        0.10986005146985434,
        3.108078495798317,
        -0.8739804366199875,
        2.234098059177608,
    ],
    dtype=np.float64,
)
INTERCEPT = 2.5647852913209435


def reproducer():
    clf = LogisticRegression()
    clf.classes_ = np.array([0, 1])
    clf.coef_ = COEFFICIENT.reshape(1, -1)
    clf.intercept_ = np.array([INTERCEPT])
    clf.n_features_in_ = len(VECTOR)
    transform = FunctionTransformer(lambda frame: np.tile(VECTOR, (len(frame), 1)))
    return Pipeline([("features", transform), ("classifier", clf)])


def rows(count):
    frame = pd.DataFrame(np.zeros((count, len(FEATURES))), columns=FEATURES)
    frame["protocol"], frame["ip_version"] = 17, 4
    frame["group_id"] = np.arange(count)
    return frame


def test_logistic_identical_rows_have_bitwise_equal_scores_across_batches():
    model = reproducer()
    _, reference = group_scores(model, rows(1), return_native=True)
    for count in [2, 3, 7, 16, 64, 512, 1024, 2965]:
        groups, native = group_scores(model, rows(count), return_native=True)
        np.testing.assert_array_equal(native, np.full(count, reference[0]))
        np.testing.assert_array_equal(groups.to_numpy(), native)


def test_logistic_same_weights_remain_numerically_equivalent():
    model = reproducer()
    frame = rows(37)
    _, stable = group_scores(model, frame, return_native=True)
    ordinary = model.predict_proba(frame[FEATURES])[:, 1]
    np.testing.assert_allclose(stable, ordinary, rtol=0, atol=1e-12)
