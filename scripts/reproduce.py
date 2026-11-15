"""Reconstruct manuscript results from losslessly stored group scores and manifests."""

from pathlib import Path
import argparse, hashlib, json, sys
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from captureids.evaluate import comparison, macro, bootstrap
from captureids.models import native_probabilities


def read(p):
    return json.loads(p.read_text())


def write(p, x):
    p.write_text(json.dumps(x, indent=2, allow_nan=False) + "\n")


def equal(actual, expected, where):
    if isinstance(expected, dict):
        for k, v in expected.items():
            equal(actual[k], v, where + "/" + k)
    elif isinstance(expected, list):
        assert len(actual) == len(expected), where
        for i, (a, b) in enumerate(zip(actual, expected)):
            equal(a, b, where + "/" + str(i))
    elif isinstance(expected, float):
        assert np.isclose(actual, expected, rtol=1e-12, atol=1e-14), (where, actual, expected)
    else:
        assert actual == expected, (where, actual, expected)


def verify_files():
    manifest = read(ROOT / "MANIFEST.json")
    for name, spec in manifest.items():
        p = ROOT / name
        assert p.is_file() and not p.is_symlink(), name
        assert p.stat().st_size == spec["bytes"], name
        assert hashlib.sha256(p.read_bytes()).hexdigest() == spec["sha256"], name
    return len(manifest)


def load(study, model, captures):
    groups = pd.concat(
        [
            pd.read_parquet(ROOT / f"data/groups/{c['id']}.parquet").assign(capture=c["id"])
            for c in captures
            if c["study"] == study and c["split"] == "test"
        ],
        ignore_index=True,
    )
    groups = groups.loc[groups.eligible].set_index(["capture", "group_id"])
    base = pd.read_parquet(ROOT / f"data/scores/{study}-{model}-baseline.parquet").set_index(
        ["capture", "group_id"]
    )
    assert base.index.is_unique and groups.index.is_unique
    assert set(groups.index) == set(base.index)
    groups = groups.loc[base.index].copy()
    groups["score_W"] = base.score
    changes = pd.read_parquet(ROOT / f"data/scores/{study}-{model}-changes.parquet")
    conditions = next(x for x in read(ROOT / "manifests/conditions.json") if x["study"] == study)
    threshold = read(ROOT / "manifests/models.json")[model]["threshold"]
    for arm in conditions["arms"]:
        if arm != "W":
            groups["score_" + arm] = base.score
            sparse = changes.loc[changes.arm == arm].set_index(["capture", "group_id"])
            assert sparse.index.is_unique and set(sparse.index) <= set(groups.index)
            groups.loc[sparse.index, "score_" + arm] = sparse.score
        groups[arm] = groups["score_" + arm] >= threshold
        if arm.startswith("C"):
            assert np.array_equal(groups.W, groups[arm]), (study, model, arm)
    return groups.reset_index(), conditions["arms"]


def coverage(captures, out):
    rows = []
    for c in captures:
        name = c["id"]
        g = pd.read_parquet(ROOT / f"data/groups/{name}.parquet")
        p = np.load(ROOT / f"data/packets/{name}.npz", allow_pickle=False)
        assert len(p["group_id"]) == c["complete_records"]
        assert np.array_equal(g.eligible, g.eligible_alignment & g.label.isin([0, 1]))
        eligible = g.loc[g.eligible]
        assert (eligible.label == eligible.label_zero).all()
        assigned = p["group_id"] >= 0
        counts = pd.Series(p["group_id"][assigned]).value_counts()
        assert np.array_equal(
            g.group_id.map(counts).fillna(0).to_numpy(int), g.packets.to_numpy(int)
        )
        row = {
            "capture": name,
            "study": c["study"],
            "split": c["split"],
            "all_groups": len(g),
            "eligible_groups": len(eligible),
            "group_percent": 100 * len(eligible) / len(g),
        }
        a = read(ROOT / f"expected/{c['study']}-audit.json")[name]["packets"]
        assert int(p["supported"].sum()) == a["supported_packets"]
        for label, title in [(0, "benign"), (1, "malicious")]:
            available = int(((p["label"] == label) & p["supported"]).sum())
            assert available == a.get("supported_label_" + str(label), 0)
            kept = int(eligible.loc[eligible.label == label, "packets"].sum())
            packet_selected = np.isin(
                p["group_id"], eligible.loc[eligible.label == label, "group_id"]
            )
            assert int(packet_selected.sum()) == kept
            assert (p["label"][packet_selected] == label).all()
            row.update(
                {
                    title + "_groups": int((eligible.label == label).sum()),
                    title + "_available_packets": available,
                    title + "_retained_packets": kept,
                    title + "_retention_percent": 100 * kept / available if available else None,
                }
            )
        rows.append(row)
    pd.DataFrame(rows).to_csv(out / "coverage.csv", index=False)
    return rows


def cases(out):
    import joblib

    f = pd.read_parquet(ROOT / "data/cases/native-feature-replay.parquet")
    # This model is part of the hash-verified archive, not an external input.
    model = joblib.load(ROOT / "models/rf-17.joblib")
    probs = native_probabilities(model, f)
    assert np.array_equal(probs.view("uint64"), f.probability.to_numpy().view("uint64"))
    packets = pd.read_parquet(ROOT / "data/cases/packet-membership.parquet")
    packets = packets.merge(
        f[["capture", "arm", "native_id", "group_id"]],
        on=["capture", "arm", "native_id"],
        validate="many_to_one",
    )
    checks = 0
    for (cap, gid), group in packets.groupby(["capture", "group_id"]):
        sets = [set(v.ordinal) for _, v in group.groupby("arm")]
        assert len(sets) == 3 and sets[0] == sets[1] == sets[2]
        checks += 3
        mapping = np.load(ROOT / f"data/packets/{cap}.npz", allow_pickle=False)["group_id"]
        assert sets[0] == set(np.flatnonzero(mapping == gid))
    assert checks == 144, checks
    summary = (
        f.groupby(["study", "capture", "group_id", "arm"])
        .agg(
            native_flows=("native_id", "size"),
            max_score=("probability", "max"),
            packets=("bidirectional_packets", "sum"),
        )
        .reset_index()
    )
    summary.to_csv(out / "changed-group-traces.csv", index=False)
    return {
        "changed_groups": 48,
        "membership_checks": checks,
        "native_feature_rows": len(f),
        "bitwise_rf_score_reproduction": True,
    }


def boundary_exposure(primary, out):
    """Reconstruct the post-outcome five-minute boundary stratum from packet sets."""
    shards = read(ROOT / "manifests/original-shards.json")
    rows = []
    for capture, groups in primary.groupby("capture", sort=True):
        with np.load(ROOT / f"data/packets/{capture}.npz", allow_pickle=False) as packets:
            group_ids = packets["group_id"]
        bins = np.full(len(group_ids), -1, dtype=np.int64)
        previous_stop = 0
        for shard in shards[capture]["300s_p0"]["shards"]:
            start, stop = shard["start_ordinal"], shard["stop_ordinal"]
            assert start == previous_stop and start < stop <= len(bins)
            bins[start:stop] = shard["bin"]
            previous_stop = stop
        assert previous_stop == len(bins) and (bins >= 0).all()
        assigned = group_ids >= 0
        size = int(group_ids[assigned].max()) + 1
        first = np.full(size, np.iinfo(np.int64).max, dtype=np.int64)
        last = np.full(size, -1, dtype=np.int64)
        np.minimum.at(first, group_ids[assigned], bins[assigned])
        np.maximum.at(last, group_ids[assigned], bins[assigned])
        exposed = groups.group_id.isin(np.flatnonzero(last > first))
        flipped = groups.W != groups.I_300s_p0
        rows.append({
            "capture": capture,
            "eligible_groups": len(groups),
            "boundary_exposed_groups": int(exposed.sum()),
            "unexposed_groups": int((~exposed).sum()),
            "flips_in_exposed_groups": int((flipped & exposed).sum()),
            "flips_in_unexposed_groups": int((flipped & ~exposed).sum()),
        })
    pd.DataFrame(rows).to_csv(out / "boundary-exposure.csv", index=False)
    totals = {key: sum(row[key] for row in rows) for key in rows[0] if key != "capture"}
    assert totals["boundary_exposed_groups"] == 10417
    assert totals["unexposed_groups"] == 599184
    assert totals["flips_in_exposed_groups"] == 43
    assert totals["flips_in_unexposed_groups"] == 0
    return totals


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "results")
    parser.add_argument(
        "--bootstrap",
        choices=["none", "primary", "all"],
        default="none",
        help="2,000-replicate intervals; all reruns 24 independent conditions",
    )
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    checked = verify_files()
    captures = read(ROOT / "manifests/captures.json")
    coverage_rows = coverage(captures, out)
    results = []
    intervals = {}
    primary = None
    for study in ["original", "targeted"]:
        expected = read(ROOT / f"expected/{study}-evaluation.json")
        for model in ["rf-17", "rf-29", "rf-43", "lr-17"]:
            frame, arms = load(study, model, captures)
            if study == "original" and model == "rf-17":
                primary = frame
            for arm in arms[1:]:
                for cap, g in frame.groupby("capture", sort=True):
                    actual = comparison(g, arm)
                    e = (
                        expected[model][arm]["per_capture"][cap]
                        if study == "original"
                        else expected["models"][model]["per_capture"][cap][arm]
                    )
                    equal(
                        actual,
                        {k: e[k] for k in actual},
                        study + "/" + model + "/" + arm + "/" + cap,
                    )
                    recoveries = int(((g.label == 1) & ~g.W & g[arm]).sum())
                    removed = int(((g.label == 0) & g.W & ~g[arm]).sum())
                    results.append(
                        {
                            "study": study,
                            "model": model,
                            "arm": arm,
                            "capture": cap,
                            "groups": len(g),
                            "malicious": actual["W"]["n_positive"],
                            "benign": actual["W"]["n_negative"],
                            "tp_W": actual["W"]["tp"],
                            "tp_treatment": actual["treatment"]["tp"],
                            "fp_W": actual["W"]["fp"],
                            "fp_treatment": actual["treatment"]["fp"],
                            "new_misses": actual["new_misses"],
                            "recoveries": recoveries,
                            "new_false_alerts": actual["new_false_alerts"],
                            "removed_false_alerts": removed,
                            "flips": int((g.W != g[arm]).sum()),
                        }
                    )
                if study == "original":
                    equal(
                        comparison(frame, arm),
                        expected[model][arm]["micro"],
                        model + "/" + arm + "/pooled",
                    )
                    for metric in ["delta_tpr", "delta_fpr"]:
                        equal(
                            macro(frame, arm, metric),
                            expected[model][arm]["macro_" + metric],
                            model + "/" + arm + "/" + metric,
                        )
                    rerun = arm.startswith("I") and (
                        args.bootstrap == "all"
                        or (args.bootstrap == "primary" and model == "rf-17" and arm == "I_300s_p0")
                    )
                    if rerun:
                        ids = [
                            c["id"]
                            for c in captures
                            if c["study"] == "original" and c["split"] == "test"
                        ]
                        value = bootstrap(frame, arm, 2000, 20261010, ids)
                        equal(
                            value,
                            expected[model][arm]["hierarchical_bootstrap"],
                            model + "/" + arm + "/bootstrap",
                        )
                        intervals[model + "/" + arm] = value
                        print("Verified bootstrap:", model, arm, flush=True)
    pd.DataFrame(results).to_csv(out / "all-condition-counts.csv", index=False)
    native = pd.read_parquet(ROOT / "data/native-record-counts.parquet")
    for arm, g in native.groupby("arm"):
        join = g.merge(
            primary[["capture", "group_id", arm]], on=["capture", "group_id"], validate="one_to_one"
        )
        assert np.array_equal(join.native_alerts > 0, join[arm])
    native.groupby(["capture", "label", "arm"])[
        ["native_flows", "native_alerts"]
    ].sum().reset_index().to_csv(out / "native-record-counts.csv", index=False)
    c = cases(out)
    exposure = boundary_exposure(primary, out)
    m21 = primary.loc[
        (primary.capture == "M21") & (primary.label == 1) & primary.W & ~primary.I_300s_p0
    ].copy()
    m21["duration_hours"] = m21.duration_ns / 3.6e12
    m21["packets_per_second"] = m21.packets / (m21.duration_ns / 1e9)
    m21[["capture", "group_id", "packets", "duration_hours", "packets_per_second"]].to_csv(
        out / "missed-conversation-characteristics.csv", index=False
    )
    summary = {
        "files_verified": checked,
        "captures": len(captures),
        "original_test_groups": len(primary),
        "primary_flips": int((primary.W != primary.I_300s_p0).sum()),
        "per_capture_condition_checks": len(results),
        "case_checks": c,
        "boundary_exposure": exposure,
        "bootstrap_conditions_recomputed": len(intervals),
        "bootstrap_replicates_per_condition": 2000 if intervals else 0,
    }
    assert summary["original_test_groups"] == 609601 and summary["primary_flips"] == 43
    write(out / "verification.json", summary)
    write(out / "bootstrap-recomputed.json", intervals)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
