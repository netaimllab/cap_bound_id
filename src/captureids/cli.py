"""Portable, staged offline IDS experiment. Never opens a live capture interface."""

from __future__ import annotations

import argparse
import json
import lzma
import re
import shutil
import time

import joblib
import numpy as np
import pandas as pd

from researchkit.io import (
    config,
    deduplicate_files,
    download,
    file_hash,
    read_json,
    relative_path,
    write_json,
)
from researchkit.provenance import Run, environment
from .align import align_capture, flow_packets
from .evaluate import bootstrap, comparison, macro
from .ledger import build, connect, shard_counts
from .models import calibrate, fit_model, group_scores, training_sample
from .pcap import split


def capture_inputs(run, verify=True):
    run.require("acquire")
    rows = read_json(run.path / "inputs.json")
    if verify:
        for row in rows:
            for kind in ("pcap", "labels"):
                if file_hash(relative_path(run.root, row[kind])) != row[f"{kind}_sha256"]:
                    raise ValueError(f"Input file changed: {row['capture']} {kind}")
    return rows


def variants(cfg):
    return [
        (f"{seconds}s_p{str(phase).replace('.', '_')}", seconds, phase)
        for seconds in cfg["boundary_seconds"]
        for phase in cfg["phases"]
    ]


def acquire(run):
    manifest = read_json(relative_path(run.root, run.cfg["manifest"]))
    allowed_splits = {"train", "calibration", "test"}
    if len({r["capture"] for r in manifest}) != len(manifest) or any(
        r["split"] not in allowed_splits for r in manifest
    ):
        raise ValueError("Capture splits must be disjoint and uniquely identified")
    if any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", r["capture"]) for r in manifest):
        raise ValueError("Capture IDs must be safe directory components")
    if run.cfg["scope"] == "main_protocol":
        expected = {
            "CTU-IoT-Malware-Capture-8-1": "train",
            "CTU-IoT-Malware-Capture-3-1": "train",
            "CTU-Honeypot-Capture-4-1": "train",
            "CTU-IoT-Malware-Capture-20-1": "calibration",
            **{f"CTU-IoT-Malware-Capture-{i}-1": "test" for i in [21, 34, 1]},
        }
        if {r["capture"]: r["split"] for r in manifest} != expected:
            raise ValueError("Main manifest differs from the frozen seven-capture split")
    destination = run.path / "inputs.json"
    snapshot = run.path / "capture_manifest.json"
    with run.stage("acquire", [destination, snapshot]):
        write_json(snapshot, manifest)
        rows = []
        for row in manifest:
            record = {"capture": row["capture"], "split": row["split"]}
            folder = relative_path(run.root, f"data/raw/{row['capture']}")
            for kind in ("pcap", "labels"):
                if kind in row:  # explicit local fixture path, still confined to copied tree
                    target = relative_path(run.root, row[kind])
                else:
                    url = row[f"{kind}_url"]
                    suffix = ".xz" if url.endswith(".xz") else ""
                    target = folder / (
                        ("capture.pcap" if kind == "pcap" else "conn.log.labeled") + suffix
                    )
                    record[f"{kind}_download"] = download(
                        url,
                        target,
                        expected_hash=row.get(f"{kind}_sha256"),
                        max_bytes=run.cfg["max_input_bytes"],
                    )
                    if suffix:
                        expanded = target.with_suffix("")
                        if not expanded.exists():
                            temporary = expanded.with_suffix(".partial")
                            total = 0
                            try:
                                with lzma.open(target, "rb") as src, temporary.open("wb") as dst:
                                    while block := src.read(1024 * 1024):
                                        total += len(block)
                                        if total > run.cfg["max_input_bytes"]:
                                            raise ValueError("Expanded input exceeds cap")
                                        dst.write(block)
                                temporary.replace(expanded)
                            finally:
                                temporary.unlink(missing_ok=True)
                        target = expanded
                if target.stat().st_size > run.cfg["max_input_bytes"]:
                    raise ValueError("Input exceeds configured cap")
                record[kind] = str(target.relative_to(run.root))
                record[f"{kind}_sha256"] = file_hash(target)
                if (
                    kind in row
                    and row.get(f"{kind}_sha256")
                    and record[f"{kind}_sha256"] != row[f"{kind}_sha256"]
                ):
                    raise ValueError("Local input differs from declared SHA-256")
                record[f"{kind}_bytes"] = target.stat().st_size
            rows.append(record)
        write_json(destination, rows)


def audit(run):
    inputs = capture_inputs(run)
    outputs = [run.path / "audit.json"]
    outputs += [run.path / r["capture"] / "ledger.sqlite" for r in inputs]
    with run.stage("audit", outputs):
        report = {}
        for row, path in zip(inputs, outputs[1:], strict=True):
            path.parent.mkdir(parents=True, exist_ok=True)
            report[row["capture"]] = build(
                relative_path(run.root, row["pcap"]),
                relative_path(run.root, row["labels"]),
                path,
                run.cfg["label_tolerance_ns"],
                max_input_bytes=run.cfg["max_input_bytes"],
            )
        write_json(outputs[0], report)


def split_stage(run):
    run.require("audit")
    inputs = capture_inputs(run)
    required = sum(r["pcap_bytes"] for r in inputs) * len(variants(run.cfg)) + 500_000_000
    outputs = [
        run.path / "splits.json",
        run.path / "shard-plan.json",
        run.path / "split-storage.json",
    ]
    with run.stage("split", outputs):
        geometry = {
            r["capture"]: shard_counts(run.path / r["capture"] / "ledger.sqlite", variants(run.cfg))
            for r in inputs
        }
        write_json(
            outputs[1],
            {
                "captures": geometry,
                "max_shards_per_variant": run.cfg["max_shards"],
                "required_free_bytes_lower_bound": required,
                "scope": "pre-output geometry/resource check; no detector outcomes",
            },
        )
        over = {
            f"{cap}/{name}": count
            for cap, values in geometry.items()
            for name, count in values["nonempty_shards"].items()
            if count > run.cfg["max_shards"]
        }
        if over:
            raise ValueError(f"Nonempty shard cap exceeded before writing shard files: {over}")
        if shutil.disk_usage(run.root).free < required:
            raise ValueError(
                f"Insufficient free disk for lossless shard copies and buffer: need {required} bytes"
            )
        report, storage, storage_index = {}, {}, {}
        for row in inputs:
            report[row["capture"]] = {}
            for name, seconds, phase in variants(run.cfg):
                directory = run.path / row["capture"] / "shards" / name
                result = split(
                    relative_path(run.root, row["pcap"]),
                    directory,
                    seconds,
                    phase,
                    run.cfg["max_shards"],
                    max_input_bytes=run.cfg["max_input_bytes"],
                )
                if len(result["shards"]) != geometry[row["capture"]]["nonempty_shards"][name]:
                    raise ValueError(
                        "Actual shard geometry differs from the pre-output ledger plan"
                    )
                for shard in result["shards"]:
                    outputs.append(directory / shard["file"])
                storage[f"{row['capture']}/{name}"] = deduplicate_files(
                    [directory / s["file"] for s in result["shards"]], storage_index, run.path
                )
                report[row["capture"]][name] = result
        write_json(outputs[0], report)
        write_json(outputs[2], storage)


def extract(run):
    from .extract import extract_arm, stream_to_parquet

    run.require("split")
    inputs = capture_inputs(run)
    splits = read_json(run.path / "splits.json")
    outputs = [run.path / "extraction.json"]
    with run.stage("extract", outputs):
        summary, storage_index = {}, {}
        for row in inputs:
            cap = row["capture"]
            folder = run.path / cap
            summary[cap] = {}
            jobs = {"W": ([relative_path(run.root, row["pcap"])], None, False)}
            for name, _, _ in variants(run.cfg):
                shards = splits[cap][name]["shards"]
                sources = [folder / "shards" / name / s["file"] for s in shards]
                ranges = [(s["start_ordinal"], s["stop_ordinal"]) for s in shards]
                jobs[f"I_{name}"] = (sources, ranges, True)
                jobs[f"C_{name}"] = (sources, ranges, False)
            for arm, (sources, ranges, independent) in jobs.items():
                destination = folder / "arms" / arm
                print(f"Extracting {cap} {arm}", flush=True)
                summary[cap][arm] = extract_arm(
                    folder / "ledger.sqlite",
                    sources,
                    destination,
                    ranges=ranges,
                    independent=independent,
                )
                write_json(
                    destination / "storage.json",
                    deduplicate_files(
                        [p for p in destination.iterdir() if p.is_file()], storage_index, run.path
                    ),
                )
                outputs.extend(p for p in destination.iterdir() if p.is_file())
            # Native, noninstrumented whole-file timing and plugin neutrality check.
            plain = folder / "plain-W.parquet"
            timing = stream_to_parquet(str(relative_path(run.root, row["pcap"])), plain)
            instrumented = pd.read_parquet(folder / "arms" / "W" / "flows.parquet")
            native = pd.read_parquet(plain)
            columns = [c for c in native if c not in ("id", "native_id")]

            def multiset(frame):
                return frame[columns].sort_values(columns).reset_index(drop=True)

            neutral = multiset(native).equals(multiset(instrumented))
            summary[cap]["instrumentation_audit"] = {
                "all_non_id_features_equal": neutral,
                "native_timing": timing,
            }
            outputs.append(plain)
            if not neutral:
                raise ValueError("Instrumentation changed native exported features")
            membership = np.load(folder / "arms" / "W" / "membership.npy", allow_pickle=False)
            positions = np.flatnonzero(membership >= 0)
            first = np.full(len(instrumented), len(membership), dtype=np.int64)
            last = np.full(len(instrumented), -1, dtype=np.int64)
            np.minimum.at(first, membership[positions], positions)
            np.maximum.at(last, membership[positions], positions)
            boundary_report = {}
            for variant, spec in splits[cap].items():
                ends = [s["stop_ordinal"] for s in spec["shards"]]
                valid = last >= 0
                first_shard = np.searchsorted(ends, first[valid], side="right")
                last_shard = np.searchsorted(ends, last[valid], side="right")
                counts = [s["stop_ordinal"] - s["start_ordinal"] for s in spec["shards"]]
                boundary_report[variant] = {
                    "shards": len(ends),
                    "median_packets_per_shard": float(np.median(counts)),
                    "max_packets_per_shard": max(counts),
                    "mapped_W_flows_spanning_shards": int(np.sum(first_shard != last_shard)),
                    "mapped_W_flows": int(valid.sum()),
                    "fraction_spanning_shards": float(np.mean(first_shard != last_shard))
                    if valid.any()
                    else None,
                    "identity_control": len(ends) <= 1,
                }
            summary[cap]["boundary_geometry"] = boundary_report
        write_json(outputs[0], summary)


def align(run):
    run.require("extract")
    outputs = [run.path / "alignment.json"]
    with run.stage("align", outputs):
        summary, storage_index = {}, {}
        for row in capture_inputs(run):
            folder = run.path / row["capture"]
            arms = {p.name: p for p in (folder / "arms").iterdir() if p.is_dir()}
            target = folder / "aligned"
            summary[row["capture"]] = align_capture(folder / "ledger.sqlite", arms, target)
            write_json(
                target / "storage.json",
                deduplicate_files(
                    [p for p in target.iterdir() if p.is_file()], storage_index, run.path
                ),
            )
            outputs.extend(target.iterdir())
        write_json(outputs[0], summary)
        if any(not c["pass"] for s in summary.values() for c in s["controls"].values()):
            raise ValueError(
                "Whole/continuous control failed; inspect saved alignment evidence before proceeding"
            )


def freeze(run):
    run.require("align")
    capture_inputs(run)
    run.freeze(
        [
            run.path / "inputs.json",
            run.path / "splits.json",
            run.path / "alignment.json",
            run.path / "config.json",
        ]
    )


def train(run):
    run.check_frozen()
    run.require("align")
    rows = capture_inputs(run)
    training = []
    for row in rows:
        if row["split"] != "train":
            continue
        folder = run.path / row["capture"]
        frame = pd.read_parquet(folder / "arms" / "W" / "flows.parquet")
        membership = np.load(folder / "arms" / "W" / "membership.npy", allow_pickle=False)
        db = connect(folder / "ledger.sqlite")
        labels = np.array([r[0] for r in db.execute("SELECT label FROM packets ORDER BY ordinal")])
        db.close()
        invalid = set(read_json(folder / "arms" / "W" / "extraction.json")["invalid_native_ids"])
        native_labels = {}
        for fid, ordinals in flow_packets(membership):
            values = set(labels[ordinals])
            native_labels[fid] = (
                next(iter(values)) if len(values) == 1 and fid not in invalid else -1
            )
        frame["label"] = frame.native_id.map(native_labels).fillna(-1).astype(int)
        training.append(frame.loc[frame.label.isin([0, 1])].assign(capture=row["capture"]))
    if not training:
        raise ValueError("No training captures")
    frame = pd.concat(training, ignore_index=True)
    sampled = training_sample(frame, run.cfg["max_train_flows"])
    calibration = [r for r in rows if r["split"] == "calibration"]
    if len(calibration) != 1:
        raise ValueError("Protocol requires exactly one independent calibration capture")
    cpath = run.path / calibration[0]["capture"] / "aligned"
    cflows, cgroups = (
        pd.read_parquet(cpath / "W.parquet"),
        pd.read_parquet(cpath / "groups.parquet"),
    )
    outputs = [run.path / "models.json", run.path / "training_selection.parquet"]
    with run.stage("train", outputs):
        sampled[["capture", "native_id", "label"]].to_parquet(outputs[1], index=False)
        reports = {}
        specifications = [("lr", 17)] + [("rf", seed) for seed in run.cfg["rf_seeds"]]
        for kind, seed in specifications:
            name = f"{kind}-{seed}"
            start = time.perf_counter()
            model, report = fit_model(sampled, kind, seed, run.cfg["rf_trees"])
            report["fit_seconds"] = time.perf_counter() - start
            start = time.perf_counter()
            threshold = calibrate(model, cflows, cgroups, run.cfg["fpr_target"])
            report["calibration_seconds"] = time.perf_counter() - start
            modelpath = run.path / f"{name}.joblib"
            joblib.dump(model, modelpath)
            outputs.append(modelpath)
            n = int((cgroups.eligible_alignment & (cgroups.label == 0)).sum())
            reports[name] = {
                **report,
                "threshold": threshold,
                "calibration_benign_groups": n,
                "weak_calibration_resolution": n < 100,
                "training_pre_sample": len(frame),
                "sampled_capture_class_counts": {
                    f"{cap}/{lab}": len(g)
                    for (cap, lab), g in sampled.groupby(["capture", "label"])
                },
            }
        write_json(outputs[0], reports)


def evaluate(run):
    run.check_frozen()
    run.require("train")
    run.require("align")
    tests = [r for r in capture_inputs(run) if r["split"] == "test"]
    if not tests:
        raise ValueError("No held-out test captures; pilot exports are not IDS evaluation")
    models = read_json(run.path / "models.json")
    outputs = [run.path / "evaluation.json"]
    with run.stage("evaluate", outputs):
        reports = {}
        for name, spec in models.items():
            model = joblib.load(
                run.path / f"{name}.joblib"
            )  # only own hashed artifacts, never untrusted input
            decisions, inference_timings = [], {}
            for row in tests:
                folder = run.path / row["capture"] / "aligned"
                groups = pd.read_parquet(folder / "groups.parquet")
                valid = groups[groups.eligible_alignment & groups.label.isin([0, 1])].copy()
                for arm in ["W"] + [
                    f"{prefix}_{v}" for v, _, _ in variants(run.cfg) for prefix in ["I", "C"]
                ]:
                    flow_frame = pd.read_parquet(folder / f"{arm}.parquet")
                    start = time.perf_counter()
                    scores, probabilities = group_scores(model, flow_frame, return_native=True)
                    inference_timings[f"{row['capture']}/{arm}"] = time.perf_counter() - start
                    native_path = (
                        run.path / "native-probabilities" / name / row["capture"] / f"{arm}.parquet"
                    )
                    native_path.parent.mkdir(parents=True, exist_ok=True)
                    flow_frame[["native_id", "group_id"]].assign(
                        probability=probabilities
                    ).to_parquet(native_path, index=False)
                    outputs.append(native_path)
                    values = valid.group_id.map(scores)
                    if values.isna().any():
                        raise ValueError("Eligible aligned group lacks a native flow score")
                    valid[f"score_{arm}"] = values
                    valid[arm] = values >= spec["threshold"]
                decisions.append(valid.assign(capture=row["capture"]))
            frame = pd.concat(decisions, ignore_index=True)
            continuous = [c for c in frame if c.startswith("C_")]
            restoration = {
                arm: {
                    "alert_flips": int((frame.W != frame[arm]).sum()),
                    "max_absolute_score_difference": float(
                        (frame.score_W - frame[f"score_{arm}"]).abs().max()
                    )
                    if len(frame)
                    else None,
                }
                for arm in continuous
            }
            restoration_path = run.path / f"decision-controls-{name}.json"
            write_json(restoration_path, restoration)
            outputs.append(restoration_path)
            if any(r["alert_flips"] for r in restoration.values()):
                raise ValueError(
                    "W/C feature tolerance passed but fixed-threshold alerts changed; restoration failed"
                )
            path = run.path / f"decisions-{name}.parquet"
            frame.to_parquet(path, index=False)
            outputs.append(path)
            timing_path = run.path / f"inference-cost-{name}.json"
            write_json(
                timing_path, {"group_score_seconds_excluding_parquet_read": inference_timings}
            )
            outputs.append(timing_path)
            arms = [c for c in frame if c.startswith(("I_", "C_"))]
            reports[name] = {}
            for arm in arms:
                print(f"Evaluating {name} {arm}", flush=True)
                reports[name][arm] = {
                    "per_capture": {
                        r["capture"]: comparison(frame.loc[frame.capture == r["capture"]], arm)
                        for r in tests
                    },
                    "micro": comparison(frame, arm),
                    "macro_delta_tpr": macro(frame, arm, "delta_tpr"),
                    "macro_delta_fpr": macro(frame, arm, "delta_fpr"),
                    "hierarchical_bootstrap": bootstrap(
                        frame,
                        arm,
                        run.cfg["bootstrap_repetitions"],
                        run.cfg["seed"],
                        [r["capture"] for r in tests],
                    ),
                }
        write_json(outputs[0], reports)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "command",
        choices=[
            "preflight",
            "acquire",
            "audit",
            "split",
            "extract",
            "align",
            "freeze",
            "train",
            "evaluate",
            "verify-artifact",
        ],
    )
    parser.add_argument("--config", default="configs/network/main.yaml")
    parser.add_argument("--run-id", default="main-001")
    args = parser.parse_args(argv)
    cfg, root = config(args.config)
    if args.command == "preflight":
        print(
            json.dumps(
                {
                    "environment": environment(root),
                    "free_disk_bytes": shutil.disk_usage(root).free,
                    "matrix": variants(cfg),
                    "note": "Offline PCAP files only; no administrator rights required.",
                },
                indent=2,
            )
        )
        return
    run = Run(root, cfg, args.run_id, create=args.command == "acquire")
    if args.command == "verify-artifact":
        capture_inputs(run)
        print(json.dumps(run.verify(), indent=2))
    else:
        {
            "acquire": acquire,
            "audit": audit,
            "split": split_stage,
            "extract": extract,
            "align": align,
            "freeze": freeze,
            "train": train,
            "evaluate": evaluate,
        }[args.command](run)
        print(f"Completed {args.command}: {run.path}")


if __name__ == "__main__":
    main()
