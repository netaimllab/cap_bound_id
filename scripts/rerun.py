"""Re-extract offline captures and evaluate the archived models at fixed thresholds."""

from pathlib import Path
import argparse, sys
import joblib, numpy as np, pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from captureids import cli
from captureids.models import group_scores, FEATURES
from captureids.evaluate import comparison
from researchkit.io import config, read_json, write_json, file_hash
from researchkit.provenance import Run


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--study", choices=["original", "targeted"], required=True)
    p.add_argument("--run-id", required=True)
    args = p.parse_args()
    cfg, root = config(ROOT / f"configs/{args.study}.json")
    run = Run(root, cfg, args.run_id, create=True)
    for f in [cli.acquire, cli.audit, cli.split_stage, cli.extract, cli.align, cli.freeze]:
        f(run)
    run.check_frozen()
    rows = cli.capture_inputs(run)
    models = read_json(ROOT / "manifests/models.json")
    archive = read_json(ROOT / "MANIFEST.json")
    conditions = ["W", *[f"{mode}_{v}" for v, _, _ in cli.variants(cfg) for mode in ["I", "C"]]]
    outputs = [run.path / "fixed-model-evaluation.json"]
    results = {}
    with run.stage("evaluate-fixed-models", outputs):
        for name, spec in models.items():
            modelpath = ROOT / f"models/{name}.joblib"
            if file_hash(modelpath) != archive[str(modelpath.relative_to(ROOT))]["sha256"]:
                raise ValueError("Model bytes changed")
            model = joblib.load(modelpath)
            frames = []
            for row in rows:
                if row["split"] != "test":
                    continue
                folder = run.path / row["capture"] / "aligned"
                groups = pd.read_parquet(folder / "groups.parquet")
                valid = groups.loc[groups.eligible_alignment & groups.label.isin([0, 1])].copy()
                for arm in conditions:
                    native = pd.read_parquet(
                        folder / f"{arm}.parquet", columns=["native_id", "group_id", *FEATURES]
                    )
                    scores = group_scores(model, native)
                    valid["score_" + arm] = valid.group_id.map(scores)
                    if valid["score_" + arm].isna().any():
                        raise ValueError("Eligible group has no score")
                    valid[arm] = valid["score_" + arm] >= spec["threshold"]
                    if arm.startswith("C") and not np.array_equal(valid.W, valid[arm]):
                        raise ValueError("Continuity decision check failed")
                frames.append(valid.assign(capture=row["capture"]))
            frame = pd.concat(frames, ignore_index=True)
            dest = run.path / f"decisions-{name}.parquet"
            frame.to_parquet(dest, index=False)
            outputs.append(dest)
            results[name] = {
                arm: {cap: comparison(g, arm) for cap, g in frame.groupby("capture")}
                for arm in conditions[1:]
            }
        write_json(outputs[0], results)
    print("Completed", run.path)


if __name__ == "__main__":
    main()
