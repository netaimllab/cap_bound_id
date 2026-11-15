"""Recreate the two empirical figures from the archive's measurements."""

from pathlib import Path
import argparse, json
import numpy as np
import pandas as pd
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from reproduce import verify_files

ROOT = Path(__file__).resolve().parents[1]
ARMS = [
    ("W", -0.16, "o", "#0072B2", "W (whole)"),
    ("I_300s_p0", 0, "D", "#D55E00", "I (independent)"),
    ("C_300s_p0", 0.16, "^", "#009E73", "C (continuous)"),
]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", type=Path, default=ROOT / "plots")
    args = p.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    verify_files()
    plt.rcParams.update(
        {"font.family": "DejaVu Sans", "font.size": 8.5, "pdf.fonttype": 42, "ps.fonttype": 42}
    )
    features = pd.read_parquet(ROOT / "data/cases/native-feature-replay.parquet")
    scores = features.groupby(["capture", "group_id", "arm"]).probability.max()
    threshold = json.loads((ROOT / "manifests/models.json").read_text())["rf-17"]["threshold"]
    fig, ax = plt.subplots(figsize=(4.8, 2.8))
    groups = [("M44", 11), ("H5", 67), ("H5", 435), ("H5", 521), ("H5", 1085)]
    for i, (cap, gid) in enumerate(groups):
        vals = [scores.loc[(cap, gid, a[0])] for a in ARMS]
        assert vals[0] == vals[2]
        ax.plot([i + a[1] for a in ARMS], vals, color="#a1a1a1", linewidth=0.8, zorder=1)
        for a, value in zip(ARMS, vals):
            ax.scatter(
                i + a[1],
                value,
                marker=a[2],
                color=a[3],
                s=29,
                label=a[4] if i == 0 else None,
                zorder=3,
            )
    ax.axhline(threshold, color="#333333", linestyle="--", linewidth=0.8)
    ax.set_xticks(range(5), [f"{c} / {g}" for c, g in groups], fontsize=8)
    ax.set_xlabel("Complete-record prefix / group ID", labelpad=7)
    ax.set_ylabel("Maximum native-flow score")
    ax.set_ylim(0, 1)
    ax.set_xlim(-0.4, 4.4)
    ax.set_yticks([0, 0.2, 0.4, 0.6, 0.8, 1])
    ax.spines[["right", "top"]].set_visible(False)
    ax.grid(axis="y", alpha=0.2)
    fig.legend(
        loc="lower center",
        ncol=3,
        frameon=False,
        fontsize=8.2,
        handletextpad=0.4,
        columnspacing=1.1,
    )
    fig.subplots_adjust(left=0.15, right=0.99, bottom=0.29, top=0.97)
    fig.savefig(out / "targeted-alert-changes.pdf")
    plt.close(fig)
    timeline = pd.read_parquet(ROOT / "data/cases/flow-timeline.parquet")
    shards = json.loads((ROOT / "manifests/original-shards.json").read_text())["M21"]["300s_p0"]
    origin_ms = shards["shards"][0]["start_time_ns"] / 1e6
    start = timeline.loc[timeline.arm == "W", "bidirectional_first_seen_ms"].min()
    x0 = (start - origin_ms) / 60000
    x1 = x0 + 35
    fig, ax = plt.subplots(figsize=(4.8, 2.7))
    fig.subplots_adjust(left=0.12, right=0.99, top=0.76, bottom=0.23)
    for y, a in zip([2, 1, 0], ARMS):
        records = timeline.loc[timeline.arm == a[0]]
        assert int(records.bidirectional_packets.sum()) == 12011
        for _, r in records.iterrows():
            left = (r.bidirectional_first_seen_ms - origin_ms) / 60000
            right = (r.bidirectional_last_seen_ms - origin_ms) / 60000
            if right < x0 or left > x1:
                continue
            ax.broken_barh(
                [(left, max(right - left, 0.005))],
                (y - 0.16, 0.32),
                facecolors=a[3],
                edgecolors="white",
                linewidth=0.6,
            )
    cuts = np.arange(np.ceil(x0 / 5) * 5, x1, 5)
    for boundary in cuts:
        ax.axvline(boundary, color="#666666", ls="--", lw=0.7, zorder=0)
    ax.set(xlim=(x0, x1), ylim=(-0.5, 2.5), yticks=[0, 1, 2], yticklabels=["C", "I", "W"])
    ax.set_xticks(cuts, [f"{t - x0:.1f}" for t in cuts])
    ax.set_xlabel("Minutes from group start (first 35 minutes shown)", fontsize=8)
    ax.spines[["top", "right"]].set_visible(False)
    ax.tick_params(labelsize=8)
    counts = [len(timeline.loc[timeline.arm == a[0]]) for a in ARMS]
    assert counts == [17, 98, 17]
    fig.text(
        0.02,
        0.97,
        "M21 / group 1887: same 12,011 packets in all three arms",
        va="top",
        fontsize=8.5,
        weight="bold",
    )
    fig.text(
        0.02,
        0.87,
        f"Full group: W/C 17 flows, score {scores.loc[('M21', 1887, 'W')]:.6f}; I 98 flows, score {scores.loc[('M21', 1887, 'I_300s_p0')]:.6f}",
        va="top",
        fontsize=7.8,
    )
    fig.text(
        0.5,
        0.035,
        "Bar = recorded native-flow lifetime; dashed line = 5-minute file cut.",
        fontsize=7.5,
        ha="center",
    )
    fig.savefig(out / "flow-boundary-timeline.pdf")
    plt.close(fig)
    print("Generated both empirical figures:", out)


if __name__ == "__main__":
    main()
