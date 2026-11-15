# Capture-boundary intrusion-detection audit

Reproducibility materials for **An Empirical Audit of Capture-Boundary Effects in Flow-Based Intrusion Detection**.

N. Marline Joys Kumari, Lalfakzuala, and Lalhruaizela Chhangte

Department of Computer Science and Engineering, National Institute of Technology Mizoram

Contact: dt23cs010@nitmz.ac.in

## Scope

The original study uses seven IoT-23 captures, thirteen processing conditions and four fixed classifiers. The primary comparison is independent five-minute extraction against whole-capture extraction, using RF seed 17. A separate targeted evaluation uses two complete-record prefixes and three processing conditions. Its groups are constructed separately. The two cohorts are analysed separately.

The archive contains complete eligibility manifests, packet-ordinal mappings, exact source identifiers, losslessly stored group scores, fixed models, case-level feature and membership evidence, and analysis code. It reconstructs the reported counts and coverage without downloading traffic. Raw re-extraction requires the specified public captures, connection logs and NFStream. Raw traffic is obtained separately.

## Installation and result reconstruction

Use Python 3.12 on Linux. No GPU is needed. Clone the repository, or extract a release archive and enter its directory:

```bash
git clone https://github.com/netaimllab/cap_bound_id.git
cd cap_bound_id
```

Then install the analysis dependencies and reconstruct the results:

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python scripts/reproduce.py --output results
.venv/bin/python scripts/plot_results.py --output plots
```

The plotting command recreates the two empirical figures from the exact saved features and recorded flow timestamps. The schematic framework is included with the manuscript source.

The analysis verifies file checksums, reconstructs coverage and decision counts, and rechecks changed groups from their packet memberships and native features. The original primary comparison has 43 changes among 609,601 eligible test groups. `VALIDATION.md` records the complete checks and their scope.

The following files map the reconstructed results to the manuscript. Result files are written under `results/`, and figures under `plots/`. Table 1 lists the processing conditions recorded in `manifests/conditions.json`.

| Manuscript result | Generated output |
|---|---|
| Table 2: original capture coverage | `coverage.csv` (original rows) |
| Table 3: primary group decisions | `all-condition-counts.csv` (original, RF-17, I_300s_p0) |
| Table 4: positive native records | `native-record-counts.csv` |
| Table 5: targeted prefix decisions | `all-condition-counts.csv` (targeted, I_300s_p0) |
| Figure 2: recorded flow lifetimes | `flow-boundary-timeline.pdf` |
| Figure 3: targeted score changes | `targeted-alert-changes.pdf` |
| Boundary-exposure stratum | `boundary-exposure.csv` |
| Changed groups and missed conversations | `changed-group-traces.csv`, `missed-conversation-characteristics.csv` |

`verification.json` records the checks performed. Boundary exposure is reconstructed from packet ordinals and shard bounds. For this cohort, the exposed groups match those containing a whole-capture native flow that crosses a boundary, as checked against the original extraction. Output directories must be new to avoid replacing prior results.

To recompute the descriptive capture/tuple bootstrap intervals:

```bash
.venv/bin/python scripts/reproduce.py --bootstrap primary --output results-primary-bootstrap
.venv/bin/python scripts/reproduce.py --bootstrap all --output results-all-bootstrap
```

The primary option uses 2,000 replicates for the primary comparison. The all option recomputes the 24 independent-processing comparisons, each with 2,000 replicates. This takes substantially longer than count reconstruction. The original capture order and within-capture tuple order are preserved. Three held-out captures provide descriptive uncertainty, not a deployment-level population estimate.

## Data definitions

- `manifests/captures.json` identifies every source capture, role, URL, downloaded SHA-256 and byte count. For H4, downloaded compressed bytes and expanded analysis bytes have separate hashes. For M44 and H5, exact prefix lengths, hashes, record counts and excluded terminal bytes are recorded. Prefixes retain every complete record unchanged; they omit 7 and 156 incomplete terminal bytes, respectively.
- `manifests/conditions.json` separates the thirteen original arms from the three targeted arms. W is whole-capture extraction. I starts a new exporter per shard. C gives the ordered shards to one exporter. Names encode interval seconds and phase; `p0_5` denotes half-phase. At phase zero the first cut is one full interval after the first packet; at half-phase it is half an interval after it.
- `manifests/*-shards.json` records the exact half-open packet-ordinal bounds and content hashes of every nonempty shard. Packet ordinals start at zero and count all source records, including unsupported packets.
- `data/groups/<capture>.parquet` includes every common group, including excluded groups. `eligible` requires `eligible_alignment` and label 0 or 1. Label 0 is benign, 1 malicious, and -1 unknown or conflicting. `label_zero` is the zero-tolerance label. `packets`, `wire_bytes`, `duration_ns` and `whole_native_flows` describe the group. The tuple-cluster value is a capture-local integer rank in the original lexicographic order, preserving the resampling partition without retaining endpoint strings.
- `data/packets/<capture>.npz` contains equal-length arrays indexed by original packet ordinal. `group_id` is the whole-capture component ID, or -1 if unmapped. `supported` identifies traffic supported by attribution. `label` and `label_zero` are inherited connection-log labels. Membership in a group alone does not imply eligibility: join to the group manifest and filter `eligible`.
- `data/scores/*-baseline.parquet` stores each eligible test group's exact float64 whole-capture score. The paired `*-changes.parquet` contains only arm scores whose float64 bit patterns differ from baseline. An absent row means exactly the same baseline score, not a missing observation. Decisions use `score >= threshold`; thresholds are in `manifests/models.json`. Logistic scores use fixed-order coefficient accumulation.
- `data/native-record-counts.parquet` contains RF-17 native-flow and model-positive record counts for W, I and C in the original primary cohort. These are records, not incident or analyst-notification counts.
- `data/cases/` contains a recorded flow timeline, exact native features and packet memberships for the primary changed groups. `models/` contains the four fitted pipelines with original weights. Load only checksum-verified files from this archive.
- `expected/` contains reference aggregate reports for checking reconstructed results. They also document packet attribution and native-flow continuity checks from the original extraction.

## Optional extraction and regression tests

Install the native exporter and test dependencies:

```bash
.venv/bin/python -m pip install -r requirements-extraction.txt
.venv/bin/python -m pytest -q
```

This route reads only offline PCAP inputs. The original and targeted inputs require several gigabytes, and sharding and extraction need additional disk space. The pipeline checks space before writing shards. It preserves failed runs; use a new run ID after any source, configuration or environment change.

```bash
.venv/bin/python scripts/acquire.py --study original
.venv/bin/python scripts/rerun.py --study original --run-id original-reproduction-001
.venv/bin/python scripts/acquire.py --study targeted
.venv/bin/python scripts/rerun.py --study targeted --run-id targeted-reproduction-001
```

The acquisition script enforces the published hashes and exact prefix byte boundaries. The extraction code retains the original NFStream settings, attribution rules, label matching and common-group construction. Re-extraction evaluates the archived fitted models at the archived thresholds. Training and calibration implementations in `src/captureids/models.py` and `cli.py` support separate refitting experiments.

Fresh extraction outputs appear under `runs/original/<run-id>` and `runs/targeted/<run-id>`. Validation covers saved-data reconstruction, regression tests, case-level score and membership replay, figure reconstruction, and synthetic end-to-end extraction. The full nine-capture extraction was not repeated for this release. Native-library or dependency changes can affect a fresh extraction and should be reported with the new run.

## Interpretation and reuse

Training and calibration use whole-capture flows. The observations do not separate representation mismatch from other effects of fragmentation. Group coverage is approximately 68% for H4 and 65% for H5. Malicious-packet retention is approximately 52–65% in M3, M20 and M21. Unknown labels are never converted to benign labels. The targeted malicious cohort contains three eligible groups. These conditional examples do not establish that rotation generally reduces detection accuracy.

IoT-23 is credited to Sebastian Garcia, Agustin Parmisano and Maria Jose Erquiaga: https://doi.org/10.5281/zenodo.4743746. The dataset and NFStream retain their upstream terms. No raw captures or connection logs are redistributed here. A license for the authors' code and derived materials has not yet been assigned.
