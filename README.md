# Capture boundaries in flow-based intrusion detection

Reproducibility materials for **An Empirical Audit of Capture-Boundary Effects in Flow-Based Intrusion Detection**.

N. Marline Joys Kumari, Lalfakzuala, and Lalhruaizela Chhangte

Department of Computer Science and Engineering, National Institute of Technology Mizoram

Corresponding author: [Lalhruaizela Chhangte](mailto:lalhruaizela.cse@nitmz.ac.in)

This study examines whether splitting a packet capture into files changes flow records and detection decisions. The same packets enter each comparison in the same order. You can reproduce the reported counts and plots from the saved observations without downloading raw traffic or using a GPU.

## Reproduce the results

Use Linux and Python 3.12. Run these commands in a terminal.

```bash
git clone https://github.com/netaimllab/cap_bound_id.git
cd cap_bound_id
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python scripts/reproduce.py --output results
.venv/bin/python scripts/plot_results.py --output plots
```

Use new output directories each time. Keep Python assertions enabled because the scripts use them to check the results. The analysis verifies file hashes before loading the supplied model. Only load model files from a trusted source.

Open `results/verification.json`. The primary comparison should show **43 changed decisions among 609,601 eligible test groups**. [VALIDATION.md](VALIDATION.md) explains the other checks.

## What the study compares

A flow exporter summarizes packets as flow records. We compare three ways of running the exporter.

| Mode | How the exporter processes a capture |
|---|---|
| W | One exporter reads the whole capture. |
| I | A new exporter starts for each file. |
| C | One exporter reads all files in order and keeps its state between files. |

A flow can split into several records when the exporter restarts. We group records by shared packets so that we can compare the same traffic in each mode.

The original study uses seven IoT-23 captures and 13 processing conditions. We use three random forests and one logistic regression model. The primary comparison uses the random forest trained with seed 17 (`rf-17`). It compares W with I at five-minute intervals, starting the first new file five minutes after the first packet (`I_300s_p0`).

The targeted follow-up uses the complete records from two other captures, M44 and H5. It compares W with I and C using five-minute files. Its groups are formed and analyzed separately.

## Find a result

The analysis writes tables to `results/`. The plotting script writes figures to `plots/`. [The conditions file](manifests/conditions.json) lists the settings in Table 1.

| Manuscript result | Generated output |
|---|---|
| Table 2: original capture coverage | `coverage.csv` (original rows) |
| Table 3: primary group decisions | `all-condition-counts.csv` (original, `rf-17`, `I_300s_p0`) |
| Table 4: positive native records | `native-record-counts.csv` |
| Table 5: targeted prefix decisions | `all-condition-counts.csv` (targeted, all four models, `I_300s_p0`) |
| Figure 2: recorded flow lifetimes | `flow-boundary-timeline.pdf` |
| Figure 3: targeted score changes | `targeted-alert-changes.pdf` |
| Groups spanning a file boundary | `boundary-exposure.csv` |
| Changed groups and missed M21 groups | `changed-group-traces.csv`, `missed-conversation-characteristics.csv` |

The boundary analysis uses packet positions to identify groups that span more than one five-minute file. We examined this subset after seeing the original results. In the original test set, these 10,417 groups matched the groups with a whole-capture flow crossing a five-minute boundary. They include all 43 changed decisions.

## Optional bootstrap intervals

To recompute the primary intervals, run the first command. To recompute all 24 comparisons of independent processing with W, run the second command instead.

```bash
.venv/bin/python scripts/reproduce.py --bootstrap primary --output results-primary-bootstrap
.venv/bin/python scripts/reproduce.py --bootstrap all --output results-all-bootstrap
```

Each comparison uses 2,000 bootstrap samples. The procedure resamples captures and then network tuples within each sampled capture. Groups with the same tuple stay together. Only three test captures contribute, so the intervals are descriptive. Recomputing all intervals takes longer than checking the counts.

## Data files

- [Capture sources](manifests/captures.json) give the URLs, byte counts and SHA-256 hashes. H4 has separate hashes for the compressed and expanded files. M44 and H5 end with incomplete records. Their analysis files omit the final 7 and 156 bytes, respectively, and keep all complete records unchanged.
- [Processing conditions](manifests/conditions.json) list the modes and file intervals. In a condition name, `p0` places the first cut after a full interval and `p0_5` after half an interval. Both start from the first packet.
- The `*-shards.json` files in [manifests/](manifests/) list the packet ranges and hashes for each nonempty file. Packet positions start at zero and include unsupported packets. Each range includes its start and excludes its end.
- [data/groups/](data/groups/) includes eligible and excluded groups. A group is eligible if its packet alignment is valid and its label is benign (0) or malicious (1). A label of −1 means unknown or conflicting. The `label_zero` field uses zero time tolerance. Tuple ranks preserve the order of network tuples within each capture without storing endpoint addresses.
- [data/packets/](data/packets/) stores arrays indexed by packet position. A `group_id` of −1 means that no group was assigned. Join packets to groups by capture and group ID, then filter on `eligible`.
- [data/scores/](data/scores/) stores the W score for each eligible test group. The changes files store only scores that differ from W at the bit level. If there is no change entry, use the W score. A score at or above the [model threshold](manifests/models.json) gives a positive decision.
- `data/native-record-counts.parquet` counts flow records and model-positive records for the original primary comparison. Several records can belong to the same group. These counts do not measure incidents or notifications.
- [data/cases/](data/cases/) contains the flow timeline, native features and packet memberships used to check individual cases. [models/](models/) contains the four fitted classifiers. [expected/](expected/) contains the reference results.

## Optional tests and extraction from raw captures

Install the additional packages in the same environment and run the tests.

```bash
.venv/bin/python -m pip install -r requirements-extraction.txt
.venv/bin/python -m pytest -q
```

For a new extraction, choose the original study, the targeted follow-up or both. The downloads require several gigabytes. Allow additional space for the split files and extracted flows. Use a new run ID for each attempt.

```bash
.venv/bin/python scripts/acquire.py --study original
.venv/bin/python scripts/rerun.py --study original --run-id original-reproduction-001
.venv/bin/python scripts/acquire.py --study targeted
.venv/bin/python scripts/rerun.py --study targeted --run-id targeted-reproduction-001
```

`acquire.py` downloads the captures and connection logs, checks the hashes and prepares the exact input files. `rerun.py` processes these files offline with NFStream and applies the saved models and thresholds. It writes results under `runs/original/<run-id>/` or `runs/targeted/<run-id>/`. This workflow does not retrain the models.

## Interpretation and reuse

Training and calibration used whole-capture flows. The study cannot separate the effects of fragmentation from those of using different processing methods for training and testing. Group coverage was about 68% for H4 and 65% for H5. Malicious-packet retention ranged from about 52% to 65% in M3, M20 and M21. The targeted analysis had only three eligible malicious groups. These examples do not establish that file rotation generally reduces detection accuracy.

Sebastian Garcia, Agustin Parmisano and Maria Jose Erquiaga provided [IoT-23](https://doi.org/10.5281/zenodo.4743746). The dataset and NFStream retain their upstream terms. This repository does not redistribute raw captures or connection logs. No license has been assigned to the authors' code or derived materials.
