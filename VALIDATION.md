# Validation with the saved observations

Run the commands in the [README](README.md) and compare `results/verification.json` with the counts below.

| Check | Expected result |
|---|---:|
| Capture manifests and packet mappings | 9 captures |
| Comparisons by model, condition and test capture | 160 |
| Eligible test groups in the original study | 609,601 |
| Changed decisions in the original primary comparison | 43 |
| Groups spanning a five-minute boundary in that comparison | 10,417 |
| Changed decisions outside those groups | 0 |
| Changed groups checked across both studies | 48 |
| Packet membership checks across W, I and C | 144 |
| Native feature rows with bitwise matching random forest scores | 520 |

The 48 groups include 43 from the original comparison and five from the targeted follow-up. Each group has three packet membership checks. The two studies have separate denominators.

The default analysis checks the counts without recomputing bootstrap intervals. With `--bootstrap primary`, the script checks the primary intervals against the saved results using 2,000 samples. Use `--bootstrap all` for all 24 independent-processing comparisons.

The 23 regression tests cover packet attribution, alignment, input size limits and logistic regression scoring. A separate end-to-end check used synthetic traffic. The saved-data checks do not repeat the extraction of the seven original captures and two targeted prefixes.
