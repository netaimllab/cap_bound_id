# Validation

The archived observations were reconstructed in a relocated directory using Python 3.12 and the pinned dependencies.

- Nine complete group manifests and packet-ordinal mappings were checked, including excluded groups and class-specific packet-retention denominators.
- All 160 model/condition/capture comparisons matched the saved aggregate outcomes.
- The original primary comparison contained 43 changed decisions among 609,601 eligible test groups.
- All 48 primary changed groups passed 144 packet-set comparisons across whole, independent and continuous processing. Scores for their 520 native feature rows reproduced bitwise using the archived RF model.
- The primary capture/tuple bootstrap interval was recomputed with 2,000 replicates and matched the saved interval. The remaining intervals are supplied with code for optional recomputation.
- All 23 included regression tests passed. Tests exercise membership alignment, packet padding and attribution, input-size enforcement, and fixed-order logistic scoring.
- The portable raw-data workflow completed acquisition registration, audit, lossless splitting, extraction, alignment, freezing and fixed-model evaluation on synthetic traffic. Synthetic results are not research evidence. The nine real captures were not re-extracted during archive preparation.
- Both empirical figure generators were exercised with the archived observations.

NFStream can emit a Python multiprocessing warning about fork in a multithreaded process. The checked offline tests completed successfully. This archive does not establish equivalence of parallel production deployments.
