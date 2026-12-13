# Development-fold protocol

This protocol is frozen before any new model fit. It does not score the Friday time holdout or the sealed validation sample, and it does not retune the temporal graph network.

## Forbidden rows

The time holdout is 338,352 rows. It starts at `Friday-WorkingHours-Morning.pcap_ISCX.csv` row 78,426 (zero-based index 78426) and continues through the end of that file (rows 78426 through 191032, which is 112,607 rows) and the whole of `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` (225,745 rows). Development loaders request only rows whose index is strictly below 78426. The record at that index is not fetched and then discarded: `iter_bounded_csv_rows` stops with `itertools.islice` before the exclusive index. `cicids2017.load_selected_rows`, `compare_tabular_baselines.load_feature_matrix`, `inventory_directory`, `index_capture`, and `index_eligible_captures` use that same helper. A request for index 78426 fails before that record is fetched. A request that would open Friday DDoS, Infiltration, or PortScan fails before that capture is opened. Current inventory and indexing follow those stops. The historical inventory pass did open Infiltration and PortScan to count labels, and the older calendar index did read Friday morning, including index 78426, and Friday DDoS to place the split. Those historical reads happened. Feature extraction, training, and scoring do not repeat them. The bound is the raising iterator in `tests/test_row_boundary.py` and `tests/test_inventory_index_boundary.py`. The 112,607 figure is the count of Friday-morning rows at or after the stop. It is geometry, not a read log.

The sealed validation sample is the published 4,000-row systematic sample of the validation split. Its row-id SHA-256 is `c74c0e8330ba532ed8843e5c9ab0434370bd20593b60d8d2dc7d3349a9e8d78a`. Those ids are discarded before feature cells are parsed.

The historically reserved 2,000-row calibration sample, SHA-256 `61be6a0a5d2965b72693ca8021740c87bc2eaa85ef6da01c8e6d538eda8fb888`, is also excluded from this campaign. It is not the Friday holdout. It stays out so a new threshold is not fit on that slice.

`Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv` and `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` are environment holdouts. No data specification authorizes them as development data. Current inventory, indexing, feature extraction, training, and scoring do not open them. The historical inventory pass did open both files to count labels; that census stays in `eval/cicids2017_validation.json` and is not recomputed. Infiltration and PortScan are unevaluable.

Published geometry, from the inventory counts already on record: 2,255,674 eligible rows, train end 1,578,971, validation end 1,917,322. The holdout length is 2,255,674 minus 1,917,322.

`eval/cicids2017_validation.json` stays byte-identical to SHA-256 `0d4ce12f8de1bfca4dd403c3b7c0f8386f5dd39ecd1121a546d3de6fba194a0d`.

## Development population

Pre-holdout rows, minus the sealed validation ids and the sealed calibration ids. That is 1,911,322 rows when every published pre-holdout row is present and the two sealed sets are disjoint. The class mix is whatever those rows contain. The older 0.118 figure is the historical development-test sample, not this population, until a new run records the population prevalence.

## Grouped splits

The group key uses columns that exist: capture file, exact destination port, exact forward and backward packet counts, and half-nat buckets of forward bytes, backward bytes, flow duration, and flow inter-arrival mean. Addresses, protocol, source port, and timestamps are not invented.

A group is assigned to the block of its earliest row and is not split across train, calibration, and test. A fit cap may drop leftover rows inside a training group. Those leftovers are not moved into calibration or test.

Blocks, in capture-calendar then file order:

1. Monday
2. Tuesday
3. Wednesday development rows before the midpoint of the training-period Wednesday prefix
4. Wednesday development rows from that midpoint to the training-period end
5. The remainder of Wednesday that sits in the old validation window, excluding sealed ids
6. Thursday morning web attacks, excluding sealed ids
7. Friday morning rows before 78426, excluding sealed ids

Ranking folds, each with calibration and train drawn only from earlier blocks:

- `wednesday_late` tests block 4
- `thursday_web` tests block 6
- `friday_pre_holdout` tests block 7

`port_mod4` is not a ranking fold. Inside blocks 1 through 4, destination ports congruent to 0 mod 4 are the test partition. The other ports in those blocks supply train and calibration.

## Calibration and thresholds

Calibration is a group-preserving sample from the earlier blocks. It targets the development-population attack prevalence, with a benign target of 50,000 rows when that many benign rows exist. A fold whose achieved mix is more than 0.02 away from the population prevalence is marked unmatched. The old attack-enriched calibration slice is not reused as the threshold set.

Thresholds are frozen on calibration benign scores before any test score is computed. The four false-positive rates are 0.01%, 0.1%, 0.5%, and 1%. The chosen threshold is the lowest score whose calibration false-positive rate is at most the target. If `benign_count * target < 1`, the target is not estimable. The minimum achievable false-positive rate is `1 / benign_count`. The seal is not opened to collect more benign rows.

A test fold meets a target when its empirical false-positive rate exceeds the target by at most one benign row.

## Prevalence reweighting

Precision at a scenario prevalence `pi` is

`precision(pi) = recall * pi / (recall * pi + fpr * (1 - pi))`

`recall` and `fpr` are the class-conditional rates on the independent test fold at the frozen threshold. `pi` is a weight. Rows are not resampled, and the sealed validation sample is not reread. The scenarios are the measured development-population prevalence, 1%, 0.1%, and 2.225% (the sealed-validation prevalence used only as a weight).

## Precision aggregates

These four numbers are not interchangeable. A model is not ranked or selected by mean recall. The scorecard gates (recall at least 95%, precision at least 90%, false-positive rate at most 1%) are not claimed, and `production_ready` stays false.

- Per-fold precision is TP/(TP+FP) on that fold's own class mix.
- Equal-fold mean precision is the unweighted mean of the three ranking folds. Wednesday, Thursday, and Friday each count once.
- Pooled precision sums true positives and false positives first, so the larger folds weigh more, and then applies the same definition.
- Prevalence-adjusted precision is `precision(pi)` from each fold's own recall and empirical false-positive rate. The equal-fold mean and the pooled figure are taken separately after that.

Recomputed from the frozen scores already in `DEPLOYABLE_COMPARISON.json` for XGBoost at the frozen 1% false-positive threshold. Nothing was refit, and the sealed rows were not reread. The historical comparison file, `eval/cicids2017_tabular_baselines.json`, and `eval/cicids2017_validation.json` are not overwritten.

At an assumed prevalence of 0.1%, XGBoost with destination port:

| Aggregate | Wednesday | Thursday | Friday | Equal-fold mean | Pooled |
| --- | ---: | ---: | ---: | ---: | ---: |
| Prevalence-adjusted precision | 19.02% | 1.52% | 0% | 6.85% | 11.74% |

The per-fold figures and the 6.85% equal-fold mean match the frozen scores. The pooled figure does not equal that mean.

The paired schema without destination port, same threshold and 0.1% prevalence, is prevalence-adjusted Wednesday 4.41%, Thursday 0.0185%, Friday 0%, equal-fold mean 1.48%, pooled 8.23%. Destination port stays in the live schema. The no-port numbers stay beside it. Neither schema is selected by mean recall.

A Wednesday-only model transferred to Thursday, at the same 0.1% prevalence and the frozen 1% false-positive target, is 1.72% prevalence-adjusted precision. That transfer is not the Thursday per-fold figure of 1.52%. The 1.52% figure stays the per-fold result.

## Reproducibility tolerance

The published 80,000-row development fold is refit with `LogisticRegression(C=1.0)`. Absolute gaps against `eval/cicids2017_tabular_baselines.json` must be at most 0.005 for PR-AUC and ROC-AUC and 0.01 for precision, recall, and false-positive rate. A larger gap is a corrected measurement in a new file. The historical JSON files are not overwritten.

On scikit-learn 1.10, `alpha=1/C` matches the old `C`. The historical fit used `alpha=1.0`, which is the same penalty as `C=1.0`.

## Destination port and deployability

A with-port model is marked port-dependent when removing destination port lowers mean ranking-fold recall at 1% FPR by more than 0.10, when permuting that column on the `wednesday_late` test at the frozen 1% threshold drops recall by more than 0.10, or when recall on `port_mod4` is under half of `wednesday_late` recall at 1% FPR.

The seven historical features are `packet_count`, `total_bytes`, `duration`, `dst_port`, `entropy`, `size_mean`, and `inter_arrival_mean`. The CSV recipe is log1p of the flow totals plus the Gaussian differential entropy of Packet Length Variance. The live extractor emits a different entropy and does not put `dst_port` into the feature map. Packet Length Variance is a CSV column. Models that need CSV-only columns are not deployable.
