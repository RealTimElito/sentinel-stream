# Preregistered evaluation

Frozen 2026-12-18, before any new corpus is acquired. This note does not fetch a dataset, fit a model, score a row, or open Friday morning index 78426 onward, Friday DDoS, Infiltration, or PortScan.

`eval/cicids2017_validation.json` stays byte-identical. Its SHA-256 is `0d4ce12f8de1bfca4dd403c3b7c0f8386f5dd39ecd1121a546d3de6fba194a0d`.

The dataset qualification, the packet qualification, and the reproducibility pins already on this commit stay as written. This note freezes the comparison that a later corpus is allowed to use. Changing a frozen item is a new preregistration, written before that corpus is acquired.

## Frozen acceptance rule

A result does not claim the scorecard gates, and `production_ready` stays false.

The scorecard gates are recall at least 95%, precision at least 90%, and false-positive rate at most 1%. A later corpus, a higher recall, a met numeric gate, or a selected family does not set `production_ready` true and does not close a scorecard row. Mean recall is not a selection rule. The published ordering by mean recall is a historical listing. It is not the rule for a later corpus.

## Model families

The comparison is these four families, each fit twice, once with destination port and once without:

| Family | Frozen constructor, measurement size |
| --- | --- |
| Histogram gradient boosting | `HistGradientBoostingClassifier(max_iter=200, learning_rate=0.08, max_depth=8, max_leaf_nodes=31, early_stopping=False, class_weight="balanced", random_state=7)` |
| XGBoost | `XGBClassifier(n_estimators=200, max_depth=6, learning_rate=0.1, subsample=0.8, colsample_bytree=0.8, objective="binary:logistic", tree_method="hist", device="cpu", n_jobs=8, random_state=7, eval_metric="logloss", verbosity=0)`, with `scale_pos_weight` equal to the training-label negative count divided by the positive count, or 1 when the training slice has no positive row |
| Extra trees | `ExtraTreesClassifier(n_estimators=100, max_depth=16, min_samples_leaf=2, max_features="sqrt", class_weight="balanced_subsample", n_jobs=8, random_state=7)` |
| Logistic regression | `LogisticRegression(C=1.0, solver="lbfgs", max_iter=400, class_weight="balanced", random_state=7)`, standardized by the mean and standard deviation of the training slice only. A zero-variance training column uses scale 1. The scaler is not fit on calibration or test rows. |

The with-port schema is `sentinel.contract.c0fa614f6027ec613980`. The no-port schema is `sentinel.contract.8d5a869048c0231fae69`. Every with-port result is reported beside the no-port pair, trained and thresholded the same way. Tiny constructors used in unit tests are not this comparison. Library pins remain scikit-learn `1.9.1` and xgboost `3.4.1` on CPU, as `docs/research/REPRODUCIBILITY.md` records. A different imported version stops before a fit.

The fit cap is 80,000 training rows. The calibration benign target is 50,000 rows when that many earlier benign rows exist. A calibration mix more than 0.02 away from that dataset's development-population prevalence is reported as unmatched. Those constants are not retuned after the corpus arrives.

## Threshold rule

Thresholds are benign quantiles on the calibration scores, frozen before any test score is computed.

The four targets are 0.01%, 0.1%, 0.5%, and 1%. For each target, the threshold is the lowest calibration score whose false-positive rate on calibration benign scores is at most the target. Test labels and test scores are not inputs. If `benign_count * target < 1`, the target is not estimable. The minimum achievable false-positive rate is `1 / benign_count`. A sealed split is not opened to collect more benign rows.

A test fold meets a target when its empirical false-positive rate exceeds the target by at most one benign row. Meeting a target is a measurement. It is not a scorecard pass.

The calibration-shift check, already registered, drops every 10th calibration benign row in time order, refreezes the threshold at the same target, and applies that threshold to the other captures without refitting. The shift does not choose a new threshold from the test fold.

## Metrics

Each figure keeps the name of the aggregate that produced it. The names are not interchangeable, and none of them is a mean-recall rank.

- Per-fold precision is TP/(TP+FP) on that fold's own class mix.
- Equal-fold mean precision is the unweighted mean of the ranking folds named before the fit. Each ranking fold counts once.
- Pooled precision sums true positives and false positives across those folds first, then applies the same definition. Larger folds weigh more.
- Prevalence-adjusted precision at a scenario prevalence `pi` is `recall * pi / (recall * pi + fpr * (1 - pi))`. `recall` and `fpr` are the class-conditional rates on the test fold at the frozen threshold. `pi` is a weight. Rows are not resampled.

The prevalence weights, written before any new corpus, are that dataset's measured development-population prevalence, 1%, 0.1%, and 2.225%. The last weight is the sealed CIC-IDS2017 validation prevalence used only as a weight. The sealed validation rows are not reread.

Recall is reported at each frozen false-positive target, including recall 0. Actual false-positive rate is reported beside the target. ROC-AUC is `sklearn.metrics.roc_auc_score` on the test fold, and it is undefined when the fold has only one class. ROC-AUC is a reported ranking number. It does not choose a family, a schema, a threshold, or an aggregate.

A transfer is a fifth aggregate. One model is fit on an earlier block, its threshold is frozen on that block's calibration, and the frozen threshold is applied to a later block. The transfer figure keeps the name of that direction. It does not replace the later block's per-fold figure. The direction is written before the fit. The direction with the higher recall is not selected afterwards.

## Confidence intervals

Intervals are computed after the threshold is frozen. They do not move a threshold, choose a family, or choose an aggregate.

Binomial rates use a 95% Wilson score interval. The normal quantile is `1.959963984540054`. Recall uses true positives over labeled attacks. Empirical precision uses true positives over predicted positives. Empirical false-positive rate uses false positives over benign test rows. The interval is absent when the trial count is 0. The reported bounds lie in `[0, 1]`.

ROC-AUC uses a 95% percentile bootstrap on the test-fold labels and scores only. The draw count is 200. The generator seed is 7. The tail probability is 0.05. A resample that is undefined or non-finite is skipped, and the used count is reported. The interval endpoints are the sorted finite draws at `floor((alpha / 2) * last)` and `ceil((1 - alpha / 2) * last)`, where `last` is the last index of those draws.

Prevalence-adjusted precision stays the point formula above. A Wilson or bootstrap interval on recall or false-positive rate is not relabeled as the adjusted-precision interval.

Intervals are per fold. An equal-fold mean of interval endpoints is not a pooled interval.

## Leakage controls

Calibration uses only observations earlier than the test fold. Train uses only observations earlier than that calibration. A later capture does not calibrate an earlier one. A filename is not a sensor start time.

Duplicate and near-duplicate keys are fit on training rows only. A later row that matches a training key stays in the test fold. That later row is not moved into training or calibration, and it is not dropped to hide the match. The already measured CIC-IDS2017 development folds keep the grouping they were published with: a near-duplicate group takes the block of its earliest row. Those folds are not redrawn onto the later-corpus rule.

On a dataset that has a 5-tuple, the group key is capture or site id, source address, destination address, protocol, source port, exact destination port, exact forward and backward packet counts, and the half-nat buckets `floor(log1p(value) * 2)` of forward bytes, backward bytes, duration, and mean inter-arrival. A non-finite or non-positive value is bucket 0. The same group does not appear in two datasets. If the key collides, the copy with the earlier sensor start time is kept and the later copy is dropped from every split before fitting. If the start times are equal, or either copy has no sensor start time, both copies are dropped and the count is recorded. A timestamp is not invented to pick a winner.

Device id, MAC address, scenario id, and TTL are not features. Source address, destination address, source port, protocol, label, and episode id are not features. Destination port is a feature only on the with-port schema. A score that collapses to device, capture, IP, MAC, TTL, or scenario id is recorded as a shortcut. It is not a detection claim.

Missing contract fields reject the row. They are not filled. A flow with no packets is rejected. Invented addresses, a zero protocol, or a zero source port are not observations.

## What a later corpus still has to clear

A new corpus is scored with this protocol only after the license, redistribution, and label-timing gates in `docs/research/DATASET_QUALIFICATION.md` are open and both schemas can be emitted from the packets. IoT-23 and the CTU-13 truncated mixed pcaps do not clear that feature gate. This note does not authorize a download.

The existing CIC-IDS2017 negatives in `docs/research/NEGATIVE_RESULTS.md` stay negatives. They are not refit, and the reserved rows are not opened to revise them.
