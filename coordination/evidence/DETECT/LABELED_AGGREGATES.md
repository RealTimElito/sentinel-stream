# Labeled precision aggregates

These figures were not refit for this note. Per-fold, equal-fold mean, pooled, and prevalence-adjusted are different aggregates. A Wednesday-only model transferred onto another capture is a fifth aggregate. Mean recall is not a selection rule. `production_ready` is false.

Prevalence-adjusted precision at an assumed prevalence of 0.1% is

`precision(0.001) = recall * 0.001 / (recall * 0.001 + fpr * 0.999)`.

The per-fold and pooled rows below are the published XGBoost figures recomputed from frozen scores. The transfer row is the shared early model: one model fit on Wednesday-late training rows, threshold frozen on that fold's calibration, then applied to Thursday. The transfer does not replace the Thursday per-fold figure.

## XGBoost with destination port, prevalence-adjusted at 0.1%

| Aggregate | Wednesday | Thursday | Friday | Equal-fold mean | Pooled |
| --- | ---: | ---: | ---: | ---: | ---: |
| Per-fold prevalence-adjusted | 19.02% | 1.52% | 0% | 6.85% | 11.74% |
| Wednesday-only model transferred | 19.02% | 1.72% | 0% |  |  |

The transferred Thursday value is 1.72% (unrounded 0.017160428367940447 at the frozen 1% false-positive target). It is not the per-fold Thursday value of 1.52%.

## XGBoost without destination port, prevalence-adjusted at 0.1%

| Aggregate | Wednesday | Thursday | Friday | Equal-fold mean | Pooled |
| --- | ---: | ---: | ---: | ---: | ---: |
| Per-fold prevalence-adjusted | 4.41% | 0.0185% | 0% | 1.48% | 8.23% |

Destination port stays authorized only with this no-port pair beside it.

## Friday Bot, frozen thresholds, not a claim

All 122 development Bot rows are in the Friday pre-holdout test. That fold's training side has zero Bot rows. Recall at the frozen 0.1% and 1% false-positive targets is 0 for histogram gradient boosting, XGBoost, extra trees, and logistic regression, with and without destination port.

No non-port runtime contract feature separates Bot at a frozen low false-positive rate. Destination-port rarity recalls 42 of 122 rows (34.4%) at a false-positive rate of 10.85% (8396 of 77373 benign rows). It does not meet the 0.1% or 1% targets.

A model shown the earlier 87 Bot rows can recall the later 35 groups. Those groups are the rest of the same Friday episode. That capacity note was not rerun here. It is not a second episode and it is not a deployable Bot detector.

Isolation forest and duration rules do not meet the false-positive targets.

Independent contract parity, reference versus the production builders on synthetic packets, has maximum absolute difference 0. The reference does not call the production log1p, microsecond, variance, or Gaussian-entropy helpers. Variance 0 is entropy 0. The Gaussian entropy is `0.5 * ln(2 * π * e * σ²)`.
