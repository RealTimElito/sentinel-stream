# Runtime feature research

Development rows only. Feature extraction for this record did not request the Friday holdout. The historical inventory pass did open Infiltration and PortScan to count labels, and the older calendar index did read Friday morning and Friday DDoS to place the split. `production_ready` is false. No model is selected on mean recall.

## Precision

Prevalence-adjusted precision at an assumed prevalence of 0.1% is

`precision(0.001) = recall * 0.001 / (recall * 0.001 + fpr * 0.999)`.

Per-capture, equal-capture mean, and pooled are different numbers. Published XGBoost with destination port, prevalence-adjusted at an assumed prevalence of 0.1% from frozen per-fold scores: Wednesday 19.02%, Thursday 1.52%, Friday 0%, equal-fold mean 6.85%, pooled prevalence-adjusted 11.74%. The no-port pair at the same prevalence is Wednesday 4.41%, Thursday 0.0185%, Friday 0%, equal-fold mean 1.48%, pooled 8.23%. Wednesday is not the overall figure. The shared-early-model table later in this note is a different aggregate: one Wednesday-trained model applied to Thursday. Its Thursday with-port figure rounds to 1.72%. That transfer does not replace the per-fold Thursday figure of 1.52%.

## Preserved negatives

Friday Bot recall of every published deployable model is 0 at the frozen 0.1% and 1% false-positive targets, for histogram gradient boosting, XGBoost, extra trees, and logistic regression, with and without destination port. All 122 development Bot rows are in the Friday pre-holdout test and none are in that fold's training side. A model shown the earlier 87 Bot rows recalls the later 35 groups from the same Friday episode (full HGB recall 1.0 at 0.1% FPR). That is not a second episode and it is not a deployable Bot detector. The capacity fit was not rerun. No non-port runtime contract feature separates Bot at a frozen low false-positive rate. Destination-port rarity recalls about 34.4% only at about 10.85% false-positive rate, so it misses the frozen targets. Isolation forest and the earlier duration rules do not meet the false-positive targets. 78-column CICFlowMeter models stay ineligible. `production_ready` stays false. Scorecard gates are not claimed. Thresholds were not retuned on test folds.

## This measurement

Kept Bot rows: 122. Friday fold train/calibration/test Bot rows: 0/0/122.

Any runtime feature other than destination port separates Bot at a frozen low FPR: False. Numeric destination-port tail separates Bot: False. Port-rarity score separates Bot: False.

The 10% benign calibration shift survives on every transferred point: False (45 of 96). 45 points already meet the destination false-positive target before the shift, and the shift breaks 0 of those.

Independent contract parity maximum absolute difference: 0.0.

## Shared early model at the 1% target

One model per family is fit on the Wednesday-late training rows. The threshold is frozen on that fold's earlier-block calibration and applied to Wednesday, Thursday, and Friday pre-holdout. Recall is attack recall. Bot recall is separate. FPR is the test rate.

| Model | Port | Capture | Recall | FPR | Bot recall | Precision at 0.1% |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| hist_gradient_boosting | yes | wednesday_late | 0.9603 | 0.0025 | n/a | 0.2742 |
| hist_gradient_boosting | yes | thursday_web | 0.0521 | 0.0040 | n/a | 0.0130 |
| hist_gradient_boosting | yes | friday_pre_holdout | 0.0000 | 0.0061 | 0.0000 | 0.0000 |
| xgboost | yes | wednesday_late | 0.9786 | 0.0042 | n/a | 0.1902 |
| xgboost | yes | thursday_web | 0.0833 | 0.0048 | n/a | 0.0172 |
| xgboost | yes | friday_pre_holdout | 0.0000 | 0.0070 | 0.0000 | 0.0000 |
| extra_trees | yes | wednesday_late | 0.7768 | 0.0006 | n/a | 0.5655 |
| extra_trees | yes | thursday_web | 0.0088 | 0.0028 | n/a | 0.0031 |
| extra_trees | yes | friday_pre_holdout | 0.0000 | 0.0045 | 0.0000 | 0.0000 |
| logistic_regression | yes | wednesday_late | 0.0414 | 0.0256 | n/a | 0.0016 |
| logistic_regression | yes | thursday_web | 0.0000 | 0.0113 | n/a | 0.0000 |
| logistic_regression | yes | friday_pre_holdout | 0.0000 | 0.0124 | 0.0000 | 0.0000 |
| hist_gradient_boosting | no | wednesday_late | 0.7837 | 0.0173 | n/a | 0.0435 |
| hist_gradient_boosting | no | thursday_web | 0.0005 | 0.0053 | n/a | 0.0001 |
| hist_gradient_boosting | no | friday_pre_holdout | 0.0000 | 0.0054 | 0.0000 | 0.0000 |
| xgboost | no | wednesday_late | 0.7671 | 0.0166 | n/a | 0.0441 |
| xgboost | no | thursday_web | 0.0005 | 0.0051 | n/a | 0.0001 |
| xgboost | no | friday_pre_holdout | 0.0000 | 0.0054 | 0.0000 | 0.0000 |
| extra_trees | no | wednesday_late | 0.1922 | 0.0063 | n/a | 0.0299 |
| extra_trees | no | thursday_web | 0.0000 | 0.0019 | n/a | 0.0000 |
| extra_trees | no | friday_pre_holdout | 0.0000 | 0.0025 | 0.0000 | 0.0000 |
| logistic_regression | no | wednesday_late | 0.0023 | 0.0257 | n/a | 0.0001 |
| logistic_regression | no | thursday_web | 0.0000 | 0.0072 | n/a | 0.0000 |
| logistic_regression | no | friday_pre_holdout | 0.0000 | 0.0073 | 0.0000 | 0.0000 |

Equal-capture means of the 0.1% prevalence-adjusted precision for that shared threshold are in the JSON under `precision_at_1pct_*`. They are not the published Wednesday 19.02% figure.

## Official Friday-fold Bot recall

These models use the Friday fold's own training rows and its own calibration. Test labels do not choose the threshold.

| Model | Port | Target | Bot recall | Attack recall | FPR | Meets FPR |
| --- | --- | --- | ---: | ---: | ---: | --- |
| hist_gradient_boosting | yes | 0.1pct | 0.0000 | 0.0000 | 0.0014 | False |
| hist_gradient_boosting | yes | 1pct | 0.0000 | 0.0000 | 0.0018 | True |
| xgboost | yes | 0.1pct | 0.0000 | 0.0000 | 0.0016 | False |
| xgboost | yes | 1pct | 0.0000 | 0.0000 | 0.0020 | True |
| extra_trees | yes | 0.1pct | 0.0000 | 0.0000 | 0.0018 | False |
| extra_trees | yes | 1pct | 0.0000 | 0.0000 | 0.0023 | True |
| logistic_regression | yes | 0.1pct | 0.0000 | 0.0000 | 0.0007 | True |
| logistic_regression | yes | 1pct | 0.0000 | 0.0000 | 0.0106 | False |
| hist_gradient_boosting | no | 0.1pct | 0.0000 | 0.0000 | 0.0005 | True |
| hist_gradient_boosting | no | 1pct | 0.0000 | 0.0000 | 0.0005 | True |
| xgboost | no | 0.1pct | 0.0000 | 0.0000 | 0.0004 | True |
| xgboost | no | 1pct | 0.0000 | 0.0000 | 0.0004 | True |
| extra_trees | no | 0.1pct | 0.0000 | 0.0000 | 0.0011 | False |
| extra_trees | no | 1pct | 0.0000 | 0.0000 | 0.0024 | True |
| logistic_regression | no | 0.1pct | 0.0000 | 0.0000 | 0.0004 | True |
| logistic_regression | no | 1pct | 0.0000 | 0.0000 | 0.0059 | True |

Holdout requested: false. Friday morning maximum row index read: 78425.
