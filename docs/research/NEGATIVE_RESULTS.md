# Negative results for the paper

These figures were already measured. This note does not refit them, does not open Friday morning index 78426 onward, and does not open Friday DDoS, Infiltration, or PortScan. `production_ready` stays false. The scorecard gates are not claimed.

## Friday Bot

The development population contains 122 Bot rows. All 122 are in the Friday pre-holdout test. That fold's training side contains none.

Friday Bot recall is 0 at every frozen false-positive target (0.01%, 0.1%, 0.5%, and 1%) for every runtime model: histogram gradient boosting, XGBoost, extra trees, and logistic regression, each with destination port and each without it. The test fold for those scores has 122 attack rows, and the Bot category inside it has 122 rows.

A model shown the earlier 87 Bot rows can recall the later 35 groups of the same Friday episode. Histogram gradient boosting recall on that within-episode split is 1.0 at the 0.1% target. That split is one episode. It is not a second episode, and it is not a deployable Bot detector.

## Destination port and Wednesday DoS

Destination port moves Wednesday attack recall. The Wednesday late block's attack mass is the DoS family. On the shared early model, at the frozen 1% target, removing destination port changes `wednesday_late` attack recall and false-positive rate:

| Model | With port recall | With port FPR | Without port recall | Without port FPR |
| --- | ---: | ---: | ---: | ---: |
| Histogram gradient boosting | 0.9603 | 0.0025 | 0.7837 | 0.0173 |
| XGBoost | 0.9786 | 0.0042 | 0.7671 | 0.0166 |
| Extra trees | 0.7768 | 0.0006 | 0.1922 | 0.0063 |
| Logistic regression | 0.0414 | 0.0256 | 0.0023 | 0.0257 |

Those rows are attack recall. They are not a per-class DoS table with Heartbleed removed, and they are not a scorecard pass.

The same port feature is not a Bot detector. Destination-port rarity recalls 42 of 122 Bot rows (34.4%) at a false-positive rate of 10.85% (8396 of 77373 benign rows). That rate misses the 0.1% and 1% targets. No non-port runtime contract feature separates Bot at those frozen targets.

## Live path and other corpora

A 78-column CICFlowMeter model is a research reference. The live contract refuses that schema. Those columns are not emitted by the live path, so the 78-column scores are not a deployable result.

IoT-23 original pcaps cannot emit either contract schema. The labeled file is a Zeek `conn.log`, and Zeek payload byte counts are not on-wire packet length. The CTU-13 truncated mixed pcaps cannot emit the contract from the stated prefix: TCP 54, UDP 42, and ICMP 66 starting bytes are captured length, and survival of the pre-truncation original length is not stated. Neither corpus has been fetched. Neither is scored here.

## Precision aggregates that stay separate

Prevalence-adjusted precision for XGBoost with destination port, at an assumed prevalence of 0.1% and the frozen 1% false-positive target:

| Aggregate | Wednesday | Thursday | Friday | Equal-fold mean | Pooled |
| --- | ---: | ---: | ---: | ---: | ---: |
| Per-fold prevalence-adjusted | 19.02% | 1.52% | 0% | 6.85% | 11.74% |
| Wednesday-only model transferred | 19.02% | 1.72% | 0% |  |  |

The equal-fold mean is 6.85%. The Wednesday-model transfer applied to Thursday is 1.72% (unrounded `0.017160428367940447`). The Thursday per-fold figure is 1.52%. Each number keeps its own name.

The paired schema without destination port, same threshold and 0.1% prevalence, is Wednesday 4.41%, Thursday 0.0185%, Friday 0%, equal-fold mean 1.48%, and pooled 8.23%.
