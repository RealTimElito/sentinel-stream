# Limitations

`production_ready` is false. Scorecard gates (recall at least 95%, precision at least 90%, false-positive rate at most 1%) are not claimed. No model is selected by mean recall. Thresholds in these notes were frozen before the test fold was scored. They were not retuned on test folds.

## What the export cannot support

CIC-IDS2017's MachineLearningCSV export has no source address, destination address, source port, protocol, or packet timestamp. Destination port is present. A with-port number is reported only next to the no-port pair. Host graphs, beacon timing, and a second Bot episode cannot be measured from this export. Those gaps are why the metadata-rich dataset protocol exists. This note does not start a capture and does not authorize a purchase.

Feature extraction for these tables did not request Friday morning index 78426 and did not open Friday DDoS, Infiltration, or PortScan. The historical inventory pass did open Infiltration and PortScan to count labels, and the older calendar index did read Friday morning and Friday DDoS to place the split. Current inventory and indexing do not repeat those reads. The sealed validation file and the historical tabular and deployable comparison files were not rewritten.

## Detection results that stay negative

Friday pre-holdout training contains zero of the 122 development Bot rows, and all 122 sit in that fold's test. Recall at the frozen 0.1% and 1% false-positive targets is 0 for histogram gradient boosting, XGBoost, extra trees, and logistic regression, with and without destination port.

No non-port runtime contract feature separates Bot at those frozen targets. Destination-port rarity recalls about 34.4% of Bot rows only at about 10.85% false-positive rate.

Showing a model the earlier 87 Bot rows and scoring the later 35 groups measures capacity inside one Friday episode. It is not evidence of a second episode and it is not a deployable Bot detector.

Isolation forest and duration rules do not meet the false-positive targets. A 10% benign calibration shift does not survive on every transferred point. Seventy-eight-column CICFlowMeter models stay ineligible.

## Aggregates that must not be swapped

Per-fold precision, the equal-fold mean, pooled precision, and prevalence-adjusted precision are different numbers. The published XGBoost with-port prevalence-adjusted figures at 0.1% prevalence are Wednesday 19.02%, Thursday 1.52%, Friday 0%, equal-fold mean 6.85%, and pooled 11.74%. The no-port pair is Wednesday 4.41%, Thursday 0.0185%, Friday 0%, equal-fold mean 1.48%, and pooled 8.23%.

A Wednesday-only model transferred to Thursday is 1.72% at 0.1% prevalence. That transfer does not replace the Thursday per-fold figure of 1.52%.

## What was not redone

The runtime research table is the sanitized record from the earlier measurement. This branch does not refit it and does not carry the duplicate Friday scanner that measurement used. The Bot-gap analysis script is not copied. Its findings are the negative results above. Cross-capture generalization remains weak: Friday attack recall of the shared early models is 0, and Thursday recall is far below Wednesday.
