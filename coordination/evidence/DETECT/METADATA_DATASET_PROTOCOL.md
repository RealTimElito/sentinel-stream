# Protocol for a future metadata-rich dataset

This protocol is a requirement for a later dataset. It does not buy data, start a capture, or open the CIC-IDS2017 holdout. `production_ready` stays false.

CIC-IDS2017 cannot host the claim this protocol describes. The export has no source address, destination address, source port, protocol, or packet timestamp. Destination port is present. A with-port result is always paired with the no-port contract. Histogram Shannon entropy is not the contract's Gaussian differential entropy.

## Fields and units

A future dataset needs one row per closed flow, plus the packets or the aggregates below. Missing values are rejected. They are not filled.

| Field | Unit | Role |
| --- | --- | --- |
| Start time | seconds | Orders the split. Not a model feature by itself. |
| End time or duration | seconds | Duration. Live timestamps are already seconds. |
| Source address | IP string | Group identity. Not required as a model feature. |
| Destination address | IP string | Group identity. |
| Source port | integer 0..65535 | Group identity. Omitted from the paired no-port feature set. |
| Destination port | integer 0..65535 | Optional feature. The no-port pair drops it. |
| Protocol | IANA number | Group identity. |
| Forward and backward packet counts | counts | `log1p` features. |
| Forward and backward byte counts | bytes | `log1p` features. |
| Mean inter-arrival time | seconds | `log1p` feature. |
| Packet-length mean | bytes | `log1p` feature. |
| Packet-length sample variance | bytes squared, divisor n-1 | Gaussian differential entropy `0.5 * ln(2 * π * e * σ²)` nats. Variance 0 is 0. |
| Label | stable string | `BENIGN` or an attack name. `Bot` stays its own name. |
| Capture or site id | string | Block identity. A whole unseen site can be an environment holdout. |

Direction ratios are forward packets over all packets, and forward bytes over all bytes. Zero total bytes has byte ratio 0. A flow with no packets is rejected.

## Split rules

1. Order rows by capture calendar, then by start time. Do not invent timestamps when the export has none.
2. Group key includes capture, the address pair, protocol, and the exact ports. A group takes its earliest block and is not split across train, calibration, and test.
3. Train uses only earlier blocks than calibration. Calibration uses only earlier blocks than the test block it serves.
4. Fit does not read test labels. The threshold is the lowest score whose calibration benign false-positive rate is at most the target. Targets are 0.01%, 0.1%, 0.5%, and 1%. If `benign_count * target < 1`, the target is not estimable.
5. A test meets a target when its empirical false-positive rate exceeds the target by at most one benign row.
6. Every with-port model has a no-port pair trained and thresholded the same way. Mean recall is not a selection rule.
7. Precision at a scenario prevalence `pi` is `recall * pi / (recall * pi + fpr * (1 - pi))`. Report per-capture, the unweighted mean of those captures, the pooled rate on concatenated captures, and the prevalence-adjusted value as four different numbers. A single capture is not the overall figure.
8. A small calibration shift drops every 10th calibration benign row in time order and refreezes the threshold. The shifted threshold is applied to the other captures without refitting.

## Holdout rule

Before any fit, seal a final time span and at least one whole site that never enters development. Do not score, train on, or request those records. Do not retune on a sealed validation sample or a reserved calibration sample. A development measurement is not a holdout measurement.

## What counts as a Bot claim

All of the following are required. Missing any one of them, the result stays a negative or an incomplete measurement.

1. At least one Bot row is in the training side of the split that is being claimed. Bot rows that exist only in the test do not support a detection claim.
2. The threshold was frozen on calibration benign scores before test scores were used.
3. Bot recall is reported on its own, not only as part of pooled attack recall.
4. The test false-positive rate meets the pre-specified target.
5. The no-port pair is reported at the same target.
6. The pre-specified calibration shift still meets that false-positive target on the captures the threshold is applied to.
7. Precision is named as per-capture, equal-capture mean, pooled, or prevalence-adjusted.
8. The model uses only features the deployment path can emit. A 78-column CICFlowMeter model is not eligible.

Isolation on duration, a one-class model, or a port rule can be reported. None of them becomes a Bot claim unless the eight conditions hold. A model that recalls Bot only after it has been shown earlier Bot rows is a capacity note, not a deployment result, when the real split has no Bot in training.

## CIC-IDS2017 development evidence this protocol does not replace

On the authorized development rows, every Bot row sits in the Friday pre-holdout test and none sit in that fold's training side. Friday Bot recall of the deployable models at the frozen low false-positive targets is 0. That negative result stays. It is not a reason to open Friday morning from row 78426, Friday DDoS, Infiltration, or PortScan.
