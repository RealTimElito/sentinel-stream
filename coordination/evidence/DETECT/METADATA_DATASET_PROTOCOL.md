# Protocol for a future metadata-rich dataset

This protocol is registered before any later dataset is scored. It does not buy data, start a capture, name a vendor spend, or open the CIC-IDS2017 holdout. `production_ready` stays false. Scorecard gates are not claimed.

CIC-IDS2017 cannot host the claim this protocol describes. The MachineLearningCSV export used here has no source address, destination address, source port, protocol, or packet timestamp. Destination port is present. A with-port result is always paired with the no-port contract. Histogram Shannon entropy is a different legacy quantity and must not be aliased to `packet_length_gaussian_differential_entropy_nats`. A dataset that lacks the contract fields cannot be scored as the same model.

## Provenance

Record the following before any split is drawn. A dataset that is missing one of these items is not eligible.

- Collector and site identifier, and the sensor vantage that observed the packets.
- Capture start and end on the sensor clock, with the timezone offset used for filenames. A calendar filename is not a packet timestamp.
- Label authority: who assigned `BENIGN` and `Bot`, and the episode intervals in the same clock as the packets.
- Content hash of each packet file, recorded before scoring.
- Flow identity rule: how packets were grouped, including idle and active timeouts when the live contract's 120 second idle and 5 second active limits are used.

## License

Record an explicit license, or an SPDX identifier, that permits this research use. Record it before the first split. A dataset with an unknown license is not eligible. This protocol does not select a supplier and does not authorize a purchase.

Before any file is fetched, also record the redistribution terms and the label timing: who assigned each label, and the episode intervals on the sensor clock. A missing license, an unknown redistribution term, or a label time that is only a filename blocks the fetch. Candidate names are listed in `docs/research/DATASET_QUALIFICATION.md`. That note is part of this protocol. Naming a candidate does not authorize a download.

## Feature compatibility

A row is compatible when the deployment path can emit `sentinel.flow` version `v1` for both of these schemas, and the no-port schema is trained and thresholded beside the with-port schema:

- `sentinel.contract.c0fa614f6027ec613980` (`sentinel.flow` `v1`, destination port included)
- `sentinel.contract.8d5a869048c0231fae69` (`sentinel.flow` `v1.noport`, destination port omitted)

Missing values are rejected. They are not filled. A flow with no packets is rejected. Direction ratios are forward packets over all packets, and forward bytes over all bytes. Zero total bytes has byte ratio 0.

| Field | Unit | Role |
| --- | --- | --- |
| Start time | seconds | Orders the split. Not a model feature by itself. |
| End time or duration | seconds | Duration. Live timestamps are already seconds. CICFlowMeter duration is microseconds and converts once by dividing by 1e6. |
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

The feature names that must be reproducible are `packet_count_log1p`, `total_bytes_log1p`, `fwd_packets_log1p`, `bwd_packets_log1p`, `fwd_bytes_log1p`, `bwd_bytes_log1p`, `fwd_packet_ratio`, `fwd_byte_ratio`, `duration_seconds_log1p`, `inter_arrival_mean_seconds_log1p`, `packet_length_mean_log1p`, and `packet_length_gaussian_differential_entropy_nats`, plus `dst_port` only on the with-port schema.

## Leakage controls

- The label, the episode id, and the ground-truth interval are not features.
- Do not use future flows, other captures, or the detector's own scores to assign the label.
- Duplicate and near-duplicate group keys are fit on training rows only, and a key match must not move a future observation into training or calibration. The CIC-IDS2017 development folds keep the grouping already implemented there and are not redrawn.
- Fit does not read test labels. The threshold is frozen on calibration benign scores before test scores are used.
- Do not retune thresholds on a test fold, a sealed validation sample, or a reserved calibration sample.
- Every with-port model has a no-port pair trained and thresholded the same way.
- Mean recall is not a selection rule.
- A 78-column CICFlowMeter model is not eligible. The model uses only features the deployment path can emit.

## Split rules

1. Order rows by capture order, or by an explicit time key the dataset actually has. Do not invent timestamps when the export has none.
2. Fit duplicate and near-duplicate group keys on training rows only. A key match must not move a future observation into training or calibration.
3. Calibration uses only observations earlier than the test fold, by capture order or by an explicit time key the dataset actually has, and a later capture must not calibrate an earlier one. Train uses only earlier observations than that calibration.
4. The threshold is the lowest score whose calibration benign false-positive rate is at most the target. Targets are 0.01%, 0.1%, 0.5%, and 1%. If `benign_count * target < 1`, the target is not estimable.
5. A test meets a target when its empirical false-positive rate exceeds the target by at most one benign row.
6. Precision at a scenario prevalence `pi` is `recall * pi / (recall * pi + fpr * (1 - pi))`. Report per-capture, the unweighted mean of those captures, the pooled rate on concatenated captures, and the prevalence-adjusted value as four different numbers. A single capture is not the overall figure.
7. A small calibration shift drops every 10th calibration benign row in time order and refreezes the threshold. The shifted threshold is applied to the other captures without refitting. The shift is not a license to pick a new threshold from the test fold.

## Holdout rule

Before any fit, seal a final time span and at least one whole site that never enters development. Do not score, train on, or request those records. Do not retune on a sealed validation sample or a reserved calibration sample. A development measurement is not a holdout measurement.

## What counts as a Bot claim

All of the following are required. Missing any one of them, the result stays a negative or an incomplete measurement.

1. At least one Bot row is in the training side of the split that is being claimed. Bot rows that exist only in the test do not support a detection claim.
2. The Bot rows used as evidence come from an episode that is not the scored episode. Recalling later groups from the same episode, after the model has been shown earlier rows of that episode, is a capacity note. It is not a deployable detector and it is not a second episode.
3. The threshold was frozen on calibration benign scores before test scores were used.
4. Bot recall is reported on its own, not only as part of pooled attack recall.
5. The test false-positive rate meets the pre-specified target.
6. The no-port pair is reported at the same target.
7. The pre-specified calibration shift still meets that false-positive target on the captures the threshold is applied to.
8. Precision is named as per-capture, equal-capture mean, pooled, or prevalence-adjusted.
9. The model uses only features the deployment path can emit.

Isolation on duration, a one-class model, or a port rule can be reported. None of them becomes a Bot claim unless the conditions above hold.

## What this protocol does not replace

On the authorized CIC-IDS2017 development rows, every Bot row sits in the Friday pre-holdout test and none sit in that fold's training side. Friday Bot recall of the deployable models at the frozen 0.1% and 1% targets is 0. Destination-port rarity does not meet those targets. That negative result stays. It is not a reason to open Friday morning from row 78426, Friday DDoS, Infiltration, or PortScan.

## Cross-dataset generalization

A second dataset is scored only after it passes the license, redistribution, and label-timing gate above, and only when the deployment path can emit both `sentinel.flow` schemas from its rows. The operative preregistration is `docs/research/DATASET_QUALIFICATION.md`, together with the packet note in `docs/research/PACKET_DATASET_QUALIFICATION.md` and the reproducibility pins in `docs/research/REPRODUCIBILITY.md`. The qualification record for CTU-13 Argus flows, the CTU-13 truncated mixed pcaps, CSE-CIC-IDS2018, UNSW-NB15, and IoT-23 is `docs/research/CROSS_DATASET_QUALIFICATION.json`.

Calibration uses only observations earlier than the test fold, by capture order or by an explicit time key the dataset actually has, and a later capture must not calibrate an earlier one.

Duplicate and near-duplicate group keys are fit on training rows only, and a key match must not move a future observation into training or calibration.

`scripts/evaluate_cross_dataset.py` is the entry point. It refuses a real dataset until that record is complete, and it does not fetch one. The synthetic fixture is the only fit, and it uses contract fields only.

These controls bind that preregistration to this protocol:

- Near-duplicate flows share a group key that is fit on training rows only. A later row that matches a training key stays in the test fold and is not moved into training or calibration. A calibration row that matches a training key is excluded from calibration and is not added to training. Calibration uses only earlier observations. The same group key does not cross from one dataset into another.
- The threshold is frozen on calibration benign scores before test scores are used. Targets remain 0.01%, 0.1%, 0.5%, and 1%.
- Every with-port result is paired with the no-port schema, trained and thresholded the same way.
- Precision is reported as per-fold, equal-fold mean, pooled, and prevalence-adjusted. Those four numbers stay separate. Mean recall is not a selection rule.
- A Bot claim and an unseen-attack claim use the conditions in the qualification note. CIC-IDS2017 Bot remains an unseen class under the forward-chain folds already measured: 122 development rows, all in the Friday pre-holdout test, recall 0 at the frozen 0.1% and 1% targets.
- `production_ready` stays false. Scorecard gates are not claimed. This section does not start a capture, fit a model, or open the reserved rows.
