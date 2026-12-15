# Dataset qualification and cross-dataset generalization

Registered 2026-12-13. This note is a preregistration. It extends `coordination/evidence/DETECT/METADATA_DATASET_PROTOCOL.md` and leaves the CIC-IDS2017 development-fold rules in `coordination/evidence/DETECT/DEVELOPMENT_FOLD_PROTOCOL.md` as they stand. It does not replace those files.

No dataset is fetched. No capture is started. No real corpus is fit. The synthetic packet path may run on contract fields. No threshold is retuned. Friday morning index 78426 onward, Friday DDoS, Infiltration, and PortScan are not read. `production_ready` stays false. Scorecard gates are not claimed.

Parent commit for this plan: `3deb59ac8fa07bba8d2bd2d8b53989fae262da8f`.

## Provenance required before a split

A later dataset is eligible only when every item below is recorded before the first split. A missing item blocks eligibility.

- Collector, site identifier, and the sensor vantage that observed the packets.
- Capture start and end on the sensor clock, with the timezone offset used for filenames. A calendar filename is not a packet timestamp.
- Label authority: who assigned `BENIGN`, `Bot`, and every other attack name, and the episode intervals on that same clock.
- Content hash of each packet or flow file, recorded before scoring.
- Flow identity rule, including idle and active timeouts when the live contract's 120 second idle limit and 5 second active limit are used.

The CIC-IDS2017 MachineLearningCSV export already measured in this repository fails this list. It has destination port and flow statistics. It has no source address, destination address, source port, protocol, or packet timestamp. Weekday words in its filenames are file names. Those gaps stay. They are not repaired by inventing fields.

## License check that blocks any download

Three records are required before any byte is fetched. All three are written into an update of this note. Until they exist, the fetch is blocked.

1. License. An explicit license, or an SPDX identifier, that permits this research use. An unknown license blocks the fetch.
2. Redistribution. Whether a local copy is permitted, and whether that copy may be published. This repository does not vendor dataset bytes in either case. Unknown redistribution terms block the fetch.
3. Label timing. Who assigned each label, and the episode intervals on the sensor clock. A label time that exists only as a filename, a weekday word, or a row index blocks the fetch. Labels assigned from the detector's own scores, from future flows, or from another capture block the fetch.

This note does not select a supplier and does not authorize a purchase. `scripts/download_dataset.py` and `scripts/prepare_dataset.py` are not authorization to fetch a candidate. Existing prose that points at a publisher page is not authorization either.

## Candidate datasets

Each name below is a candidate. CTU-13, CSE-CIC-IDS2018, and UNSW-NB15 now have publisher records in the section after this table and in `docs/research/CROSS_DATASET_QUALIFICATION.json`. A permitting license does not by itself authorize a fetch. The feature map has to emit both `sentinel.flow` schemas, and the sensor timezone has to be published, before a split. None of the three is fetched. A candidate whose published schema cannot emit the contract fields cannot be scored as the same model, and that ineligibility is not a reason to fetch the file to check.

| Candidate | Why it is on the list | What is already known without a fetch | Block |
| --- | --- | --- | --- |
| CIC-IDS2017 packet captures, Canadian Institute for Cybersecurity, University of New Brunswick | The measured CSV cannot supply addresses, protocol, source port, or packet timestamps. A packet capture would be a different file from that CSV. | The measured export's header is recorded in `coordination/evidence/DETECT/DATA_SPEC.md`. | License, redistribution, and label timing of any file other than the export already measured. Not fetched. |
| CSE-CIC-IDS2018, Canadian Institute for Cybersecurity | A later public collection from the same publisher. | The license grant permits use and redistribution with citation. The published CICFlowMeter-V3 table does not emit the live contract. | License gate open. Score and fetch still blocked. Not fetched. |
| CTU-13 botnet scenarios, Czech Technical University | Labeled botnet captures. Relevant only to a future question about a second botnet episode. | SPDX `CC-BY-2.0`. The published Argus bidirectional NetFlows do not name the contract fields. The truncated mixed pcaps are a separate candidate below. | License gate open for the published files. Score and fetch still blocked. Not fetched. |
| UNSW-NB15, UNSW Canberra | A public corpus generated outside the CIC collection. | Academic-use only. The 49-feature names were not opened. The contract fields are not named in the retrieved prose. | Block remains. Not fetched. |
| ISCX Botnet 2014, University of New Brunswick | An earlier public botnet collection. | Field compatibility with the live contract is unverified. | The same three records. Not fetched. |
| Published NetFlow conversions of CSE-CIC-IDS2018 and UNSW-NB15, including tables cited as NF-CSE-CIC-IDS2018, NF-UNSW-NB15, and a merged NF-UQ-NIDS collection | Named so a NetFlow-only table is not treated as the live contract. The merged name itself is checked against the publisher's citation before any use of the name in a result. | A NetFlow record that lacks packet-length mean, packet-length sample variance, direction counts, and inter-arrival time in seconds is ineligible. | The same three records. Ineligibility does not authorize a fetch. Not fetched. |

## Publisher records for CTU-13, CSE-CIC-IDS2018, and UNSW-NB15

Recorded 2026-12-13 from publisher pages, the CC-BY 2.0 deed, the CICFlowMeter source the UNB applications page links, the Apache Commons Math 3.6.1 variance javadoc, and the coauthor NetFlow paper. No dataset file, pcap, or CSV was downloaded. CIC-IDS2017 stays the sealed local corpus. Friday morning index 78426 onward, Friday DDoS, Infiltration, and PortScan were not opened.

The machine record is `docs/research/CROSS_DATASET_QUALIFICATION.json`. `scripts/evaluate_cross_dataset.py` refuses a real dataset id until that record is complete, and it still refuses a complete record because this entry point does not fetch or open a real corpus. The synthetic fixture is the only path that fits, and only on contract fields.

### CTU-13

License status: verified, and the license gate does not block. The dataset homepage JSON-LD, on the CTU-13 object, sets `license` to `https://creativecommons.org/licenses/by/2.0/` (`https://www.stratosphereips.org/datasets-ctu13`, `sameAs` the MCFP collection, citation `https://doi.org/10.1016/j.cose.2014.05.011`). The MCFP index states that the licence of the CTU-13 is CC-BY and links to that deed (`https://mcfp.felk.cvut.cz/publicDatasets/CTU-13-Dataset/`). SPDX identifier: `CC-BY-2.0`. The deed permits research use, including commercial use.

Redistribution: CC-BY 2.0 permits copying and redistribution with attribution, a link to the license, and an indication of changes (`https://creativecommons.org/licenses/by/2.0/`). This repository does not vendor the bytes. The homepage says the complete pcap of background, normal, and botnet traffic is not available for privacy. The published files are botnet-only pcaps, Argus bidirectional NetFlows (`.biargus`, folder `detailed-bidirectional-flow-labels`), and the original executable. Unidirectional NetFlows from the first analysis are not the published labeling.

Feature gaps: the homepage and the MCFP index do not name packet counts, byte counts, duration in seconds, mean inter-arrival, packet-length mean, or packet-length sample variance. The contract cannot emit `packet_length_gaussian_differential_entropy_nats` (`0.5*ln(2*π*e*σ²)` nats, 0 when variance is 0). Histogram Shannon entropy is a different quantity and is not documented on those pages. Destination port is not named as a column in the retrieved text, so the with-port schema cannot be emitted either. A pcap re-aggregation would be another file and is not fetched.

Label-quality limit: the authors manually labeled each scenario inside the NetFlow files. The named classes are Background, Botnet, C&C Channels, and Normal. Background is not verified benign. The label sits on a closed NetFlow record after that manual analysis, so it is not available at decision time. Scenario times are in homepage images, not in text, and no sensor timezone offset is stated. The fetch stays blocked on that missing clock and on the feature map, not on the license.

### CSE-CIC-IDS2018

License status: verified, and the license gate does not block. The UNB page says: you may redistribute, republish, and mirror the CSE-CIC-IDS2018 dataset in any form, and any use or redistribution must cite the dataset and link to `https://registry.opendata.aws/cse-cic-ids2018` (`https://www.unb.ca/cic/datasets/ids-2018.html`, section 5). There is no SPDX identifier. The grant is not non-commercial only and not academic-request only. The AWS registry lists that UNB page as the license.

Redistribution: permitted in any form with that citation and link. This repository does not vendor the bytes.

Feature gaps: CICFlowMeter-V3, which the dataset page names, has a header that includes destination port, flow duration, forward and backward packet totals, forward and backward length totals, flow IAT mean, packet length mean, and packet length variance (`https://www.unb.ca/cic/research/applications.html` links the tool; the header and the dump were read from `https://github.com/CanadianInstituteForCybersecurity/CICFlowMeter`). Duration comments in `BasicFlow` say the duration is in microseconds. `flowLengthStats.getVariance()` is Apache Commons Math `SummaryStatistics.getVariance()`, the sample variance (`https://commons.apache.org/proper/commons-math/javadocs/api-3.6.1/org/apache/commons/math3/stat/descriptive/SummaryStatistics.html`). The same class accumulates `packet.getPayloadBytes()`, not the live contract's on-wire `size_bytes`, into the length statistics and the byte totals. The homepage feature table also describes `pkt_len_va` as "Minimum inter-arrival time of packet" and `fl_iat_avg` as "Average time between two flows"; those descriptions are not the contract quantities and must not be aliased. The page gives 600 seconds as an example of an arbitrary flow timeout and does not record the live contract's 120 second idle and 5 second active limits. The contract therefore cannot emit the log1p counts, byte ratios, duration, inter-arrival, packet-length mean, or Gaussian differential entropy from this CSV. Destination port is present for the with-port schema and omitted from the no-port schema. An 80-column model remains ineligible.

Label-quality limit: after CICFlowMeter wrote the CSV, the authors labeled each flow from the attack schedule plus source and destination IPs, ports, and protocol. Table 2 gives date and start and finish clock times, with no timezone offset. Benign traffic is simulated B-profile behavior mixed into the same daily captures as the attacks. The label is applied after the flow ends and is not available at decision time. The missing timezone keeps the split blocked. The fetch was not performed.

### UNSW-NB15

License status: blocked. The homepage says free use for academic research purposes is granted in perpetuity, commercial use should be agreed by the authors, and Nour Moustafa and Jill Slay assert copyright (`https://research.unsw.edu.au/projects/unsw-nb15-dataset`). There is no SPDX identifier. The grant is academic-use only and does not grant commercial use, so the block remains.

Redistribution: the page grants academic use. It does not grant redistribution or publication of the files. A local copy is not recorded as permitted.

Feature gaps: the homepage says Argus, Bro-IDS, and twelve algorithms produce 49 features, described in `UNSW-NB15_features.csv`. That CSV was not opened. Sarhan, Layeghy, Moustafa, and Portmann (`https://arxiv.org/abs/2011.09144`) name ports, timestamps, start and end time, and the TTL features `sttl`, `dttl`, and `ct_state_ttl`. They do not name a packet-length sample variance, a single packet-length mean, or a single mean inter-arrival in seconds. The contract cannot emit `packet_length_gaussian_differential_entropy_nats`. Histogram Shannon entropy is a different quantity and is not named. Destination port is named as an identifier the with-port schema could copy; the no-port schema omits it. The other contract fields stay unemitted. NF-UNSW-NB15 and NF-UQ-NIDS remain a different schema. The published 175,341 / 82,332 train and test files are not a time-ordered forward chain.

Label-quality limit: labels come from the published ground-truth table and event list for IXIA PerfectStorm attacks mixed with real benign activity. They are retrospective and are not available at decision time. The same paper says the TTL features are extremely correlated with the labels; they are not contract features. No sensor timezone offset was stated on the pages that were read.

## Packet candidates recorded 2026-12-15

IoT-23 is the primary packet candidate. The CTU-13 truncated mixed pcaps are the secondary candidate. The Argus tables, the CSE-CIC-IDS2018 table, and the UNSW-NB15 table stay rejected. Publisher quotations, sensor provenance, label timing, and the snaplen claims are in `docs/research/PACKET_DATASET_QUALIFICATION.md`. That note is part of this preregistration. No pcap, capinfos file, or labeled flow was opened.

| Rank | Dataset | License block | Feature verdict | Truncation verdict |
| --- | --- | --- | --- | --- |
| 1 | IoT-23 original pcaps | Index states SPDX `CC-BY-2.0`. Per-capture README requires Stratosphere Lab authorization. Local copy is not permitted. | Cannot emit either schema. Zeek payload bytes are not on-wire packet length. | Snaplen is not stated. Original and captured length are not shown to be equal. Capinfos was not opened. |
| 2 | CTU-13 truncated mixed pcaps | SPDX `CC-BY-2.0`. Published files may be copied with attribution. The complete mixed pcap is unpublished. | Cannot emit either schema from the stated prefix. | TCP 54, UDP 42, and ICMP 66 starting bytes. Those prefixes are captured length. Original-length survival is not stated. |
| 3 | CSE-CIC-IDS2018 flow table | Redistribution grant with citation. License gate does not block. | Cannot emit. Payload bytes are not on-wire length. | Not a pcap. |
| 4 | CTU-13 Argus NetFlows | SPDX `CC-BY-2.0`. License gate does not block. | Cannot emit. Contract fields are not named. | Not the pcap candidate. |
| 5 | UNSW-NB15 flow table | Academic use only. License blocks. | Cannot emit from the prose that was read. | Not a pcap. |

The acquisition proposal for rank 1, which is still blocked: a later download would be `https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/iot_23_datasets_full.tar.gz` under the CC-BY 2.0 deed the index states, using the scenario `.pcap` files and leaving the small labeled-flow archive and the malware binaries unused. Binaries are not executed. The check that blocks the fetch today is the authorization sentence on the per-capture README, together with `can_emit_contract` false. `scripts/evaluate_cross_dataset.py --dataset iot-23` exits 2 and prints `fetched: false`.

The preregistered packet evaluation, written before any real fit, covers unseen attack families, Bot detection, temporal transfer, feature dependence, and false-positive stability at 0.01%, 0.1%, 0.5%, and 1%. It includes an analysis of device identity, capture-environment shortcuts, and label leakage through IP, MAC, port, TTL, or scenario id. IoT-23 label rules already use destination IP, destination port, and response size. CTU-13 assigns botnet labels from the infected IP. Precision stays per-fold, equal-fold mean, pooled, and prevalence-adjusted. CIC-IDS2017 Bot remains the forward-chain unseen class: 122 development rows, recall 0 at the frozen 0.1% and 1% targets. The full design is in the packet note. `eval/cicids2017_validation.json` is not rewritten.

## Feature compatibility

A row is compatible when the deployment path can emit `sentinel.flow` v1 for both schemas, and the no-port schema is trained and thresholded beside the with-port schema.

- `sentinel.contract.c0fa614f6027ec613980` (`sentinel.flow` v1, destination port included)
- `sentinel.contract.8d5a869048c0231fae69` (`sentinel.flow` v1.noport, destination port omitted)

A dataset that lacks these fields cannot be scored as the same model. Missing values are rejected. They are not filled. A flow with no packets is rejected. Invented addresses, a zero protocol, or a zero source port are not observations.

Direction ratios are forward packets over all packets, and forward bytes over all bytes. Zero total bytes has byte ratio 0.

| Field | Unit | Role |
| --- | --- | --- |
| Start time | seconds | Orders the split. Not a model feature by itself. |
| Duration | seconds | `log1p` feature. Live timestamps are already seconds. A CICFlowMeter duration in microseconds converts once by dividing by 1e6. |
| Source and destination address | IP string | Group identity. |
| Source port | integer 0..65535 | Group identity. Omitted from the paired no-port feature set. |
| Destination port | integer 0..65535 | Optional feature on the with-port schema only. |
| Protocol | IANA number | Group identity. |
| Forward and backward packet counts | counts | `log1p` features, together with the total packet count. |
| Forward and backward byte counts | bytes | `log1p` features, together with the total byte count. |
| Mean inter-arrival time | seconds | `log1p` feature. Microsecond exports convert once by dividing by 1e6. |
| Packet-length mean | bytes | `log1p` feature. |
| Packet-length sample variance | bytes squared, divisor n-1 | Gaussian differential entropy. |
| Label | stable string | Stored outside the feature vector. `Bot` keeps its own name. |
| Capture or site id | string | Block identity. A whole unseen site can be an environment holdout. |

The feature names that must be reproducible are `packet_count_log1p`, `total_bytes_log1p`, `fwd_packets_log1p`, `bwd_packets_log1p`, `fwd_bytes_log1p`, `bwd_bytes_log1p`, `fwd_packet_ratio`, `fwd_byte_ratio`, `duration_seconds_log1p`, `inter_arrival_mean_seconds_log1p`, `packet_length_mean_log1p`, and `packet_length_gaussian_differential_entropy_nats`, plus `dst_port` only on the with-port schema.

Gaussian differential entropy is `0.5*ln(2*π*e*σ²)` nats. Variance 0 is entropy 0. Histogram Shannon entropy is a different legacy quantity (`histogram_shannon_bits` from the legacy extractor) and must not be aliased to the Gaussian feature. A 78-column CICFlowMeter model is ineligible. The model uses only features the deployment path can emit.

## Leakage controls

- The label, the episode id, and the ground-truth interval are not features.
- Future flows, other captures, and the detector's own scores do not assign the label.
- Duplicate and near-duplicate group keys are fit on training rows only, and a key match must not move a future observation into training or calibration.
- The CIC-IDS2017 development folds keep the grouping already implemented. This plan does not redraw them. That older assignment gives a group the block of its earliest row. It is not the rule for a later dataset.
- The same group does not appear in two datasets. If the group key collides, the copy with the earlier sensor start time is kept and the later copy is dropped from every split before fitting. If the start times are equal, or either copy has no sensor start time, both copies are dropped and the count is recorded. A timestamp is not invented to pick a winner.
- Fit does not read test labels. The threshold is frozen on calibration benign scores before test scores are used.
- Thresholds are not retuned on a test fold, a sealed validation sample, or a reserved calibration sample.
- Every with-port model has a no-port pair, trained and thresholded the same way.
- Mean recall is not a selection rule. Wednesday's figure is not the overall figure. A transfer result is not relabeled as the target's per-fold result.

On CIC-IDS2017 the group key stays the one already implemented, because addresses, protocol, source port, and packet timestamps are absent and are not invented. That key is the capture file, exact destination port, exact forward and backward packet counts, and half-nat buckets of forward bytes, backward bytes, duration, and mean inter-arrival. The half-nat bucket is `floor(log1p(value) * 2)`. A non-finite or non-positive value is bucket 0.

On a dataset that has the 5-tuple, the group key adds capture or site id, source address, destination address, protocol, and source port, and it keeps the same exact counts and half-nat buckets.

## Preregistered evaluation

### Split

1. Before any fit, seal a final time span and at least one whole site. Those records are not requested, scored, trained on, or used to retune. A development measurement is not a holdout measurement.
2. Order the remaining rows by capture calendar, then by sensor start time. A filename is not a start time.
3. Fit duplicate and near-duplicate group keys on training rows only. A key match must not move a future observation into training or calibration. A later row that matches a training key stays in the test fold and is not moved into training or calibration. The CIC-IDS2017 development folds are not redrawn onto this rule.
4. Calibration uses only observations earlier than the test fold, by capture order or by an explicit time key the dataset actually has, and a later capture must not calibrate an earlier one. Train uses only earlier observations than that calibration.
5. Calibration is a group-preserving sample from the earlier blocks. It targets that dataset's own development-population attack prevalence, with a benign target of 50,000 rows when that many benign rows exist. A fold whose achieved mix is more than 0.02 away from that prevalence is marked unmatched and is reported as unmatched.

For CIC-IDS2017 the blocks, the ranking folds (`wednesday_late`, `thursday_web`, `friday_pre_holdout`), and the non-ranking `port_mod4` partition remain the development-fold protocol. This plan does not redraw them. Development loaders request only Friday morning rows whose index is strictly below 78426. Infiltration and PortScan stay closed.

### Thresholds

The four target false-positive rates are 0.01%, 0.1%, 0.5%, and 1%. The chosen threshold is the lowest score whose calibration benign false-positive rate is at most the target. If `benign_count * target < 1`, the target is not estimable. The minimum achievable false-positive rate is `1 / benign_count`. The seal is not opened to collect more benign rows.

A test meets a target when its empirical false-positive rate exceeds the target by at most one benign row.

The calibration-shift check drops every 10th calibration benign row in time order, refreezes the threshold at the same target, and applies that threshold to the other captures without refitting. The shift is not a license to pick a new threshold from the test fold.

### Precision

These four numbers are reported separately. They are not interchangeable, and a model is not ranked by mean recall.

- Per-fold precision is TP/(TP+FP) on that fold's own class mix. On CIC-IDS2017 the ranking fold is the capture, so per-fold and per-capture name the same three units: Wednesday, Thursday, and Friday.
- Equal-fold mean precision is the unweighted mean of the ranking folds. Each fold counts once.
- Pooled precision sums true positives and false positives first, then applies the same definition. Larger folds weigh more.
- Prevalence-adjusted precision at a scenario prevalence `pi` is `recall * pi / (recall * pi + fpr * (1 - pi))`. `recall` and `fpr` are the class-conditional rates on the test fold at the frozen threshold. `pi` is a weight. Rows are not resampled.

A Wednesday-only model applied to another capture is a fifth aggregate. It is labeled as a transfer. It does not replace the target capture's per-fold figure.

### Cross-dataset transfer

Both datasets must already have passed the license, redistribution, and label-timing gate, and both must emit both schemas. Otherwise there is no generalization experiment.

The direction is written here before any fit. The preregistered direction is source to target: fit on the source dataset's training blocks, freeze the threshold on the source calibration benign scores, and apply that frozen threshold to the target dataset's pre-registered test block. The target's labels do not choose the threshold. The model is not refit on the target.

The reverse direction is a separate preregistration. It is reported on its own. The direction with the higher recall is not selected after both have been seen.

A frozen label map is written before the fit. Unmapped labels stay their own class. They are not folded into `BENIGN` or into `Bot`. Pooling both datasets into one training matrix is a third design. It is not the default generalization result, and it waits until both datasets have passed the contract and the label map is frozen.

The published within-CIC transfer stays the example of this aggregate. One Wednesday-trained model applied to Thursday, with-port, at the frozen 1% false-positive target and an assumed prevalence of 0.1%, is 1.72% prevalence-adjusted precision (unrounded 0.017160428367940447). The Thursday per-fold figure at the same prevalence is 1.52%. The transfer does not replace 1.52%.

## What counts as a claim

Missing any required condition, the result stays a negative or an incomplete measurement. Recall 0 at a frozen target is a completed negative. It is kept in the record. It is not rewritten as a detection claim.

### Bot

All nine conditions in the metadata protocol are required:

1. At least one Bot row is on the training side of the split being claimed.
2. The Bot rows used as evidence come from an episode that is not the scored episode. Recalling later groups from the same episode, after the model has seen earlier rows of that episode, is a capacity note.
3. The threshold was frozen on calibration benign scores before test scores were used.
4. Bot recall is reported on its own, not only inside pooled attack recall.
5. The test false-positive rate meets the pre-specified target.
6. The no-port pair is reported at the same target.
7. The calibration shift still meets that false-positive target on the captures the shifted threshold is applied to.
8. Precision is named as per-fold, equal-fold mean, pooled, or prevalence-adjusted.
9. The model uses only features the deployment path can emit.

A positive Bot detection claim also requires Bot recall greater than 0 at that frozen target. Isolation on duration, a one-class model, or a port rule can be reported. None of them becomes a Bot claim unless the conditions above hold.

CIC-IDS2017 Bot remains an unseen class under the forward-chain folds already measured. There are 122 development Bot rows. All 122 are in the Friday pre-holdout test. That fold's training side has 0. Recall of the published deployable models at the frozen 0.1% and 1% targets is 0, for histogram gradient boosting, XGBoost, extra trees, and logistic regression, with and without destination port. Condition 1 fails. The result stays a negative.

The capacity note is unchanged and was not rerun: a model shown the earlier 87 Bot rows recalls the later 35 groups from the same Friday episode (histogram gradient boosting recall 1.0 at 0.1% false-positive rate). That is one episode. It is not a deployable Bot detector.

### Unseen attack

An unseen-attack evaluation reports a class that is absent from the training labels and the calibration labels of that split. CIC-IDS2017 Bot under the forward-chain folds is that situation.

A positive unseen-attack detection claim requires every item below. Recall 0 remains a negative.

1. The attack name is absent from the training labels and from the calibration labels.
2. The threshold was frozen on calibration benign scores before test scores were used.
3. That class's recall is reported on its own and is greater than 0 at the claimed target.
4. The test false-positive rate meets the pre-specified target.
5. The no-port pair is reported at the same target.
6. The calibration shift still meets that false-positive target.
7. Precision is named as one of the four aggregates.
8. The model uses only contract features.

For `Bot`, the positive claim also requires the episode condition in the Bot list. An unseen-class measurement on a later dataset, scored by a model that never had Bot on its training side, stays an unseen-class measurement.

## Limitations already measured

These negatives stay. This plan does not refit them and does not open the reserved rows to try to change them.

- `production_ready` stays false.
- No runtime model meets the scorecard. The joint gates stay open: recall at least 95%, precision at least 90%, and false-positive rate at most 1%. Nothing in this note selects a model to chase those gates.
- Friday Bot recall is 0 at the frozen 0.1% and 1% targets, with and without destination port, as stated above.
- Destination port helps Wednesday DoS and does not make a Bot detector. The preserved runtime record sets `wednesday_dos_is_where_port_models_move` to true. On the shared early model, at the frozen 1% target, `wednesday_late` attack recall and false-positive rate move when destination port is removed:

| Model | With port recall | With port FPR | Without port recall | Without port FPR |
| --- | ---: | ---: | ---: | ---: |
| hist_gradient_boosting | 0.9603 | 0.0025 | 0.7837 | 0.0173 |
| xgboost | 0.9786 | 0.0042 | 0.7671 | 0.0166 |
| extra_trees | 0.7768 | 0.0006 | 0.1922 | 0.0063 |
| logistic_regression | 0.0414 | 0.0256 | 0.0023 | 0.0257 |

  Those rows are attack recall on `wednesday_late`, the late block of the Wednesday capture, whose attack mass is the DoS family. They are not a per-class DoS table with Heartbleed removed, and they are not a scorecard pass. Destination-port rarity recalls 42 of 122 Bot rows (34.4%) at a false-positive rate of 10.85% (8396 of 77373 benign rows). It misses the 0.1% and 1% targets. No non-port runtime contract feature separates Bot at those frozen targets.

- Calibration mixes were outside ±0.02 of development prevalence 0.140. The development-fold population prevalence recorded for that match is 0.14047083641584202 on 1,911,322 rows. The contract population after 68 rejected rows (0 of them Bot) is 1,911,254 kept rows with prevalence 0.1404758341905367. Both round to 0.140. The calibration match used 0.14047083641584202. Every recorded calibration mix is unmatched (`achieved_mix_outside_tolerance`):

| Fold | Calibration prevalence | Absolute gap |
| --- | ---: | ---: |
| wednesday_late | 0.09535009951148905 | 0.04512 |
| thursday_web | 0.11652972877462674 | 0.02394 |
| friday_pre_holdout | 0.0823972512224131 | 0.05807 |
| port_mod4 | 0.16706878220332053 | 0.02660 |

- Cross-capture generalization on the shared early models stays weak. Friday attack recall of those models is 0. Thursday recall is far below Wednesday. The published XGBoost with-port prevalence-adjusted figures at an assumed prevalence of 0.1% are Wednesday 19.02%, Thursday 1.52%, Friday 0%, equal-fold mean 6.85%, and pooled 11.74%. The no-port pair is Wednesday 4.41%, Thursday 0.0185%, Friday 0%, equal-fold mean 1.48%, and pooled 8.23%. Wednesday is not the overall figure.
- Isolation forest and duration rules do not meet the false-positive targets. A 10% benign calibration shift does not survive on every transferred point (45 of 96). Seventy-eight-column CICFlowMeter models stay ineligible.
- `eval/cicids2017_validation.json`, `eval/cicids2017_tabular_baselines.json`, and `coordination/evidence/DETECT/DEPLOYABLE_COMPARISON.json` stay byte-identical. Their hashes are in `docs/research/REPRODUCIBILITY.md`.
