# Packet dataset qualification

Registered 2026-12-15. This note is part of `docs/research/DATASET_QUALIFICATION.md` and `coordination/evidence/DETECT/METADATA_DATASET_PROTOCOL.md`. It records IoT-23 and the CTU-13 truncated mixed-traffic pcaps from publisher pages. It does not fetch a dataset, open a pcap, open a capinfos file, open a labeled flow table, execute a binary, start a capture, or read the Friday holdout.

The machine record is `docs/research/CROSS_DATASET_QUALIFICATION.json`. `scripts/evaluate_cross_dataset.py` refuses `iot-23`, `ctu-13`, `ctu-13-pcap`, `cse-cic-ids2018`, and `unsw-nb15` with `fetched: false` and exit 2. A completed note is not permission to open a real file. `production_ready` stays false. Scorecard gates are not claimed. Mean recall is not a selection rule.

Parent commit for this note: `84e3931a7391296fdf0bbc2f4369ae37207d3691`.

Both schemas stay reproducible from packets:

- with port: `sentinel.contract.c0fa614f6027ec613980`
- without port: `sentinel.contract.8d5a869048c0231fae69`

The offline path is `src/detection/offline_packets.py`. A truncated record carries `original_length_bytes` and `captured_length_bytes` as distinct fields. The contract length is the original length. Captured length is not written into the feature vector. A record that omits the original length is rejected, including a record that only carries a captured length. Timestamps on that path are seconds. A microsecond clock converts once through `microseconds_to_seconds`. The live flow key is a bidirectional 5-tuple. Forward is the first packet's direction. A flow closes after an idle gap greater than 120 seconds or an active span greater than 5 seconds.

A later row that matches a training key stays in the test fold and is not moved into training or calibration.

## Ranked eligibility

Rank 1 is the strongest later candidate. None of these ranks is eligible to fetch. The three flow tables stay rejected.

| Rank | Dataset | License block | Feature verdict | Truncation verdict |
| --- | --- | --- | --- | --- |
| 1 | IoT-23 original pcaps | Index states SPDX `CC-BY-2.0`. The per-capture README requires Stratosphere Lab authorization, so a local copy is not permitted by this record. | Cannot emit either schema. The labeled file is a Zeek `conn.log`. Payload byte counts are not on-wire packet length. Per-packet original length was not demonstrated. | The pages read do not state a snaplen. They call the `.pcap` the original capture. A capinfos sidecar was not opened. Equality of original and captured length is not stated. |
| 2 | CTU-13 truncated mixed pcaps | SPDX `CC-BY-2.0`. Copying the published files is permitted with attribution. The complete mixed pcap is unpublished. | Cannot emit either schema from the stated prefix. Labels sit on the Argus NetFlows, which already failed the feature map. | Publisher states TCP 54, UDP 42, and ICMP 66 starting bytes. Those prefixes are captured length. Survival of the pre-truncation original length is not stated. |
| 3 | CSE-CIC-IDS2018 flow table | Explicit redistribution grant with citation. No SPDX. License gate does not block. | Cannot emit. CICFlowMeter payload bytes are not on-wire packet length. | Not a pcap. The published table is the artifact that was qualified. |
| 4 | CTU-13 Argus bidirectional NetFlows | SPDX `CC-BY-2.0`. License gate does not block. | Cannot emit. The published flow fields do not name the contract quantities. | Not the pcap candidate. The flow table already failed the feature map. |
| 5 | UNSW-NB15 flow table | Academic use only. Commercial use needs author agreement. No SPDX. License blocks. | Cannot emit from the prose that was read. The 49-feature file was not opened. | Not a pcap. |

## IoT-23

Primary candidate. Pages read on 2026-12-15:

- `https://www.stratosphereips.org/datasets-iot23`
- `https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/README.md`
- `https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-34-1/README.md`
- Label-rule description on the Stratosphere page, which points at `https://docs.google.com/spreadsheets/d/1HRqgKJp0XoSUIfW3rCQKoD_LnSCJ1k-k61PndJXWq_o/edit#gid=0`
- Citation on the Stratosphere page: Sebastian Garcia, Agustin Parmisano, and Maria Jose Erquiaga, Zenodo `http://doi.org/10.5281/zenodo.4743746`

The Zenodo API was not read. A robots rule disallows that API for this client. The DOI above is the citation the dataset page prints.

License. The MCFP index states that the licence of IoT-23 is CC-BY and links `https://creativecommons.org/licenses/by/2.0/`. SPDX identifier stated there: `CC-BY-2.0`. The same host's per-capture README says authorization from the Stratosphere Lab is required to use the files. This record treats that pair as a conflict. Research use is not recorded as permitted while the authorization sentence stands. `local_copy_permitted` is false.

Redistribution. CC-BY 2.0 would permit copying with attribution, a link to the license, and an indication of changes. The authorization sentence on the scenario README is a contrary term on the same host. This repository does not vendor the bytes. The fetch stays blocked.

Sensor provenance. The dataset page says the traffic was captured in the Stratosphere Laboratory, AIC group, FEL, CTU University, Czech Republic, with funding from Avast Software. Malicious scenarios execute one malware sample on a Raspberry Pi in a controlled network with an internet connection. Benign scenarios capture three real devices: a Philips HUE lamp, an Amazon Echo, and a Somfy smart door lock. Capture 34-1 names origin device RPi02 and infected device `192.168.1.195`, with the capture start written as Fri Dec 21 15:49:28 CET 2018. That CET line is one scenario's timeline. It is not a packet timestamp, and the other twenty-two scenario clocks were not all transcribed. Packet timestamps inside the pcap were not read. `timezone_offset_published` stays false for the dataset.

Label timing. The dataset page says an analyst assigns labels. The original pcap is analysed manually, suspicious flows are marked in a dashboard, and the Flaber script compares each Zeek `conn.log` flow with labeling rules. The labeled result is `bro/conn.log.labeled`, with two added label columns. The label is applied to a closed Zeek flow. It is not available at decision time. Published rule descriptions use destination IP, destination port, response size, periodicity, and similarity to known botnet patterns. Those inputs are label proxies. IP, MAC, TTL, and scenario id are not contract features. Destination port is a contract feature only on the with-port schema, and the label rules also use a suspicious destination port.

Independent episodes. The page describes twenty-three scenarios: twenty malware executions and three benign device captures. They are separate scenarios. Benign and malicious traffic are not one mixed capture. The page says malware pcaps are rotated every 24 hours and some captures stop early. Rotations of one infection are one episode.

Feature compatibility. A pcap can carry per-packet timestamps, a 5-tuple, and separate original and captured lengths when the file is a normal pcap and those header fields were stored. The pages read do not state a snaplen and do not say that original length equals captured length. The capinfos file beside capture 34-1 was not opened, because the fetch is blocked. The labeled artifact that the page tells a reader to use is the Zeek connection log. That log has connection payload byte counts and IP byte totals. Payload bytes must not be aliased to on-wire packet length. It does not publish a per-packet length mean, a per-packet sample variance, or a mean packet inter-arrival in seconds. Zeek connection timeouts are not the live 120 second idle and 5 second active limits. The contract therefore cannot emit `packet_length_gaussian_differential_entropy_nats` (`0.5*ln(2*π*e*σ²)` nats, 0 when variance is 0). Histogram Shannon entropy is a different quantity. Destination port in the log is the Zeek responder port, not a demonstrated live-segment first-packet destination port.

## CTU-13 truncated mixed pcaps

Secondary candidate. This is not the Argus bidirectional NetFlow table. Pages read on 2026-12-15:

- `https://www.stratosphereips.org/datasets-ctu13`
- `https://mcfp.felk.cvut.cz/publicDatasets/CTU-13-Dataset/README.md`
- `https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-42/`
- `https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-43/README.md`
- Paper citation printed on the dataset page: Sebastian Garcia, Martin Grill, Jan Stiborek, and Alejandro Zunino, Computers & Security, 2014, `https://doi.org/10.1016/j.cose.2014.05.011`

License. The MCFP index states that the licence of CTU-13 is CC-BY and links `https://creativecommons.org/licenses/by/2.0/`. SPDX identifier: `CC-BY-2.0`. The deed permits research use, including commercial use. Scenario READMEs say the files may be used when the project and the authors are referenced. That attribution term matches the licence. The license gate does not block the published files.

Redistribution. CC-BY 2.0 permits copying and redistribution with attribution. This repository does not vendor the bytes. The dataset page says the complete pcap of background, normal, and botnet traffic is not available for privacy. That is an availability limit on the untruncated mixed capture. It is not, by itself, a ban on the published truncated file.

Sensor provenance. The dataset page says the captures were made at CTU University, Czech Republic, in 2011. Each scenario executed a malware sample. Scenario 42's README says the mixed capture was taken on the main router of the university network, and the botnet-only pcap was taken on the interface of the infected virtual machine. The infected host named there is `147.32.84.165` (Windows XP). The timeline is written as Wed ago 10 15:58:00 CEST 2011. Scenario 43's README also states CEST. Those lines are capture narratives for two scenarios. Packet timestamps inside the truncated files were not read, and the other scenario clocks were not all transcribed. `timezone_offset_published` stays false for the dataset.

Label timing. The dataset page says the authors manually labeled each scenario inside the NetFlow files. Scenario 42's README describes the unidirectional assignment as Background on every flow, then LEGITIMATE where filters match, then Botnet on flows to or from the infected IP addresses. The README says the bidirectional files are the ones to use, and that labels beginning with From-Botnet are the malware flows. To-Botnet is traffic toward the infected host from unknown computers and is not, on that page, a malicious label. The label is assigned on a closed NetFlow after the capture. It is not on the pcap and it is not available at decision time. The infected IP is a label proxy. Background is not verified benign.

Independent episodes. The page describes thirteen scenarios, each a separate malware execution. Inside one scenario the capture mixes background, normal, and one botnet. The thirteen scenarios are not one capture. The botnet-only pcap is a different file from the truncated mixed pcap.

Feature compatibility and truncation. Scenario READMEs state that `*truncated.pcap.bz2` is a truncated pcap of the complete mixed capture, keeping only these starting bytes of each packet: TCP 54, UDP 42, ICMP 66. Scenario 42 publishes `capture20110810.truncated.pcap.bz2`. The linked truncation essay on the Stratosphere host returned 404 when requested as a page. The byte counts are taken from the scenario README, which states them directly. The README does not state a snaplen by that name, and it does not state that the pcap original-length field still holds the pre-truncation on-wire length. The stored prefix is captured length. Using 54, 42, or 66 as the contract packet length would substitute captured length for original length. The file was not opened, so that substitution was not rescued by an equality check. Timestamps, direction, and transport ports are not recovered in this record. A prefix sized for an Ethernet, IPv4, and transport header without options does not, on the page, guarantee that options still leave the ports intact. The Argus tables remain ineligible. The contract cannot emit the Gaussian differential entropy feature from the stated prefix.

## Acquisition proposal

The strongest candidate is IoT-23, rank 1. It is not qualified for a fetch today.

Later download, after the block below is cleared in a new qualification record:

- URL: `https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/iot_23_datasets_full.tar.gz`
- Licence the index states: CC-BY 2.0, `https://creativecommons.org/licenses/by/2.0/`
- Files a later feature path would use: the original `.pcap` for each of the twenty-three scenarios
- Files that stay out of the feature path: `iot_23_datasets_small.tar.gz` (labeled flows without the pcaps), `bro/conn.log.labeled` as a length source, and the malware binaries
- Do not execute a binary. Do not unpack a malware archive. Do not run the sample. Do not start a live capture.

The check that still blocks the download today: the per-capture README requires Stratosphere Lab authorization, so `local_copy_permitted` is false, and the feature map cannot emit the contract because snaplen versus original length is not stated and the capinfos file was not opened. `scripts/evaluate_cross_dataset.py --dataset iot-23` exits 2 and prints `fetched: false`. Either the authorization conflict or the feature gap is sufficient to keep the fetch closed.

CTU-13 stays second. A later packet file, if the length gap were closed without weakening the contract, would be the published `*truncated.pcap.bz2` for each scenario, beginning with `capture20110810.truncated.pcap.bz2` under `https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-42/`. The unpublished complete mixed pcap, the botnet-only pcap, the Argus tables, and the executable archive are not that file. Do not execute the executable archive. The length gap is not closed. `ctu-13` and `ctu-13-pcap` both exit 2 with `fetched: false`.

## Preregistered cross-dataset evaluation

This evaluation runs only after a later record sets the license, redistribution, and label-timing gates open and sets `can_emit_contract` true for both schemas from packets. The synthetic path may run before that. A real file may not.

Unseen attack families. A class counts as unseen when its name is absent from the training labels and the calibration labels of that split. On IoT-23 the published detailed labels include the behaviour names printed on the dataset page, including PartOfAHorizontalPortScan, Okiru, DDoS, C&C, FileDownload, HeartBeat, Mirai, and Torii. Holding out one malware scenario holds out that scenario's families. Recall for each held-out name is reported on its own. Recall 0 stays a negative. An unseen-attack claim uses the conditions already registered in the qualification note.

Bot detection. CIC-IDS2017 Bot remains the forward-chain unseen class: 122 development rows, all in the Friday pre-holdout test, recall 0 at the frozen 0.1% and 1% false-positive targets. IoT-23 C&C, Mirai, Okiru, and Torii labels are not renamed to Bot. CTU-13 From-Botnet is not renamed to Bot. A frozen label map is written before the fit. Unmapped labels stay their own class. A Bot claim still requires a Bot row on the training side from an episode that is not the scored episode, both schemas, a frozen threshold, the calibration shift, and a named precision aggregate.

Temporal transfer. Scenarios are ordered by a sensor start time the dataset actually publishes. A filename is not that time. A later scenario does not calibrate an earlier one. Train uses only earlier observations than that calibration. Twenty-four hour rotations of one IoT-23 infection are one episode. The direction of transfer is written before the fit. The direction with the higher recall is not selected afterwards.

Feature dependence. Every with-port result is paired with the no-port schema, trained and thresholded the same way. Destination port remains a feature only on `sentinel.contract.c0fa614f6027ec613980`. The no-port schema omits it. IP, MAC, TTL, and scenario id stay out of both vectors. The report compares the contract model with a destination-port rule and with a device-or-capture identity rule. Those rules are measurements. They are not a model selection, and they are not a Bot claim.

False-positive stability. The targets are 0.01%, 0.1%, 0.5%, and 1%. The threshold is the lowest score whose calibration benign false-positive rate is at most the target, frozen before test scores are used. If `benign_count * target < 1`, the target is not estimable. A test meets a target when its empirical false-positive rate exceeds the target by at most one benign row. The calibration shift drops every 10th calibration benign row in time order, refreezes the threshold, and applies it to the other captures without refitting. A target is not chosen because its recall is higher.

Device identity, capture shortcuts, and label leakage. IoT-23 benign traffic comes from three named devices in their own scenarios, and each malicious scenario is one infected Raspberry Pi. A benign-versus-malware difference on that split is also a device difference and a capture difference. The published infected address on capture 34-1 is `192.168.1.195`. The analysis treats a score that collapses to device, capture, IP, MAC, TTL, or scenario id as a shortcut. The published IoT-23 rules already use destination IP, destination port, and response size to assign labels, so those fields are label proxies. CTU-13 assigns Botnet from the infected IP. The address named for scenario 42 is `147.32.84.165`. Background remains a different class from Normal. The with-port schema's destination port is reported beside the no-port pair because the IoT-23 rules also consult destination port.

Precision. Each reported figure is one of four numbers: per-fold, equal-fold mean, pooled, or prevalence-adjusted at a prevalence weight written before the fit. The four numbers stay separate. A transfer figure does not replace the target fold's per-fold figure.

`eval/cicids2017_validation.json` stays byte-identical. Its SHA-256 is `0d4ce12f8de1bfca4dd403c3b7c0f8386f5dd39ecd1121a546d3de6fba194a0d`. This note does not rewrite it. Pins remain scikit-learn `1.9.1`, xgboost `3.4.1`, and `LogisticRegression(C=1.0)`.
