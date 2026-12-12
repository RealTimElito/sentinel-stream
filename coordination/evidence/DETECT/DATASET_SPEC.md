# Metadata-rich dataset for a live Bot detector

This specification describes a dataset that could test a complementary Bot detector on the fields live inference can actually see. It is not an authorization to buy data, start a capture, or retune on the sealed CIC-IDS2017 rows.

The development-fold measurement is in `BOT_RECALL.json` beside this file.

On the authorized development rows, all 122 Bot flows are in Friday morning before the holdout, the training side of that fold has none, and the raw label is `Bot`. Full-CSV models fit without Bot leave those scores inside the benign body (about a 5% false-positive rate to catch one Extra-Trees row, about 25% to catch half). A model shown the earlier Friday Bot groups recalls the later held-out groups. A pre-specified duration-per-packet rule and an isolation forest on the pooled packet fields both have recall 0 at the frozen 0.01%–1% targets. Destination port is an event field, not an `extract_flow_features` output: 65 of the 122 flows use port 8080 and no Friday benign flow in this window does, but a port-rarity score fit on earlier benign traffic fires on about 11% of Friday benign flows. There is still no host, no second episode, and no packet-timestamp series, so that port contrast cannot be checked as a command-and-control beacon.

## Question this dataset would answer

Can a detector that only sees a sentinel event — endpoints, ports, protocol, and the packet-list features from `extract_flow_features` — separate Bot from benign traffic from the same sensors, at a false-positive rate the benign count can support, on a Bot episode that was not in the fit?

## Why CIC-IDS2017 cannot answer it

The MachineLearningCSV export used here has `Destination Port`, flow aggregates, and `Label`. It has no timestamp, no source or destination address, no source port, and no protocol. `Fwd Header Length` is duplicated. `detection_row` therefore stores the placeholders `endpoint-not-in-export`, source port 0, and protocol 0. A port hit cannot be tied to a host, a direction, or a beacon toward a command-and-control address.

`extract_flow_features` computes inter-arrival statistics, packet-size percentiles, and a histogram Shannon entropy from the packet list inside a time window. It does not emit destination port into that feature map, and `predict` does not copy destination port into the feature map either. Destination port is present on the event. The CSV entropy used by the seven-feature recipe is the Gaussian differential entropy of `Packet Length Variance`, which is a different quantity, and the variance column is not a packet-size histogram.

Forward and backward columns assume a vantage the export does not identify. The live extractor pools both directions. Idle, active, TCP window, header length, and flag-count columns are not emitted.

The development population has Bot only in Friday morning before the holdout boundary. There is no earlier Bot block to train, and the near-duplicate group key cannot manufacture a second episode. The Friday time holdout, Friday DDoS, Infiltration, PortScan, the 4,000-row sealed validation sample, and the 2,000-row sealed calibration sample stay closed. They are not a substitute for this dataset.

## Required records

Packet metadata, not payloads. One row per packet, plus an optional flow-aggregate file derived only from those packets.

Each packet record needs:

| Field | Unit | Notes |
| --- | --- | --- |
| `timestamp` | microseconds since the capture epoch | The epoch is recorded once, in UTC, with the local offset used for the capture filename. Calendar file order is not a timestamp. |
| `src_ip`, `dst_ip` | IP address text | Real endpoints for that capture. Do not substitute a constant. |
| `src_port`, `dst_port` | integer 0–65535 | Both ports. Destination port alone is not flow identity. |
| `protocol` | IANA protocol number | Required. The live event has this field. |
| `size_bytes` | octets | Packet size. No payload bytes. |
| `direction` | `internal_origin` or `external_origin` | Which endpoint is inside the monitored network. This is the forward/backward split the current extractor does not compute. |
| `flow_id` | opaque string | Stable id for packets the sensor groups as one flow. Not an address. |
| `label` | `benign` or `bot` | See label timing. Not a feature. |
| `episode_id` | opaque string | Which Bot episode the label came from. At least two episodes are required. |

The derived flow record, if provided, must be computable from the packet rows of that `flow_id` only: packet count, total bytes, duration in seconds, inter-arrival mean/std/min/max in seconds, size mean/std/min/max/median/p25/p75 in octets, and the histogram Shannon entropy `extract_flow_features` already defines. Do not add CICFlowMeter-only columns (idle, active, init window, bulk rates, Gaussian entropy of length variance) as required fields. They are out of the live feature map.

Benign flows must come from the same sensors and the same capture days as the Bot episodes. Do not enlarge the benign set with the sealed CIC samples.

## Label timing

Attach the label when the flow closes.

- Ground truth is an external interval `[start, end]` per infected internal host and episode, with `start` and `end` in the same microsecond clock as the packets.
- A flow is `bot` only when one of its endpoints is that host and the flow interval overlaps `[start, end]`.
- A flow that closes before `start`, or opens after `end`, is not labeled from that episode.
- Do not use future flows, other captures, or the detector's own scores to assign the label.
- Do not put the label, the episode id, or the ground-truth interval into the feature map.
- Keep at least two Bot episodes disjoint in time. Fit on one. Freeze the false-positive threshold on benign from the fit period only. Score the other episode. Do not tune the threshold on the scored episode.

## What not to buy or collect yet

Do not purchase another CIC-IDS2017 mirror, a CICFlowMeter CSV dump, a payload corpus, or a commercial botnet feed in order to answer this question. Those products do not add the missing endpoints, packet timestamps, and second episode in the live feature schema.

Do not start a capture. This file is the requirement to decide later. It is not a collection plan, a sensor allow-list, or a spending approval.

Do not reopen the Friday holdout or the sealed validation and calibration samples to fill gaps in this specification.

## Acceptance for a later dataset

A later dataset is worth scoring only if all of the following are true:

- Packet timestamps, both addresses, both ports, protocol, and sizes are present, and a reviewer can recompute `extract_flow_features` from the packets.
- At least two Bot episodes exist, and the scored episode shares no flow id with the fit.
- Benign rows from the same sensors support the false-positive targets being claimed. If `benign_count * target < 1`, that target is not estimable.
- The label rule above is documented with the episode intervals, and labels are not features.
- No sealed CIC-IDS2017 row is mixed in.
