# CIC-DDoS2019 documentation check

Read on 2026-12-21 from public web pages only. This note does not fetch a dataset, a pcap, an archive, a CSV, or a ground-truth file. It does not submit the registration form. It does not send a message to the publisher. `production_ready` stays false. `can_emit_contract` stays false for this corpus. Scorecard gates are not claimed.

Parent commit: `92f3026055978d436fa1618d6cd9fd3127e6d120`. The CIC-DDoS2019 record in `docs/research/PACKET_DATASET_SHORTLIST.md` stays as written. This note checks whether any public source closes the length question that record left open.

The question is narrow. The live contract needs the original on-wire length of every packet. A later offline path reads that from the classic pcap record field `orig_len`. A snaplen below the frame size keeps `orig_len` but stores a prefix. A tool that rewrote `orig_len` to the stored length would lose the fact. The pages must say which happened, or the bytes must be inspected.

**CONFIRMED** means the publisher states the fact on a page named below. **INFERRED** means the fact follows from what a page states but is not stated. **UNRESOLVED** means no source read here states it.

## Sources read

| Source | URL | Result |
| --- | --- | --- |
| UNB CIC dataset page | `https://www.unb.ca/cic/datasets/ddos-2019.html` | Read in full. |
| Download link on that page | `http://cicresearch.ca/CICDataset/CICDDoS2019/` | Registration form. Read, not submitted. |
| Paper, Sharafaldin et al., ICCST 2019 | `https://ieeexplore.ieee.org/abstract/document/8888419`, DOI `10.1109/CCST.2019.8888419` | Paywalled. The abstract page body did not render. Full text not read. |
| OpenAlex record for the paper | `https://api.openalex.org/works/doi:10.1109/CCST.2019.8888419` | `oa_status` is `closed`. `any_repository_has_fulltext` is false. |
| UNB CIC applications page, CICFlowMeter | `https://www.unb.ca/cic/research/applications.html` | Read. Describes flows, not capture. |
| CICFlowMeter README | `https://github.com/ahlashkari/CICFlowMeter` | Read. Build and run notes only. |
| Hugging Face mirror metadata | `https://huggingface.co/api/datasets?search=ddos2019` | One mirror, `RonaldoMPF/CIC-DDoS2019-15C`, tagged `format:csv`. No pcap. |
| Zenodo third-party record | `https://zenodo.org/records/24335258` | "Ground truth CIC-DDOS2019 Day 1", flow ground truth in RAR parts. Landing page only. No file opened. Not the publisher. |

Web search engines were not usable from this session. DuckDuckGo returned a challenge page. Bing search is disallowed by its `robots.txt`. A published critique of the CIC-DDoS2019 pcaps may exist and was not found.

## Findings

| Fact | Status | Evidence |
| --- | --- | --- |
| Capture tool | UNRESOLVED | The dataset page does not name tcpdump, dumpcap, Wireshark, or a tap. The paper full text was not read. CICFlowMeter is the flow extractor, not the capture tool. |
| Snaplen | UNRESOLVED | No snaplen integer on any page read. |
| Full-length versus truncated | UNRESOLVED | The page says the dataset "resembles the true real-world data (PCAPs)" and that "we recorded the raw data including the network traffic (Pcaps)". It does not say "full packet payloads", which the CIC-IDS2017 page does say. "Raw" is not a snaplen statement. |
| `orig_len` preserved | UNRESOLVED | No page mentions original length, captured length, or a header-only capture. |
| File format, pcap versus pcapng | UNRESOLVED | The page calls the files "PCAP" and "Pcaps". That word is used for both formats in practice. Classic libpcap magic, nanosecond magic, or pcapng is not stated. |
| Organization | CONFIRMED, partly | "The dataset has been organized per day. For each day, we recorded the raw data including the network traffic (Pcaps) and event logs (windows and Ubuntu event Logs) per machine." Whether "per machine" applies to the pcaps or only to the event logs is UNRESOLVED. |
| License and redistribution | CONFIRMED | "You may redistribute, republish and mirror the CICDDoS2019 dataset in any form. However, any use or redistribution of the data must include a citation to the CICDDoS2019 dataset and related published paper." No SPDX identifier. |
| Access path | CONFIRMED | The page's download link opens "CIC DATASET DOWNLOAD FORM". Its disclaimer covers the registrant's information only. It is not a dataset license. |
| Label method | CONFIRMED | The CSV has "labeled flows based on the time stamp, source, and destination IPs, source and destination ports, protocols and attack". Labels are on CICFlowMeter-V3 flows, after capture. They are not on the pcap. |
| Label timing | CONFIRMED, partly | Attack windows are printed per day, for example "PortMap 9:43 - 9:51" on the first day and "NTP 10:35 - 10:45" on the second day. Timezone, calendar date, and year are UNRESOLVED on the page. |
| Paper access | CONFIRMED | OpenAlex reports the paper as closed access with no repository full text. |
| Mirrors | CONFIRMED for what was read | The one Hugging Face mirror is a preprocessed 15-column CSV. The Zenodo record is third-party flow ground truth. Neither is a pcap mirror, and neither states capture settings. |
| Snaplen from the testbed design | INFERRED, weak | The page describes a lab testbed with a firewall at `205.174.165.81` and Windows and Ubuntu victims. Full-frame capture is common for such testbeds. That is not evidence for this corpus, and this note does not rely on it. |

## Known issues stated by the page

These are inconsistencies in the publisher's own text. They are CONFIRMED as printed. Which reading is correct is UNRESOLVED.

- The text says 12 attacks ran "on the training day and 7 attacks including PortScan ... in the testing day". The table names the 7-attack day "First Day" and the 12-attack day "Second Day". The day order and the training/testing split are therefore ambiguous from the page.
- The text names PortScan on the testing day. The table names PortMap on the first day and does not list PortScan.
- The server address changes between days, `192.168.50.1` on the first day and `192.168.50.4` on the second. The Windows victims are reassigned: Win 7 is `192.168.50.8` on the first day and `192.168.50.9` on the second, and the others shift by one. A label join keyed on addresses must use the per-day table.
- The first-day SYN window runs "11:28 - 17:35" and the second-day TFTP window runs "13:35 - 17:15". Both run to the end of the printed day. Whether benign-only intervals exist after the last attack window is UNRESOLVED.
- "The traffic volume for WebDDoS was so low". WebDDoS cannot support a per-class estimate from this description.

## What this check does not do

No byte from a CIC-DDoS2019 pcap was read. `orig_len`, snaplen, link type, and timestamp resolution live in the pcap global header and record headers. Only those bytes can confirm them, and only a publisher statement can confirm them without bytes. Neither exists in the sources above.

`eval/cicids2017_validation.json` is not touched. Its SHA-256 stays `0d4ce12f8de1bfca4dd403c3b7c0f8386f5dd39ecd1121a546d3de6fba194a0d`. Both live schemas stay as published, `sentinel.contract.c0fa614f6027ec613980` with port and `sentinel.contract.8d5a869048c0231fae69` without port.

## Recommendation

CIC-DDoS2019 stays pursuit rank 1 and does not move to an acquisition decision on public documentation. The license gate is open under the citation condition. The length gate is still UNRESOLVED after the public pages, the paper metadata, and the mirrors were read.

Two routes can close the length gate. Each needs its own approval before it starts.

1. A publisher statement. A short question to CIC asking for the capture tool, the snaplen, and whether `orig_len` equals the on-wire frame length. Sent on 2026-12-22, reply pending; the sent text is in `docs/research/CICDDOS2019_CLARIFICATION_REQUEST.md`.
2. A bounded header inspection. Read only the pcap global header and a sample of record headers, and record `snaplen`, link type, magic, and the count of records with `caplen < orig_len`. Behind the registration form, this likely means fetching at least one whole archive. That is a dataset download and is not approved.

Until one of those is recorded in a new qualification note, `can_emit_contract` stays false for CIC-DDoS2019, and `production_ready` stays false.
