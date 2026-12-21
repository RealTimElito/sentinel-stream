# Packet dataset shortlist

Read on 2026-12-18 from publisher dataset pages. This note does not fetch a dataset, open a pcap, open a capinfos file, open a feature CSV, open a labeled flow, follow a file host past the dataset page, execute a binary, or start a capture. It does not authorize a download. `production_ready` stays false. Scorecard gates are not claimed.

Parent commit: `934e687ba90d807bdf5f2e8ed30ea1f6431780cf`. The earlier IoT-23 and CTU-13 qualification in `docs/research/PACKET_DATASET_QUALIFICATION.md` stays as written. This note adds CICIoT2023, TON_IoT, BoT-IoT, and the other packet corpora below.

**UNRESOLVED** means the pages named in that record do not state the fact. This note does not fill the gap from a paper, a file, or a guess.

No record emits either live schema today.

- with port: `sentinel.contract.c0fa614f6027ec613980`
- without port: `sentinel.contract.8d5a869048c0231fae69`

The contract length is the original on-wire length in bytes. Captured length is a different field. A prefix, a snaplen, or a CICFlowMeter length column is not that length. Zeek payload bytes, Argus application bytes, and a column named payload are not that length. Gaussian differential entropy is `0.5*ln(2*π*e*σ²)` nats from the unbiased sample variance of those original lengths, and it is 0 when the variance is 0. Histogram Shannon entropy is a different quantity. Destination port is a feature only on the with-port schema. The live key is a bidirectional 5-tuple. Forward is the first packet's direction. Duration and mean inter-arrival are seconds. One packet has inter-arrival 0. A flow closes after an idle gap greater than 120 seconds or an active span greater than 5 seconds.

A publisher flow table can match some of those names and still fail the contract. Emitting the contract means a later packet path can compute the quantities from original lengths, packet timestamps in seconds, and the 5-tuple. Copying a flow column does not do that.

## Pursuit order

Pursuit rank 1 is the first corpus a later qualification should reopen. It is not permission to fetch. Scientific rank 1 is the strongest design for independent episodes, benign traffic, and a published length claim. Acquisition rank 1 is the clearest research-use grant on the pages that were read. A stated captured-length prefix outranks a missing license when the question is "can this emit," and a missing license outranks a clean grant when the question is "may a later copy be made."

| Pursuit | Scientific | Acquisition | Corpus | Emit today |
| --- | ---: | ---: | --- | --- |
| 1 | 3 | 5 | CIC-DDoS2019 raw pcaps | No. Snaplen and original length are UNRESOLVED. The CICFlowMeter CSV cannot emit. |
| 2 | 1 | 10 | CIC-IDS2017 raw pcaps | No. The page claims full payloads. The pcap original-length field is UNRESOLVED. The CSV cannot emit. |
| 3 | 5 | 4 | CSE-CIC-IDS2018 raw pcaps | No. Snaplen and original length are UNRESOLVED. The flow tables are a separate row and cannot emit. |
| 4 | 4 | 9 | MedBIoT raw pcaps | No. Original length is UNRESOLVED. The copy grant is thinner than a deed. |
| 5 | 2 | 11 | ISCX-IDS2012 raw pcaps | No. The page claims full payloads. The pcap original-length field is UNRESOLVED. |
| 6 | 7 | 13 | CICIoT2023 packet files | No. License, snaplen, original length, and the label method are UNRESOLVED. |
| 7 | 11 | 2 | HCRL IoT Network Intrusion pcaps | No. Snaplen and original length are UNRESOLVED. Wireless headers were removed. |
| 8 | 9 | 14 | CICIoMT2024 Wi-Fi and MQTT pcaps | No. License, snaplen, and original length are UNRESOLVED. |
| 9 | 10 | 7 | BoT-IoT original pcaps | No. Snaplen and original length are UNRESOLVED. Argus and CSV cannot emit. |
| 10 | 12 | 8 | TON_IoT network pcaps | No. Snaplen and original length are UNRESOLVED. Zeek bytes cannot emit. |
| 11 | 6 | 1 | Kitsune truncated pcaps | No. Captured length is 200 bytes. Original length is not stated. |
| 12 | 14 | 6 | Edge-IIoTset pcaps | No. Snaplen and original length are UNRESOLVED. The selected CSV cannot emit. |
| 13 | 13 | 15 | CIC IoT Dataset 2022 pcaps | No. License, snaplen, and original length are UNRESOLVED. |
| 14 | 8 | 16 | IoT-23 original pcaps | No. The per-capture README requires Stratosphere authorization. Snaplen is not stated. Zeek bytes cannot emit. |
| 15 | 15 | 3 | CTU-13 truncated mixed pcaps | No. Published prefixes are TCP 54, UDP 42, and ICMP 66 captured bytes. Original length is not stated. |
| 16 | 16 | 3 | CTU-13 botnet-only pcaps | No. Original length is UNRESOLVED, and the file has no benign traffic. |
| 17 | 17 | 12 | UNSW-NB15 | No. Academic use only. The published feature tables cannot emit the contract. |
| 18 | 18 | 4 | CSE-CIC-IDS2018 flow tables | No. The flow tables cannot emit the contract. |

## CIC-DDoS2019 raw pcaps

Pages: `https://www.unb.ca/cic/datasets/ddos-2019.html`. The download URL on that page, `http://cicresearch.ca/CICDataset/CICDDoS2019/`, is a registration form. The form's disclaimer covers the registrant's information. It is not a dataset license.

License. The dataset page says the dataset may be redistributed, republished, and mirrored in any form if the use cites the CICDDoS2019 dataset and the related paper. There is no SPDX identifier. Research use is permitted under that citation condition. This repository does not vendor the bytes.

Length. The page calls the pcaps raw captured files and says a new feature extractor may use them. It does not state a snaplen, and it does not state that the pcap original-length field holds the pre-capture on-wire length. **UNRESOLVED.** The CICFlowMeter-V3 CSV is a different artifact. Its length columns are not on-wire length. The 2026-12-21 check in `docs/research/CICDDOS2019_DOCUMENTATION_CHECK.md` read the paper metadata, the CICFlowMeter pages, and the mirrors. Capture tool, snaplen, original length, and pcap versus pcapng stay **UNRESOLVED.**

Time and headers. Attack clocks are printed as hour ranges on a first day and a second day, without a timezone and without a year. Packet timestamp resolution, microsecond versus nanosecond pcap magic, and which headers were stored are **UNRESOLVED.**

Labels. The page says flows are labeled from the timestamp, the addresses, the ports, the protocol, and the attack. That label is applied to a closed flow after the capture. It is not on the pcap and it is not available at decision time. The attack names and clock windows are on the page: PortMap, NetBIOS, LDAP, MSSQL, UDP, UDP-Lag, and SYN on the first day; NTP, DNS, LDAP, MSSQL, NetBIOS, SNMP, SSDP, UDP, UDP-Lag, WebDDoS, SYN, and TFTP on the second day. PortScan is described as present on the testing day. Whether each attack is its own pcap, or one daily pcap, is **UNRESOLVED.**

Episodes and benign traffic. The two days are separate captures. Each named window is a separate execution inside a day that also contains B-Profile background. B-Profile is generated from abstracted behaviour of 25 users for HTTP, HTTPS, FTP, SSH, and email. It is simulated benign traffic in the publisher's testbed, not an organic enterprise trace. Monday-style benign-only day is not described.

Confounding. One lab, one firewall address `205.174.165.81`, and a small set of Windows victims. The same testbed generates the benign profile and the attacks, so a benign-versus-attack difference is also a tool difference. WebDDoS is described as very low volume.

Contract. Packet counts, direction, duration, and inter-arrival could be computed only from the pcap, and only if original length and the 5-tuple survived. They were not demonstrated. Byte counts, packet-length mean, and Gaussian differential entropy cannot be emitted from the stated record. Destination port would be available to the with-port schema only from the first forward packet, which was not read. The CSV cannot supply those quantities.

## CIC-IDS2017 raw pcaps

Pages: `https://www.unb.ca/cic/datasets/ids-2017.html`. The download URL `http://cicresearch.ca/CICDataset/CIC-IDS-2017/` is a registration form of the same kind.

License. The page says the labeled flows, the full packet payloads in pcap, the profiles, and the CSVs are publicly available for researchers, and that use should cite the 2018 ICISSP paper. It does not use the redistribution sentence printed for CICDDoS2019 and CSE-CIC-IDS2018. There is no SPDX identifier. Research use by researchers is the grant the page states. Commercial use is **UNRESOLVED.**

Length. The page says "full packet payloads in pcap format" and "Complete Capture" from a mirror port, so the publisher claims the payloads were recorded. It does not state a snaplen integer, and it does not state that original length equals captured length in the pcap record. **UNRESOLVED.** The CICFlowMeter CSV is not on-wire length and cannot emit the contract. The CSV header already lacks the addresses and the packet timestamps the live builder needs.

Time and headers. The capture period is 9 a.m. Monday 3 July 2017 through 5 p.m. Friday 7 July 2017. Attack windows are clock ranges such as FTP-Patator 9:20–10:20 a.m. on Tuesday. The timezone is **UNRESOLVED.** Packet timestamp resolution and the stored header stack are **UNRESOLVED.**

Labels. Section headings and the attack table are the published schedule. The page says the CSV labels use timestamp, source and destination IPs, ports, protocol, and attack. The label is on the closed flow, after the capture. It is not available at decision time. Attacker and victim addresses are printed, including the NAT path through `205.174.165.80`.

Episodes. Monday is benign activity only. Tuesday through Friday mix scheduled attacks with the same background: FTP and SSH brute force, DoS, Heartbleed, web attacks, infiltration, Ares botnet, port scan, and LOIC DDoS. Those windows are separate executions. They share the week's testbed.

Benign traffic. B-Profile from 25 users on HTTP, HTTPS, FTP, SSH, and email. Simulated. Monday is the clean benign day. Tuesday through Friday benign is the same profile beside the attacks, and the label has to come from the schedule.

Confounding. One victim network `192.168.10.0/24`, one mirror, and NAT. The on-wire 5-tuple at the mirror can be the translated address the page diagrams, so direction and identity depend on the vantage. The same machines produce profile traffic and attack traffic.

Contract. The full-payload claim is the strongest length sentence in this shortlist, and it is still not a demonstrated original-length field. Until that field is stated, byte counts, packet-length mean, and Gaussian differential entropy are not emitted. The CSV path remains closed.

## CSE-CIC-IDS2018 raw pcaps

Pages: `https://www.unb.ca/cic/datasets/ids-2018.html` and `https://registry.opendata.aws/cse-cic-ids2018/`. The AWS registry names the UNB page as the license.

License. The UNB page says the dataset may be redistributed, republished, and mirrored in any form if the use cites CSE-CIC-IDS2018 and links to the AWS registry page. There is no SPDX identifier. Research use is permitted under that citation condition. The page also documents an AWS CLI sync of the public bucket. This note does not run it.

Length. The page says each day includes raw network traffic as pcaps, plus logs, and that a new extractor may use those pcaps. It does not say "full packet payloads," it does not state a snaplen, and it does not state that original length survived. **UNRESOLVED.**

Time and headers. Table 2 prints a date and start and finish clocks, such as Wed 14 Feb 2018, 10:32–12:09, without a timezone. Packet timestamp resolution and the stored headers are **UNRESOLVED.**

Labels. The page says labels were applied per flow from the attack schedule and the source and destination IPs and ports, plus the protocol name, after CICFlowMeter-V3 extraction. The label is not on the pcap and is not available at decision time. Attacker and victim addresses, including the pair of cloud and private addresses, are on the page.

Episodes. Separate day-long executions: FTP and SSH brute force, DoS tools, Heartbleed, web attacks, infiltration, Zeus and Ares botnets, and LOIC or HOIC DDoS. A day can hold more than one window.

Benign traffic. B-Profile agents generate HTTPS, HTTP, SMTP, POP3, IMAP, SSH, and FTP from abstracted user behaviour. The publisher presents this as a substitute for a captured enterprise trace. It is simulated benign traffic on the same AWS topology as the attacks.

Confounding. Fifty attacking machines and a victim organization of five departments, 420 machines, and 30 servers, all in one AWS lab. Benign and attack share that generation method's network. A flow-table model of this lab is not a second sensor.

Contract. The pcap path is not shown to emit original length, so the byte, mean, and entropy features stay closed. Counts, direction, duration, inter-arrival, and destination port stay undemonstrated. The flow-table row below is the known hard block and is not rescued by this pcap row.

## CSE-CIC-IDS2018 flow tables

Same UNB page. CICFlowMeter-V3 writes the CSV the page offers for machine-learning use. The page's own feature list includes forward and backward packet counts, a total forward size, packet-length mean and standard deviation, and inter-arrival statistics. The variance row is described as "Minimum inter-arrival time of packet," so the published name and the published description disagree. The page gives 600 seconds as an example flow timeout. The live contract closes at 120 seconds idle or 5 seconds active. Those CICFlowMeter columns are not on-wire original length, and they are not the live sample variance. The flow tables cannot emit either schema. This block stands even though the license gate for the dataset does not.

## MedBIoT raw pcaps

Pages: `https://cs.taltech.ee/research/data/medbiot/` and the directory indexes `https://cs.taltech.ee/research/data/medbiot/bulk/`, `bulk/raw_dataset/`, and `bulk/structured_dataset/`. The indexes name `malware/` and `normal/` directories. No pcap in those indexes was downloaded.

License. The page asks for a citation to Guerra-Manzanares, Medina-Galindo, Bahsi, and Nõmm, ICISSP 2020, DOI `10.5220/0009187802070218`. It does not name a SPDX identifier, a Creative Commons deed, or a redistribution sentence. Public placement and the statement that the dataset is suitable for IoT botnet research are not that grant. Research-use permission beyond reading the page is **UNRESOLVED.** Commercial use is **UNRESOLVED.**

Length. The page says the release is raw pcap files. It does not state a snaplen or that original length equals captured length. **UNRESOLVED.** The structured dataset was not opened. It is not the packet path.

Time and headers. No packet timestamp resolution, timezone, or header list is stated. **UNRESOLVED.** The fine-grained names encode family, legitimate versus malware, phase, and device type. A filename is not a timestamp.

Labels. Each pcap is labeled by the file: malicious or legitimate, and by the malware that was deployed. The page says all traffic was collected during malware deployment, then split by traffic source. The example is `mirai_leg_lock.pcap` for benign lock traffic during the Mirai deployment and `mirai_mal_lock.pcap` for the malware traffic. How a packet was assigned to legitimate versus malware is **UNRESOLVED.** The label is a property of the file after the split. It is not available at decision time.

Episodes. Three malware families, Mirai, BashLite, and Torii, with spreading and command-and-control phases in the fine-grained layout. Those families are separate files. They are separate episodes if a later split keeps the file boundary.

Benign traffic. Legitimate files exist for the same device types as the malware files, collected during the deployment and then split out. That is a stronger benign pairing than a separate household device. It is still traffic from the malware experiment, not a benign-only day.

Confounding. Three real devices, a Sonoff Tasmota switch, a TP-Link switch, and a TP-Link bulb, plus emulated locks, switches, fans, and lights, in a network of 83 devices. Emulated and real devices share the corpus. The filename carries the device type, so a model can shortcut on device type if the split leaks the file identity into a feature. The contract features do not include device type. The capture file must stay out of the vector.

Contract. Not emitted. Original length is unstated, so byte counts, packet-length mean, and Gaussian entropy stay closed. Counts, direction, duration, inter-arrival, and destination port were not demonstrated from a file.

## ISCX-IDS2012 raw pcaps

Page: `https://www.unb.ca/cic/datasets/ids.html`.

License. The page says the labeled traces, including full packet payloads in pcap, and the profiles, are publicly available for researchers. There is no SPDX identifier and no CICDDoS2019-style redistribution sentence. Commercial use is **UNRESOLVED.** The download control on that page was not followed. Whether it is a registration form is **UNRESOLVED.**

Length. The page says full packet payloads were kept, and that the testbed avoided the sanitization that removes payload. It does not state a snaplen or the pcap original-length field. **UNRESOLVED.**

Time and headers. Seven days are named, from Friday 11 June 2010, with sizes. Friday and Saturday are normal activity. Sunday adds infiltration, and later days add other malicious activity. The timezone, the packet timestamp resolution, and the stored headers are **UNRESOLVED.** The per-attack clock table was not fully transcribed here. A later record that needs each window has to read the same page again rather than invent times.

Labels. The page says the generated arrangement allows the traces to be labeled. The label's attachment to packets versus flows, and whether it is available at decision time, are **UNRESOLVED** beyond the statement that the traces are labeled. A label produced with the generation schedule is a post-capture label.

Episodes and benign traffic. Multi-stage attack scenarios supply the anomalous portion. Two named days contain no malicious activity. Benign behaviour is abstracted from the center's users into profiles and then generated by agents. It is simulated benign traffic in a controlled testbed.

Confounding. One controlled testbed produces both portions. Payload retention removes one sanitization confound and leaves the profile-generation confound.

Contract. Same limit as CIC-IDS2017. The full-payload sentence is not a demonstrated original-length field, so the contract is not emitted.

## CICIoT2023 packet files

Page: `https://www.unb.ca/cic/datasets/iotdataset-2023.html`. Download URL `http://cicresearch.ca/IOTDataset/CIC_IOT_Dataset2023/` is a registration form. The form disclaimer is about the registrant. It is not a dataset license.

License. The dataset page has no license section, no SPDX identifier, and no research-use sentence. Research-use permission is **UNRESOLVED.** Commercial use is **UNRESOLVED.**

Length. The PCAP directory is described as the original traffic captured during the attacks, stored as `.pcp` files. The page does not say pcap, snaplen, or original versus captured length. Whether `.pcp` is a pcap is **UNRESOLVED.** The CSV is features extracted with DPKT after Mergecap and tcpdump splits. Those extracted features are not on-wire length. The supplementary source was not opened.

Time and headers. No capture calendar, timezone, timestamp resolution, or header list is on the page. **UNRESOLVED.**

Labels. The page says 33 attacks in seven categories, DDoS, DoS, Recon, Web-based, Brute Force, Spoofing, and Mirai, were executed by malicious IoT devices against other IoT devices, and that the CSV supports malicious-versus-benign and attack classification. How a packet or a flow received a label, and whether the label exists at decision time, are **UNRESOLVED.**

Episodes. Thirty-three attacks are claimed as separate executions in one 105-device topology. The page does not say that each attack is its own file. File boundaries are **UNRESOLVED.**

Benign traffic. Benign is a class in the stated evaluation goal. How benign traffic was collected, and whether it is the idle behaviour of the same devices, are **UNRESOLVED.**

Confounding. One CIC IoT lab, 105 devices, attackers and victims both IoT devices. That reduces the "attacker laptop versus victim camera" shortcut and leaves a single-lab shortcut. Device identity versus attack identity is **UNRESOLVED.**

Contract. Not emitted. Original length, timestamps, and the 5-tuple were not stated. The CSV path is closed.

## HCRL IoT Network Intrusion pcaps

Pages: `https://ocslab.hksecurity.net/Datasets/iot-network-intrusion-dataset` and `https://ieee-dataport.org/open-access/iot-network-intrusion-dataset` (DOI `10.21227/q70p-q449`).

License. The IEEE DataPort record sets the license to Creative Commons Attribution 4.0, `https://creativecommons.org/licenses/by/4.0/`. SPDX: `CC-BY-4.0`. The deed permits research use, including commercial use, with attribution. The lab page asks for a citation and says the attacks were created for academic purpose. That sentence describes the experiment. It does not add a commercial restriction on the IEEE record. The lab page also names a Dropbox link. The Dropbox URL was not opened.

Length. The pages say 42 raw pcap files. They do not state a snaplen or original versus captured length. **UNRESOLVED.**

Time and headers. Captures are "at different time points." Packet timestamp resolution and timezone are **UNRESOLVED.** The packets were captured in monitor mode, and Aircrack-ng removed the wireless headers. The 802.11 header is not in the published file. Whether the remaining frame is Ethernet plus IPv4 with ports, and whether both directions of a flow survived that conversion, are **UNRESOLVED.**

Labels. The category is the capture: the lab page contrasts Mirai Botnet with the other attacks, which were simulated with tools such as Nmap. A per-packet label file is not named. The label is the file, after the capture. It is not available at decision time. The attack inventory beyond Mirai, Nmap-style simulation, and a later brute-force addition is **UNRESOLVED** at the level of a complete list. The page says brute-force files were added on 20 September 2019.

Episodes. Forty-two files at different times. They are separate captures. Whether one file mixes benign device traffic with one attack is **UNRESOLVED.**

Benign traffic. Two real devices, an SKT NUGU speaker and an EZVIZ camera, plus laptops and phones on one wireless LAN. A benign-only capture is not named as such. **UNRESOLVED.**

Confounding. The Mirai packets were generated on a laptop and then manipulated so they appear to come from the IoT device. That is a forged device identity inside the attack class. The other attacks are tool simulations on the same wireless LAN. A detector can latch onto the manipulation, the tool, or the two device types.

Contract. Not emitted. Removing the wireless headers does not state that IP, ports, and original length remain. Byte counts, packet-length mean, and Gaussian entropy stay closed.

## CICIoMT2024 Wi-Fi and MQTT pcaps

Page: `https://www.unb.ca/cic/datasets/iomt-dataset-2024.html`. Download URL `http://cicresearch.ca/IOTDataset/CICIoMT2024/` was not opened. The dataset page links it as the download. Whether that URL is the same registration form is **UNRESOLVED.**

License. The dataset page has no license section and no SPDX identifier. Research-use permission is **UNRESOLVED.**

Length. The Wi-Fi/MQTT and Bluetooth directories are described as original pcap captures. A CSV of extracted features sits beside the Wi-Fi/MQTT pcaps. The page does not state a snaplen or original versus captured length. **UNRESOLVED.** The published feature table is a windowed extract: header length, rates, flag rates, and a size summary whose minimum is 42 and maximum is 1514. That table is not the per-packet original-length series. Its IAT figures are tens of millions and are not seconds. The CSV cannot emit the contract.

Time and headers. No calendar, timezone, or pcap timestamp resolution is stated. **UNRESOLVED.** Wi-Fi/MQTT was taken with a network tap between the switch and the devices. Bluetooth Low Energy used a malicious PC and a smartphone. BLE is a different link. Whether those pcaps contain an IP 5-tuple is **UNRESOLVED.** The contract path needs that 5-tuple. The BLE files stay out of the packet candidate until a page states the 5-tuple.

Labels. Files are grouped into publisher train and test splits, and into attack names: SYN, TCP, ICMP, and UDP floods as DoS and DDoS; ping sweep, vulnerability scan, OS scan, and port scan; ARP spoofing; MQTT malformed data, connect floods, and publish floods. The label is the directory. It is not available at decision time. The publisher train/test split is not a sensor-time order. A filename is not a start time.

Episodes. Each named attack is a separate execution in the prose. Whether each is one pcap is implied by the directory description and was not checked against a listing. **UNRESOLVED** at file granularity.

Benign traffic. The attacks directory is described as containing original attack and benign pcaps. Profiling captures, power, idle, active, and interaction, are a second benign source, including an empty-lab idle period. Attack-file benign and profiling benign are different experiments.

Confounding. Forty devices, 25 real and 15 simulated, one tap, and a separate BLE vantage. Simulated and real devices share the corpus. The publisher split can put the same attack style on both sides of train and test. That is a leakage risk a later split would have to replace with time order, which the page does not give.

Contract. Not emitted from the CSV or from the unopened pcaps. BLE is not shown to have a destination port.

## BoT-IoT original pcaps

The live project page `https://research.unsw.edu.au/projects/bot-iot-dataset` returned HTTP 503 on 2026-12-18 and redirected to `https://research.unsw.edu.au/researcher`. The text below is from the Wayback copy of that project page at `https://web.archive.org/web/20261209214208/https://research.unsw.edu.au/projects/bot-iot-dataset`, and from the author-submitted IEEE DataPort record `https://ieee-dataport.org/documents/bot-iot-dataset` (DOI `10.21227/r7v2-x988`), last updated on that record 30 January 2026.

License. The project page says free use for academic research is granted in perpetuity, commercial use needs the authors' agreement, the authors assert copyright, and use must cite the papers named there. The DataPort record's license field is Creative Commons Attribution 4.0. Those two statements conflict. This note does not treat CC-BY 4.0 as canceling the academic-only sentence. Academic research use is granted on the project page, with citation. Commercial use is not granted. The project page says the files can be downloaded from a link on that page. That link was not followed. The DataPort format field lists CSV. The instructions on the same record also name original pcaps. Which host actually serves the pcap bytes is **UNRESOLVED.**

Length. Both pages call the pcaps the original captures, 69.3 GB and more than 72 million records. The abstract says the testbed addresses capturing complete network information. Neither page states a snaplen or that original length equals captured length. **UNRESOLVED.** Argus files and the CSV, including the 5 percent MySQL extract of about 3 million flow records, are not on-wire length.

Time and headers. No timezone, packet timestamp resolution, or header list is stated. **UNRESOLVED.**

Labels. Files were separated by attack category and subcategory to assist labeling. The label is the file boundary, assigned by the collection, not a decision-time label. Categories on the page: DDoS, DoS, OS and service scan, keylogging, and data exfiltration, with DDoS and DoS further split by protocol.

Episodes. Category files are separate episodes if the file boundary is kept. The page does not say that a category file contains only that attack. **UNRESOLVED.**

Benign traffic. The environment combines normal and botnet traffic. The IEEE abstract says legitimate and simulated IoT traffic. Whether normal traffic is its own files or remains inside the attack files is **UNRESOLVED.**

Confounding. One UNSW Canberra Cyber Range lab. Simulated IoT services share the network with the attacks. A normal-versus-botnet difference can be a simulator difference. The 5 percent extract is a query sample, not a time-ordered holdout.

Contract. Not emitted. Argus and CSV stay closed. The pcap path lacks a stated original length.

## TON_IoT network pcaps

The live project page `https://research.unsw.edu.au/projects/toniot-datasets` returned HTTP 503 on 2026-12-18. The text below is from the Wayback copy `https://web.archive.org/web/20261215181657/https://research.unsw.edu.au/projects/toniot-datasets` and from `https://ieee-dataport.org/documents/toniot-datasets` (DOI `10.21227/fesz-dm97`).

License. The project page grants free academic research use in perpetuity, requires citation of the papers listed there, and says commercial use is allowable after asking the author, who asserts copyright. The DataPort license field is Creative Commons Attribution 4.0. Those statements conflict. Academic research use is the grant this note records. CC-BY 4.0 is not treated as a commercial grant. The download link on the project page was not followed. DataPort comments that offer a file host are not the publisher's file list. Where the pcap bytes are served is **UNRESOLVED.**

Length. Network datasets were collected as pcaps, Zeek log files, and Zeek CSVs. No snaplen and no original-versus-captured statement. **UNRESOLVED.** Zeek connection payload bytes and IP byte totals are not on-wire packet length. Telemetry CSVs, Windows Performance Monitor logs, and Linux audit text are not the packet contract.

Time and headers. No packet timestamp resolution, timezone, or header list. **UNRESOLVED.**

Labels. Processed CSVs carry a label column. The page says the four dataset families were filtered to standard features and a label. The label is on the processed file, after collection. It is not available at decision time. The attack sentence on the project page names DoS, DDoS, and ransomware as examples against web applications, IoT gateways, and computer systems. A complete attack inventory is **UNRESOLVED** on the pages read. A folder of record counts was named and not opened.

Episodes. Normal and attack events were gathered in parallel on one testbed. Separate episode files are not listed for the network pcaps. **UNRESOLVED.**

Benign traffic. Normal events are part of the parallel collection, from the same network as the attacks. The page does not describe an organic enterprise trace or a benign-only day.

Confounding. Virtual machines, physical systems, cloud and fog platforms, and more than ten IoT and IIoT sensors, including weather and Modbus, in the UNSW Canberra IoT lab. Telemetry identity and network identity can diverge. A label that is constant per virtual machine is a device shortcut. The contract must not receive the host, the sensor name, or the dataset family as a feature.

Contract. Not emitted. The Zeek CSV cannot supply original packet lengths, the live inter-arrival, or the Gaussian entropy. The pcap path is unstated on length and on the 5-tuple's survival.

## Kitsune truncated pcaps

Page: `https://archive.ics.uci.edu/dataset/516/kitsune+network+attack+dataset` (DOI `10.24432/C5D90Q`).

License. UCI states Creative Commons Attribution 4.0 International. The page says this allows sharing and adaptation for any purpose with appropriate credit. SPDX: `CC-BY-4.0`. Research use is permitted. This repository does not vendor the bytes.

Length. Each attack directory contains a pcapng "truncated to 200 bytes for privacy reasons," described as the original N packets in truncated form. Two hundred bytes is the captured length. The page does not state that the pcapng original-length field still holds the pre-truncation on-wire length. Using 200 as the contract length would substitute captured length for original length. The contract cannot emit byte counts, packet-length mean, or Gaussian differential entropy from that prefix.

Time and headers. The feature description is a per-packet arrival order. Timestamp resolution, timezone, and which headers sit inside the 200-byte prefix are **UNRESOLVED.** A 200-byte prefix usually covers an Ethernet and IPv4 header, and it is not a guarantee the page states.

Labels. `<Attack>_labels.csv` is an N-by-1 vector aligned with the pcapng. The page says 1 is malicious and 0 is not. For the man-in-the-middle attacks, every packet that passed through the man-in-the-middle is 1. The label is per packet, produced for the release. It is not available at decision time. The 115-column feature CSV is a behavioral snapshot of the sender and the channel. It is not the contract, and it is not on-wire length.

Episodes. Nine attack captures, each in its own directory, on a commercial IP surveillance system and an IoT network: reconnaissance, man-in-the-middle, denial of service, and botnet malware. The page names an SSL renegotiation attack on a camera and a Mirai infection over Telnet, and points the rest of the attack list at the paper. The paper was not used as a source. The full nine names are **UNRESOLVED** beyond those categories and the two examples. Each directory is one episode.

Benign traffic. Label 0 packets sit in the same capture as label 1 packets. That is benign traffic from the attacked network, not a different household device. The man-in-the-middle rule labels every transited packet malicious, so a benign packet that only shares the path can be labeled malicious. That rule is a label-definition limit.

Confounding. One surveillance-and-IoT rig. The Mirai infection is real malware behaviour as described. The SSL renegotiation is a tool flood against a camera. Device identity is still a shortcut if only some cameras are attacked.

Contract. Counts, direction, duration, inter-arrival, and destination port might be recoverable from a 200-byte prefix when the ports fall inside it. The page does not demonstrate that, and the length features cannot be emitted. Kitsune stays blocked on length in the same way a stated prefix blocks CTU-13.

## Edge-IIoTset pcaps

Page: `https://ieee-dataport.org/documents/edge-iiotset-new-comprehensive-realistic-cyber-security-dataset-iot-and-iiot-applications` (DOI `10.21227/mbc1-1h68`).

License. The record's license field is Creative Commons Attribution 4.0. The instructions on the same page say free use for academic research is granted in perpetuity, and commercial use is allowable after asking the lead author, who asserts copyright. Those statements conflict. Academic research use, with citation of the IEEE Access 2022 paper named there, is the grant this note records. CC-BY 4.0 is not treated as a commercial grant. The instructions send the reader to a Kaggle dataset for updates and show a Kaggle download that needs an account. This note does not use Kaggle as the source of the facts above.

Length. Normal traffic is released as a pcap per sensor, and attack traffic as a pcap per attack, plus CSVs. No snaplen and no original-versus-captured statement. **UNRESOLVED.** The selected machine-learning CSV is a third artifact. The instructions drop `frame.time`, the address columns, `tcp.payload`, `tcp.srcport`, `tcp.dstport`, and `udp.port` before fitting. `tcp.payload` is payload, not on-wire length. That CSV cannot emit the contract. Dropping the ports and the time also removes the with-port feature and the clock.

Time and headers. `frame.time` exists in the CSV the instructions then drop. The unit, the timezone, and the pcap timestamp resolution are **UNRESOLVED.**

Labels. The attack label is the file name: Backdoor, DDoS HTTP flood, DDoS ICMP flood, DDoS TCP SYN flood, DDoS UDP flood, MITM, OS fingerprinting, password, port scanning, ransomware, SQL injection, uploading, vulnerability scanner, and XSS. The instructions call this list both "13 documents" and then name fourteen files. Which count is right is **UNRESOLVED.** The label is the file, after the capture.

Episodes. Each attack pcap is a separate execution in the directory design. Normal pcaps are separate again, one sensor each. A 24-hour rotation problem does not arise on the page. Whether an attack pcap also contains that sensor's benign packets is **UNRESOLVED.**

Benign traffic. Normal files are the sensor's own traffic: ultrasonic distance, flame, heart rate, IR receiver, Modbus, pH, soil moisture, sound, temperature and humidity, and water level. The heart-rate entry repeats the flame-sensor filenames. Whether a heart-rate pcap exists under its own name is **UNRESOLVED.**

Confounding. Benign traffic is one sensor's file, and attack traffic is another file from a seven-layer lab that includes ThingsBoard, MQTT, Modbus, SDN, and other platforms. A benign-versus-attack difference is also a sensor difference and a capture difference. That is a poor pairing for a shortcut test. The contract must not receive the sensor name or the file name.

Contract. Not emitted. The CSV path is closed by construction. The pcap path lacks original length.

## CIC IoT Dataset 2022 pcaps

Page: `https://www.unb.ca/cic/datasets/iotdataset-2022.html`. Download URL `http://cicresearch.ca/IOTDataset/CIC_IOT_Dataset2022/` was not opened.

License. The page has no license section and no SPDX identifier. Research-use permission is **UNRESOLVED.**

Length. Captures were made with Wireshark and dumpcap. The six experiment directories are packet captures. No snaplen and no original-versus-captured statement. Wireshark's default snaplen is not a fact the page states. **UNRESOLVED.**

Time and headers. Idle and active captures are named by date for 30 days. The timezone and the pcap timestamp resolution are **UNRESOLVED.** The page does not list the stored headers. Wireshark on an Ethernet NIC and on a wireless NIC can store different link headers. Which interfaces were saved is **UNRESOLVED** beyond the statement that both the gateway NIC and the switch NIC were listened to.

Labels. The directory is the experiment: power, idle, interactions, scenarios, active, and attacks. Attacks are Flood and RTSP brute force, the latter with Hydra and Nmap, three captures per device. The label is the directory. It is not available at decision time.

Episodes. Power, idle, interaction, scenario, and active are separate experiments from the two attacks. The two attacks are separate from each other. They are not thirteen mixed botnet scenarios.

Benign traffic. Idle is an empty lab overnight. Active allows researchers in the lab. Interactions and scenarios are scripted device use. That benign traffic is real devices, and it is a different experiment from the attack captures.

Confounding. Real IoT devices on one lab switch and one Vera Plus hub, with Wi-Fi, Zigbee, Z-Wave, and Bluetooth named in the topology. Zigbee and Z-Wave captures may not contain an IP 5-tuple. **UNRESOLVED.** Attack versus idle is also attack-experiment versus idle-experiment, so the class and the capture move together. The dataset's own case study is device-type identification, which is the shortcut this contract has to measure rather than absorb.

Contract. Not emitted. Destination port exists only for the IP captures, which were not separated on the page.

## IoT-23 original pcaps

Pages: `https://www.stratosphereips.org/datasets-iot23`, `https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/README.md`, and `https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-34-1/README.md`. The Stratosphere page cites Zenodo `http://doi.org/10.5281/zenodo.4743746`. The Zenodo record was not read.

License. The MCFP index says the licence is CC-BY and links `https://creativecommons.org/licenses/by/2.0/`. The Stratosphere page that was read does not itself print that deed. The same host's per-capture README says: "You need authorization from the Stratosphere Lab to use these files." The index grant and the README sentence conflict. Research use is not recorded as permitted while the authorization sentence stands. A local copy is not permitted by this record. The publisher prints `https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/iot_23_datasets_full.tar.gz` as the full archive and a smaller archive of labeled flows without the pcaps. Neither archive is fetched.

Length. The Stratosphere page calls `.pcap` the original pcap from the network capture. It does not state a snaplen, and it does not say original length equals captured length. A capinfos sidecar is named on the scenario README and was not opened. **UNRESOLVED.** The labeled artifact is `bro/conn.log.labeled`. Zeek payload and response-byte counts are not on-wire packet length.

Time and headers. Capture 34-1's README gives the narrative start "Fri Dec 21 15:49:28 CET 2018" and duration 86397.071327 seconds. That CET line is one scenario's timeline, not a packet timestamp. The other scenario clocks were not all transcribed. Packet timestamp resolution inside the pcap is **UNRESOLVED.** Stored headers are **UNRESOLVED.** Malware pcaps are rotated every 24 hours, and some captures stop early. Rotations of one infection are one episode.

Labels. An analyst labels flows. The original pcap is analysed manually, suspicious flows are marked in a dashboard, and the Flaber script compares each Zeek `conn.log` flow with the rules in the spreadsheet the page links. The label is on the closed Zeek flow. It is not available at decision time. The page's own rule text uses response-byte thresholds, a suspicious destination port, a destination IP treated as a controller, periodic similar connections, a shared port, a similar transmitted size, and many destination IPs. Destination port and destination IP are label inputs. Destination port is also the with-port feature, so that schema shares a label proxy. Response bytes are a Zeek payload quantity, not a contract feature, and they remain a label proxy.

Episodes. Twenty malware executions and three benign device captures. The malware names on the index include Mirai, Torii, Gafgyt, Kenjiro, Okiru, Hakai, IRCBot, Hajime, Muhstik, and Hide and Seek. Capture 34-1's labeled-flow counts include Benign, C&C, DDoS, and PartOfAHorizontalPortScan in the same scenario. Benign-labeled flows inside a malware scenario are whatever the rules did not mark. They are not the three device captures.

Benign traffic. The three benign scenarios are a Philips HUE lamp, an Amazon Echo, and a Somfy door lock, real hardware, each in its own capture, on a controlled network with an internet connection. They are different devices from the Raspberry Pi used for every malicious scenario.

Confounding. A benign-versus-malware difference on the scenario split is also a device difference and a capture difference. Capture 34-1 names the infected device `192.168.1.195` on origin device RPi02. The address is a label proxy because the rules also use destination IP, and the infected host is the malware endpoint. IP, MAC, TTL, and scenario id stay out of both feature vectors.

Contract. Not emitted. The authorization block is sufficient to keep the files closed. The missing original length is independently sufficient. The Zeek log cannot emit packet-length mean, sample variance, or the live inter-arrival, and Zeek timeouts are not the 120 second and 5 second limits.

## CTU-13 truncated mixed pcaps

Pages: `https://www.stratosphereips.org/datasets-ctu13`, `https://mcfp.felk.cvut.cz/publicDatasets/CTU-13-Dataset/README.md`, `https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-42/README.md`, and `https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-43/README.md`. The truncation essay linked from those READMEs, `https://stratosphereips.org/new-dataset-ctu-13-extended-now-includes-pcap-files-of-normal-traffic.html`, returned HTTP 404 on 2026-12-18. The byte counts are taken from the scenario READMEs, which state them directly. The dataset page cites `https://doi.org/10.1016/j.cose.2014.05.011`. The paper was not used as a source.

License. The MCFP index says the licence is CC-BY and links `https://creativecommons.org/licenses/by/2.0/`. SPDX: `CC-BY-2.0`. The deed permits research use, including commercial use, with attribution. Scenario READMEs say the files may be used when the project and the authors are referenced. That matches the licence. The license gate does not block the published files. This repository does not vendor them.

Length. Scenarios 42 and 43 say `*truncated.pcap.bz2` keeps only the starting bytes of each packet: TCP 54, UDP 42, ICMP 66. Those prefixes are captured length. The READMEs do not state that the pcap original-length field still holds the pre-truncation on-wire length. Original length is not stated. Using 54, 42, or 66 as the contract packet length would substitute captured length for original length. The contract cannot emit byte counts, packet-length mean, or Gaussian differential entropy from that prefix.

Time and headers. Scenario 42's narrative clock is "Wed ago 10 15:58:00 CEST 2011". Scenario 43 prints CEST start and stop times on 11 August 2011. Those lines are capture narratives. Packet timestamp resolution inside the truncated file is **UNRESOLVED.** The other eleven scenario clocks were not all transcribed. A prefix sized for Ethernet, IPv4, and a transport header without options does not, on the page, guarantee that options still leave the ports inside the prefix. Which headers actually survived is **UNRESOLVED.**

Labels. The dataset page says each scenario was labeled manually inside the NetFlow files. Scenario READMEs assign Background to every unidirectional flow, then LEGITIMATE where filters match, then Botnet on flows to or from the infected addresses. They say the bidirectional files are the ones to use, that labels beginning with From-Botnet are the malware flows, and that To-Botnet is traffic toward the infected host from unknown computers and is not, on that page, a malicious label. The label sits on a closed NetFlow after the capture. It is not on the pcap and it is not available at decision time. The infected address is a label proxy. Scenario 42 names `147.32.84.165`.

Episodes. Thirteen scenarios, each a malware execution. Inside one scenario the capture mixes background, normal, and one botnet. The thirteen scenarios are not one capture.

Benign traffic. Named normal hosts exist, and the READMEs warn that the web, DNS, and MATLAB servers are less reliable as normal. Background is the initial label for every flow and is not verified benign. The first part of scenario 43 is described as university traffic before the malware started. That separation is a narrative clock, not a label on the truncated pcap.

Confounding. The mixed truncated file was taken on the main router of the university network. One infected virtual machine shares the trace with the department. A botnet score that collapses to the infected address is the label rule itself.

Contract. Not emitted from the stated prefix. The Argus bidirectional tables remain a different artifact and are not the packet candidate. Their published fields were not re-opened. The earlier qualification already found that those tables do not name the contract quantities.

## CTU-13 botnet-only pcaps

Same scenario READMEs. `botnet-capture-20110810-neris.pcap` and `botnet-capture-20110811-neris.pcap` are described as public captures of only the botnet traffic, taken on the interface of the infected virtual machine. They are not given the 54/42/66 prefix. The READMEs still do not state a snaplen or that original length equals captured length. **UNRESOLVED.** The file is the attack class by construction, so it has no benign packets for a false-positive measurement. The complete mixed pcap that would contain background, normal, and botnet together is stated to be unpublished because it contains private user traffic. The botnet-only file cannot emit a benign-versus-attack contract evaluation. It also cannot emit the length features until original length is stated.

## UNSW-NB15

The live project page `https://research.unsw.edu.au/projects/unsw-nb15-dataset` returned HTTP 503 on 2026-12-18. The text below is from the Wayback copy `https://web.archive.org/web/20261214084658/https://research.unsw.edu.au/projects/unsw-nb15-dataset`.

License. The page says free use for academic research is granted in perpetuity, commercial use should be agreed by the authors, and Nour Moustafa and Jill Slay assert copyright. Use must cite the papers listed on the page. There is no SPDX identifier. The grant is academic-only. That block remains.

Length and the contract. The page says tcpdump captured 100 GB of raw traffic, for example pcap files, and that Argus, Bro-IDS, and twelve algorithms produce 49 features with the class label, described in `UNSW-NB15_features.csv`. That CSV was not opened. The page names the ground-truth table `UNSW-NB15_GT.csv` and the event list `UNSW-NB15_LIST_EVENTS.csv`. It does not name a packet-length sample variance, a single packet-length mean, or a single mean inter-arrival in seconds. The published feature tables cannot emit the contract. The pcap files are named. Their snaplen and original length are **UNRESOLVED**, so the pcap path is not shown to emit either. IXIA PerfectStorm generated a hybrid of real modern normal activity and synthetic contemporary attack behaviour in the UNSW Canberra Cyber Range. Nine attack types are named: Fuzzers, Analysis, Backdoors, DoS, Exploits, Generic, Reconnaissance, Shellcode, and Worms. The label comes from the ground-truth table and the event list, after generation. It is not available at decision time. Synthetic attacks and generated normal traffic share one tool and one lab. That confounding does not repair the feature gap.

## Standing blocks

These four limits stay, in the words the pages support.

- IoT-23. The per-capture README asks for Stratosphere authorization. The CC-BY 2.0 line on the MCFP index does not clear that sentence.
- CTU-13. The published truncated mixed prefixes are TCP 54, UDP 42, and ICMP 66 captured bytes. Original length is not stated.
- UNSW-NB15. Academic use only. The published feature tables cannot emit the contract.
- CSE-CIC-IDS2018 flow tables. They cannot emit the contract. CICFlowMeter length columns are not on-wire length. The raw-pcap row is a different record and is also unemitted.

## What a later record would still have to show

A corpus moves off this list only when a new note, from the publisher page or from an authorized inspection of a file, shows all of the following.

- A research-use grant that is not contradicted by an authorization sentence or an academic-only sentence on the same host.
- The pcap original-length field, distinct from captured length, for every packet the contract will count.
- Packet timestamps that convert once into seconds, with the timezone of any schedule that assigns labels.
- A 5-tuple so direction and, on the with-port schema only, the first forward destination port can be read.
- Labels whose inputs are not the contract features, or a paired with-port and no-port report that treats the shared inputs as label proxies.
- At least two independent episodes, and benign traffic that is not only the complement of an infected address and not only a different device in a different capture.

Until those are shown, `scripts/evaluate_cross_dataset.py` is unchanged, no dataset is fetched, and neither schema is scored on these corpora.
