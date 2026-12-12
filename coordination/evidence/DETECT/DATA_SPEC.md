# CIC-IDS2017 CSV export

This note records the header of the current CIC-IDS2017 CSV export. The files were not scored. No precision, recall, threshold, or holdout result is reported here, and nothing in this note is production-ready.

## Files and header

Eight CSV files share one header of 79 fields:

- `Monday-WorkingHours.pcap_ISCX.csv`
- `Tuesday-WorkingHours.pcap_ISCX.csv`
- `Wednesday-workingHours.pcap_ISCX.csv`
- `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv`
- `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv`
- `Friday-WorkingHours-Morning.pcap_ISCX.csv`
- `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv`
- `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv`

The header has no timestamp column, no source or destination IP column, no protocol column, and no source port column. A case-insensitive search of the header for `timestamp`, `source ip`, `destination ip`, `src ip`, `dst ip`, `protocol`, `source port`, and `src port` finds none of those names.

`Destination Port` is present. `Label` is present. The other fields are flow statistics. The name `Fwd Header Length` appears twice, so a reader that keys columns only by name cannot tell those two fields apart.

```text
Destination Port,Flow Duration,Total Fwd Packets,Total Backward Packets,Total Length of Fwd Packets,Total Length of Bwd Packets,Fwd Packet Length Max,Fwd Packet Length Min,Fwd Packet Length Mean,Fwd Packet Length Std,Bwd Packet Length Max,Bwd Packet Length Min,Bwd Packet Length Mean,Bwd Packet Length Std,Flow Bytes/s,Flow Packets/s,Flow IAT Mean,Flow IAT Std,Flow IAT Max,Flow IAT Min,Fwd IAT Total,Fwd IAT Mean,Fwd IAT Std,Fwd IAT Max,Fwd IAT Min,Bwd IAT Total,Bwd IAT Mean,Bwd IAT Std,Bwd IAT Max,Bwd IAT Min,Fwd PSH Flags,Bwd PSH Flags,Fwd URG Flags,Bwd URG Flags,Fwd Header Length,Bwd Header Length,Fwd Packets/s,Bwd Packets/s,Min Packet Length,Max Packet Length,Packet Length Mean,Packet Length Std,Packet Length Variance,FIN Flag Count,SYN Flag Count,RST Flag Count,PSH Flag Count,ACK Flag Count,URG Flag Count,CWE Flag Count,ECE Flag Count,Down/Up Ratio,Average Packet Size,Avg Fwd Segment Size,Avg Bwd Segment Size,Fwd Header Length,Fwd Avg Bytes/Bulk,Fwd Avg Packets/Bulk,Fwd Avg Bulk Rate,Bwd Avg Bytes/Bulk,Bwd Avg Packets/Bulk,Bwd Avg Bulk Rate,Subflow Fwd Packets,Subflow Fwd Bytes,Subflow Bwd Packets,Subflow Bwd Bytes,Init_Win_bytes_forward,Init_Win_bytes_backward,act_data_pkt_fwd,min_seg_size_forward,Active Mean,Active Std,Active Max,Active Min,Idle Mean,Idle Std,Idle Max,Idle Min,Label
```

Weekday words in the filenames are file names. They are not a timestamp column.

## Host-level graphs

A host-level graph needs an observed identity for each endpoint and an observed time for each edge. This export has no source address and no destination address, so a row has no host to use as a node. It has no timestamp, so a row has no observed time to place an edge. Protocol and source port are absent as well, so the flow tuple that would distinguish edges between the same hosts cannot be read from the row.

`Destination Port` and the flow statistics do not identify a host. A filename, a weekday label, or a row index is not a timestamp. A filled-in address, a zero protocol, or a zero source port would be an invented field. Those values are not in this export and must not be added to it.

## Metadata a future defensive dataset would need

A later dataset that can support host-level graphs needs the metadata below on each flow. These items are requirements for that dataset. They are not columns of the current CSV. Do not write them into these files.

- An observation timestamp from the sensor, as a Unix epoch or a datetime with a timezone offset. The sensor clock is the source. A filename, a weekday label, or a row index does not meet this.
- The source IP address as observed, and the destination IP address as observed, including address family. A placeholder endpoint string does not meet this.
- The protocol as observed by the sensor.
- The source port as observed.
- The destination port as observed. This export already has `Destination Port`. A replacement dataset still needs that port next to the source port.
- A sensor or vantage identifier, and the capture or file identifier the row came from.
- A flow identifier when the collector assigns one.
- The ground-truth label and attack category, stored outside the feature vector. This export already has `Label`.
- A content hash of each source file.
- An explicit split id for training, calibration, validation, and any untouched holdout. The split is assigned from the dataset definition. It is not recovered by inventing timestamps or endpoints.
- Direction, when the sensor knows which endpoint opened the flow.

Source and destination addresses are the host nodes. The observation timestamp orders edges. Protocol, source port, and destination port separate edges between the same pair of hosts. Flow statistics can remain features for a flow model. They do not replace the missing endpoint, time, protocol, or source port fields.
