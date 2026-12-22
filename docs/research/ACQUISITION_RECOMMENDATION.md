# Acquisition recommendation

Written 2026-12-19. This note sits on the merge of the packet shortlist, the unsent IoT-23 clarification, the truncation rule, and the frozen evaluation protocol. It does not fetch a dataset, open a pcap, send a letter, fit a model, or read the Friday holdout. `production_ready` stays false. Scorecard gates are not claimed.

## Live contract

No corpus emits the live contract today.

Both schemas stay as published:

- with port: `sentinel.contract.c0fa614f6027ec613980`
- without port: `sentinel.contract.8d5a869048c0231fae69`

The contract length is the original on-wire length in bytes. Captured length is a different field. A prefix, a snaplen, or a CICFlowMeter length column is not that length. Zeek payload bytes, Argus application bytes, and a column named payload are not that length. `docs/research/PACKET_DATASET_SHORTLIST.md` records that every corpus on that list fails to emit either schema. The earlier records in `docs/research/PACKET_DATASET_QUALIFICATION.md` and `docs/research/DATASET_QUALIFICATION.md` fail the same way. A synthetic fixture is not a corpus.

The offline path still requires `original_length_bytes`. It keeps `captured_length_bytes` separate and does not write captured length into the feature vector. A stated prefix whose original length is missing still cannot emit the contract.

`eval/cicids2017_validation.json` stays byte-identical. Its SHA-256 is `0d4ce12f8de1bfca4dd403c3b7c0f8386f5dd39ecd1121a546d3de6fba194a0d`.

## Pursuit rank 1

Pursuit rank 1 is the CIC-DDoS2019 pcaps. The shortlist defines that rank as the first corpus a later qualification should reopen. The rank is not permission to fetch.

The publisher page is `https://www.unb.ca/cic/datasets/ddos-2019.html`. It calls the pcaps raw captured files and says a new feature extractor may use them. It does not state a snaplen, and it does not state that the pcap original-length field holds the pre-capture on-wire length. Snaplen versus original length is unresolved, so the fetch stays blocked. The CICFlowMeter CSV is a different artifact and cannot emit the contract.

The page permits research use when the use cites the CICDDoS2019 dataset and the related paper. That citation condition leaves the length fact unresolved. The registration form at `http://cicresearch.ca/CICDataset/CICDDoS2019/` was not submitted. This repository does not vendor the bytes.

`docs/research/CICDDOS2019_DOCUMENTATION_CHECK.md` records a public-documentation check made on 2026-12-21. The paper is closed access, and no page read there states the capture tool, the snaplen, or that `orig_len` holds the on-wire length. CIC-DDoS2019 does not move to an acquisition decision. That note names the two routes that could close the length gate: a publisher statement, or an approved header-only inspection. Neither has started.

## IoT-23

IoT-23 remains blocked by the per-capture README versus the FAQ.

The Stratosphere Datasets FAQ, `https://www.stratosphereips.org/datasets-faq`, says a citation is enough and that permission is not required. The MCFP index states that the licence is CC-BY and links `https://creativecommons.org/licenses/by/2.0/`. The capture README for CTU-IoT-Malware-Capture-34-1, and the same sentence on CTU-IoT-Malware-Capture-1-1, says authorization from the Stratosphere Lab is required to use the files. Those statements disagree. Research use is not recorded as permitted while the authorization sentence stands. Snaplen versus original length is also unresolved on the pages that were read. The authorization conflict is sufficient to keep a local copy closed.

The letter is `docs/research/IOT23_CLARIFICATION_REQUEST.md`. It was sent on 2026-12-22, after this note was written. The reply is pending. A later reply would still have to be recorded in a new qualification note before any byte is fetched. The shortlist places IoT-23 at pursuit rank 14. The 2026-12-15 eligibility list still names the same pcaps as its strongest later candidate, and that older rank stays closed for the same authorization sentence.

## What stays closed

`production_ready` stays false. `docs/research/CROSS_DATASET_QUALIFICATION.json` keeps that flag false. Naming CIC-DDoS2019 as pursuit rank 1 does not set the flag and does not close a scorecard row.

`docs/research/PREREGISTERED_EVALUATION.md` remains the comparison a later corpus may use, and only after the license, redistribution, and label-timing gates are open and both schemas can be emitted from the packets. `docs/research/NEGATIVE_RESULTS.md` stays the record of the negatives already measured. `scripts/evaluate_cross_dataset.py` is unchanged. No dataset is fetched.
