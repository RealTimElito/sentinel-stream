# Request for clarification: IoT-23 scenario captures

Drafted 18 December 2026. Sent on 2026-12-22 (reported by the user at 21:38 +0100; exact send time not recorded) through One.com webmail. Reply pending. No IoT-23 byte is fetched until a reply is recorded in a new qualification note.

From: Tim Eriksson <tim@gigglebyte.se>  
To: Stratosphere Laboratory, stratosphere@aic.fel.cvut.cz  
Cc: Sebastian Garcia, sebastian.garcia@agents.fel.cvut.cz (listed as a contact in the capture notes)  
Subject: IoT-23: which licence governs local research copies of the scenario pcaps, and were they captured with a snaplen?

Body as sent:

Dear Stratosphere Laboratory,

I am asking which published rule governs a local research copy of the IoT-23 scenario packet captures. I have not downloaded the dataset archive or any pcap.

Three published statements do not say the same thing.

1. The Stratosphere Datasets FAQ, https://www.stratosphereips.org/datasets-faq, answers "Do you need permission to use our datasets?" with: "You do not need to ask permission from us to use our datasets as long as you cite the datasets appropriately as specified above." The IoT-23 citation is one of the citations given above that answer.

2. The dataset index, https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/README.md, and the same sentence in https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/README.html, states: "The licence of the IoT-23 is CC-BY" and links https://creativecommons.org/licenses/by/2.0/. Those pages do not print the token "SPDX" or "CC-BY-2.0". The linked deed is the Creative Commons Attribution 2.0 licence, whose SPDX identifier is CC-BY-2.0. The IoT-23 page at https://www.stratosphereips.org/datasets-iot23 carries the same licence URL.

3. The capture README for CTU-IoT-Malware-Capture-34-1, https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-34-1/README.md, states: "You need authorization from the Stratosphere Lab to use these files." The same sentence is on the capture README for CTU-IoT-Malware-Capture-1-1, https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-1-1/README.md. Both pages list the .pcap as the original pcap file. I have not read the other twenty-one capture READMEs.

Please say which rule governs a local research copy of the scenario pcaps: the FAQ, the CC-BY link on the index, or the authorization sentence on the capture READMEs. If the authorization sentence still applies, please say whether it applies to every scenario pcap.

A second question is separate from the licence. The pages above call each scenario .pcap the original capture. They do not state a snaplen, and they do not say whether the original packet length is kept or only a captured prefix is stored. For those scenario pcaps, is the original on-wire packet length preserved, or was the capture limited to a snaplen?

Thank you.

Tim Eriksson  
Independent researcher, GiggleByte AB  
tim@gigglebyte.se
