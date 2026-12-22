# Request for clarification: CIC-DDoS2019 packet captures

Drafted 21 December 2026. Sent on 2026-12-22 (reported by the user at 21:38 +0100; exact send time not recorded) through One.com webmail. Reply pending. No CIC-DDoS2019 byte is fetched until a reply is recorded in a new qualification note.

From: Tim Eriksson <tim@gigglebyte.se>  
To: Canadian Institute for Cybersecurity, University of New Brunswick, cic@unb.ca  
Cc: none  
Subject: CIC-DDoS2019 pcaps: capture settings, packet lengths, and label times

Source of the address: https://www.unb.ca/cic/about/contact.html, which lists "Email: cic@unb.ca" under "Contact us". The CIC-DDoS2019 dataset page, https://www.unb.ca/cic/datasets/ddos-2019.html, links to that contact page.

Body as sent:

Hello,

I am preparing an independent research evaluation of passive network detection that may use the CIC-DDoS2019 packet captures. I have read the dataset page, https://www.unb.ca/cic/datasets/ddos-2019.html. I have not registered or downloaded the dataset. Any copy would be kept locally, and any use would cite the CICDDoS2019 dataset and the related paper, as the page asks.

The method needs the original on-wire length of every packet and complete Ethernet, IPv4, and TCP or UDP headers. Truncated packets are acceptable only if each record still holds the original length. The dataset page does not state the capture settings, so I would be grateful for answers to these questions.

1. Which tool, and which version, captured the pcaps (for example tcpdump, dumpcap, or a hardware tap)?

2. What snaplen was used?

3. Were any packets truncated? If so, does the pcap record original-length field (orig_len) hold the true on-wire frame length, or was it set to the stored length?

4. Are the files classic pcap or pcapng? Which link-layer type do they use, and is the timestamp resolution microseconds or nanoseconds?

5. The page says "The dataset has been organized per day. For each day, we recorded the raw data including the network traffic (Pcaps) and event logs (windows and Ubuntu event Logs) per machine." Is there one pcap per day, or one per machine? At which point in the testbed was the traffic captured?

6. The attack windows are printed as clock times, for example "PortMap 9:43 - 9:51" on the first day. Which timezone do those times use, and what are the calendar dates, including the year, of the first and second days?

7. The text says 12 attacks ran "on the training day" and 7 attacks "including PortScan" ran "in the testing day". The table lists 7 attacks under "First Day" and 12 under "Second Day". Is the first day the testing day and the second day the training day?

8. The text names PortScan on the testing day, while the table lists PortMap on the first day and does not list PortScan. Are PortScan and PortMap the same attack in this dataset, and which name do the CSV labels use?

9. Is there a published checksum manifest (for example SHA-256) for the pcap archives?

Thank you.

Tim Eriksson  
Independent researcher, GiggleByte AB  
tim@gigglebyte.se
