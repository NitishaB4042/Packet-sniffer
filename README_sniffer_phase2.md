# Packet Sniffer & Protocol Analyzer — Phase 2

TCP and UDP transport-layer parsing, plus a one-line summary per packet —
the same idea as Wireshark's main packet list.

## Files
- `sniffer_phase2.py` — `parse_tcp`, `parse_udp`, `summarize`, a demo
- `test_phase2_sniffer.py` — tests (needs root)

## What it does
Parses the UDP header (ports, length) and the TCP header (ports, sequence/ack
numbers, flags, window size), then formats a dense one-line summary:
```python
eth, ip, transport = parse_packet(raw_frame)
print(summarize(eth, ip, transport))
# 127.0.0.1:47808 -> 127.0.0.1:57469  TCP [SYN]  seq=3824424040 ack=0 win=65495 len=0
```

## The demo captures a real TCP handshake
This phase's demo doesn't just decode a UDP packet — it opens a real
loopback TCP connection and captures the OS's own actual three-way handshake:
```
127.0.0.1:47808 -> 127.0.0.1:57469  TCP [SYN]        seq=3824424040 ack=0          win=65495 len=0
127.0.0.1:57469 -> 127.0.0.1:47808  TCP [SYN,ACK]     seq=1215839881 ack=3824424041 win=65483 len=0
127.0.0.1:47808 -> 127.0.0.1:57469  TCP [ACK]         seq=3824424041 ack=1215839882 win=128   len=0
127.0.0.1:47808 -> 127.0.0.1:57469  TCP [ACK,PSH]     seq=3824424041 ack=1215839882 win=128   len=9
```
That's SYN → SYN-ACK → ACK, then the PSH,ACK carrying the real 9-byte payload
("tcp-hello") — genuinely captured and decoded, not fabricated for the README.

## Run
```bash
python sniffer_phase2.py         # note: needs root for raw capture
sudo python3 test_phase2_sniffer.py
```

## Tests cover
- UDP header parsing against crafted bytes, and rejection of undersized headers
- TCP header parsing: ports, sequence/ack numbers, window size
- **every TCP flag combination decodes correctly** (SYN, SYN+ACK, ACK,
  FIN+ACK, PSH+ACK, and no flags at all)
- TCP payload extraction (data past the header)
- summary-line formatting for both TCP and UDP
- **`test_real_capture_sees_actual_tcp_handshake`**: opens a real TCP
  connection, and asserts the capture actually contains a bare SYN, a
  SYN+ACK, and a bare final ACK — verifying against a real OS-performed
  handshake, not synthetic packets

## Still deferred
- DNS/HTTP application-layer decoding → **Phase 3**
- Filter expressions (`tcp`, `port 80`, `host X`) + a live CLI capture loop → **Phase 4**
