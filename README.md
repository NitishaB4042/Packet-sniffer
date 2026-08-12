# Packet Sniffer & Protocol Analyzer

A real packet sniffer in Python — raw-socket capture, hand-parsed protocol
headers (Ethernet, IPv4, TCP, UDP, DNS, HTTP), a Wireshark-inspired filter
language, and a working command-line tool.

Built in four phases, each independently runnable and tested **against real,
live captured traffic** — not mocked or synthetic bytes.

## What it does

- **Raw capture** — an `AF_PACKET` raw socket, hand-parsed Ethernet and IPv4
  headers, with real checksum verification.
- **Transport-layer parsing** — TCP (all flags, sequence/ack numbers) and UDP,
  plus a dense, Wireshark-style one-line summary per packet.
- **Application-layer decoding** — DNS (including label-compression pointer
  following) and HTTP (request/response start lines and headers).
- **Filter expressions** — `tcp`, `udp`, `port N`, `host X.X.X.X`, combined
  with `and` — plus a live CLI that captures and prints only what matches.

## Everything is tested against real traffic

Every phase's tests generate genuine traffic — a real UDP packet, a real
local TCP connection (captured mid-handshake), a real local DNS-style
exchange, a real local HTTP server — and verify the sniffer actually
captures and correctly decodes it. Nothing here is asserted against
hand-crafted bytes pretending to be a capture (crafted bytes are used only
for isolated parser edge-case tests, clearly labeled as such).

## Requires root

Raw sockets need `CAP_NET_RAW`. Run everything with `sudo`.

## Phases

| Phase | Adds | Key idea |
|-------|------|----------|
| **1** | raw capture + Ethernet/IP | hand-parsed headers, checksum verification |
| **2** | TCP/UDP + summary line | captured a real live TCP handshake off the wire |
| **3** | DNS/HTTP decoding | real local servers, real captured application traffic |
| **4** | filters + live CLI | a real, usable command-line sniffing tool |

Each phase has its own README with the details.

## Quick start

```bash
sudo python3 sniffer_phase1.py   # raw capture + Ethernet/IP parsing demo
sudo python3 sniffer_phase2.py   # + TCP/UDP parsing, captures a real handshake
sudo python3 sniffer_phase3.py   # + DNS/HTTP decoding, real local exchanges
sudo python3 sniffer_phase4.py   # + filters demoed against real mixed traffic

# the actual command-line tool:
sudo python3 sniffer_cli.py lo "tcp and port 80"
```

## Tests

```bash
sudo python3 test_phase1_sniffer.py
sudo python3 test_phase2_sniffer.py
sudo python3 test_phase3_sniffer.py
sudo python3 test_phase4_sniffer.py
```

Highlights: a real TCP 3-way handshake captured and every flag verified; DNS
compression-pointer following tested directly, including a malformed
self-referential pointer that must not hang the parser; a live, filtered
capture proven to select only matching real traffic and return promptly
(not hang) when nothing matches.

## Tech stack

- Python (`socket` with `AF_PACKET`/`SOCK_RAW`, `struct`)
- No third-party dependencies — everything, including protocol parsing, is
  hand-rolled from the RFCs' wire formats

## A note on origins

Built alongside a [Reliable Transport Protocol over Raw
UDP](https://github.com/NitishaB4042/Reliable-transport-protocol-over-raw-UDP)
project — that one builds a protocol from the sender's side; this one reads
whatever protocol is already on the wire from the outside. Together they
cover both directions of the same networking fundamentals.

## License

MIT (or your choice).
