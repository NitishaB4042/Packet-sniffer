# Packet Sniffer & Protocol Analyzer — Phase 1

Raw capture and hand-rolled Ethernet/IPv4 header parsing. No `scapy` yet —
the byte layout is fully understood before leaning on a library for it.

## Files
- `sniffer_phase1.py` — `RawSniffer`, Ethernet/IPv4 parsers, a demo
- `test_phase1_sniffer.py` — tests (needs root)

## What it does
Opens an `AF_PACKET` raw socket (Linux) bound to an interface, and parses
each captured frame by hand: the 14-byte Ethernet II header (MAC addresses,
ethertype), then — if it's IPv4 — the (variable-length) IPv4 header, verifying
its checksum the same way a real network stack does.

```python
sniffer = RawSniffer("lo")
raw = sniffer.recv()             # blocks until a real frame arrives
eth = parse_ethernet(raw)
if eth.ethertype == ETHERTYPE_IPV4:
    ip = parse_ipv4(eth.payload)
    print(ip.src_ip, "->", ip.dst_ip, ip.protocol_name, ip.checksum_ok)
```

## Requires root
Raw sockets need `CAP_NET_RAW` — run with `sudo`. This is real packet capture,
not a simulation.

## Run
```bash
sudo python3 sniffer_phase1.py       # captures real traffic while generating some
sudo python3 test_phase1_sniffer.py  # tests
```

The demo opens a capture on loopback, sends 5 real UDP packets to itself, and
decodes whatever it actually captured — genuine traffic, not mocked bytes.

## A real, interesting finding: loopback double-capture
Every packet sent on loopback is captured **twice** by an `AF_PACKET` socket
on `lo` — once as it's transmitted, once as it's received — because loopback
reflects both directions of the same packet through the same interface. This
isn't a bug; it's documented Linux behavior worth knowing if you've never
sniffed loopback traffic before. The tests assert "at least one match," not
an exact count, so they correctly tolerate this rather than hardcoding
platform-specific duplication behavior into the test's expectations.

## Tests cover
- Ethernet header parsing (MAC formatting, ethertype detection) against
  crafted bytes, and rejection of undersized frames
- IPv4 header parsing (version, addresses, protocol) against a crafted,
  checksum-correct header
- **checksum verification actually catches corruption** — a header with one
  flipped byte in the checksum field is correctly flagged `checksum_ok=False`
- rejection of undersized IPv4 headers
- **real capture**: generates real UDP traffic on loopback and verifies the
  sniffer actually captures and correctly decodes it — source/dest IP,
  protocol, and payload all checked against real captured bytes

## Still deferred
- TCP/UDP transport-layer parsing + a one-line Wireshark-style summary → **Phase 2**
- DNS/HTTP application-layer decoding → **Phase 3**
- Filter expressions (`tcp`, `port 80`, `host X`) + a live CLI capture loop → **Phase 4**
