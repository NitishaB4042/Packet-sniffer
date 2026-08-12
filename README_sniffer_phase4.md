# Packet Sniffer & Protocol Analyzer — Phase 4 (Final)

A small Wireshark-inspired filter language, and a real command-line tool
that captures live and prints only what matches.

## Files
- `sniffer_phase4.py` — the filter compiler, `run_capture`, a demo
- `sniffer_cli.py` — the command-line entry point
- `test_phase4_sniffer.py` — tests (needs root)

## The filter language
```
tcp | udp | icmp             match by protocol
port N                       match if source OR dest port is N
host X.X.X.X                  match if source OR dest IP is X.X.X.X
term and term and ...        every term must match
```
Deliberately a small, real subset of Wireshark's display-filter idea, not a
full reimplementation — the same core concept: compile a short expression
into a predicate, apply it to every captured packet.

## The CLI
```bash
sudo python3 sniffer_cli.py lo                       # everything
sudo python3 sniffer_cli.py lo "tcp"                  # only TCP
sudo python3 sniffer_cli.py lo "tcp and port 80"      # only TCP on port 80
sudo python3 sniffer_cli.py eth0 "udp and host 8.8.8.8" --count 20
```

## A real design decision: `run_capture` refuses to run forever by accident
`run_capture` requires **either** `max_packets` **or** `timeout` to be set —
calling it with neither raises immediately, rather than silently blocking
forever the first time someone points it at a filter that matches nothing
(a completely normal, realistic outcome — e.g. watching a port nothing is
using). This was designed in deliberately after the *first draft of this
phase's own demo* would have hung: it tried to capture matches for a filter
with no real traffic, using an unbounded wait. Building the timeout in as a
required safeguard, not an afterthought, fixed the whole class of mistake at
once instead of just the one place it was first noticed.

## Run
```bash
sudo python3 sniffer_phase4.py         # filters demoed against real mixed traffic
sudo python3 test_phase4_sniffer.py    # tests
sudo python3 sniffer_cli.py lo "udp"   # try it live yourself
```

## Tests cover
- every filter primitive (`tcp`, `udp`, `host`, `port`) matching and
  correctly *not* matching, including a port filter safely returning `False`
  (not crashing) on a protocol with no ports
- combined filters requiring every term to match
- an empty filter matching everything
- malformed/unrecognized filter expressions raising a clear error
- **`run_capture` refuses to run with no stop condition** — tested directly
- **real, live, filtered capture**: real mixed UDP+TCP traffic generated,
  and a `udp` filter verified to select only the real UDP packets
- **a filter matching nothing real returns promptly via the timeout**,
  proving the stop condition actually works end to end in a live capture,
  not just as an isolated unit check

## The complete project, recapped
| Phase | Adds | Key idea |
|-------|------|----------|
| 1 | raw capture + Ethernet/IP | hand-parsed headers, checksum verification |
| 2 | TCP/UDP + summary line | captured a real live TCP handshake off the wire |
| 3 | DNS/HTTP decoding | real local servers, real captured application traffic |
| 4 | filters + live CLI | a real, usable command-line sniffing tool |
