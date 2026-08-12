# Packet Sniffer & Protocol Analyzer — Phase 3

Application-layer decoding for the two most common protocols: DNS (a compact
binary format) and HTTP (simple text).

## Files
- `sniffer_phase3.py` — `parse_dns`, `parse_http`, DNS message builders, a demo
- `test_phase3_sniffer.py` — tests (needs root)

## DNS: a real query and response, decoded off the wire
The demo spins up a real local UDP "DNS" server, sends it a real wire-format
query, and captures + decodes **both directions** with `RawSniffer`:
```
[query   ] id=0x1234  question=example.com type=A
[response] id=0x1234  question=example.com type=A
```
(Each appears twice — the same loopback double-capture behavior noted in
Phase 1.) DNS names use **label compression**: instead of repeating
`example.com` in full in the answer section, the response has a 2-byte
pointer back to where the name already appeared in the question. The parser
follows these pointers — with a guard against a malformed or cyclic pointer
looping forever, since that's exactly the kind of malformed input a real
parser has to defend against.

## HTTP: a real request and response, decoded off the wire
The demo starts a real local HTTP server, makes a real request to it with
`urllib`, and captures + decodes both directions:
```
[REQUEST ] GET /hello HTTP/1.1
[RESPONSE] HTTP/1.0 200 OK
```

## Run
```bash
sudo python3 sniffer_phase3.py         # real DNS exchange + real HTTP exchange, both sniffed
sudo python3 test_phase3_sniffer.py    # tests
```

## Tests cover
- DNS query and response parsing against crafted messages
- **DNS compression-pointer following**, checked directly against a message
  containing a real pointer
- **a malformed/self-referential compression pointer doesn't hang the parser
  forever** — the guard counter is tested directly
- rejection of undersized DNS messages
- HTTP request and response parsing, and rejection of non-HTTP text
- **real capture**: a real DNS query/response exchange and a real HTTP
  request/response exchange, both actually sniffed off loopback and decoded
  — not reconstructed or synthetic bytes

## A loose end this phase's development caught
The first version of the demo closed the sniffer's socket while a background
capture thread was still blocked waiting on it, throwing an unhandled
`OSError` in that thread — harmless (a daemon thread, and the demo's own
output was still correct) but messy. Fixed by having the capture loop treat
an `OSError` from a closed socket as an intentional stop signal, not an
error — the same "closing a socket is a normal way to unblock a thread stuck
in `recv()`" pattern used elsewhere in this project.

## A known limitation, stated plainly
HTTP parsing here only looks at the start line and headers up to the blank
line — it doesn't reassemble a body that's been split across multiple TCP
segments. A real capture tool (or Wireshark itself) has to track TCP stream
reassembly to handle that correctly; this phase doesn't attempt it, since the
point here is protocol *decoding*, not full stream reconstruction.

## Still deferred
- Filter expressions (`tcp`, `port 80`, `host X`) + a live CLI capture loop → **Phase 4**
