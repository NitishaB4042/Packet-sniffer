"""
Packet Sniffer & Protocol Analyzer — Phase 4 (Final): filter expressions +
a live CLI capture loop.

Goal of this phase: a Wireshark-inspired filter language ("tcp", "port 80",
"host 127.0.0.1", combined with "and"), and a real command-line entry point
that captures live and prints only what matches.

Run the demo:   sudo python3 sniffer_phase4.py
Run the tests:  sudo python3 test_phase4_sniffer.py
Run the CLI:    sudo python3 sniffer_cli.py lo "tcp and port 80"
"""

import time
import socket
import select

from sniffer_phase1 import RawSniffer
from sniffer_phase2 import parse_packet, summarize, IP_PROTO_TCP, IP_PROTO_UDP, IP_PROTO_ICMP


# ===========================================================================
# Filter language: a small set of primitive terms combined with "and".
#   tcp | udp | icmp           -- match by protocol
#   port N                     -- match if src OR dst port is N (TCP/UDP only)
#   host X.X.X.X                -- match if src OR dst IP is X.X.X.X
#   <term> and <term> and ...  -- all terms must match
#
# This is deliberately a small, real subset of Wireshark's display-filter
# idea -- not a full reimplementation, but the same core concept: parse a
# short expression into a predicate, apply it to every captured packet.
# ===========================================================================
class FilterError(ValueError):
    pass


def _make_primitive(token: str):
    """Turn one filter term into a (eth, ip, transport) -> bool predicate."""
    token = token.strip()
    if token == "tcp":
        return lambda eth, ip, t: ip.protocol == IP_PROTO_TCP
    if token == "udp":
        return lambda eth, ip, t: ip.protocol == IP_PROTO_UDP
    if token == "icmp":
        return lambda eth, ip, t: ip.protocol == IP_PROTO_ICMP

    if token.startswith("port "):
        try:
            port = int(token[5:].strip())
        except ValueError:
            raise FilterError(f"'port' needs a number, got: {token!r}")
        def _port_match(eth, ip, t, _port=port):
            if t is None:
                return False
            return _port in (t.src_port, t.dst_port)
        return _port_match

    if token.startswith("host "):
        host = token[5:].strip()
        if not host:
            raise FilterError(f"'host' needs an address, got: {token!r}")
        return lambda eth, ip, t, _host=host: _host in (ip.src_ip, ip.dst_ip)

    raise FilterError(f"unrecognized filter term: {token!r}")


def compile_filter(expression: str):
    """Compile a filter expression like 'tcp and port 80' into a single
    predicate function. An empty/whitespace expression matches everything."""
    expression = expression.strip()
    if not expression:
        return lambda eth, ip, t: True
    parts = [p for p in expression.split(" and ")]
    predicates = [_make_primitive(p) for p in parts]

    def _combined(eth, ip, t):
        return all(p(eth, ip, t) for p in predicates)
    return _combined


# ===========================================================================
# The live capture loop
# ===========================================================================
def run_capture(interface: str, filter_expr: str, max_packets: int | None = None,
                timeout: float | None = None, on_match=print) -> int:
    """Capture live, apply the compiled filter, call on_match(summary_line)
    for everything that matches.

    Stops when EITHER max_packets matches are found OR `timeout` seconds
    have elapsed since the call started -- whichever comes first. At least
    one of the two must be set, or a filter that never matches anything
    (a realistic, normal outcome -- e.g. no traffic on the port you're
    watching for) would block forever with no way to stop. Returns the
    number of matches found.
    """
    if max_packets is None and timeout is None:
        raise ValueError("run_capture needs max_packets and/or timeout, or it "
                         "could block forever if the filter never matches anything")
    predicate = compile_filter(filter_expr)
    sniffer = RawSniffer(interface)
    matched = 0
    deadline = (time.monotonic() + timeout) if timeout is not None else None
    try:
        while max_packets is None or matched < max_packets:
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                ready, _, _ = select.select([sniffer.sock], [], [], remaining)
                if not ready:
                    break   # timed out waiting for the next frame
            raw = sniffer.recv()
            try:
                eth, ip, transport = parse_packet(raw)
            except ValueError:
                continue
            if not predicate(eth, ip, transport):
                continue
            on_match(summarize(eth, ip, transport))
            matched += 1
    finally:
        sniffer.close()
    return matched


# ===========================================================================
# Demo
# ===========================================================================
def _generate_traffic(udp_port=53535):
    """Fire one real UDP packet and one real TCP connection on loopback."""
    import threading
    time.sleep(0.15)
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.sendto(b"udp-traffic", ("127.0.0.1", udp_port))
    u.close()

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    addr = server.getsockname()
    def accept():
        c, _ = server.accept()
        c.recv(100)
        c.close()
    st = threading.Thread(target=accept, daemon=True)
    st.start()
    time.sleep(0.05)
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.connect(addr)
    client.sendall(b"tcp-traffic")
    client.close()
    st.join(timeout=1)
    server.close()


def _demo():
    import threading

    print("Demonstrating filters against a mix of real UDP and TCP traffic.\n")

    for expr in ["udp", "tcp", "port 53535", "tcp and port 9"]:
        print(f"Filter: {expr!r}")
        matches = []
        t = threading.Thread(target=_generate_traffic, daemon=True)
        t.start()
        n = run_capture("lo", expr, max_packets=4, timeout=1.0,
                       on_match=lambda line: matches.append(line))
        if not matches:
            print("  (no matches within the timeout -- correct: nothing on port 9 here)")
        for line in matches:
            print(f"  {line}")
        t.join(timeout=1)
        print()


if __name__ == "__main__":
    _demo()
