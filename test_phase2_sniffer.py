"""
Tests for Packet Sniffer Phase 2 — TCP/UDP parsing + summary line.

Requires root. Run: sudo python3 test_phase2_sniffer.py
"""

import os
import socket
import struct
import threading
import time

from sniffer_phase1 import RawSniffer
from sniffer_phase2 import (parse_udp, parse_tcp, summarize, parse_packet,
                            TCP_SYN, TCP_ACK, TCP_FIN, TCP_PSH,
                            IP_PROTO_TCP, IP_PROTO_UDP)


def _require_root():
    if os.geteuid() != 0:
        raise SystemExit("This test needs root (raw sockets). Run with sudo.")


# ---------------------------------------------------------------------------
# UDP parsing — crafted bytes
# ---------------------------------------------------------------------------
def _build_udp(src_port=5000, dst_port=80, payload=b"hello"):
    length = 8 + len(payload)
    return struct.pack("!HHHH", src_port, dst_port, length, 0) + payload


def test_udp_parses_known_fields():
    raw = _build_udp(src_port=1234, dst_port=53, payload=b"dns-query-bytes")
    u = parse_udp(raw)
    assert u.src_port == 1234 and u.dst_port == 53
    assert u.payload == b"dns-query-bytes"
    print("  udp_parses_known_fields: PASS")


def test_udp_too_short_rejected():
    try:
        parse_udp(b"\x00\x01\x02")
        assert False, "should have rejected an undersized UDP header"
    except ValueError:
        pass
    print("  udp_too_short_rejected: PASS")


# ---------------------------------------------------------------------------
# TCP parsing — crafted bytes, including flag decoding
# ---------------------------------------------------------------------------
def _build_tcp(src_port=1000, dst_port=80, seq=100, ack=0, flags=TCP_SYN,
               window=65535, payload=b""):
    data_offset_words = 5   # no options, 20-byte header
    offset_reserved_flags = (data_offset_words << 4)
    header = struct.pack("!HHIIBBHHH", src_port, dst_port, seq, ack,
                        offset_reserved_flags, flags, window, 0, 0)
    return header + payload


def test_tcp_parses_known_fields_and_flags():
    raw = _build_tcp(src_port=443, dst_port=51000, seq=1000, ack=2000,
                     flags=TCP_SYN | TCP_ACK, window=29200, payload=b"")
    t = parse_tcp(raw)
    assert t.src_port == 443 and t.dst_port == 51000
    assert t.seq_num == 1000 and t.ack_num == 2000
    assert t.window == 29200
    assert t.flag_str() == "SYN,ACK", t.flag_str()
    print("  tcp_parses_known_fields_and_flags: PASS")


def test_tcp_flag_combinations():
    cases = [
        (TCP_SYN, "SYN"),
        (TCP_SYN | TCP_ACK, "SYN,ACK"),
        (TCP_ACK, "ACK"),
        (TCP_FIN | TCP_ACK, "ACK,FIN"),   # order follows the function's own fixed check order
        (TCP_PSH | TCP_ACK, "ACK,PSH"),
        (0, "-"),
    ]
    for flags, expected in cases:
        raw = _build_tcp(flags=flags)
        t = parse_tcp(raw)
        assert t.flag_str() == expected, (flags, t.flag_str(), expected)
    print("  tcp_flag_combinations: PASS")


def test_tcp_with_payload():
    raw = _build_tcp(flags=TCP_ACK | TCP_PSH, payload=b"real data here")
    t = parse_tcp(raw)
    assert t.payload == b"real data here"
    print("  tcp_with_payload: PASS")


def test_tcp_too_short_rejected():
    try:
        parse_tcp(b"\x00" * 10)
        assert False, "should have rejected an undersized TCP header"
    except ValueError:
        pass
    print("  tcp_too_short_rejected: PASS")


# ---------------------------------------------------------------------------
# summarize()
# ---------------------------------------------------------------------------
class _FakeIP:
    def __init__(self, src_ip, dst_ip, protocol, protocol_name):
        self.src_ip, self.dst_ip = src_ip, dst_ip
        self.protocol, self.protocol_name = protocol, protocol_name


def test_summarize_tcp():
    ip = _FakeIP("10.0.0.1", "10.0.0.2", IP_PROTO_TCP, "TCP")
    t = parse_tcp(_build_tcp(src_port=1111, dst_port=80, flags=TCP_SYN))
    line = summarize(None, ip, t)
    assert "10.0.0.1:1111" in line and "10.0.0.2:80" in line and "[SYN]" in line
    print("  summarize_tcp: PASS")


def test_summarize_udp():
    ip = _FakeIP("10.0.0.1", "10.0.0.2", IP_PROTO_UDP, "UDP")
    u = parse_udp(_build_udp(src_port=2222, dst_port=53))
    line = summarize(None, ip, u)
    assert "10.0.0.1:2222" in line and "10.0.0.2:53" in line and "UDP" in line
    print("  summarize_udp: PASS")


# ---------------------------------------------------------------------------
# Real capture: the actual TCP 3-way handshake, sniffed off the wire
# ---------------------------------------------------------------------------
def test_real_capture_sees_actual_tcp_handshake():
    """Set up a real TCP connection on loopback and confirm the sniffer
    captures and correctly decodes the real SYN, SYN-ACK, and ACK -- not
    crafted bytes, an actual handshake performed by the OS's own TCP stack."""
    _require_root()
    sniffer = RawSniffer("lo")
    captured = []

    def capture_loop():
        for _ in range(60):
            captured.append(sniffer.recv())

    t = threading.Thread(target=capture_loop, daemon=True)
    t.start()
    time.sleep(0.2)

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    addr = server.getsockname()

    def server_accept():
        conn, _ = server.accept()
        conn.recv(1024)
        conn.close()

    st = threading.Thread(target=server_accept, daemon=True)
    st.start()
    time.sleep(0.1)

    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.connect(addr)
    client.sendall(b"marker-payload")
    client.close()
    st.join(timeout=2)
    server.close()

    time.sleep(0.3)
    sniffer.close()

    seen_flags = []
    for raw in captured:
        try:
            eth, ip, transport = parse_packet(raw)
        except ValueError:
            continue
        if ip.protocol == IP_PROTO_TCP and transport.dst_port == addr[1]:
            seen_flags.append(transport.flag_str())
        elif ip.protocol == IP_PROTO_TCP and transport.src_port == addr[1]:
            seen_flags.append(transport.flag_str())

    # the real 3-way handshake must actually be visible in what we captured
    assert any("SYN" in f and "ACK" not in f for f in seen_flags), \
        f"never saw a bare SYN in {seen_flags}"
    assert any("SYN" in f and "ACK" in f for f in seen_flags), \
        f"never saw a SYN,ACK in {seen_flags}"
    assert any(f == "ACK" for f in seen_flags), \
        f"never saw a bare final ACK in {seen_flags}"
    print(f"  real_capture_sees_actual_tcp_handshake ({len(seen_flags)} TCP frames, "
         f"handshake confirmed): PASS")


if __name__ == "__main__":
    print("Running Packet Sniffer Phase 2 tests:")
    test_udp_parses_known_fields()
    test_udp_too_short_rejected()
    test_tcp_parses_known_fields_and_flags()
    test_tcp_flag_combinations()
    test_tcp_with_payload()
    test_tcp_too_short_rejected()
    test_summarize_tcp()
    test_summarize_udp()
    test_real_capture_sees_actual_tcp_handshake()
    print("All tests passed.")
