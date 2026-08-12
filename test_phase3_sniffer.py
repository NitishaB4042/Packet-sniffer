"""
Tests for Packet Sniffer Phase 3 — DNS/HTTP decoding.

Requires root. Run: sudo python3 test_phase3_sniffer.py
"""

import os
import socket
import struct
import threading
import time
import http.server

from sniffer_phase1 import RawSniffer
from sniffer_phase2 import parse_packet, IP_PROTO_UDP, IP_PROTO_TCP
from sniffer_phase3 import (parse_dns, build_dns_query, build_dns_response,
                            parse_http, _read_dns_name)


def _require_root():
    if os.geteuid() != 0:
        raise SystemExit("This test needs root (raw sockets). Run with sudo.")


# ---------------------------------------------------------------------------
# DNS parsing — crafted bytes
# ---------------------------------------------------------------------------
def test_dns_query_round_trip():
    query = build_dns_query("example.com", qtype=1, transaction_id=0xBEEF)
    msg = parse_dns(query)
    assert msg.transaction_id == 0xBEEF
    assert msg.is_response is False
    assert len(msg.questions) == 1
    assert msg.questions[0].name == "example.com"
    assert msg.questions[0].qtype_name == "A"
    print("  dns_query_round_trip: PASS")


def test_dns_response_round_trip():
    query = build_dns_query("test.org", qtype=1, transaction_id=0x4242)
    response = build_dns_response(query, answer_ip="1.2.3.4")
    msg = parse_dns(response)
    assert msg.transaction_id == 0x4242
    assert msg.is_response is True
    assert msg.answer_count == 1
    print("  dns_response_round_trip: PASS")


def test_dns_name_compression_pointer_followed_correctly():
    """The response's answer section uses a compression pointer back to the
    question name (real DNS messages do this to save bytes) -- confirm the
    parser actually follows it rather than misreading raw pointer bytes as
    a literal label."""
    query = build_dns_query("www.example.com", qtype=1)
    response = build_dns_response(query)
    # the pointer 0xC00C sits right after the 12-byte header + question in
    # our build_dns_response's answer section; the header parses fine
    # regardless, but let's directly test _read_dns_name against a message
    # containing a pointer
    name, new_offset = _read_dns_name(query, 12)   # the question name itself, no pointer
    assert name == "www.example.com", name

    # build a tiny message: label "foo" then a pointer back to offset 0
    # (which itself would need a name there, but we just check the pointer
    # mechanics: length 3 "foo" then a pointer 0xC000 pointing at offset 0)
    msg = b"\x03foo\x00" + b"\xc0\x00"
    # read starting at offset 5 (the pointer) -- should jump to offset 0 and
    # read "foo" again
    name2, _ = _read_dns_name(msg, 5)
    assert name2 == "foo", name2
    print("  dns_name_compression_pointer_followed_correctly: PASS")


def test_dns_malformed_pointer_does_not_infinite_loop():
    """A pointer that points at itself (or forms a cycle) must not hang the
    parser forever -- the guard counter must actually stop it."""
    # a pointer at offset 0 that points right back at offset 0
    msg = b"\xc0\x00"
    try:
        _read_dns_name(msg, 0)
        assert False, "a self-referential pointer should have raised, not looped forever"
    except ValueError:
        pass
    print("  dns_malformed_pointer_does_not_infinite_loop: PASS")


def test_dns_too_short_rejected():
    try:
        parse_dns(b"\x00\x01\x02")
        assert False, "should have rejected an undersized DNS message"
    except ValueError:
        pass
    print("  dns_too_short_rejected: PASS")


# ---------------------------------------------------------------------------
# HTTP parsing — crafted bytes
# ---------------------------------------------------------------------------
def test_http_request_parses():
    raw = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n"
    msg = parse_http(raw)
    assert msg.is_request is True
    assert msg.start_line == "GET /index.html HTTP/1.1"
    assert msg.headers["Host"] == "example.com"
    assert msg.headers["User-Agent"] == "test"
    print("  http_request_parses: PASS")


def test_http_response_parses():
    raw = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
    msg = parse_http(raw)
    assert msg.is_request is False
    assert msg.start_line == "HTTP/1.1 404 Not Found"
    assert msg.headers["Content-Length"] == "0"
    print("  http_response_parses: PASS")


def test_http_not_http_rejected():
    try:
        parse_http(b"just some random TCP payload\r\nnot HTTP at all\r\n\r\n")
        assert False, "should have rejected non-HTTP text"
    except ValueError:
        pass
    print("  http_not_http_rejected: PASS")


# ---------------------------------------------------------------------------
# Real capture: actual DNS and HTTP traffic, sniffed off the wire
# ---------------------------------------------------------------------------
def test_real_capture_decodes_actual_dns_exchange():
    _require_root()
    sniffer = RawSniffer("lo")
    captured = []

    def capture_loop():
        for _ in range(20):
            try:
                captured.append(sniffer.recv())
            except OSError:
                return

    t = threading.Thread(target=capture_loop, daemon=True)
    t.start()
    time.sleep(0.2)

    server_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server_sock.bind(("127.0.0.1", 0))
    server_port = server_sock.getsockname()[1]

    def server_loop():
        data, addr = server_sock.recvfrom(512)
        server_sock.sendto(build_dns_response(data, answer_ip="5.6.7.8"), addr)

    st = threading.Thread(target=server_loop, daemon=True)
    st.start()
    time.sleep(0.05)

    client_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    query = build_dns_query("realtest.example", qtype=1, transaction_id=0x7777)
    client_sock.sendto(query, ("127.0.0.1", server_port))
    client_sock.settimeout(2.0)
    client_sock.recvfrom(512)   # wait for the real response to actually arrive
    client_sock.close()
    st.join(timeout=1)
    server_sock.close()
    time.sleep(0.3)
    sniffer.close()

    saw_query = saw_response = False
    for raw in captured:
        try:
            eth, ip, transport = parse_packet(raw)
            if ip.protocol != IP_PROTO_UDP:
                continue
            dns = parse_dns(transport.payload)
        except ValueError:
            continue
        if dns.transaction_id != 0x7777:
            continue
        if not dns.is_response and dns.questions and dns.questions[0].name == "realtest.example":
            saw_query = True
        if dns.is_response and dns.answer_count == 1:
            saw_response = True

    assert saw_query, "never captured the real DNS query"
    assert saw_response, "never captured the real DNS response"
    print("  real_capture_decodes_actual_dns_exchange: PASS")


def test_real_capture_decodes_actual_http_exchange():
    _require_root()
    sniffer = RawSniffer("lo")
    captured = []

    def capture_loop():
        for _ in range(60):
            try:
                captured.append(sniffer.recv())
            except OSError:
                return

    t = threading.Thread(target=capture_loop, daemon=True)
    t.start()
    time.sleep(0.2)

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")
        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    st = threading.Thread(target=server.serve_forever, daemon=True)
    st.start()
    time.sleep(0.1)

    import urllib.request
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/marker-path") as resp:
        resp.read()
    server.shutdown()
    time.sleep(0.3)
    sniffer.close()

    saw_request = saw_response = False
    for raw in captured:
        try:
            eth, ip, transport = parse_packet(raw)
            if ip.protocol != IP_PROTO_TCP or not transport.payload:
                continue
            http_msg = parse_http(transport.payload)
        except ValueError:
            continue
        if http_msg.is_request and "/marker-path" in http_msg.start_line:
            saw_request = True
        if not http_msg.is_request and "200" in http_msg.start_line:
            saw_response = True

    assert saw_request, "never captured the real HTTP request"
    assert saw_response, "never captured the real HTTP response"
    print("  real_capture_decodes_actual_http_exchange: PASS")


if __name__ == "__main__":
    print("Running Packet Sniffer Phase 3 tests:")
    test_dns_query_round_trip()
    test_dns_response_round_trip()
    test_dns_name_compression_pointer_followed_correctly()
    test_dns_malformed_pointer_does_not_infinite_loop()
    test_dns_too_short_rejected()
    test_http_request_parses()
    test_http_response_parses()
    test_http_not_http_rejected()
    test_real_capture_decodes_actual_dns_exchange()
    test_real_capture_decodes_actual_http_exchange()
    print("All tests passed.")
