"""
Packet Sniffer & Protocol Analyzer — Phase 3: DNS/HTTP decoding.

Goal of this phase: decode the two most common application-layer protocols
out of the UDP/TCP payloads Phase 2 already extracts -- DNS (a compact binary
format) and HTTP (a simple text format). Both are tested against REAL
traffic: a real DNS-wire-format query/response exchanged with a tiny local
server, and a real HTTP request/response from a real local HTTP server --
not synthetic, hand-built bytes pretending to be a capture.

Run the demo:   python sniffer_phase3.py
Run the tests:  sudo python3 test_phase3_sniffer.py
"""

import time
import socket
import struct
import threading
import http.server
from dataclasses import dataclass, field

from sniffer_phase1 import parse_ethernet, parse_ipv4, RawSniffer, ETHERTYPE_IPV4
from sniffer_phase2 import parse_udp, parse_tcp, parse_packet, IP_PROTO_UDP, IP_PROTO_TCP

DNS_PORT = 53
HTTP_PORTS = (80, 8000, 8080)

DNS_TYPE_NAMES = {1: "A", 2: "NS", 5: "CNAME", 15: "MX", 16: "TXT", 28: "AAAA"}
DNS_CLASS_IN = 1


# ===========================================================================
# DNS (RFC 1035) -- compact binary format
# ===========================================================================
@dataclass
class DNSQuestion:
    name: str
    qtype: int
    qclass: int

    @property
    def qtype_name(self) -> str:
        return DNS_TYPE_NAMES.get(self.qtype, str(self.qtype))


@dataclass
class DNSMessage:
    transaction_id: int
    is_response: bool
    questions: list
    answer_count: int


def _read_dns_name(raw: bytes, offset: int):
    """Read a (possibly compressed) DNS name starting at `offset`. Returns
    (name, new_offset_past_the_name). DNS names are a sequence of
    length-prefixed labels ending in a zero byte, e.g. 3www6google3com0."""
    labels = []
    start_offset = offset
    jumped = False
    guard = 0   # prevent an infinite loop on a malformed/malicious compression pointer
    while True:
        guard += 1
        if guard > 128:
            raise ValueError("DNS name parsing exceeded a sane label-count guard")
        if offset >= len(raw):
            raise ValueError("DNS name runs past the end of the packet")
        length = raw[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            # compression pointer: top two bits set, remaining 14 bits are
            # an offset from the start of the DNS message to jump to
            if offset + 1 >= len(raw):
                raise ValueError("truncated DNS compression pointer")
            pointer = ((length & 0x3F) << 8) | raw[offset + 1]
            if not jumped:
                start_offset = offset + 2   # where the caller should resume reading
                jumped = True
            offset = pointer
            continue
        offset += 1
        labels.append(raw[offset:offset + length].decode("ascii", errors="replace"))
        offset += length
    name = ".".join(labels)
    return name, (offset if not jumped else start_offset)


def parse_dns(raw: bytes) -> DNSMessage:
    if len(raw) < 12:
        raise ValueError(f"payload too short for a DNS header: {len(raw)} bytes")
    transaction_id, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", raw[:12])
    is_response = bool(flags & 0x8000)

    offset = 12
    questions = []
    for _ in range(qdcount):
        name, offset = _read_dns_name(raw, offset)
        if offset + 4 > len(raw):
            break
        qtype, qclass = struct.unpack("!HH", raw[offset:offset + 4])
        offset += 4
        questions.append(DNSQuestion(name=name, qtype=qtype, qclass=qclass))

    return DNSMessage(transaction_id=transaction_id, is_response=is_response,
                      questions=questions, answer_count=ancount)


def build_dns_query(name: str, qtype: int = 1, transaction_id: int = 0x1234) -> bytes:
    """Build a REAL, wire-format DNS query -- used to generate genuine DNS
    traffic for the demo/tests to actually capture, not to fake a decode."""
    flags = 0x0100   # standard query, recursion desired
    header = struct.pack("!HHHHHH", transaction_id, flags, 1, 0, 0, 0)
    question = b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\x00"
    question += struct.pack("!HH", qtype, DNS_CLASS_IN)
    return header + question


def build_dns_response(query: bytes, answer_ip: str = "93.184.216.34") -> bytes:
    """Build a real, minimal DNS response answering the given query with one
    A record -- again, real wire format, not a mocked object."""
    transaction_id, _flags, qdcount, _an, _ns, _ar = struct.unpack("!HHHHHH", query[:12])
    flags = 0x8180   # standard response, recursion available, no error
    header = struct.pack("!HHHHHH", transaction_id, flags, qdcount, 1, 0, 0)
    question_section = query[12:]   # echo the question back verbatim
    # answer: name (compressed pointer to offset 12), type A, class IN, TTL, rdlength, rdata
    answer = struct.pack("!H", 0xC00C) + struct.pack("!HHIH", 1, DNS_CLASS_IN, 300, 4) + socket.inet_aton(answer_ip)
    return header + question_section + answer


# ===========================================================================
# HTTP -- simple text format, easy to parse a summary from
# ===========================================================================
@dataclass
class HTTPMessage:
    is_request: bool
    start_line: str          # "GET / HTTP/1.1" or "HTTP/1.1 200 OK"
    headers: dict


def parse_http(raw: bytes) -> HTTPMessage:
    """Parse the start line and headers of an HTTP message from raw TCP
    payload bytes. Only looks at the text up to the blank line separating
    headers from body -- doesn't attempt to reassemble a body split across
    multiple TCP segments (a real limitation, noted in the README)."""
    text = raw.decode("ascii", errors="replace")
    if "\r\n" not in text:
        raise ValueError("not enough of an HTTP message to find a line break")
    lines = text.split("\r\n")
    start_line = lines[0]
    is_request = start_line.startswith(("GET ", "POST ", "PUT ", "DELETE ", "HEAD "))
    is_response = start_line.startswith("HTTP/")
    if not (is_request or is_response):
        raise ValueError(f"not an HTTP start line: {start_line!r}")
    headers = {}
    for line in lines[1:]:
        if not line:
            break
        if ":" in line:
            k, _, v = line.partition(":")
            headers[k.strip()] = v.strip()
    return HTTPMessage(is_request=is_request, start_line=start_line, headers=headers)


# ===========================================================================
# Demo: real capture, not reconstructed bytes -- a real local DNS-style
# server and a real local HTTP server, both sniffed off the wire.
# ===========================================================================
def _capture_n(sniffer, n, out_list):
    for _ in range(n):
        try:
            out_list.append(sniffer.recv())
        except OSError:
            # the socket was closed out from under us (the main thread
            # decided it has enough frames and shut the capture down) --
            # a normal, intentional way to stop a thread blocked in recv(),
            # not a real error
            return


def _demo_dns():
    print("Real DNS traffic: a real local UDP 'DNS' server, sniffed off the wire.\n")
    sniffer = RawSniffer("lo")
    captured = []
    t = threading.Thread(target=_capture_n, args=(sniffer, 20, captured), daemon=True)
    t.start()
    time.sleep(0.2)

    server_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server_sock.bind(("127.0.0.1", 0))
    server_port = server_sock.getsockname()[1]

    def server_loop():
        data, addr = server_sock.recvfrom(512)
        response = build_dns_response(data, answer_ip="93.184.216.34")
        server_sock.sendto(response, addr)

    st = threading.Thread(target=server_loop, daemon=True)
    st.start()
    time.sleep(0.05)

    client_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    query = build_dns_query("example.com", qtype=1)
    client_sock.sendto(query, ("127.0.0.1", server_port))
    client_sock.settimeout(2.0)
    real_response, _ = client_sock.recvfrom(512)
    client_sock.close()
    st.join(timeout=1)
    server_sock.close()

    time.sleep(0.3)
    sniffer.close()

    print(f"  captured {len(captured)} frames; decoding the real DNS exchange:\n")
    shown = 0
    for raw in captured:
        try:
            eth, ip, transport = parse_packet(raw)
        except ValueError:
            continue
        if ip.protocol != IP_PROTO_UDP or (transport.dst_port != server_port
                                           and transport.src_port != server_port):
            continue
        try:
            dns = parse_dns(transport.payload)
        except ValueError:
            continue
        direction = "query" if not dns.is_response else "response"
        detail = (f"question={dns.questions[0].name} type={dns.questions[0].qtype_name}"
                 if dns.questions else f"answers={dns.answer_count}")
        print(f"  [{direction:8}] id={dns.transaction_id:#06x}  {detail}")
        shown += 1
    assert shown >= 2, "didn't capture and decode both the real query and response"


def _demo_http():
    print("\nReal HTTP traffic: a real local HTTP server, sniffed off the wire.\n")
    sniffer = RawSniffer("lo")
    captured = []
    t = threading.Thread(target=_capture_n, args=(sniffer, 40, captured), daemon=True)
    t.start()
    time.sleep(0.2)

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"hello from a real server")
        def log_message(self, *args):
            pass   # quiet

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    st = threading.Thread(target=server.serve_forever, daemon=True)
    st.start()
    time.sleep(0.1)

    import urllib.request
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/hello") as resp:
        body = resp.read()
    server.shutdown()

    time.sleep(0.3)
    sniffer.close()

    print(f"  the real server actually replied: {body!r}")
    print(f"  captured {len(captured)} frames; decoding the real HTTP exchange:\n")
    shown = 0
    for raw in captured:
        try:
            eth, ip, transport = parse_packet(raw)
        except ValueError:
            continue
        if ip.protocol != IP_PROTO_TCP or not transport.payload:
            continue
        if transport.dst_port != port and transport.src_port != port:
            continue
        try:
            http_msg = parse_http(transport.payload)
        except ValueError:
            continue
        kind = "REQUEST " if http_msg.is_request else "RESPONSE"
        print(f"  [{kind}] {http_msg.start_line}")
        shown += 1
    assert shown >= 2, "didn't capture and decode both the real request and response"


if __name__ == "__main__":
    _demo_dns()
    _demo_http()
