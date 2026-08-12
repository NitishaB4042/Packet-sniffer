"""
Packet Sniffer & Protocol Analyzer — Phase 2: TCP/UDP parsing + summary line.

Goal of this phase: parse the transport layer (TCP and UDP headers) sitting
inside the IPv4 payload from Phase 1, and produce a single, dense summary
line per packet -- the same idea as Wireshark's main packet list view.

Run the demo:   python sniffer_phase2.py
Run the tests:  sudo python3 test_phase2_sniffer.py
"""

import time
import socket
import struct
import threading
from dataclasses import dataclass

from sniffer_phase1 import (parse_ethernet, parse_ipv4, RawSniffer,
                            ETHERTYPE_IPV4)

UDP_HEADER_LEN = 8
TCP_HEADER_MIN_LEN = 20

IP_PROTO_TCP = 6
IP_PROTO_UDP = 17
IP_PROTO_ICMP = 1

# TCP flag bits (RFC 793) -- a single byte, one bit per flag
TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20


@dataclass
class UDPSegment:
    src_port: int
    dst_port: int
    length: int
    payload: bytes


@dataclass
class TCPSegment:
    src_port: int
    dst_port: int
    seq_num: int
    ack_num: int
    flags: int
    window: int
    payload: bytes

    def flag_str(self) -> str:
        names = []
        if self.flags & TCP_SYN: names.append("SYN")
        if self.flags & TCP_ACK: names.append("ACK")
        if self.flags & TCP_FIN: names.append("FIN")
        if self.flags & TCP_RST: names.append("RST")
        if self.flags & TCP_PSH: names.append("PSH")
        if self.flags & TCP_URG: names.append("URG")
        return ",".join(names) if names else "-"


def parse_udp(raw: bytes) -> UDPSegment:
    if len(raw) < UDP_HEADER_LEN:
        raise ValueError(f"payload too short for a UDP header: {len(raw)} bytes")
    src_port, dst_port, length, _checksum = struct.unpack("!HHHH", raw[:UDP_HEADER_LEN])
    return UDPSegment(src_port=src_port, dst_port=dst_port, length=length,
                      payload=raw[UDP_HEADER_LEN:])


def parse_tcp(raw: bytes) -> TCPSegment:
    if len(raw) < TCP_HEADER_MIN_LEN:
        raise ValueError(f"payload too short for a TCP header: {len(raw)} bytes")
    (src_port, dst_port, seq_num, ack_num, offset_reserved_flags,
     flags_low, window, _checksum, _urgent) = struct.unpack("!HHIIBBHHH", raw[:20])
    # the top 4 bits of offset_reserved_flags are the data offset (header
    # length in 32-bit words); the low bits + the next byte carry the flags
    data_offset = (offset_reserved_flags >> 4) * 4
    flags = flags_low & 0x3F
    if len(raw) < data_offset:
        raise ValueError(f"declared TCP header length {data_offset} exceeds available {len(raw)} bytes")
    return TCPSegment(src_port=src_port, dst_port=dst_port, seq_num=seq_num,
                      ack_num=ack_num, flags=flags, window=window,
                      payload=raw[data_offset:])


def summarize(eth, ip, transport) -> str:
    """One dense line per packet, Wireshark-style."""
    if ip.protocol == IP_PROTO_TCP:
        t = transport
        return (f"{ip.src_ip}:{t.src_port} -> {ip.dst_ip}:{t.dst_port}  "
               f"TCP [{t.flag_str()}]  seq={t.seq_num} ack={t.ack_num} "
               f"win={t.window} len={len(t.payload)}")
    elif ip.protocol == IP_PROTO_UDP:
        u = transport
        return (f"{ip.src_ip}:{u.src_port} -> {ip.dst_ip}:{u.dst_port}  "
               f"UDP  len={len(u.payload)}")
    elif ip.protocol == IP_PROTO_ICMP:
        return f"{ip.src_ip} -> {ip.dst_ip}  ICMP"
    else:
        return f"{ip.src_ip} -> {ip.dst_ip}  proto={ip.protocol_name}"


def parse_packet(raw: bytes):
    """Parse one raw captured frame all the way down. Returns
    (eth, ip, transport) where transport is a TCPSegment, UDPSegment, or None
    (for protocols this phase doesn't decode further, e.g. ICMP). Raises
    ValueError if it can't even be parsed as Ethernet+IPv4."""
    eth = parse_ethernet(raw)
    if eth.ethertype != ETHERTYPE_IPV4:
        raise ValueError(f"not IPv4 (ethertype {eth.ethertype_name})")
    ip = parse_ipv4(eth.payload)
    transport = None
    if ip.protocol == IP_PROTO_TCP:
        transport = parse_tcp(ip.payload)
    elif ip.protocol == IP_PROTO_UDP:
        transport = parse_udp(ip.payload)
    return eth, ip, transport


# ===========================================================================
# Demo: capture real TCP and UDP traffic on loopback, print summary lines
# ===========================================================================
def _demo():
    print("Capturing real TCP and UDP traffic on loopback...\n")
    sniffer = RawSniffer("lo")
    captured = []

    def capture_loop():
        for _ in range(60):
            captured.append(sniffer.recv())

    t = threading.Thread(target=capture_loop, daemon=True)
    t.start()
    time.sleep(0.2)

    # generate real UDP traffic
    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.sendto(b"udp-hello", ("127.0.0.1", 9999))
    udp_sock.close()

    # generate real TCP traffic: a tiny loopback client/server handshake
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    addr = server.getsockname()

    def server_accept():
        conn, _ = server.accept()
        conn.recv(1024)
        conn.close()

    server_thread = threading.Thread(target=server_accept, daemon=True)
    server_thread.start()
    time.sleep(0.1)

    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.connect(addr)
    client.sendall(b"tcp-hello")
    client.close()
    server_thread.join(timeout=1)
    server.close()

    time.sleep(0.3)
    sniffer.close()

    print(f"Captured {len(captured)} frames. Summary of the first 12 IPv4 packets:\n")
    shown = 0
    for raw in captured:
        try:
            eth, ip, transport = parse_packet(raw)
        except ValueError:
            continue
        print(f"  {summarize(eth, ip, transport)}")
        shown += 1
        if shown >= 12:
            break


if __name__ == "__main__":
    _demo()
