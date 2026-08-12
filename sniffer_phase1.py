"""
Packet Sniffer & Protocol Analyzer — Phase 1: raw capture + Ethernet/IP parsing.

Goal of this phase: open a raw socket, capture real frames off the wire, and
parse the Ethernet and IPv4 headers by hand -- no scapy yet, so the byte
layout is fully understood before leaning on a library for it.

This captures REAL traffic: the tests generate real UDP packets on loopback
and verify the sniffer actually captures and correctly decodes them -- not
synthetic/mocked bytes.

Requires root (raw sockets need CAP_NET_RAW). Linux only (AF_PACKET).

Run the demo:   sudo python3 sniffer_phase1.py
Run the tests:  sudo python3 test_phase1.py
"""

import socket
import struct
from dataclasses import dataclass


ETH_HEADER_LEN = 14
IP_HEADER_MIN_LEN = 20

ETHERTYPE_IPV4 = 0x0800

IP_PROTO_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP"}


@dataclass
class EthernetFrame:
    dst_mac: str
    src_mac: str
    ethertype: int
    payload: bytes

    @property
    def ethertype_name(self) -> str:
        return {0x0800: "IPv4", 0x0806: "ARP", 0x86DD: "IPv6"}.get(self.ethertype, hex(self.ethertype))


@dataclass
class IPv4Packet:
    version: int
    ihl: int              # header length, in 32-bit words
    total_length: int
    protocol: int
    src_ip: str
    dst_ip: str
    checksum_ok: bool
    payload: bytes

    @property
    def protocol_name(self) -> str:
        return IP_PROTO_NAMES.get(self.protocol, str(self.protocol))


def _mac_str(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def parse_ethernet(raw: bytes) -> EthernetFrame:
    """Parse the 14-byte Ethernet II header. Raises ValueError if too short."""
    if len(raw) < ETH_HEADER_LEN:
        raise ValueError(f"frame too short for an Ethernet header: {len(raw)} bytes")
    dst = raw[0:6]
    src = raw[6:12]
    ethertype = struct.unpack("!H", raw[12:14])[0]
    return EthernetFrame(dst_mac=_mac_str(dst), src_mac=_mac_str(src),
                         ethertype=ethertype, payload=raw[ETH_HEADER_LEN:])


def _checksum_ok(header: bytes) -> bool:
    """Verify the IPv4 header checksum (RFC 791): the ones'-complement sum of
    all 16-bit words in the header, INCLUDING the checksum field itself,
    must come out to 0xFFFF."""
    if len(header) % 2:
        header += b"\x00"
    total = 0
    for i in range(0, len(header), 2):
        total += (header[i] << 8) | header[i + 1]
        total = (total & 0xFFFF) + (total >> 16)   # fold carries
    return total == 0xFFFF


def parse_ipv4(raw: bytes) -> IPv4Packet:
    """Parse an IPv4 header (variable length: IHL * 4 bytes, min 20)."""
    if len(raw) < IP_HEADER_MIN_LEN:
        raise ValueError(f"payload too short for an IPv4 header: {len(raw)} bytes")
    version_ihl = raw[0]
    version = version_ihl >> 4
    ihl = version_ihl & 0x0F          # in 32-bit words; header length = ihl*4 bytes
    header_len = ihl * 4
    if len(raw) < header_len:
        raise ValueError(f"declared header length {header_len} exceeds available {len(raw)} bytes")

    total_length = struct.unpack("!H", raw[2:4])[0]
    protocol = raw[9]
    src_ip = socket.inet_ntoa(raw[12:16])
    dst_ip = socket.inet_ntoa(raw[16:20])
    ok = _checksum_ok(raw[:header_len])

    return IPv4Packet(version=version, ihl=ihl, total_length=total_length,
                      protocol=protocol, src_ip=src_ip, dst_ip=dst_ip,
                      checksum_ok=ok, payload=raw[header_len:total_length] if total_length else raw[header_len:])


class RawSniffer:
    """Wraps an AF_PACKET raw socket bound to one interface, yielding raw
    frames as they arrive. Requires root."""

    def __init__(self, interface: str = "lo"):
        self.interface = interface
        # ETH_P_ALL (0x0003) captures every ethertype, not just IP
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        self.sock.bind((interface, 0))

    def recv(self) -> bytes:
        """Block until one frame arrives, return its raw bytes."""
        raw, _addr = self.sock.recvfrom(65536)
        return raw

    def close(self):
        self.sock.close()


# ===========================================================================
# Demo: sniff loopback while generating a little real UDP traffic ourselves
# ===========================================================================
def _demo():
    import threading
    import time

    print("Opening a raw capture on 'lo' (requires root)...\n")
    sniffer = RawSniffer("lo")

    captured = []

    def capture_loop():
        for _ in range(20):
            raw = sniffer.recv()
            captured.append(raw)

    t = threading.Thread(target=capture_loop, daemon=True)
    t.start()
    time.sleep(0.2)   # let the capture thread actually start listening

    # generate a few real UDP packets on loopback for the sniffer to see
    print("Sending 5 real UDP packets on loopback...")
    send_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for i in range(5):
        send_sock.sendto(f"hello-{i}".encode(), ("127.0.0.1", 9999))
        time.sleep(0.05)
    send_sock.close()

    time.sleep(0.3)
    sniffer.close()

    print(f"\nCaptured {len(captured)} raw frames. Decoding...\n")
    shown = 0
    for raw in captured:
        try:
            eth = parse_ethernet(raw)
        except ValueError:
            continue
        if eth.ethertype != ETHERTYPE_IPV4:
            continue
        try:
            ip = parse_ipv4(eth.payload)
        except ValueError:
            continue
        print(f"  {ip.src_ip} -> {ip.dst_ip}  proto={ip.protocol_name}  "
             f"len={ip.total_length}  checksum_ok={ip.checksum_ok}")
        shown += 1
        if shown >= 10:
            break


if __name__ == "__main__":
    _demo()
