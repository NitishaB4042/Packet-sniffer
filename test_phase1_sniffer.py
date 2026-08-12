"""
Tests for Packet Sniffer Phase 1 — raw capture + Ethernet/IP parsing.

Requires root. Run: sudo python3 test_phase1.py
"""

import os
import socket
import struct
import threading
import time

from sniffer_phase1 import (parse_ethernet, parse_ipv4, RawSniffer,
                            ETHERTYPE_IPV4, ETH_HEADER_LEN)


def _require_root():
    if os.geteuid() != 0:
        raise SystemExit("This test needs root (raw sockets). Run with sudo.")


# ---------------------------------------------------------------------------
# Ethernet parsing — crafted bytes, pure function tests
# ---------------------------------------------------------------------------
def test_ethernet_parses_known_fields():
    dst = bytes.fromhex("aabbccddeeff")
    src = bytes.fromhex("112233445566")
    ethertype = struct.pack("!H", ETHERTYPE_IPV4)
    frame = dst + src + ethertype + b"payload-bytes"
    eth = parse_ethernet(frame)
    assert eth.dst_mac == "aa:bb:cc:dd:ee:ff", eth.dst_mac
    assert eth.src_mac == "11:22:33:44:55:66", eth.src_mac
    assert eth.ethertype == ETHERTYPE_IPV4
    assert eth.ethertype_name == "IPv4"
    assert eth.payload == b"payload-bytes"
    print("  ethernet_parses_known_fields: PASS")


def test_ethernet_too_short_rejected():
    try:
        parse_ethernet(b"\x00" * 10)   # less than the 14-byte header
        assert False, "should have rejected an undersized frame"
    except ValueError:
        pass
    print("  ethernet_too_short_rejected: PASS")


# ---------------------------------------------------------------------------
# IPv4 parsing — crafted headers, including a deliberately corrupted checksum
# ---------------------------------------------------------------------------
def _build_ipv4_header(src="10.0.0.1", dst="10.0.0.2", protocol=17, payload=b"x"):
    """Build a real, checksum-correct 20-byte IPv4 header for a given payload."""
    version_ihl = (4 << 4) | 5           # IPv4, 5 words (20 bytes, no options)
    total_len = 20 + len(payload)
    header_no_checksum = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl, 0, total_len, 0, 0, 64, protocol, 0,
        socket.inet_aton(src), socket.inet_aton(dst))
    # compute the real checksum over the header-with-checksum-field-zeroed
    total = 0
    for i in range(0, len(header_no_checksum), 2):
        total += (header_no_checksum[i] << 8) | header_no_checksum[i + 1]
        total = (total & 0xFFFF) + (total >> 16)
    checksum = (~total) & 0xFFFF
    header = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl, 0, total_len, 0, 0, 64, protocol, checksum,
        socket.inet_aton(src), socket.inet_aton(dst))
    return header + payload


def test_ipv4_parses_known_fields_with_valid_checksum():
    raw = _build_ipv4_header(src="10.0.0.1", dst="10.0.0.2", protocol=17, payload=b"hello")
    ip = parse_ipv4(raw)
    assert ip.version == 4
    assert ip.src_ip == "10.0.0.1"
    assert ip.dst_ip == "10.0.0.2"
    assert ip.protocol == 17 and ip.protocol_name == "UDP"
    assert ip.checksum_ok is True
    print("  ipv4_parses_known_fields_with_valid_checksum: PASS")


def test_ipv4_detects_corrupted_checksum():
    raw = bytearray(_build_ipv4_header())
    raw[10] ^= 0xFF   # flip a byte inside the checksum field itself
    ip = parse_ipv4(bytes(raw))
    assert ip.checksum_ok is False
    print("  ipv4_detects_corrupted_checksum: PASS")


def test_ipv4_too_short_rejected():
    try:
        parse_ipv4(b"\x45\x00\x00\x14")   # nowhere near 20 bytes
        assert False, "should have rejected an undersized header"
    except ValueError:
        pass
    print("  ipv4_too_short_rejected: PASS")


# ---------------------------------------------------------------------------
# Real capture: actually sniff real generated traffic, not mocked bytes
# ---------------------------------------------------------------------------
def test_real_capture_sees_real_udp_traffic():
    _require_root()
    sniffer = RawSniffer("lo")
    captured = []

    def capture_loop():
        for _ in range(30):
            captured.append(sniffer.recv())

    t = threading.Thread(target=capture_loop, daemon=True)
    t.start()
    time.sleep(0.2)

    send_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    marker = b"phase1-test-marker"
    for _ in range(3):
        send_sock.sendto(marker, ("127.0.0.1", 45678))
        time.sleep(0.05)
    send_sock.close()

    time.sleep(0.3)
    sniffer.close()

    # find our marker among the captured, decoded UDP payloads
    found = 0
    for raw in captured:
        try:
            eth = parse_ethernet(raw)
            if eth.ethertype != ETHERTYPE_IPV4:
                continue
            ip = parse_ipv4(eth.payload)
        except ValueError:
            continue
        if ip.protocol == 17 and marker in ip.payload:
            found += 1
            assert ip.src_ip == "127.0.0.1" and ip.dst_ip == "127.0.0.1"
            assert ip.checksum_ok is True

    assert found > 0, "the sniffer never captured the real UDP traffic we generated"
    print(f"  real_capture_sees_real_udp_traffic ({found} matching frames): PASS")


if __name__ == "__main__":
    print("Running Packet Sniffer Phase 1 tests:")
    test_ethernet_parses_known_fields()
    test_ethernet_too_short_rejected()
    test_ipv4_parses_known_fields_with_valid_checksum()
    test_ipv4_detects_corrupted_checksum()
    test_ipv4_too_short_rejected()
    test_real_capture_sees_real_udp_traffic()
    print("All tests passed.")
