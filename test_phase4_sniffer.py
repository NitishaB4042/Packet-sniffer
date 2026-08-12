"""
Tests for Packet Sniffer Phase 4 — filter expressions + live capture loop.

Requires root. Run: sudo python3 test_phase4_sniffer.py
"""

import os
import time
import socket
import threading

from sniffer_phase2 import IP_PROTO_TCP, IP_PROTO_UDP
from sniffer_phase4 import compile_filter, FilterError, run_capture, _generate_traffic


def _require_root():
    if os.geteuid() != 0:
        raise SystemExit("This test needs root (raw sockets). Run with sudo.")


class _Fake:
    def __init__(self, protocol=None, src_ip=None, dst_ip=None, src_port=None, dst_port=None):
        self.protocol, self.src_ip, self.dst_ip = protocol, src_ip, dst_ip
        self.src_port, self.dst_port = src_port, dst_port


# ---------------------------------------------------------------------------
# Filter compilation and matching — pure logic, no capture needed
# ---------------------------------------------------------------------------
def test_protocol_filters():
    tcp_ip = _Fake(protocol=IP_PROTO_TCP)
    udp_ip = _Fake(protocol=IP_PROTO_UDP)
    assert compile_filter("tcp")(None, tcp_ip, None) is True
    assert compile_filter("tcp")(None, udp_ip, None) is False
    assert compile_filter("udp")(None, udp_ip, None) is True
    assert compile_filter("udp")(None, tcp_ip, None) is False
    print("  protocol_filters: PASS")


def test_port_filter_matches_src_or_dst():
    t = _Fake(src_port=1234, dst_port=80)
    f = compile_filter("port 80")
    assert f(None, None, t) is True
    f2 = compile_filter("port 1234")
    assert f2(None, None, t) is True
    f3 = compile_filter("port 9999")
    assert f3(None, None, t) is False
    print("  port_filter_matches_src_or_dst: PASS")


def test_port_filter_false_for_non_transport_protocols():
    """ICMP has no ports -- a port filter must not crash on it, just not match."""
    f = compile_filter("port 80")
    assert f(None, None, None) is False
    print("  port_filter_false_for_non_transport_protocols: PASS")


def test_host_filter_matches_src_or_dst():
    ip = _Fake(src_ip="10.0.0.1", dst_ip="10.0.0.2")
    assert compile_filter("host 10.0.0.1")(None, ip, None) is True
    assert compile_filter("host 10.0.0.2")(None, ip, None) is True
    assert compile_filter("host 10.0.0.3")(None, ip, None) is False
    print("  host_filter_matches_src_or_dst: PASS")


def test_combined_filter_requires_all_terms():
    ip = _Fake(protocol=IP_PROTO_TCP, src_ip="10.0.0.1", dst_ip="10.0.0.2")
    t = _Fake(src_port=1000, dst_port=80)
    f = compile_filter("tcp and port 80 and host 10.0.0.1")
    assert f(None, ip, t) is True
    f2 = compile_filter("tcp and port 443")   # port doesn't match
    assert f2(None, ip, t) is False
    print("  combined_filter_requires_all_terms: PASS")


def test_empty_filter_matches_everything():
    f = compile_filter("")
    assert f(None, None, None) is True
    print("  empty_filter_matches_everything: PASS")


def test_unrecognized_filter_term_raises():
    try:
        compile_filter("bogus_term")
        assert False, "should have raised FilterError"
    except FilterError:
        pass
    print("  unrecognized_filter_term_raises: PASS")


def test_malformed_port_filter_raises():
    try:
        compile_filter("port not-a-number")
        assert False, "should have raised FilterError"
    except FilterError:
        pass
    print("  malformed_port_filter_raises: PASS")


# ---------------------------------------------------------------------------
# run_capture safety: must not be callable in a way that can hang forever
# ---------------------------------------------------------------------------
def test_run_capture_requires_a_stop_condition():
    try:
        run_capture("lo", "tcp")   # neither max_packets nor timeout given
        assert False, "should have refused to run with no way to ever stop"
    except ValueError:
        pass
    print("  run_capture_requires_a_stop_condition: PASS")


# ---------------------------------------------------------------------------
# Real, live, filtered capture
# ---------------------------------------------------------------------------
def test_real_capture_filter_selects_only_matching_traffic():
    """Generate real mixed UDP+TCP traffic; a 'udp' filter must capture the
    UDP packets and NOT the TCP ones."""
    _require_root()
    t = threading.Thread(target=_generate_traffic, kwargs={"udp_port": 6001}, daemon=True)
    t.start()
    matches = []
    run_capture("lo", "udp and port 6001", max_packets=2, timeout=2.0,
               on_match=lambda line: matches.append(line))
    t.join(timeout=1)
    assert len(matches) > 0, "the udp filter never matched the real UDP traffic"
    assert all("UDP" in m for m in matches), matches
    assert all("6001" in m for m in matches), matches
    print(f"  real_capture_filter_selects_only_matching_traffic ({len(matches)} matches): PASS")


def test_real_capture_nonmatching_filter_finds_nothing_and_returns():
    """A filter for traffic that never happens must return promptly (via the
    timeout) rather than hang -- proving run_capture's stop condition works
    in a real capture, not just in the unit-level check above."""
    _require_root()
    t = threading.Thread(target=_generate_traffic, kwargs={"udp_port": 6002}, daemon=True)
    t.start()
    start = time.monotonic()
    n = run_capture("lo", "port 55443", max_packets=5, timeout=0.8, on_match=lambda l: None)
    elapsed = time.monotonic() - start
    t.join(timeout=1)
    assert n == 0, f"expected zero matches for a port nothing uses, got {n}"
    assert elapsed < 2.0, f"took {elapsed:.2f}s -- timeout doesn't seem to be working"
    print(f"  real_capture_nonmatching_filter_finds_nothing_and_returns "
         f"(returned in {elapsed:.2f}s): PASS")


if __name__ == "__main__":
    print("Running Packet Sniffer Phase 4 tests:")
    test_protocol_filters()
    test_port_filter_matches_src_or_dst()
    test_port_filter_false_for_non_transport_protocols()
    test_host_filter_matches_src_or_dst()
    test_combined_filter_requires_all_terms()
    test_empty_filter_matches_everything()
    test_unrecognized_filter_term_raises()
    test_malformed_port_filter_raises()
    test_run_capture_requires_a_stop_condition()
    test_real_capture_filter_selects_only_matching_traffic()
    test_real_capture_nonmatching_filter_finds_nothing_and_returns()
    print("All tests passed.")
