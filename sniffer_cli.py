#!/usr/bin/env python3
"""
Packet Sniffer & Protocol Analyzer — CLI

Usage:
    sudo python3 sniffer_cli.py <interface> [filter expression] [--count N] [--timeout S]

Examples:
    sudo python3 sniffer_cli.py lo
    sudo python3 sniffer_cli.py lo "tcp"
    sudo python3 sniffer_cli.py lo "tcp and port 80"
    sudo python3 sniffer_cli.py eth0 "udp and host 8.8.8.8" --count 20
"""

import sys
import argparse

from sniffer_phase4 import run_capture, FilterError


def main():
    ap = argparse.ArgumentParser(description="A small Wireshark-inspired packet sniffer")
    ap.add_argument("interface", help="network interface to capture on, e.g. lo or eth0")
    ap.add_argument("filter", nargs="?", default="",
                    help='filter expression, e.g. "tcp and port 80" (default: capture everything)')
    ap.add_argument("--count", type=int, default=None,
                    help="stop after this many matching packets (default: run until Ctrl+C)")
    ap.add_argument("--timeout", type=float, default=None,
                    help="stop after this many seconds with no new match (default: no timeout)")
    args = ap.parse_args()

    if args.count is None and args.timeout is None:
        print(f"Capturing on {args.interface!r} with filter {args.filter!r} "
             f"-- Ctrl+C to stop.\n")
    else:
        print(f"Capturing on {args.interface!r} with filter {args.filter!r} "
             f"(count={args.count}, timeout={args.timeout})...\n")

    try:
        n = run_capture(args.interface, args.filter,
                        max_packets=args.count, timeout=args.timeout,
                        on_match=print)
        print(f"\n{n} matching packets.")
    except FilterError as e:
        print(f"Filter error: {e}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print("\nStopped.")
    except PermissionError:
        print("Permission denied -- raw sockets need root. Try: sudo python3 sniffer_cli.py ...",
             file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
