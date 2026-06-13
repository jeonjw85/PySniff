from __future__ import annotations

import argparse
from datetime import datetime

from pysniff.sniffer import CaptureError, PacketSniffer, available_interfaces


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="PySniff packet sniffer")
    parser.add_argument("--iface", help="Network interface name", default=None)
    parser.add_argument(
        "--filter",
        help="BPF capture filter (default: ip)",
        default="ip",
    )
    parser.add_argument(
        "--limit",
        help="Stop after N packets (default: unlimited)",
        type=int,
        default=0,
    )
    parser.add_argument(
        "--list-ifaces",
        help="List available interfaces and exit",
        action="store_true",
    )
    return parser


def _print_event_line(protocol: str, src: str, dst: str, size_bytes: int) -> None:
    ts = datetime.now().strftime("%H:%M:%S")
    print(f"[{ts}] {protocol:>5} {src:<22} -> {dst:<22} {size_bytes:>5}B")


def main() -> None:
    args = _build_parser().parse_args()

    if args.list_ifaces:
        print("Available interfaces:")
        for iface in available_interfaces():
            print(f"- {iface}")
        return

    def handle(packet_event) -> None:
        src = f"{packet_event.src_ip}:{packet_event.src_port}"
        dst = f"{packet_event.dst_ip}:{packet_event.dst_port}"
        _print_event_line(packet_event.protocol, src, dst, packet_event.size_bytes)

    sniffer = PacketSniffer(
        handler=handle,
        interface=args.iface,
        bpf_filter=args.filter,
        packet_limit=args.limit if args.limit > 0 else None,
    )

    print("Starting capture. Press Ctrl+C to stop.")
    try:
        sniffer.run()
    except CaptureError as exc:
        print(f"Capture error: {exc}")
    except KeyboardInterrupt:
        print("\nCapture stopped by user.")
