from __future__ import annotations

import argparse
from datetime import datetime
import time

from rich.console import Console
from rich.live import Live

from pysniff.analyzer import TrafficAnalyzer
from pysniff.dashboard import render_dashboard
from pysniff.event_logger import JsonlEventLogger
from pysniff.packet_parser import PacketEvent
from pysniff.process_mapper import ProcessResolver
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
    parser.add_argument(
        "--no-dashboard",
        help="Disable dashboard mode and print raw packet lines",
        action="store_true",
    )
    parser.add_argument(
        "--refresh",
        help="Dashboard refresh interval in seconds",
        type=float,
        default=1.0,
    )
    parser.add_argument(
        "--top",
        help="Number of top rows per table",
        type=int,
        default=10,
    )
    parser.add_argument(
        "--process-refresh",
        help="Process connection refresh interval in seconds",
        type=float,
        default=3.0,
    )
    parser.add_argument(
        "--log-file",
        help="Append packet events as JSONL records to this file",
        default="",
    )
    return parser


def _print_event_line(protocol: str, src: str, dst: str, size_bytes: int) -> None:
    ts = datetime.now().strftime("%H:%M:%S")
    print(f"[{ts}] {protocol:>5} {src:<22} -> {dst:<22} {size_bytes:>5}B")


def _run_dashboard(sniffer: PacketSniffer, analyzer: TrafficAnalyzer, top_n: int, refresh: float) -> None:
    console = Console()
    refresh = max(0.2, refresh)
    refresh_per_second = max(1, int(1 / refresh))

    sniffer.start()
    with Live(
        render_dashboard(analyzer.snapshot(top_n), sniffer.interface, sniffer.bpf_filter),
        refresh_per_second=refresh_per_second,
        console=console,
    ) as live:
        while sniffer.is_running():
            live.update(render_dashboard(analyzer.snapshot(top_n), sniffer.interface, sniffer.bpf_filter))
            time.sleep(refresh)


def main() -> None:
    args = _build_parser().parse_args()

    if args.list_ifaces:
        print("Available interfaces:")
        for iface in available_interfaces():
            print(f"- {iface}")
        return

    analyzer = TrafficAnalyzer()
    resolver = ProcessResolver(refresh_interval=max(0.5, args.process_refresh))
    logger = JsonlEventLogger(args.log_file) if args.log_file else None
    use_dashboard = not args.no_dashboard

    def handle(packet_event: PacketEvent) -> None:
        process_info = resolver.resolve(packet_event)
        if logger is not None:
            logger.log_event(packet_event, process_info=process_info)
        analyzer.consume(packet_event, process_info=process_info)
        if use_dashboard:
            return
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
    capture_error_reported = False
    try:
        if use_dashboard:
            _run_dashboard(sniffer, analyzer, args.top, args.refresh)
        else:
            sniffer.run()
    except CaptureError as exc:
        print(f"Capture error: {exc}")
        capture_error_reported = True
    except KeyboardInterrupt:
        print("\nCapture stopped by user.")
    finally:
        try:
            sniffer.stop()
        except CaptureError as exc:
            if not capture_error_reported:
                print(f"Capture error: {exc}")
        if logger is not None:
            logger.close()

    snapshot = analyzer.snapshot(args.top)
    print(
        f"Summary: packets={snapshot.total_packets}, traffic={snapshot.total_bytes}B, "
        f"protocols={len(snapshot.protocol_rows)}, app_public_flows={len(snapshot.app_rows)}"
    )
