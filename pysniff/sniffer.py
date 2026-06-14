from __future__ import annotations

from collections.abc import Callable
import sys
from typing import Optional

from scapy.all import AsyncSniffer, get_if_list
from scapy.config import conf
from scapy.packet import Packet

from pysniff.packet_parser import PacketEvent, parse_packet

PacketHandler = Callable[[PacketEvent], None]


class CaptureError(RuntimeError):
    """Raised when packet capture cannot be started or stopped safely."""


def _format_capture_error(exc: BaseException) -> str:
    message = str(exc).lower()
    if "winpcap" in message or "npcap" in message:
        return "Packet capture failed: Npcap/WinPcap is not available. Install Npcap and run terminal as Administrator."
    if "permission" in message or "access" in message:
        return "Packet capture permission denied. Run as administrator/root and check capture driver setup."
    return "Packet capture failed. On Windows install Npcap, on Linux run with elevated privileges."


def available_interfaces() -> list[str]:
    return sorted(get_if_list())


class PacketSniffer:
    def __init__(
        self,
        handler: PacketHandler,
        interface: Optional[str] = None,
        bpf_filter: str = "ip",
        packet_limit: Optional[int] = None,
    ) -> None:
        self.handler = handler
        self.interface = interface
        self.bpf_filter = bpf_filter
        self.packet_limit = packet_limit
        self._sniffer: Optional[AsyncSniffer] = None

    def start(self) -> None:
        if self._sniffer is not None:
            raise CaptureError("Sniffer already running")
        if sys.platform.startswith("win") and not conf.use_pcap:
            raise CaptureError(
                "Packet capture failed: Npcap/WinPcap is not available. Install Npcap and run terminal as Administrator."
            )
        try:
            self._sniffer = AsyncSniffer(
                iface=self.interface,
                prn=self._on_packet,
                store=False,
                filter=self.bpf_filter,
                count=self.packet_limit or 0,
            )
            self._sniffer.start()
        except (PermissionError, OSError, RuntimeError) as exc:
            self._sniffer = None
            raise CaptureError(_format_capture_error(exc)) from exc

    def stop(self) -> None:
        if self._sniffer is None:
            return
        try:
            self._sniffer.stop()
        except (OSError, RuntimeError) as exc:
            raise CaptureError(_format_capture_error(exc)) from exc
        finally:
            self._sniffer = None

    def is_running(self) -> bool:
        if self._sniffer is None:
            return False
        return bool(self._sniffer.running)

    def run(self) -> None:
        self.start()
        if self._sniffer is not None:
            self._sniffer.join()
            self._sniffer = None

    def _on_packet(self, packet: Packet) -> None:
        parsed = parse_packet(packet)
        if parsed is None:
            return
        self.handler(parsed)
