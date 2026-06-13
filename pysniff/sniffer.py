from __future__ import annotations

from collections.abc import Callable
from typing import Optional

from scapy.all import AsyncSniffer, get_if_list
from scapy.packet import Packet

from pysniff.packet_parser import PacketEvent, parse_packet

PacketHandler = Callable[[PacketEvent], None]


class CaptureError(RuntimeError):
    """Raised when packet capture cannot start."""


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
        try:
            self._sniffer = AsyncSniffer(
                iface=self.interface,
                prn=self._on_packet,
                store=False,
                filter=self.bpf_filter,
                count=self.packet_limit or 0,
            )
            self._sniffer.start()
        except PermissionError as exc:
            raise CaptureError(
                "Packet capture permission denied. Run as administrator/root and check capture driver setup."
            ) from exc
        except OSError as exc:
            raise CaptureError(
                "Packet capture failed. On Windows install Npcap, on Linux run with elevated privileges."
            ) from exc

    def stop(self) -> None:
        if self._sniffer is None:
            return
        try:
            self._sniffer.stop()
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
