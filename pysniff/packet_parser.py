from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from scapy.layers.inet import IP, TCP, UDP
from scapy.packet import Packet


@dataclass(slots=True)
class PacketEvent:
    protocol: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    size_bytes: int


def _extract_transport(packet: Packet) -> tuple[str, int, int]:
    if packet.haslayer(TCP):
        tcp = packet[TCP]
        return "TCP", int(tcp.sport), int(tcp.dport)
    if packet.haslayer(UDP):
        udp = packet[UDP]
        return "UDP", int(udp.sport), int(udp.dport)
    return "OTHER", 0, 0


def parse_packet(packet: Packet) -> Optional[PacketEvent]:
    if not packet.haslayer(IP):
        return None

    ip = packet[IP]
    protocol, src_port, dst_port = _extract_transport(packet)

    return PacketEvent(
        protocol=protocol,
        src_ip=str(ip.src),
        src_port=src_port,
        dst_ip=str(ip.dst),
        dst_port=dst_port,
        size_bytes=len(packet),
    )
