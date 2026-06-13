from __future__ import annotations

import ipaddress
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from threading import Lock

from pysniff.packet_parser import PacketEvent


@dataclass(slots=True)
class ProtocolSummary:
    protocol: str
    packet_count: int
    total_bytes: int


@dataclass(slots=True)
class RemoteSummary:
    remote_ip: str
    protocol: str
    direction: str
    packet_count: int
    total_bytes: int
    last_seen: datetime


@dataclass(slots=True)
class AnalyzerSnapshot:
    total_packets: int
    total_bytes: int
    protocol_rows: list[ProtocolSummary]
    remote_rows: list[RemoteSummary]


class TrafficAnalyzer:
    def __init__(self) -> None:
        self._lock = Lock()
        self._total_packets = 0
        self._total_bytes = 0
        self._protocol_stats: dict[str, list[int]] = defaultdict(lambda: [0, 0])
        self._remote_stats: dict[tuple[str, str, str], list[object]] = {}

    def consume(self, event: PacketEvent) -> None:
        remote = _classify_remote_peer(event)
        now = datetime.now()

        with self._lock:
            self._total_packets += 1
            self._total_bytes += event.size_bytes

            protocol_bucket = self._protocol_stats[event.protocol]
            protocol_bucket[0] += 1
            protocol_bucket[1] += event.size_bytes

            if remote is None:
                return

            remote_ip, direction = remote
            key = (remote_ip, event.protocol, direction)
            if key not in self._remote_stats:
                self._remote_stats[key] = [0, 0, now]
            remote_bucket = self._remote_stats[key]
            remote_bucket[0] = int(remote_bucket[0]) + 1
            remote_bucket[1] = int(remote_bucket[1]) + event.size_bytes
            remote_bucket[2] = now

    def snapshot(self, top_n: int = 10) -> AnalyzerSnapshot:
        with self._lock:
            protocol_rows = [
                ProtocolSummary(protocol=name, packet_count=vals[0], total_bytes=vals[1])
                for name, vals in self._protocol_stats.items()
            ]
            protocol_rows.sort(key=lambda row: row.total_bytes, reverse=True)

            remote_rows = [
                RemoteSummary(
                    remote_ip=remote_ip,
                    protocol=protocol,
                    direction=direction,
                    packet_count=int(vals[0]),
                    total_bytes=int(vals[1]),
                    last_seen=vals[2],
                )
                for (remote_ip, protocol, direction), vals in self._remote_stats.items()
            ]
            remote_rows.sort(key=lambda row: row.total_bytes, reverse=True)

            return AnalyzerSnapshot(
                total_packets=self._total_packets,
                total_bytes=self._total_bytes,
                protocol_rows=protocol_rows[:top_n],
                remote_rows=remote_rows[:top_n],
            )


def _is_public_ip(ip_text: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_text)
    except ValueError:
        return False
    return not (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _classify_remote_peer(event: PacketEvent) -> tuple[str, str] | None:
    src_public = _is_public_ip(event.src_ip)
    dst_public = _is_public_ip(event.dst_ip)

    if src_public and not dst_public:
        return event.src_ip, "inbound"
    if dst_public and not src_public:
        return event.dst_ip, "outbound"
    if src_public and dst_public:
        return event.dst_ip, "transit"
    return None
