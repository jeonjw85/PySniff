from __future__ import annotations

import socket
import time
from dataclasses import dataclass
from threading import Lock

import psutil

from pysniff.packet_parser import PacketEvent


@dataclass(slots=True)
class ProcessInfo:
    pid: int
    name: str


class ProcessResolver:
    def __init__(self, refresh_interval: float = 3.0) -> None:
        self.refresh_interval = refresh_interval
        self._lock = Lock()
        self._last_refresh = 0.0
        self._endpoint_to_process: dict[tuple[str, int], ProcessInfo] = {}
        self._local_ips: set[str] = _discover_local_ips()

    def resolve(self, event: PacketEvent) -> ProcessInfo | None:
        local_endpoint = self._extract_local_endpoint(event)
        if local_endpoint is None:
            return None

        self._refresh_if_needed()

        with self._lock:
            return self._endpoint_to_process.get(local_endpoint)

    def _refresh_if_needed(self) -> None:
        now = time.time()
        with self._lock:
            if now - self._last_refresh < self.refresh_interval:
                return

        endpoint_map: dict[tuple[str, int], ProcessInfo] = {}
        for conn in psutil.net_connections(kind="inet"):
            if not conn.laddr:
                continue
            ip = getattr(conn.laddr, "ip", None)
            port = getattr(conn.laddr, "port", None)
            if ip is None or port is None:
                continue

            pid = conn.pid or 0
            if pid == 0:
                proc_name = "unknown"
            else:
                try:
                    proc_name = psutil.Process(pid).name()
                except (psutil.Error, OSError):
                    proc_name = "unknown"

            endpoint_map[(str(ip), int(port))] = ProcessInfo(pid=pid, name=proc_name)

        with self._lock:
            self._endpoint_to_process = endpoint_map
            self._last_refresh = now
            self._local_ips = _discover_local_ips()

    def _extract_local_endpoint(self, event: PacketEvent) -> tuple[str, int] | None:
        if event.src_ip in self._local_ips:
            return event.src_ip, event.src_port
        if event.dst_ip in self._local_ips:
            return event.dst_ip, event.dst_port
        return None


def _discover_local_ips() -> set[str]:
    ips = {"127.0.0.1", "::1"}

    for _, addrs in psutil.net_if_addrs().items():
        for addr in addrs:
            if addr.family in (socket.AF_INET, socket.AF_INET6):
                ips.add(addr.address.split("%")[0])

    return ips
