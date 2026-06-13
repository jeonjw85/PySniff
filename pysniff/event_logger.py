from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from threading import Lock
from typing import TYPE_CHECKING

from pysniff.packet_parser import PacketEvent

if TYPE_CHECKING:
    from pysniff.process_mapper import ProcessInfo


@dataclass(slots=True)
class ProcessLogRecord:
    pid: int
    name: str


class JsonlEventLogger:
    def __init__(self, file_path: str) -> None:
        self._lock = Lock()
        self._stream = open(file_path, "a", encoding="utf-8")

    def close(self) -> None:
        with self._lock:
            self._stream.close()

    def log_event(self, event: PacketEvent, process_info: "ProcessInfo | None" = None) -> None:
        process_record = None
        if process_info is not None:
            process_record = ProcessLogRecord(pid=process_info.pid, name=process_info.name)

        payload = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "protocol": event.protocol,
            "src_ip": event.src_ip,
            "src_port": event.src_port,
            "dst_ip": event.dst_ip,
            "dst_port": event.dst_port,
            "size_bytes": event.size_bytes,
            "process": asdict(process_record) if process_record else None,
        }

        line = json.dumps(payload, ensure_ascii=False)
        with self._lock:
            self._stream.write(f"{line}\n")
            self._stream.flush()