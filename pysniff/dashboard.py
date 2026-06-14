from __future__ import annotations

from datetime import datetime

from rich.columns import Columns
from rich.console import Group
from rich.panel import Panel
from rich.table import Table

from pysniff.analyzer import AnalyzerSnapshot


def _format_bytes(num_bytes: int) -> str:
    units = ["B", "KB", "MB", "GB", "TB"]
    value = float(num_bytes)
    for unit in units:
        if value < 1024 or unit == units[-1]:
            return f"{value:.2f} {unit}"
        value /= 1024
    return f"{num_bytes} B"


def render_dashboard(snapshot: AnalyzerSnapshot, interface_name: str | None, bpf_filter: str):
    header = Table.grid(expand=True)
    header.add_column(justify="left")
    header.add_column(justify="right")

    iface = interface_name or "default"
    header.add_row(
        f"[bold cyan]PySniff[/bold cyan]  iface=[bold]{iface}[/bold]  filter=[bold]{bpf_filter}[/bold]",
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    )
    header.add_row(
        f"Total packets: [bold]{snapshot.total_packets}[/bold]",
        f"Total traffic: [bold]{_format_bytes(snapshot.total_bytes)}[/bold]",
    )

    protocol_table = Table(title="Top Protocols", expand=True)
    protocol_table.add_column("Protocol", style="cyan")
    protocol_table.add_column("Packets", justify="right")
    protocol_table.add_column("Traffic", justify="right")

    if snapshot.protocol_rows:
        for row in snapshot.protocol_rows:
            protocol_table.add_row(row.protocol, str(row.packet_count), _format_bytes(row.total_bytes))
    else:
        protocol_table.add_row("-", "0", "0 B")

    remote_table = Table(title="Top Public Remote IPs", expand=True)
    remote_table.add_column("Remote IP", style="magenta")
    remote_table.add_column("Proto", style="cyan")
    remote_table.add_column("Dir", style="yellow")
    remote_table.add_column("Packets", justify="right")
    remote_table.add_column("Traffic", justify="right")

    if snapshot.remote_rows:
        for row in snapshot.remote_rows:
            remote_table.add_row(
                row.remote_ip,
                row.protocol,
                row.direction,
                str(row.packet_count),
                _format_bytes(row.total_bytes),
            )
    else:
        remote_table.add_row("-", "-", "-", "0", "0 B")

    app_table = Table(title="Top Apps Talking to Public IPs", expand=True)
    app_table.add_column("App", style="green")
    app_table.add_column("PID", justify="right")
    app_table.add_column("Remote IP", style="magenta")
    app_table.add_column("Proto", style="cyan")
    app_table.add_column("Traffic", justify="right")

    if snapshot.app_rows:
        for row in snapshot.app_rows:
            app_table.add_row(
                row.app_name,
                str(row.pid),
                row.remote_ip,
                row.protocol,
                _format_bytes(row.total_bytes),
            )
    else:
        app_table.add_row("-", "0", "-", "-", "0 B")

    return Panel(Group(header, Columns([protocol_table, remote_table, app_table], equal=True)))
