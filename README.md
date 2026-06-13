# PySniff

PySniff is a real-time packet sniffer and network traffic analyzer written in Python.

It captures packets from your local network interface and summarizes:

- Which protocols consume the most traffic
- Which public IPs your host communicates with
- Which local process (PID/app) appears to own each public flow

## Important

Use this tool only on systems and networks you own or have explicit permission to monitor.

## Requirements

- Python 3.11+
- Windows: Npcap installed (WinPcap API compatible mode recommended)
- Linux: root privileges or capabilities for packet capture

## Installation

```bash
pip install -r requirements.txt
```

## Quick Start

### 1) List capture interfaces

```bash
python main.py --list-ifaces
```

### 2) Start live dashboard (recommended)

```bash
python main.py --iface "<your_interface_name>"
```

Optional flags:

- `--filter "ip"`: BPF filter (default `ip`)
- `--refresh 1.0`: dashboard refresh seconds
- `--top 10`: top row count in each table
- `--limit 5000`: stop after N packets
- `--log-file capture.jsonl`: append packet records as JSONL

### 3) Raw packet lines (non-dashboard)

```bash
python main.py --iface "<your_interface_name>" --no-dashboard
```

### 4) Capture only specific traffic example (HTTPS)

```bash
python main.py --iface "<your_interface_name>" --filter "tcp port 443"
```

### 5) Save packet metadata to JSONL

```bash
python main.py --iface "<your_interface_name>" --log-file capture.jsonl
```

## What "Public/Foreign" Means Here

Current implementation classifies IPs as public vs private/reserved.
It does not yet perform country geolocation. So "foreign" currently means "public internet IP".

## Notes and Limitations

- Process mapping is inferred from local socket tables and can be approximate for short-lived flows.
- Administrator/root privileges are usually required for packet capture.
- On Windows, run terminal as Administrator and verify Npcap installation if capture fails.

## Development Roadmap

- Add GeoIP country lookup for true overseas traffic detection
- Export JSON/CSV session reports
- Add protocol-specific deep parsing (TLS SNI, DNS query stats)

## Run

```bash
python main.py --help
```
