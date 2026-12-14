# AegisFlow — Network Traffic Intelligence Platform

[![Release](https://img.shields.io/badge/release-v1.0.0-0ea5e9?style=for-the-badge)](https://github.com/Y0C3F/AegisFlow/releases)
[![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981?style=for-the-badge)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20Docker-6366f1?style=for-the-badge)](#quick-start)

**AegisFlow** is an open-source **Enterprise Network Traffic Intelligence & Diagnostics Platform** combining a **Typer CLI**, a **FastAPI REST API**, and a **Dark Futuristic 2D/3D Web Command Center**.

Built on a single shared analysis engine, AegisFlow unifies **PingPlotter-style continuous route tracing**, **Local Network & Wi-Fi device discovery**, **real-time host traffic timelines**, **multi-protocol flow ingestion (CSV, JSON, PCAP, NetFlow v5/v9, IPFIX)**, **interactive 2D/3D network topology**, **explainable anomaly detection**, **YAML policy compliance**, and **PDF/Excel/CSV/JSON reporting**.

---

## Project Context & Why It Exists

Network engineers and SOC teams often rely on separate tools for traceroute diagnostics, LAN discovery, NetFlow/PCAP analysis, 3D topology visualization, and firewall rule auditing. **AegisFlow** bridges that gap by combining live host diagnostics with multi-protocol flow analytics in a single FastAPI + Three.js/Cytoscape.js platform—providing explainable anomaly detection and review-only firewall rule recommendations (`Generic`, `Palo Alto PAN-OS`, `Fortinet FortiGate`, `Cisco ASA/IOS`).

---

## Screenshots

### 1. Overview — Traffic Analytics, Flow KPIs & Protocol Distribution
![AegisFlow Overview Dashboard](docs/screenshots/aegisflow-overview.png)

### 2. Interactive 2D/3D Network Topology (`Cytoscape.js` & `Three.js`)
![AegisFlow Network Topology](docs/screenshots/aegisflow-topology.png)

---

## Key Capabilities

| Module | Capabilities |
| :--- | :--- |
| **PingPlotter Route & Latency Trace** | Continuous multi-hop route discovery (`tracert`/`traceroute` + rDNS), per-hop RTT (`Cur`, `Avg`, `Min`, `Max`), jitter, packet loss %, visual latency bars, MOS quality score (`0-100`), and interactive hop-level timeline graphs. |
| **Local Network & Wi-Fi Discovery** | Inspects local adapters (`Wi-Fi`, `Ethernet`, `VPN / Virtual`, `Loopback`), active Wi-Fi SSID / signal % / radio / Mbps, default gateway, and sweeps the LAN subnet for devices, MACs, OUI hardware vendors, hostnames, and open ports. |
| **Real-Time Host Traffic Timeline** | Live background monitor streaming Sent/Received throughput (`B/s`), active TCP/UDP connections with process names, and per-remote-device traffic breakdown. |
| **Destination Communication Probe** | Active reachability testing (DNS, ICMP Ping RTT/loss, TCP port handshakes, TLS Common Name inspection) with optional persistence to Flow Explorer & Topology. |
| **Multi-Source Flow Ingestion** | Vendor-configurable CSV column mappings, JSON/NDJSON, offline PCAP/PCAPNG (`dpkt`), NetFlow v5, NetFlow v9 (RFC 3954 template cache), and IPFIX (RFC 7011). |
| **Interactive 2D & 3D Topology** | NetworkX `DiGraph` engine with 6 topological modes (`full`, `zone`, `subnet`, `external`, `high_risk`, `talkers`), Cytoscape.js 2D (PNG/SVG export), and Three.js r128 3D animated directional flow particles. |
| **Security Intelligence** | Explainable statistical anomaly detection (port fan-out, host sweeps, outbound spikes, periodic beaconing, sensitive service exposure), YAML segmentation policy validation, and human-review-only candidate firewall rules (**Generic**, **Palo Alto PAN-OS**, **Fortinet FortiGate**, **Cisco ASA/IOS**). |
| **Multi-Format Reporting** | 9 intelligence report templates exported to **PDF** (`ReportLab`), **Excel** (`OpenPyXL`), **CSV**, and **JSON**. |

---

## Architecture

```mermaid
flowchart LR
    A["Live Host / LAN Discovery<br/>PingPlotter / Probe"] --> N["NormalizedFlow Engine"]
    B["CSV / JSON / PCAP<br/>NetFlow v5/v9 / IPFIX"] --> N
    N --> DB[("SQLAlchemy DB<br/>SQLite / PostgreSQL")]
    DB --> AN["Traffic Analytics &<br/>Zone Matrix"]
    DB --> TOPO["NetworkX 2D/3D<br/>Topology Engine"]
    DB --> SEC["Anomaly, Policy &<br/>Firewall Assistant"]
    AN --> UI["FastAPI + Web UI<br/>(Cytoscape + Three.js)"]
    TOPO --> UI
    SEC --> UI
    AN --> CLI["Typer CLI"]
    SEC --> CLI
    DB --> REP["PDF / XLSX / CSV / JSON<br/>Report Exporter"]
```

---

## Quick Start

### Windows (PowerShell)
```powershell
git clone https://github.com/Y0C3F/AegisFlow.git
cd AegisFlow
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe -m pip install -e .
.\scripts\start.ps1
```

### Linux / macOS
```bash
git clone https://github.com/Y0C3F/AegisFlow.git
cd AegisFlow
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
./scripts/start.sh
```

### Docker Compose
```bash
docker compose up --build -d
```

- **Web UI**: Opens on `http://127.0.0.1:8090` (or the next free port auto-selected by `start.ps1`).
- **Default Admin Credentials**: `admin` / `AegisFlowAdmin!2026` *(change immediately in production via `.env`)*.

---

## CLI Cheat Sheet

```bash
aegisflow init                                                     # Initialize database & default RBAC
aegisflow capture-live --seconds 2.0                               # Capture live host TCP/UDP connections
aegisflow import csv examples/sample_flows.csv --demo              # Import CSV flows
aegisflow analyze --demo                                           # Run traffic analytics
aegisflow anomalies --demo                                         # Detect behavioral anomalies
aegisflow policies validate --file examples/sample_policies.yaml --demo
aegisflow policies firewall --vendor paloalto --demo               # Generate review-only firewall rules
aegisflow topology --mode full --output topology.svg --demo        # Export logical topology SVG
aegisflow report --template executive_summary --format pdf --demo  # Generate PDF report
```

---

## Testing

```bash
pytest tests -v
```

All 11 unit and integration tests cover CSV/JSON/PCAP parsers, NetFlow v5/v9 & IPFIX binary decoders, PingPlotter status/lifecycle, Local Network interface inspection, Destination Probe, anomaly/policy/firewall pipelines, and PDF/XLSX/CSV/JSON exports.

---

## Security & Responsible Use

- **Review-Only Firewall Proposals**: Candidate firewall rules are generated strictly for human review and are never auto-pushed to production firewalls.
- **Authorized Diagnostics**: Active probing, PingPlotter tracing, and LAN discovery should only be used on networks you own or are explicitly authorized to monitor.
- See [SECURITY.md](SECURITY.md) for deployment hardening and vulnerability reporting.

## License

Released under the [MIT License](LICENSE).
