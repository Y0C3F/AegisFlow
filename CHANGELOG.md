# Changelog

## [1.0.0] - 2026-12-08
### Added
- **PingPlotter Route & Latency Trace**: Continuous multi-hop traceroute, per-hop RTT/jitter/loss metrics, MOS quality scoring, and interactive Chart.js latency + packet-loss timeline.
- **Local Network & Wi-Fi Discovery**: Adapter classification (`Wi-Fi`, `Ethernet`, `VPN / Virtual`, `Loopback`), Windows Wi-Fi SSID/signal/radio metrics, default gateway detection, and concurrent LAN subnet device discovery with MAC/OUI vendor lookup and open port checks.
- **Real-Time Live Traffic Monitor & Destination Probe**: Continuous Sent/Received host throughput streaming, live active process connections, and active DNS/ICMP/TCP/TLS destination probing.
- **Flow Parsers & Engine**: CSV (custom vendor column mappings), JSON/NDJSON, offline PCAP/PCAPNG (`dpkt`), and shared `ingest_flows` persistence engine.
- **Binary Collectors**: NetFlow v5, NetFlow v9 (RFC 3954 template cache), IPFIX (RFC 7011 template cache), and background UDP listener.
- **Analytics & Topology**: Traffic summary, timeline, protocol share, top talkers, zone-to-zone matrix, NetworkX `DiGraph` (6 modes + SVG export), Cytoscape 2D (PNG export), and Three.js r128 3D animated particles.
- **Security Intelligence & Reporting**: Explainable behavioral anomaly detection, YAML policy engine, review-only firewall proposals (Generic, Palo Alto, Fortinet, Cisco), and 9 report templates (PDF, Excel, CSV, JSON).
- **DevOps & QA**: Dockerfile, Docker Compose, GitHub Actions CI, and unit + integration test suites (`11 passed`).

## [0.1.0] - 2026-12-08
### Added
- Initial foundation: Typer CLI skeleton, FastAPI server with JWT RBAC, 17-table SQLAlchemy schema, and dark futuristic SPA shell.
