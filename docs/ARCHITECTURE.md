# AegisFlow Architecture

## Dual-Interface Shared Engine Design
Both the **Typer CLI** (`aegisflow/cli/main.py`) and **FastAPI Web API** (`aegisflow/api/`) invoke the exact same domain modules:

1. **Parsers & Collectors** (`aegisflow/parsers/`, `aegisflow/collectors/`):
   - `csv_parser.py`, `json_parser.py`, `pcap_parser.py` (`dpkt`), `netflow_v5.py`, `netflow_v9.py`, `ipfix.py`.
   - All sources normalize into `NormalizedFlow` (`aegisflow/parsers/normalization.py`).
2. **Flow Persistence Engine** (`aegisflow/engine/flow_engine.py`):
   - Persists `Flow`, `ImportJob`, `Device`, and `CommunicationPair` records in SQLAlchemy.
3. **Analytics & Topology** (`aegisflow/engine/traffic_analysis.py`, `aegisflow/intelligence/communication_analysis.py`, `aegisflow/topology/graph_engine.py`):
   - Computes volume metrics, protocol/port breakdowns, zone matrices, and NetworkX `DiGraph` 2D/3D coordinates + SVG exports.
4. **Security Intelligence** (`aegisflow/intelligence/`):
   - `anomaly_detection.py`: Statistical baselines and behavioral alerts.
   - `policy_engine.py`: YAML segmentation policy validation.
   - `firewall_assistant.py`: Human-review-only candidate rules (Generic, Palo Alto, Fortinet, Cisco).
5. **Reporting** (`aegisflow/reporting/exporters.py`):
   - Exports 9 templates into PDF (ReportLab), Excel (OpenPyXL), CSV, and JSON.
