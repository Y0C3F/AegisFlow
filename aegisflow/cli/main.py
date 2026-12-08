"""AegisFlow Typer CLI Application sharing the core engine and database."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer
import uvicorn

from aegisflow import __version__
from aegisflow.collectors.live_capture import capture_live_connections
from aegisflow.config import settings
from aegisflow.database.database import SessionLocal
from aegisflow.database.migrations import init_db
from aegisflow.database.repositories import get_dashboard_overview
from aegisflow.engine.flow_engine import ingest_file
from aegisflow.engine.traffic_analysis import get_traffic_analytics
from aegisflow.intelligence.anomaly_detection import run_anomaly_detection
from aegisflow.intelligence.communication_analysis import get_communication_matrix
from aegisflow.intelligence.firewall_assistant import generate_firewall_proposals
from aegisflow.intelligence.policy_engine import evaluate_policies, import_policies_file
from aegisflow.reporting.exporters import generate_report
from aegisflow.topology.graph_engine import build_topology, export_topology_svg

app = typer.Typer(
    name="aegisflow",
    help="AegisFlow — Network Traffic Intelligence Platform CLI",
    no_args_is_help=True,
)
import_app = typer.Typer(help="Import network flows from CSV, JSON, or PCAP.")
server_app = typer.Typer(help="Manage the AegisFlow FastAPI web server.")
policies_app = typer.Typer(help="Manage and validate network communication policies.")

app.add_typer(import_app, name="import")
app.add_typer(server_app, name="server")
app.add_typer(policies_app, name="policies")


def _echo_result(data: object, json_output: bool, plain_text: str) -> None:
    if json_output:
        typer.echo(json.dumps(data, indent=2, default=str))
    else:
        typer.echo(plain_text)


@app.command()
def version(json_output: bool = typer.Option(False, "--json", help="Output as JSON.")) -> None:
    """Display the installed AegisFlow version."""
    _echo_result(
        {"app": settings.APP_NAME, "version": __version__},
        json_output,
        f"{settings.APP_NAME} v{__version__}",
    )


@app.command()
def init(json_output: bool = typer.Option(False, "--json", help="Output as JSON.")) -> None:
    """Initialize the AegisFlow database schema and default roles/admin."""
    init_db()
    _echo_result(
        {"status": "initialized", "database": settings.DATABASE_URL},
        json_output,
        f"AegisFlow database initialized: {settings.DATABASE_URL}",
    )


@app.command()
def status(
    demo: bool = typer.Option(False, "--demo", help="Show demo dataset metrics."),
    json_output: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """Show current stored flow, anomaly, and policy statistics."""
    init_db()
    db = SessionLocal()
    try:
        overview = get_dashboard_overview(db, include_demo=demo)
    finally:
        db.close()

    plain = (
        f"AegisFlow v{__version__} [{overview['mode'].upper()}]\n"
        f"  Total Flows : {overview['total_flows']}\n"
        f"  Total Bytes : {overview['total_bytes']}\n"
        f"  Unique IPs  : {overview['unique_src_ips']} src / {overview['unique_dst_ips']} dst\n"
        f"  Anomalies   : {overview['detected_anomalies']}\n"
        f"  Violations  : {overview['policy_violations']}"
    )
    _echo_result(overview, json_output, plain)


@server_app.command("start")
def server_start(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind host."),
    port: int = typer.Option(8090, "--port", help="Bind port."),
    reload: bool = typer.Option(False, "--reload", help="Enable auto-reload."),
) -> None:
    """Start the AegisFlow FastAPI + Web UI server."""
    uvicorn.run("aegisflow.api.main:app", host=host, port=port, reload=reload)


def _ingest_cmd(path: str, fmt: str, demo: bool, json_output: bool) -> None:
    init_db()
    db = SessionLocal()
    try:
        res = ingest_file(db, path, fmt=fmt, is_demo=demo, imported_by="cli")
    finally:
        db.close()
    plain = (
        f"Imported {res['records_imported']} flows from {path} "
        f"(rejected={res['records_rejected']}, devices={res['devices_updated']}, pairs={res['pairs_updated']})."
    )
    _echo_result(res, json_output, plain)


@import_app.command("csv")
def import_csv(
    path: str = typer.Argument(..., help="Path to CSV flow export."),
    demo: bool = typer.Option(False, "--demo", help="Tag imported flows as demo data."),
    json_output: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """Import CSV flow export."""
    _ingest_cmd(path, "csv", demo, json_output)


@import_app.command("json")
def import_json(
    path: str = typer.Argument(..., help="Path to JSON/NDJSON flow export."),
    demo: bool = typer.Option(False, "--demo", help="Tag imported flows as demo data."),
    json_output: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """Import JSON flow export."""
    _ingest_cmd(path, "json", demo, json_output)


@import_app.command("pcap")
def import_pcap(
    path: str = typer.Argument(..., help="Path to offline PCAP/PCAPNG capture."),
    demo: bool = typer.Option(False, "--demo", help="Tag imported flows as demo data."),
    json_output: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """Import offline PCAP capture."""
    _ingest_cmd(path, "pcap", demo, json_output)


@app.command()
def analyze(
    input_path: Optional[str] = typer.Option(None, "--input", help="Optional flow file to ingest before analyzing."),
    demo: bool = typer.Option(False, "--demo", help="Analyze demo dataset."),
    json_output: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """Run traffic analytics across stored or newly ingested flows."""
    init_db()
    db = SessionLocal()
    try:
        if input_path:
            ingest_file(db, input_path, is_demo=demo, imported_by="cli")
        res = get_traffic_analytics(db, is_demo=demo)
    finally:
        db.close()

    s = res["summary"]
    plain = (
        f"Traffic Summary: {s['total_flows']} flows | {s['total_bytes']:,} bytes | "
        f"{s['unique_sources']} src / {s['unique_destinations']} dst\n"
        f"Sampling: {s['sampling_disclosure']}"
    )
    _echo_result(res, json_output, plain)


@app.command("top-talkers")
def top_talkers(
    limit: int = typer.Option(20, "--limit", help="Number of top talkers."),
    demo: bool = typer.Option(False, "--demo", help="Query demo dataset."),
    json_output: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """Display top bandwidth consumers."""
    init_db()
    db = SessionLocal()
    try:
        res = get_traffic_analytics(db, is_demo=demo, top_n=limit)["top_talkers"]
    finally:
        db.close()
    lines = [f"{r['ip_address']:18} {r['total_bytes']:>12,} B  ({r['flows']} flows)  [{r['zone']}]" for r in res]
    _echo_result(res, json_output, "\n".join(lines) if lines else "No talkers recorded.")


@app.command()
def protocols(
    demo: bool = typer.Option(False, "--demo", help="Query demo dataset."),
    json_output: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """Display protocol distribution."""
    init_db()
    db = SessionLocal()
    try:
        res = get_traffic_analytics(db, is_demo=demo)["protocols"]
    finally:
        db.close()
    lines = [f"{r['protocol']:10} {r['bytes']:>12,} B  {r['share_pct']:>6.2f}%  ({r['flows']} flows)" for r in res]
    _echo_result(res, json_output, "\n".join(lines) if lines else "No protocol telemetry recorded.")


@app.command()
def conversations(
    demo: bool = typer.Option(False, "--demo", help="Query demo dataset."),
    json_output: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """Display grouped network communication pairs."""
    init_db()
    db = SessionLocal()
    try:
        res = get_communication_matrix(db, is_demo=demo)
    finally:
        db.close()
    lines = [
        f"{p['src_ip']} -> {p['dst_ip']}:{p['dst_port']}/{p['protocol']}  {p['bytes_total']:,} B ({p['flow_count']} flows)"
        for p in res["pairs"][:30]
    ]
    _echo_result(res, json_output, "\n".join(lines) if lines else "No communication pairs recorded.")


@app.command()
def topology(
    mode: str = typer.Option("full", "--mode", help="Topology mode: full, zone, subnet, external, high_risk, talkers."),
    output: Optional[str] = typer.Option(None, "--output", help="Optional .svg or .json file path."),
    demo: bool = typer.Option(False, "--demo", help="Query demo dataset."),
    json_output: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """Build and optionally export logical communication topology."""
    init_db()
    db = SessionLocal()
    try:
        topo = build_topology(db, mode=mode, is_demo=demo)
    finally:
        db.close()

    if output:
        out_path = Path(output)
        if out_path.suffix.lower() == ".svg":
            out_path.write_text(export_topology_svg(topo), encoding="utf-8")
        else:
            out_path.write_text(json.dumps(topo, indent=2), encoding="utf-8")
    _echo_result(
        topo,
        json_output,
        f"Topology [{topo['mode']}]: {topo['stats']['node_count']} nodes, {topo['stats']['edge_count']} edges.",
    )


@app.command()
def anomalies(
    demo: bool = typer.Option(False, "--demo", help="Run against demo dataset."),
    json_output: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """Run explainable behavioral anomaly detection."""
    init_db()
    db = SessionLocal()
    try:
        res = run_anomaly_detection(db, is_demo=demo)
    finally:
        db.close()
    lines = [f"[{a['severity'].upper()}] {a['rule_name']}: {a['explanation']}" for a in res["anomalies"]]
    _echo_result(res, json_output, "\n".join(lines) if lines else "No behavioral anomalies detected.")


@policies_app.command("validate")
def policies_validate(
    policy_file: Optional[str] = typer.Option(None, "--file", help="Optional YAML policy file to import first."),
    demo: bool = typer.Option(False, "--demo", help="Evaluate against demo dataset."),
    json_output: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """Validate observed flows against network communication policies."""
    init_db()
    db = SessionLocal()
    try:
        if policy_file:
            import_policies_file(db, policy_file)
        res = evaluate_policies(db, is_demo=demo)
    finally:
        db.close()
    lines = [f"[{f['severity'].upper()}] {f['summary']}" for f in res["findings"]]
    _echo_result(res, json_output, "\n".join(lines) if lines else f"Evaluated {res['policies_evaluated']} policies: 0 violations.")


@policies_app.command("firewall")
def policies_firewall(
    vendor: str = typer.Option("generic", "--vendor", help="Vendor syntax: generic, paloalto, fortinet, cisco."),
    demo: bool = typer.Option(False, "--demo", help="Generate from demo dataset."),
    json_output: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """Generate candidate firewall rules (review-only)."""
    init_db()
    db = SessionLocal()
    try:
        res = generate_firewall_proposals(db, vendor_format=vendor, is_demo=demo)
    finally:
        db.close()
    lines = [p["cli_snippet"] for p in res["proposals"]]
    _echo_result(res, json_output, "\n".join(lines) if lines else "No firewall proposals generated.")


@app.command("capture-live")
def capture_live(
    seconds: float = typer.Option(1.5, "--seconds", help="Sampling window in seconds (0.2 - 5.0)."),
    json_output: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """Capture live active TCP/UDP connections and interface deltas from this host."""
    init_db()
    db = SessionLocal()
    try:
        res = capture_live_connections(db, sample_seconds=seconds, imported_by=None)
    finally:
        db.close()
    plain = (
        f"Live Capture Complete: {res['records_imported']} active connections recorded, "
        f"{res['devices_updated']} devices, {res['anomalies_detected']} anomalies."
    )
    _echo_result(res, json_output, plain)


@app.command()
def report(
    template: str = typer.Option("executive_summary", "--template", help="Report template name."),
    format: str = typer.Option("pdf", "--format", help="Report format: pdf, xlsx, csv, json."),
    demo: bool = typer.Option(False, "--demo", help="Include demo dataset."),
    json_output: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """Generate a traffic intelligence report."""
    init_db()
    db = SessionLocal()
    try:
        res = generate_report(db, template=template, fmt=format, is_demo=demo, generated_by=None)
    finally:
        db.close()
    _echo_result(res, json_output, f"Report generated: {res['file_path']}")


if __name__ == "__main__":
    app()
