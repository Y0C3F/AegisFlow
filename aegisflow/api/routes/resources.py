"""Domain API routers backed by SQLAlchemy and shared AegisFlow engines."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy import or_
from sqlalchemy.orm import Session

from aegisflow.collectors.live_capture import capture_live_connections, live_monitor_manager
from aegisflow.collectors.udp_listener import udp_collector_manager
from aegisflow.config import BASE_DIR, EXPORTS_DIR, settings
from aegisflow.engine.destination_probe import get_probe_history, probe_destination
from aegisflow.core.security import get_current_user, record_audit_log, require_roles
from aegisflow.core.validation import sanitize_filename, validate_cidr
from aegisflow.database.database import get_db
from aegisflow.database.models import (
    Anomaly,
    AuditLog,
    CommunicationPair,
    Device,
    FirewallProposal,
    Flow,
    ImportJob,
    NetworkPolicy,
    NetworkZone,
    PolicyFinding,
    Report,
    TrafficBaseline,
    User,
)
from aegisflow.engine.flow_engine import ingest_bytes, ingest_file
from aegisflow.engine.local_network import discover_local_network, get_local_interfaces
from aegisflow.engine.pingplotter import pingplotter_manager
from aegisflow.engine.traffic_analysis import get_traffic_analytics
from aegisflow.intelligence.anomaly_detection import run_anomaly_detection
from aegisflow.intelligence.communication_analysis import get_communication_matrix
from aegisflow.intelligence.firewall_assistant import generate_firewall_proposals, render_rule_snippet
from aegisflow.intelligence.policy_engine import evaluate_policies, import_policies_file, import_policies_yaml
from aegisflow.reporting.exporters import REPORT_TEMPLATES, generate_report
from aegisflow.topology.graph_engine import build_topology, export_topology_svg

flows_router = APIRouter(prefix="/api/flows", tags=["Flows"])
devices_router = APIRouter(prefix="/api/devices", tags=["Devices"])
analytics_router = APIRouter(prefix="/api/analytics", tags=["Analytics"])
anomalies_router = APIRouter(prefix="/api/anomalies", tags=["Anomalies"])
policies_router = APIRouter(prefix="/api/policies", tags=["Policies"])
reports_router = APIRouter(prefix="/api/reports", tags=["Reports"])
settings_router = APIRouter(prefix="/api/settings", tags=["Settings"])


class PolicyCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    src_scope: str = "any"
    dst_scope: str = "any"
    protocol: str = "ANY"
    dst_port: int | None = Field(default=None, ge=0, le=65535)
    action: str = "deny"
    severity: str = "medium"
    owner: str = "secops"
    description: str = ""


class ZoneCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    cidr: str
    description: str = ""
    color: str = "#38bdf8"


class ProposalStatusRequest(BaseModel):
    approval_status: str = Field(pattern="^(pending_review|approved|rejected)$")


class ReportGenerateRequest(BaseModel):
    template: str = "executive_summary"
    format: str = "pdf"
    demo: bool = False


class CollectorStartRequest(BaseModel):
    protocol: str = "netflow_v5"
    host: str = "127.0.0.1"
    port: int = Field(default=2055, ge=1, le=65535)


class LiveMonitorStartRequest(BaseModel):
    interval_sec: float = Field(default=2.0, ge=1.0, le=10.0)


class DestinationProbeRequest(BaseModel):
    target: str = Field(min_length=1, max_length=255)
    ports: list[int] | None = None
    record_flow: bool = True


class PingPlotterStartRequest(BaseModel):
    target: str = Field(min_length=1, max_length=255)
    interval_sec: float = Field(default=2.0, ge=1.0, le=10.0)
    max_hops: int = Field(default=20, ge=1, le=30)


class LocalDiscoverRequest(BaseModel):
    subnet: str | None = None


@flows_router.get("")
def list_flows(
    demo: bool = Query(default=False),
    protocol: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> dict[str, Any]:
    q = db.query(Flow).filter(Flow.is_demo == demo)
    if protocol:
        q = q.filter(Flow.protocol == protocol.upper())
    if search:
        like = f"%{search.strip()}%"
        q = q.filter(or_(Flow.src_ip.ilike(like), Flow.dst_ip.ilike(like), Flow.application.ilike(like)))
    total = q.count()
    rows = q.order_by(Flow.start_time.desc()).offset(offset).limit(limit).all()
    return {
        "total": total,
        "items": [
            {
                "flow_id": f.flow_id,
                "src_ip": f.src_ip,
                "dst_ip": f.dst_ip,
                "src_port": f.src_port,
                "dst_port": f.dst_port,
                "protocol": f.protocol,
                "application": f.application,
                "bytes_count": f.bytes_count,
                "packets_count": f.packets_count,
                "duration_ms": f.duration_ms,
                "tcp_flags": f.tcp_flags,
                "sampling_rate": f.sampling_rate,
                "is_sampled": f.is_sampled,
                "start_time": f.start_time.isoformat(),
                "data_source": f.data_source,
            }
            for f in rows
        ],
    }


@flows_router.post("/import")
async def upload_flows(
    request: Request,
    file: UploadFile = File(...),
    demo: bool = Form(default=False),
    column_map: str | None = Form(default=None),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    safe_name = sanitize_filename(file.filename or "flows.csv")
    suffix = Path(safe_name).suffix.lower().lstrip(".")
    if suffix not in {"csv", "json", "pcap", "pcapng"}:
        raise HTTPException(status_code=400, detail=f"Unsupported file format: .{suffix}")

    raw_bytes = await file.read()
    max_bytes = settings.MAX_UPLOAD_MB * 1024 * 1024
    if len(raw_bytes) > max_bytes:
        raise HTTPException(status_code=413, detail=f"File exceeds {settings.MAX_UPLOAD_MB} MB limit")

    parsed_map = json.loads(column_map) if column_map else None
    result = ingest_bytes(
        db=db,
        raw_bytes=raw_bytes,
        fmt=suffix,
        filename=safe_name,
        column_map=parsed_map,
        is_demo=demo,
        imported_by=user.id,
    )
    record_audit_log(
        db,
        action="import_flows",
        resource_type="import_job",
        resource_id=str(result["import_job_id"]),
        details={"filename": safe_name, "records_imported": result["records_imported"], "demo": demo},
        user=user,
        request=request,
    )
    return result


@flows_router.get("/live-monitor/status")
def get_live_monitor_status(_user: User = Depends(get_current_user)) -> dict[str, Any]:
    return live_monitor_manager.status()


@flows_router.post("/live-monitor/start")
def start_live_monitor(
    payload: LiveMonitorStartRequest | None = None,
    _user: User = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    interval = payload.interval_sec if payload else 2.0
    return live_monitor_manager.start(interval_sec=interval)


@flows_router.post("/live-monitor/stop")
def stop_live_monitor(_user: User = Depends(require_roles("admin", "analyst"))) -> dict[str, Any]:
    return live_monitor_manager.stop()


@flows_router.post("/probe")
def run_destination_probe(
    payload: DestinationProbeRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    try:
        res = probe_destination(
            db=db,
            target=payload.target,
            ports=payload.ports,
            record_flow=payload.record_flow,
            imported_by=user.id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    record_audit_log(
        db,
        action="destination_probe",
        resource_type="probe",
        details={"target": payload.target, "resolved_ip": res["resolved_ip"], "open_ports": res["open_ports_count"]},
        user=user,
        request=request,
    )
    return res


@flows_router.get("/probe/history")
def list_probe_history(_user: User = Depends(get_current_user)) -> list[dict[str, Any]]:
    return get_probe_history()


@flows_router.post("/pingplotter/start")
def start_pingplotter(
    payload: PingPlotterStartRequest,
    _user: User = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    try:
        return pingplotter_manager.start(
            target=payload.target,
            interval_sec=payload.interval_sec,
            max_hops=payload.max_hops,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@flows_router.post("/pingplotter/stop")
def stop_pingplotter(_user: User = Depends(require_roles("admin", "analyst"))) -> dict[str, Any]:
    return pingplotter_manager.stop()


@flows_router.get("/pingplotter/status")
def get_pingplotter_status(_user: User = Depends(get_current_user)) -> dict[str, Any]:
    return pingplotter_manager.status()


@flows_router.get("/local-network/interfaces")
def list_local_interfaces(_user: User = Depends(get_current_user)) -> dict[str, Any]:
    return get_local_interfaces()


@flows_router.post("/local-network/discover")
def scan_local_network(
    request: Request,
    payload: LocalDiscoverRequest | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    try:
        res = discover_local_network(db, subnet=payload.subnet if payload else None, imported_by=user.id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    record_audit_log(
        db,
        action="local_network_discover",
        resource_type="network_scan",
        details={"subnet": res["subnet"], "devices_found": res["devices_found"]},
        user=user,
        request=request,
    )
    return res


@flows_router.post("/load-sample")
def load_sample_dataset(
    request: Request,
    demo: bool = Query(default=True),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    sample_csv = BASE_DIR / "examples" / "sample_flows.csv"
    sample_policies = BASE_DIR / "examples" / "sample_policies.yaml"
    if not sample_csv.exists():
        raise HTTPException(status_code=404, detail="Sample dataset not found")

    if not db.query(NetworkZone).first():
        for name, cidr, color in (
            ("Corporate-LAN", "10.10.0.0/16", "#38bdf8"),
            ("Server-Farm", "10.20.0.0/16", "#818cf8"),
            ("DMZ", "172.16.10.0/24", "#f59e0b"),
        ):
            db.add(NetworkZone(name=name, cidr=cidr, color=color, description=f"Default {name} zone"))
        db.commit()

    if sample_policies.exists():
        import_policies_file(db, sample_policies)

    ingest_res = ingest_file(db, sample_csv, fmt="csv", source_name="sample-enterprise-flows", is_demo=demo, imported_by=user.id)
    anom_res = run_anomaly_detection(db, is_demo=demo)
    pol_res = evaluate_policies(db, is_demo=demo)
    fw_res = generate_firewall_proposals(db, vendor_format="generic", is_demo=demo)

    record_audit_log(
        db,
        action="load_sample_dataset",
        resource_type="flow_dataset",
        details={"demo": demo, "records_imported": ingest_res["records_imported"]},
        user=user,
        request=request,
    )
    return {
        "ingest": ingest_res,
        "anomalies": anom_res["anomalies_detected"],
        "policy_findings": pol_res["findings_count"],
        "firewall_proposals": fw_res["proposals_generated"],
        "is_demo": demo,
    }


@flows_router.post("/capture-live")
def capture_live_host_traffic(
    request: Request,
    sample_seconds: float = Query(default=1.5, ge=0.2, le=5.0),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    res = capture_live_connections(db, sample_seconds=sample_seconds, imported_by=user.id)
    record_audit_log(
        db,
        action="capture_live_traffic",
        resource_type="flow_dataset",
        details={"records_imported": res["records_imported"], "anomalies_detected": res["anomalies_detected"]},
        user=user,
        request=request,
    )
    return res


@flows_router.get("/live-monitor/status")
def get_live_monitor_status(_user: User = Depends(get_current_user)) -> dict[str, Any]:
    return live_monitor_manager.status()


@flows_router.post("/live-monitor/start")
def start_live_monitor(
    payload: LiveMonitorStartRequest | None = None,
    _user: User = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    interval = payload.interval_sec if payload else 2.0
    return live_monitor_manager.start(interval_sec=interval)


@flows_router.post("/live-monitor/stop")
def stop_live_monitor(_user: User = Depends(require_roles("admin", "analyst"))) -> dict[str, Any]:
    return live_monitor_manager.stop()


@flows_router.post("/probe")
def run_destination_probe(
    payload: DestinationProbeRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    try:
        res = probe_destination(
            db=db,
            target=payload.target,
            ports=payload.ports,
            record_flow=payload.record_flow,
            imported_by=user.id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    record_audit_log(
        db,
        action="destination_probe",
        resource_type="probe",
        details={"target": payload.target, "resolved_ip": res["resolved_ip"], "open_ports": res["open_ports_count"]},
        user=user,
        request=request,
    )
    return res


@flows_router.get("/probe/history")
def list_probe_history(_user: User = Depends(get_current_user)) -> list[dict[str, Any]]:
    return get_probe_history()


@flows_router.post("/pingplotter/start")
def start_pingplotter(
    payload: PingPlotterStartRequest,
    _user: User = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    try:
        return pingplotter_manager.start(
            target=payload.target,
            interval_sec=payload.interval_sec,
            max_hops=payload.max_hops,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@flows_router.post("/pingplotter/stop")
def stop_pingplotter(_user: User = Depends(require_roles("admin", "analyst"))) -> dict[str, Any]:
    return pingplotter_manager.stop()


@flows_router.get("/pingplotter/status")
def get_pingplotter_status(_user: User = Depends(get_current_user)) -> dict[str, Any]:
    return pingplotter_manager.status()


@flows_router.get("/local-network/interfaces")
def list_local_interfaces(_user: User = Depends(get_current_user)) -> dict[str, Any]:
    return get_local_interfaces()


@flows_router.post("/local-network/discover")
def scan_local_network(
    request: Request,
    payload: LocalDiscoverRequest | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    try:
        res = discover_local_network(db, subnet=payload.subnet if payload else None, imported_by=user.id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    record_audit_log(
        db,
        action="local_network_discover",
        resource_type="network_scan",
        details={"subnet": res["subnet"], "devices_found": res["devices_found"]},
        user=user,
        request=request,
    )
    return res


@devices_router.get("")
def list_devices(
    demo: bool = Query(default=False),
    search: str | None = Query(default=None),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> list[dict[str, Any]]:
    zones = {z.id: z.name for z in db.query(NetworkZone).all()}
    q = db.query(Device).filter(Device.is_demo == demo)
    if search:
        like = f"%{search.strip()}%"
        q = q.filter(or_(Device.ip_address.ilike(like), Device.hostname.ilike(like), Device.subnet.ilike(like)))
    rows = q.order_by((Device.total_bytes_sent + Device.total_bytes_recv).desc()).all()
    return [
        {
            "id": d.id,
            "ip_address": d.ip_address,
            "hostname": d.hostname,
            "subnet": d.subnet,
            "zone": zones.get(d.zone_id, "Internal" if d.is_internal else "External"),
            "is_internal": d.is_internal,
            "total_bytes_sent": d.total_bytes_sent,
            "total_bytes_recv": d.total_bytes_recv,
            "flow_count": d.flow_count,
            "last_seen": d.last_seen.isoformat() if d.last_seen else None,
        }
        for d in rows
    ]


@analytics_router.get("/summary")
def analytics_summary(
    demo: bool = Query(default=False),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> dict[str, Any]:
    return get_traffic_analytics(db, is_demo=demo)


@analytics_router.get("/pairs")
def list_pairs(
    demo: bool = Query(default=False),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> dict[str, Any]:
    return get_communication_matrix(db, is_demo=demo)


@analytics_router.get("/topology")
def get_topology(
    mode: str = Query(default="full"),
    demo: bool = Query(default=False),
    min_bytes: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> dict[str, Any]:
    return build_topology(db, mode=mode, is_demo=demo, min_bytes=min_bytes)


@analytics_router.get("/topology/svg")
def get_topology_svg(
    mode: str = Query(default="full"),
    demo: bool = Query(default=False),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> Response:
    topo = build_topology(db, mode=mode, is_demo=demo)
    svg = export_topology_svg(topo)
    return Response(content=svg, media_type="image/svg+xml")


@anomalies_router.get("")
def list_anomalies(
    demo: bool = Query(default=False),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> list[dict[str, Any]]:
    rows = db.query(Anomaly).filter(Anomaly.is_demo == demo).order_by(Anomaly.detected_at.desc()).all()
    return [
        {
            "detection_id": a.detection_id,
            "src_ip": a.src_ip,
            "dst_ip": a.dst_ip,
            "protocol": a.protocol,
            "rule_name": a.rule_name,
            "severity": a.severity,
            "confidence": a.confidence,
            "expected_baseline": a.expected_baseline,
            "explanation": a.explanation,
            "recommended_investigation": a.recommended_investigation,
            "detected_at": a.detected_at.isoformat() if a.detected_at else None,
        }
        for a in rows
    ]


@anomalies_router.post("/run")
def trigger_anomaly_detection(
    demo: bool = Query(default=False),
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    return run_anomaly_detection(db, is_demo=demo)


@policies_router.get("")
def list_policies(db: Session = Depends(get_db), _user: User = Depends(get_current_user)) -> list[dict[str, Any]]:
    rows = db.query(NetworkPolicy).all()
    return [
        {
            "id": p.id,
            "name": p.name,
            "src_scope": p.src_scope,
            "dst_scope": p.dst_scope,
            "protocol": p.protocol,
            "dst_port": p.dst_port,
            "action": p.action,
            "severity": p.severity,
            "owner": p.owner,
            "description": p.description,
            "enabled": p.enabled,
        }
        for p in rows
    ]


@policies_router.post("")
def create_policy(
    payload: PolicyCreateRequest,
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    if db.query(NetworkPolicy).filter(NetworkPolicy.name == payload.name).first():
        raise HTTPException(status_code=409, detail="Policy with this name already exists")
    pol_data = payload.model_dump()
    pol_data["dst_port"] = "ANY" if payload.dst_port is None else str(payload.dst_port)
    pol = NetworkPolicy(**pol_data, enabled=True, created_at=datetime.now(timezone.utc))
    db.add(pol)
    db.commit()
    db.refresh(pol)
    return {"id": pol.id, "name": pol.name, "status": "created"}


@policies_router.post("/import-yaml")
async def import_policies_upload(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    content = (await file.read()).decode("utf-8", errors="replace")
    policies = import_policies_yaml(db, content)
    return {"imported": len(policies)}


@policies_router.post("/load-defaults")
def load_default_policies(
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    sample_policies = BASE_DIR / "examples" / "sample_policies.yaml"
    if not sample_policies.exists():
        raise HTTPException(status_code=404, detail="Default policies file not found")
    policies = import_policies_file(db, sample_policies)
    return {"imported": len(policies)}


@policies_router.post("/evaluate")
def trigger_policy_evaluation(
    demo: bool = Query(default=False),
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    return evaluate_policies(db, is_demo=demo)


@policies_router.get("/findings")
def list_policy_findings(
    demo: bool = Query(default=False),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> list[dict[str, Any]]:
    rows = db.query(PolicyFinding).filter(PolicyFinding.is_demo == demo).order_by(PolicyFinding.detected_at.desc()).all()
    return [
        {
            "id": f.id,
            "policy_id": f.policy_id,
            "src_ip": f.src_ip,
            "dst_ip": f.dst_ip,
            "protocol": f.protocol,
            "dst_port": f.dst_port,
            "status": f.status,
            "severity": f.severity,
            "summary": f.summary,
            "detected_at": f.detected_at.isoformat() if f.detected_at else None,
        }
        for f in rows
    ]


@policies_router.get("/firewall-proposals")
def list_firewall_proposals(
    vendor: str = Query(default="generic"),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> list[dict[str, Any]]:
    rows = db.query(FirewallProposal).order_by(FirewallProposal.id.desc()).all()
    return [
        {
            "id": r.id,
            "src_subnet": r.src_subnet,
            "dst_subnet": r.dst_subnet,
            "protocol": r.protocol,
            "dst_port": r.dst_port,
            "action": r.action,
            "vendor_format": vendor if vendor else r.vendor_format,
            "flow_count": r.flow_count,
            "bytes_total": r.bytes_total,
            "justification": r.justification,
            "approval_status": r.approval_status,
            "cli_snippet": render_rule_snippet(
                r.src_subnet, r.dst_subnet, r.protocol, r.dst_port, r.action, vendor or r.vendor_format, r.id
            ),
        }
        for r in rows
    ]


@policies_router.post("/firewall-proposals/generate")
def trigger_firewall_proposals(
    vendor: str = Query(default="generic"),
    demo: bool = Query(default=False),
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    return generate_firewall_proposals(db, vendor_format=vendor, is_demo=demo)


@policies_router.post("/firewall-proposals/{proposal_id}/status")
def update_proposal_status(
    proposal_id: int,
    payload: ProposalStatusRequest,
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    prop = db.query(FirewallProposal).filter(FirewallProposal.id == proposal_id).first()
    if prop is None:
        raise HTTPException(status_code=404, detail="Firewall proposal not found")
    prop.approval_status = payload.approval_status
    db.commit()
    return {"id": prop.id, "approval_status": prop.approval_status}


@reports_router.get("/templates")
def list_report_templates(_user: User = Depends(get_current_user)) -> dict[str, str]:
    return REPORT_TEMPLATES


@reports_router.get("")
def list_reports(db: Session = Depends(get_db), _user: User = Depends(get_current_user)) -> list[dict[str, Any]]:
    rows = db.query(Report).order_by(Report.created_at.desc()).all()
    return [
        {
            "id": r.id,
            "title": r.title,
            "report_type": r.report_type,
            "format": r.format,
            "generated_by": r.generated_by,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@reports_router.post("/generate")
def create_report(
    payload: ReportGenerateRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    res = generate_report(db, template=payload.template, fmt=payload.format, is_demo=payload.demo, generated_by=user.id)
    record_audit_log(
        db,
        action="generate_report",
        resource_type="report",
        resource_id=str(res["id"]),
        details={"template": payload.template, "format": payload.format},
        user=user,
        request=request,
    )
    return res


@reports_router.get("/{report_id}/download")
def download_report(
    report_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> FileResponse:
    rec = db.query(Report).filter(Report.id == report_id).first()
    if rec is None:
        raise HTTPException(status_code=404, detail="Report not found")
    file_path = Path(rec.file_path).resolve()
    if not file_path.exists() or EXPORTS_DIR.resolve() not in file_path.parents:
        raise HTTPException(status_code=404, detail="Exported report file not found")
    return FileResponse(str(file_path), filename=file_path.name)


@settings_router.get("/zones")
def list_zones(db: Session = Depends(get_db), _user: User = Depends(get_current_user)) -> list[dict[str, Any]]:
    return [
        {"id": z.id, "name": z.name, "cidr": z.cidr, "description": z.description, "color": z.color}
        for z in db.query(NetworkZone).all()
    ]


@settings_router.post("/zones")
def create_zone(
    payload: ZoneCreateRequest,
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    cidr = validate_cidr(payload.cidr)
    if db.query(NetworkZone).filter(NetworkZone.name == payload.name).first():
        raise HTTPException(status_code=409, detail="Zone name already exists")
    z = NetworkZone(name=payload.name, cidr=cidr, description=payload.description, color=payload.color)
    db.add(z)
    db.commit()
    db.refresh(z)
    return {"id": z.id, "name": z.name, "cidr": z.cidr}


@settings_router.delete("/zones/{zone_id}")
def delete_zone(
    zone_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles("admin")),
) -> dict[str, Any]:
    z = db.query(NetworkZone).filter(NetworkZone.id == zone_id).first()
    if z is None:
        raise HTTPException(status_code=404, detail="Zone not found")
    db.delete(z)
    db.commit()
    return {"status": "deleted", "id": zone_id}


@settings_router.get("/imports")
def list_imports(db: Session = Depends(get_db), _user: User = Depends(get_current_user)) -> list[dict[str, Any]]:
    rows = db.query(ImportJob).order_by(ImportJob.created_at.desc()).limit(50).all()
    return [
        {
            "id": i.id,
            "filename": i.filename,
            "format": i.format,
            "status": i.status,
            "records_imported": i.records_imported,
            "records_rejected": i.records_rejected,
            "is_demo": i.is_demo,
            "created_at": i.created_at.isoformat(),
        }
        for i in rows
    ]


@settings_router.get("/audit-logs")
def list_audit_logs(db: Session = Depends(get_db), _user: User = Depends(get_current_user)) -> list[dict[str, Any]]:
    rows = db.query(AuditLog).order_by(AuditLog.timestamp.desc()).limit(100).all()
    return [
        {
            "id": a.id,
            "username": a.username,
            "action": a.action,
            "resource_type": a.resource_type,
            "timestamp": a.timestamp.isoformat(),
        }
        for a in rows
    ]


@settings_router.get("/collector/status")
def get_collector_status(_user: User = Depends(get_current_user)) -> dict[str, Any]:
    return udp_collector_manager.status()


@settings_router.post("/collector/start")
def start_collector(
    payload: CollectorStartRequest,
    _user: User = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    try:
        return udp_collector_manager.start(protocol=payload.protocol, host=payload.host, port=payload.port)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@settings_router.post("/collector/stop")
def stop_collector(_user: User = Depends(require_roles("admin", "analyst"))) -> dict[str, Any]:
    return udp_collector_manager.stop()


@settings_router.post("/reset")
def reset_workspace_data(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin")),
) -> dict[str, Any]:
    """Delete all flow telemetry, derived analytics, anomalies, and findings."""
    for model in (Flow, CommunicationPair, Device, Anomaly, PolicyFinding, FirewallProposal, TrafficBaseline, ImportJob):
        db.query(model).delete(synchronize_session=False)
    db.commit()
    record_audit_log(db, action="reset_workspace", resource_type="database", user=user, request=request)
    return {"status": "reset_complete"}
