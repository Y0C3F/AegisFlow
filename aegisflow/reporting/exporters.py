"""Multi-format report exporter (PDF via ReportLab, Excel via OpenPyXL, CSV, JSON)."""

from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy.orm import Session

from aegisflow.config import EXPORTS_DIR
from aegisflow.database.models import Anomaly, FirewallProposal, PolicyFinding, Report
from aegisflow.engine.traffic_analysis import get_traffic_analytics
from aegisflow.intelligence.communication_analysis import get_communication_matrix
from aegisflow.intelligence.firewall_assistant import render_rule_snippet

REPORT_TEMPLATES: dict[str, str] = {
    "executive_summary": "Executive Traffic & Risk Summary",
    "top_talkers": "Top Talkers & Bandwidth Consumers",
    "protocol_audit": "Protocol & Port Distribution Audit",
    "communication_matrix": "Zone & Host Communication Matrix",
    "anomaly_investigation": "Behavioral Anomaly Investigation Report",
    "policy_compliance": "Network Policy Compliance & Violations",
    "firewall_candidates": "Candidate Firewall Rule Proposals",
    "zone_exposure": "Exposed Services & Cross-Zone Traffic",
    "full_intelligence": "Full Network Traffic Intelligence Dossier",
}


def _collect_report_payload(db: Session, template: str, is_demo: bool | None = None) -> dict[str, Any]:
    analytics = get_traffic_analytics(db, is_demo=is_demo)
    matrix = get_communication_matrix(db, is_demo=is_demo)

    anom_q = db.query(Anomaly)
    find_q = db.query(PolicyFinding)
    if is_demo is not None:
        anom_q = anom_q.filter(Anomaly.is_demo == is_demo)
        find_q = find_q.filter(PolicyFinding.is_demo == is_demo)

    anomalies = [
        {
            "detection_id": a.detection_id,
            "src_ip": a.src_ip,
            "dst_ip": a.dst_ip or "-",
            "protocol": a.protocol,
            "rule_name": a.rule_name,
            "severity": a.severity,
            "confidence": a.confidence,
            "explanation": a.explanation,
        }
        for a in anom_q.order_by(Anomaly.detected_at.desc()).all()
    ]
    findings = [
        {
            "policy_id": f.policy_id,
            "src_ip": f.src_ip,
            "dst_ip": f.dst_ip,
            "protocol": f.protocol,
            "dst_port": f.dst_port,
            "status": f.status,
            "severity": f.severity,
            "summary": f.summary,
        }
        for f in find_q.order_by(PolicyFinding.detected_at.desc()).all()
    ]
    proposals = [
        {
            "id": p.id,
            "src_subnet": p.src_subnet,
            "dst_subnet": p.dst_subnet,
            "protocol": p.protocol,
            "dst_port": p.dst_port,
            "action": p.action,
            "vendor_format": p.vendor_format,
            "approval_status": p.approval_status,
            "cli_snippet": render_rule_snippet(
                p.src_subnet, p.dst_subnet, p.protocol, p.dst_port, p.action, p.vendor_format, p.id
            ),
        }
        for p in db.query(FirewallProposal).all()
    ]

    return {
        "template": template,
        "title": REPORT_TEMPLATES.get(template, template),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": analytics["summary"],
        "protocols": analytics["protocols"],
        "top_ports": analytics["top_ports"],
        "top_talkers": analytics["top_talkers"],
        "zone_matrix": matrix["zone_matrix"],
        "exposed_services": matrix["exposed_services"],
        "anomalies": anomalies,
        "policy_findings": findings,
        "firewall_proposals": proposals,
    }


def _primary_rows(payload: dict[str, Any], template: str) -> tuple[list[str], list[list[Any]]]:
    if template == "top_talkers":
        cols = ["IP Address", "Zone", "Internal", "Bytes Sent", "Bytes Recv", "Total Bytes", "Flows"]
        rows = [
            [r["ip_address"], r["zone"], r["is_internal"], r["bytes_sent"], r["bytes_recv"], r["total_bytes"], r["flows"]]
            for r in payload["top_talkers"]
        ]
        return cols, rows
    if template == "protocol_audit":
        cols = ["Protocol", "Bytes", "Packets", "Flows", "Share (%)"]
        rows = [[r["protocol"], r["bytes"], r["packets"], r["flows"], r["share_pct"]] for r in payload["protocols"]]
        return cols, rows
    if template == "communication_matrix":
        cols = ["Source Zone", "Destination Zone", "Bytes", "Flows", "Pairs"]
        rows = [[r["src_zone"], r["dst_zone"], r["bytes"], r["flows"], r["pairs"]] for r in payload["zone_matrix"]]
        return cols, rows
    if template == "anomaly_investigation":
        cols = ["ID", "Source IP", "Dest IP", "Rule", "Severity", "Confidence", "Explanation"]
        rows = [
            [r["detection_id"], r["src_ip"], r["dst_ip"], r["rule_name"], r["severity"], r["confidence"], r["explanation"]]
            for r in payload["anomalies"]
        ]
        return cols, rows
    if template == "policy_compliance":
        cols = ["Policy ID", "Source IP", "Dest IP", "Proto", "Port", "Status", "Severity", "Summary"]
        rows = [
            [r["policy_id"], r["src_ip"], r["dst_ip"], r["protocol"], r["dst_port"], r["status"], r["severity"], r["summary"]]
            for r in payload["policy_findings"]
        ]
        return cols, rows
    if template == "firewall_candidates":
        cols = ["ID", "Src Subnet", "Dst Subnet", "Proto", "Port", "Action", "Vendor", "Status"]
        rows = [
            [r["id"], r["src_subnet"], r["dst_subnet"], r["protocol"], r["dst_port"], r["action"], r["vendor_format"], r["approval_status"]]
            for r in payload["firewall_proposals"]
        ]
        return cols, rows
    if template == "zone_exposure":
        cols = ["Dest IP", "Zone", "Port", "Protocol", "Hint", "Unique Clients", "Bytes"]
        rows = [
            [r["dst_ip"], r["dst_zone"], r["dst_port"], r["protocol"], r["port_hint"], r["unique_clients"], r["bytes_total"]]
            for r in payload["exposed_services"]
        ]
        return cols, rows

    cols = ["Metric", "Value"]
    s = payload["summary"]
    rows = [
        ["Total Flows", s["total_flows"]],
        ["Total Bytes", s["total_bytes"]],
        ["Total Packets", s["total_packets"]],
        ["Unique Sources", s["unique_sources"]],
        ["Unique Destinations", s["unique_destinations"]],
        ["Anomalies Detected", len(payload["anomalies"])],
        ["Policy Findings", len(payload["policy_findings"])],
        ["Firewall Proposals", len(payload["firewall_proposals"])],
        ["Sampling Disclosure", s["sampling_disclosure"]],
    ]
    return cols, rows


def _write_pdf(file_path: Path, payload: dict[str, Any], template: str) -> None:
    doc = SimpleDocTemplate(str(file_path), pagesize=letter, title=payload["title"])
    styles = getSampleStyleSheet()
    story = [
        Paragraph(f"<b>AegisFlow Intelligence Report: {payload['title']}</b>", styles["Title"]),
        Paragraph(f"Generated: {payload['generated_at']}", styles["Normal"]),
        Paragraph(payload["summary"]["sampling_disclosure"], styles["Italic"]),
        Spacer(1, 12),
    ]
    cols, rows = _primary_rows(payload, template)
    table_data = [cols] + [[str(c)[:60] for c in r] for r in rows[:40]]
    tbl = Table(table_data, repeatRows=1)
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#38bdf8")),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.whitesmoke, colors.lightgrey]),
            ]
        )
    )
    story.append(tbl)
    doc.build(story)


def _write_xlsx(file_path: Path, payload: dict[str, Any], template: str) -> None:
    wb = Workbook()
    ws = wb.active
    ws.title = template[:28]
    cols, rows = _primary_rows(payload, template)
    ws.append(cols)
    header_fill = PatternFill(start_color="0F172A", end_color="0F172A", fill_type="solid")
    header_font = Font(color="38BDF8", bold=True)
    for cell in ws[1]:
        cell.fill = header_fill
        cell.font = header_font
    for row in rows:
        ws.append(row)

    if template == "full_intelligence":
        for sheet_name, tpl_key in (
            ("Top Talkers", "top_talkers"),
            ("Protocols", "protocol_audit"),
            ("Anomalies", "anomaly_investigation"),
            ("Policy Findings", "policy_compliance"),
        ):
            sub = wb.create_sheet(sheet_name)
            sc, sr = _primary_rows(payload, tpl_key)
            sub.append(sc)
            for row in sr:
                sub.append(row)

    wb.save(str(file_path))


def _write_csv(file_path: Path, payload: dict[str, Any], template: str) -> None:
    cols, rows = _primary_rows(payload, template)
    with file_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(cols)
        writer.writerows(rows)


def generate_report(
    db: Session,
    template: str = "executive_summary",
    fmt: str = "pdf",
    is_demo: bool | None = None,
    generated_by: int | None = None,
) -> dict[str, Any]:
    """Generate a report file on disk and record it in the Report table."""
    tpl = template if template in REPORT_TEMPLATES else "executive_summary"
    fmt_norm = fmt.lower().lstrip(".")
    if fmt_norm not in {"pdf", "xlsx", "csv", "json"}:
        raise ValueError(f"Unsupported report format: {fmt}")

    EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"aegisflow_{tpl}_{stamp}.{fmt_norm}"
    file_path = EXPORTS_DIR / filename

    payload = _collect_report_payload(db, tpl, is_demo=is_demo)
    if fmt_norm == "json":
        file_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    elif fmt_norm == "csv":
        _write_csv(file_path, payload, tpl)
    elif fmt_norm == "xlsx":
        _write_xlsx(file_path, payload, tpl)
    else:
        _write_pdf(file_path, payload, tpl)

    rec = Report(
        title=REPORT_TEMPLATES[tpl],
        report_type=tpl,
        format=fmt_norm,
        file_path=str(file_path),
        generated_by=generated_by if isinstance(generated_by, int) else None,
        created_at=datetime.now(timezone.utc),
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)

    return {
        "id": rec.id,
        "title": rec.title,
        "report_type": rec.report_type,
        "format": rec.format,
        "filename": filename,
        "file_path": rec.file_path,
        "created_at": rec.created_at.isoformat(),
    }
