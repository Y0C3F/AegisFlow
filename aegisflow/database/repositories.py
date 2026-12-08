"""Database repositories computing real flow and intelligence metrics."""

from __future__ import annotations

from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session

from aegisflow.database.models import (
    Anomaly,
    CommunicationPair,
    Flow,
    ImportJob,
    PolicyFinding,
)


def get_dashboard_overview(db: Session, include_demo: bool = False) -> dict[str, Any]:
    """Compute dashboard KPIs strictly from persisted flow records."""
    flow_filter = Flow.is_demo == include_demo
    total_flows = db.query(func.count(Flow.id)).filter(flow_filter).scalar() or 0
    total_bytes = db.query(func.coalesce(func.sum(Flow.bytes_count), 0)).filter(flow_filter).scalar() or 0
    total_packets = db.query(func.coalesce(func.sum(Flow.packets_count), 0)).filter(flow_filter).scalar() or 0
    unique_src = db.query(func.count(func.distinct(Flow.src_ip))).filter(flow_filter).scalar() or 0
    unique_dst = db.query(func.count(func.distinct(Flow.dst_ip))).filter(flow_filter).scalar() or 0

    active_pairs = (
        db.query(func.count(CommunicationPair.id))
        .filter(CommunicationPair.is_demo == include_demo)
        .scalar()
        or 0
    )
    anomalies_count = (
        db.query(func.count(Anomaly.id))
        .filter(Anomaly.is_demo == include_demo)
        .scalar()
        or 0
    )
    violations_count = (
        db.query(func.count(PolicyFinding.id))
        .filter(PolicyFinding.is_demo == include_demo, PolicyFinding.status == "violation")
        .scalar()
        or 0
    )
    recent_imports = (
        db.query(ImportJob)
        .filter(ImportJob.is_demo == include_demo)
        .order_by(ImportJob.created_at.desc())
        .limit(5)
        .all()
    )

    proto_rows = (
        db.query(Flow.protocol, func.count(Flow.id))
        .filter(flow_filter)
        .group_by(Flow.protocol)
        .all()
    )

    return {
        "mode": "demo" if include_demo else "production",
        "total_flows": int(total_flows),
        "total_bytes": int(total_bytes),
        "total_packets": int(total_packets),
        "unique_src_ips": int(unique_src),
        "unique_dst_ips": int(unique_dst),
        "active_pairs": int(active_pairs),
        "detected_anomalies": int(anomalies_count),
        "policy_violations": int(violations_count),
        "protocol_distribution": {p: int(c) for p, c in proto_rows},
        "recent_imports": [
            {
                "id": imp.id,
                "filename": imp.filename,
                "format": imp.format,
                "status": imp.status,
                "records_imported": imp.records_imported,
                "created_at": imp.created_at.isoformat(),
            }
            for imp in recent_imports
        ],
    }
