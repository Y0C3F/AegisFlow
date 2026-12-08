"""Statistical & behavioral traffic anomaly detection engine."""

from __future__ import annotations

import ipaddress
import json
import math
import statistics
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from aegisflow.database.models import Anomaly, Flow, TrafficBaseline

SENSITIVE_EXPOSED_PORTS: dict[int, str] = {
    21: "FTP cleartext transfer",
    23: "Telnet cleartext remote shell",
    445: "SMB file sharing / lateral movement vector",
    3389: "RDP remote desktop",
    5900: "VNC remote desktop",
    6379: "Redis unauthenticated datastore port",
    9200: "Elasticsearch HTTP API port",
}


def _is_private(ip_str: str) -> bool:
    try:
        return ipaddress.ip_address(ip_str).is_private
    except ValueError:
        return False


def compute_baseline(db: Session, is_demo: bool | None = None, name: str = "default") -> TrafficBaseline:
    """Compute and persist a TrafficBaseline from observed Flow records."""
    q = db.query(Flow)
    if is_demo is not None:
        q = q.filter(Flow.is_demo == is_demo)
    flows = q.all()

    byte_vals = [float(f.bytes_count or 0) for f in flows]
    avg_bytes = statistics.mean(byte_vals) if byte_vals else 0.0
    std_bytes = statistics.pstdev(byte_vals) if len(byte_vals) > 1 else 0.0
    known_ports = sorted({int(f.dst_port or 0) for f in flows if f.dst_port})
    unique_pairs = {(f.src_ip, f.dst_ip) for f in flows}

    baseline = TrafficBaseline(
        name=name,
        avg_bytes_per_flow=round(avg_bytes, 2),
        stddev_bytes=round(std_bytes, 2),
        known_ports_json=json.dumps(known_ports[:200]),
        known_pairs_count=len(unique_pairs),
        created_at=datetime.now(timezone.utc),
    )
    db.add(baseline)
    db.commit()
    db.refresh(baseline)
    return baseline


def run_anomaly_detection(
    db: Session,
    is_demo: bool | None = None,
    clear_existing: bool = True,
) -> dict[str, Any]:
    """Analyze observed flows for behavioral deviations without claiming confirmed attacks."""
    q = db.query(Flow)
    if is_demo is not None:
        q = q.filter(Flow.is_demo == is_demo)
    flows = q.all()

    if clear_existing:
        del_q = db.query(Anomaly)
        if is_demo is not None:
            del_q = del_q.filter(Anomaly.is_demo == is_demo)
        del_q.delete(synchronize_session=False)
        db.commit()

    baseline = compute_baseline(db, is_demo=is_demo, name=f"baseline-{'demo' if is_demo else 'prod'}")
    if not flows:
        return {"baseline_id": baseline.id, "anomalies_detected": 0, "anomalies": []}

    detected: list[Anomaly] = []
    now = datetime.now(timezone.utc)

    # 1. Port scan & Host sweep detection
    src_to_ports: dict[str, set[int]] = defaultdict(set)
    src_port_to_dsts: dict[tuple[str, int], set[str]] = defaultdict(set)
    pair_flows: dict[tuple[str, str, int, str], list[Flow]] = defaultdict(list)

    for f in flows:
        if f.dst_port:
            src_to_ports[f.src_ip].add(int(f.dst_port))
            src_port_to_dsts[(f.src_ip, int(f.dst_port))].add(f.dst_ip)
        pair_flows[(f.src_ip, f.dst_ip, int(f.dst_port or 0), f.protocol)].append(f)

    for src_ip, ports in src_to_ports.items():
        if len(ports) >= 8:
            detected.append(
                Anomaly(
                    detection_id=f"ANOM-{uuid.uuid4().hex[:8].upper()}",
                    src_ip=src_ip,
                    dst_ip="MULTIPLE",
                    protocol="MULTI",
                    rule_name="PORT_FANOUT_SCAN_BEHAVIOR",
                    severity="high" if len(ports) >= 15 else "medium",
                    confidence=round(min(0.95, 0.55 + len(ports) * 0.02), 2),
                    observed_metrics_json=json.dumps({"distinct_dst_ports": len(ports), "sample_ports": sorted(ports)[:12]}),
                    expected_baseline="Typical host contacts <= 5 distinct service ports per interval",
                    explanation=f"Source {src_ip} initiated flows to {len(ports)} distinct destination ports, consistent with port enumeration or broad service discovery.",
                    recommended_investigation="Verify whether this host is an authorized vulnerability scanner, monitoring agent, or exhibiting unexpected reconnaissance.",
                    is_demo=bool(is_demo),
                    detected_at=now,
                )
            )

    for (src_ip, dport), dsts in src_port_to_dsts.items():
        if len(dsts) >= 6:
            detected.append(
                Anomaly(
                    detection_id=f"ANOM-{uuid.uuid4().hex[:8].upper()}",
                    src_ip=src_ip,
                    dst_ip="MULTIPLE",
                    protocol="TCP/UDP",
                    rule_name="HOST_SWEEP_BEHAVIOR",
                    severity="high" if len(dsts) >= 12 else "medium",
                    confidence=round(min(0.94, 0.55 + len(dsts) * 0.025), 2),
                    observed_metrics_json=json.dumps({"dst_port": dport, "distinct_targets": len(dsts)}),
                    expected_baseline="Typical client contacts <= 4 peers on a single service port",
                    explanation=f"Source {src_ip} contacted {len(dsts)} distinct destination IPs on port {dport}.",
                    recommended_investigation="Check host inventory and network ACLs to confirm whether horizontal sweep activity is expected.",
                    is_demo=bool(is_demo),
                    detected_at=now,
                )
            )

    # 2. Volume spike / large outbound transfer & Beaconing & Sensitive exposed ports
    volume_threshold = max(2_000_000.0, baseline.avg_bytes_per_flow + 3.0 * baseline.stddev_bytes)
    for (src_ip, dst_ip, dport, proto), flist in pair_flows.items():
        total_b = sum(int(f.bytes_count or 0) for f in flist)
        byte_series = [float(f.bytes_count or 0) for f in flist]
        is_ext_dst = not _is_private(dst_ip)

        if total_b >= volume_threshold and (_is_private(src_ip) and is_ext_dst):
            detected.append(
                Anomaly(
                    detection_id=f"ANOM-{uuid.uuid4().hex[:8].upper()}",
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    protocol=proto,
                    rule_name="OUTBOUND_VOLUME_SPIKE",
                    severity="high" if total_b >= 10_000_000 else "medium",
                    confidence=0.82,
                    observed_metrics_json=json.dumps({"total_bytes": total_b, "flow_count": len(flist), "dst_port": dport}),
                    expected_baseline=f"Baseline avg {baseline.avg_bytes_per_flow:.0f} B/flow (threshold {volume_threshold:.0f} B)",
                    explanation=f"Internal host {src_ip} transferred {total_b:,} bytes to external IP {dst_ip} on {proto}/{dport}, exceeding statistical baseline.",
                    recommended_investigation="Inspect endpoint process activity and verify whether large external transfer corresponds to approved backup or cloud sync.",
                    is_demo=bool(is_demo),
                    detected_at=now,
                )
            )

        if len(flist) >= 5 and statistics.mean(byte_series) > 0:
            mean_b = statistics.mean(byte_series)
            cv = statistics.pstdev(byte_series) / mean_b if mean_b > 0 else 1.0
            if cv <= 0.12 and not math.isclose(mean_b, 0.0):
                detected.append(
                    Anomaly(
                        detection_id=f"ANOM-{uuid.uuid4().hex[:8].upper()}",
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        protocol=proto,
                        rule_name="PERIODIC_UNIFORM_BEACONING",
                        severity="medium",
                        confidence=round(0.88 - cv, 2),
                        observed_metrics_json=json.dumps({"flow_count": len(flist), "mean_bytes": round(mean_b, 1), "cv": round(cv, 4), "dst_port": dport}),
                        expected_baseline="Interactive traffic typically shows variable payload sizes (CV > 0.20)",
                        explanation=f"Repeated uniform-size flows ({len(flist)} flows, avg {mean_b:.0f} B, CV {cv:.3f}) between {src_ip} and {dst_ip}:{dport}.",
                        recommended_investigation="Determine whether this traffic reflects telemetry heartbeat, NTP/monitoring polling, or unauthorized C2 beaconing.",
                        is_demo=bool(is_demo),
                        detected_at=now,
                    )
                )

        if dport in SENSITIVE_EXPOSED_PORTS and is_ext_dst:
            detected.append(
                Anomaly(
                    detection_id=f"ANOM-{uuid.uuid4().hex[:8].upper()}",
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    protocol=proto,
                    rule_name="SENSITIVE_EXTERNAL_SERVICE_EXPOSURE",
                    severity="high",
                    confidence=0.9,
                    observed_metrics_json=json.dumps({"dst_port": dport, "service_hint": SENSITIVE_EXPOSED_PORTS[dport], "total_bytes": total_b}),
                    expected_baseline="Administrative or cleartext protocols should be restricted to internal/VPN management segments",
                    explanation=f"Observed {proto} traffic from {src_ip} to external {dst_ip} on sensitive port {dport} ({SENSITIVE_EXPOSED_PORTS[dport]}).",
                    recommended_investigation="Review perimeter firewall rules and verify encrypted tunneling or restrict external exposure.",
                    is_demo=bool(is_demo),
                    detected_at=now,
                )
            )

    for item in detected:
        db.add(item)
    db.commit()

    return {
        "baseline_id": baseline.id,
        "baseline_avg_bytes": baseline.avg_bytes_per_flow,
        "anomalies_detected": len(detected),
        "anomalies": [
            {
                "detection_id": a.detection_id,
                "src_ip": a.src_ip,
                "dst_ip": a.dst_ip,
                "protocol": a.protocol,
                "rule_name": a.rule_name,
                "severity": a.severity,
                "confidence": a.confidence,
                "explanation": a.explanation,
                "recommended_investigation": a.recommended_investigation,
            }
            for a in detected
        ],
    }
