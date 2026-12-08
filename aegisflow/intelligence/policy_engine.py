"""YAML-configurable network communication policy engine."""

from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml
from sqlalchemy.orm import Session

from aegisflow.database.models import CommunicationPair, NetworkPolicy, NetworkZone, PolicyFinding


def _ip_matches_scope(ip_str: str, scope: str, zones_by_name: dict[str, NetworkZone]) -> bool:
    scope_clean = (scope or "any").strip()
    low = scope_clean.lower()
    if low in {"any", "*", "all"}:
        return True
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    if low == "internal":
        return addr.is_private
    if low == "external":
        return not addr.is_private

    if scope_clean in zones_by_name:
        try:
            net = ipaddress.ip_network(zones_by_name[scope_clean].cidr, strict=False)
            return addr.version == net.version and addr in net
        except ValueError:
            return False

    try:
        if "/" in scope_clean:
            net = ipaddress.ip_network(scope_clean, strict=False)
            return addr.version == net.version and addr in net
        return str(ipaddress.ip_address(scope_clean)) == str(addr)
    except ValueError:
        return False


def import_policies_yaml(db: Session, yaml_content: str) -> list[NetworkPolicy]:
    """Load network policies from YAML string and upsert into NetworkPolicy table."""
    data = yaml.safe_load(yaml_content) or {}
    raw_policies = data.get("policies", data) if isinstance(data, dict) else data
    if not isinstance(raw_policies, list):
        raise ValueError("Policy YAML must contain a 'policies' list")

    created: list[NetworkPolicy] = []
    for item in raw_policies:
        if not isinstance(item, dict) or not item.get("name"):
            continue
        existing = db.query(NetworkPolicy).filter(NetworkPolicy.name == item["name"]).first()
        if existing is None:
            existing = NetworkPolicy(name=item["name"])
            db.add(existing)
        existing.src_scope = str(item.get("src_scope", "any"))
        existing.dst_scope = str(item.get("dst_scope", "any"))
        existing.protocol = str(item.get("protocol", "ANY")).upper()
        raw_port = item.get("dst_port")
        if raw_port is None or str(raw_port).strip().upper() in {"", "ANY", "*"}:
            existing.dst_port = "ANY"
        else:
            existing.dst_port = str(int(raw_port))
        existing.action = str(item.get("action", "deny")).lower()
        existing.severity = str(item.get("severity", "medium")).lower()
        existing.owner = str(item.get("owner", "secops"))
        existing.description = str(item.get("description", ""))
        existing.enabled = bool(item.get("enabled", True))
        created.append(existing)

    db.commit()
    return created


def import_policies_file(db: Session, file_path: str | Path) -> list[NetworkPolicy]:
    """Load network policies from a YAML file on disk."""
    return import_policies_yaml(db, Path(file_path).read_text(encoding="utf-8"))


def evaluate_policies(
    db: Session,
    is_demo: bool | None = None,
    clear_existing: bool = True,
) -> dict[str, Any]:
    """Evaluate enabled network policies against observed communication pairs."""
    if clear_existing:
        del_q = db.query(PolicyFinding)
        if is_demo is not None:
            del_q = del_q.filter(PolicyFinding.is_demo == is_demo)
        del_q.delete(synchronize_session=False)
        db.commit()

    policies = db.query(NetworkPolicy).filter(NetworkPolicy.enabled.is_(True)).all()
    pair_q = db.query(CommunicationPair)
    if is_demo is not None:
        pair_q = pair_q.filter(CommunicationPair.is_demo == is_demo)
    pairs = pair_q.all()
    zones_by_name = {z.name: z for z in db.query(NetworkZone).all()}

    findings: list[PolicyFinding] = []
    now = datetime.now(timezone.utc)

    for pol in policies:
        pol_proto = (pol.protocol or "ANY").upper()
        for pair in pairs:
            if pol_proto not in {"ANY", "*"} and pair.protocol.upper() != pol_proto:
                continue
            if (
                pol.dst_port is not None
                and str(pol.dst_port).strip().upper() not in {"", "ANY", "*"}
                and int(pair.dst_port or 0) != int(pol.dst_port)
            ):
                continue
            if not _ip_matches_scope(pair.src_ip, pol.src_scope, zones_by_name):
                continue
            if not _ip_matches_scope(pair.dst_ip, pol.dst_scope, zones_by_name):
                continue

            if pol.action in {"deny", "alert"}:
                status = "violation" if pol.action == "deny" else "alert"
                finding = PolicyFinding(
                    policy_id=pol.id,
                    src_ip=pair.src_ip,
                    dst_ip=pair.dst_ip,
                    protocol=pair.protocol,
                    dst_port=int(pair.dst_port or 0),
                    status=status,
                    severity=pol.severity,
                    summary=(
                        f"Policy '{pol.name}' ({pol.action.upper()}) matched observed traffic "
                        f"{pair.src_ip} -> {pair.dst_ip}:{pair.dst_port}/{pair.protocol} "
                        f"({pair.flow_count} flows, {pair.bytes_total:,} bytes)."
                    ),
                    is_demo=bool(is_demo),
                    detected_at=now,
                )
                db.add(finding)
                findings.append(finding)

    db.commit()
    return {
        "policies_evaluated": len(policies),
        "pairs_checked": len(pairs),
        "findings_count": len(findings),
        "findings": [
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
            for f in findings
        ],
    }
