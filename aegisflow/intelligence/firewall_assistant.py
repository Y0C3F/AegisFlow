"""Candidate firewall rule recommendation engine (human-review-only, never auto-pushed)."""

from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from aegisflow.database.models import CommunicationPair, FirewallProposal, PolicyFinding

VALID_VENDORS = {"generic", "paloalto", "fortinet", "cisco"}


def _subnet_of(ip_str: str) -> str:
    try:
        addr = ipaddress.ip_address(ip_str)
        prefix = 24 if addr.version == 4 else 64
        return str(ipaddress.ip_network(f"{ip_str}/{prefix}", strict=False))
    except ValueError:
        return ip_str


def render_rule_snippet(
    src_subnet: str,
    dst_subnet: str,
    protocol: str,
    dst_port: int,
    action: str,
    vendor_format: str = "generic",
    rule_id: int = 1,
) -> str:
    """Format a candidate firewall rule in Generic, Palo Alto, Fortinet, or Cisco syntax."""
    vendor = vendor_format.lower()
    act = action.lower()
    proto = protocol.upper()
    port_str = str(dst_port) if dst_port > 0 else "any"

    if vendor == "paloalto":
        pa_act = "deny" if act in {"deny", "block"} else "allow"
        return (
            f'set rulebase security rules aegis-cand-{rule_id} '
            f'source [ {src_subnet} ] destination [ {dst_subnet} ] '
            f'application any service {proto.lower()}-{port_str} action {pa_act}'
        )
    if vendor == "fortinet":
        fg_act = "deny" if act in {"deny", "block"} else "accept"
        return (
            f"config firewall policy\n"
            f"  edit {rule_id}\n"
            f'    set name "aegis-cand-{rule_id}"\n'
            f'    set srcaddr "{src_subnet}"\n'
            f'    set dstaddr "{dst_subnet}"\n'
            f'    set service "{proto}_{port_str}"\n'
            f"    set action {fg_act}\n"
            f"  next\n"
            f"end"
        )
    if vendor == "cisco":
        c_act = "deny" if act in {"deny", "block"} else "permit"
        port_clause = f" eq {dst_port}" if dst_port > 0 and proto in {"TCP", "UDP"} else ""
        return f"access-list AEGIS_CANDIDATE extended {c_act} {proto.lower()} {src_subnet} {dst_subnet}{port_clause}"
    return f"[{act.upper()}] {proto} {src_subnet} -> {dst_subnet} port={port_str} (review required)"


def generate_firewall_proposals(
    db: Session,
    vendor_format: str = "generic",
    is_demo: bool | None = None,
    clear_pending: bool = True,
) -> dict[str, Any]:
    """Generate candidate firewall rules from policy violations and top observed flows."""
    vendor = vendor_format.lower() if vendor_format.lower() in VALID_VENDORS else "generic"
    if clear_pending:
        db.query(FirewallProposal).filter(FirewallProposal.approval_status == "pending_review").delete(
            synchronize_session=False
        )
        db.commit()

    now = datetime.now(timezone.utc)
    proposals: list[FirewallProposal] = []
    seen_keys: set[tuple[str, str, str, int, str]] = set()

    # 1. Deny proposals from policy violations
    fq = db.query(PolicyFinding)
    if is_demo is not None:
        fq = fq.filter(PolicyFinding.is_demo == is_demo)
    for finding in fq.all():
        src_sub = _subnet_of(finding.src_ip)
        dst_sub = _subnet_of(finding.dst_ip)
        key = (src_sub, dst_sub, finding.protocol, int(finding.dst_port or 0), "deny")
        if key in seen_keys:
            continue
        seen_keys.add(key)
        proposals.append(
            FirewallProposal(
                src_subnet=src_sub,
                dst_subnet=dst_sub,
                protocol=finding.protocol,
                dst_port=int(finding.dst_port or 0),
                action="deny",
                vendor_format=vendor,
                flow_count=1,
                bytes_total=0,
                justification=f"Derived from policy finding: {finding.summary}",
                approval_status="pending_review",
                created_at=now,
            )
        )

    # 2. Allowlist proposals for top recurring internal/legitimate pairs
    pq = db.query(CommunicationPair)
    if is_demo is not None:
        pq = pq.filter(CommunicationPair.is_demo == is_demo)
    for pair in pq.order_by(CommunicationPair.bytes_total.desc()).limit(20).all():
        src_sub = _subnet_of(pair.src_ip)
        dst_sub = _subnet_of(pair.dst_ip)
        key = (src_sub, dst_sub, pair.protocol, int(pair.dst_port or 0), "allow")
        if (src_sub, dst_sub, pair.protocol, int(pair.dst_port or 0), "deny") in seen_keys or key in seen_keys:
            continue
        seen_keys.add(key)
        proposals.append(
            FirewallProposal(
                src_subnet=src_sub,
                dst_subnet=dst_sub,
                protocol=pair.protocol,
                dst_port=int(pair.dst_port or 0),
                action="allow",
                vendor_format=vendor,
                flow_count=int(pair.flow_count or 0),
                bytes_total=int(pair.bytes_total or 0),
                justification=(
                    f"Observed recurring communication ({pair.flow_count} flows, {pair.bytes_total:,} bytes). "
                    "Candidate allowlist rule subject to owner verification."
                ),
                approval_status="pending_review",
                created_at=now,
            )
        )

    for prop in proposals:
        db.add(prop)
    db.commit()

    rendered = [
        {
            "id": p.id,
            "src_subnet": p.src_subnet,
            "dst_subnet": p.dst_subnet,
            "protocol": p.protocol,
            "dst_port": p.dst_port,
            "action": p.action,
            "vendor_format": p.vendor_format,
            "flow_count": p.flow_count,
            "bytes_total": p.bytes_total,
            "justification": p.justification,
            "approval_status": p.approval_status,
            "cli_snippet": render_rule_snippet(
                p.src_subnet, p.dst_subnet, p.protocol, p.dst_port, p.action, p.vendor_format, p.id or idx + 1
            ),
        }
        for idx, p in enumerate(proposals)
    ]

    return {
        "vendor_format": vendor,
        "proposals_generated": len(rendered),
        "note": "All proposals are candidate recommendations requiring human approval and are never auto-applied.",
        "proposals": rendered,
    }
