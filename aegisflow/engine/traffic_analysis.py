"""Shared traffic analytics engine for CLI, Web API, and reporting."""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from typing import Any

from sqlalchemy.orm import Session

from aegisflow.database.models import Device, Flow, NetworkZone

WELL_KNOWN_PORT_HINTS: dict[int, str] = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    143: "IMAP",
    161: "SNMP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    514: "Syslog",
    587: "SMTP-Sub",
    636: "LDAPS",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    9200: "Elasticsearch",
}


def _is_private(ip_str: str) -> bool:
    try:
        return ipaddress.ip_address(ip_str).is_private
    except ValueError:
        return False


def get_traffic_analytics(
    db: Session,
    is_demo: bool | None = None,
    top_n: int = 15,
) -> dict[str, Any]:
    """Compute traffic volume, protocol distribution, port hints, timeline, and top talkers."""
    query = db.query(Flow)
    if is_demo is not None:
        query = query.filter(Flow.is_demo == is_demo)
    flows = query.all()

    zones = {z.id: z.name for z in db.query(NetworkZone).all()}
    devices = {d.ip_address: d for d in db.query(Device).all()}

    total_bytes = 0
    total_packets = 0
    sampled_flows = 0
    max_sampling_rate = 1
    src_ips: set[str] = set()
    dst_ips: set[str] = set()

    proto_stats: dict[str, dict[str, int]] = defaultdict(lambda: {"bytes": 0, "packets": 0, "flows": 0})
    port_stats: dict[tuple[int, str], dict[str, int]] = defaultdict(lambda: {"bytes": 0, "packets": 0, "flows": 0})
    talker_stats: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"bytes_sent": 0, "bytes_recv": 0, "packets": 0, "flows": 0, "is_internal": False, "zone": "Unassigned"}
    )
    timeline_stats: dict[str, dict[str, int]] = defaultdict(lambda: {"bytes": 0, "packets": 0, "flows": 0})
    direction_stats: dict[str, dict[str, int]] = defaultdict(lambda: {"bytes": 0, "flows": 0})
    zone_stats: dict[str, dict[str, int]] = defaultdict(lambda: {"bytes": 0, "flows": 0})

    for f in flows:
        b = int(f.bytes_count or 0)
        p = int(f.packets_count or 0)
        total_bytes += b
        total_packets += p
        if f.is_sampled or (f.sampling_rate or 1) > 1:
            sampled_flows += 1
            max_sampling_rate = max(max_sampling_rate, int(f.sampling_rate or 1))

        src_ips.add(f.src_ip)
        dst_ips.add(f.dst_ip)

        proto = (f.protocol or "UNKNOWN").upper()
        proto_stats[proto]["bytes"] += b
        proto_stats[proto]["packets"] += p
        proto_stats[proto]["flows"] += 1

        port_key = (int(f.dst_port or 0), proto)
        port_stats[port_key]["bytes"] += b
        port_stats[port_key]["packets"] += p
        port_stats[port_key]["flows"] += 1

        for ip_addr, is_src in ((f.src_ip, True), (f.dst_ip, False)):
            ts = talker_stats[ip_addr]
            if is_src:
                ts["bytes_sent"] += b
            else:
                ts["bytes_recv"] += b
            ts["packets"] += p
            ts["flows"] += 1
            dev = devices.get(ip_addr)
            ts["is_internal"] = dev.is_internal if dev else _is_private(ip_addr)
            if dev and dev.zone_id in zones:
                ts["zone"] = zones[dev.zone_id]

        src_dev = devices.get(f.src_ip)
        src_zone = zones.get(src_dev.zone_id, "External" if not _is_private(f.src_ip) else "Unassigned") if src_dev else (
            "External" if not _is_private(f.src_ip) else "Unassigned"
        )
        zone_stats[src_zone]["bytes"] += b
        zone_stats[src_zone]["flows"] += 1

        src_priv = _is_private(f.src_ip)
        dst_priv = _is_private(f.dst_ip)
        if src_priv and dst_priv:
            direction = "Internal -> Internal"
        elif src_priv and not dst_priv:
            direction = "Internal -> External"
        elif not src_priv and dst_priv:
            direction = "External -> Internal"
        else:
            direction = "External -> External"
        direction_stats[direction]["bytes"] += b
        direction_stats[direction]["flows"] += 1

        bucket = f.start_time.strftime("%Y-%m-%d %H:%M") if f.start_time else "unknown"
        timeline_stats[bucket]["bytes"] += b
        timeline_stats[bucket]["packets"] += p
        timeline_stats[bucket]["flows"] += 1

    protocols = [
        {
            "protocol": proto,
            "bytes": vals["bytes"],
            "packets": vals["packets"],
            "flows": vals["flows"],
            "share_pct": round((vals["bytes"] / total_bytes) * 100, 2) if total_bytes else 0.0,
        }
        for proto, vals in sorted(proto_stats.items(), key=lambda x: x[1]["bytes"], reverse=True)
    ]

    top_ports = [
        {
            "dst_port": port,
            "protocol": proto,
            "port_hint": WELL_KNOWN_PORT_HINTS.get(port, "Custom/Ephemeral"),
            "bytes": vals["bytes"],
            "packets": vals["packets"],
            "flows": vals["flows"],
        }
        for (port, proto), vals in sorted(port_stats.items(), key=lambda x: x[1]["bytes"], reverse=True)[:top_n]
    ]

    top_talkers = [
        {
            "ip_address": ip,
            "bytes_sent": vals["bytes_sent"],
            "bytes_recv": vals["bytes_recv"],
            "total_bytes": vals["bytes_sent"] + vals["bytes_recv"],
            "packets": vals["packets"],
            "flows": vals["flows"],
            "is_internal": vals["is_internal"],
            "zone": vals["zone"],
        }
        for ip, vals in sorted(
            talker_stats.items(),
            key=lambda x: x[1]["bytes_sent"] + x[1]["bytes_recv"],
            reverse=True,
        )[:top_n]
    ]

    timeline = [
        {"timestamp": ts, **vals}
        for ts, vals in sorted(timeline_stats.items(), key=lambda x: x[0])
    ]

    directions = [
        {"direction": d, **vals}
        for d, vals in sorted(direction_stats.items(), key=lambda x: x[1]["bytes"], reverse=True)
    ]

    zone_breakdown = [
        {"zone": z, **vals}
        for z, vals in sorted(zone_stats.items(), key=lambda x: x[1]["bytes"], reverse=True)
    ]

    sampling_note = (
        f"Includes {sampled_flows} sampled flows (max rate 1:{max_sampling_rate}); reported volumes reflect observed records."
        if sampled_flows > 0
        else "All observed flows are unsampled (1:1)."
    )

    return {
        "summary": {
            "total_flows": len(flows),
            "total_bytes": total_bytes,
            "total_packets": total_packets,
            "unique_sources": len(src_ips),
            "unique_destinations": len(dst_ips),
            "sampled_flows": sampled_flows,
            "sampling_disclosure": sampling_note,
        },
        "timeline": timeline,
        "protocols": protocols,
        "top_ports": top_ports,
        "top_talkers": top_talkers,
        "directions": directions,
        "zone_breakdown": zone_breakdown,
    }
