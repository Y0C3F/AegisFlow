"""Communication pair, zone-to-zone matrix, and exposed service analysis."""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from typing import Any

from sqlalchemy.orm import Session

from aegisflow.database.models import CommunicationPair, Device, NetworkZone
from aegisflow.engine.traffic_analysis import WELL_KNOWN_PORT_HINTS


def _zone_label(ip_str: str, devices: dict[str, Device], zones: dict[int, str]) -> str:
    dev = devices.get(ip_str)
    if dev and dev.zone_id in zones:
        return zones[dev.zone_id]
    try:
        return "Internal-Unassigned" if ipaddress.ip_address(ip_str).is_private else "External"
    except ValueError:
        return "Unknown"


def get_communication_matrix(
    db: Session,
    is_demo: bool | None = None,
    limit: int = 250,
) -> dict[str, Any]:
    """Compute enriched communication pairs, zone-to-zone matrix, and exposed services."""
    query = db.query(CommunicationPair)
    if is_demo is not None:
        query = query.filter(CommunicationPair.is_demo == is_demo)
    pairs = query.order_by(CommunicationPair.bytes_total.desc()).all()

    devices = {d.ip_address: d for d in db.query(Device).all()}
    zones = {z.id: z.name for z in db.query(NetworkZone).all()}

    reverse_lookup = {(p.src_ip, p.dst_ip) for p in pairs}
    zone_names: set[str] = set()
    zone_matrix: dict[str, dict[str, dict[str, int]]] = defaultdict(
        lambda: defaultdict(lambda: {"bytes": 0, "flows": 0, "pairs": 0})
    )
    exposed_map: dict[tuple[str, int, str], dict[str, Any]] = {}

    enriched_pairs: list[dict[str, Any]] = []
    for p in pairs:
        src_zone = _zone_label(p.src_ip, devices, zones)
        dst_zone = _zone_label(p.dst_ip, devices, zones)
        zone_names.add(src_zone)
        zone_names.add(dst_zone)

        cell = zone_matrix[src_zone][dst_zone]
        cell["bytes"] += int(p.bytes_total or 0)
        cell["flows"] += int(p.flow_count or 0)
        cell["pairs"] += 1

        svc_key = (p.dst_ip, int(p.dst_port or 0), p.protocol)
        svc = exposed_map.get(svc_key)
        if svc is None:
            svc = {
                "dst_ip": p.dst_ip,
                "dst_zone": dst_zone,
                "dst_port": int(p.dst_port or 0),
                "protocol": p.protocol,
                "port_hint": WELL_KNOWN_PORT_HINTS.get(int(p.dst_port or 0), "Custom"),
                "clients": set(),
                "bytes_total": 0,
                "flow_count": 0,
            }
            exposed_map[svc_key] = svc
        svc["clients"].add(p.src_ip)
        svc["bytes_total"] += int(p.bytes_total or 0)
        svc["flow_count"] += int(p.flow_count or 0)

        if len(enriched_pairs) < limit:
            enriched_pairs.append(
                {
                    "id": p.id,
                    "src_ip": p.src_ip,
                    "dst_ip": p.dst_ip,
                    "src_zone": src_zone,
                    "dst_zone": dst_zone,
                    "protocol": p.protocol,
                    "dst_port": int(p.dst_port or 0),
                    "port_hint": WELL_KNOWN_PORT_HINTS.get(int(p.dst_port or 0), "Custom"),
                    "bytes_total": int(p.bytes_total or 0),
                    "packets_total": int(p.packets_total or 0),
                    "flow_count": int(p.flow_count or 0),
                    "bidirectional": (p.dst_ip, p.src_ip) in reverse_lookup,
                    "cross_zone": src_zone != dst_zone,
                }
            )

    sorted_zones = sorted(zone_names)
    matrix_rows = []
    for sz in sorted_zones:
        for dz in sorted_zones:
            cell = zone_matrix[sz][dz]
            if cell["flows"] > 0:
                matrix_rows.append(
                    {
                        "src_zone": sz,
                        "dst_zone": dz,
                        "bytes": cell["bytes"],
                        "flows": cell["flows"],
                        "pairs": cell["pairs"],
                    }
                )

    exposed_services = [
        {
            "dst_ip": v["dst_ip"],
            "dst_zone": v["dst_zone"],
            "dst_port": v["dst_port"],
            "protocol": v["protocol"],
            "port_hint": v["port_hint"],
            "unique_clients": len(v["clients"]),
            "bytes_total": v["bytes_total"],
            "flow_count": v["flow_count"],
        }
        for v in sorted(
            exposed_map.values(),
            key=lambda x: (len(x["clients"]), x["bytes_total"]),
            reverse=True,
        )[:50]
    ]

    return {
        "pairs": enriched_pairs,
        "zones": sorted_zones,
        "zone_matrix": matrix_rows,
        "exposed_services": exposed_services,
        "total_pairs": len(pairs),
    }
