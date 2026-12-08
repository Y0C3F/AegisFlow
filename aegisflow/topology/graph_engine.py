"""Logical network topology builder (NetworkX DiGraph + 2D/3D layout + SVG export)."""

from __future__ import annotations

import html
import ipaddress
from collections import defaultdict
from typing import Any

import networkx as nx
from sqlalchemy.orm import Session

from aegisflow.database.models import Anomaly, CommunicationPair, Device, NetworkZone, PolicyFinding

VALID_MODES = {"full", "zone", "subnet", "external", "high_risk", "talkers"}


def _is_private(ip_str: str) -> bool:
    try:
        return ipaddress.ip_address(ip_str).is_private
    except ValueError:
        return False


def _node_group_id(ip_str: str, mode: str, devices: dict[str, Device], zones: dict[int, NetworkZone]) -> tuple[str, str, str]:
    dev = devices.get(ip_str)
    zone = zones.get(dev.zone_id) if (dev and dev.zone_id in zones) else None
    zone_name = zone.name if zone else ("Internal" if _is_private(ip_str) else "External")
    zone_color = zone.color if zone else ("#38bdf8" if _is_private(ip_str) else "#f97316")

    if mode == "zone":
        return zone_name, zone_name, zone_color
    if mode == "subnet":
        subnet = dev.subnet if (dev and dev.subnet) else ip_str
        return subnet, f"{subnet} ({zone_name})", zone_color
    return ip_str, (dev.hostname or ip_str) if dev else ip_str, zone_color


def build_topology(
    db: Session,
    mode: str = "full",
    is_demo: bool | None = None,
    min_bytes: int = 0,
) -> dict[str, Any]:
    """Build logical communication topology graph with deterministic 2D & 3D coordinates."""
    mode_norm = mode if mode in VALID_MODES else "full"

    pair_q = db.query(CommunicationPair)
    if is_demo is not None:
        pair_q = pair_q.filter(CommunicationPair.is_demo == is_demo)
    pairs = pair_q.order_by(CommunicationPair.bytes_total.desc()).all()

    devices = {d.ip_address: d for d in db.query(Device).all()}
    zones = {z.id: z for z in db.query(NetworkZone).all()}

    risky_ips: set[str] = set()
    for a in db.query(Anomaly).all():
        risky_ips.add(a.src_ip)
        if a.dst_ip:
            risky_ips.add(a.dst_ip)
    for pf in db.query(PolicyFinding).all():
        risky_ips.add(pf.src_ip)
        risky_ips.add(pf.dst_ip)

    if mode_norm == "external":
        pairs = [p for p in pairs if not (_is_private(p.src_ip) and _is_private(p.dst_ip))]
    elif mode_norm == "high_risk":
        pairs = [p for p in pairs if p.src_ip in risky_ips or p.dst_ip in risky_ips]
    elif mode_norm == "talkers":
        pairs = pairs[:40]

    if min_bytes > 0:
        pairs = [p for p in pairs if int(p.bytes_total or 0) >= min_bytes]

    graph = nx.DiGraph()
    node_meta: dict[str, dict[str, Any]] = {}
    edge_agg: dict[tuple[str, str], dict[str, Any]] = defaultdict(
        lambda: {"bytes": 0, "packets": 0, "flows": 0, "protocols": set(), "ports": set()}
    )

    for p in pairs:
        src_id, src_label, src_color = _node_group_id(p.src_ip, mode_norm, devices, zones)
        dst_id, dst_label, dst_color = _node_group_id(p.dst_ip, mode_norm, devices, zones)
        b = int(p.bytes_total or 0)
        pkts = int(p.packets_total or 0)
        fl = int(p.flow_count or 0)

        for nid, label, color, raw_ip in (
            (src_id, src_label, src_color, p.src_ip),
            (dst_id, dst_label, dst_color, p.dst_ip),
        ):
            if nid not in node_meta:
                dev = devices.get(raw_ip)
                zone_obj = zones.get(dev.zone_id) if (dev and dev.zone_id in zones) else None
                node_meta[nid] = {
                    "id": nid,
                    "label": label,
                    "color": "#ef4444" if raw_ip in risky_ips else color,
                    "is_internal": _is_private(raw_ip) if mode_norm not in {"zone", "subnet"} else (nid != "External"),
                    "is_risky": raw_ip in risky_ips,
                    "zone": zone_obj.name if zone_obj else ("Internal" if _is_private(raw_ip) else "External"),
                    "bytes_total": 0,
                    "flow_count": 0,
                }
                graph.add_node(nid)
            node_meta[nid]["bytes_total"] += b
            node_meta[nid]["flow_count"] += fl

        ekey = (src_id, dst_id)
        e = edge_agg[ekey]
        e["bytes"] += b
        e["packets"] += pkts
        e["flows"] += fl
        e["protocols"].add(p.protocol)
        if p.dst_port:
            e["ports"].add(int(p.dst_port))
        graph.add_edge(src_id, dst_id, weight=max(1, b))

    pos_2d: dict[str, Any] = {}
    pos_3d: dict[str, Any] = {}
    if graph.number_of_nodes() > 0:
        pos_2d = nx.spring_layout(graph, dim=2, seed=42, scale=320.0)
        pos_3d = nx.spring_layout(graph, dim=3, seed=42, scale=60.0)

    nodes = []
    for nid, meta in node_meta.items():
        p2 = pos_2d.get(nid, [0.0, 0.0])
        p3 = pos_3d.get(nid, [0.0, 0.0, 0.0])
        nodes.append(
            {
                **meta,
                "degree": int(graph.degree(nid)) if nid in graph else 0,
                "x": round(float(p2[0]), 2),
                "y": round(float(p2[1]), 2),
                "x3d": round(float(p3[0]), 2),
                "y3d": round(float(p3[1]), 2),
                "z3d": round(float(p3[2]), 2),
            }
        )

    edges = [
        {
            "id": f"{src}->{dst}",
            "source": src,
            "target": dst,
            "bytes": data["bytes"],
            "packets": data["packets"],
            "flows": data["flows"],
            "protocols": sorted(data["protocols"]),
            "ports": sorted(data["ports"])[:10],
            "risky": (src in risky_ips or dst in risky_ips),
        }
        for (src, dst), data in sorted(edge_agg.items(), key=lambda x: x[1]["bytes"], reverse=True)
    ]

    return {
        "mode": mode_norm,
        "nodes": nodes,
        "edges": edges,
        "stats": {
            "node_count": len(nodes),
            "edge_count": len(edges),
            "density": round(nx.density(graph), 4) if graph.number_of_nodes() > 1 else 0.0,
            "total_bytes": sum(e["bytes"] for e in edges),
            "note": "Logical flow topology derived from observed traffic (not physical Layer-1/2 links).",
        },
    }


def export_topology_svg(topology: dict[str, Any], width: int = 960, height: int = 600) -> str:
    """Render a logical topology dictionary as a standalone dark-mode SVG document."""
    nodes = topology.get("nodes", [])
    edges = topology.get("edges", [])
    cx, cy = width / 2.0, height / 2.0
    coord = {n["id"]: (cx + float(n.get("x", 0.0)), cy + float(n.get("y", 0.0))) for n in nodes}

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="#070b14"/>',
        '<text x="20" y="30" fill="#e2e8f0" font-family="Segoe UI, sans-serif" font-size="16" font-weight="600">'
        f'AegisFlow Logical Topology ({html.escape(str(topology.get("mode", "full")))})</text>',
    ]
    for e in edges:
        p1 = coord.get(e["source"])
        p2 = coord.get(e["target"])
        if not p1 or not p2:
            continue
        stroke = "#ef4444" if e.get("risky") else "#38bdf8"
        lines.append(
            f'<line x1="{p1[0]:.1f}" y1="{p1[1]:.1f}" x2="{p2[0]:.1f}" y2="{p2[1]:.1f}" '
            f'stroke="{stroke}" stroke-opacity="0.45" stroke-width="1.6"/>'
        )
    for n in nodes:
        x, y = coord[n["id"]]
        color = html.escape(str(n.get("color", "#38bdf8")))
        label = html.escape(str(n.get("label", n["id"])))
        lines.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="9" fill="{color}" stroke="#0f172a" stroke-width="2"/>')
        lines.append(
            f'<text x="{x + 12:.1f}" y="{y + 4:.1f}" fill="#cbd5e1" font-family="Consolas, monospace" font-size="11">{label}</text>'
        )
    lines.append("</svg>")
    return "\n".join(lines)
