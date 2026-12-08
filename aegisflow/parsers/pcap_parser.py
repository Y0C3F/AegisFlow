"""Offline PCAP / PCAPNG flow aggregator powered by dpkt."""

from __future__ import annotations

import ipaddress
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import dpkt

from aegisflow.parsers.normalization import NormalizedFlow

_TCP_FLAG_BITS = (
    (0x01, "F"),
    (0x02, "S"),
    (0x04, "R"),
    (0x08, "P"),
    (0x10, "A"),
    (0x20, "U"),
)


def _format_tcp_flags(mask: int) -> str | None:
    if not mask:
        return None
    return "".join(ch for bit, ch in _TCP_FLAG_BITS if mask & bit) or None


def _extract_ip_tuple(buf: bytes) -> tuple[str, str, int, int, str, int] | None:
    try:
        eth = dpkt.ethernet.Ethernet(buf)
        ip_pkt = eth.data
    except Exception:
        return None

    if isinstance(ip_pkt, dpkt.ip.IP):
        src_ip = str(ipaddress.ip_address(ip_pkt.src))
        dst_ip = str(ipaddress.ip_address(ip_pkt.dst))
        l4 = ip_pkt.data
    elif isinstance(ip_pkt, dpkt.ip6.IP6):
        src_ip = str(ipaddress.ip_address(ip_pkt.src))
        dst_ip = str(ipaddress.ip_address(ip_pkt.dst))
        l4 = ip_pkt.data
    else:
        return None

    if isinstance(l4, dpkt.tcp.TCP):
        return src_ip, dst_ip, int(l4.sport), int(l4.dport), "TCP", int(l4.flags)
    if isinstance(l4, dpkt.udp.UDP):
        return src_ip, dst_ip, int(l4.sport), int(l4.dport), "UDP", 0
    if isinstance(l4, (dpkt.icmp.ICMP, dpkt.icmp6.ICMP6)):
        proto = "ICMPv6" if isinstance(l4, dpkt.icmp6.ICMP6) else "ICMP"
        return src_ip, dst_ip, 0, 0, proto, 0
    return src_ip, dst_ip, 0, 0, f"IP_{getattr(ip_pkt, 'p', 0)}", 0


def parse_pcap_bytes(data: bytes) -> tuple[list[NormalizedFlow], list[dict[str, Any]]]:
    """Aggregate packets from PCAP or PCAPNG bytes into NormalizedFlow records."""
    import io

    errors: list[dict[str, Any]] = []
    reader: Any = None
    for reader_cls in (dpkt.pcap.Reader, dpkt.pcapng.Reader):
        try:
            reader = reader_cls(io.BytesIO(data))
            break
        except Exception:
            continue

    if reader is None:
        return [], [{"row": 0, "error": "Unsupported or corrupt PCAP/PCAPNG file"}]

    buckets: dict[tuple[str, str, int, int, str], dict[str, Any]] = {}
    for pkt_idx, (ts, buf) in enumerate(reader, start=1):
        extracted = _extract_ip_tuple(buf)
        if extracted is None:
            errors.append({"row": pkt_idx, "error": "Non-IP or malformed packet skipped"})
            continue
        src_ip, dst_ip, sport, dport, proto, flags = extracted
        key = (src_ip, dst_ip, sport, dport, proto)
        dt = datetime.fromtimestamp(float(ts), tz=timezone.utc)
        entry = buckets.get(key)
        if entry is None:
            buckets[key] = {
                "bytes": len(buf),
                "packets": 1,
                "start": dt,
                "end": dt,
                "flags": flags,
            }
        else:
            entry["bytes"] += len(buf)
            entry["packets"] += 1
            if dt < entry["start"]:
                entry["start"] = dt
            if dt > entry["end"]:
                entry["end"] = dt
            entry["flags"] |= flags

    flows: list[NormalizedFlow] = []
    for (src_ip, dst_ip, sport, dport, proto), stats in buckets.items():
        duration_ms = max(0.0, (stats["end"] - stats["start"]).total_seconds() * 1000.0)
        flows.append(
            NormalizedFlow(
                flow_id=str(uuid.uuid4()),
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=sport,
                dst_port=dport,
                protocol=proto,
                bytes_count=stats["bytes"],
                packets_count=stats["packets"],
                start_time=stats["start"],
                end_time=stats["end"],
                duration_ms=round(duration_ms, 3),
                tcp_flags=_format_tcp_flags(stats["flags"]),
                data_source="pcap",
            )
        )
    return flows, errors


def parse_pcap_file(file_path: str | Path) -> tuple[list[NormalizedFlow], list[dict[str, Any]]]:
    """Read and parse a PCAP/PCAPNG file from disk."""
    return parse_pcap_bytes(Path(file_path).read_bytes())
