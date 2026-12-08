"""Shared record-to-NormalizedFlow mapping and validation helpers."""

from __future__ import annotations

import ipaddress
import uuid
from datetime import datetime, timezone
from typing import Any

from aegisflow.parsers.normalization import NormalizedFlow

PROTOCOL_MAP: dict[str, str] = {
    "1": "ICMP",
    "6": "TCP",
    "17": "UDP",
    "47": "GRE",
    "50": "ESP",
    "51": "AH",
    "58": "ICMPv6",
    "132": "SCTP",
}

FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "flow_id": ("flow_id", "id", "uuid"),
    "src_ip": ("src_ip", "source_ip", "srcaddr", "sa", "ip_src", "ip.src", "src", "source.ip"),
    "dst_ip": ("dst_ip", "dest_ip", "destination_ip", "dstaddr", "da", "ip_dst", "ip.dst", "dst", "destination.ip"),
    "src_port": ("src_port", "source_port", "sport", "srcport", "l4_src_port", "source.port"),
    "dst_port": ("dst_port", "dest_port", "destination_port", "dport", "dstport", "l4_dst_port", "destination.port"),
    "protocol": ("protocol", "proto", "ip_protocol", "l4_proto", "network.transport"),
    "application": ("application", "app", "service", "app_name"),
    "bytes_count": ("bytes_count", "bytes", "in_bytes", "octets", "bytes_total", "tot_bytes", "network.bytes"),
    "packets_count": ("packets_count", "packets", "in_pkts", "pkts", "tot_pkts", "network.packets"),
    "start_time": ("start_time", "timestamp", "first_switched", "ts", "start", "time", "@timestamp"),
    "end_time": ("end_time", "last_switched", "end"),
    "duration_ms": ("duration_ms", "duration", "dur_ms"),
    "tcp_flags": ("tcp_flags", "flags"),
    "src_interface": ("src_interface", "in_if", "input_snmp", "src_if"),
    "dst_interface": ("dst_interface", "out_if", "output_snmp", "dst_if"),
    "exporter_id": ("exporter_id", "exporter", "router_ip", "sensor_id"),
    "sampling_rate": ("sampling_rate", "sample_rate"),
    "is_sampled": ("is_sampled", "sampled"),
}


def canonical_protocol(raw: Any) -> str:
    """Normalize numeric or string protocol values to uppercase canonical names."""
    if raw is None or str(raw).strip() == "":
        raise ValueError("Missing protocol")
    val = str(raw).strip().upper()
    return PROTOCOL_MAP.get(val, val)


def parse_timestamp(raw: Any) -> datetime:
    """Parse ISO-8601 strings or Unix epoch numbers into UTC-aware datetimes."""
    if raw is None or str(raw).strip() == "":
        return datetime.now(timezone.utc)
    if isinstance(raw, datetime):
        return raw if raw.tzinfo else raw.replace(tzinfo=timezone.utc)
    if isinstance(raw, (int, float)):
        ts = float(raw)
        if ts > 1e12:
            ts /= 1000.0
        return datetime.fromtimestamp(ts, tz=timezone.utc)
    text = str(raw).strip()
    if text.replace(".", "", 1).isdigit():
        ts = float(text)
        if ts > 1e12:
            ts /= 1000.0
        return datetime.fromtimestamp(ts, tz=timezone.utc)
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _extract_field(
    record: dict[str, Any],
    canonical: str,
    column_map: dict[str, str] | None = None,
) -> Any:
    if column_map and canonical in column_map:
        mapped_key = column_map[canonical]
        if mapped_key in record:
            return record[mapped_key]
    lowered = {str(k).strip().lower(): v for k, v in record.items()}
    for alias in FIELD_ALIASES.get(canonical, (canonical,)):
        if alias.lower() in lowered:
            val = lowered[alias.lower()]
            if val is not None and str(val).strip() != "":
                return val
    return None


def _parse_int(val: Any, field: str, default: int | None = None, minimum: int = 0, maximum: int | None = None) -> int:
    if val is None or str(val).strip() == "":
        if default is not None:
            return default
        raise ValueError(f"Missing required integer field '{field}'")
    num = int(float(str(val).strip()))
    if num < minimum:
        raise ValueError(f"Field '{field}' must be >= {minimum}, got {num}")
    if maximum is not None and num > maximum:
        raise ValueError(f"Field '{field}' must be <= {maximum}, got {num}")
    return num


def normalize_raw_record(
    record: dict[str, Any],
    data_source: str,
    column_map: dict[str, str] | None = None,
) -> NormalizedFlow:
    """Validate and convert a raw dict record into a NormalizedFlow."""
    src_raw = _extract_field(record, "src_ip", column_map)
    dst_raw = _extract_field(record, "dst_ip", column_map)
    if not src_raw or not dst_raw:
        raise ValueError("Both src_ip and dst_ip are required")

    src_ip = str(ipaddress.ip_address(str(src_raw).strip()))
    dst_ip = str(ipaddress.ip_address(str(dst_raw).strip()))

    src_port = _parse_int(_extract_field(record, "src_port", column_map), "src_port", default=0, minimum=0, maximum=65535)
    dst_port = _parse_int(_extract_field(record, "dst_port", column_map), "dst_port", default=0, minimum=0, maximum=65535)
    protocol = canonical_protocol(_extract_field(record, "protocol", column_map))
    bytes_count = _parse_int(_extract_field(record, "bytes_count", column_map), "bytes_count", minimum=0)
    packets_count = _parse_int(_extract_field(record, "packets_count", column_map), "packets_count", default=1, minimum=0)

    start_time = parse_timestamp(_extract_field(record, "start_time", column_map))
    end_raw = _extract_field(record, "end_time", column_map)
    end_time = parse_timestamp(end_raw) if end_raw is not None else start_time
    if end_time < start_time:
        end_time = start_time

    dur_raw = _extract_field(record, "duration_ms", column_map)
    if dur_raw is not None:
        duration_ms = max(0.0, float(dur_raw))
    else:
        duration_ms = max(0.0, (end_time - start_time).total_seconds() * 1000.0)

    sampling_rate = _parse_int(_extract_field(record, "sampling_rate", column_map), "sampling_rate", default=1, minimum=1)
    is_sampled_raw = _extract_field(record, "is_sampled", column_map)
    is_sampled = str(is_sampled_raw).strip().lower() in {"1", "true", "yes"} if is_sampled_raw is not None else sampling_rate > 1

    flow_id_raw = _extract_field(record, "flow_id", column_map)
    flow_id = str(flow_id_raw).strip() if flow_id_raw else str(uuid.uuid4())

    app_raw = _extract_field(record, "application", column_map)
    flags_raw = _extract_field(record, "tcp_flags", column_map)
    exporter_raw = _extract_field(record, "exporter_id", column_map)

    return NormalizedFlow(
        flow_id=flow_id,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        application=str(app_raw).strip() if app_raw is not None else None,
        bytes_count=bytes_count,
        packets_count=packets_count,
        start_time=start_time,
        end_time=end_time,
        duration_ms=round(duration_ms, 3),
        tcp_flags=str(flags_raw).strip() if flags_raw is not None else None,
        src_interface=_extract_field(record, "src_interface", column_map),
        dst_interface=_extract_field(record, "dst_interface", column_map),
        exporter_id=str(exporter_raw).strip() if exporter_raw is not None else None,
        data_source=data_source,
        sampling_rate=sampling_rate,
        is_sampled=is_sampled,
        raw_metadata={},
    )
