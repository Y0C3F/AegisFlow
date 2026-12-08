"""NetFlow v5 binary packet parser."""

from __future__ import annotations

import ipaddress
import struct
import uuid
from datetime import datetime, timedelta, timezone

from aegisflow.parsers.normalization import NormalizedFlow
from aegisflow.parsers.record_mapper import canonical_protocol

HEADER_FORMAT = "!HHIIIIBBH"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)  # 24 bytes
RECORD_FORMAT = "!IIIHHIIIIHHBBBBHHBBH"
RECORD_SIZE = struct.calcsize(RECORD_FORMAT)  # 48 bytes

_TCP_FLAGS = ((0x01, "F"), (0x02, "S"), (0x04, "R"), (0x08, "P"), (0x10, "A"), (0x20, "U"))


def _flags_str(mask: int) -> str | None:
    if not mask:
        return None
    return "".join(c for b, c in _TCP_FLAGS if mask & b) or None


def parse_netflow_v5_packet(data: bytes, exporter_ip: str = "0.0.0.0") -> list[NormalizedFlow]:
    """Decode a raw NetFlow v5 UDP payload into NormalizedFlow records."""
    if len(data) < HEADER_SIZE:
        raise ValueError(f"NetFlow v5 packet too short: {len(data)} < {HEADER_SIZE} bytes")

    version, count, sys_uptime, unix_secs, unix_nsecs, _seq, _eng_type, _eng_id, sampling_raw = struct.unpack(
        HEADER_FORMAT, data[:HEADER_SIZE]
    )
    if version != 5:
        raise ValueError(f"Expected NetFlow version 5, got {version}")
    if count < 1 or count > 30:
        raise ValueError(f"Invalid NetFlow v5 record count: {count}")
    expected_len = HEADER_SIZE + count * RECORD_SIZE
    if len(data) < expected_len:
        raise ValueError(f"Truncated NetFlow v5 payload: {len(data)} < {expected_len} bytes")

    sampling_rate = max(1, sampling_raw & 0x3FFF)
    is_sampled = sampling_rate > 1
    export_dt = datetime.fromtimestamp(unix_secs + unix_nsecs / 1e9, tz=timezone.utc)

    flows: list[NormalizedFlow] = []
    offset = HEADER_SIZE
    for _ in range(count):
        rec = struct.unpack(RECORD_FORMAT, data[offset : offset + RECORD_SIZE])
        offset += RECORD_SIZE
        (
            srcaddr,
            dstaddr,
            _nexthop,
            in_if,
            out_if,
            d_pkts,
            d_octets,
            first_ms,
            last_ms,
            srcport,
            dstport,
            _pad1,
            tcp_flags,
            prot,
            _tos,
            _src_as,
            _dst_as,
            _src_mask,
            _dst_mask,
            _pad2,
        ) = rec

        start_dt = export_dt - timedelta(milliseconds=max(0, sys_uptime - first_ms))
        end_dt = export_dt - timedelta(milliseconds=max(0, sys_uptime - last_ms))
        if end_dt < start_dt:
            end_dt = start_dt
        duration_ms = max(0.0, float(last_ms - first_ms)) if last_ms >= first_ms else 0.0

        flows.append(
            NormalizedFlow(
                flow_id=str(uuid.uuid4()),
                src_ip=str(ipaddress.IPv4Address(srcaddr)),
                dst_ip=str(ipaddress.IPv4Address(dstaddr)),
                src_port=srcport,
                dst_port=dstport,
                protocol=canonical_protocol(str(prot)),
                bytes_count=d_octets,
                packets_count=d_pkts,
                start_time=start_dt,
                end_time=end_dt,
                duration_ms=duration_ms,
                tcp_flags=_flags_str(tcp_flags),
                src_interface=in_if,
                dst_interface=out_if,
                exporter_id=exporter_ip,
                data_source="netflow_v5",
                sampling_rate=sampling_rate,
                is_sampled=is_sampled,
            )
        )
    return flows
