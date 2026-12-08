"""NetFlow v9 (RFC 3954) binary packet & template-aware parser."""

from __future__ import annotations

import ipaddress
import struct
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from aegisflow.parsers.normalization import NormalizedFlow
from aegisflow.parsers.record_mapper import canonical_protocol

HEADER_FORMAT = "!HHIIII"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)  # 20 bytes

TemplateFields = list[tuple[int, int]]


class NetFlowV9Decoder:
    """Stateful NetFlow v9 decoder maintaining per-exporter template caches."""

    def __init__(self) -> None:
        self.templates: dict[tuple[str, int, int], TemplateFields] = {}

    def parse_packet(self, data: bytes, exporter_ip: str = "0.0.0.0") -> tuple[list[NormalizedFlow], list[str]]:
        """Decode a NetFlow v9 packet into NormalizedFlow records and warnings."""
        if len(data) < HEADER_SIZE:
            raise ValueError(f"NetFlow v9 packet too short: {len(data)} < {HEADER_SIZE} bytes")

        version, count, sys_uptime, unix_secs, _seq, source_id = struct.unpack(HEADER_FORMAT, data[:HEADER_SIZE])
        if version != 9:
            raise ValueError(f"Expected NetFlow version 9, got {version}")

        export_dt = datetime.fromtimestamp(unix_secs, tz=timezone.utc)
        flows: list[NormalizedFlow] = []
        warnings: list[str] = []
        offset = HEADER_SIZE
        flowsets_seen = 0

        while offset + 4 <= len(data) and flowsets_seen < max(count, 1) * 4:
            flowset_id, length = struct.unpack("!HH", data[offset : offset + 4])
            if length < 4 or offset + length > len(data):
                raise ValueError(f"Invalid NetFlow v9 FlowSet length {length} at offset {offset}")

            body = data[offset + 4 : offset + length]
            offset += length
            flowsets_seen += 1

            if flowset_id == 0:
                self._parse_template_flowset(body, exporter_ip, source_id)
            elif flowset_id == 1:
                continue
            elif flowset_id >= 256:
                tpl = self.templates.get((exporter_ip, source_id, flowset_id))
                if tpl is None:
                    warnings.append(f"Missing NetFlow v9 template {flowset_id} from {exporter_ip}")
                    continue
                flows.extend(self._parse_data_flowset(body, tpl, exporter_ip, sys_uptime, export_dt))

        return flows, warnings

    def _parse_template_flowset(self, body: bytes, exporter_ip: str, source_id: int) -> None:
        pos = 0
        while pos + 4 <= len(body):
            template_id, field_count = struct.unpack("!HH", body[pos : pos + 4])
            pos += 4
            if field_count == 0 or pos + field_count * 4 > len(body):
                break
            fields: TemplateFields = []
            for _ in range(field_count):
                ftype, flen = struct.unpack("!HH", body[pos : pos + 4])
                pos += 4
                fields.append((ftype, flen))
            self.templates[(exporter_ip, source_id, template_id)] = fields

    def _parse_data_flowset(
        self,
        body: bytes,
        template: TemplateFields,
        exporter_ip: str,
        sys_uptime: int,
        export_dt: datetime,
    ) -> list[NormalizedFlow]:
        rec_size = sum(flen for _, flen in template)
        if rec_size <= 0:
            return []
        pos = 0
        out: list[NormalizedFlow] = []
        while pos + rec_size <= len(body):
            raw: dict[int, Any] = {}
            cur = pos
            for ftype, flen in template:
                chunk = body[cur : cur + flen]
                cur += flen
                raw[ftype] = chunk
            pos += rec_size

            src_ip = _decode_ip(raw.get(8) or raw.get(27))
            dst_ip = _decode_ip(raw.get(12) or raw.get(28))
            if not src_ip or not dst_ip:
                continue

            proto_num = _decode_uint(raw.get(4), default=6)
            bytes_cnt = _decode_uint(raw.get(1), default=0)
            pkts_cnt = _decode_uint(raw.get(2), default=1)
            sport = _decode_uint(raw.get(7), default=0)
            dport = _decode_uint(raw.get(11), default=0)
            in_if = _decode_uint(raw.get(10), default=None)
            out_if = _decode_uint(raw.get(14), default=None)
            sampling_rate = max(1, _decode_uint(raw.get(34), default=1))
            first_ms = _decode_uint(raw.get(22), default=sys_uptime)
            last_ms = _decode_uint(raw.get(21), default=sys_uptime)

            start_dt = export_dt - timedelta(milliseconds=max(0, sys_uptime - first_ms))
            end_dt = export_dt - timedelta(milliseconds=max(0, sys_uptime - last_ms))
            if end_dt < start_dt:
                end_dt = start_dt

            out.append(
                NormalizedFlow(
                    flow_id=str(uuid.uuid4()),
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=sport,
                    dst_port=dport,
                    protocol=canonical_protocol(str(proto_num)),
                    bytes_count=bytes_cnt,
                    packets_count=pkts_cnt,
                    start_time=start_dt,
                    end_time=end_dt,
                    duration_ms=float(max(0, last_ms - first_ms)),
                    src_interface=in_if,
                    dst_interface=out_if,
                    exporter_id=exporter_ip,
                    data_source="netflow_v9",
                    sampling_rate=sampling_rate,
                    is_sampled=sampling_rate > 1,
                )
            )
        return out


def _decode_uint(chunk: bytes | None, default: Any = 0) -> Any:
    if not chunk:
        return default
    return int.from_bytes(chunk, "big")


def _decode_ip(chunk: bytes | None) -> str | None:
    if not chunk:
        return None
    if len(chunk) == 4:
        return str(ipaddress.IPv4Address(chunk))
    if len(chunk) == 16:
        return str(ipaddress.IPv6Address(chunk))
    return None
