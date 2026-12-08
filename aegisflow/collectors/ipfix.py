"""IPFIX (RFC 7011, Version 10) binary packet & template-aware parser."""

from __future__ import annotations

import ipaddress
import struct
import uuid
from datetime import datetime, timezone
from typing import Any

from aegisflow.parsers.normalization import NormalizedFlow
from aegisflow.parsers.record_mapper import canonical_protocol

HEADER_FORMAT = "!HHIII"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)  # 16 bytes

IpfixTemplate = list[tuple[int, int]]


class IPFIXDecoder:
    """Stateful IPFIX (RFC 7011) decoder maintaining per-observation-domain templates."""

    def __init__(self) -> None:
        self.templates: dict[tuple[str, int, int], IpfixTemplate] = {}

    def parse_packet(self, data: bytes, exporter_ip: str = "0.0.0.0") -> tuple[list[NormalizedFlow], list[str]]:
        """Decode an IPFIX packet into NormalizedFlow records and warnings."""
        if len(data) < HEADER_SIZE:
            raise ValueError(f"IPFIX packet too short: {len(data)} < {HEADER_SIZE} bytes")

        version, total_len, export_time, _seq, obs_domain_id = struct.unpack(HEADER_FORMAT, data[:HEADER_SIZE])
        if version != 10:
            raise ValueError(f"Expected IPFIX version 10, got {version}")
        if total_len < HEADER_SIZE or total_len > len(data):
            raise ValueError(f"Invalid IPFIX message length {total_len} (buffer {len(data)})")

        export_dt = datetime.fromtimestamp(export_time, tz=timezone.utc)
        flows: list[NormalizedFlow] = []
        warnings: list[str] = []
        offset = HEADER_SIZE

        while offset + 4 <= total_len:
            set_id, set_len = struct.unpack("!HH", data[offset : offset + 4])
            if set_len < 4 or offset + set_len > total_len:
                raise ValueError(f"Invalid IPFIX Set length {set_len} at offset {offset}")

            body = data[offset + 4 : offset + set_len]
            offset += set_len

            if set_id == 2:
                self._parse_template_set(body, exporter_ip, obs_domain_id)
            elif set_id == 3:
                continue
            elif set_id >= 256:
                tpl = self.templates.get((exporter_ip, obs_domain_id, set_id))
                if tpl is None:
                    warnings.append(f"Missing IPFIX template {set_id} from {exporter_ip}")
                    continue
                flows.extend(self._parse_data_set(body, tpl, exporter_ip, export_dt))

        return flows, warnings

    def _parse_template_set(self, body: bytes, exporter_ip: str, obs_domain_id: int) -> None:
        pos = 0
        while pos + 4 <= len(body):
            template_id, field_count = struct.unpack("!HH", body[pos : pos + 4])
            pos += 4
            if field_count == 0:
                break
            fields: IpfixTemplate = []
            for _ in range(field_count):
                if pos + 4 > len(body):
                    break
                ie_id, ie_len = struct.unpack("!HH", body[pos : pos + 4])
                pos += 4
                if ie_id & 0x8000:
                    if pos + 4 > len(body):
                        break
                    pos += 4  # Skip enterprise number
                    ie_id &= 0x7FFF
                fields.append((ie_id, ie_len))
            self.templates[(exporter_ip, obs_domain_id, template_id)] = fields

    def _parse_data_set(
        self,
        body: bytes,
        template: IpfixTemplate,
        exporter_ip: str,
        export_dt: datetime,
    ) -> list[NormalizedFlow]:
        rec_size = sum(flen for _, flen in template if flen != 65535)
        if rec_size <= 0 or any(flen == 65535 for _, flen in template):
            return []
        pos = 0
        out: list[NormalizedFlow] = []
        while pos + rec_size <= len(body):
            raw: dict[int, bytes] = {}
            cur = pos
            for ie_id, ie_len in template:
                raw[ie_id] = body[cur : cur + ie_len]
                cur += ie_len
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

            start_ms = _decode_uint(raw.get(152), default=None)
            end_ms = _decode_uint(raw.get(153), default=None)
            if start_ms is not None and end_ms is not None:
                start_dt = datetime.fromtimestamp(start_ms / 1000.0, tz=timezone.utc)
                end_dt = datetime.fromtimestamp(end_ms / 1000.0, tz=timezone.utc)
            else:
                start_sec = _decode_uint(raw.get(150), default=None)
                end_sec = _decode_uint(raw.get(151), default=None)
                start_dt = datetime.fromtimestamp(start_sec, tz=timezone.utc) if start_sec else export_dt
                end_dt = datetime.fromtimestamp(end_sec, tz=timezone.utc) if end_sec else start_dt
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
                    duration_ms=round(max(0.0, (end_dt - start_dt).total_seconds() * 1000.0), 3),
                    src_interface=in_if,
                    dst_interface=out_if,
                    exporter_id=exporter_ip,
                    data_source="ipfix",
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
