"""Shared flow ingestion and persistence engine used by both CLI and Web API."""

from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from aegisflow.database.models import (
    CommunicationPair,
    DataSource,
    Device,
    Flow,
    ImportJob,
    NetworkZone,
)
from aegisflow.parsers.csv_parser import parse_csv_content, parse_csv_file
from aegisflow.parsers.json_parser import parse_json_content, parse_json_file
from aegisflow.parsers.normalization import NormalizedFlow
from aegisflow.parsers.pcap_parser import parse_pcap_bytes, parse_pcap_file


def _derive_subnet(ip_str: str) -> str:
    addr = ipaddress.ip_address(ip_str)
    prefix = 24 if addr.version == 4 else 64
    return str(ipaddress.ip_network(f"{ip_str}/{prefix}", strict=False))


def _match_zone_id(ip_str: str, zones: list[NetworkZone]) -> int | None:
    addr = ipaddress.ip_address(ip_str)
    for zone in zones:
        try:
            net = ipaddress.ip_network(zone.cidr, strict=False)
            if addr.version == net.version and addr in net:
                return zone.id
        except ValueError:
            continue
    return None


def _get_or_create_source(db: Session, name: str, fmt: str) -> DataSource:
    source = db.query(DataSource).filter(DataSource.name == name).first()
    if source is None:
        source = DataSource(
            name=name,
            source_type=fmt,
            description=f"Ingested {fmt.upper()} flow source",
        )
        db.add(source)
        db.flush()
    return source


def ingest_flows(
    db: Session,
    flows: list[NormalizedFlow],
    source_name: str,
    fmt: str,
    filename: str | None = None,
    errors: list[dict[str, Any]] | None = None,
    is_demo: bool = False,
    imported_by: str = "system",
) -> dict[str, Any]:
    """Persist validated NormalizedFlow records and update devices & communication pairs."""
    error_list = errors or []
    source = _get_or_create_source(db, source_name, fmt)
    now = datetime.now(timezone.utc)
    status = "completed" if not error_list else ("completed_with_errors" if flows else "failed")

    imported_by_id = None
    if isinstance(imported_by, int):
        imported_by_id = imported_by
    job = ImportJob(
        data_source_id=source.id,
        filename=filename or f"{source_name}.{fmt}",
        format=fmt,
        status=status,
        records_imported=len(flows),
        records_rejected=len(error_list),
        errors_json=json.dumps(error_list[:100]) if error_list else None,
        imported_by=imported_by_id,
        is_demo=is_demo,
        created_at=now,
        completed_at=now,
    )
    db.add(job)
    db.flush()

    zones = db.query(NetworkZone).all()
    device_cache: dict[str, Device] = {
        d.ip_address: d for d in db.query(Device).all()
    }
    pair_cache: dict[tuple[str, str, str, int], CommunicationPair] = {
        (p.src_ip, p.dst_ip, p.protocol, p.dst_port): p
        for p in db.query(CommunicationPair).all()
    }

    devices_touched: set[str] = set()
    pairs_touched: set[tuple[str, str, str, int]] = set()

    for nf in flows:
        db.add(
            Flow(
                flow_id=nf.flow_id,
                import_job_id=job.id,
                src_ip=nf.src_ip,
                dst_ip=nf.dst_ip,
                src_port=nf.src_port,
                dst_port=nf.dst_port,
                protocol=nf.protocol,
                application=nf.application,
                bytes_count=nf.bytes_count,
                packets_count=nf.packets_count,
                start_time=nf.start_time,
                end_time=nf.end_time,
                duration_ms=nf.duration_ms,
                tcp_flags=nf.tcp_flags,
                src_interface=str(nf.src_interface) if nf.src_interface is not None else None,
                dst_interface=str(nf.dst_interface) if nf.dst_interface is not None else None,
                exporter_id=nf.exporter_id,
                data_source=nf.data_source,
                sampling_rate=nf.sampling_rate,
                is_sampled=nf.is_sampled,
                is_demo=is_demo,
                import_timestamp=now,
            )
        )

        for ip_val, is_src in ((nf.src_ip, True), (nf.dst_ip, False)):
            dev = device_cache.get(ip_val)
            if dev is None:
                addr = ipaddress.ip_address(ip_val)
                dev = Device(
                    ip_address=ip_val,
                    subnet=_derive_subnet(ip_val),
                    zone_id=_match_zone_id(ip_val, zones),
                    total_bytes_sent=0,
                    total_bytes_recv=0,
                    flow_count=0,
                    is_internal=addr.is_private,
                    is_demo=is_demo,
                    first_seen=nf.start_time,
                    last_seen=nf.end_time,
                )
                db.add(dev)
                device_cache[ip_val] = dev
            if is_src:
                dev.total_bytes_sent += nf.bytes_count
            else:
                dev.total_bytes_recv += nf.bytes_count
            dev.flow_count += 1
            if dev.first_seen is None or nf.start_time.replace(tzinfo=None) < dev.first_seen.replace(tzinfo=None):
                dev.first_seen = nf.start_time
            if dev.last_seen is None or nf.end_time.replace(tzinfo=None) > dev.last_seen.replace(tzinfo=None):
                dev.last_seen = nf.end_time
            devices_touched.add(ip_val)

        pkey = (nf.src_ip, nf.dst_ip, nf.protocol, nf.dst_port)
        pair = pair_cache.get(pkey)
        if pair is None:
            pair = CommunicationPair(
                src_ip=nf.src_ip,
                dst_ip=nf.dst_ip,
                protocol=nf.protocol,
                dst_port=nf.dst_port,
                bytes_total=0,
                packets_total=0,
                flow_count=0,
                is_demo=is_demo,
                first_seen=nf.start_time,
                last_seen=nf.end_time,
            )
            db.add(pair)
            pair_cache[pkey] = pair
        pair.bytes_total += nf.bytes_count
        pair.packets_total += nf.packets_count
        pair.flow_count += 1
        if pair.last_seen is None or nf.end_time.replace(tzinfo=None) > pair.last_seen.replace(tzinfo=None):
            pair.last_seen = nf.end_time
        pairs_touched.add(pkey)

    db.commit()
    return {
        "import_job_id": job.id,
        "status": status,
        "records_imported": len(flows),
        "records_rejected": len(error_list),
        "devices_updated": len(devices_touched),
        "pairs_updated": len(pairs_touched),
        "errors": error_list[:25],
    }


def ingest_bytes(
    db: Session,
    raw_bytes: bytes,
    fmt: str,
    filename: str,
    source_name: str | None = None,
    column_map: dict[str, str] | None = None,
    is_demo: bool = False,
    imported_by: str = "system",
) -> dict[str, Any]:
    """Parse uploaded file bytes and persist flows into the database."""
    fmt_norm = fmt.lower().lstrip(".")
    if fmt_norm == "csv":
        flows, errors = parse_csv_content(raw_bytes.decode("utf-8", errors="replace"), column_map=column_map)
    elif fmt_norm == "json":
        flows, errors = parse_json_content(raw_bytes.decode("utf-8", errors="replace"), column_map=column_map)
    elif fmt_norm in {"pcap", "pcapng"}:
        flows, errors = parse_pcap_bytes(raw_bytes)
        fmt_norm = "pcap"
    else:
        raise ValueError(f"Unsupported flow format: {fmt}")

    return ingest_flows(
        db=db,
        flows=flows,
        source_name=source_name or f"{fmt_norm}-upload",
        fmt=fmt_norm,
        filename=filename,
        errors=errors,
        is_demo=is_demo,
        imported_by=imported_by,
    )


def ingest_file(
    db: Session,
    file_path: str | Path,
    fmt: str | None = None,
    source_name: str | None = None,
    column_map: dict[str, str] | None = None,
    is_demo: bool = False,
    imported_by: str = "system",
) -> dict[str, Any]:
    """Parse a flow file on disk and persist flows into the database."""
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Flow file not found: {path}")

    fmt_norm = (fmt or path.suffix.lstrip(".")).lower()
    if fmt_norm == "csv":
        flows, errors = parse_csv_file(path, column_map=column_map)
    elif fmt_norm == "json":
        flows, errors = parse_json_file(path, column_map=column_map)
    elif fmt_norm in {"pcap", "pcapng"}:
        flows, errors = parse_pcap_file(path)
        fmt_norm = "pcap"
    else:
        raise ValueError(f"Unsupported flow format: {fmt_norm}")

    return ingest_flows(
        db=db,
        flows=flows,
        source_name=source_name or path.stem,
        fmt=fmt_norm,
        filename=path.name,
        errors=errors,
        is_demo=is_demo,
        imported_by=imported_by,
    )
