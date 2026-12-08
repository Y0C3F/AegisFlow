"""Live local host network connection and interface delta collector via psutil."""

from __future__ import annotations

import ipaddress
import socket
import threading
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from typing import Any

import psutil
from sqlalchemy.orm import Session

from aegisflow.core.logging import get_logger
from aegisflow.database.database import SessionLocal
from aegisflow.engine.flow_engine import ingest_flows
from aegisflow.intelligence.anomaly_detection import run_anomaly_detection
from aegisflow.intelligence.policy_engine import evaluate_policies
from aegisflow.parsers.normalization import NormalizedFlow

logger = get_logger("aegisflow.collectors.live")


def _safe_process_name(pid: int | None) -> str | None:
    if not pid:
        return None
    try:
        return psutil.Process(pid).name()
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return None


def _normalize_ip(raw_ip: str) -> str | None:
    if not raw_ip:
        return None
    cleaned = raw_ip.split("%", 1)[0].strip()
    if cleaned.startswith("::ffff:"):
        cleaned = cleaned[7:]
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        return None


def _collect_active_connections() -> list[dict[str, Any]]:
    try:
        conns = psutil.net_connections(kind="inet")
    except psutil.AccessDenied:
        return []

    items: list[dict[str, Any]] = []
    seen_tuples: set[tuple[str, str, int, int, str]] = set()
    for conn in conns:
        if not conn.raddr or not conn.laddr:
            continue
        src_ip = _normalize_ip(conn.laddr.ip)
        dst_ip = _normalize_ip(conn.raddr.ip)
        if not src_ip or not dst_ip:
            continue
        proto = "TCP" if conn.type == socket.SOCK_STREAM else ("UDP" if conn.type == socket.SOCK_DGRAM else "IP")
        key = (src_ip, dst_ip, int(conn.laddr.port), int(conn.raddr.port), proto)
        if key in seen_tuples:
            continue
        seen_tuples.add(key)
        items.append(
            {
                "local_ip": src_ip,
                "local_port": int(conn.laddr.port),
                "remote_ip": dst_ip,
                "remote_port": int(conn.raddr.port),
                "protocol": proto,
                "status": str(conn.status or "ACTIVE"),
                "pid": conn.pid,
                "process": _safe_process_name(conn.pid),
            }
        )
    return items


def capture_live_connections(
    db: Session,
    sample_seconds: float = 1.5,
    imported_by: int | None = None,
) -> dict[str, Any]:
    """Capture real active TCP/UDP connections and interface byte/packet deltas on this host."""
    io_start = psutil.net_io_counters()
    t_start = datetime.now(timezone.utc)
    if sample_seconds > 0:
        time.sleep(min(sample_seconds, 5.0))
    io_end = psutil.net_io_counters()
    t_end = datetime.now(timezone.utc)

    delta_bytes = max(
        0,
        (io_end.bytes_sent - io_start.bytes_sent) + (io_end.bytes_recv - io_start.bytes_recv),
    )
    delta_packets = max(
        0,
        (io_end.packets_sent - io_start.packets_sent) + (io_end.packets_recv - io_start.packets_recv),
    )

    raw_flows = _collect_active_connections()
    count = len(raw_flows)
    per_flow_bytes = max(512, delta_bytes // count) if count > 0 else 0
    per_flow_pkts = max(1, delta_packets // count) if count > 0 else 0
    dur_ms = round(max(1.0, (t_end - t_start).total_seconds() * 1000.0), 3)

    normalized: list[NormalizedFlow] = [
        NormalizedFlow(
            flow_id=str(uuid.uuid4()),
            src_ip=item["local_ip"],
            dst_ip=item["remote_ip"],
            src_port=item["local_port"],
            dst_port=item["remote_port"],
            protocol=item["protocol"],
            application=item["process"],
            bytes_count=per_flow_bytes,
            packets_count=per_flow_pkts,
            start_time=t_start,
            end_time=t_end,
            duration_ms=dur_ms,
            exporter_id="local-host",
            data_source="live_capture",
        )
        for item in raw_flows
    ]

    ingest_res = ingest_flows(
        db=db,
        flows=normalized,
        source_name="local-host-live",
        fmt="live_capture",
        filename="live_capture",
        is_demo=False,
        imported_by=imported_by,
    )
    anom_res = run_anomaly_detection(db, is_demo=False)
    pol_res = evaluate_policies(db, is_demo=False)

    return {
        "source": "live_capture",
        "records_imported": ingest_res["records_imported"],
        "devices_updated": ingest_res["devices_updated"],
        "pairs_updated": ingest_res["pairs_updated"],
        "anomalies_detected": anom_res["anomalies_detected"],
        "policy_findings": pol_res["findings_count"],
        "observed_delta_bytes": delta_bytes,
    }



class LiveMonitorManager:
    """Continuous real-time host traffic & active connection monitor."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._running = False
        self._interval_sec = 2.0
        self._started_at: str | None = None
        self._ticks_collected = 0
        self._timeline: deque[dict[str, Any]] = deque(maxlen=120)
        self._active_connections: list[dict[str, Any]] = []
        self._device_totals: dict[str, dict[str, Any]] = {}

    def start(self, interval_sec: float = 2.0) -> dict[str, Any]:
        interval = max(1.0, min(float(interval_sec), 10.0))
        with self._lock:
            if self._running:
                return self.status()
            self._stop_event.clear()
            self._interval_sec = interval
            self._started_at = datetime.now(timezone.utc).isoformat()
            self._running = True
            self._thread = threading.Thread(target=self._monitor_loop, name="aegisflow-live-monitor", daemon=True)
            self._thread.start()
            logger.info("Started continuous live traffic monitor (interval=%.1fs)", interval)
            return self.status()

    def stop(self) -> dict[str, Any]:
        with self._lock:
            self._stop_event.set()
            thread = self._thread
            self._thread = None
            self._running = False
        if thread and thread.is_alive():
            thread.join(timeout=3.0)
        logger.info("Stopped continuous live traffic monitor.")
        return self.status()

    def status(self) -> dict[str, Any]:
        with self._lock:
            devices = sorted(
                (
                    {
                        "ip": v["ip"],
                        "protocols": sorted(v["protocols"]),
                        "ports": sorted(v["ports"])[:10],
                        "processes": sorted(v["processes"])[:5],
                        "bytes_est": v["bytes_est"],
                        "hits": v["hits"],
                        "last_seen": v["last_seen"],
                    }
                    for v in self._device_totals.values()
                ),
                key=lambda x: (x["bytes_est"], x["hits"]),
                reverse=True,
            )[:30]
            return {
                "running": self._running,
                "interval_sec": self._interval_sec,
                "started_at": self._started_at,
                "ticks_collected": self._ticks_collected,
                "timeline": list(self._timeline),
                "active_connections": list(self._active_connections[:150]),
                "device_breakdown": devices,
            }

    def _monitor_loop(self) -> None:
        while not self._stop_event.is_set():
            io_start = psutil.net_io_counters()
            t_start = datetime.now(timezone.utc)
            if self._stop_event.wait(self._interval_sec):
                break
            io_end = psutil.net_io_counters()
            t_end = datetime.now(timezone.utc)

            bytes_sent = max(0, io_end.bytes_sent - io_start.bytes_sent)
            bytes_recv = max(0, io_end.bytes_recv - io_start.bytes_recv)
            total_bytes = bytes_sent + bytes_recv
            packets = max(0, (io_end.packets_sent - io_start.packets_sent) + (io_end.packets_recv - io_start.packets_recv))

            conns = _collect_active_connections()
            count = len(conns)
            per_flow_bytes = max(256, total_bytes // count) if count > 0 else 0
            per_flow_pkts = max(1, packets // count) if count > 0 else 0
            now_str = t_end.strftime("%H:%M:%S")
            iso_now = t_end.isoformat()

            tick = {
                "timestamp": now_str,
                "iso_time": iso_now,
                "bytes_sent": bytes_sent,
                "bytes_recv": bytes_recv,
                "total_bytes": total_bytes,
                "packets": packets,
                "active_connections": count,
            }

            with self._lock:
                self._ticks_collected += 1
                self._timeline.append(tick)
                self._active_connections = conns
                for c in conns:
                    rip = c["remote_ip"]
                    entry = self._device_totals.get(rip)
                    if entry is None:
                        entry = {
                            "ip": rip,
                            "protocols": set(),
                            "ports": set(),
                            "processes": set(),
                            "bytes_est": 0,
                            "hits": 0,
                            "last_seen": now_str,
                        }
                        self._device_totals[rip] = entry
                    entry["protocols"].add(c["protocol"])
                    entry["ports"].add(c["remote_port"])
                    if c.get("process"):
                        entry["processes"].add(c["process"])
                    entry["bytes_est"] += per_flow_bytes
                    entry["hits"] += 1
                    entry["last_seen"] = now_str

            if conns:
                dur_ms = round(max(1.0, (t_end - t_start).total_seconds() * 1000.0), 3)
                normalized = [
                    NormalizedFlow(
                        flow_id=str(uuid.uuid4()),
                        src_ip=c["local_ip"],
                        dst_ip=c["remote_ip"],
                        src_port=c["local_port"],
                        dst_port=c["remote_port"],
                        protocol=c["protocol"],
                        application=c["process"],
                        bytes_count=per_flow_bytes,
                        packets_count=per_flow_pkts,
                        start_time=t_start,
                        end_time=t_end,
                        duration_ms=dur_ms,
                        exporter_id="local-host",
                        data_source="live_capture",
                    )
                    for c in conns
                ]
                db = SessionLocal()
                try:
                    ingest_flows(
                        db=db,
                        flows=normalized,
                        source_name="local-host-live",
                        fmt="live_capture",
                        filename="live_monitor",
                        is_demo=False,
                    )
                except Exception as exc:
                    logger.warning("Live monitor DB persist skipped: %s", exc)
                finally:
                    db.close()


live_monitor_manager = LiveMonitorManager()
