"""Active Destination Communication Probe (DNS, ICMP Ping, TCP Port Matrix, TLS/Banner, Flow Persistence)."""

from __future__ import annotations

import ipaddress
import platform
import re
import socket
import ssl
import subprocess
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from aegisflow.engine.flow_engine import ingest_flows
from aegisflow.parsers.normalization import NormalizedFlow

PROBE_HISTORY: deque[dict[str, Any]] = deque(maxlen=50)
_HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9.-]{1,253}$")


def _sanitize_target(raw_target: str) -> str:
    t = raw_target.strip()
    t = re.sub(r"^https?://", "", t, flags=re.IGNORECASE)
    t = t.split("/", 1)[0].split("?", 1)[0]
    if ":" in t and not t.startswith("["):
        # Check if IPv6 or host:port
        try:
            ipaddress.ip_address(t)
        except ValueError:
            t = t.rsplit(":", 1)[0]
    t = t.strip("[] ")
    if not t:
        raise ValueError("Target IP or hostname is empty")
    try:
        return str(ipaddress.ip_address(t))
    except ValueError:
        if not _HOSTNAME_RE.match(t):
            raise ValueError(f"Invalid hostname or IP address: '{raw_target}'")
        return t


def _detect_local_ip(remote_ip: str) -> str:
    try:
        addr = ipaddress.ip_address(remote_ip)
        family = socket.AF_INET6 if addr.version == 6 else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.connect((remote_ip, 80))
            return str(s.getsockname()[0])
    except Exception:
        return "127.0.0.1"


def _run_icmp_ping(ip_str: str) -> dict[str, Any]:
    is_win = platform.system().lower().startswith("win")
    cmd = ["ping", "-n", "3", "-w", "1200", ip_str] if is_win else ["ping", "-c", "3", "-W", "2", ip_str]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=8,
        )
        out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        rtts = [float(m) for m in re.findall(r"(?:time|temps)[=<]\s*(\d+(?:\.\d+)?)\s*ms", out, flags=re.IGNORECASE)]
        if not rtts and re.search(r"(?:time|temps)<\s*1\s*ms", out, flags=re.IGNORECASE):
            rtts = [0.5]
        loss_match = re.search(r"(\d+)%\s*(?:loss|perte)", out, flags=re.IGNORECASE)
        loss_pct = int(loss_match.group(1)) if loss_match else (0 if proc.returncode == 0 else 100)
        reachable = proc.returncode == 0 or len(rtts) > 0
        avg_rtt = round(sum(rtts) / len(rtts), 2) if rtts else None
        return {
            "reachable": reachable,
            "avg_rtt_ms": avg_rtt,
            "packet_loss_pct": loss_pct,
            "samples_ms": rtts,
        }
    except Exception as exc:
        return {"reachable": False, "avg_rtt_ms": None, "packet_loss_pct": 100, "samples_ms": [], "error": str(exc)}


def _probe_tcp_port(ip_str: str, host_label: str, port: int) -> dict[str, Any]:
    t0 = time.perf_counter()
    details = ""
    try:
        with socket.create_connection((ip_str, port), timeout=1.5) as sock:
            rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            if port in {443, 8443}:
                try:
                    ctx = ssl.create_default_context()
                    with ctx.wrap_socket(sock, server_hostname=host_label) as ssock:
                        cert = ssock.getpeercert() or {}
                        subj = dict(x[0] for x in cert.get("subject", ()))
                        cn = subj.get("commonName")
                        if cn:
                            details = f"TLS CN={cn}"
                except Exception:
                    details = "TLS handshake attempted"
            else:
                try:
                    sock.settimeout(0.4)
                    banner = sock.recv(128)
                    if banner:
                        details = banner.decode("utf-8", errors="replace").strip()[:60]
                except Exception:
                    pass
            return {"port": port, "status": "open", "rtt_ms": rtt_ms, "details": details or "TCP handshake succeeded"}
    except (TimeoutError, socket.timeout):
        return {"port": port, "status": "closed_or_filtered", "rtt_ms": None, "details": "Timed out"}
    except OSError as exc:
        return {"port": port, "status": "closed_or_filtered", "rtt_ms": None, "details": exc.strerror or "Connection refused"}


def probe_destination(
    db: Session,
    target: str,
    ports: list[int] | None = None,
    record_flow: bool = True,
    imported_by: int | None = None,
) -> dict[str, Any]:
    """Resolve DNS, ping, probe TCP ports, and optionally record communication flows."""
    clean_target = _sanitize_target(target)
    validated_ports = [p for p in (ports or [80, 443, 22, 53]) if 1 <= int(p) <= 65535][:20]
    if not validated_ports:
        validated_ports = [80, 443, 22, 53]

    resolved_ips: list[str] = []
    try:
        infos = socket.getaddrinfo(clean_target, None)
        for info in infos:
            ip_val = info[4][0].split("%", 1)[0]
            if ip_val not in resolved_ips:
                resolved_ips.append(ip_val)
    except socket.gaierror as exc:
        raise ValueError(f"DNS resolution failed for '{clean_target}': {exc}") from exc

    primary_ip = resolved_ips[0]
    reverse_dns: str | None = None
    try:
        reverse_dns = socket.gethostbyaddr(primary_ip)[0]
    except Exception:
        reverse_dns = None

    local_ip = _detect_local_ip(primary_ip)
    icmp = _run_icmp_ping(primary_ip)
    port_results = [_probe_tcp_port(primary_ip, clean_target, int(p)) for p in validated_ports]

    recorded_flows = 0
    if record_flow:
        now = datetime.now(timezone.utc)
        flows_to_save: list[NormalizedFlow] = []
        for pr in port_results:
            is_open = pr["status"] == "open"
            flows_to_save.append(
                NormalizedFlow(
                    flow_id=str(uuid.uuid4()),
                    src_ip=local_ip,
                    dst_ip=primary_ip,
                    src_port=0,
                    dst_port=pr["port"],
                    protocol="TCP",
                    application=clean_target if clean_target != primary_ip else reverse_dns,
                    bytes_count=1024 if is_open else 180,
                    packets_count=6 if is_open else 2,
                    start_time=now,
                    end_time=now,
                    duration_ms=pr["rtt_ms"] or 1.0,
                    tcp_flags="SA" if is_open else "S",
                    exporter_id="local-host",
                    data_source="active_probe",
                )
            )
        ingest_res = ingest_flows(
            db=db,
            flows=flows_to_save,
            source_name="destination-probe",
            fmt="active_probe",
            filename=f"probe_{clean_target}",
            is_demo=False,
            imported_by=imported_by,
        )
        recorded_flows = ingest_res["records_imported"]

    result = {
        "target": target,
        "clean_target": clean_target,
        "local_ip": local_ip,
        "resolved_ip": primary_ip,
        "all_resolved_ips": resolved_ips,
        "reverse_dns": reverse_dns,
        "icmp": icmp,
        "ports": port_results,
        "open_ports_count": sum(1 for p in port_results if p["status"] == "open"),
        "recorded_flows": recorded_flows,
        "probed_at": datetime.now(timezone.utc).isoformat(),
    }
    PROBE_HISTORY.appendleft(result)
    return result


def get_probe_history() -> list[dict[str, Any]]:
    """Return recent destination communication probes."""
    return list(PROBE_HISTORY)
