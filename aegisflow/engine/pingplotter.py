"""PingPlotter-style continuous multi-hop route & latency/jitter/loss monitor."""

from __future__ import annotations

import ipaddress
import platform
import re
import socket
import subprocess
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any

from aegisflow.core.logging import get_logger

logger = get_logger("aegisflow.engine.pingplotter")
_HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9.-]{1,253}$")
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _sanitize_target(raw_target: str) -> str:
    t = raw_target.strip()
    t = re.sub(r"^https?://", "", t, flags=re.IGNORECASE)
    t = t.split("/", 1)[0].split("?", 1)[0]
    if ":" in t and not t.startswith("["):
        try:
            ipaddress.ip_address(t)
        except ValueError:
            t = t.rsplit(":", 1)[0]
    t = t.strip("[] ")
    if not t:
        raise ValueError("Target IP or hostname is required")
    try:
        return str(ipaddress.ip_address(t))
    except ValueError:
        if not _HOSTNAME_RE.match(t):
            raise ValueError(f"Invalid target '{raw_target}'")
        return t


def _ping_once(ip_str: str) -> tuple[bool, float | None]:
    if not ip_str or ip_str == "*":
        return False, None
    is_win = platform.system().lower().startswith("win")
    cmd = ["ping", "-n", "1", "-w", "800", ip_str] if is_win else ["ping", "-c", "1", "-W", "1", ip_str]
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=2.5,
        )
        out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        match = re.search(r"(?:time|temps)[=<]\s*(\d+(?:\.\d+)?)\s*ms", out, flags=re.IGNORECASE)
        if match:
            return True, round(float(match.group(1)), 2)
        if re.search(r"(?:time|temps)<\s*1\s*ms", out, flags=re.IGNORECASE):
            return True, 0.5
        if proc.returncode == 0:
            return True, round((time.perf_counter() - t0) * 1000.0, 2)
        return False, None
    except Exception:
        return False, None


def _reverse_dns(ip_str: str) -> str | None:
    if not ip_str or ip_str == "*":
        return None
    try:
        return socket.gethostbyaddr(ip_str)[0]
    except Exception:
        return None


def _discover_route(resolved_ip: str, max_hops: int = 20) -> list[dict[str, Any]]:
    is_win = platform.system().lower().startswith("win")
    cmd = ["tracert", "-d", "-h", str(max_hops), "-w", "500", resolved_ip] if is_win else [
        "traceroute", "-n", "-m", str(max_hops), "-w", "1", resolved_ip
    ]
    hops: list[dict[str, Any]] = []
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=25,
        )
        for line in (proc.stdout or "").splitlines():
            m_hop = re.match(r"^\s*(\d{1,2})\s+(.+)$", line)
            if not m_hop:
                continue
            hop_num = int(m_hop.group(1))
            rest = m_hop.group(2)
            ips = _IP_RE.findall(rest)
            hop_ip = ips[0] if ips else "*"
            hops.append({"hop": hop_num, "ip": hop_ip, "hostname": None})
            if hop_ip == resolved_ip:
                break
    except Exception as exc:
        logger.warning("Route discovery fallback for %s: %s", resolved_ip, exc)

    if not hops:
        hops = [{"hop": 1, "ip": resolved_ip, "hostname": None}]
    elif hops[-1]["ip"] != resolved_ip:
        hops.append({"hop": len(hops) + 1, "ip": resolved_ip, "hostname": None})

    unique_ips = [h["ip"] for h in hops if h["ip"] != "*"]
    if unique_ips:
        with ThreadPoolExecutor(max_workers=min(10, len(unique_ips))) as pool:
            names = dict(zip(unique_ips, pool.map(_reverse_dns, unique_ips)))
        for h in hops:
            h["hostname"] = names.get(h["ip"])
    return hops


class PingPlotterManager:
    """Thread-safe continuous PingPlotter route & latency monitor."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._running = False
        self._phase = "idle"
        self._target = ""
        self._resolved_ip = ""
        self._interval_sec = 2.0
        self._max_hops = 20
        self._started_at: str | None = None
        self._sample_count = 0
        self._hops: list[dict[str, Any]] = []

    def start(self, target: str, interval_sec: float = 2.0, max_hops: int = 20) -> dict[str, Any]:
        clean = _sanitize_target(target)
        try:
            resolved_ip = socket.getaddrinfo(clean, None, socket.AF_INET)[0][4][0]
        except Exception:
            try:
                resolved_ip = socket.getaddrinfo(clean, None)[0][4][0].split("%", 1)[0]
            except socket.gaierror as exc:
                raise ValueError(f"DNS resolution failed for '{clean}': {exc}") from exc

        self.stop()
        interval = max(1.0, min(float(interval_sec), 10.0))
        mhops = max(1, min(int(max_hops), 30))

        with self._lock:
            self._stop_event.clear()
            self._running = True
            self._phase = "tracing_route"
            self._target = clean
            self._resolved_ip = resolved_ip
            self._interval_sec = interval
            self._max_hops = mhops
            self._started_at = datetime.now(timezone.utc).isoformat()
            self._sample_count = 0
            self._hops = []
            self._thread = threading.Thread(
                target=self._trace_and_monitor_loop,
                args=(resolved_ip, mhops, interval),
                name="aegisflow-pingplotter",
                daemon=True,
            )
            self._thread.start()
        return self.status()

    def stop(self) -> dict[str, Any]:
        with self._lock:
            self._stop_event.set()
            thread = self._thread
            self._thread = None
            self._running = False
            if self._phase != "idle":
                self._phase = "stopped"
        if thread and thread.is_alive():
            thread.join(timeout=3.0)
        return self.status()

    def _compute_quality(self, hops_list: list[dict[str, Any]]) -> dict[str, Any]:
        if not hops_list:
            return {"score": None, "label": "Pending"}
        final = next((h for h in reversed(hops_list) if h["ip"] != "*" and h["sent"] > 0), None)
        if not final:
            return {"score": 0, "label": "Unreachable"}
        avg = final["avg_ms"] or 0.0
        jitter = final["jitter_ms"] or 0.0
        loss = final["loss_pct"] or 0.0
        score = max(0, min(100, int(round(100 - loss * 2.2 - max(0.0, avg - 20.0) * 0.25 - jitter * 0.8))))
        label = "Excellent" if score >= 85 else ("Good" if score >= 70 else ("Fair" if score >= 50 else "Poor"))
        return {"score": score, "label": label}

    def status(self) -> dict[str, Any]:
        with self._lock:
            serialized_hops = [
                {
                    "hop": h["hop"],
                    "ip": h["ip"],
                    "hostname": h["hostname"],
                    "sent": h["sent"],
                    "lost": h["lost"],
                    "loss_pct": h["loss_pct"],
                    "cur_ms": h["cur_ms"],
                    "avg_ms": h["avg_ms"],
                    "min_ms": h["min_ms"],
                    "max_ms": h["max_ms"],
                    "jitter_ms": h["jitter_ms"],
                    "history": list(h["history"]),
                }
                for h in self._hops
            ]
            return {
                "running": self._running,
                "phase": self._phase,
                "target": self._target,
                "resolved_ip": self._resolved_ip,
                "interval_sec": self._interval_sec,
                "started_at": self._started_at,
                "sample_count": self._sample_count,
                "quality": self._compute_quality(serialized_hops),
                "hops": serialized_hops,
            }

    def _trace_and_monitor_loop(self, resolved_ip: str, max_hops: int, interval: float) -> None:
        discovered = _discover_route(resolved_ip, max_hops=max_hops)
        if self._stop_event.is_set():
            return

        with self._lock:
            self._hops = [
                {
                    "hop": h["hop"],
                    "ip": h["ip"],
                    "hostname": h["hostname"],
                    "sent": 0,
                    "lost": 0,
                    "loss_pct": 0.0,
                    "cur_ms": None,
                    "avg_ms": None,
                    "min_ms": None,
                    "max_ms": None,
                    "jitter_ms": 0.0,
                    "_rtts": deque(maxlen=120),
                    "history": deque(maxlen=120),
                }
                for h in discovered
            ]
            self._phase = "monitoring"

        while not self._stop_event.is_set():
            with self._lock:
                ips_to_ping = [h["ip"] for h in self._hops]

            if ips_to_ping:
                with ThreadPoolExecutor(max_workers=min(20, len(ips_to_ping))) as pool:
                    results = list(pool.map(_ping_once, ips_to_ping))
            else:
                results = []

            ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
            with self._lock:
                self._sample_count += 1
                for h, (ok, rtt) in zip(self._hops, results):
                    if h["ip"] == "*":
                        h["sent"] += 1
                        h["lost"] += 1
                        h["loss_pct"] = 100.0
                        h["history"].append({"ts": ts, "rtt_ms": None, "lost": True})
                        continue
                    h["sent"] += 1
                    if ok and rtt is not None:
                        h["cur_ms"] = rtt
                        h["_rtts"].append(rtt)
                        rtts_list = list(h["_rtts"])
                        h["avg_ms"] = round(sum(rtts_list) / len(rtts_list), 2)
                        h["min_ms"] = round(min(rtts_list), 2)
                        h["max_ms"] = round(max(rtts_list), 2)
                        if len(rtts_list) > 1:
                            diffs = [abs(rtts_list[i] - rtts_list[i - 1]) for i in range(1, len(rtts_list))]
                            h["jitter_ms"] = round(sum(diffs) / len(diffs), 2)
                        h["history"].append({"ts": ts, "rtt_ms": rtt, "lost": False})
                    else:
                        h["lost"] += 1
                        h["cur_ms"] = None
                        h["history"].append({"ts": ts, "rtt_ms": None, "lost": True})
                    h["loss_pct"] = round((h["lost"] / h["sent"]) * 100.0, 1)

            if self._stop_event.wait(interval):
                break


pingplotter_manager = PingPlotterManager()
