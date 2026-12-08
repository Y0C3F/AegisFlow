"""Thread-safe UDP NetFlow v5 / NetFlow v9 / IPFIX background collector manager."""

from __future__ import annotations

import socket
import threading
from datetime import datetime, timezone
from typing import Any

from aegisflow.collectors.ipfix import IPFIXDecoder
from aegisflow.collectors.netflow_v5 import parse_netflow_v5_packet
from aegisflow.collectors.netflow_v9 import NetFlowV9Decoder
from aegisflow.core.logging import get_logger
from aegisflow.database.database import SessionLocal
from aegisflow.engine.flow_engine import ingest_flows

logger = get_logger("aegisflow.collectors.udp")

VALID_COLLECTOR_PROTOCOLS = {"netflow_v5", "netflow_v9", "ipfix"}


class UDPCollectorManager:
    """Manages a background UDP listener for NetFlow v5, NetFlow v9, and IPFIX packets."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._sock: socket.socket | None = None
        self._running = False
        self._protocol = "netflow_v5"
        self._host = "127.0.0.1"
        self._port = 2055
        self._packets_received = 0
        self._flows_ingested = 0
        self._last_error: str | None = None
        self._started_at: str | None = None

    def start(self, protocol: str = "netflow_v5", host: str = "127.0.0.1", port: int = 2055) -> dict[str, Any]:
        proto = protocol.lower().strip()
        if proto not in VALID_COLLECTOR_PROTOCOLS:
            raise ValueError(f"Unsupported collector protocol '{protocol}'. Choose from {sorted(VALID_COLLECTOR_PROTOCOLS)}")
        if port < 1 or port > 65535:
            raise ValueError(f"Invalid UDP port: {port}")

        with self._lock:
            if self._running:
                return self.status()

            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(0.5)
            sock.bind((host, port))

            self._stop_event.clear()
            self._sock = sock
            self._protocol = proto
            self._host = host
            self._port = port
            self._last_error = None
            self._started_at = datetime.now(timezone.utc).isoformat()
            self._running = True

            self._thread = threading.Thread(target=self._listen_loop, name="aegisflow-udp-collector", daemon=True)
            self._thread.start()
            logger.info("Started %s UDP collector on %s:%s", proto, host, port)
            return self.status()

    def stop(self) -> dict[str, Any]:
        with self._lock:
            self._stop_event.set()
            if self._sock is not None:
                try:
                    self._sock.close()
                except OSError:
                    pass
                self._sock = None
            thread = self._thread
            self._thread = None
            self._running = False

        if thread and thread.is_alive():
            thread.join(timeout=2.0)
        logger.info("Stopped UDP collector.")
        return self.status()

    def status(self) -> dict[str, Any]:
        return {
            "running": self._running,
            "protocol": self._protocol,
            "host": self._host,
            "port": self._port,
            "packets_received": self._packets_received,
            "flows_ingested": self._flows_ingested,
            "last_error": self._last_error,
            "started_at": self._started_at,
        }

    def _listen_loop(self) -> None:
        v9_decoder = NetFlowV9Decoder()
        ipfix_decoder = IPFIXDecoder()
        while not self._stop_event.is_set():
            sock = self._sock
            if sock is None:
                break
            try:
                data, addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break

            exporter_ip = addr[0]
            self._packets_received += 1
            try:
                if self._protocol == "netflow_v5":
                    flows = parse_netflow_v5_packet(data, exporter_ip=exporter_ip)
                elif self._protocol == "netflow_v9":
                    flows, _ = v9_decoder.parse_packet(data, exporter_ip=exporter_ip)
                else:
                    flows, _ = ipfix_decoder.parse_packet(data, exporter_ip=exporter_ip)

                if flows:
                    db = SessionLocal()
                    try:
                        ingest_flows(
                            db=db,
                            flows=flows,
                            source_name=f"udp-{self._protocol}",
                            fmt=self._protocol,
                            filename=f"udp://{self._host}:{self._port}",
                            is_demo=False,
                        )
                        self._flows_ingested += len(flows)
                    finally:
                        db.close()
            except Exception as exc:
                self._last_error = str(exc)


udp_collector_manager = UDPCollectorManager()
