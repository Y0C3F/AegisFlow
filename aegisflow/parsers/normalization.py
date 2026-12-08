"""Shared NormalizedFlow model supporting IPv4, IPv6, IANA protocols, and sampling."""

from __future__ import annotations

import ipaddress
import uuid
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field, field_validator, model_validator

IANA_PROTOCOL_MAP: dict[str, str] = {
    "1": "ICMP",
    "6": "TCP",
    "17": "UDP",
    "47": "GRE",
    "50": "ESP",
    "51": "AH",
    "58": "ICMPv6",
    "132": "SCTP",
    "icmp": "ICMP",
    "tcp": "TCP",
    "udp": "UDP",
    "icmpv6": "ICMPv6",
    "gre": "GRE",
    "esp": "ESP",
}


class NormalizedFlow(BaseModel):
    """Canonical network flow record shared across CLI, collectors, parsers, and Web API."""

    flow_id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    src_ip: str
    dst_ip: str
    src_port: int = Field(default=0, ge=0, le=65535)
    dst_port: int = Field(default=0, ge=0, le=65535)
    protocol: str
    application: str | None = None
    bytes_count: int = Field(..., ge=0)
    packets_count: int = Field(..., ge=1)
    start_time: datetime
    end_time: datetime
    duration_ms: float = Field(default=0.0, ge=0.0)
    tcp_flags: str | None = None
    src_interface: int | str | None = None
    dst_interface: int | str | None = None
    exporter_id: str | None = None
    data_source: str = Field(default="csv")
    sampling_rate: int = Field(default=1, ge=1)
    is_sampled: bool = Field(default=False)
    import_timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    raw_metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("src_ip", "dst_ip", mode="before")
    @classmethod
    def normalize_ip(cls, value: str) -> str:
        """Validate and canonicalize IPv4 or IPv6 addresses."""
        return str(ipaddress.ip_address(str(value).strip()))

    @field_validator("protocol", mode="before")
    @classmethod
    def normalize_protocol(cls, value: str | int) -> str:
        """Normalize IANA protocol numbers or names to canonical uppercase strings."""
        key = str(value).strip().lower()
        return IANA_PROTOCOL_MAP.get(key, str(value).strip().upper())

    @field_validator("start_time", "end_time", "import_timestamp", mode="before")
    @classmethod
    def ensure_utc(cls, value: datetime | str) -> datetime:
        """Ensure timestamps are timezone-aware UTC."""
        if isinstance(value, str):
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        else:
            dt = value
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)

    @model_validator(mode="after")
    def compute_duration_and_sampling(self) -> NormalizedFlow:
        if self.end_time < self.start_time:
            self.end_time = self.start_time
        if self.duration_ms == 0.0:
            self.duration_ms = round((self.end_time - self.start_time).total_seconds() * 1000.0, 2)
        if self.sampling_rate > 1:
            self.is_sampled = True
        return self
