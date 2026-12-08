"""Input validation for IPv4/IPv6 addresses, CIDRs, ports, and uploads."""

from __future__ import annotations

import ipaddress
import re

from aegisflow.core.exceptions import ValidationError


def validate_ip(value: str) -> str:
    """Validate and return canonical IPv4 or IPv6 string."""
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as exc:
        raise ValidationError(f"Invalid IP address '{value}': {exc}") from exc


def validate_cidr(value: str) -> str:
    """Validate and return canonical IPv4 or IPv6 CIDR string."""
    try:
        return str(ipaddress.ip_network(value.strip(), strict=False))
    except ValueError as exc:
        raise ValidationError(f"Invalid CIDR '{value}': {exc}") from exc


def validate_port(port: int) -> int:
    """Validate TCP/UDP port number (0-65535)."""
    if not isinstance(port, int) or port < 0 or port > 65535:
        raise ValidationError(f"Port must be between 0 and 65535, got '{port}'.")
    return port


def sanitize_filename(name: str, fallback: str = "upload") -> str:
    """Sanitize a filename to prevent path traversal."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", (name or "").strip()).strip("._")
    return cleaned or fallback
