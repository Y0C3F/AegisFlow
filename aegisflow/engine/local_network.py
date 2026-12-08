"""Local Network Interface Inspector (Wi-Fi/Ethernet/VPN) & LAN Device Discovery."""

from __future__ import annotations

import ipaddress
import platform
import re
import socket
import subprocess
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any

import psutil
from sqlalchemy.orm import Session

from aegisflow.engine.flow_engine import ingest_flows
from aegisflow.parsers.normalization import NormalizedFlow

# Common MAC OUI prefixes (first 3 octets uppercase colon-separated)
OUI_VENDORS: dict[str, str] = {
    "00:0C:29": "VMware",
    "00:50:56": "VMware",
    "08:00:27": "VirtualBox",
    "00:15:5D": "Microsoft Hyper-V",
    "DC:A6:32": "Raspberry Pi",
    "B8:27:EB": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi",
    "00:1A:2B": "Ayecom / Cisco",
    "00:1B:63": "Apple",
    "3C:22:FB": "Apple",
    "F0:18:98": "Apple",
    "AC:DE:48": "Apple",
    "00:1E:68": "Intel",
    "3C:97:0E": "Intel",
    "D8:BB:C1": "Micro-Star / Intel",
    "50:C7:BF": "TP-Link",
    "B0:BE:76": "TP-Link",
    "C0:25:E9": "TP-Link",
    "E8:48:B8": "TP-Link",
    "00:24:D7": "Intel Corporate",
    "78:8A:20": "Ubiquiti",
    "FC:EC:DA": "Ubiquiti",
    "24:5A:4C": "Ubiquiti",
    "00:18:0A": "Cisco Meraki",
    "00:17:88": "Philips Hue",
    "28:6C:07": "Xiaomi",
    "64:09:80": "Xiaomi",
    "00:25:90": "Super Micro",
    "18:DB:F2": "Dell",
    "F8:BC:12": "Dell",
    "3C:D9:2B": "HP",
    "94:57:A5": "HP",
    "00:21:CC": "Lenovo",
    "28:D2:44": "Lenovo",
    "04:D9:F5": "ASUS",
    "2C:FD:A1": "ASUS",
    "00:14:BF": "Linksys",
    "20:4E:7F": "Netgear",
    "A0:40:A0": "Netgear",
    "B0:39:56": "Netgear",
    "D8:07:B6": "TP-Link",
    "24:0A:C4": "Espressif IoT",
    "30:AE:A4": "Espressif IoT",
    "A4:CF:12": "Espressif IoT",
    "4C:11:BF": "Samsung",
    "8C:77:12": "Samsung",
    "00:0E:C6": "ASIX / Realtek",
    "00:E0:4C": "Realtek",
    "D4:3D:7E": "Micro-Star",
    "B4:2E:99": "Giga-Byte",
}


def _classify_interface(name: str) -> str:
    low = name.lower()
    if "loopback" in low or low == "lo":
        return "Loopback"
    if any(k in low for k in ("wi-fi", "wifi", "wlan", "wireless", "airport")):
        return "Wi-Fi"
    if any(k in low for k in ("vpn", "tun", "tap", "wireguard", "tailscale", "zerotier", "hyper-v", "vethernet", "vmware", "virtualbox", "docker", "wsl")):
        return "VPN / Virtual"
    return "Ethernet"


def _get_windows_wifi_info() -> dict[str, Any] | None:
    if not platform.system().lower().startswith("win"):
        return None
    try:
        proc = subprocess.run(
            ["netsh", "wlan", "show", "interfaces"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=4,
        )
        out = proc.stdout or ""
        if "SSID" not in out:
            return None

        def _grab(pattern: str) -> str | None:
            m = re.search(pattern, out, flags=re.IGNORECASE | re.MULTILINE)
            return m.group(1).strip() if m else None

        ssid = _grab(r"^\s*SSID\s*:\s*(.+)$")
        if not ssid:
            return None
        return {
            "ssid": ssid,
            "bssid": _grab(r"^\s*(?:BSSID|AP BSSID)\s*:\s*(.+)$"),
            "state": _grab(r"^\s*(?:State|État)\s*:\s*(.+)$"),
            "radio_type": _grab(r"^\s*(?:Radio type|Type de radio)\s*:\s*(.+)$"),
            "signal_pct": _grab(r"^\s*(?:Signal)\s*:\s*(\d+%)"),
            "rx_mbps": _grab(r"^\s*(?:Receive rate|Réception)\s*\(Mbps\)\s*:\s*([\d.]+)"),
            "tx_mbps": _grab(r"^\s*(?:Transmit rate|Transmission)\s*\(Mbps\)\s*:\s*([\d.]+)"),
        }
    except Exception:
        return None


def _get_default_gateway() -> str | None:
    try:
        if platform.system().lower().startswith("win"):
            proc = subprocess.run(
                ["route", "print", "0.0.0.0"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=4,
            )
            m = re.search(r"0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)", proc.stdout or "")
            return m.group(1) if m else None
        proc = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True, timeout=4)
        m = re.search(r"default via (\S+)", proc.stdout or "")
        return m.group(1) if m else None
    except Exception:
        return None


def get_local_interfaces() -> dict[str, Any]:
    """Inspect all network adapters, connection types (Wi-Fi/Ethernet/VPN), gateway, and Wi-Fi link stats."""
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    io_map = psutil.net_io_counters(pernic=True)

    interfaces: list[dict[str, Any]] = []
    primary_subnet: str | None = None
    primary_ip: str | None = None
    primary_type: str | None = None

    for name, addr_list in addrs.items():
        st = stats.get(name)
        io = io_map.get(name)
        conn_type = _classify_interface(name)
        ipv4 = None
        netmask = None
        mac = None
        cidr = None

        for a in addr_list:
            if a.family == socket.AF_INET and not a.address.startswith("127."):
                ipv4 = a.address
                netmask = a.netmask
                if ipv4 and netmask:
                    try:
                        cidr = str(ipaddress.IPv4Network(f"{ipv4}/{netmask}", strict=False))
                    except ValueError:
                        cidr = f"{ipv4}/24"
            elif hasattr(psutil, "AF_LINK") and a.family == psutil.AF_LINK:
                mac = a.address.replace("-", ":").upper()

        is_up = bool(st.isup) if st else False
        speed_mbps = int(st.speed) if (st and st.speed) else 0

        if is_up and ipv4 and not ipv4.startswith("169.254.") and conn_type in {"Wi-Fi", "Ethernet"} and primary_subnet is None:
            primary_ip = ipv4
            primary_type = conn_type
            try:
                net = ipaddress.IPv4Network(cidr or f"{ipv4}/24", strict=False)
                primary_subnet = str(net) if net.prefixlen >= 24 else str(ipaddress.IPv4Network(f"{ipv4}/24", strict=False))
            except ValueError:
                primary_subnet = str(ipaddress.IPv4Network(f"{ipv4}/24", strict=False))

        interfaces.append(
            {
                "name": name,
                "connection_type": conn_type,
                "is_up": is_up,
                "speed_mbps": speed_mbps,
                "ipv4": ipv4,
                "cidr": cidr,
                "mac": mac,
                "bytes_sent": int(io.bytes_sent) if io else 0,
                "bytes_recv": int(io.bytes_recv) if io else 0,
            }
        )

    interfaces.sort(key=lambda x: (not x["is_up"], x["connection_type"] == "Loopback", x["name"]))
    return {
        "hostname": socket.gethostname(),
        "os": f"{platform.system()} {platform.release()}",
        "default_gateway": _get_default_gateway(),
        "primary_ip": primary_ip,
        "primary_type": primary_type,
        "primary_subnet": primary_subnet or "192.168.1.0/24",
        "wifi": _get_windows_wifi_info(),
        "interfaces": interfaces,
    }


def _read_arp_table() -> dict[str, str]:
    arp_map: dict[str, str] = {}
    try:
        proc = subprocess.run(["arp", "-a"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=4)
        for line in (proc.stdout or "").splitlines():
            m = re.search(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})", line)
            if m:
                arp_map[m.group(1)] = m.group(2).replace("-", ":").upper()
    except Exception:
        pass
    return arp_map


def _lookup_vendor(mac: str | None) -> str:
    if not mac:
        return "Unknown"
    prefix = mac[:8].upper()
    return OUI_VENDORS.get(prefix, "Unknown")


def _quick_ping_host(ip_str: str) -> tuple[str, bool, float | None]:
    is_win = platform.system().lower().startswith("win")
    cmd = ["ping", "-n", "1", "-w", "350", ip_str] if is_win else ["ping", "-c", "1", "-W", "1", ip_str]
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=1.5)
        out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        m = re.search(r"(?:time|temps)[=<]\s*(\d+(?:\.\d+)?)\s*ms", out, flags=re.IGNORECASE)
        if m:
            return ip_str, True, round(float(m.group(1)), 2)
        if re.search(r"(?:time|temps)<\s*1\s*ms", out, flags=re.IGNORECASE):
            return ip_str, True, 0.5
        if proc.returncode == 0:
            return ip_str, True, round((time.perf_counter() - t0) * 1000.0, 2)
        return ip_str, False, None
    except Exception:
        return ip_str, False, None


def _scan_common_ports(ip_str: str) -> list[int]:
    open_ports: list[int] = []
    for port in (80, 443, 22, 445, 3389, 53, 9100):
        try:
            with socket.create_connection((ip_str, port), timeout=0.35):
                open_ports.append(port)
        except OSError:
            pass
    return open_ports


def _classify_device(ip_str: str, gateway: str | None, ports: list[int], vendor: str) -> str:
    if gateway and ip_str == gateway:
        return "Router / Gateway"
    if 9100 in ports:
        return "Printer"
    if 445 in ports or 3389 in ports:
        return "Windows PC"
    if 22 in ports:
        return "Linux / Server"
    if 80 in ports or 443 in ports:
        return "Web / IoT Device"
    if vendor != "Unknown":
        return f"{vendor} Device"
    return "Network Host"


def discover_local_network(
    db: Session,
    subnet: str | None = None,
    imported_by: int | None = None,
) -> dict[str, Any]:
    """Sweep the local subnet (max /24) to discover live devices, MACs, vendors, hostnames, and open ports."""
    info = get_local_interfaces()
    target_cidr = (subnet or info["primary_subnet"]).strip()
    net = ipaddress.IPv4Network(target_cidr, strict=False)
    if net.prefixlen < 24:
        base_ip = info["primary_ip"] or str(net.network_address)
        net = ipaddress.IPv4Network(f"{base_ip}/24", strict=False)

    hosts = [str(h) for h in net.hosts()]
    with ThreadPoolExecutor(max_workers=64) as pool:
        ping_results = list(pool.map(_quick_ping_host, hosts))

    arp_table = _read_arp_table()
    live_ips = {ip: rtt for ip, ok, rtt in ping_results if ok}
    # Also include ARP-known IPs within this subnet
    for ip_str in arp_table:
        try:
            if ipaddress.IPv4Address(ip_str) in net and ip_str not in live_ips:
                live_ips[ip_str] = None
        except ValueError:
            pass

    def _enrich_host(ip_str: str) -> dict[str, Any]:
        rtt = live_ips[ip_str]
        mac = arp_table.get(ip_str)
        vendor = _lookup_vendor(mac)
        hostname = None
        try:
            hostname = socket.gethostbyaddr(ip_str)[0]
        except Exception:
            pass
        ports = _scan_common_ports(ip_str) if rtt is not None else []
        dev_type = _classify_device(ip_str, info["default_gateway"], ports, vendor)
        return {
            "ip": ip_str,
            "hostname": hostname,
            "mac": mac,
            "vendor": vendor,
            "device_type": dev_type,
            "reachable": rtt is not None,
            "rtt_ms": rtt,
            "open_ports": ports,
            "is_self": ip_str == info["primary_ip"],
            "is_gateway": ip_str == info["default_gateway"],
        }

    ordered_ips = sorted(live_ips.keys(), key=lambda x: ipaddress.IPv4Address(x))
    with ThreadPoolExecutor(max_workers=min(24, max(1, len(ordered_ips)))) as pool:
        devices = list(pool.map(_enrich_host, ordered_ips))

    local_ip = info["primary_ip"] or "127.0.0.1"
    now = datetime.now(timezone.utc)
    flows_to_save = [
        NormalizedFlow(
            flow_id=str(uuid.uuid4()),
            src_ip=local_ip,
            dst_ip=d["ip"],
            src_port=0,
            dst_port=d["open_ports"][0] if d["open_ports"] else 0,
            protocol="TCP" if d["open_ports"] else "ICMP",
            application=d["hostname"] or d["device_type"],
            bytes_count=512,
            packets_count=2,
            start_time=now,
            end_time=now,
            duration_ms=d["rtt_ms"] or 1.0,
            exporter_id="local-discovery",
            data_source="local_discovery",
        )
        for d in devices
        if d["ip"] != local_ip
    ]
    if flows_to_save:
        ingest_flows(
            db=db,
            flows=flows_to_save,
            source_name="local-network-discovery",
            fmt="local_discovery",
            filename=f"lan_{net}",
            is_demo=False,
            imported_by=imported_by,
        )

    return {
        "subnet": str(net),
        "hosts_scanned": len(hosts),
        "devices_found": len(devices),
        "default_gateway": info["default_gateway"],
        "primary_ip": info["primary_ip"],
        "devices": devices,
    }
