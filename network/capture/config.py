"""Configuration loader and validation for the capture pipeline."""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

from .utils import normalize_mac

DEFAULT_CONFIG_PATH = Path(__file__).parent / "config.yaml"
DEFAULT_API_URL = "http://127.0.0.1:8000"
VALID_API_MODES = ("trinetra", "legacy")


@dataclass
class TrustedDevice:
    mac: str
    name: str = ""


@dataclass
class Thresholds:
    port_scan_ports: int = 20
    port_scan_window_seconds: float = 10.0
    alert_cooldown_seconds: float = 10.0
    traffic_window_seconds: float = 5.0
    scan_interval_seconds: float = 30.0
    api_buffer_size: int = 1000
    api_timeout_seconds: float = 3.0
    api_retry_interval_seconds: float = 5.0


@dataclass
class Config:
    interface: str = "auto"
    subnet: str = "192.168.137.0/24"
    gateway_ip: str = "192.168.137.1"
    gateway_mac: str = ""
    trusted_devices: list[TrustedDevice] = field(default_factory=list)
    thresholds: Thresholds = field(default_factory=Thresholds)
    live_backup_pcap: str = "recordings/live_backup.pcap"
    api_url: str = DEFAULT_API_URL
    api_mode: str = "trinetra"

    @property
    def api_host_and_port(self) -> tuple[set[str], int]:
        """Return (possible_ips_for_api_host, port) so we can ignore our own API traffic."""
        parsed = urlparse(self.api_url if "://" in self.api_url else f"http://{self.api_url}")
        host = (parsed.hostname or "localhost").lower()
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        hosts = {host}
        if host in ("localhost", "127.0.0.1", "::1"):
            hosts.update({"127.0.0.1", "::1", "localhost"})
        return hosts, port

    @property
    def trusted_mac_set(self) -> set[str]:
        """Lowercase normalized MACs listed in trusted_devices (inventory only)."""
        return {normalize_mac(d.mac) for d in self.trusted_devices if d.mac}


def load_config(
    path: str | Path | None = None,
    api_url_override: str | None = None,
    api_mode_override: str | None = None,
) -> Config:
    """Load YAML configuration and merge with API_URL / API_MODE environment variables."""
    cfg_path = Path(path) if path else DEFAULT_CONFIG_PATH
    raw: dict[str, Any] = {}
    if cfg_path.exists():
        with cfg_path.open("r", encoding="utf-8") as f:
            loaded = yaml.safe_load(f) or {}
            if not isinstance(loaded, dict):
                raise ValueError(f"Config file {cfg_path} must contain a YAML mapping.")
            raw = loaded
    elif path is not None:
        raise FileNotFoundError(f"Config file not found: {cfg_path}")

    raw_thresh = raw.get("thresholds") or {}
    thresholds = Thresholds(
        port_scan_ports=int(raw_thresh.get("port_scan_ports", 20)),
        port_scan_window_seconds=float(raw_thresh.get("port_scan_window_seconds", 10.0)),
        alert_cooldown_seconds=float(raw_thresh.get("alert_cooldown_seconds", 10.0)),
        traffic_window_seconds=float(raw_thresh.get("traffic_window_seconds", 5.0)),
        scan_interval_seconds=float(raw_thresh.get("scan_interval_seconds", 30.0)),
        api_buffer_size=int(raw_thresh.get("api_buffer_size", 1000)),
        api_timeout_seconds=float(raw_thresh.get("api_timeout_seconds", 3.0)),
        api_retry_interval_seconds=float(raw_thresh.get("api_retry_interval_seconds", 5.0)),
    )

    if thresholds.port_scan_ports < 2:
        raise ValueError("port_scan_ports must be >= 2")
    if thresholds.port_scan_window_seconds <= 0:
        raise ValueError("port_scan_window_seconds must be > 0")
    if thresholds.traffic_window_seconds <= 0:
        raise ValueError("traffic_window_seconds must be > 0")
    if thresholds.api_buffer_size < 1:
        raise ValueError("api_buffer_size must be >= 1")

    subnet = str(raw.get("subnet", "192.168.137.0/24"))
    # Validate subnet CIDR
    ipaddress.IPv4Network(subnet, strict=False)

    gateway_ip = str(raw.get("gateway_ip", "192.168.137.1"))
    if gateway_ip:
        ipaddress.IPv4Address(gateway_ip)

    gateway_mac_raw = str(raw.get("gateway_mac") or "").strip()
    gateway_mac = normalize_mac(gateway_mac_raw) if gateway_mac_raw else ""

    trusted_devices: list[TrustedDevice] = []
    for entry in raw.get("trusted_devices") or []:
        if isinstance(entry, dict) and entry.get("mac"):
            trusted_devices.append(
                TrustedDevice(
                    mac=normalize_mac(str(entry["mac"])),
                    name=str(entry.get("name", "")),
                )
            )
        elif isinstance(entry, str) and entry.strip():
            trusted_devices.append(TrustedDevice(mac=normalize_mac(entry)))

    api_url = (api_url_override or os.environ.get("API_URL") or DEFAULT_API_URL).rstrip("/")
    api_mode = (api_mode_override or os.environ.get("API_MODE") or str(raw.get("api_mode", "trinetra"))).strip().lower()
    if api_mode not in VALID_API_MODES:
        raise ValueError(f"Invalid api_mode '{api_mode}'. Must be one of: {', '.join(VALID_API_MODES)}")

    return Config(
        interface=str(raw.get("interface", "auto")),
        subnet=subnet,
        gateway_ip=gateway_ip,
        gateway_mac=gateway_mac,
        trusted_devices=trusted_devices,
        thresholds=thresholds,
        live_backup_pcap=str(raw.get("live_backup_pcap") or ""),
        api_url=api_url,
        api_mode=api_mode,
    )


def list_available_interfaces() -> list[dict[str, str]]:
    """Return available network interfaces with name, IPv4, and MAC."""
    try:
        from scapy.all import get_if_addr, get_if_hwaddr, get_if_list  # type: ignore
    except Exception:
        return []

    result: list[dict[str, str]] = []
    for iface in get_if_list():
        try:
            ip = get_if_addr(iface)
        except Exception:
            ip = ""
        try:
            mac = normalize_mac(get_if_hwaddr(iface))
        except Exception:
            mac = "00:00:00:00:00:00"
        result.append({"name": iface, "ip": ip or "", "mac": mac})
    return result


def resolve_interface(requested: str, gateway_ip: str = "", subnet: str = "") -> str:
    """Resolve 'auto' to the best matching interface, or validate an explicit interface.

    Raises ValueError with a helpful list of available interfaces if invalid.
    """
    interfaces = list_available_interfaces()
    names = [i["name"] for i in interfaces]

    if requested and requested.lower() != "auto":
        if names and requested not in names:
            formatted = "\n".join(
                f"  - {i['name']} (ip={i['ip'] or 'none'}, mac={i['mac']})" for i in interfaces
            )
            raise ValueError(
                f"Interface '{requested}' was not found.\n"
                f"Available interfaces:\n{formatted}\n"
                f"Update 'interface' in capture/config.yaml and try again."
            )
        return requested

    # Auto-pick: prefer interface matching gateway_ip or subnet
    if gateway_ip:
        for info in interfaces:
            if info["ip"] == gateway_ip:
                return info["name"]
    if subnet:
        try:
            net = ipaddress.IPv4Network(subnet, strict=False)
            for info in interfaces:
                if info["ip"]:
                    try:
                        if ipaddress.IPv4Address(info["ip"]) in net:
                            return info["name"]
                    except ipaddress.AddressValueError:
                        continue
        except ValueError:
            pass

    # Fallback: first non-loopback interface with an IPv4 address
    for info in interfaces:
        if info["name"] not in ("lo", "lo0") and info["ip"] and info["ip"] != "0.0.0.0":
            return info["name"]

    if names:
        return names[0]
    raise ValueError("No network interfaces found on this system.")
