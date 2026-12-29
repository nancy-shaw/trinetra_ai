"""Utility helpers: MAC normalization, UTC ISO timestamps, OUI vendor lookup."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Optional

# Common MAC prefixes (OUI) for quick offline vendor lookup on hackathon test devices.
# Falls back to "unknown" if not found (or tries Scapy's manufdb if available).
BUILTIN_OUI_MAP: dict[str, str] = {
    "00:1a:2b": "Ayecom Technology",
    "00:50:56": "VMware",
    "08:00:27": "VirtualBox",
    "02:00:00": "Virtual Interface",
    "00:00:00": "Loopback",
    "b8:27:eb": "Raspberry Pi",
    "dc:a6:32": "Raspberry Pi",
    "e4:5f:01": "Raspberry Pi",
    "28:cd:c1": "Raspberry Pi",
    "3c:22:fb": "Apple",
    "a4:83:e7": "Apple",
    "f0:18:98": "Apple",
    "ac:de:48": "Apple",
    "00:1c:b3": "Apple",
    "d8:bb:2c": "Apple",
    "34:ab:37": "Apple",
    "50:32:37": "Apple",
    "f4:0f:24": "Apple",
    "18:65:90": "Apple",
    "00:1a:11": "Google",
    "f4:f5:d8": "Google",
    "54:60:09": "Google",
    "3c:5a:b4": "Google",
    "d4:3a:2c": "Google",
    "28:bd:89": "Google",
    "00:17:c4": "Samsung",
    "34:23:ba": "Samsung",
    "50:01:bb": "Samsung",
    "78:47:1d": "Samsung",
    "c0:bd:d1": "Samsung",
    "d0:22:be": "Samsung",
    "e4:7c:f9": "Samsung",
    "00:21:6a": "Intel",
    "3c:a9:f4": "Intel",
    "5c:51:4f": "Intel",
    "80:86:f2": "Intel",
    "a4:34:d9": "Intel",
    "d4:3b:04": "Intel",
    "00:18:82": "Huawei",
    "28:31:52": "Huawei",
    "64:16:f0": "OnePlus",
    "94:65:2d": "OnePlus",
    "c0:ee:fb": "OnePlus",
    "64:09:80": "Xiaomi",
    "28:6c:07": "Xiaomi",
    "78:11:dc": "Xiaomi",
    "00:e0:4c": "Realtek",
    "00:25:9c": "Cisco-Linksys",
    "50:c7:bf": "TP-Link",
    "ec:08:6b": "TP-Link",
    "18:a6:f7": "TP-Link",
    "b0:be:76": "TP-Link",
}

_MAC_HEX_RE = re.compile(r"^[0-9a-f]{12}$")


def normalize_mac(mac: Optional[str]) -> str:
    """Return lowercase colon-separated MAC (e.g. 'aa:bb:cc:dd:ee:ff')."""
    if not mac:
        return "00:00:00:00:00:00"
    cleaned = mac.strip().lower().replace("-", ":").replace(".", "")
    parts = cleaned.split(":")
    if len(parts) == 6 and all(len(p) <= 2 for p in parts):
        try:
            return ":".join(f"{int(p, 16):02x}" for p in parts)
        except ValueError:
            pass
    hex_only = cleaned.replace(":", "")
    if _MAC_HEX_RE.match(hex_only):
        return ":".join(hex_only[i : i + 2] for i in range(0, 12, 2))
    return cleaned


def is_special_mac(mac: str) -> bool:
    """Return True for broadcast, zero, or multicast Ethernet addresses."""
    norm = normalize_mac(mac)
    if norm in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
        return True
    try:
        first_octet = int(norm.split(":")[0], 16)
        return bool(first_octet & 1)  # multicast bit
    except (ValueError, IndexError):
        return True


def is_valid_unicast_ip(ip: Optional[str]) -> bool:
    """Return True if ip is a valid non-unspecified IPv4 address."""
    if not ip:
        return False
    try:
        addr = ipaddress.IPv4Address(ip)
        return not addr.is_unspecified and not addr.is_multicast
    except ipaddress.AddressValueError:
        return False


def utc_now_iso() -> str:
    """Current UTC time in ISO 8601 format with 'Z' suffix."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def epoch_to_utc_iso(ts: float) -> str:
    """Convert Unix epoch timestamp to UTC ISO 8601 string with 'Z' suffix."""
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def lookup_vendor(mac: str) -> str:
    """Look up manufacturer name from MAC OUI prefix; returns 'unknown' if missing."""
    norm = normalize_mac(mac)
    if norm in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
        return "unknown"
    prefix = norm[:8]
    if prefix in BUILTIN_OUI_MAP:
        return BUILTIN_OUI_MAP[prefix]

    # Try Scapy's bundled manufdb if installed
    try:
        from scapy.all import conf  # type: ignore

        manufdb = getattr(conf, "manufdb", None)
        if manufdb is not None:
            resolved = manufdb._get_manuf(norm)
            if resolved and resolved.lower() != norm:
                # manufdb often returns "Vendor_xx:xx:xx"
                return str(resolved).split("_")[0].strip() or "unknown"
    except Exception:
        pass

    return "unknown"
