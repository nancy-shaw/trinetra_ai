"""ARP device discovery scoped strictly to the configured test subnet.

Tracks each discovered device by MAC:
  {mac, ip, vendor, first_seen, last_seen}
Handles changing IPs (DHCP) cleanly by updating the IP for the existing MAC.
Marks an active discovery flag so the live sniffer can ignore its own scan probes.
"""

from __future__ import annotations

import logging
import threading
from typing import Any, Callable

from .utils import epoch_to_utc_iso, is_special_mac, is_valid_unicast_ip, lookup_vendor, normalize_mac, utc_now_iso

logger = logging.getLogger("capture.discovery")


class DeviceRegistry:
    """In-memory device inventory keyed by normalized lowercase MAC."""

    def __init__(self, trusted_macs: set[str] | None = None) -> None:
        self._devices: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()
        self.trusted_macs: set[str] = {normalize_mac(m) for m in (trusted_macs or set())}

    def upsert(
        self,
        mac: str,
        ip: str,
        seen_at: str | None = None,
        vendor: str | None = None,
    ) -> tuple[dict[str, Any] | None, bool]:
        """Insert or update a device.

        Returns (device_payload, changed_or_new).
        """
        norm_mac = normalize_mac(mac)
        if is_special_mac(norm_mac) or not is_valid_unicast_ip(ip):
            return None, False

        ts = seen_at or utc_now_iso()
        with self._lock:
            existing = self._devices.get(norm_mac)
            if existing is None:
                device = {
                    "mac": norm_mac,
                    "ip": ip,
                    "vendor": vendor if vendor is not None else lookup_vendor(norm_mac),
                    "first_seen": ts,
                    "last_seen": ts,
                }
                self._devices[norm_mac] = device
                return dict(device), True

            changed = existing["ip"] != ip
            existing["ip"] = ip
            existing["last_seen"] = ts
            if vendor and existing["vendor"] == "unknown":
                existing["vendor"] = vendor
            return dict(existing), changed

    def get_by_mac(self, mac: str) -> dict[str, Any] | None:
        with self._lock:
            dev = self._devices.get(normalize_mac(mac))
            return dict(dev) if dev else None

    def all_devices(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(d) for d in self._devices.values()]


class ArpScanner:
    """Runs active ARP discovery on the configured test subnet only."""

    def __init__(
        self,
        subnet: str,
        interface: str,
        registry: DeviceRegistry,
        on_device: Callable[[dict[str, Any]], None] | None = None,
        timeout: float = 2.0,
    ) -> None:
        self.subnet = subnet
        self.interface = interface
        self.registry = registry
        self.on_device = on_device
        self.timeout = timeout
        self.scanning = threading.Event()
        self.own_scan_mac: str = ""

    def scan_once(self) -> list[dict[str, Any]]:
        """Send ARP who-has probes only within self.subnet and return discovered devices."""
        from scapy.all import ARP, Ether, get_if_addr, get_if_hwaddr, srp  # type: ignore

        discovered_by_mac: dict[str, dict[str, Any]] = {}
        self.scanning.set()
        try:
            try:
                self.own_scan_mac = normalize_mac(get_if_hwaddr(self.interface))
            except Exception:
                self.own_scan_mac = ""

            # Ensure the host running the hotspot itself is also registered if it has a valid IP/MAC.
            try:
                own_ip = get_if_addr(self.interface)
                if own_ip and is_valid_unicast_ip(own_ip) and not is_special_mac(self.own_scan_mac):
                    dev, _ = self.registry.upsert(self.own_scan_mac, own_ip)
                    if dev:
                        discovered_by_mac[dev["mac"]] = dev
            except Exception:
                pass

            packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=self.subnet)
            answered, _ = srp(packet, timeout=self.timeout, iface=self.interface, verbose=0)

            for _, reply in answered:
                mac = normalize_mac(getattr(reply, "hwsrc", ""))
                ip = str(getattr(reply, "psrc", ""))
                ts = epoch_to_utc_iso(float(getattr(reply, "time", 0.0))) if getattr(reply, "time", None) else utc_now_iso()
                dev, _ = self.registry.upsert(mac, ip, seen_at=ts)
                if dev:
                    discovered_by_mac[dev["mac"]] = dev

            for dev in discovered_by_mac.values():
                if self.on_device:
                    self.on_device(dev)
        except PermissionError as exc:
            raise PermissionError(
                "ARP discovery requires administrator/root privileges to send raw packets. "
                "On Linux/macOS run with sudo; on Windows run terminal as Administrator."
            ) from exc
        except OSError as exc:
            logger.warning("ARP scan failed on interface '%s' (subnet %s): %s", self.interface, self.subnet, exc)
        finally:
            self.scanning.clear()

        return list(discovered_by_mac.values())
