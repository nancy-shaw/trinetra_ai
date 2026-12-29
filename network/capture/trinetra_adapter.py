"""Adapter for Vidhi's TRINETRA backend (nancy-shaw/TRINETRA, branch feature/dashboard-api).

Exact TRINETRA ingest contract (every endpoint expects a JSON LIST):
  POST /api/ingest/devices
    [{"ip_address": "...", "mac_address": "aa:bb:cc:dd:ee:ff", "hostname": "...", "device_type": "..."}]
  POST /api/ingest/connections
    [{"source_ip": "...", "target_ip": "...", "protocol": "TCP"}]
  POST /api/ingest/alerts
    [{"external_id": "net-...", "device_ip": "...", "category": "Port Scan" | "ARP Spoofing",
      "severity": "medium" | "high", "detection_source": "network-data",
      "mitre_technique": "T1046" | "T1557.002", "threat_score": 0.65 | 0.90,
      "detected_at": "2026-12-28T13:55:10Z"}]

Important guarantees:
- Registers every IP via /api/ingest/devices BEFORE sending connections or alerts (avoids HTTP 422).
- Uses unique 'net-' prefixed external_id per alert so retries are safely deduplicated.
- Reuses ApiClient's bounded offline deque buffer & retry logic (never crashes if backend is down).
- Prints a clear hint on HTTP 409 (when backend still has simulated mock devices in trinetra.db).
"""

from __future__ import annotations

import logging
import re
import uuid
from typing import Any

import requests

from .api_client import ApiClient
from .utils import is_special_mac, is_valid_unicast_ip, normalize_mac

logger = logging.getLogger("capture.trinetra_adapter")

MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")

CATEGORY_MAP: dict[str, str] = {
    "port_scan": "Port Scan",
    "arp_spoofing": "ARP Spoofing",
    "password_guessing": "Password Guessing",
    "syn_flood": "SYN Flood",
    "large_upload": "Large Upload",
}

THREAT_SCORE_BY_SEVERITY: dict[str, float] = {
    "low": 0.25,
    "medium": 0.65,
    "high": 0.90,
    "critical": 0.98,
}


def _valid_mac_or_none(mac: str | None) -> str | None:
    if not mac:
        return None
    norm = normalize_mac(mac)
    if is_special_mac(norm) or not MAC_RE.match(norm):
        return None
    return norm


def translate_device(device: dict[str, Any], gateway_ip: str = "") -> dict[str, Any]:
    """Convert internal device dict to TRINETRA DeviceIn payload."""
    ip = str(device["ip"])
    mac = _valid_mac_or_none(device.get("mac"))
    vendor = str(device.get("vendor") or "unknown")

    if gateway_ip and ip == gateway_ip:
        device_type = "gateway"
        hostname = "gateway"
    elif vendor.lower() != "unknown":
        device_type = "endpoint"
        hostname = vendor[:100]
    else:
        device_type = "unknown"
        hostname = ip

    payload: dict[str, Any] = {
        "ip_address": ip,
        "hostname": hostname,
        "device_type": device_type[:30],
    }
    if mac is not None:
        payload["mac_address"] = mac
    return payload


def translate_alert(
    alert: dict[str, Any],
    offending_ip: str,
    external_id: str | None = None,
) -> dict[str, Any]:
    """Convert internal TRINETRA alerts into backend AlertIn payloads."""

    # Support both network and ML detection formats
    raw_type = str(
        alert.get("detection_type")
        or alert.get("type")
        or ""
    ).strip().lower()

    category = CATEGORY_MAP.get(
        raw_type,
        raw_type.replace("_", " ").title()
    )

    if not category:
        category = "Suspicious Activity"

    # Validate severity
    severity = str(alert.get("severity", "medium")).lower()

    if severity not in THREAT_SCORE_BY_SEVERITY:
        severity = "medium"

    # Map internal detection source to backend source
    internal_source = alert.get("source")

    if internal_source == "ml_model":
        detection_source = "ml-detection"
        prefix = "ml-"

    elif internal_source == "hybrid":
        detection_source = "ml-detection"
        prefix = "ml-"

    else:
        detection_source = "network-data"
        prefix = "net-"

    # Convert internal threat score (0-100) to backend scale (0-1)
    raw_score = alert.get("threat_score")

    if raw_score is not None:
        if (
            isinstance(raw_score, bool)
            or not isinstance(raw_score, (int, float))
            or not 0 <= raw_score <= 100
        ):
            raise ValueError("Invalid internal threat score")

        threat_score = round(raw_score / 100, 4)

    else:
        threat_score = THREAT_SCORE_BY_SEVERITY[severity]

    # Support both MITRE formats
    mitre_data = alert.get("mitre_attack")

    if isinstance(mitre_data, dict):
        mitre_technique = mitre_data.get("technique_id")
    else:
        mitre_technique = alert.get("mitre_id")

    # Support both timestamp field names
    detected_at = (
        alert.get("timestamp")
        or alert.get("detected_at")
    )

    if not detected_at:
        raise ValueError("Alert timestamp is required")

    return {
        "external_id": (
            external_id or f"{prefix}{uuid.uuid4().hex[:12]}"
        ),
        "device_ip": offending_ip,
        "category": category[:60],
        "severity": severity,
        "detection_source": detection_source,
        "mitre_technique": mitre_technique,
        "threat_score": threat_score,
        "detected_at": detected_at,
    }


class TrinetraApiClient(ApiClient):
    """Drop-in replacement for ApiClient targeting Vidhi's /api/ingest/* endpoints."""

    def __init__(
        self,
        base_url: str,
        gateway_ip: str = "",
        subnet: str = "",
        local_subnet_only: bool = False,
        buffer_size: int = 1000,
        timeout_seconds: float = 3.0,
        retry_interval_seconds: float = 5.0,
        session: requests.Session | None = None,
    ) -> None:
        super().__init__(
            base_url=base_url,
            buffer_size=buffer_size,
            timeout_seconds=timeout_seconds,
            retry_interval_seconds=retry_interval_seconds,
            session=session,
        )
        import ipaddress

        self.gateway_ip = gateway_ip
        self.local_subnet_only = local_subnet_only
        self._subnet_net = ipaddress.IPv4Network(subnet, strict=False) if subnet else None
        self._registered_ips: set[str] = set()
        self._sent_connections: set[tuple[str, str, str]] = set()
        self._mac_to_ip: dict[str, str] = {}

    def _try_post(self, endpoint: str, payload: Any) -> bool:
        url = f"{self.base_url}{endpoint}"
        try:
            resp = self.session.post(url, json=payload, timeout=self.timeout_seconds)
            if 200 <= resp.status_code < 300:
                self._record_success(endpoint, payload)
                if self._api_down_logged:
                    logger.info("TRINETRA backend at %s is back online.", self.base_url)
                    self._api_down_logged = False
                return True
            if resp.status_code == 409:
                logger.error(
                    "TRINETRA HTTP 409 Conflict at %s: backend still has simulated data. "
                    "Stop the server, delete backend/trinetra.db, set TRINETRA_MOCK=false, and restart.",
                    url,
                )
            else:
                logger.warning("TRINETRA %s returned HTTP %s: %s", url, resp.status_code, resp.text[:250])
            self.stats["failed_requests"] += 1
            return False
        except requests.RequestException as exc:
            self.stats["failed_requests"] += 1
            if not self._api_down_logged:
                logger.warning(
                    "TRINETRA backend at %s is unreachable (%s). Buffering events (max=%s).",
                    self.base_url,
                    exc.__class__.__name__,
                    self.buffer.maxlen,
                )
                self._api_down_logged = True
            return False

    def _record_success(self, endpoint: str, payload: Any) -> None:
        count = len(payload) if isinstance(payload, list) else 1
        if endpoint == "/api/ingest/devices":
            self.stats["sent_devices"] += count
        elif endpoint == "/api/ingest/connections":
            self.stats["sent_traffic_batches"] += 1
            self.stats["sent_traffic_rows"] += count
        elif endpoint == "/api/ingest/alerts":
            self.stats["sent_alerts"] += count

    def _is_ignored_node_ip(self, ip: str) -> bool:
        if not ip or not is_valid_unicast_ip(ip):
            return True
        if ip == "255.255.255.255" or ip.endswith(".255"):
            return True
        if self.local_subnet_only and self._subnet_net is not None:
            import ipaddress

            try:
                if ipaddress.IPv4Address(ip) not in self._subnet_net:
                    return True
            except ipaddress.AddressValueError:
                return True
        return False

    def _ensure_devices(self, ips: list[str]) -> bool:
        """Ensure every IP in `ips` is sent to /api/ingest/devices before referencing it."""
        missing: list[dict[str, Any]] = []
        for ip in ips:
            if self._is_ignored_node_ip(ip):
                continue
            if ip in self._registered_ips:
                continue
            missing.append(translate_device({"ip": ip, "mac": None, "vendor": "unknown"}, self.gateway_ip))
            self._registered_ips.add(ip)

        if not missing:
            return True
        return self.send("/api/ingest/devices", missing)

    def send_device(self, device: dict[str, Any]) -> bool:
        ip = str(device.get("ip", ""))
        mac = normalize_mac(device.get("mac"))
        if self._is_ignored_node_ip(ip):
            return True
        self._registered_ips.add(ip)
        if not is_special_mac(mac):
            self._mac_to_ip[mac] = ip
        payload = translate_device(device, gateway_ip=self.gateway_ip)
        return self.send("/api/ingest/devices", [payload])

    def send_traffic(self, rows: list[dict[str, Any]]) -> bool:
        if not rows:
            return True

        # Convert summary rows into unique directed connection edges (source_ip -> target_ip, protocol)
        new_edges: list[dict[str, str]] = []
        ips_needed: list[str] = []
        for row in rows:
            src_ip = str(row.get("src_ip") or "")
            dst_ip = str(row.get("dst_ip") or "")
            protocol = str(row.get("protocol") or "OTHER")[:20]
            if self._is_ignored_node_ip(src_ip) or self._is_ignored_node_ip(dst_ip):
                continue
            key = (src_ip, dst_ip, protocol)
            if key in self._sent_connections:
                continue
            self._sent_connections.add(key)
            new_edges.append({"source_ip": src_ip, "target_ip": dst_ip, "protocol": protocol})
            ips_needed.extend([src_ip, dst_ip])

        if not new_edges:
            return True

        self._ensure_devices(ips_needed)
        return self.send("/api/ingest/connections", new_edges)

    def send_alert(self, alert: dict[str, Any]) -> bool:
        device_mac = normalize_mac(alert.get("device_mac"))
        # Prefer explicit offending IP if provided by pipeline; else resolve MAC -> IP; else fallback to target_ip
        offending_ip = (
            alert.get("device_ip")
            or self._mac_to_ip.get(device_mac)
            or str(alert.get("target_ip") or "")
        )
        if not is_valid_unicast_ip(offending_ip):
            logger.warning("Skipping TRINETRA alert with invalid device_ip: %s", offending_ip)
            return False

        self._ensure_devices([offending_ip])
        payload = translate_alert(alert, offending_ip=offending_ip)
        return self.send("/api/ingest/alerts", [payload])
