"""Resilient HTTP client for sending devices, traffic, and alerts to the backend API.

Connection contract:
- POST /devices  (one JSON object)
- POST /traffic  (JSON list of objects)
- POST /alerts   (one JSON object)

If the API is down:
- Events are buffered in a bounded deque (drops oldest when full).
- Automatically retries periodically; never raises or crashes the pipeline.
"""

from __future__ import annotations

import logging
import threading
import time
from collections import deque
from typing import Any

import requests

logger = logging.getLogger("capture.api")


class ApiClient:
    """Thread-safe HTTP client with bounded offline buffer and automatic retry."""

    def __init__(
        self,
        base_url: str,
        buffer_size: int = 1000,
        timeout_seconds: float = 3.0,
        retry_interval_seconds: float = 5.0,
        session: requests.Session | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self.retry_interval_seconds = retry_interval_seconds
        self.session = session or requests.Session()
        self.buffer: deque[tuple[str, Any]] = deque(maxlen=buffer_size)
        self._lock = threading.Lock()
        self._last_retry_at: float = 0.0
        self._api_down_logged: bool = False
        self.stats = {
            "sent_devices": 0,
            "sent_traffic_batches": 0,
            "sent_traffic_rows": 0,
            "sent_alerts": 0,
            "failed_requests": 0,
            "dropped_from_buffer": 0,
        }

    @property
    def buffered_count(self) -> int:
        with self._lock:
            return len(self.buffer)

    def _enqueue(self, endpoint: str, payload: Any) -> None:
        with self._lock:
            if len(self.buffer) == self.buffer.maxlen:
                self.stats["dropped_from_buffer"] += 1
            self.buffer.append((endpoint, payload))

    def _record_success(self, endpoint: str, payload: Any) -> None:
        if endpoint == "/devices":
            self.stats["sent_devices"] += 1
        elif endpoint == "/traffic":
            self.stats["sent_traffic_batches"] += 1
            self.stats["sent_traffic_rows"] += len(payload) if isinstance(payload, list) else 1
        elif endpoint == "/alerts":
            self.stats["sent_alerts"] += 1

    def _try_post(self, endpoint: str, payload: Any) -> bool:
        url = f"{self.base_url}{endpoint}"
        try:
            resp = self.session.post(url, json=payload, timeout=self.timeout_seconds)
            if 200 <= resp.status_code < 300:
                self._record_success(endpoint, payload)
                if self._api_down_logged:
                    logger.info("Backend API at %s is back online.", self.base_url)
                    self._api_down_logged = False
                return True
            logger.warning("API %s returned HTTP %s: %s", url, resp.status_code, resp.text[:200])
            self.stats["failed_requests"] += 1
            return False
        except requests.RequestException as exc:
            self.stats["failed_requests"] += 1
            if not self._api_down_logged:
                logger.warning(
                    "Backend API at %s is unreachable (%s). Buffering events (max=%s).",
                    self.base_url,
                    exc.__class__.__name__,
                    self.buffer.maxlen,
                )
                self._api_down_logged = True
            return False

    def send(self, endpoint: str, payload: Any) -> bool:
        """Send an event; if API is unreachable, buffer it and never crash."""
        # First try flushing buffered items if retry interval has passed.
        now = time.monotonic()
        if self.buffered_count > 0 and (now - self._last_retry_at) >= self.retry_interval_seconds:
            self.flush_buffer()

        if self._try_post(endpoint, payload):
            return True

        self._enqueue(endpoint, payload)
        self._last_retry_at = time.monotonic()
        return False

    def send_device(self, device: dict[str, Any]) -> bool:
        return self.send("/devices", device)

    def send_traffic(self, rows: list[dict[str, Any]]) -> bool:
        if not rows:
            return True
        return self.send("/traffic", rows)

    def send_alert(self, alert: dict[str, Any]) -> bool:
        return self.send("/alerts", alert)

    def flush_buffer(self, force: bool = False) -> int:
        """Retry buffered items in FIFO order. Returns number of items delivered."""
        now = time.monotonic()
        if not force and (now - self._last_retry_at) < self.retry_interval_seconds:
            return 0
        self._last_retry_at = now

        delivered = 0
        while True:
            with self._lock:
                if not self.buffer:
                    break
                endpoint, payload = self.buffer[0]
            if self._try_post(endpoint, payload):
                with self._lock:
                    if self.buffer and self.buffer[0][0] == endpoint and self.buffer[0][1] is payload:
                        self.buffer.popleft()
                delivered += 1
            else:
                # Stop early so we don't spam a down API
                break
        return delivered

    def close(self) -> None:
        try:
            self.session.close()
        except Exception:
            pass
