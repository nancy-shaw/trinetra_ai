"""5-second traffic window aggregator.

Produces list payloads matching the exact connection contract for POST /traffic:
  {timestamp, src_mac, src_ip, dst_ip, dst_port, protocol, packets, bytes, syn_count}
No message contents / payloads are ever stored or transmitted.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .rules import TCP_ACK, TCP_SYN
from .utils import normalize_mac, utc_now_iso


@dataclass
class _FlowCounter:
    packets: int = 0
    bytes: int = 0
    syn_count: int = 0


FlowKey = tuple[str, str, str, int | None, str]  # (src_mac, src_ip, dst_ip, dst_port, protocol)


class TrafficAggregator:
    """Aggregates packet metadata into fixed-duration traffic summaries."""

    def __init__(self, window_seconds: float = 5.0) -> None:
        self.window_seconds = window_seconds
        self._window_start: float | None = None
        self._buckets: dict[FlowKey, _FlowCounter] = {}

    def add_packet(
        self,
        event_ts: float,
        src_mac: str,
        src_ip: str,
        dst_ip: str,
        dst_port: int | None,
        protocol: str,
        packet_len: int,
        tcp_flags: int | None = None,
    ) -> list[dict[str, Any]]:
        """Record one packet's metadata; returns flushed rows if window rolled over."""
        flushed: list[dict[str, Any]] = []
        if self._window_start is None:
            self._window_start = event_ts
        elif (event_ts - self._window_start) >= self.window_seconds:
            flushed = self.flush()
            self._window_start = event_ts

        key: FlowKey = (
            normalize_mac(src_mac),
            src_ip,
            dst_ip,
            int(dst_port) if dst_port is not None else None,
            protocol.upper(),
        )
        counter = self._buckets.get(key)
        if counter is None:
            counter = _FlowCounter()
            self._buckets[key] = counter

        counter.packets += 1
        counter.bytes += max(0, int(packet_len))
        if protocol.upper() == "TCP" and tcp_flags is not None:
            if (tcp_flags & TCP_SYN) and not (tcp_flags & TCP_ACK):
                counter.syn_count += 1

        return flushed

    def flush(self, send_timestamp: str | None = None) -> list[dict[str, Any]]:
        """Drain current traffic buckets into contract-compliant summary dicts."""
        if not self._buckets:
            self._window_start = None
            return []

        ts = send_timestamp or utc_now_iso()
        rows: list[dict[str, Any]] = []
        for (src_mac, src_ip, dst_ip, dst_port, protocol), counter in self._buckets.items():
            rows.append(
                {
                    "timestamp": ts,
                    "src_mac": src_mac,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "protocol": protocol,
                    "packets": counter.packets,
                    "bytes": counter.bytes,
                    "syn_count": counter.syn_count,
                }
            )
        self._buckets.clear()
        self._window_start = None
        return rows
