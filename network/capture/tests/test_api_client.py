"""Unit tests for ApiClient buffering, bounded capacity, and retry behavior."""

import requests

from capture.api_client import ApiClient


class _FakeResponse:
    def __init__(self, status_code: int = 200, text: str = "ok") -> None:
        self.status_code = status_code
        self.text = text


class _FlakySession:
    def __init__(self, fail: bool = True) -> None:
        self.fail = fail
        self.delivered: list[tuple[str, object]] = []

    def post(self, url: str, json=None, timeout=None):
        if self.fail:
            raise requests.ConnectionError("API down")
        self.delivered.append((url, json))
        return _FakeResponse(200)

    def close(self) -> None:
        pass


def test_api_client_buffers_when_down_and_never_crashes():
    session = _FlakySession(fail=True)
    client = ApiClient("http://localhost:8000", buffer_size=3, retry_interval_seconds=0.0, session=session)

    for i in range(5):
        ok = client.send_alert({"id_hint": i})
        assert ok is False

    # Bounded buffer kept only the latest 3 items
    assert client.buffered_count == 3
    assert client.stats["dropped_from_buffer"] == 2

    # When API recovers, flush delivers all buffered items in FIFO order
    session.fail = False
    delivered = client.flush_buffer(force=True)
    assert delivered == 3
    assert client.buffered_count == 0
    assert [payload["id_hint"] for _, payload in session.delivered] == [2, 3, 4]
