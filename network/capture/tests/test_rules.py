"""Unit tests for port_scan and arp_spoofing detection rules."""

from capture.rules import TCP_ACK, TCP_FIN, TCP_PSH, TCP_SYN, TCP_URG, AlertCooldown, ArpSpoofDetector, PortScanDetector


def test_port_scan_triggers_at_20_ports_within_10s():
    det = PortScanDetector(port_threshold=20, window_seconds=10.0, cooldown=AlertCooldown(10.0))
    alerts = []
    for i in range(20):
        a = det.process_packet(
            event_ts=100.0 + i * 0.2,
            src_mac="AA-BB-CC-DD-EE-01",
            src_ip="192.168.137.25",
            dst_ip="192.168.137.1",
            protocol="TCP",
            src_port=40000 + i,
            dst_port=1000 + i,
            tcp_flags=TCP_SYN,
        )
        if a:
            alerts.append(a)

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["type"] == "port_scan"
    assert alert["severity"] == "medium"
    assert alert["mitre_id"] == "T1046"
    assert alert["device_mac"] == "aa:bb:cc:dd:ee:01"
    assert alert["target_ip"] == "192.168.137.1"
    assert "20 distinct ports" in alert["evidence"]
    assert "192.168.137.1" in alert["evidence"]


def test_port_scan_does_not_trigger_under_threshold_or_outside_window():
    det = PortScanDetector(port_threshold=20, window_seconds=10.0, cooldown=AlertCooldown(10.0))
    alerts = []
    # 19 ports in 2 seconds -> no alert
    for i in range(19):
        a = det.process_packet(
            event_ts=100.0 + i * 0.1,
            src_mac="aa:bb:cc:dd:ee:01",
            src_ip="192.168.137.25",
            dst_ip="192.168.137.1",
            protocol="TCP",
            src_port=40000 + i,
            dst_port=2000 + i,
            tcp_flags=TCP_SYN,
        )
        if a:
            alerts.append(a)
    assert alerts == []

    # 20th port arrives 12 seconds later (earlier ports expired!) -> no alert
    a = det.process_packet(
        event_ts=115.0,
        src_mac="aa:bb:cc:dd:ee:01",
        src_ip="192.168.137.25",
        dst_ip="192.168.137.1",
        protocol="TCP",
        src_port=40100,
        dst_port=9999,
        tcp_flags=TCP_SYN,
    )
    assert a is None


def test_port_scan_cooldown_10_seconds():
    det = PortScanDetector(port_threshold=20, window_seconds=10.0, cooldown=AlertCooldown(10.0))
    alerts = []
    # 25 ports within 2.5 seconds -> only 1 alert
    for i in range(25):
        a = det.process_packet(
            event_ts=100.0 + i * 0.1,
            src_mac="aa:bb:cc:dd:ee:01",
            src_ip="192.168.137.25",
            dst_ip="192.168.137.1",
            protocol="TCP",
            src_port=40000 + i,
            dst_port=1000 + i,
            tcp_flags=TCP_SYN,
        )
        if a:
            alerts.append(a)
    assert len(alerts) == 1

    # Another probe at +11.9s (Wait: ports at 100.0-101.9 expired, so send 20 fresh ports at t=113)
    alerts_after = []
    for i in range(20):
        a = det.process_packet(
            event_ts=113.0 + i * 0.05,
            src_mac="aa:bb:cc:dd:ee:01",
            src_ip="192.168.137.25",
            dst_ip="192.168.137.1",
            protocol="TCP",
            src_port=41000 + i,
            dst_port=3000 + i,
            tcp_flags=TCP_SYN,
        )
        if a:
            alerts_after.append(a)
    assert len(alerts_after) == 1


def test_normal_browsing_and_downloads_raise_no_alert():
    det = PortScanDetector(port_threshold=20, window_seconds=10.0, cooldown=AlertCooldown(10.0))
    # Simulate 40 HTTPS connections & download replies (SYN+ACK, ACK+PSH) to distinct ephemeral ports
    for i in range(40):
        ephem = 50000 + i
        assert det.process_packet(100.0 + i * 0.1, "aa:11:22:33:44:55", "192.168.137.10", "93.184.216.34", "TCP", ephem, 443, TCP_SYN) is None
        assert det.process_packet(100.02 + i * 0.1, "3c:22:fb:00:00:01", "93.184.216.34", "192.168.137.10", "TCP", 443, ephem, TCP_SYN | TCP_ACK) is None
        assert det.process_packet(100.04 + i * 0.1, "3c:22:fb:00:00:01", "93.184.216.34", "192.168.137.10", "TCP", 443, ephem, TCP_PSH | TCP_ACK) is None
        # DNS responses from port 53 to ephemeral ports
        assert det.process_packet(100.05 + i * 0.1, "3c:22:fb:00:00:01", "8.8.8.8", "192.168.137.10", "UDP", 53, ephem, None) is None


def test_stealth_scan_xmas_and_fin_detected():
    det = PortScanDetector(port_threshold=20, window_seconds=10.0, cooldown=AlertCooldown(10.0))
    alerts = []
    for i in range(20):
        flags = (TCP_FIN | TCP_PSH | TCP_URG) if i % 2 == 0 else TCP_FIN
        a = det.process_packet(200.0 + i * 0.1, "aa:bb:cc:dd:ee:09", "192.168.137.9", "192.168.137.1", "TCP", 40000 + i, 500 + i, flags)
        if a:
            alerts.append(a)
    assert len(alerts) == 1
    assert alerts[0]["mitre_id"] == "T1046"


def test_arp_spoofing_ip_mac_change_and_gateway_claim():
    det = ArpSpoofDetector(gateway_ip="192.168.137.1", gateway_mac="3c:22:fb:00:00:01", cooldown=AlertCooldown(10.0))

    # Normal ARP reply from legitimate phone
    assert det.process_arp(10.0, op=2, src_mac="a4:83:e7:11:22:33", src_ip="192.168.137.10") is None

    # Normal ARP who-has (op=1, non-gratuitous) ignored
    assert det.process_arp(11.0, op=1, src_mac="08:00:27:aa:bb:cc", src_ip="192.168.137.25", dst_ip="192.168.137.1") is None

    # Attacker claims gateway IP -> HIGH alert
    gw_alert = det.process_arp(12.0, op=2, src_mac="08:00:27:aa:bb:cc", src_ip="192.168.137.1")
    assert gw_alert is not None
    assert gw_alert["type"] == "arp_spoofing"
    assert gw_alert["severity"] == "high"
    assert gw_alert["mitre_id"] == "T1557.002"
    assert gw_alert["device_mac"] == "08:00:27:aa:bb:cc"
    assert gw_alert["target_ip"] == "192.168.137.1"
    assert "3c:22:fb:00:00:01" in gw_alert["evidence"]

    # Repeated spoof within 10s -> suppressed by cooldown
    assert det.process_arp(15.0, op=2, src_mac="08:00:27:aa:bb:cc", src_ip="192.168.137.1") is None

    # Same spoof after 10s -> alerts again
    gw_alert_2 = det.process_arp(23.0, op=2, src_mac="08:00:27:aa:bb:cc", src_ip="192.168.137.1")
    assert gw_alert_2 is not None

    # Attacker claims phone IP (IP->MAC change) -> HIGH alert
    phone_alert = det.process_arp(14.0, op=2, src_mac="08:00:27:aa:bb:cc", src_ip="192.168.137.10")
    assert phone_alert is not None
    assert phone_alert["target_ip"] == "192.168.137.10"
    assert "a4:83:e7:11:22:33" in phone_alert["evidence"]


def test_arp_spoofing_normal_dhcp_ip_change_raises_no_alert():
    det = ArpSpoofDetector(gateway_ip="192.168.137.1", gateway_mac="3c:22:fb:00:00:01", cooldown=AlertCooldown(10.0))
    assert det.process_arp(10.0, op=2, src_mac="a4:83:e7:11:22:33", src_ip="192.168.137.10") is None
    # Same device moves to a new unused DHCP IP -> NOT spoofing
    assert det.process_arp(20.0, op=2, src_mac="a4:83:e7:11:22:33", src_ip="192.168.137.42") is None
