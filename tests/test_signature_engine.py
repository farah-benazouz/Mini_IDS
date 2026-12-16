
import pytest
from scapy.all import IP, TCP, ICMP

from detection.signature_engine import SignatureEngine


@pytest.fixture
def engine():
    return SignatureEngine()


def test_syn_scan(engine):
    packet = IP(src="192.0.2.10") / TCP(flags="S")
    alerts = engine.analyze_packet(packet)

    assert any(a["rule_id"] == "SYN_SCAN" for a in alerts)


def test_xmas_scan(engine):
    packet = IP(src="192.0.2.10") / TCP(flags="FPU")
    alerts = engine.analyze_packet(packet)

    assert any(a["rule_id"] == "XMAS_SCAN" for a in alerts)


def test_null_scan(engine):
    packet = IP(src="192.0.2.10") / TCP(flags=0)
    alerts = engine.analyze_packet(packet)

    assert any(a["rule_id"] == "NULL_SCAN" for a in alerts)


def test_ping_sweep(engine):
    alerts = []

    for i in range(5):
        packet = IP(src="192.0.2.10", dst=f"192.0.2.{i + 1}") / ICMP()
        alerts.extend(engine.analyze_packet(packet))

    assert any(a["rule_id"] == "PING_SWEEP" for a in alerts)


def test_icmp_flood(engine):
    alerts = []

    for _ in range(100):
        packet = IP(src="192.0.2.10", dst="192.0.2.20") / ICMP()
        alerts.extend(engine.analyze_packet(packet))

    assert any(a["rule_id"] == "ICMP_FLOOD" for a in alerts)


def test_syn_flood(engine):
    alerts = []

    for _ in range(100):
        packet = IP(src="192.0.2.10") / TCP(flags="S")
        alerts.extend(engine.analyze_packet(packet))

    assert any(a["rule_id"] == "SYN_FLOOD" for a in alerts)


def test_non_ip_packet_is_ignored(engine):
    alerts = engine.analyze_packet(TCP(flags="S"))

    assert alerts == []
