from scapy.layers.inet import IP, TCP

from sentinelle.detectors import detect_port_scan, detect_ssh_bruteforce, is_syn

ATTACKER = "10.0.0.66"
TARGET = "10.0.0.2"


def syn(dport, src=ATTACKER, sport=40000):
    return IP(src=src, dst=TARGET) / TCP(sport=sport, dport=dport, flags="S")


def test_is_syn():
    assert is_syn(syn(80))
    assert not is_syn(IP(dst=TARGET) / TCP(dport=80, flags="SA"))
    assert not is_syn(IP(dst=TARGET) / TCP(dport=80, flags="A"))


def test_port_scan_detected():
    packets = [syn(port) for port in range(1, 30)]
    alerts = detect_port_scan(packets, threshold=20)
    assert len(alerts) == 1
    assert alerts[0].kind == "port_scan"
    assert alerts[0].source == ATTACKER


def test_few_ports_is_not_a_scan():
    packets = [syn(port) for port in (22, 80, 443)]
    assert detect_port_scan(packets, threshold=20) == []


def test_same_port_many_times_is_not_a_scan():
    packets = [syn(443, sport=40000 + i) for i in range(50)]
    assert detect_port_scan(packets, threshold=20) == []


def test_ssh_bruteforce_detected():
    packets = [syn(22, sport=40000 + i) for i in range(12)]
    alerts = detect_ssh_bruteforce(packets, threshold=10)
    assert len(alerts) == 1
    assert alerts[0].detail == "12 connexions SSH"


def test_ssh_below_threshold():
    packets = [syn(22, sport=40000 + i) for i in range(3)]
    assert detect_ssh_bruteforce(packets, threshold=10) == []
