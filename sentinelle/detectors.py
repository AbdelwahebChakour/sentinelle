"""Fonctions de détection.

Chaque détecteur reçoit une liste de paquets Scapy et renvoie une liste
d'alertes : il n'affiche rien, ce qui permet de le tester unitairement.
"""

from collections import defaultdict
from dataclasses import dataclass

from scapy.layers.inet import ICMP, IP, TCP

SYN = 0x02
ACK = 0x10


@dataclass(frozen=True)
class Alert:
    kind: str
    source: str
    target: str
    detail: str


def is_syn(packet) -> bool:
    """Un SYN seul, sans ACK : une tentative d'ouverture de connexion."""
    if not packet.haslayer(TCP):
        return False
    flags = int(packet[TCP].flags)
    return bool(flags & SYN) and not flags & ACK


def detect_port_scan(packets, threshold=20):
    """Une source qui envoie des SYN vers au moins `threshold` ports d'une même cible."""
    ports = defaultdict(set)
    for packet in packets:
        if packet.haslayer(IP) and is_syn(packet):
            ports[(packet[IP].src, packet[IP].dst)].add(packet[TCP].dport)

    alerts = []
    for (src, dst), seen in ports.items():
        if len(seen) >= threshold:
            alerts.append(Alert("port_scan", src, dst, f"{len(seen)} ports sondés"))
    return alerts


def detect_ssh_bruteforce(packets, threshold=10, port=22):
    """Une source qui ouvre au moins `threshold` connexions vers le port SSH d'une cible."""
    attempts = defaultdict(int)
    for packet in packets:
        if packet.haslayer(IP) and is_syn(packet) and packet[TCP].dport == port:
            attempts[(packet[IP].src, packet[IP].dst)] += 1

    alerts = []
    for (src, dst), count in attempts.items():
        if count >= threshold:
            alerts.append(Alert("ssh_bruteforce", src, dst, f"{count} connexions SSH"))
    return alerts


def detect_icmp_flood(packets, threshold=100):
    """Une source qui envoie au moins `threshold` echo request vers une même cible."""
    counts = defaultdict(int)
    for packet in packets:
        if packet.haslayer(IP) and packet.haslayer(ICMP) and packet[ICMP].type == 8:
            counts[(packet[IP].src, packet[IP].dst)] += 1

    alerts = []
    for (src, dst), count in counts.items():
        if count >= threshold:
            alerts.append(Alert("icmp_flood", src, dst, f"{count} ping"))
    return alerts


DETECTORS = [detect_port_scan, detect_ssh_bruteforce, detect_icmp_flood]


def run_all(packets):
    alerts = []
    for detector in DETECTORS:
        alerts.extend(detector(packets))
    return alerts
