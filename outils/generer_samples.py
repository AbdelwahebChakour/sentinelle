"""Génère les captures d'exemple de samples/ (aucun paquet n'est envoyé)."""

from scapy.all import ICMP, IP, TCP, wrpcap

normal = [
    IP(src="10.0.0.5", dst="10.0.0.2") / TCP(dport=443, flags="S") for _ in range(5)
]
scan = [
    IP(src="10.0.0.66", dst="10.0.0.2") / TCP(dport=p, flags="S") for p in range(20, 60)
]
brute = [
    IP(src="10.0.0.77", dst="10.0.0.2") / TCP(sport=40000 + i, dport=22, flags="S")
    for i in range(15)
]
ping = [IP(src="10.0.0.88", dst="10.0.0.2") / ICMP() for _ in range(3)]

wrpcap("samples/normal.pcap", normal + ping)
wrpcap("samples/attaques.pcap", normal + scan + brute + ping)
