"""Point d'entrée en ligne de commande.

python -m sentinelle analyse samples/scan.pcap
sudo python -m sentinelle live --iface eth0   (capture réelle, droits root)
"""

import argparse

from scapy.all import rdpcap, sniff
from scapy.error import Scapy_Exception

from sentinelle.alerts import send_email, send_webhook
from sentinelle.detectors import run_all
from sentinelle.report import write_report


def print_alerts(alerts):
    if not alerts:
        print("Aucune alerte.")
    for alert in alerts:
        print(f"[{alert.kind}] {alert.source} -> {alert.target} : {alert.detail}")


def analyse(path, mail=False, report=None):
    try:
        packets = rdpcap(path)
    except (OSError, Scapy_Exception):
        print(f"Impossible de lire {path}")
        return 1
    alerts = run_all(packets)
    print_alerts(alerts)
    if mail:
        send_email(alerts)
    send_webhook(alerts)
    if report:
        write_report(path, alerts, report)
    return 0


def live(iface, count):
    # Capture réseau réelle : à ne lancer que sur l'infrastructure de la SAÉ.
    packets = sniff(iface=iface, count=count)
    print_alerts(run_all(packets))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="sentinelle")
    commands = parser.add_subparsers(dest="command", required=True)

    p_analyse = commands.add_parser("analyse", help="analyser un fichier pcap")
    p_analyse.add_argument("pcap")
    p_analyse.add_argument(
        "--mail", action="store_true", help="envoyer les alertes par mail"
    )
    p_analyse.add_argument("--rapport", help="écrire un rapport HTML dans ce fichier")

    p_live = commands.add_parser("live", help="capturer et analyser en direct")
    p_live.add_argument("--iface", default="eth0")
    p_live.add_argument("--count", type=int, default=1000)

    args = parser.parse_args(argv)
    if args.command == "analyse":
        return analyse(args.pcap, args.mail, args.rapport)
    return live(args.iface, args.count)
