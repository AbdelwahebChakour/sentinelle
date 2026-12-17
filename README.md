# Sentinelle

Sentinelle est un petit NIDS (système de détection d'intrusion réseau) écrit en Python avec [Scapy](https://scapy.net/). Il analyse une capture réseau (fichier `.pcap`) et signale les comportements suspects :

| Détecteur | Ce qu'il repère |
|---|---|
| `detect_port_scan` | une source qui envoie des SYN vers de nombreux ports d'une même cible |
| `detect_ssh_bruteforce` | une source qui ouvre de nombreuses connexions vers le port 22 d'une cible |
| `detect_icmp_flood` | une source qui envoie un grand nombre de ping vers une cible |

Les alertes s'affichent dans le terminal et peuvent aussi être envoyées par mail, vers un webhook, ou écrites dans un rapport HTML.

## Organisation du dépôt

```
sentinelle/
├── detectors.py     # les fonctions de détection (elles renvoient des alertes)
├── alerts.py        # envoi des alertes par mail et par webhook
├── report.py        # rapport HTML (gabarit dans templates/)
├── config.py        # configuration lue dans les variables d'environnement
└── cli.py           # ligne de commande
tests/               # tests pytest
samples/             # captures d'exemple
outils/              # script qui génère les captures d'exemple
```

## Installation

Python 3.10 ou plus récent.

```bash
git clone git@github.com:<compte>/sentinelle.git
cd sentinelle
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
```

## Utilisation

Analyser une capture :

```bash
python -m sentinelle analyse samples/attaques.pcap
python -m sentinelle analyse samples/attaques.pcap --rapport rapport.html
```

Capturer et analyser en direct (droits root, uniquement sur l'infrastructure de la SAÉ) :

```bash
sudo .venv/bin/python -m sentinelle live --iface eth0 --count 500
```

Pour l'envoi par mail (`--mail`) et par webhook, la configuration se fait par variables d'environnement : `SENTINELLE_SMTP_HOST`, `SENTINELLE_SMTP_PORT`, `SENTINELLE_SMTP_USER`, `SENTINELLE_SMTP_PASSWORD`, `SENTINELLE_ALERT_RECIPIENT`, `SENTINELLE_WEBHOOK_URL`.

## Tests

```bash
pytest
```

Les tests fabriquent les paquets à la main avec Scapy (par exemple `IP(dst="10.0.0.2") / TCP(dport=22, flags="S")`) : ils ne demandent ni droits root ni accès au réseau.

Les captures de `samples/` se régénèrent avec `python outils/generer_samples.py` (aucun paquet n'est envoyé).
