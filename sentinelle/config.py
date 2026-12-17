"""Configuration de l'envoi des alertes.

Le mot de passe SMTP est lu dans la variable d'environnement
SENTINELLE_SMTP_PASSWORD : il ne doit jamais être écrit dans le dépôt.
"""

import os

SMTP_HOST = os.environ.get("SENTINELLE_SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.environ.get("SENTINELLE_SMTP_PORT", "587"))
SMTP_USER = os.environ.get("SENTINELLE_SMTP_USER", "sentinelle.alertes@gmail.com")
SMTP_PASSWORD = os.environ.get("SENTINELLE_SMTP_PASSWORD", "")
ALERT_RECIPIENT = os.environ.get("SENTINELLE_ALERT_RECIPIENT", "soc@leurre.local")
WEBHOOK_URL = os.environ.get("SENTINELLE_WEBHOOK_URL", "")
