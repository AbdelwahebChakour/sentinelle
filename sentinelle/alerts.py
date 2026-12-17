"""Envoi des alertes par mail."""

import smtplib
from email.message import EmailMessage

import requests

from sentinelle import config


def format_email(alerts):
    message = EmailMessage()
    message["Subject"] = f"[Sentinelle] {len(alerts)} alerte(s)"
    message["From"] = config.SMTP_USER
    message["To"] = config.ALERT_RECIPIENT
    lines = [f"[{a.kind}] {a.source} -> {a.target} : {a.detail}" for a in alerts]
    message.set_content("\n".join(lines))
    return message


def send_email(alerts):
    if not alerts:
        return
    with smtplib.SMTP(config.SMTP_HOST, config.SMTP_PORT) as smtp:
        smtp.starttls()
        smtp.login(config.SMTP_USER, config.SMTP_PASSWORD)
        smtp.send_message(format_email(alerts))


def send_webhook(alerts, url=None):
    """Envoie les alertes à un webhook (Discord, Mattermost, Slack...)."""
    url = url or config.WEBHOOK_URL
    if not alerts or not url:
        return
    lines = [f"[{a.kind}] {a.source} -> {a.target} : {a.detail}" for a in alerts]
    requests.post(url, json={"content": "\n".join(lines)}, timeout=10)
