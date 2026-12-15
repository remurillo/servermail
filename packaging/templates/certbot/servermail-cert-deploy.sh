#!/usr/bin/env bash
# ServerMail — Hook global de renovación Certbot (/etc/letsencrypt/renewal-hooks/deploy/)
set -euo pipefail

if [[ -f /etc/postfix/vmail_ssl.map ]]; then
  postmap -F /etc/postfix/vmail_ssl.map
fi

systemctl reload postfix dovecot nginx || true
