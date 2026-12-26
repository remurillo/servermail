#!/usr/bin/env bash
# ServerMail — Hook global de renovación Certbot (/etc/letsencrypt/renewal-hooks/deploy/)
set -euo pipefail

if [[ -f /etc/postfix/vmail_ssl.map ]]; then
  SNI_MAP="$(postconf -h tls_server_sni_maps 2>/dev/null || true)"
  if [[ -z "${SNI_MAP}" ]]; then
    SNI_MAP="/etc/postfix/vmail_ssl.map"
  fi
  postmap -F "${SNI_MAP}"
fi

systemctl reload postfix dovecot nginx || true
