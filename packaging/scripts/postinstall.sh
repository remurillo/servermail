#!/usr/bin/env bash
set -euo pipefail

TMPL_DIR="/usr/share/servermail/templates"
MIGRATION_SQL="/usr/share/servermail/migrations/001_init.sql"
CFG_DIR="/etc/servermail"
CFG_FILE="${CFG_DIR}/config.json"
DB_NAME="servermail"
DB_USER="servermail"

# 0. Configurar repositorio APT oficial firmado de ServerMail (solo Debian/Ubuntu)
if command -v apt-get >/dev/null 2>&1 && [[ -f /usr/share/servermail/apt/servermail.gpg ]]; then
  install -d -m 0755 /usr/share/keyrings
  install -m 0644 /usr/share/servermail/apt/servermail.gpg /usr/share/keyrings/servermail.gpg
  if [[ ! -f /etc/apt/sources.list.d/servermail.list ]]; then
    echo "deb [arch=amd64 signed-by=/usr/share/keyrings/servermail.gpg] https://servermail.es/apt stable main" > /etc/apt/sources.list.d/servermail.list
    chmod 0644 /etc/apt/sources.list.d/servermail.list
  fi
fi

# 0b. Configurar repositorio DNF/RPM oficial firmado de ServerMail (solo Fedora/Rocky/Alma/RHEL)
if (command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1) && [[ -f /usr/share/servermail/apt/RPM-GPG-KEY-servermail ]]; then
  install -d -m 0755 /etc/pki/rpm-gpg /etc/yum.repos.d
  install -m 0644 /usr/share/servermail/apt/RPM-GPG-KEY-servermail /etc/pki/rpm-gpg/RPM-GPG-KEY-servermail
  if [[ ! -f /etc/yum.repos.d/servermail.repo ]]; then
    cat > /etc/yum.repos.d/servermail.repo <<'EOF'
[servermail]
name=ServerMail Official Repository
baseurl=https://servermail.es/apt/rpm/
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-servermail
EOF
    chmod 0644 /etc/yum.repos.d/servermail.repo
  fi
fi

# 1. Usuarios de sistema (servermail sin privilegios + vmail uid/gid 2000)
if ! id -u servermail >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin servermail
fi
if ! getent group vmail >/dev/null 2>&1; then
  groupadd -g 2000 vmail
fi
if ! id -u vmail >/dev/null 2>&1; then
  useradd -u 2000 -g 2000 --home-dir /var/vmail --create-home --shell /usr/sbin/nologin vmail
fi

mkdir -p /var/vmail /var/www/html /var/lib/rspamd/dkim /var/lib/rspamd/servermail /var/lib/servermail/quarantine /etc/dovecot/servermail.d /etc/postfix/sql /etc/postfix/ldap "${CFG_DIR}" "${CFG_DIR}/idiomas"
if [[ -d /usr/share/servermail/idiomas ]]; then
  for langf in /usr/share/servermail/idiomas/*.conf; do
    [[ -f "${langf}" ]] || continue
    basef="$(basename "${langf}")"
    if [[ ! -f "${CFG_DIR}/idiomas/${basef}" ]]; then
      cp "${langf}" "${CFG_DIR}/idiomas/${basef}"
      chmod 0644 "${CFG_DIR}/idiomas/${basef}"
    fi
  done
fi
chown -R vmail:vmail /var/vmail
chmod 0750 /var/lib/servermail/quarantine
if id -u _rspamd >/dev/null 2>&1; then
  chown -R _rspamd:_rspamd /var/lib/rspamd/dkim /var/lib/rspamd/servermail
fi
chmod 0750 /var/lib/rspamd/dkim /var/lib/rspamd/servermail

# Asegurar certificado temporal snakeoil para el arranque inicial antes de Let's Encrypt
if [[ ! -f /etc/ssl/certs/ssl-cert-snakeoil.pem || ! -f /etc/ssl/private/ssl-cert-snakeoil.key ]]; then
  if command -v make-ssl-cert >/dev/null 2>&1; then
    make-ssl-cert generate-default-snakeoil --force-overwrite || true
  elif command -v openssl >/dev/null 2>&1; then
    mkdir -p /etc/ssl/certs /etc/ssl/private
    chmod 0710 /etc/ssl/private
    openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
      -subj "/CN=$(hostname -f 2>/dev/null || hostname || echo mail.localhost)" \
      -keyout /etc/ssl/private/ssl-cert-snakeoil.key \
      -out /etc/ssl/certs/ssl-cert-snakeoil.pem >/dev/null 2>&1 || true
    chmod 0644 /etc/ssl/certs/ssl-cert-snakeoil.pem
    chmod 0640 /etc/ssl/private/ssl-cert-snakeoil.key
  fi
fi

# 2. Detectar hostname y dominio base
# Si el VPS solo tiene un dominio raíz (ej. dominio.com, un solo punto), usar mail.<dominio> para Postfix y PTR
RAW_HOST="$(hostname -f 2>/dev/null || hostname || echo mail.localhost)"
DOT_COUNT="$(awk -F'.' '{print NF-1}' <<< "${RAW_HOST}")"
if [[ "${DOT_COUNT}" -eq 1 && "${RAW_HOST}" != *.local && "${RAW_HOST}" != *.localhost ]]; then
  BASE_DOMAIN="${RAW_HOST}"
  HOST_FQDN="mail.${RAW_HOST}"
else
  HOST_FQDN="${RAW_HOST}"
  BASE_DOMAIN="${HOST_FQDN#*.}"
  if [[ "${BASE_DOMAIN}" == "${HOST_FQDN}" ]]; then
    BASE_DOMAIN="${HOST_FQDN}"
  fi
fi
PUBLIC_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
if [[ -z "${PUBLIC_IP}" ]] && command -v ip >/dev/null 2>&1; then
  PUBLIC_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}' || true)"
fi

# 3. Configurar MariaDB (idempotente: preserva contraseña SQL si ya existe config.json)
systemctl enable --now mariadb >/dev/null 2>&1 || true

DB_PASS=""
if [[ -f "${CFG_FILE}" ]]; then
  DB_PASS="$(sed -n 's/.*"db_dsn": *"[^:]*:\([^@]*\)@.*/\1/p' "${CFG_FILE}" || true)"
fi
if [[ -z "${DB_PASS}" ]]; then
  DB_PASS="$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 28 || true)"
fi

if command -v mariadb >/dev/null 2>&1 || command -v mysql >/dev/null 2>&1; then
  SQL_BIN="$(command -v mariadb || command -v mysql)"
  "${SQL_BIN}" -u root <<SQL
CREATE DATABASE IF NOT EXISTS \`${DB_NAME}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS '${DB_USER}'@'127.0.0.1' IDENTIFIED BY '${DB_PASS}';
CREATE USER IF NOT EXISTS '${DB_USER}'@'localhost' IDENTIFIED BY '${DB_PASS}';
ALTER USER '${DB_USER}'@'127.0.0.1' IDENTIFIED BY '${DB_PASS}';
ALTER USER '${DB_USER}'@'localhost' IDENTIFIED BY '${DB_PASS}';
GRANT ALL PRIVILEGES ON \`${DB_NAME}\`.* TO '${DB_USER}'@'127.0.0.1';
GRANT ALL PRIVILEGES ON \`${DB_NAME}\`.* TO '${DB_USER}'@'localhost';
FLUSH PRIVILEGES;
SQL
fi

render_tmpl() {
  local src="$1"
  local dst="$2"
  sed \
    -e "s|__HOSTNAME__|${HOST_FQDN}|g" \
    -e "s|__DOMAIN__|${BASE_DOMAIN}|g" \
    -e "s|__DB_NAME__|${DB_NAME}|g" \
    -e "s|__DB_USER__|${DB_USER}|g" \
    -e "s|__DB_PASS__|${DB_PASS}|g" \
    "${src}" > "${dst}"
}

# 4. Desplegar configuraciones modulares (solo primera instalación para no pisar ajustes)
if [[ ! -f "${CFG_DIR}/.stack_configured" ]]; then
  # Postfix main.cf + mapas SQL + SNI
  render_tmpl "${TMPL_DIR}/postfix/main.cf.tmpl" /etc/postfix/main.cf
  for map in mysql-virtual-mailbox-domains mysql-virtual-mailbox-maps mysql-virtual-alias-maps mysql-sender-login-maps mysql-sender-bcc-maps mysql-recipient-bcc-maps mysql-transport-maps; do
    render_tmpl "${TMPL_DIR}/postfix/${map}.cf.tmpl" "/etc/postfix/sql/${map}.cf"
    chmod 0640 "/etc/postfix/sql/${map}.cf"
    chgrp postfix "/etc/postfix/sql/${map}.cf" 2>/dev/null || true
  done
  if [[ -f "${TMPL_DIR}/postfix/internal-sent-reject.regexp" ]]; then
    cp "${TMPL_DIR}/postfix/internal-sent-reject.regexp" /etc/postfix/internal-sent-reject.regexp
    chmod 0644 /etc/postfix/internal-sent-reject.regexp
  fi
  touch /etc/postfix/vmail_ssl.map
  postmap -F /etc/postfix/vmail_ssl.map 2>/dev/null || true

  # Postfix master.cf: habilitar puertos 587 (submission STARTTLS) y 465 (smtps TLS)
  # Debian/Ubuntu usa chroot=y; Fedora/RHEL usa chroot=n
  PF_CHROOT="y"
  if ! command -v apt-get >/dev/null 2>&1; then
    PF_CHROOT="n"
  fi
  if command -v postconf >/dev/null 2>&1; then
    postconf -M submission/inet="submission inet n - ${PF_CHROOT} - - smtpd"
    postconf -P "submission/inet/syslog_name=postfix/submission"
    postconf -P "submission/inet/smtpd_tls_security_level=encrypt"
    postconf -P "submission/inet/smtpd_sasl_auth_enable=yes"
    postconf -P "submission/inet/smtpd_tls_auth_only=yes"
    postconf -P "submission/inet/smtpd_client_restrictions=permit_sasl_authenticated,reject"
    postconf -P "submission/inet/smtpd_recipient_restrictions=\$servermail_submission_recipient_restrictions"
    postconf -P "submission/inet/milter_macro_daemon_name=ORIGINATING"

    postconf -M smtps/inet="smtps inet n - ${PF_CHROOT} - - smtpd"
    postconf -P "smtps/inet/syslog_name=postfix/smtps"
    postconf -P "smtps/inet/smtpd_tls_wrappermode=yes"
    postconf -P "smtps/inet/smtpd_sasl_auth_enable=yes"
    postconf -P "smtps/inet/smtpd_client_restrictions=permit_sasl_authenticated,reject"
    postconf -P "smtps/inet/smtpd_recipient_restrictions=\$servermail_submission_recipient_restrictions"
    postconf -P "smtps/inet/milter_macro_daemon_name=ORIGINATING"
  fi

  # Dovecot (detección automática 2.3 vs 2.4+ para Debian 12/Ubuntu 24.04 y Debian 13)
  if [[ -f /etc/dovecot/conf.d/10-auth.conf ]]; then
    sed -i 's|^!include auth-system.conf.ext|#!include auth-system.conf.ext|' /etc/dovecot/conf.d/10-auth.conf || true
  fi
  DOVECOT_VER="$(dovecot --version 2>/dev/null || echo 2.3)"
  if [[ "${DOVECOT_VER}" == 2.4* || "${DOVECOT_VER}" == 2.5* || "${DOVECOT_VER}" == 3.* ]]; then
    render_tmpl "${TMPL_DIR}/dovecot/99-servermail-2.4.conf.tmpl" /etc/dovecot/conf.d/99-servermail.conf
    chmod 0640 /etc/dovecot/conf.d/99-servermail.conf
    chgrp dovecot /etc/dovecot/conf.d/99-servermail.conf 2>/dev/null || true
  else
    render_tmpl "${TMPL_DIR}/dovecot/99-servermail.conf.tmpl" /etc/dovecot/conf.d/99-servermail.conf
    render_tmpl "${TMPL_DIR}/dovecot/dovecot-sql.conf.ext.tmpl" /etc/dovecot/dovecot-sql.conf.ext
    render_tmpl "${TMPL_DIR}/dovecot/dovecot-dict-sql.conf.ext.tmpl" /etc/dovecot/dovecot-dict-sql.conf.ext
    chmod 0640 /etc/dovecot/dovecot-sql.conf.ext /etc/dovecot/dovecot-dict-sql.conf.ext
    chgrp dovecot /etc/dovecot/dovecot-sql.conf.ext /etc/dovecot/dovecot-dict-sql.conf.ext 2>/dev/null || true
  fi

  # Rspamd
  mkdir -p /etc/rspamd/local.d
  cp "${TMPL_DIR}/rspamd/dkim_signing.conf" /etc/rspamd/local.d/dkim_signing.conf
  cp "${TMPL_DIR}/rspamd/milter_headers.conf" /etc/rspamd/local.d/milter_headers.conf
  cp "${TMPL_DIR}/rspamd/redis.conf" /etc/rspamd/local.d/redis.conf

  # Nginx (sites-available/sites-enabled en Debian/Ubuntu; conf.d en Fedora/RHEL)
  mkdir -p /etc/nginx/snippets
  if [[ -d /etc/nginx/sites-available ]]; then
    render_tmpl "${TMPL_DIR}/nginx/servermail.conf.tmpl" /etc/nginx/sites-available/servermail.conf
    rm -f /etc/nginx/sites-enabled/default
    ln -sf /etc/nginx/sites-available/servermail.conf /etc/nginx/sites-enabled/servermail.conf
  else
    mkdir -p /etc/nginx/conf.d
    render_tmpl "${TMPL_DIR}/nginx/servermail.conf.tmpl" /etc/nginx/conf.d/servermail.conf
    if [[ -f /etc/nginx/nginx.conf ]]; then
      sed -i -E 's/listen[[:space:]]+80[[:space:]]+default_server;/listen 80;/g; s/listen[[:space:]]+\[::\]:80[[:space:]]+default_server;/listen [::]:80;/g' /etc/nginx/nginx.conf || true
    fi
  fi

  # Fail2ban (módulo opcional activado por defecto en instalaciones nuevas si está instalado)
  if command -v fail2ban-client >/dev/null 2>&1 || [[ -d /etc/fail2ban ]]; then
    mkdir -p /etc/fail2ban/jail.d /etc/fail2ban/filter.d
    cp "${TMPL_DIR}/fail2ban/filter-servermail.conf" /etc/fail2ban/filter.d/servermail.conf
    cp "${TMPL_DIR}/fail2ban/servermail.local" /etc/fail2ban/jail.d/servermail.local
    FRESH_ENABLE_F2B=1
  fi

  # Certbot global deploy-hook
  mkdir -p /etc/letsencrypt/renewal-hooks/deploy
  cp "${TMPL_DIR}/certbot/servermail-cert-deploy.sh" /etc/letsencrypt/renewal-hooks/deploy/servermail-cert-deploy.sh
  chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/servermail-cert-deploy.sh

  touch "${CFG_DIR}/.stack_configured"
else
  # Autorreparación al actualizar en Debian 13 (Dovecot 2.4+ y Fail2ban backend systemd)
  if [[ -f /etc/dovecot/conf.d/10-auth.conf ]]; then
    sed -i 's|^!include auth-system.conf.ext|#!include auth-system.conf.ext|' /etc/dovecot/conf.d/10-auth.conf || true
  fi
  DOVECOT_VER="$(dovecot --version 2>/dev/null || echo 2.3)"
  if [[ "${DOVECOT_VER}" == 2.4* || "${DOVECOT_VER}" == 2.5* || "${DOVECOT_VER}" == 3.* ]]; then
    if [[ -f /etc/dovecot/conf.d/99-servermail.conf ]] && { grep -q "mail_location" /etc/dovecot/conf.d/99-servermail.conf || grep -q "'%s'" /etc/dovecot/conf.d/99-servermail.conf || ! grep -q "mail_inbox_path" /etc/dovecot/conf.d/99-servermail.conf || ! grep -q "auth_username_format" /etc/dovecot/conf.d/99-servermail.conf || ! grep -q "auto = subscribe" /etc/dovecot/conf.d/99-servermail.conf || ! grep -q "managesieve" /etc/dovecot/conf.d/99-servermail.conf || ! grep -q 'quota "User quota"' /etc/dovecot/conf.d/99-servermail.conf || ! grep -q "servermail_before" /etc/dovecot/conf.d/99-servermail.conf || ! grep -q "acl_sharing_map" /etc/dovecot/conf.d/99-servermail.conf || ! grep -q "iterate_query" /etc/dovecot/conf.d/99-servermail.conf; }; then
      render_tmpl "${TMPL_DIR}/dovecot/99-servermail-2.4.conf.tmpl" /etc/dovecot/conf.d/99-servermail.conf
      chmod 0640 /etc/dovecot/conf.d/99-servermail.conf
      chgrp dovecot /etc/dovecot/conf.d/99-servermail.conf 2>/dev/null || true
    fi
  else
    # Dovecot 2.3: drop-in no destructivo para auto-guardado en Enviados (SMTP/PHP)
    if [[ -f /etc/dovecot/conf.d/99-servermail.conf ]] && ! grep -q "10-auto-save-sent.sieve" /etc/dovecot/conf.d/99-servermail.conf 2>/dev/null; then
      cat > /etc/dovecot/servermail.d/10-auto-save-sent.conf <<'EOF'
# ServerMail — Copia automática en Enviados (SMTP/PHP)
recipient_delimiter = +
plugin {
  sieve_before = /etc/dovecot/sieve/before.d/10-auto-save-sent.sieve
}
EOF
      chmod 0644 /etc/dovecot/servermail.d/10-auto-save-sent.conf
    fi
    # Dovecot 2.3: drop-in no destructivo para carpetas compartidas IMAP ACL (RFC 4314 / SOGo)
    if [[ -f /etc/dovecot/conf.d/99-servermail.conf ]] && ! grep -q "imap_acl" /etc/dovecot/conf.d/99-servermail.conf 2>/dev/null; then
      cat > /etc/dovecot/servermail.d/20-imap-acl.conf <<'EOF'
# ServerMail — Carpetas compartidas IMAP ACL (RFC 4314 / SOGo / clientes IMAP)
mail_plugins = $mail_plugins acl

protocol imap {
  mail_plugins = $mail_plugins acl imap_acl
}

plugin {
  acl = vfile
  acl_shared_dict = file:/var/vmail/shared-mailboxes.db
}

namespace inbox {
  type = private
  separator = /
}

namespace shared {
  type = shared
  separator = /
  prefix = shared/%%u/
  location = maildir:%%h/Maildir:INDEXPVT=~/Maildir/shared/%%u
  subscriptions = no
  list = children
}
EOF
      chmod 0644 /etc/dovecot/servermail.d/20-imap-acl.conf
    fi
    if [[ -f /etc/dovecot/dovecot-sql.conf.ext ]] && ! grep -q "iterate_query" /etc/dovecot/dovecot-sql.conf.ext 2>/dev/null; then
      printf '\niterate_query = SELECT email AS user FROM mailboxes WHERE active = 1\n' >> /etc/dovecot/dovecot-sql.conf.ext
    fi
  fi
  # SOGo: habilitar compatibilidad IMAP ACL RFC 4314 en instalaciones existentes
  if [[ -f /etc/sogo/sogo.conf ]] && ! grep -q "SOGoIMAPAclConformsToIMAPExt" /etc/sogo/sogo.conf 2>/dev/null; then
    sed -i '/SOGoIMAPServer/a\  SOGoIMAPAclStyle = rfc4314;\n  SOGoIMAPAclConformsToIMAPExt = YES;' /etc/sogo/sogo.conf || true
    chgrp sogo /etc/sogo/sogo.conf 2>/dev/null || true
    chmod 0640 /etc/sogo/sogo.conf 2>/dev/null || true
    for sogo_svc in sogod sogo; do
      if systemctl is-active --quiet "${sogo_svc}" 2>/dev/null; then
        systemctl restart "${sogo_svc}" >/dev/null 2>&1 || true
        break
      fi
    done
  fi
  if [[ -d /etc/fail2ban ]]; then
    if [[ -f "${TMPL_DIR}/fail2ban/filter-servermail.conf" ]]; then
      mkdir -p /etc/fail2ban/jail.d /etc/fail2ban/filter.d
      cp "${TMPL_DIR}/fail2ban/filter-servermail.conf" /etc/fail2ban/filter.d/servermail.conf
    fi
    if [[ -f "${TMPL_DIR}/fail2ban/servermail.local" ]] && ! grep -q "\[servermail\]" /etc/fail2ban/jail.d/servermail.local 2>/dev/null; then
      cp "${TMPL_DIR}/fail2ban/servermail.local" /etc/fail2ban/jail.d/servermail.local
    fi
  fi
  # Fase 5: aprovisionar mapas SQL de BCC y transport en actualizaciones existentes
  for map in mysql-sender-bcc-maps mysql-recipient-bcc-maps mysql-transport-maps; do
    if [[ ! -f "/etc/postfix/sql/${map}.cf" && -f "${TMPL_DIR}/postfix/${map}.cf.tmpl" ]]; then
      render_tmpl "${TMPL_DIR}/postfix/${map}.cf.tmpl" "/etc/postfix/sql/${map}.cf"
      chmod 0640 "/etc/postfix/sql/${map}.cf"
      chgrp postfix "/etc/postfix/sql/${map}.cf" 2>/dev/null || true
    fi
  done
  # Copia automática en Enviados (SMTP/PHP): actualizar mapas SQL, recipient_delimiter y bloqueo externo +servermail-sent
  if [[ -f /etc/postfix/sql/mysql-sender-bcc-maps.cf && -f "${TMPL_DIR}/postfix/mysql-sender-bcc-maps.cf.tmpl" ]] && ! grep -q "auto_save_sent" /etc/postfix/sql/mysql-sender-bcc-maps.cf 2>/dev/null; then
    render_tmpl "${TMPL_DIR}/postfix/mysql-sender-bcc-maps.cf.tmpl" /etc/postfix/sql/mysql-sender-bcc-maps.cf
    chmod 0640 /etc/postfix/sql/mysql-sender-bcc-maps.cf
    chgrp postfix /etc/postfix/sql/mysql-sender-bcc-maps.cf 2>/dev/null || true
  fi
  if [[ -f /etc/postfix/sql/mysql-virtual-alias-maps.cf && -f "${TMPL_DIR}/postfix/mysql-virtual-alias-maps.cf.tmpl" ]] && ! grep -q "servermail-sent" /etc/postfix/sql/mysql-virtual-alias-maps.cf 2>/dev/null; then
    render_tmpl "${TMPL_DIR}/postfix/mysql-virtual-alias-maps.cf.tmpl" /etc/postfix/sql/mysql-virtual-alias-maps.cf
    chmod 0640 /etc/postfix/sql/mysql-virtual-alias-maps.cf
    chgrp postfix /etc/postfix/sql/mysql-virtual-alias-maps.cf 2>/dev/null || true
  fi
  if [[ -f "${TMPL_DIR}/postfix/internal-sent-reject.regexp" ]]; then
    cp "${TMPL_DIR}/postfix/internal-sent-reject.regexp" /etc/postfix/internal-sent-reject.regexp
    chmod 0644 /etc/postfix/internal-sent-reject.regexp
  fi
  if command -v postconf >/dev/null 2>&1; then
    if ! postconf -n sender_bcc_maps 2>/dev/null | grep -q mysql-sender-bcc-maps; then
      postconf -e "sender_bcc_maps=proxy:mysql:/etc/postfix/sql/mysql-sender-bcc-maps.cf" || true
      postconf -e "recipient_bcc_maps=proxy:mysql:/etc/postfix/sql/mysql-recipient-bcc-maps.cf" || true
      postconf -e "transport_maps=proxy:mysql:/etc/postfix/sql/mysql-transport-maps.cf" || true
    fi
    if [[ -z "$(postconf -h recipient_delimiter 2>/dev/null || true)" ]]; then
      postconf -e "recipient_delimiter=+" || true
    fi
    CUR_RCPT_RESTR="$(postconf -h smtpd_recipient_restrictions 2>/dev/null || true)"
    if [[ -n "${CUR_RCPT_RESTR}" ]] && ! grep -q "internal-sent-reject.regexp" <<< "${CUR_RCPT_RESTR}"; then
      postconf -e "smtpd_recipient_restrictions=check_recipient_access regexp:/etc/postfix/internal-sent-reject.regexp, ${CUR_RCPT_RESTR}" || true
    fi
    if ! postconf -n servermail_submission_recipient_restrictions 2>/dev/null | grep -q "internal-sent-reject.regexp"; then
      postconf -e "servermail_submission_recipient_restrictions=check_recipient_access regexp:/etc/postfix/internal-sent-reject.regexp, permit_sasl_authenticated, reject" || true
    fi
    for svc in submission smtps; do
      CUR_SVC_RESTR="$(postconf -P "${svc}/inet/smtpd_recipient_restrictions" 2>/dev/null | sed 's/^[^=]*= *//' || true)"
      if [[ -n "${CUR_SVC_RESTR}" ]] && ! grep -qE "internal-sent-reject\.regexp|servermail_submission_recipient_restrictions" <<< "${CUR_SVC_RESTR}"; then
        postconf -P "${svc}/inet/smtpd_recipient_restrictions=\$servermail_submission_recipient_restrictions" || true
      fi
    done
  fi
  # Ampliar proxy_read_timeout de Nginx para instalaciones de módulos pesados (Netdata / webmails)
  for nf in /etc/nginx/sites-available/servermail*.conf /etc/nginx/conf.d/servermail*.conf; do
    if [[ -f "${nf}" ]] && grep -q "proxy_read_timeout 120s;" "${nf}" 2>/dev/null; then
      sed -i 's/proxy_read_timeout 120s;/proxy_read_timeout 480s;/g' "${nf}" || true
    fi
  done
fi

# 4b. Script Sieve global (sieve_before) para copia automática en Enviados (SMTP/PHP)
if [[ -f "${TMPL_DIR}/dovecot/10-auto-save-sent.sieve" ]]; then
  mkdir -p /etc/dovecot/sieve/before.d
  cp "${TMPL_DIR}/dovecot/10-auto-save-sent.sieve" /etc/dovecot/sieve/before.d/10-auto-save-sent.sieve
  chmod 0755 /etc/dovecot/sieve /etc/dovecot/sieve/before.d
  chmod 0644 /etc/dovecot/sieve/before.d/10-auto-save-sent.sieve
  if command -v sievec >/dev/null 2>&1; then
    sievec /etc/dovecot/sieve/before.d/10-auto-save-sent.sieve 2>/dev/null || true
    chmod 0644 /etc/dovecot/sieve/before.d/10-auto-save-sent.svbin 2>/dev/null || true
  fi
fi

# 5. Bootstrap de BD, config.json y credenciales iniciales de admin
DB_DSN="${DB_USER}:${DB_PASS}@tcp(127.0.0.1:3306)/${DB_NAME}"
/usr/local/bin/servermail-server \
  --bootstrap \
  --config "${CFG_FILE}" \
  --base-path /servermail \
  --db-dsn "${DB_DSN}" \
  --migration-sql "${MIGRATION_SQL}" \
  --hostname "${HOST_FQDN}" \
  --public-ip "${PUBLIC_IP}" \
  --credentials-out /root/servermail-credentials.txt

chown root:servermail "${CFG_DIR}" "${CFG_FILE}"
chmod 0750 "${CFG_DIR}"
chmod 0640 "${CFG_FILE}"

# 5b. SELinux (Fedora / Rocky / AlmaLinux / RHEL)
if command -v setsebool >/dev/null 2>&1; then
  setsebool -P httpd_can_network_connect 1 >/dev/null 2>&1 || true
  setsebool -P httpd_can_sendmail 1 >/dev/null 2>&1 || true
fi
if command -v restorecon >/dev/null 2>&1; then
  restorecon -RF /etc/nginx /etc/postfix /etc/dovecot /var/vmail /usr/local/bin/servermail /usr/local/bin/servermail-agent /usr/local/bin/servermail-server >/dev/null 2>&1 || true
fi

# 6. Asegurar directorios spool/tmpfiles (clave en Fedora 45 RPM) y arrancar servicios
if command -v systemd-tmpfiles >/dev/null 2>&1; then
  systemd-tmpfiles --create >/dev/null 2>&1 || true
fi
mkdir -p /var/spool/postfix/private
chown postfix:root /var/spool/postfix/private 2>/dev/null || true
chmod 0700 /var/spool/postfix/private 2>/dev/null || true
if command -v postfix >/dev/null 2>&1; then
  postfix check >/dev/null 2>&1 || true
fi

REDIS_SVC="redis-server"
for cand in redis-server valkey redis; do
  if [[ -f "/usr/lib/systemd/system/${cand}.service" || -f "/lib/systemd/system/${cand}.service" ]]; then
    REDIS_SVC="${cand}"
    break
  fi
done
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload || true
  for svc in "${REDIS_SVC}" rspamd dovecot postfix nginx servermail-agent servermail-server; do
    systemctl enable "${svc}" >/dev/null 2>&1 || true
    systemctl restart "${svc}" >/dev/null 2>&1 || true
  done
  if [[ -f /usr/lib/systemd/system/crond.service ]]; then
    systemctl enable --now crond >/dev/null 2>&1 || true
  fi
  # Fail2Ban: activar por defecto solo en instalación nueva; en actualizaciones respetar si el admin lo desactivó
  if [[ "${FRESH_ENABLE_F2B:-0}" == "1" ]]; then
    systemctl enable fail2ban >/dev/null 2>&1 || true
    systemctl restart fail2ban >/dev/null 2>&1 || true
  elif systemctl is-active --quiet fail2ban 2>/dev/null; then
    systemctl restart fail2ban >/dev/null 2>&1 || true
  fi
fi

# 7. Si existen ficheros dovecot-acl migrados y el índice compartido está vacío, recalcular automáticamente
if command -v doveadm >/dev/null 2>&1 && [[ ! -s /var/vmail/shared-mailboxes.db ]]; then
  if find /var/vmail -maxdepth 6 -name 'dovecot-acl' -print -quit 2>/dev/null | grep -q .; then
    doveadm acl recalc -A >/dev/null 2>&1 || true
  fi
fi
