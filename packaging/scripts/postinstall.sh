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
    echo "deb [arch=amd64 signed-by=/usr/share/keyrings/servermail.gpg] https://repo.servermail.es/apt stable main" > /etc/apt/sources.list.d/servermail.list
    chmod 0644 /etc/apt/sources.list.d/servermail.list
  elif grep -q "https://servermail\.es/apt" /etc/apt/sources.list.d/servermail.list 2>/dev/null; then
    sed -i 's|https://servermail\.es/apt|https://repo.servermail.es/apt|g' /etc/apt/sources.list.d/servermail.list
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
baseurl=https://repo.servermail.es/rpm/
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-servermail
EOF
    chmod 0644 /etc/yum.repos.d/servermail.repo
  elif grep -q "https://servermail\.es/apt/rpm" /etc/yum.repos.d/servermail.repo 2>/dev/null; then
    sed -i 's|https://servermail\.es/apt/rpm|https://repo.servermail.es/rpm|g' /etc/yum.repos.d/servermail.repo
    chmod 0644 /etc/yum.repos.d/servermail.repo
  fi
fi

# 1. Usuarios de sistema (servermail sin privilegios + vmail uid/gid 2000)
mkdir -p /var/vmail /var/www/html /var/lib/rspamd/dkim /var/lib/rspamd/servermail /var/lib/servermail/quarantine /etc/dovecot/servermail.d /etc/postfix/sql /etc/postfix/ldap "${CFG_DIR}" "${CFG_DIR}/idiomas"
if ! id -u servermail >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin servermail
fi
if ! getent group vmail >/dev/null 2>&1; then
  groupadd -g 2000 vmail
fi
if ! id -u vmail >/dev/null 2>&1; then
  useradd -u 2000 -g 2000 --home-dir /var/vmail --no-create-home --shell /usr/sbin/nologin vmail
fi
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
  PF_SNI_TYPE="hash"
  if command -v postconf >/dev/null 2>&1; then
    PF_MAP_TYPES="$(postconf -m 2>/dev/null || true)"
    PF_DEFAULT_DB="$(postconf -h default_database_type 2>/dev/null || echo hash)"
    if ! grep -qx "hash" <<< "${PF_MAP_TYPES}" && grep -qx "lmdb" <<< "${PF_MAP_TYPES}"; then
      PF_SNI_TYPE="lmdb"
    elif [[ "${PF_DEFAULT_DB}" == "lmdb" ]] && grep -qx "lmdb" <<< "${PF_MAP_TYPES}"; then
      PF_SNI_TYPE="lmdb"
    fi
    postconf -e "tls_server_sni_maps=${PF_SNI_TYPE}:/etc/postfix/vmail_ssl.map" || true
  fi
  postmap -F "${PF_SNI_TYPE}:/etc/postfix/vmail_ssl.map" 2>/dev/null || true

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
  # SOGo: habilitar compatibilidad IMAP ACL RFC 4314 y Exchange ActiveSync (EAS) en instalaciones existentes
  SOGO_NEED_RESTART=0
  if [[ -f /etc/sogo/sogo.conf ]] && ! grep -q "SOGoIMAPAclConformsToIMAPExt" /etc/sogo/sogo.conf 2>/dev/null; then
    sed -i '/SOGoIMAPServer/a\  SOGoIMAPAclStyle = rfc4314;\n  SOGoIMAPAclConformsToIMAPExt = YES;' /etc/sogo/sogo.conf || true
    SOGO_NEED_RESTART=1
  fi
  if [[ -x /usr/sbin/sogod ]]; then
    # Nota: sogo-activesync se instala automáticamente desde servermail-agent al arrancar
    # (fuera del bloqueo de dpkg/dnf que impide ejecutar apt/dnf dentro de postinstall.sh).
    if [[ -f /etc/sogo/sogo.conf ]] && ! grep -q "SOGoMaximumPingInterval" /etc/sogo/sogo.conf 2>/dev/null; then
      sed -i 's/WOWorkersCount = 3;/WOWorkersCount = 15;/g' /etc/sogo/sogo.conf || true
      sed -i '/WOPort =/a\  WOWatchDogRequestTimeout = 60;\n  SOGoPasswordChangeEnabled = NO;\n  SOGoMaximumPingInterval = 3540;\n  SOGoMaximumSyncInterval = 3540;\n  SOGoInternalSyncInterval = 30;' /etc/sogo/sogo.conf || true
      SOGO_NEED_RESTART=1
    fi
    # Eliminar límites fijos de ActiveSync que provocan bucles SyncKey / contactos vacíos en Samsung Galaxy
    if [[ -f /etc/sogo/sogo.conf ]] && grep -qE '^[[:space:]]*(SOGoMaximumSyncWindowSize|SOGoMaximumSyncResponseSize)[[:space:]]*=' /etc/sogo/sogo.conf 2>/dev/null; then
      sed -i -E '/^[[:space:]]*(SOGoMaximumSyncWindowSize|SOGoMaximumSyncResponseSize)[[:space:]]*=/d' /etc/sogo/sogo.conf || true
      SOGO_NEED_RESTART=1
    fi
    if [[ -f /etc/sogo/sogo.conf ]] && ! grep -q "OCSCacheFolderURL" /etc/sogo/sogo.conf 2>/dev/null; then
      SOGO_BASE_DSN="$(sed -nE 's|^[[:space:]]*SOGoProfileURL[[:space:]]*=[[:space:]]*"([^"]+)/sogo_user_profile".*|\1|p' /etc/sogo/sogo.conf | head -n 1)"
      if [[ -n "${SOGO_BASE_DSN}" ]]; then
        sed -i "/OCSAdminURL/a\\  OCSCacheFolderURL = \"${SOGO_BASE_DSN}/sogo_cache_folder\";" /etc/sogo/sogo.conf || true
        SOGO_NEED_RESTART=1
      fi
    fi
    if [[ -f /etc/sogo/sogo.conf ]] && ! grep -q "SOGoPasswordChangeEnabled" /etc/sogo/sogo.conf 2>/dev/null; then
      sed -i '/SOGoTrustProxyAuthentication/a\  SOGoPasswordChangeEnabled = NO;' /etc/sogo/sogo.conf || true
      SOGO_NEED_RESTART=1
    fi
    if [[ -f /etc/sogo/sogo.conf ]] && ! grep -q "SOGoMailAuxiliaryUserAccountsEnabled" /etc/sogo/sogo.conf 2>/dev/null; then
      sed -i '/SOGoForceExternalLoginWithEmail/a\  SOGoMailAuxiliaryUserAccountsEnabled = YES;' /etc/sogo/sogo.conf || true
      SOGO_NEED_RESTART=1
    fi
    if [[ -f /etc/sogo/sogo.conf ]] && grep -q 'SOGoSMTPServer = "smtp://127.0.0.1:587' /etc/sogo/sogo.conf 2>/dev/null; then
      sed -i 's|SOGoSMTPServer = "smtp://127.0.0.1:587[^"]*";|SOGoSMTPServer = "127.0.0.1";\n  WOSMTPTrustsUntrustedServer = YES;|g' /etc/sogo/sogo.conf || true
      sed -i '/^[[:space:]]*SOGoSMTPAuthenticationType = PLAIN;/d' /etc/sogo/sogo.conf || true
      SOGO_NEED_RESTART=1
    fi
    # Evitar que systemd limite SOGo a PREFORK=3 (bloquea ActiveSync)
    SOGO_ENV_FILE="/etc/default/sogo"
    if [[ ! -d /etc/default && -d /etc/sysconfig ]]; then
      SOGO_ENV_FILE="/etc/sysconfig/sogo"
    fi
    if ! grep -qE '^[[:space:]]*PREFORK=' "${SOGO_ENV_FILE}" 2>/dev/null; then
      printf '# Gestionado por ServerMail — Workers SOGo para Webmail + Exchange ActiveSync\nPREFORK=15\n' > "${SOGO_ENV_FILE}"
      chmod 0644 "${SOGO_ENV_FILE}"
      SOGO_NEED_RESTART=1
    fi
    # Cron de mantenimiento SOGo (expiración de sesiones y alarmas por email)
    if [[ -d /etc/cron.d && ! -f /etc/cron.d/servermail-sogo ]]; then
      cat > /etc/cron.d/servermail-sogo <<'EOF'
# Gestionado por ServerMail — Mantenimiento SOGo (expiración de sesiones y alarmas por email)
* * * * * sogo /usr/sbin/sogo-tool expire-sessions 60 >/dev/null 2>&1
* * * * * sogo /usr/sbin/sogo-ealarms-notify >/dev/null 2>&1
EOF
      chmod 0644 /etc/cron.d/servermail-sogo
    fi
    if [[ -f /etc/nginx/snippets/servermail-webmail-sogo.conf ]] && ! grep -q "location = /principals" /etc/nginx/snippets/servermail-webmail-sogo.conf 2>/dev/null; then
      cat >> /etc/nginx/snippets/servermail-webmail-sogo.conf <<'EOF'

location = /principals {
    return 301 /SOGo/dav/;
}
EOF
    fi
    if [[ -f /etc/nginx/snippets/servermail-webmail-sogo.conf ]] && ! grep -q "Microsoft-Server-ActiveSync" /etc/nginx/snippets/servermail-webmail-sogo.conf 2>/dev/null; then
      cat >> /etc/nginx/snippets/servermail-webmail-sogo.conf <<'EOF'

location ^~ /Microsoft-Server-ActiveSync {
    proxy_pass http://127.0.0.1:20000/SOGo/Microsoft-Server-ActiveSync;
    proxy_redirect http://127.0.0.1:20000/Microsoft-Server-ActiveSync /;
    proxy_redirect http://127.0.0.1:20000/ /;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header Host $host;
    proxy_set_header x-webobjects-remote-host $remote_addr;
    proxy_set_header x-webobjects-server-protocol $scheme;
    proxy_set_header x-webobjects-server-name $server_name;
    proxy_set_header x-webobjects-server-url $scheme://$host;
    proxy_set_header x-webobjects-server-port $server_port;
    proxy_connect_timeout 75;
    proxy_send_timeout 3600;
    proxy_read_timeout 3600;
    proxy_buffer_size 64k;
    proxy_buffers 8 64k;
    proxy_busy_buffers_size 64k;
}
EOF
    fi
  fi
  if [[ "${SOGO_NEED_RESTART}" == "1" && -f /etc/sogo/sogo.conf ]]; then
    chgrp sogo /etc/sogo/sogo.conf 2>/dev/null || true
    chmod 0640 /etc/sogo/sogo.conf 2>/dev/null || true
    for sogo_svc in sogod sogo; do
      if systemctl is-active --quiet "${sogo_svc}" 2>/dev/null; then
        systemctl restart "${sogo_svc}" >/dev/null 2>&1 || true
        break
      fi
    done
  fi
  # Dovecot: ampliar mail_max_userip_connections a 50 en instalaciones existentes (móviles + SOGo/ActiveSync)
  if [[ -f /etc/dovecot/conf.d/99-servermail.conf ]] && ! grep -q "mail_max_userip_connections" /etc/dovecot/conf.d/99-servermail.conf 2>/dev/null; then
    if [[ "${DOVECOT_VER}" == 2.4* || "${DOVECOT_VER}" == 2.5* || "${DOVECOT_VER}" == 3.* ]]; then
      sed -i '/^last_valid_uid =/a\mail_max_userip_connections = 50' /etc/dovecot/conf.d/99-servermail.conf || true
    else
      sed -i '/^protocol imap {/a\  mail_max_userip_connections = 50' /etc/dovecot/conf.d/99-servermail.conf || true
    fi
  fi
  # Promover certificado SSL válido como fallback global en Dovecot y Postfix si todavía usan snakeoil
  if [[ -f /etc/dovecot/conf.d/99-servermail.conf ]] && grep -q "ssl-cert-snakeoil" /etc/dovecot/conf.d/99-servermail.conf 2>/dev/null; then
    FALLBACK_SNI=""
    if [[ -f "/etc/dovecot/servermail.d/${HOST_FQDN}.conf" ]]; then
      FALLBACK_SNI="/etc/dovecot/servermail.d/${HOST_FQDN}.conf"
    else
      for sf in /etc/dovecot/servermail.d/*.conf; do
        if [[ -f "${sf}" ]] && grep -qE "ssl_server_cert_file|ssl_cert" "${sf}" 2>/dev/null; then
          FALLBACK_SNI="${sf}"
          break
        fi
      done
    fi
    if [[ -n "${FALLBACK_SNI}" ]]; then
      FB_CERT="$(sed -nE 's/^[[:space:]]*(ssl_server_cert_file|ssl_cert)[[:space:]]*=[[:space:]]*<?([^[:space:]]+).*/\2/p' "${FALLBACK_SNI}" | head -n 1)"
      FB_KEY="$(sed -nE 's/^[[:space:]]*(ssl_server_key_file|ssl_key)[[:space:]]*=[[:space:]]*<?([^[:space:]]+).*/\2/p' "${FALLBACK_SNI}" | head -n 1)"
      if [[ -n "${FB_CERT}" && -f "${FB_CERT}" && -n "${FB_KEY}" && -f "${FB_KEY}" ]]; then
        sed -i -E "s|^([[:space:]]*ssl_server_cert_file[[:space:]]*=).*|\1 ${FB_CERT}|; s|^([[:space:]]*ssl_server_key_file[[:space:]]*=).*|\1 ${FB_KEY}|; s|^([[:space:]]*ssl_cert[[:space:]]*=).*|\1 <${FB_CERT}|; s|^([[:space:]]*ssl_key[[:space:]]*=).*|\1 <${FB_KEY}|" /etc/dovecot/conf.d/99-servermail.conf || true
        if command -v postconf >/dev/null 2>&1 && postconf -h smtpd_tls_cert_file 2>/dev/null | grep -q "ssl-cert-snakeoil"; then
          postconf -e "smtpd_tls_cert_file=${FB_CERT}" "smtpd_tls_key_file=${FB_KEY}" || true
        fi
      fi
    fi
  fi
  if [[ -d /etc/fail2ban ]]; then
    if [[ -f "${TMPL_DIR}/fail2ban/filter-servermail.conf" ]]; then
      mkdir -p /etc/fail2ban/jail.d /etc/fail2ban/filter.d
      cp "${TMPL_DIR}/fail2ban/filter-servermail.conf" /etc/fail2ban/filter.d/servermail.conf
    fi
    if [[ -f "${TMPL_DIR}/fail2ban/servermail.local" ]] && ! grep -q "\[servermail\]" /etc/fail2ban/jail.d/servermail.local 2>/dev/null; then
      cp "${TMPL_DIR}/fail2ban/servermail.local" /etc/fail2ban/jail.d/servermail.local
    fi
    if [[ -f /etc/fail2ban/jail.d/servermail.local ]] && grep -q '^\[nginx-http-auth\]' /etc/fail2ban/jail.d/servermail.local 2>/dev/null && ! grep -q '^[[:space:]]*logencoding[[:space:]]*=' /etc/fail2ban/jail.d/servermail.local 2>/dev/null; then
      sed -i '/^\[nginx-http-auth\]/a logencoding = iso-8859-1' /etc/fail2ban/jail.d/servermail.local || true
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
    # Si el sistema dejó de soportar Berkeley DB (hash) en Postfix, migrar automáticamente vmail_ssl.map a lmdb
    PF_MAP_TYPES="$(postconf -m 2>/dev/null || true)"
    CUR_SNI_MAP="$(postconf -h tls_server_sni_maps 2>/dev/null || true)"
    if [[ "${CUR_SNI_MAP}" == hash:* ]] && ! grep -qx "hash" <<< "${PF_MAP_TYPES}" && grep -qx "lmdb" <<< "${PF_MAP_TYPES}"; then
      NEW_SNI_MAP="lmdb:${CUR_SNI_MAP#hash:}"
      postconf -e "tls_server_sni_maps=${NEW_SNI_MAP}" || true
      [[ -f "${CUR_SNI_MAP#hash:}" ]] && postmap -F "${NEW_SNI_MAP}" 2>/dev/null || true
    fi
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
  # Ampliar proxy_read_timeout de Nginx y asegurar /mail/config-v1.1.xml en vhosts existentes
  for nf in /etc/nginx/sites-available/servermail*.conf /etc/nginx/conf.d/servermail*.conf; do
    if [[ -f "${nf}" ]] && grep -q "proxy_read_timeout 120s;" "${nf}" 2>/dev/null; then
      sed -i 's/proxy_read_timeout 120s;/proxy_read_timeout 480s;/g' "${nf}" || true
    fi
    if [[ -f "${nf}" ]] && grep -q "/.well-known/autoconfig/mail/config-v1.1.xml" "${nf}" 2>/dev/null && ! grep -q "location = /mail/config-v1.1.xml" "${nf}" 2>/dev/null; then
      sed -i '/location \/.well-known\/autoconfig\/mail\/config-v1\.1\.xml/i\    location = /mail/config-v1.1.xml {\n        proxy_pass http://127.0.0.1:8440;\n        proxy_set_header Host $host;\n    }\n' "${nf}" || true
    fi
  done
fi

# 4b. Script Sieve global (sieve_before) para copia automática en Enviados (SMTP/PHP)
#     y aprendizaje automático Spam/Ham (Dovecot imapsieve -> Rspamd rspamc)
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
if [[ -f "${TMPL_DIR}/dovecot/report-spam.sieve" && -f "${TMPL_DIR}/dovecot/report-ham.sieve" ]]; then
  mkdir -p /etc/dovecot/sieve/imapsieve /etc/dovecot/sieve/bin
  cp "${TMPL_DIR}/dovecot/report-spam.sieve" /etc/dovecot/sieve/imapsieve/report-spam.sieve
  cp "${TMPL_DIR}/dovecot/report-ham.sieve" /etc/dovecot/sieve/imapsieve/report-ham.sieve
  cp "${TMPL_DIR}/dovecot/servermail-learn-spam.sh" /etc/dovecot/sieve/bin/servermail-learn-spam.sh
  cp "${TMPL_DIR}/dovecot/servermail-learn-ham.sh" /etc/dovecot/sieve/bin/servermail-learn-ham.sh
  chmod 0755 /etc/dovecot/sieve/imapsieve /etc/dovecot/sieve/bin /etc/dovecot/sieve/bin/servermail-learn-spam.sh /etc/dovecot/sieve/bin/servermail-learn-ham.sh
  chmod 0644 /etc/dovecot/sieve/imapsieve/report-spam.sieve /etc/dovecot/sieve/imapsieve/report-ham.sieve
  if command -v sievec >/dev/null 2>&1; then
    sievec /etc/dovecot/sieve/imapsieve/report-spam.sieve 2>/dev/null || true
    sievec /etc/dovecot/sieve/imapsieve/report-ham.sieve 2>/dev/null || true
    chmod 0644 /etc/dovecot/sieve/imapsieve/*.svbin 2>/dev/null || true
  fi
  if [[ -f /etc/dovecot/conf.d/99-servermail.conf ]] && ! grep -q "report-spam.sieve" /etc/dovecot/conf.d/99-servermail.conf 2>/dev/null; then
    DOVECOT_VER_IS="$(dovecot --version 2>/dev/null || echo 2.3)"
    if [[ "${DOVECOT_VER_IS}" == 2.4* || "${DOVECOT_VER_IS}" == 2.5* || "${DOVECOT_VER_IS}" == 3.* ]]; then
      cat > /etc/dovecot/servermail.d/30-imapsieve-rspamd.conf <<'EOF'
# ServerMail — Aprendizaje automático Spam/Ham (Dovecot 2.4 imapsieve -> Rspamd)
protocol imap {
  mail_plugins {
    imap_sieve = yes
  }
}
sieve_plugins {
  sieve_imapsieve = yes
  sieve_extprograms = yes
}
sieve_global_extensions {
  vnd.dovecot.pipe = yes
}
sieve_pipe_bin_dir = /etc/dovecot/sieve/bin
mailbox Junk {
  sieve_script report_spam {
    type = before
    cause = copy
    driver = file
    path = /etc/dovecot/sieve/imapsieve/report-spam.sieve
  }
}
imapsieve_from Junk {
  sieve_script report_ham {
    type = before
    cause = copy
    driver = file
    path = /etc/dovecot/sieve/imapsieve/report-ham.sieve
  }
}
EOF
    else
      cat > /etc/dovecot/servermail.d/30-imapsieve-rspamd.conf <<'EOF'
# ServerMail — Aprendizaje automático Spam/Ham (Dovecot 2.3 imapsieve -> Rspamd)
protocol imap {
  mail_plugins = $mail_plugins imap_sieve
}
plugin {
  sieve_plugins = sieve_imapsieve sieve_extprograms
  sieve_global_extensions = +vnd.dovecot.pipe
  sieve_pipe_bin_dir = /etc/dovecot/sieve/bin
  imapsieve_mailbox1_name = Junk
  imapsieve_mailbox1_causes = COPY
  imapsieve_mailbox1_before = file:/etc/dovecot/sieve/imapsieve/report-spam.sieve
  imapsieve_mailbox2_name = *
  imapsieve_mailbox2_from = Junk
  imapsieve_mailbox2_causes = COPY
  imapsieve_mailbox2_before = file:/etc/dovecot/sieve/imapsieve/report-ham.sieve
}
EOF
    fi
    chmod 0644 /etc/dovecot/servermail.d/30-imapsieve-rspamd.conf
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
if command -v semanage >/dev/null 2>&1; then
  semanage fcontext -a -t mail_spool_t '/var/vmail(/.*)?' >/dev/null 2>&1 \
    || semanage fcontext -m -t mail_spool_t '/var/vmail(/.*)?' >/dev/null 2>&1 || true
fi
if command -v restorecon >/dev/null 2>&1; then
  restorecon -RF /etc/nginx /etc/postfix /etc/dovecot /var/vmail /var/lib/postfix /var/spool/postfix /usr/local/bin/servermail /usr/local/bin/servermail-agent /usr/local/bin/servermail-server >/dev/null 2>&1 || true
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
