#!/usr/bin/env bash
# ServerMail — Validación de compatibilidad del stack de correo multi-distro
# Prueba plantillas y configuraciones reales de Postfix, Dovecot, Rspamd, Nginx y Fail2ban
# con los validadores nativos de cada servicio (postfix check, doveconf -n, sievec, rspamadm configtest, nginx -t, fail2ban-regex).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TMPL_DIR="${ROOT_DIR}/packaging/templates"
HOST_FQDN="mail.ci-test.example"
BASE_DOMAIN="ci-test.example"
DB_NAME="servermail"
DB_USER="servermail"
DB_PASS="ci_dummy_pass_123"
DISTRO_LABEL="${DISTRO_LABEL:-$(. /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-Linux}" || echo "Linux")}"

FAILURES=0
SUMMARY_ROWS=()

log_step() {
  printf '\n=== %s ===\n' "$1"
}

record_check() {
  local svc="$1"
  local ver="$2"
  local status="$3"
  local detail="${4:-}"
  SUMMARY_ROWS+=("| ${DISTRO_LABEL} | ${svc} | \`${ver}\` | ${status} | ${detail} |")
  if [[ "${status}" != "PASS" ]]; then
    FAILURES=$((FAILURES + 1))
  fi
}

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

log_step "1. Instalando paquetes del stack en ${DISTRO_LABEL}"
if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends debconf-utils ca-certificates openssl >/dev/null
  echo "postfix postfix/mailname string ${HOST_FQDN}" | debconf-set-selections
  echo "postfix postfix/main_mailer_type string 'No configuration'" | debconf-set-selections
  apt-get install -y -qq --no-install-recommends \
    postfix postfix-mysql \
    dovecot-core dovecot-imapd dovecot-pop3d dovecot-lmtpd dovecot-mysql dovecot-sieve dovecot-managesieved \
    rspamd nginx fail2ban
elif command -v dnf >/dev/null 2>&1; then
  OS_ID="fedora"
  OS_VER=""
  if [[ -f /etc/os-release ]]; then
    # shellcheck disable=SC1091
    source /etc/os-release || true
    OS_ID="${ID:-fedora}"
    OS_VER="${VERSION_ID:-}"
  fi
  if [[ "${OS_ID}" == "fedora" ]]; then
    # En Fedora, rspamd no está en los repos base; igual que install.sh usamos el COPR zuzzurro/rspamd
    FEDORA_COPR_VER='$releasever'
    if grep -qi "rawhide" /etc/os-release 2>/dev/null; then
      FEDORA_COPR_VER="rawhide"
    fi
    cat > /etc/yum.repos.d/servermail-rspamd-fedora.repo <<EOF
[copr:copr.fedorainfracloud.org:zuzzurro:rspamd]
name=Rspamd para Fedora (COPR zuzzurro/rspamd)
baseurl=https://download.copr.fedorainfracloud.org/results/zuzzurro/rspamd/fedora-${FEDORA_COPR_VER}-\$basearch/
type=rpm-md
skip_if_unavailable=True
gpgcheck=1
gpgkey=https://download.copr.fedorainfracloud.org/results/zuzzurro/rspamd/pubkey.gpg
repo_gpgcheck=0
enabled=1
EOF
  else
    # En AlmaLinux / Rocky / RHEL habilitar EPEL, CRB y repositorio oficial de Rspamd
    EL_MAJOR="${OS_VER%%.*}"
    [[ -z "${EL_MAJOR}" ]] && EL_MAJOR="9"
    dnf install -y -q ca-certificates epel-release "dnf-command(config-manager)" >/dev/null
    command -v curl >/dev/null 2>&1 || dnf install -y -q --allowerasing curl >/dev/null
    dnf config-manager --set-enabled crb >/dev/null 2>&1 || true
    curl -fsSL "https://rspamd.com/rpm-stable/centos-${EL_MAJOR}/rspamd.repo" -o /etc/yum.repos.d/rspamd.repo
  fi
  dnf install -y -q --setopt=install_weak_deps=False \
    postfix postfix-mysql \
    dovecot dovecot-mysql dovecot-pigeonhole \
    rspamd nginx openssl ca-certificates fail2ban
else
  echo "Gestor de paquetes no soportado (se requiere apt-get o dnf)." >&2
  exit 1
fi

log_step "2. Preparando usuarios, directorios y certificados de prueba"
getent group vmail >/dev/null 2>&1 || groupadd -g 2000 vmail
id -u vmail >/dev/null 2>&1 || useradd -u 2000 -g 2000 --home-dir /var/vmail --create-home --shell /usr/sbin/nologin vmail

mkdir -p \
  /var/vmail /var/www/html \
  /var/lib/rspamd/dkim /var/lib/rspamd/servermail \
  /etc/dovecot/servermail.d /etc/dovecot/sieve/before.d /etc/dovecot/sieve/imapsieve /etc/dovecot/sieve/bin \
  /etc/postfix/sql /var/spool/postfix/private \
  /etc/rspamd/local.d /etc/nginx/snippets \
  /etc/ssl/certs /etc/ssl/private \
  "/etc/letsencrypt/live/${HOST_FQDN}"

openssl req -x509 -newkey rsa:2048 -nodes -days 7 \
  -subj "/CN=${HOST_FQDN}" \
  -keyout /etc/ssl/private/ssl-cert-snakeoil.key \
  -out /etc/ssl/certs/ssl-cert-snakeoil.pem >/dev/null 2>&1
chmod 0644 /etc/ssl/certs/ssl-cert-snakeoil.pem
chmod 0640 /etc/ssl/private/ssl-cert-snakeoil.key

cp /etc/ssl/certs/ssl-cert-snakeoil.pem "/etc/letsencrypt/live/${HOST_FQDN}/fullchain.pem"
cp /etc/ssl/private/ssl-cert-snakeoil.key "/etc/letsencrypt/live/${HOST_FQDN}/privkey.pem"

# -----------------------------------------------------------------------------
log_step "3. Validando Postfix (main.cf, master.cf, mapas SQL y SNI)"
POSTFIX_VER="$(postconf -h mail_version 2>/dev/null || echo unknown)"
echo "Postfix versión: ${POSTFIX_VER}"

render_tmpl "${TMPL_DIR}/postfix/main.cf.tmpl" /etc/postfix/main.cf
for map in mysql-virtual-mailbox-domains mysql-virtual-mailbox-maps mysql-virtual-alias-maps mysql-sender-login-maps mysql-sender-bcc-maps mysql-recipient-bcc-maps mysql-transport-maps; do
  render_tmpl "${TMPL_DIR}/postfix/${map}.cf.tmpl" "/etc/postfix/sql/${map}.cf"
  chmod 0640 "/etc/postfix/sql/${map}.cf"
  chgrp postfix "/etc/postfix/sql/${map}.cf" 2>/dev/null || true
done
cp "${TMPL_DIR}/postfix/internal-sent-reject.regexp" /etc/postfix/internal-sent-reject.regexp
chmod 0644 /etc/postfix/internal-sent-reject.regexp

# Detección automática hash vs lmdb (compatible con Debian/Ubuntu y Fedora/RHEL)
PF_MAP_TYPES="$(postconf -m 2>/dev/null || true)"
PF_DEFAULT_DB="$(postconf -h default_database_type 2>/dev/null || echo hash)"
if ! grep -qx "hash" <<< "${PF_MAP_TYPES}" && grep -qx "lmdb" <<< "${PF_MAP_TYPES}"; then
  PF_SNI_TYPE="lmdb"
elif [[ "${PF_DEFAULT_DB}" == "lmdb" ]] && grep -qx "lmdb" <<< "${PF_MAP_TYPES}"; then
  PF_SNI_TYPE="lmdb"
else
  PF_SNI_TYPE="hash"
fi
echo "Tipo de mapa Postfix seleccionado: ${PF_SNI_TYPE} (default_database_type=${PF_DEFAULT_DB})"

postconf -e "tls_server_sni_maps=${PF_SNI_TYPE}:/etc/postfix/vmail_ssl.map"
printf '%s /etc/letsencrypt/live/%s/privkey.pem /etc/letsencrypt/live/%s/fullchain.pem\n' \
  "${HOST_FQDN}" "${HOST_FQDN}" "${HOST_FQDN}" > /etc/postfix/vmail_ssl.map
postmap -F "${PF_SNI_TYPE}:/etc/postfix/vmail_ssl.map"

PF_CHROOT="y"
if ! command -v apt-get >/dev/null 2>&1; then
  PF_CHROOT="n"
fi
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

if [[ -f /etc/aliases ]]; then
  postalias "${PF_SNI_TYPE}:/etc/aliases" 2>/dev/null || newaliases 2>/dev/null || true
fi
chown postfix:root /var/spool/postfix/private 2>/dev/null || true
chmod 0700 /var/spool/postfix/private 2>/dev/null || true
# En contenedores mínimos sin syslog/systemd, asegurar directorios estándar de spool
postfix set-permissions 2>/dev/null || true

if PF_OUT="$(postfix check 2>&1)"; then
  echo "postfix check: OK"
  record_check "Postfix" "${POSTFIX_VER}" "PASS" "map=${PF_SNI_TYPE}"
else
  echo "postfix check FAILED:"
  echo "${PF_OUT}"
  record_check "Postfix" "${POSTFIX_VER}" "FAIL" "$(echo "${PF_OUT}" | head -n 1 | tr '|' '/')"
fi

# -----------------------------------------------------------------------------
log_step "4. Validando Dovecot (2.3 vs 2.4+, SNI y scripts Sieve)"
DOVECOT_VER="$(dovecot --version 2>/dev/null | awk '{print $1}' || echo unknown)"
echo "Dovecot versión: ${DOVECOT_VER}"

if [[ -f /etc/dovecot/conf.d/10-auth.conf ]]; then
  sed -i 's|^!include auth-system.conf.ext|#!include auth-system.conf.ext|' /etc/dovecot/conf.d/10-auth.conf || true
fi

if [[ "${DOVECOT_VER}" == 2.4* || "${DOVECOT_VER}" == 2.5* || "${DOVECOT_VER}" == 3.* ]]; then
  DOVECOT_FLAVOR="2.4+"
  render_tmpl "${TMPL_DIR}/dovecot/99-servermail-2.4.conf.tmpl" /etc/dovecot/conf.d/99-servermail.conf
  cat > "/etc/dovecot/servermail.d/${HOST_FQDN}.conf" <<EOF
local_name ${HOST_FQDN} {
  ssl_server_cert_file = /etc/letsencrypt/live/${HOST_FQDN}/fullchain.pem
  ssl_server_key_file = /etc/letsencrypt/live/${HOST_FQDN}/privkey.pem
}
EOF
else
  DOVECOT_FLAVOR="2.3"
  render_tmpl "${TMPL_DIR}/dovecot/99-servermail.conf.tmpl" /etc/dovecot/conf.d/99-servermail.conf
  render_tmpl "${TMPL_DIR}/dovecot/dovecot-sql.conf.ext.tmpl" /etc/dovecot/dovecot-sql.conf.ext
  render_tmpl "${TMPL_DIR}/dovecot/dovecot-dict-sql.conf.ext.tmpl" /etc/dovecot/dovecot-dict-sql.conf.ext
  cat > "/etc/dovecot/servermail.d/${HOST_FQDN}.conf" <<EOF
local_name ${HOST_FQDN} {
  ssl_cert = </etc/letsencrypt/live/${HOST_FQDN}/fullchain.pem
  ssl_key = </etc/letsencrypt/live/${HOST_FQDN}/privkey.pem
}
EOF
fi

cp "${TMPL_DIR}/dovecot/10-auto-save-sent.sieve" /etc/dovecot/sieve/before.d/10-auto-save-sent.sieve
cp "${TMPL_DIR}/dovecot/report-spam.sieve" /etc/dovecot/sieve/imapsieve/report-spam.sieve
cp "${TMPL_DIR}/dovecot/report-ham.sieve" /etc/dovecot/sieve/imapsieve/report-ham.sieve
cp "${TMPL_DIR}/dovecot/servermail-learn-spam.sh" /etc/dovecot/sieve/bin/servermail-learn-spam.sh
cp "${TMPL_DIR}/dovecot/servermail-learn-ham.sh" /etc/dovecot/sieve/bin/servermail-learn-ham.sh
chmod 0755 /etc/dovecot/sieve/bin/servermail-learn-spam.sh /etc/dovecot/sieve/bin/servermail-learn-ham.sh

if DC_ERR="$(doveconf -n >/dev/null 2>&1)"; then
  echo "doveconf -n: OK (${DOVECOT_FLAVOR})"
  if sievec /etc/dovecot/sieve/before.d/10-auto-save-sent.sieve \
    && sievec /etc/dovecot/sieve/imapsieve/report-spam.sieve \
    && sievec /etc/dovecot/sieve/imapsieve/report-ham.sieve; then
    echo "sievec (before + imapsieve): OK"
    record_check "Dovecot" "${DOVECOT_VER}" "PASS" "tmpl=${DOVECOT_FLAVOR}, sieve OK"
  else
    echo "sievec FAILED"
    record_check "Dovecot" "${DOVECOT_VER}" "FAIL" "sievec error"
  fi
else
  echo "doveconf -n FAILED:"
  doveconf -n || true
  record_check "Dovecot" "${DOVECOT_VER}" "FAIL" "doveconf error (${DOVECOT_FLAVOR})"
fi

# -----------------------------------------------------------------------------
log_step "5. Validando Rspamd (plantillas base + políticas ServerMail)"
RSPAMD_VER="$(rspamd --version 2>/dev/null | head -n 1 | sed -E 's/^Rspamd daemon version[[:space:]]+//' || echo unknown)"
echo "Rspamd versión: ${RSPAMD_VER}"

cp "${TMPL_DIR}/rspamd/dkim_signing.conf" /etc/rspamd/local.d/dkim_signing.conf
cp "${TMPL_DIR}/rspamd/milter_headers.conf" /etc/rspamd/local.d/milter_headers.conf
cp "${TMPL_DIR}/rspamd/redis.conf" /etc/rspamd/local.d/redis.conf

for mf in whitelist_from.map whitelist_domain.map whitelist_ip.map blacklist_from.map blacklist_domain.map blacklist_ip.map blocked_extensions.map; do
  printf '# CI test map\n' > "/var/lib/rspamd/servermail/${mf}"
done

cat > /etc/rspamd/local.d/greylist.conf <<'EOF'
enabled = true;
timeout = 300s;
expire = 1d;
greylist_min_score = 4.0;
whitelisted_ip = "/var/lib/rspamd/servermail/whitelist_ip.map";
EOF

cat > /etc/rspamd/local.d/ratelimit.conf <<'EOF'
enabled = true;
rates {
  user = {
    bucket = [
      { burst = 200; rate = "200 / 1h"; },
      { burst = 20; rate = "20 / 1m"; }
    ];
  }
  bounce_to_ip = {
    bucket = { burst = 20; rate = "20 / 1h"; };
  }
}
EOF

cat > /etc/rspamd/local.d/multimap.conf <<'EOF'
SERVERMAIL_WHITELIST_FROM {
  type = "from";
  map = "file:///var/lib/rspamd/servermail/whitelist_from.map";
  action = "accept";
  prefilter = true;
}
SERVERMAIL_BLOCKED_EXTENSIONS {
  type = "filename";
  filter = "extension";
  map = "file:///var/lib/rspamd/servermail/blocked_extensions.map";
  action = "reject";
  prefilter = true;
  message = "Adjunto bloqueado";
}
EOF

cat > /etc/rspamd/local.d/settings.conf <<'EOF'
settings {
  dom_nogrey_ci_test_example {
    id = "dom_nogrey_ci_test_example";
    priority = medium;
    rcpt = "/@ci-test\.example$/i";
    apply {
      flags = ["skip_greylist"];
    }
  }
}
EOF

if RS_OUT="$(rspamadm configtest 2>&1)"; then
  echo "${RS_OUT}"
  record_check "Rspamd" "${RSPAMD_VER}" "PASS" "rspamadm configtest OK"
else
  echo "rspamadm configtest FAILED:"
  echo "${RS_OUT}"
  record_check "Rspamd" "${RSPAMD_VER}" "FAIL" "$(echo "${RS_OUT}" | tail -n 1 | tr '|' '/')"
fi

# -----------------------------------------------------------------------------
log_step "6. Validando Nginx (vhost base + vhost SSL con detección http2)"
NGINX_RAW_VER="$(nginx -v 2>&1 || true)"
NGINX_VER="$(echo "${NGINX_RAW_VER}" | sed -nE 's|.*nginx/([0-9]+\.[0-9]+\.[0-9]+).*|\1|p')"
[[ -n "${NGINX_VER}" ]] || NGINX_VER="unknown"
echo "Nginx versión: ${NGINX_VER}"

NGINX_HTTP2_BLOCK="    listen 443 ssl http2;"
if [[ "${NGINX_VER}" != "unknown" ]]; then
  IFS='.' read -r NJ_MAJ NJ_MIN NJ_PAT <<< "${NGINX_VER}"
  if (( NJ_MAJ > 1 || (NJ_MAJ == 1 && NJ_MIN > 25) || (NJ_MAJ == 1 && NJ_MIN == 25 && NJ_PAT >= 1) )); then
    NGINX_HTTP2_BLOCK=$'    listen 443 ssl;\n    http2 on;'
  fi
fi

if [[ -d /etc/nginx/sites-available ]]; then
  NGINX_VHOST_DIR="/etc/nginx/sites-available"
  render_tmpl "${TMPL_DIR}/nginx/servermail.conf.tmpl" "${NGINX_VHOST_DIR}/servermail.conf"
  rm -f /etc/nginx/sites-enabled/default
  ln -sf "${NGINX_VHOST_DIR}/servermail.conf" /etc/nginx/sites-enabled/servermail.conf
else
  NGINX_VHOST_DIR="/etc/nginx/conf.d"
  render_tmpl "${TMPL_DIR}/nginx/servermail.conf.tmpl" "${NGINX_VHOST_DIR}/servermail.conf"
  if [[ -f /etc/nginx/nginx.conf ]]; then
    sed -i -E 's/listen[[:space:]]+80[[:space:]]+default_server;/listen 80;/g; s/listen[[:space:]]+\[::\]:80[[:space:]]+default_server;/listen [::]:80;/g' /etc/nginx/nginx.conf || true
  fi
fi

cat > "${NGINX_VHOST_DIR}/servermail-${HOST_FQDN}.conf" <<EOF
server {
${NGINX_HTTP2_BLOCK}
    server_name ${HOST_FQDN} autoconfig.${BASE_DOMAIN} autodiscover.${BASE_DOMAIN};

    ssl_certificate /etc/letsencrypt/live/${HOST_FQDN}/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/${HOST_FQDN}/privkey.pem;

    location /servermail {
        proxy_pass http://127.0.0.1:8440;
    }
    location = /mail/config-v1.1.xml {
        proxy_pass http://127.0.0.1:8440;
    }
}
EOF
if [[ -d /etc/nginx/sites-enabled ]]; then
  ln -sf "${NGINX_VHOST_DIR}/servermail-${HOST_FQDN}.conf" "/etc/nginx/sites-enabled/servermail-${HOST_FQDN}.conf"
fi

if NG_OUT="$(nginx -t 2>&1)"; then
  echo "${NG_OUT}"
  if grep -qi "deprecated" <<< "${NG_OUT}"; then
    echo "AVISO: nginx -t reportó directivas deprecadas"
    record_check "Nginx" "${NGINX_VER}" "PASS" "ok (con warning deprecated)"
  else
    record_check "Nginx" "${NGINX_VER}" "PASS" "nginx -t limpio"
  fi
else
  echo "nginx -t FAILED:"
  echo "${NG_OUT}"
  record_check "Nginx" "${NGINX_VER}" "FAIL" "$(echo "${NG_OUT}" | tail -n 1 | tr '|' '/')"
fi

# -----------------------------------------------------------------------------
log_step "7. Validando Fail2ban (filtro servermail.conf)"
F2B_VER="$(fail2ban-client --version 2>/dev/null | head -n 1 | awk '{print $2}' || echo unknown)"
echo "Fail2ban versión: ${F2B_VER}"
mkdir -p /etc/fail2ban/filter.d /etc/fail2ban/jail.d
cp "${TMPL_DIR}/fail2ban/filter-servermail.conf" /etc/fail2ban/filter.d/servermail.conf
cp "${TMPL_DIR}/fail2ban/servermail.local" /etc/fail2ban/jail.d/servermail.local

SAMPLE_LOG="$(mktemp)"
cat > "${SAMPLE_LOG}" <<'EOF'
2026-12-26 10:00:01 servermail-server AUTH_FAIL ip=203.0.113.42 user=admin
2026-12-26 10:00:02 servermail-server AUTH_2FA_FAIL ip=198.51.100.7 user=admin
EOF

if F2B_OUT="$(fail2ban-regex "${SAMPLE_LOG}" /etc/fail2ban/filter.d/servermail.conf 2>&1)" && grep -q "Lines: 2 lines, 0 ignored, 2 matched" <<< "${F2B_OUT}"; then
  echo "fail2ban-regex (filter-servermail.conf): OK (2/2 matched)"
  record_check "Fail2ban" "${F2B_VER}" "PASS" "filter-servermail 2/2 matched"
else
  echo "fail2ban-regex FAILED:"
  echo "${F2B_OUT}"
  record_check "Fail2ban" "${F2B_VER}" "FAIL" "filter-servermail mismatch"
fi
rm -f "${SAMPLE_LOG}"

# -----------------------------------------------------------------------------
log_step "Resumen de compatibilidad (${DISTRO_LABEL})"
{
  echo "| Distro | Servicio | Versión | Estado | Detalle |"
  echo "|--------|----------|---------|--------|---------|"
  for row in "${SUMMARY_ROWS[@]}"; do
    echo "${row}"
  done
} | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"

if (( FAILURES > 0 )); then
  echo "Se detectaron ${FAILURES} fallos de compatibilidad en ${DISTRO_LABEL}." >&2
  exit 1
fi
echo "Todos los validadores pasaron correctamente en ${DISTRO_LABEL}."
