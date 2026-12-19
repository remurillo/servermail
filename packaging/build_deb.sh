#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-2.1.2}"
ARCH="${2:-amd64}"
PKG_NAME="servermail-server"
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "${STAGE_DIR}"' EXIT
chmod 0755 "${STAGE_DIR}"

mkdir -p \
  "${STAGE_DIR}/DEBIAN" \
  "${STAGE_DIR}/usr/local/bin" \
  "${STAGE_DIR}/usr/share/servermail/migrations" \
  "${STAGE_DIR}/usr/share/servermail/idiomas" \
  "${STAGE_DIR}/usr/share/servermail/templates" \
  "${STAGE_DIR}/etc/systemd/system"
find "${STAGE_DIR}" -type d -exec chmod 0755 {} +

install -m 0755 "${ROOT_DIR}/bin/servermail-server" "${STAGE_DIR}/usr/local/bin/servermail-server"
install -m 0755 "${ROOT_DIR}/bin/servermail-agent"  "${STAGE_DIR}/usr/local/bin/servermail-agent"
install -m 0755 "${ROOT_DIR}/bin/servermail"          "${STAGE_DIR}/usr/local/bin/servermail"
install -m 0644 "${ROOT_DIR}/migrations/001_init.sql" "${STAGE_DIR}/usr/share/servermail/migrations/001_init.sql"
install -m 0644 "${ROOT_DIR}/idiomas/es.conf" "${STAGE_DIR}/usr/share/servermail/idiomas/es.conf"
install -m 0644 "${ROOT_DIR}/idiomas/en.conf" "${STAGE_DIR}/usr/share/servermail/idiomas/en.conf"
mkdir -p "${STAGE_DIR}/usr/share/servermail/apt"
install -m 0644 "${ROOT_DIR}/packaging/apt/servermail.gpg" "${STAGE_DIR}/usr/share/servermail/apt/servermail.gpg"
cp -a "${ROOT_DIR}/packaging/templates/." "${STAGE_DIR}/usr/share/servermail/templates/"
install -m 0644 "${ROOT_DIR}/packaging/systemd/servermail-agent.service"  "${STAGE_DIR}/etc/systemd/system/servermail-agent.service"
install -m 0644 "${ROOT_DIR}/packaging/systemd/servermail-server.service" "${STAGE_DIR}/etc/systemd/system/servermail-server.service"
install -m 0755 "${ROOT_DIR}/packaging/scripts/postinstall.sh"          "${STAGE_DIR}/DEBIAN/postinst"

cat > "${STAGE_DIR}/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${VERSION}
Section: mail
Priority: optional
Architecture: ${ARCH}
Maintainer: ServerMail <admin@servermail.es>
Provides: servermail
Replaces: servermail
Conflicts: servermail
Depends: postfix, postfix-mysql, dovecot-core, dovecot-imapd, dovecot-pop3d, dovecot-lmtpd, dovecot-mysql, dovecot-sieve, dovecot-managesieved, rspamd, redis-server, nginx, mariadb-server, certbot, python3-certbot-nginx, nftables, ssl-cert, rsync
Recommends: fail2ban
Description: ServerMail - Gestión de servidores de correo
 Dominios, cuentas, buzones, alias y seguridad desde un único panel.
 Instala y gestiona un stack completo de correo nativo (Postfix, Dovecot,
 Rspamd, Redis, Nginx, MariaDB, Certbot, Fail2Ban y Escudo nftables).
EOF

mkdir -p "${ROOT_DIR}/dist"
OUT_DEB="${ROOT_DIR}/dist/${PKG_NAME}_${VERSION}_${ARCH}.deb"
dpkg-deb --build --root-owner-group "${STAGE_DIR}" "${OUT_DEB}"
echo "Paquete generado: ${OUT_DEB}"
