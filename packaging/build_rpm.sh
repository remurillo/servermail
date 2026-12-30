#!/usr/bin/env bash
# Construye el paquete RPM oficial de servermail-server para Fedora / Rocky / AlmaLinux / RHEL
# usando rpmbuild nativo (sin dependencias externas).
set -euo pipefail

VERSION="${1:-2.2.8}"
ARCH="${2:-x86_64}"
PKG_NAME="servermail-server"
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TOPDIR="$(mktemp -d)"
trap 'rm -rf "${TOPDIR}"' EXIT

mkdir -p "${TOPDIR}/BUILD" "${TOPDIR}/RPMS" "${TOPDIR}/SOURCES" "${TOPDIR}/SPECS" "${TOPDIR}/SRPMS" "${TOPDIR}/BUILDROOT"

SPEC_FILE="${TOPDIR}/SPECS/${PKG_NAME}.spec"
cat > "${SPEC_FILE}" <<EOF
%global debug_package %{nil}
%define _build_id_links none

Name:           ${PKG_NAME}
Version:        ${VERSION}
Release:        1
Summary:        ServerMail — Gestión de servidores de correo (Fedora / Rocky / AlmaLinux / RHEL)
License:        AGPL-3.0-only
URL:            https://servermail.es
BuildArch:      ${ARCH}
Provides:       servermail = %{version}
Obsoletes:      servermail < %{version}
Requires:       postfix, postfix-mysql, dovecot, dovecot-mysql, dovecot-pigeonhole, rspamd, (valkey or redis), nginx, mariadb-server, certbot, python3-certbot-nginx, nftables, rsync, tar, openssl, cronie
Recommends:     fail2ban

%description
ServerMail Server — Gestión de servidores de correo nativa en Go.
Dominios, cuentas, buzones, alias, SSL, DKIM, webmail opcional,
módulos (Fail2Ban, Logwatch, Netdata) y seguridad desde un único panel.

%install
install -d -m 0755 %{buildroot}/usr/local/bin
install -d -m 0755 %{buildroot}/usr/share/servermail/migrations
install -d -m 0755 %{buildroot}/usr/share/servermail/idiomas
install -d -m 0755 %{buildroot}/usr/share/servermail/templates
install -d -m 0755 %{buildroot}/usr/share/servermail/apt
install -d -m 0755 %{buildroot}/etc/systemd/system

install -m 0755 "${ROOT_DIR}/bin/servermail-server" %{buildroot}/usr/local/bin/servermail-server
install -m 0755 "${ROOT_DIR}/bin/servermail-agent"  %{buildroot}/usr/local/bin/servermail-agent
install -m 0755 "${ROOT_DIR}/bin/servermail"        %{buildroot}/usr/local/bin/servermail
install -m 0644 "${ROOT_DIR}/migrations/001_init.sql" %{buildroot}/usr/share/servermail/migrations/001_init.sql
install -m 0644 "${ROOT_DIR}/idiomas/es.conf" %{buildroot}/usr/share/servermail/idiomas/es.conf
install -m 0644 "${ROOT_DIR}/idiomas/en.conf" %{buildroot}/usr/share/servermail/idiomas/en.conf
install -m 0644 "${ROOT_DIR}/packaging/apt/servermail-gpg.asc" %{buildroot}/usr/share/servermail/apt/RPM-GPG-KEY-servermail
cp -a "${ROOT_DIR}/packaging/templates/." %{buildroot}/usr/share/servermail/templates/
install -m 0644 "${ROOT_DIR}/packaging/systemd/servermail-agent.service"  %{buildroot}/etc/systemd/system/servermail-agent.service
install -m 0644 "${ROOT_DIR}/packaging/systemd/servermail-server.service" %{buildroot}/etc/systemd/system/servermail-server.service

%files
/usr/local/bin/servermail-server
/usr/local/bin/servermail-agent
/usr/local/bin/servermail
/usr/share/servermail/migrations/001_init.sql
/usr/share/servermail/idiomas/es.conf
/usr/share/servermail/idiomas/en.conf
/usr/share/servermail/apt/RPM-GPG-KEY-servermail
/usr/share/servermail/templates
/etc/systemd/system/servermail-agent.service
/etc/systemd/system/servermail-server.service

%posttrans -p /bin/bash
EOF

tail -n +2 "${ROOT_DIR}/packaging/scripts/postinstall.sh" >> "${SPEC_FILE}"

rpmbuild --quiet --define "_topdir ${TOPDIR}" --define "_rpmformat 4" --target "${ARCH}" -bb "${SPEC_FILE}"

mkdir -p "${ROOT_DIR}/dist"
BUILT_RPM="$(find "${TOPDIR}/RPMS" -name "${PKG_NAME}-${VERSION}-1.${ARCH}.rpm" | head -n 1)"
if [[ -z "${BUILT_RPM}" ]]; then
  echo "ERROR: no se encontró el paquete RPM generado"
  exit 1
fi
OUT_RPM="${ROOT_DIR}/dist/${PKG_NAME}-${VERSION}-1.${ARCH}.rpm"
cp -f "${BUILT_RPM}" "${OUT_RPM}"
echo "Paquete RPM generado: ${OUT_RPM}"
