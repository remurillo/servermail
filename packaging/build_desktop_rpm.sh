#!/usr/bin/env bash
# Construye el paquete RPM oficial de servermail-desktop para Fedora (x86_64)
# a partir del binario compilado de Tauri v2 en desktop/src-tauri/target/release/servermail-desktop.
set -euo pipefail

VERSION="${1:-2.2.7}"
ARCH="${2:-x86_64}"
PKG_NAME="servermail-desktop"
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BIN_SRC="${ROOT_DIR}/desktop/src-tauri/target/release/servermail-desktop"
ICON_DIR="${ROOT_DIR}/desktop/src-tauri/icons"
GPG_SRC="${ROOT_DIR}/packaging/apt/servermail-gpg.asc"

if [[ ! -x "${BIN_SRC}" ]]; then
  echo "ERROR: falta binario compilado ${BIN_SRC}" >&2
  exit 1
fi

TOPDIR="$(mktemp -d)"
trap 'rm -rf "${TOPDIR}"' EXIT
mkdir -p "${TOPDIR}/BUILD" "${TOPDIR}/RPMS" "${TOPDIR}/SOURCES" "${TOPDIR}/SPECS" "${TOPDIR}/SRPMS" "${TOPDIR}/BUILDROOT"

DESKTOP_FILE="${TOPDIR}/SOURCES/servermail-desktop.desktop"
cat > "${DESKTOP_FILE}" <<'EOF'
[Desktop Entry]
Categories=Network;Utility;
Comment=Dominios, cuentas, buzones, alias y seguridad desde un único panel.
Exec=servermail-desktop
Icon=servermail-desktop
Name=ServerMail
Terminal=false
Type=Application
EOF

SPEC_FILE="${TOPDIR}/SPECS/${PKG_NAME}.spec"
cat > "${SPEC_FILE}" <<EOF
%global debug_package %{nil}
%define _build_id_links none
AutoReqProv:    no

Name:           ${PKG_NAME}
Version:        ${VERSION}
Release:        1
Summary:        ServerMail Desktop — Cliente de escritorio opcional para gestionar servidores ServerMail
License:        AGPL-3.0-only
URL:            https://servermail.es
BuildArch:      ${ARCH}
Requires:       webkit2gtk4.1, gtk3
Recommends:     libayatana-appindicator-gtk3, libnotify

%description
Cliente nativo de escritorio (Tauri v2) opcional para gestionar uno o múltiples
servidores ServerMail desde una sola ventana, con soporte completo de 2FA e idiomas.

%install
install -d -m 0755 %{buildroot}/usr/bin
install -d -m 0755 %{buildroot}/usr/share/applications
install -d -m 0755 %{buildroot}/usr/share/icons/hicolor/32x32/apps
install -d -m 0755 %{buildroot}/usr/share/icons/hicolor/128x128/apps
install -d -m 0755 %{buildroot}/usr/share/icons/hicolor/256x256@2/apps
install -d -m 0755 %{buildroot}/usr/share/servermail-desktop

install -m 0755 "${BIN_SRC}" %{buildroot}/usr/bin/servermail-desktop
install -m 0644 "${DESKTOP_FILE}" %{buildroot}/usr/share/applications/servermail-desktop.desktop
install -m 0644 "${ICON_DIR}/32x32.png" %{buildroot}/usr/share/icons/hicolor/32x32/apps/servermail-desktop.png
install -m 0644 "${ICON_DIR}/128x128.png" %{buildroot}/usr/share/icons/hicolor/128x128/apps/servermail-desktop.png
install -m 0644 "${ICON_DIR}/128x128@2x.png" %{buildroot}/usr/share/icons/hicolor/256x256@2/apps/servermail-desktop.png
install -m 0644 "${GPG_SRC}" %{buildroot}/usr/share/servermail-desktop/RPM-GPG-KEY-servermail

%files
/usr/bin/servermail-desktop
/usr/share/applications/servermail-desktop.desktop
/usr/share/icons/hicolor/32x32/apps/servermail-desktop.png
/usr/share/icons/hicolor/128x128/apps/servermail-desktop.png
/usr/share/icons/hicolor/256x256@2/apps/servermail-desktop.png
/usr/share/servermail-desktop/RPM-GPG-KEY-servermail

%post -p /bin/bash
if [[ -f /usr/share/servermail-desktop/RPM-GPG-KEY-servermail ]]; then
  install -d -m 0755 /etc/pki/rpm-gpg /etc/yum.repos.d
  install -m 0644 /usr/share/servermail-desktop/RPM-GPG-KEY-servermail /etc/pki/rpm-gpg/RPM-GPG-KEY-servermail
  if [[ ! -f /etc/yum.repos.d/servermail.repo ]]; then
    cat > /etc/yum.repos.d/servermail.repo <<'REPOEOF'
[servermail]
name=ServerMail Official Repository
baseurl=https://repo.servermail.es/rpm/
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-servermail
REPOEOF
    chmod 0644 /etc/yum.repos.d/servermail.repo
  elif grep -q "https://servermail\.es/apt/rpm" /etc/yum.repos.d/servermail.repo 2>/dev/null; then
    sed -i 's|https://servermail\.es/apt/rpm|https://repo.servermail.es/rpm|g' /etc/yum.repos.d/servermail.repo
    chmod 0644 /etc/yum.repos.d/servermail.repo
  fi
fi
update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
gtk-update-icon-cache -q /usr/share/icons/hicolor >/dev/null 2>&1 || true
EOF

rpmbuild --quiet --define "_topdir ${TOPDIR}" --define "_rpmformat 4" --target "${ARCH}" -bb "${SPEC_FILE}"

mkdir -p "${ROOT_DIR}/dist"
BUILT_RPM="$(find "${TOPDIR}/RPMS" -name "${PKG_NAME}-${VERSION}-1.${ARCH}.rpm" | head -n 1)"
if [[ -z "${BUILT_RPM}" ]]; then
  echo "ERROR: no se encontró el paquete RPM de escritorio generado" >&2
  exit 1
fi
OUT_RPM="${ROOT_DIR}/dist/${PKG_NAME}-${VERSION}-1.${ARCH}.rpm"
cp -f "${BUILT_RPM}" "${OUT_RPM}"
echo "Paquete RPM de escritorio generado: ${OUT_RPM}"
