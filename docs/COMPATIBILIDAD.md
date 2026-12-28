# Compatibilidad, Actualizaciones y Validación Continua — ServerMail

Este documento detalla las distribuciones Linux probadas y soportadas oficialmente por **ServerMail**, cómo gestiona la compatibilidad ante nuevas versiones de **Postfix, Dovecot, Rspamd, Nginx, MariaDB y SOGo**, y cómo funciona la validación automática tanto en el panel como en GitHub Actions.

> **Matriz pública en la web:** [https://servermail.es/compatibilidad](https://servermail.es/compatibilidad)

---

## 1. Matriz oficial de distribuciones probadas (`x86_64 / amd64`)

A fecha de **diciembre de 2026**, ServerMail está probado y verificado en las siguientes **9 versiones Linux** (incluyendo webmails Roundcube, SOGo + ActiveSync y SnappyMail, Multi-LDAP, Fail2Ban, Escudo nftables, Netdata, Logwatch, Unbound y ClamAV):

| Distribución | Estado | Formato / Repo | Dovecot | Postfix mapas | Nginx HTTP/2 | Caché Rspamd | SOGo + ActiveSync | SELinux |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Debian 12** (*Bookworm*) | Probada · Recomendada | `.deb` / APT | `2.3` | `hash:` | `listen 443 ssl http2;` | `redis-server` | Repo Debian / `sogo.nu` | N/A |
| **Debian 13** (*Trixie*) | Probada · Recomendada | `.deb` / APT | `2.4` | `hash:` | `listen 443 ssl; http2 on;` | `redis-server` | Repo oficial Debian | N/A |
| **Ubuntu 22.04 LTS** (*Jammy*) | Probada | `.deb` / APT | `2.3` | `hash:` | `listen 443 ssl http2;` | `redis-server` | `packages.sogo.nu` (auto) | N/A |
| **Ubuntu 24.04 LTS** (*Noble*) | Probada · Recomendada | `.deb` / APT | `2.3` | `hash:` | `listen 443 ssl http2;` | `redis-server` | `packages.sogo.nu` (auto) | N/A |
| **Ubuntu 26.04 LTS** (*Resolute*) | Probada | `.deb` / APT | `2.4+` | `hash:` / `lmdb:` | `listen 443 ssl; http2 on;` | `redis` / `valkey` | Auto | N/A |
| **AlmaLinux 9** (*9.x LTS*) | Probada · Recomendada | `.rpm` / DNF | `2.3` | `hash:` | `listen 443 ssl http2;` | `valkey` | `packages.sogo.nu` + CRB (auto) | `Enforcing` (Automático) |
| **AlmaLinux 10** (*10.x LTS*) | Probada | `.rpm` / DNF | `2.3` | `lmdb:` | `listen 443 ssl; http2 on;` | `valkey` | Pendiente upstream `rhel/10` *(Roundcube y SnappyMail OK)* | `Enforcing` (Automático) |
| **Fedora 44** | Probada | `.rpm` / DNF5 | `2.4+` | `lmdb:` / `hash:` | `listen 443 ssl; http2 on;` | `valkey` | COPR `clang/sogo` (auto) | `Enforcing` (Automático) |
| **Fedora 45** | Probada | `.rpm` / DNF5 | `2.4+` | `lmdb:` / `hash:` | `listen 443 ssl; http2 on;` | `valkey` | COPR `clang/sogo` (auto) | `Enforcing` (Automático) |

> El empaquetado `.rpm` y las rutas del agente (`internal/distro/distro.go`) también están preparados para derivadas RHEL/Rocky/Oracle Linux.

---

## 2. Adaptaciones automáticas multi-distro en tiempo de ejecución

ServerMail detecta las capacidades reales del servidor en el que se instala y genera la sintaxis adecuada para cada componente:

- **Dovecot 2.3 vs 2.4+:**
  - `packaging/scripts/postinstall.sh` e `internal/sysconfig/sysconfig.go` (`isDovecot24OrNewer`) inspeccionan `dovecot --version`.
  - En **2.3** se despliega `99-servermail.conf.tmpl` (`mail_location`, `ssl_cert = <...`, `dovecot-sql.conf.ext`).
  - En **2.4+** se despliega `99-servermail-2.4.conf.tmpl` (`mail_driver`, `mail_path`, `ssl_server_cert_file`, bloque `mysql` inline, cuotas `driver = count`, `imapsieve` y `acl_sharing_map`).
- **Postfix `hash:` vs `lmdb:`:**
  - `internal/sysconfig/sysconfig.go` (`SelectPostfixMapType` / `DetectPostfixMapType`), `postinstall.sh` y el hook de Certbot (`servermail-cert-deploy.sh`) consultan `postconf -m` y `default_database_type`.
  - En Debian/Ubuntu (donde `hash` sigue soportado) se preserva `hash:`; en Fedora/RHEL o futuras distros que retiren Berkeley DB (`hash`) se usa o migra automáticamente a `lmdb:` tanto para SNI (`vmail_ssl.map`) como para relays SMTP (`sender_relay`, `sasl_passwd`).
- **Nginx HTTP/2 (`listen ... http2` vs `http2 on;`):**
  - `internal/sysconfig/sysconfig.go` (`ParseNginxSupportsHTTP2Directive`) consulta `nginx -v`.
  - En Nginx `< 1.25.1` (Debian 12, Ubuntu 22.04/24.04) genera `listen 443 ssl http2;`.
  - En Nginx `>= 1.25.1` (Debian 13, Ubuntu 26.04, Fedora 44/45) genera `listen 443 ssl;` + `http2 on;`, evitando avisos de deprecación y futuras roturas.
- **Redis vs Valkey y Nginx/PHP-FPM/SELinux:**
  - `internal/distro/distro.go` detecta automáticamente la unidad `redis-server` / `valkey` / `redis`, las rutas de Nginx (`sites-available` vs `conf.d`), el usuario web (`www-data` vs `nginx`) y el socket PHP-FPM.
  - En Fedora/RHEL/AlmaLinux `postinstall.sh` aplica `setsebool` (`httpd_can_network_connect`, `httpd_can_sendmail`), contexto `mail_spool_t` en `/var/vmail(/.*)?` (`semanage fcontext`) y `restorecon` automáticamente para operar en SELinux `Enforcing`.

---

## 3. ¿Qué pasa con las actualizaciones del sistema?

### En distribuciones estables / LTS (Debian 12/13, Ubuntu 22.04/24.04/26.04)
- Los repositorios oficiales congelan las versiones mayores de **Postfix, Dovecot, Rspamd, MariaDB, Nginx, Redis y Fail2Ban** durante toda la vida de la release.
- Ejecutar `apt upgrade` (o actualizar desde el panel, que utiliza `-o Dpkg::Options::='--force-confold'`) solo aplica parches de seguridad y correcciones menores sin romper la sintaxis de configuración.
- **Excepciones con repositorio externo (solo si se activan esos módulos opcionales):**
  - **SOGo:** en **Debian 13** se instala desde los repositorios oficiales de Debian (también congelado). Únicamente en distros sin paquete `sogo` nativo (p. ej. Ubuntu 24.04 o RHEL/Fedora) ServerMail añade el repositorio oficial de SOGo v5 (`packages.sogo.nu/nightly/5` o COPR `clang/sogo`).
  - **Netdata:** si se activa el módulo opcional, utiliza el canal estable oficial de Netdata (`repo.netdata.cloud/repos/stable/`).

### En saltos de versión mayor (p. ej. `dist-upgrade` de Debian 12 → 13 o Fedora)
- Antes de un cambio de versión de distribución, realiza un snapshot/backup.
- Tras subir de distribución, actualiza o reinstala `servermail-server` para ejecutar las autorreparaciones de `postinstall.sh` (por ejemplo migración de Dovecot 2.3 → 2.4 o Postfix `hash:` → `lmdb:`).

---

## 4. Diagnóstico integrado en el panel y validación post-actualización

ServerMail incorpora verificación de salud y compatibilidad directamente en `servermail-agent` y el panel web (**Salud del Servidor → Actualizaciones del Sistema**):

1. **Versiones instaladas del stack (`internal/syshealth/syshealth.go`):**
   - Muestra en el panel las versiones activas de `Postfix`, `Dovecot`, `Rspamd`, `Nginx`, `MariaDB`, `Fail2ban` y `SOGo` (cacheadas 60 s y refrescadas tras cada actualización).
2. **Aviso de actualizaciones del stack de correo (`critical_updates`):**
   - Al inspeccionar `apt list --upgradable` / `dnf check-update`, destaca de forma visible si hay paquetes pendientes de servicios críticos de correo (`postfix*`, `dovecot*`, `rspamd*`, `nginx*`, `mariadb*`, `sogo*`, `roundcube*`, `fail2ban*`, `redis*`, `valkey*`, `certbot*`, `clamav*`, `unbound*`).
3. **Validación bajo demanda (`GET /api/v1/system/config-check` / botón «Validar configs»):**
   - Ejecuta los validadores oficiales de los servicios instalados:
     - `postfix check`
     - `doveconf -n`
     - `rspamadm configtest`
     - `nginx -t`
4. **Validación automática tras actualizar (`POST /api/v1/system/updates/apply`):**
   - Al finalizar `apt-get upgrade` / `dnf upgrade`, el agente ejecuta automáticamente los 4 validadores anteriores, adjunta el resultado en la salida del panel y —si algún servicio reporta error de sintaxis— dispara una **alerta crítica** por Telegram, Webhook o Email (si las alertas están activadas).

---

## 5. Integración Continua (CI) semanal multi-distro

El repositorio incluye un workflow automatizado en GitHub Actions para detectar con meses de antelación cualquier cambio en futuras versiones del stack:

- **Workflow:** [`.github/workflows/stack-compatibility.yml`](../.github/workflows/stack-compatibility.yml)
- **Script reutilizable:** [`scripts/test-stack-compat.sh`](../scripts/test-stack-compat.sh)
- **Frecuencia:** todos los **lunes a las 06:00 UTC**, ejecución manual (`workflow_dispatch`) y en cada `push` / `pull_request` que modifique plantillas o lógica de configuración del stack.
- **Matriz probada en CI:**
  - `go test -race ./...`
  - Contenedores estables (obligatorios): `debian:12`, `debian:13`, `ubuntu:24.04`, `fedora:latest`, `almalinux:9`, `almalinux:10`
  - Contenedores *canary* (aviso temprano con `continue-on-error: true`): `debian:testing` (futuro Debian 14) y `fedora:rawhide`

### Ejecutar la validación localmente con Docker o Podman

Cualquier desarrollador puede lanzar exactamente las mismas comprobaciones en local sobre la distro que desee:

```bash
docker run --rm -v "$PWD:/src" -w /src debian:13 bash ./scripts/test-stack-compat.sh
docker run --rm -v "$PWD:/src" -w /src fedora:latest bash ./scripts/test-stack-compat.sh
```
