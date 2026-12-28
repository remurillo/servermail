<p align="center">
  <img src="assets/servermail-icon.svg" alt="ServerMail" width="84" />
</p>

<h1 align="center">ServerMail</h1>

<p align="center">
  <strong>Servidor de correo nativo para Linux y consola de administración NOC en Go</strong><br />
  <em>Dominios, buzones, alias, DNS/SSL automático, webmail y seguridad desde un único panel.</em>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-GNU%20AGPLv3-10b981.svg" alt="Licencia: GNU AGPLv3" /></a>
  <a href="https://github.com/remurillo/servermail/releases/latest"><img src="https://img.shields.io/badge/Release-v2.2.6-38bdf8.svg" alt="Release v2.2.6" /></a>
  <a href="https://servermail.es"><img src="https://img.shields.io/badge/Web-servermail.es-0ea5e9.svg" alt="Web oficial" /></a>
  <a href="https://demo.servermail.es"><img src="https://img.shields.io/badge/Demo-En%20vivo-22c55e.svg" alt="Demo en vivo" /></a>
  <a href="https://github.com/remurillo/servermail/actions/workflows/stack-compatibility.yml"><img src="https://github.com/remurillo/servermail/actions/workflows/stack-compatibility.yml/badge.svg" alt="Mail Stack Compatibility Check" /></a>
</p>

<p align="center">
  <strong><a href="#capturas-de-pantalla--screenshots">Capturas / Screenshots</a></strong> · <strong><a href="#español">Español</a></strong> · <strong><a href="#english">English</a></strong>
</p>

---

## Capturas de pantalla / Screenshots

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/screenshots/vista-noc.png" alt="Vista NOC — Salud del servidor, stack de correo y diagnóstico RBL" /><br />
      <sub><strong>Vista NOC / NOC View</strong> — Salud del servidor, stack de correo y diagnóstico RBL</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/screenshots/vista-portal.png" alt="Vista Portal — Navegación lateral clásica y estado en vivo" /><br />
      <sub><strong>Vista Portal / Portal View</strong> — Navegación lateral clásica y estado en vivo</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="docs/screenshots/trafico-cuarentena.png" alt="Tráfico de correo, cuarentena y antispam Rspamd" /><br />
      <sub><strong>Tráfico y Cuarentena / Traffic &amp; Quarantine</strong> — Auditoría de correo y antispam Rspamd</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/screenshots/ajustes.png" alt="Ajustes del servidor, recarga sin cortes e integraciones" /><br />
      <sub><strong>Ajustes / Settings</strong> — Parámetros globales, recarga sin cortes, DNS API y webmail</sub>
    </td>
  </tr>
</table>

---

## Español

**ServerMail** es un servidor de correo nativo y consola de administración NOC modular **100 % Open Source (`AGPL-3.0-only`)**, escrito en **Go** para Linux.

Despliega un stack completo de correo en producción en ~90 segundos con un solo comando — con **dominios, buzones y alias ilimitados**, **cero telemetría** y **sin licencias de pago**.

* **Web oficial:** [https://servermail.es](https://servermail.es)
* **Matriz de compatibilidad:** [https://servermail.es/compatibilidad](https://servermail.es/compatibilidad) ([docs/COMPATIBILIDAD.md](docs/COMPATIBILIDAD.md))
* **Demo interactiva:** [https://demo.servermail.es](https://demo.servermail.es)
* **Distribuciones Linux soportadas (`x86_64` / `amd64`):**
  * **Debian 12 / 13** (`.deb` vía repositorio APT firmado con GPG)
  * **Ubuntu 22.04 / 24.04 / 26.04** (`.deb` vía repositorio APT firmado con GPG)
  * **AlmaLinux 9 / 10** (`.rpm` vía repositorio DNF firmado, SELinux `Enforcing`)
  * **Fedora 44 / 45** (`.rpm` vía repositorio DNF firmado, SELinux `Enforcing`)

### Instalación rápida (90 segundos)

En un VPS Linux limpio:

```bash
curl -fsSL https://servermail.es/install.sh | sudo bash -s -- --server
```

Cliente de escritorio opcional para PC Linux (Tauri v2 multi-servidor):

```bash
curl -fsSL https://servermail.es/install.sh | sudo bash -s -- --desktop
```

Al finalizar, abre `http://<IP_DE_TU_VPS>/servermail/` desde cualquier navegador. Las credenciales iniciales se guardan en `/root/servermail-credentials.txt` (`chmod 600`). También puedes descargar los paquetes `.deb` y `.rpm` directamente desde [GitHub Releases](https://github.com/remurillo/servermail/releases).

### Características principales

* **Asistente multi-dominio en 1 clic:** generación (o importación) automática de claves DKIM RSA 2048 bits, SPF, DMARC progresivo (`p=none` → `p=quarantine` → `p=reject`), verificador DNS en vivo, certificados TLS Let's Encrypt con SNI multi-dominio incluyendo automáticamente `autoconfig` y `autodiscover` (y promoción automática del certificado global sin `snakeoil`), Autoconfig (`/mail/config-v1.1.xml`), Autodiscover (`IMAP/SMTP` + `MobileSync`) y perfil Apple `.mobileconfig`.
* **Integraciones API DNS (8 proveedores):** publicación automática de registros DNS de correo en Cloudflare, Namecheap, Hetzner, DigitalOcean, OVHcloud, GoDaddy, Porkbun e IONOS.
* **Arquitectura con separación de privilegios:** `servermail-server` (sin privilegios, API REST + panel web embebido) se comunica por socket Unix restringido con `servermail-agent` mediante acciones tipadas (nunca ejecución arbitraria de shell).
* **RBAC de 3 niveles y Autoservicio:** `global_admin`, `domain_admin` y portal `mailbox_user` (cambio de contraseña, política de caducidad/cambio forzado, reenvíos, respuestas de vacaciones Sieve, listas personales y vista previa/liberación de cuarentena).
* **Control avanzado de correo:** Alias Domains, BCC entrante/saliente, **Relays SMTP autenticados por dominio** (`sender_dependent_relayhost_maps` + `smtp_sasl_password_maps`), listas de correo, sincronización de cuotas en vivo, **Last Login Tracking** por buzón, aprendizaje automático Spam/Ham (`imapsieve` → `rspamc`), bloqueo de adjuntos peligrosos, auto-limpieza `Trash`/`Junk` (`doveadm expunge`), greylisting/throttling con Rspamd, histórico de tráfico y cuarentena sanitizada.
* **Multi-Webmail + Exchange ActiveSync de serie:** Roundcube, **SOGo (correo + CalDAV/CardDAV + Exchange ActiveSync `sogo-activesync`, `PREFORK=15`, `OCSCacheFolderURL`, recordatorios por email, cuentas auxiliares y aislamiento multi-dominio)** y SnappyMail — instalables de forma independiente, seleccionables por dominio y con restricción opcional por IP/CIDR.
* **Seguridad y resiliencia:** **2FA TOTP (RFC 6238)** con QR offline, códigos de recuperación y **Reset 2FA por buzón (ServerMail + SOGo)**, gestión de **Fail2Ban** en tiempo real, **Escudo `nftables`** personalizable (`inet servermail_shield`), **Dovecot Master User** opcional para `imapsync`, monitorización diaria de **listas negras RBL**, resolvedor DNS local **Unbound** y antivirus **ClamAV** opcionales.
* **Operación y monitorización NOC:** salud del sistema (CPU, RAM, swap, discos, control de servicios, **versiones del stack instaladas**, aviso de actualizaciones críticas de correo, actualizaciones APT/DNF con **validación automática post-actualización** de `postfix check` / `doveconf -n` / `rspamadm configtest` / `nginx -t` y botón bajo demanda), alertas automáticas (Telegram, Webhook, Email), backups programados (Local, SFTP/rsync, S3), módulos opcionales **Netdata** (proxy autenticado) y **Logwatch**, y directorios **Multi-LDAP** externos (OpenLDAP, FreeIPA, Active Directory) en solo lectura.
* **Migración sin fricción:** CLI integrado (`servermail migrate iredmail` / `servermail migrate vps`) compatible con hashes `{SSHA512}` / `{BLF-CRYPT}` e importación directa de claves DKIM existentes.

### Stack gestionado

| Componente | Servicio | Rol |
| :--- | :--- | :--- |
| MTA (SMTP) | **Postfix** | Puertos 25/465/587, SNI multi-dominio, mapas MariaDB, BCC/relay/alias domains, milter Rspamd |
| MDA (IMAP/POP3) | **Dovecot** | Auto-detección 2.3 y 2.4+, IMAP/POP3/LMTP/Sieve, SNI modular, hashes `{SSHA512}` |
| Antispam y DKIM | **Rspamd + Redis/Valkey** | Filtrado ligero, greylisting, throttling, cuarentena, firma DKIM dinámica multi-dominio |
| Proxy inverso y TLS | **Nginx + Certbot** | Consola `/servermail`, vhosts `mail.<dominio>`, Autoconfig/Autodiscover, `deploy-hook` global |
| Base de datos / Directorio | **MariaDB (+ LDAP opcional)** | Dominios, buzones, alias, cuotas, auditoría y directorios LDAP externos en solo lectura |
| Webmail (opcional) | **Roundcube / SOGo / SnappyMail** | Seleccionable por dominio con lista blanca opcional por IP/CIDR |
| Seguridad | **2FA TOTP, Fail2Ban, `nftables`** | Protección anti fuerza bruta, firewall de puertos y comandos CLI de rescate |

### Compilación desde el código fuente

Requisitos: **Go 1.21+**, `dpkg-deb` / `rpmbuild` (para empaquetar) y **Node.js + Rust** (solo para la app de escritorio opcional Tauri).

```bash
make test                          # Ejecuta todos los tests unitarios en Go
make build                         # Compila servermail-server, servermail-agent y CLI servermail
make sync-desktop                  # Sincroniza la UI web y los iconos en la app Tauri
make package-deb                   # Genera dist/servermail-server_<ver>_amd64.deb
make package-rpm                   # Genera dist/servermail-server-<ver>-1.x86_64.rpm
python3 scripts/generate-icons.py  # Regenera todos los iconos web y Tauri desde assets/servermail-icon.svg
```

Para el cliente de escritorio opcional, consulta [desktop/README.md](desktop/README.md).

### Documentación

* **[Compatibilidad, Actualizaciones y CI](docs/COMPATIBILIDAD.md)** — matriz oficial de distros probadas (Debian 12/13, Ubuntu 22.04/24.04/26.04, AlmaLinux 9/10, Fedora 44/45), adaptación automática (Dovecot 2.3/2.4+, Postfix `hash:`/`lmdb:`, Nginx `http2`), validación post-actualización y CI semanal.
* **[Guía rápida de instalación](instalar.txt)** — pasos rápidos para VPS (servidor) y PC Linux (escritorio).
* **[Manual y Ayuda de Funciones](docs/AYUDA.md)** — guía completa de todas las pantallas, DNS/SSL/DMARC, Fail2Ban, Escudo y CLI `servermail`.
* **[Guía de Migración](docs/MIGRACION.md)** — cómo cambiar de VPS o migrar desde iRedMail sin cambiar contraseñas ni DKIM.
* **[Diseño UI/UX NOC](docs/UI_DISENO.md)** — tokens visuales y layout profesional a pantalla completa.
* **[Funcionalidades Avanzadas](docs/FUNCIONALIDADES_AVANZADAS.md)** — RBAC de 3 niveles, Domain Admins, User Self-Service, BCC/Relay/Alias domains, Greylisting, Throttling y Cuarentena.
* **[App de Escritorio (Tauri v2)](desktop/README.md)** — compilación y ejecución del cliente multi-servidor.

### Licencia

**ServerMail** es software libre distribuido bajo la licencia **GNU Affero General Public License v3.0 (`AGPL-3.0-only`)**.

* Copyright © 2026 **Robert Eduardo Murillo Orellana**
* Texto completo de la licencia: [LICENSE](LICENSE)
* Repositorio público: [https://github.com/remurillo/servermail](https://github.com/remurillo/servermail)

Todas las funcionalidades están disponibles sin restricciones ni licencias de pago. Si modificas ServerMail y ofreces acceso por red a otros usuarios, debes proporcionar acceso al código fuente modificado conforme a la sección 13 de la licencia GNU AGPLv3.

---

## English

**ServerMail** is a **100% Free & Open Source (`AGPL-3.0-only`)** native mail server orchestrator and full-screen NOC administration console written in **Go** for Linux.

It deploys a complete, production-ready Linux mail stack in ~90 seconds with a single command — with **unlimited domains, mailboxes, and aliases**, **zero telemetry**, and **no paid license restrictions**.

* **Website:** [https://servermail.es](https://servermail.es)
* **Compatibility Matrix:** [https://servermail.es/compatibilidad](https://servermail.es/compatibilidad) ([docs/en/COMPATIBILITY.md](docs/en/COMPATIBILITY.md))
* **Interactive Demo:** [https://demo.servermail.es](https://demo.servermail.es)
* **Supported Linux Distributions (`x86_64` / `amd64`):**
  * **Debian 12 / 13** (`.deb` via signed APT repo)
  * **Ubuntu 22.04 / 24.04 / 26.04** (`.deb` via signed APT repo)
  * **AlmaLinux 9 / 10** (`.rpm` via signed DNF repo, SELinux `Enforcing`)
  * **Fedora 44 / 45** (`.rpm` via signed DNF repo, SELinux `Enforcing`)

### Quick Install (90 seconds)

On a clean Linux VPS:

```bash
curl -fsSL https://servermail.es/install.sh | sudo bash -s -- --server
```

Optional Linux Desktop Client (Tauri v2 multi-server manager):

```bash
curl -fsSL https://servermail.es/install.sh | sudo bash -s -- --desktop
```

After installation, open `http://<YOUR_VPS_IP>/servermail/` in any browser. Initial credentials are saved in `/root/servermail-credentials.txt` (`chmod 600`). You can also download `.deb` and `.rpm` packages directly from [GitHub Releases](https://github.com/remurillo/servermail/releases).

### Key Features

* **1-Click Multi-Domain Wizard:** Automatic 2048-bit RSA DKIM generation (or import), SPF, progressive DMARC (`p=none` → `p=quarantine` → `p=reject`), live DNS verification, Let's Encrypt TLS with multi-domain SNI automatically including `autoconfig` and `autodiscover` SANs (plus automatic default cert promotion away from `snakeoil`), Autoconfig (`/mail/config-v1.1.xml`), Autodiscover (`IMAP/SMTP` + `MobileSync`), and Apple `.mobileconfig`.
* **DNS API Integrations (8 providers):** Publish mail DNS records automatically via Cloudflare, Namecheap, Hetzner, DigitalOcean, OVHcloud, GoDaddy, Porkbun, or IONOS.
* **Privilege-Separated Architecture:** Unprivileged `servermail-server` (REST API + embedded web UI) communicates over a restricted Unix socket with `servermail-agent` using strictly typed actions (never arbitrary shell execution).
* **3-Level RBAC & User Self-Service:** `global_admin`, `domain_admin`, and `mailbox_user` self-service portal (password changes, forced password change/expiry policy, forwarding, Sieve vacation replies, personal allow/blocklists, and quarantine preview/release).
* **Advanced Mail Controls:** Alias domains, incoming/outgoing BCC, **authenticated per-domain SMTP relays** (`sender_dependent_relayhost_maps` + `smtp_sasl_password_maps`), mailing lists, live mailbox quota sync, **Last Login Tracking**, automatic Spam/Ham learning (`imapsieve` → `rspamc`), dangerous attachment extension blocking, scheduled `Trash`/`Junk` auto-expunge (`doveadm expunge`), Rspamd greylisting/throttling, mail traffic logs, and sanitized quarantine.
* **Optional Multi-Webmail + Built-in Exchange ActiveSync:** Roundcube, **SOGo (mail + CalDAV/CardDAV + out-of-the-box Exchange ActiveSync `sogo-activesync`, `PREFORK=15`, `OCSCacheFolderURL`, email calendar reminders, auxiliary accounts & multi-domain directory isolation)**, and SnappyMail — independently installable, selectable per domain, with optional IP/CIDR restrictions.
* **Security & Resilience:** TOTP 2FA (RFC 6238) with offline QR, recovery codes & **1-click per-mailbox 2FA Reset (ServerMail + SOGo)**, real-time **Fail2Ban** management, customizable **`nftables` Shield** (`inet servermail_shield`), optional **Dovecot Master User** for `imapsync`, daily **RBL blacklist monitoring**, optional **Unbound** local DNS resolver, and optional **ClamAV** antivirus module.
* **Operations & Monitoring:** NOC system health (CPU, RAM, swap, disks, service control, **installed stack versions**, critical mail-package update warnings, APT/DNF updates with **automatic post-update syntax validation** via `postfix check` / `doveconf -n` / `rspamadm configtest` / `nginx -t` plus on-demand checks), automated alerts (Telegram, Webhook, Email), scheduled backups (Local, SFTP/rsync, S3), optional **Netdata** (authenticated proxy) & **Logwatch**, and external **Multi-LDAP** (OpenLDAP, FreeIPA, Active Directory) in read-only mode.
* **Seamless Migration:** Built-in CLI (`servermail migrate iredmail` / `servermail migrate vps`) preserving `{SSHA512}`/`{BLF-CRYPT}` password hashes and existing DKIM keys.

### Managed Stack

| Component | Service | Role |
| :--- | :--- | :--- |
| MTA (SMTP) | **Postfix** | Ports 25/465/587, multi-domain SNI, MariaDB maps, BCC/relay/alias domains, Rspamd milter |
| MDA (IMAP/POP3) | **Dovecot** | Auto-detects 2.3 & 2.4+, IMAP/POP3/LMTP/Sieve, modular SNI, `{SSHA512}` hashes |
| Antispam & DKIM | **Rspamd + Redis/Valkey** | Lightweight spam filtering, greylisting, throttling, quarantine, dynamic multi-domain DKIM |
| Reverse Proxy & TLS | **Nginx + Certbot** | `/servermail` console, `mail.<domain>` vhosts, Autoconfig/Autodiscover, global deploy-hook |
| Database / Directory | **MariaDB (+ optional LDAP)** | Domains, mailboxes, aliases, quotas, audit logs, and optional read-only LDAP directories |
| Webmail (optional) | **Roundcube / SOGo / SnappyMail** | Per-domain selectable with optional IP/CIDR allowlist |
| Security | **2FA TOTP, Fail2Ban, `nftables`** | Brute-force protection, port firewall, and CLI rescue commands |

### Building from Source

Requirements: **Go 1.21+**, `dpkg-deb` / `rpmbuild` (for packaging), and **Node.js + Rust** (only for the optional Tauri desktop app).

```bash
make test                          # Run all Go unit tests
make build                         # Build servermail-server, servermail-agent, and servermail CLI
make sync-desktop                  # Sync web UI & icons into the Tauri desktop app
make package-deb                   # Build dist/servermail-server_<ver>_amd64.deb
make package-rpm                   # Build dist/servermail-server-<ver>-1.x86_64.rpm
python3 scripts/generate-icons.py  # Regenerate web and Tauri icons from assets/servermail-icon.svg
```

For the optional desktop client, see [docs/en/DESKTOP.md](docs/en/DESKTOP.md).

### Documentation

* **[Compatibility, Updates & CI](docs/en/COMPATIBILITY.md)** — official tested matrix (Debian 12/13, Ubuntu 22.04/24.04/26.04, AlmaLinux 9/10, Fedora 44/45), automatic runtime adaptations (Dovecot 2.3/2.4+, Postfix `hash:`/`lmdb:`, Nginx `http2`), post-update validation, and weekly CI.
* **[Quick Install Guide](docs/en/INSTALL.md)** — VPS server & Linux desktop steps.
* **[Features & Help Manual](docs/en/HELP.md)** — Full screen-by-screen guide, DNS/SSL/DMARC, Fail2Ban, Shield, and CLI.
* **[Migration Guide](docs/en/MIGRATION.md)** — Moving VPS or migrating from iRedMail without changing passwords or DKIM.
* **[Advanced Features](docs/en/ADVANCED_FEATURES.md)** — RBAC, Self-Service, BCC/Relay/Alias domains, throttling, and quarantine.
* **[NOC UI/UX Design](docs/en/UI_DESIGN.md)** — Visual tokens and full-screen NOC layout.
* **[Desktop App (Tauri v2)](docs/en/DESKTOP.md)** — Building and running the multi-server desktop client.

### License

**ServerMail** is free software licensed under the **GNU Affero General Public License v3.0 (`AGPL-3.0-only`)**.

* Copyright © 2026 **Robert Eduardo Murillo Orellana**
* Full license text: [LICENSE](LICENSE)

All features are unlocked with no limits or paid keys. If you modify ServerMail and provide network access to other users, Section 13 of GNU AGPLv3 requires making the modified Corresponding Source available to those users.
