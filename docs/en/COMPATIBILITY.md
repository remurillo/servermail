# Compatibility, Updates & Continuous Validation — ServerMail

This document details the Linux distributions officially tested and supported by **ServerMail**, how compatibility is maintained across new releases of **Postfix, Dovecot, Rspamd, Nginx, MariaDB, and SOGo**, and how automated validation works both inside the panel and in GitHub Actions CI.

> **Live web matrix:** [https://servermail.es/compatibilidad](https://servermail.es/compatibilidad)

---

## 1. Official Tested Distribution Matrix (`x86_64 / amd64`)

As of **December 2026**, ServerMail is tested and verified on the following **9 Linux releases** (including Roundcube, SOGo + Exchange ActiveSync, SnappyMail, Multi-LDAP, Fail2Ban, nftables Shield, Netdata, Logwatch, Unbound, and ClamAV):

| Distribution | Status | Package / Repo | Dovecot | Postfix Maps | Nginx HTTP/2 | Rspamd Cache | SOGo + ActiveSync | SELinux |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Debian 12** (*Bookworm*) | Tested · Recommended | `.deb` / APT | `2.3` | `hash:` | `listen 443 ssl http2;` | `redis-server` | Debian / `sogo.nu` | N/A |
| **Debian 13** (*Trixie*) | Tested · Recommended | `.deb` / APT | `2.4` | `hash:` | `listen 443 ssl; http2 on;` | `redis-server` | Official Debian repo | N/A |
| **Ubuntu 22.04 LTS** (*Jammy*) | Tested | `.deb` / APT | `2.3` | `hash:` | `listen 443 ssl http2;` | `redis-server` | `packages.sogo.nu` (auto) | N/A |
| **Ubuntu 24.04 LTS** (*Noble*) | Tested · Recommended | `.deb` / APT | `2.3` | `hash:` | `listen 443 ssl http2;` | `redis-server` | `packages.sogo.nu` (auto) | N/A |
| **Ubuntu 26.04 LTS** (*Resolute*) | Tested | `.deb` / APT | `2.4+` | `hash:` / `lmdb:` | `listen 443 ssl; http2 on;` | `redis` / `valkey` | Auto | N/A |
| **AlmaLinux 9** (*9.x LTS*) | Tested · Recommended | `.rpm` / DNF | `2.3` | `hash:` | `listen 443 ssl http2;` | `valkey` | `packages.sogo.nu` + CRB (auto) | `Enforcing` (Automatic) |
| **AlmaLinux 10** (*10.x LTS*) | Tested | `.rpm` / DNF | `2.3` | `lmdb:` | `listen 443 ssl; http2 on;` | `valkey` | Pending upstream `rhel/10` *(Roundcube & SnappyMail OK)* | `Enforcing` (Automatic) |
| **Fedora 44** | Tested | `.rpm` / DNF5 | `2.4+` | `lmdb:` / `hash:` | `listen 443 ssl; http2 on;` | `valkey` | COPR `clang/sogo` (auto) | `Enforcing` (Automatic) |
| **Fedora 45** | Tested | `.rpm` / DNF5 | `2.4+` | `lmdb:` / `hash:` | `listen 443 ssl; http2 on;` | `valkey` | COPR `clang/sogo` (auto) | `Enforcing` (Automatic) |

> RPM packaging and runtime distro detection (`internal/distro/distro.go`) are also prepared for RHEL/Rocky/Oracle Linux derivatives.

---

## 2. Automatic Runtime Multi-Distro Adaptations

ServerMail inspects the target host at install and runtime to generate the right syntax for every component:

- **Dovecot 2.3 vs 2.4+:**
  - `packaging/scripts/postinstall.sh` and `internal/sysconfig/sysconfig.go` (`isDovecot24OrNewer`) inspect `dovecot --version`.
  - On **2.3**, `99-servermail.conf.tmpl` is deployed (`mail_location`, `ssl_cert = <...`, `dovecot-sql.conf.ext`).
  - On **2.4+**, `99-servermail-2.4.conf.tmpl` is deployed (`mail_driver`, `mail_path`, `ssl_server_cert_file`, inline `mysql` block, `driver = count` quotas, `imapsieve`, and `acl_sharing_map`).
- **Postfix `hash:` vs `lmdb:`:**
  - `internal/sysconfig/sysconfig.go` (`SelectPostfixMapType` / `DetectPostfixMapType`), `postinstall.sh`, and the Certbot deploy hook (`servermail-cert-deploy.sh`) query `postconf -m` and `default_database_type`.
  - On Debian/Ubuntu (where `hash` is supported), `hash:` is preserved; on Fedora/RHEL or future distros removing Berkeley DB (`hash`), ServerMail automatically uses or migrates to `lmdb:` for both SNI (`vmail_ssl.map`) and SMTP relays (`sender_relay`, `sasl_passwd`).
- **Nginx HTTP/2 (`listen ... http2` vs `http2 on;`):**
  - `internal/sysconfig/sysconfig.go` (`ParseNginxSupportsHTTP2Directive`) checks `nginx -v`.
  - On Nginx `< 1.25.1` (Debian 12, Ubuntu 22.04/24.04), it emits `listen 443 ssl http2;`.
  - On Nginx `>= 1.25.1` (Debian 13, Ubuntu 26.04, Fedora 44/45), it emits `listen 443 ssl;` + `http2 on;`, preventing deprecation warnings and future errors.
- **Redis vs Valkey, Nginx paths, PHP-FPM & SELinux:**
  - `internal/distro/distro.go` automatically detects `redis-server` / `valkey` / `redis`, Nginx vhost directories (`sites-available` vs `conf.d`), web user (`www-data` vs `nginx`), and the PHP-FPM socket.
  - On Fedora/RHEL/AlmaLinux, `postinstall.sh` automatically configures `setsebool` (`httpd_can_network_connect`, `httpd_can_sendmail`), `mail_spool_t` fcontext on `/var/vmail(/.*)?` (`semanage fcontext`), and runs `restorecon` for full SELinux `Enforcing` support.

---

## 3. System Updates & Compatibility Policy

### Stable / LTS distributions (Debian 12/13, Ubuntu 22.04/24.04/26.04)
- Official repositories freeze major versions of **Postfix, Dovecot, Rspamd, MariaDB, Nginx, Redis, and Fail2Ban** for the entire release lifecycle.
- Running `apt upgrade` (or applying updates from the panel, which passes `-o Dpkg::Options::='--force-confold'`) only installs security backports and bug fixes without breaking config syntax.
- **Optional external repository exceptions (only if those optional modules are enabled):**
  - **SOGo:** on **Debian 13**, SOGo is installed directly from official Debian repositories (also frozen). Only on distros without a native `sogo` package (e.g. Ubuntu 24.04 or RHEL/Fedora) does ServerMail configure the upstream SOGo v5 repo (`packages.sogo.nu/nightly/5` or COPR `clang/sogo`).
  - **Netdata:** when enabled, uses the official Netdata stable repository (`repo.netdata.cloud/repos/stable/`).

### Major distribution upgrades (e.g. Debian 12 → 13 or Fedora release upgrades)
- Always take a snapshot/backup before upgrading across distro releases.
- After upgrading the OS release, upgrade or reinstall `servermail-server` so `postinstall.sh` can run its automatic config migrations (such as Dovecot 2.3 → 2.4 or Postfix `hash:` → `lmdb:`).

---

## 4. Built-In Panel Diagnostics & Post-Update Validation

ServerMail includes runtime version reporting and configuration validation in `servermail-agent` and the web console (**Server Health → System Updates**):

1. **Installed stack versions (`internal/syshealth/syshealth.go`):**
   - Displays installed versions of `Postfix`, `Dovecot`, `Rspamd`, `Nginx`, `MariaDB`, `Fail2ban`, and `SOGo` (cached for 60s and invalidated right after package upgrades).
2. **Mail-stack pending update warning (`critical_updates`):**
   - Highlights pending updates affecting core mail packages (`postfix*`, `dovecot*`, `rspamd*`, `nginx*`, `mariadb*`, `sogo*`, `roundcube*`, `fail2ban*`, `redis*`, `valkey*`, `certbot*`, `clamav*`, `unbound*`).
3. **On-demand config validation (`GET /api/v1/system/config-check` / "Validar configs" button):**
   - Runs native validators for installed services:
     - `postfix check`
     - `doveconf -n`
     - `rspamadm configtest`
     - `nginx -t`
4. **Automatic post-update validation (`POST /api/v1/system/updates/apply`):**
   - Immediately after `apt-get upgrade` / `dnf upgrade` completes, the agent runs the 4 config validators above, appends the summary to the panel output, and —if any service fails validation— dispatches a **critical alert** via Telegram, Webhook, or Email (when alerts are enabled).

---

## 5. Weekly Multi-Distro Continuous Integration (CI)

This repository includes an automated GitHub Actions pipeline to catch upstream breaking changes months before they reach production servers:

- **Workflow:** [`.github/workflows/stack-compatibility.yml`](../../.github/workflows/stack-compatibility.yml)
- **Reusable script:** [`scripts/test-stack-compat.sh`](../../scripts/test-stack-compat.sh)
- **Schedule:** Every **Monday at 06:00 UTC**, manual `workflow_dispatch`, and on every `push` / `pull_request` modifying templates or stack configuration code.
- **Matrix:**
  - `go test -race ./...`
  - Stable containers (required): `debian:12`, `debian:13`, `ubuntu:24.04`, `fedora:latest`, `almalinux:9`, `almalinux:10`
  - Canary containers (early warning with `continue-on-error: true`): `debian:testing` (upcoming Debian 14) and `fedora:rawhide`

### Running the compatibility check locally with Docker or Podman

```bash
docker run --rm -v "$PWD:/src" -w /src debian:13 bash ./scripts/test-stack-compat.sh
docker run --rm -v "$PWD:/src" -w /src fedora:latest bash ./scripts/test-stack-compat.sh
```
