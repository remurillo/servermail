# Help & Features Manual — ServerMail

**Mail Server Management** — *Domains, accounts, mailboxes, aliases, and security from a single panel.*

Practical guide to all features available in **ServerMail** (web console `/servermail/`, desktop app, and `servermail` CLI).

---

## 1. Installation & First Login

### Install on Linux (Debian 12/13, Ubuntu 22.04/24.04/26.04, Fedora 44/45 — `x86_64` / `amd64`)

Recommended 1-command installer:
```bash
sudo hostnamectl set-hostname mail.yourdomain.com
curl -fsSL https://servermail.es/install.sh | sudo bash -s -- --server
```

- Automatically installs and configures the full stack: **Postfix** (25/465/587), **Dovecot** (auto-detects 2.3 and 2.4+, IMAP/POP3/LMTP/Sieve + SQL quotas), **Rspamd + Redis/Valkey** (antispam & dynamic DKIM), **Nginx**, **MariaDB**, **Certbot** (with global `deploy-hook`), **Fail2Ban** (6 jails), and **nftables**.
- If the VPS uses a root domain hostname (e.g. `yourdomain.com`), the installer normalizes `mail.yourdomain.com` for Postfix and PTR.
- Initial credentials are displayed at the end and stored in **`/root/servermail-credentials.txt`** (`chmod 600`).

### First Sign-In
1. Open `http://VPS_IP/servermail/` (before issuing SSL) with username `admin` and the generated password.
2. On first login, an amber banner prompts you to set a **new password** (minimum 12 characters).
3. After issuing the SSL certificate for your first domain, access the panel securely over HTTPS at **`https://mail.yourdomain.com/servermail/`**.

---

## 2. Server Overview & RBL Diagnostics

**Overview & RBL** tab + persistent left sidebar:
- **Left sidebar:** Overall health badge, quick counters (**Domains**, **Active Services**, **Postfix Queue**), and filterable domain list showing SSL status (`active` / `pending` / `error`).
- **Stack Status:** Live status of all core services (`postfix`, `dovecot`, `rspamd`, `redis-server`/`valkey`, `nginx`, `mariadb`, `fail2ban`) queried through `servermail-agent`.
- **IP Reputation Diagnostics (RBL):**
  - Checks your public IP (or any IPv4 you enter) in parallel against **Spamhaus (`zen.spamhaus.org`)**, **Barracuda**, **SpamCop**, **CBL**, and **PSBL**.
  - Essential before migrating to a new VPS or troubleshooting deliverability.

---

## 3. Domain Management (1-Click Wizard, DNS, SSL/SNI & DMARC)

### Adding a New Domain (`+ New` / `+ Add Domain`)
1. Enter the **primary domain** (e.g. `example.com`) and optionally a **mail subdomain** (defaults to `mail.<domain>`).
2. **DKIM Key:**
   - **New domain:** Leave blank; a 2048-bit RSA key is automatically generated in `/var/lib/rspamd/dkim/<domain>.dkim.key` (`chmod 0400`).
   - **Migration from iRedMail / another server:** Expand **Advanced options: import existing DKIM key**, paste `/var/lib/dkim/<domain>.pem` (or upload the `.pem` file), and set the selector (`dkim`). That way **you do not need to change your DKIM TXT record in DNS**.

### DNS & SSL Tab
When creating or selecting a domain you see:
- **SSL & SNI Status Card:**
  - In `pending`: guides you through the 3 steps (*1. Publish DNS → 2. Verify DNS → 3. Issue SSL*).
  - In `active`: green border, Let's Encrypt days remaining, active SNI services (`Postfix · Dovecot · Nginx`), and direct HTTPS link. The button switches to **Renew / Reapply SSL**.
- **8 DNS Records Table** (each row includes a 1-click **Copy** button):
  1. **`A`** (`mail` → public IP): required before issuing SSL. *(On Cloudflare, always set **DNS Only / gray cloud**).*
  2. **`MX`** (`@` → `mail.<domain>`, priority `10`): inbound mail routing.
  3. **`SPF`** (`TXT @`): authorizes your server's IP and hostname. In multi-domain setups ServerMail suggests `v=spf1 a:mail.<domain> ip4:<IP> -all` to keep each domain isolated, though referencing the primary server hostname is also accepted as `OK` by the verifier.
  4. **`DKIM`** (`TXT dkim._domainkey`): digital signature managed by Rspamd.
  5. **`DMARC`** (`TXT _dmarc`): progressive rollout policy:
     - `p=none` (48h — normal `WARN` while SPF/rDNS propagate).
     - `p=quarantine` (24–48h — routes unauthorized mail to spam).
     - `p=reject` (strict — rejects spoofed messages).
     - Optional `rua` (daily aggregate reports) and `ruf` (forensic reports) tags.
  6. **`AUTODISCOVER`** (`CNAME autodiscover` → `mail.<domain>`): Outlook / iOS.
  7. **`AUTOCONFIG`** (`CNAME autoconfig` → `mail.<domain>`): Thunderbird.
  8. **`PTR / rDNS`**: configured once in your VPS provider panel using the primary mail hostname (`mail.<domain>`), matching its `A` record and Postfix `myhostname`.
- **Verify DNS Now:** Queries all records live and flags green (`OK`), amber (`WARN`), or red (`FAIL`).
- **Global DNS Audit (all domains):** Accessible via the **`DNS`** button in the Domains sidebar or **`Check DNS (all)`** in *Overview & RBL*. Sequentially audits all domains with a live progress bar, status filters (`OK` / `WARN` / `FAIL`), per-record pills showing detected vs. expected values, and 1-click re-check for warnings/failures.
- **Issue SSL & Activate SNI:** Runs Certbot with a 3-step live progress indicator, configures SNI in Postfix (`vmail_ssl.map` + `postmap -F`), Dovecot (`/etc/dovecot/servermail.d/<mail>.conf`), and Nginx HTTPS, and reloads services without dropping sessions. Automatic renewal is handled by `/etc/letsencrypt/renewal-hooks/deploy/servermail-cert-deploy.sh`.
- **iOS/macOS Profile:** Downloads a ready-to-install `.mobileconfig` for Apple Mail. The server also serves `/.well-known/autoconfig/mail/config-v1.1.xml` (Thunderbird) and `/autodiscover/autodiscover.xml` (Outlook).

---

## 4. Mailboxes, Quotas & Aliases

### Mailboxes Tab
- **Create Mailbox:** Specify local part (without `@domain`), display name, password (min. 8 chars, stored as Dovecot-compatible `{SSHA512}`), and quota in MB.
- **Live Quota:** Visual usage bar showing used MB vs. maximum quota.
- **Quick Actions:** **Pro Profile**, **Sync Quota**, **Password** (instant password reset), and **Delete**.
- **Auto-Save Sent Mail (SMTP/PHP):** configurable per mailbox inside **Pro Profile** (*"Guardar copia automática en Enviados (SMTP/PHP)"*). Automatically saves emails sent from that address via PHP (`mail()`, PHPMailer, Laravel, WordPress), ERPs, CRMs, or SMTP scripts into the default **Sent** folder already marked as read (`\Seen`), without triggering vacation auto-replies or forwarding rules, while coexisting with BCC rules.
  - *Duplicate warning:* if the same mailbox is also used to send mail from an IMAP client (Thunderbird, Outlook, Apple Mail, Roundcube, etc.), messages sent from that client will appear twice in Sent unless you disable client-side "Save copy in Sent".
- **Mail Client Settings (Thunderbird, Outlook, Mobile):**
  - **IMAP:** `mail.<domain>` · Port **`993`** · **`SSL/TLS`** · Username = full email address.
  - **SMTP:** `mail.<domain>` · Port **`587`** · **`STARTTLS`** (or **`465`** with **`SSL/TLS`**) · Username = full email address.

### Aliases & Catch-All Tab
- **Standard Alias:** Enter the local part (e.g. `sales`) and one or more comma-separated destinations (`info@example.com, other@example.org`).
- **Catch-All:** Leave the alias field **blank** or type **`*`** to create `@example.com` and capture unmatched addresses for the domain.

---

## 5. Mail Queue & Live Logs

**Queue & Logs** tab:
- **Postfix Queue (`postqueue`):** Lists queued messages (ID, queue, sender, recipients, size, and delay reason).
- **Flush Queue (`postqueue -f`):** Immediately retries delivery of deferred mail.
- **Log Viewer (`journalctl`):** Inspects the last 100 lines filtered by service (`postfix`, `dovecot`, `rspamd`, `nginx`, `fail2ban`, or `all`).

---

## 6. Real-Time Fail2Ban

**Fail2Ban** tab (installed and enabled by default):
- **6 Protected Jails:** `servermail` (web panel login, 5 failures/10m → 1h ban), `postfix`, `postfix-sasl`, `dovecot` (IMAP/POP3/LMTP & webmail), `nginx-http-auth`, and `sshd`.
- **Live 5s Monitor / Pause:** Automatic 5-second refresh with an active-threat counter badge.
- **Detected Unbanned Attackers (24h / slow attacks):**
  - Spots IPs performing repeated failed logins below fast-ban thresholds (*low-and-slow*).
  - Per-IP actions: **Detail** (modal showing matching logs from Postfix, Dovecot, Web Panel, Fail2Ban, and Nginx), **Ban** (single IP), **Ban /24** (full IPv4 subnet), and **Ban All**.
- **Active Jails & Banned IPs:** Per-jail table with **View** and **Unban**, plus a **Manual Ban (IP or CIDR)** form.

---

## 7. Customizable Shield (Panel Access + `nftables` Ports)

**Shield** tab:
1. **Admin Panel Access Restriction (`/servermail` and `/api/v1/`):**
   - Enforce an IP/CIDR allowlist.
   - Displays **your current public IP** with a **`+ Add my current IP`** button.
   - **Anti-lockout guard:** Prevents saving if you enable restriction without including your current IP.
2. **Port Shield (`nftables`, dedicated table `inet servermail_shield`):**
   - Does not interfere with Fail2Ban and is automatically reapplied on reboot.
   - For each port (`22`, `25`, `80`, `443`, `465`, `587`, `993`, `995`, `143`, `110`, `4190`, or custom ports via **`+ Add port`**), choose:
     - **Open (everyone)**
     - **Allowed IPs only** (ideal to lock SSH `22` or Sieve `4190` down to your IPs/VPN)
     - **Blocked (nobody)** (ideal to close unencrypted POP3 `110` or IMAP `143`)
   - **Permanent Blocklist:** Persistently drops specified IPs/CIDRs across all ports.
3. **SSH Emergency Recovery** (or via your VPS provider web console):
   ```bash
   servermail shield status                 # Check current shield status
   servermail shield unlock-panel           # Remove panel IP restriction
   servermail shield allow-ip YOUR_NEW_IP   # Add your new IP to panel & SSH allowlists
   servermail shield off                    # Disable the entire shield (panel + nftables)
   nft delete table inet servermail_shield  # Direct nftables command without CLI
   ```

---

## 8. Server Settings & Optional Modules

**Settings** tab (organized by sidebar categories: *General, Interface, Security, Webmail, Alerts, Backups, Modules, LDAP, Integrations, API Keys, and License*):
- **Safe reload (`reload-or-restart`)** individually for `postfix`, `dovecot`, `rspamd`, `nginx`, and `fail2ban` without dropping active connections.
- **Global parameters:** Edit `Primary Hostname (PTR/myhostname)`, `Public IPv4 (SPF/RBL)`, and default mailbox quota.
- **Interface:** Switch between **Classic NOC** and **Portal Style**, **Dark / Light Mode**, and UI language (`idiomas/*.conf`).
- **Security:** Admin password, **2FA (TOTP)**, and quick links to Fail2Ban & Shield.
- **Optional Modules (Fail2Ban, Logwatch, Netdata, and Unbound):**
  - **Fail2Ban:** Enable/disable or uninstall; tune `maxretry`, `findtime`, `bantime`, `ignoreip`, and individual jails.
  - **Logwatch:** Daily/weekly email reports (HTML or plain text), live preview, and test send.
  - **Netdata (real-time telemetry):**
    - **Security:** Listens strictly on `127.0.0.1:19999` (never exposed directly). Opening it via *Settings → Modules → Open Netdata ↗* validates your admin (+2FA) session and issues an 8-hour signed `HttpOnly` cookie for `/servermail/netdata/`. Optional IP/CIDR allowlist supported.
    - **Disable Netdata Cloud (100% local):** Blocks outbound connection to `app.netdata.cloud`.
    - **Disable telemetry & ML:** Turns off anonymous statistics and Machine Learning anomaly detection to save CPU and RAM.
  - **Unbound:** Local recursive DNS resolver for accurate Rspamd / RBL queries without shared-resolver rate limits.

---

## 9. `servermail` CLI Reference

Binary installed at `/usr/local/bin/servermail`:

| Command | Description |
| :--- | :--- |
| `servermail migrate iredmail --sql vmail.sql [--dkim-dir /var/lib/dkim] [--dry-run]` | Imports domains, mailboxes (preserving Dovecot password hashes), aliases, and DKIM keys from iRedMail without touching DKIM DNS records. |
| `servermail migrate vps --from root@OLD_IP [--final-sync] [--mail-only]` | Migrates a complete ServerMail server to another VPS over SSH/`rsync` in 2 passes. |
| `servermail backup export --out backup.tar.gz [--no-maildir]` | Exports MariaDB database, DKIM keys, config, `/etc/letsencrypt`, and (optionally) `/var/vmail` with `0600` permissions. |
| `servermail backup restore --in backup.tar.gz` | Restores a full backup onto a ServerMail server. |
| `servermail shield status \| unlock-panel \| allow-ip <IP> \| off` | Inspects or emergency-unlocks the panel IP shield and `nftables` port firewall. |
| `servermail auth reset-2fa <account>` | Disables TOTP 2FA on an admin or mailbox account in case of lost device. |
| `servermail version` | Prints the installed CLI version. |

For step-by-step migration procedures, see [MIGRATION.md](MIGRATION.md).

---

## 10. Multi-Server Desktop App (Tauri v2)

See [DESKTOP.md](DESKTOP.md):
- Manages **multiple ServerMail VPS servers** from a single native desktop window.
- Stores server profiles and sessions in `~/.config/servermail-desktop/servers.json` (`chmod 600`).
- Uses a native Rust HTTP/HTTPS bridge (`reqwest`) with no CORS issues, working over both `https://mail.yourdomain.com` and `http://VPS_IP`.
- Shares 100% of the web console UI via `make sync-desktop`.

---

## 11. System Updates & Troubleshooting

### How updates from the panel work (v2.2.9+)
From **Overview → Server Health** (web console or ServerMail Desktop), the **Apply updates** button launches `apt-get upgrade` (Debian/Ubuntu) or `dnf upgrade` (Fedora/AlmaLinux) inside an independent systemd transient unit (`systemd-run --unit=servermail-system-update`).

- When an update includes a new `servermail-server` release, `servermail-agent`, `servermail-server`, and `nginx` restart safely without interrupting the package manager.
- The console streams live output, automatically reconnects through the brief service restart, and runs post-update configuration checks for Postfix, Dovecot, Rspamd, and Nginx.
- If a server is still on **v2.2.8 or earlier**, perform that initial upgrade to `v2.2.9` over SSH (`apt update && apt upgrade -y` or `dnf upgrade -y`). From `v2.2.9` onward, 1-click self-updates from the web panel and Desktop app are fully resilient.

### Recovery if `dpkg` was interrupted on `<= v2.2.8`
If upgrading `servermail-server` from the panel/Desktop on `<= v2.2.8` showed a connection error and `apt` reports `E: dpkg was interrupted, you must manually run 'dpkg --configure -a'`, run over SSH as `root`:

```bash
# Debian / Ubuntu
DEBIAN_FRONTEND=noninteractive dpkg --configure -a
apt-get check
apt update && apt upgrade -y

# AlmaLinux / Fedora
dnf upgrade -y && rpm -q servermail-server
```
