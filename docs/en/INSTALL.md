# ServerMail v2.2.8 — Quick Install Guide

## A) Server (Debian 12/13, Ubuntu 22.04/24.04/26.04, AlmaLinux 9/10, or Fedora 44/45 VPS)

### Recommended 1-Command Installer (Signed APT / DNF Repositories)

```bash
curl -fsSL https://servermail.es/install.sh | sudo bash -s -- --server
```

### Manual `.deb` Installation (Debian / Ubuntu)

1. *(Optional on 1 GB RAM VPS)* Add 1 GB of swap to avoid memory spikes during `apt`/MariaDB setup:
   ```bash
   fallocate -l 1G /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile
   ```

2. Set the primary mail server hostname (e.g. `mail.yourdomain.com`):
   ```bash
   sudo hostnamectl set-hostname mail.yourdomain.com
   ```

3. Upload and install the `.deb` package non-interactively:
   ```bash
   scp dist/servermail-server_2.2.8_amd64.deb root@VPS_IP:/tmp/
   ssh root@VPS_IP "apt update && DEBIAN_FRONTEND=noninteractive apt install -y /tmp/servermail-server_2.2.8_amd64.deb && rm -f /tmp/servermail-server_2.2.8_amd64.deb"
   ```

4. Check the generated initial credentials:
   ```bash
   cat /root/servermail-credentials.txt
   ```

5. First panel login:
   - Open `https://mail.yourdomain.com/servermail/` (or `http://VPS_IP/servermail/` before issuing SSL).
   - Sign in with `admin` and the generated password.
   - Review the **Health & Services** view (CPU, RAM, disk, APT/DNF updates, and services in green).
   - Enable **2FA (TOTP)** from Settings or Security.
   - Click **+ New** to add your domain, copy the DNS records (or sync them via DNS API), verify DNS, and click **Issue SSL & Activate**.
   - *(Optional)* Enable Roundcube, SOGo, or SnappyMail under **Settings → Webmail** and pick the default engine per domain.

---

## B) Desktop App (Optional · Linux PC)

Via repository installer:
```bash
curl -fsSL https://servermail.es/install.sh | sudo bash -s -- --desktop
```

Or from a local package:
```bash
sudo apt install -y ./dist/servermail-desktop_2.2.8_amd64.deb      # Debian / Ubuntu
sudo dnf install -y ./dist/servermail-desktop-2.2.8-1.x86_64.rpm   # Fedora
```

---

## C) Emergency Server Commands (`servermail` CLI)

```bash
servermail auth reset-2fa admin            # Disable 2FA for an account if you lose your authenticator device
servermail shield status                   # Inspect current nftables Shield and panel IP status
servermail shield unlock-panel             # Remove panel IP restrictions immediately
servermail shield allow-ip <IP/CIDR>             # Allow an IP/CIDR on panel and SSH
servermail shield off                            # Temporarily disable the nftables port shield
servermail backup export --out /root/bkp.tar.gz  # Full backup (DB, mailboxes, DKIM keys, and configs)
```
