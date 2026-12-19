# Migration Guide — ServerMail

Step-by-step procedures to:
1. **Move an existing ServerMail server to another VPS** (change server or provider without losing mail).
2. **Migrate from iRedMail** (or other mail servers) to ServerMail.

---

## Part 1 — Moving ServerMail to Another VPS

ServerMail includes built-in migration and backup tools (both in the web panel and via the `servermail` CLI) to move your entire server in minutes without manual reconfiguration.

### What Is Migrated Automatically
- Full database (domains, mailboxes, passwords, aliases, quotas, lists, settings, and admins).
- Rspamd DKIM keys (`/var/lib/rspamd/dkim/`) — **no DKIM DNS changes needed**.
- All Maildir messages and Sieve filters (`/var/vmail/`).
- SSL certificates (`/etc/letsencrypt/`, reusable when keeping the same IP; re-issuable in 1 click if changing IP).
- ServerMail configuration (templates, Rspamd policies, greylisting, throttling, etc.).

### Two Ways to Transfer Data to the New VPS

#### Fast Method (Direct Old VPS → New VPS over SSH)
1. Install a clean ServerMail on the **new VPS**:
   ```bash
   curl -fsSL https://servermail.es/install.sh | sudo bash -s -- --server
   ```
2. On the **new VPS**, run the hot migration pass (no mail downtime):
   ```bash
   servermail migrate vps --from root@OLD_VPS_IP
   ```
3. The CLI copies the database, DKIM keys, and config, runs the initial `rsync` of `/var/vmail/`, rebuilds Postfix/Dovecot/Rspamd/Nginx configs, and prints a summary.
4. When ready for cutover, run the fast final pass:
   ```bash
   servermail migrate vps --from root@OLD_VPS_IP --final-sync
   ```
   *(Briefly stops Postfix/Dovecot on the source, syncs the latest messages in seconds, and leaves the destination 100% up to date).*

#### Backup Archive Method (When VPS Hosts Cannot Reach Each Other)
1. On the **old VPS** (or via **Settings → Backups** in the panel):
   ```bash
   servermail backup export --out /root/servermail-full.tar.gz
   ```
2. Copy the archive to the **new VPS** and restore:
   ```bash
   servermail backup restore --in /root/servermail-full.tar.gz
   ```
   *(Use `--no-maildir` to export config + DB only and sync `/var/vmail` separately via `rsync` for large mailstores).*

---

### Final Cutover (Same IP vs. New IP)

#### Case 1: Same IP (e.g., Hetzner Cloud Primary IP or Floating IP) — *Easiest*
1. Run the final sync (`--final-sync`) and shut down both VPS instances.
2. In your provider console (e.g. **Hetzner Cloud → Primary IPs**), reassign the IP from the old VPS to the new VPS.
3. Boot the new VPS.
4. **Done:** No DNS, PTR, or SSL changes needed. If anything goes wrong, move the IP back and boot the old VPS (**2-minute rollback**).

#### Case 2: Changing Provider or IP (New IP Address)
Follow this sequence for **zero lost mail** and clean IP reputation:

- **24 hours before cutover:**
  1. On the **new VPS** panel, run **RBL Diagnostics** to verify the new IP is **not blacklisted** and confirm outbound **port 25** is open.
  2. Set **Reverse DNS (PTR)** on the new IP to your mail hostname (e.g. `mail.yourdomain.com`).
  3. Lower DNS **TTL** for `A mail.<domain>` and `TXT SPF` to **`300` seconds** (5 minutes).
  4. Temporarily include both IPs in your **SPF** record:
     ```txt
     v=spf1 a:mail.yourdomain.com ip4:OLD_IP ip4:NEW_IP -all
     ```
- **At cutover:**
  5. Run `servermail migrate vps --from root@OLD_VPS_IP` (initial hot sync).
  6. Update `A mail.<domain>` in DNS to `NEW_IP`.
  7. In the new VPS panel, open **Domains → Verify DNS** and click **Issue SSL & Activate** on each domain.
  8. Run `--final-sync` to capture messages that arrived during cutover.
- **24–48 hours later:**
  9. *(Optional)* If you kept the old VPS running for stragglers, run `servermail migrate vps --from root@OLD_VPS_IP --mail-only`.
  10. Remove `ip4:OLD_IP` from **SPF**, restore TTL to `3600`, and decommission the old VPS.

---

## Part 2 — Migrating from iRedMail (and Other Mail Servers)

### 1. How `servermail migrate iredmail` Works

| Item in iRedMail | Target in ServerMail | User / DNS Impact |
| :--- | :--- | :--- |
| `vmail` DB (`domain`, `mailbox`, `alias`, `forwardings`) | ServerMail MariaDB | **Zero:** Preserves Dovecot hashes (`{SSHA512}`, `{BLF-CRYPT}`, etc.); user passwords remain unchanged. |
| DKIM keys (`/var/lib/dkim/<domain>.pem`, selector `dkim`) | `/var/lib/rspamd/dkim/<domain>.dkim.key` (selector `dkim`) | **Zero:** No DKIM `TXT` changes required in DNS. |
| Maildir + Sieve (`/var/vmail/vmail1/...`) | ServerMail Dovecot Maildir | **Zero:** Folders, read/unread flags, and Sieve filters are preserved (`rsync` / `doveadm sync`). |
| SSL Certificates (`/etc/letsencrypt/`) | `/etc/letsencrypt/` + Postfix/Dovecot/Nginx SNI | Copied as-is if keeping IP; auto-reissued if changing IP. |
| **SOGo** contacts, calendars & preferences (`sogo-tool`) | ServerMail MariaDB via `sogo-tool restore` | **Zero:** Portable export without carrying old `sogo` DB DSNs or credentials. |

---

## 2. Procedure A — Hetzner Cloud (Primary IP, Same IP & 2-Min Rollback)

1. **Provision the new VPS** (same project & location, Debian 12/13 or Ubuntu 24.04) and verify outbound **port 25** is open. Install **ServerMail**.
2. **Import & Initial Hot Sync (no downtime):**
   - Copy the `vmail.sql` dump, `/var/lib/dkim/`, and `/etc/letsencrypt/` from the iRedMail VPS to the new VPS.
   - Run `servermail migrate iredmail --sql vmail.sql --dkim-dir /tmp/dkim`.
   - Run the first hot `rsync` of `/var/vmail/` (copies ~99% of data live).
   - Verify all domains, mailboxes, aliases, and DKIM keys in the web panel.
3. **Final Cutover (5–10 minute window):**
   - Stop `postfix` and `dovecot` on the old iRedMail VPS.
   - Run the final incremental `rsync` (takes seconds).
   - Power off both VPS instances, move the **Primary IP** from the old VPS to the new VPS (PTR/rDNS stays attached), and boot the new VPS.
4. **Verification & Rollback:**
   - Test sending/receiving, check services (`postfix`, `dovecot`, `rspamd`, `nginx`), and run `certbot renew --dry-run`.
   - **2-minute rollback:** Power off the new VPS, reassign the Primary IP back to the old VPS, and power it on.

---

## 3. Procedure B — Other Providers with Floating / Failover / Elastic IP

Applies to **OVH (Additional/Failover IP)**, **DigitalOcean (Reserved IP)**, **Vultr (Reserved IP)**, **AWS (Elastic IP)**, and **Linode (IP Sharing)**:

1. Create a clean VPS in the same region and install ServerMail.
2. Import `vmail.sql`, DKIM keys, SSL certificates, and run the first `rsync` of `/var/vmail/`.
3. Stop Postfix/Dovecot on the old VPS and run the final incremental `rsync`.
4. Reassign the Floating/Failover IP to the new VPS (verify PTR/rDNS still matches your mail hostname).
5. **Outbound IP note:** Some providers route outbound traffic via the VPS primary IP instead of the Floating IP. Configure outbound routing or Postfix `smtp_bind_address` so outbound mail uses the Floating IP matching PTR and SPF.

---

## 4. Procedure C — In-Place Same-VPS Migration via Cold Backup (iRedMail → ServerMail)

**Production-verified procedure.** Best when your existing IP has strong reputation and cannot be moved to another server.

- **Maintenance window:** ~20–30 minutes (sending MTAs automatically queue mail for 24–72 hours with zero loss).
- **DNS & user impact:** **Zero** (same IP, PTR, DNS records, Let's Encrypt certs, `{SSHA512}` passwords, and IMAP folders).

### Phase 1: Pre-Migration Inventory on Source VPS (iRedMail)
```bash
hostnamectl --static
du -sh /var/vmail /var/lib/dkim /etc/letsencrypt
mysql vmail -e "SELECT domain, active FROM domain;"
mysql vmail -e "SELECT COUNT(*) AS mailboxes FROM mailbox WHERE active = 1;"
mysql vmail -e "SELECT COUNT(*) AS aliases FROM forwardings WHERE active = 1;"
ls -la /var/lib/dkim/ /etc/letsencrypt/live/
```

### Phase 2: Initial Hot Copy (No Downtime)
From a staging VPS or backup host:
```bash
mkdir -p /root/iredmail-migration/{vmail,dkim,letsencrypt,sql,sogo}
rsync -aHAX --numeric-ids --info=progress2 \
  root@PROD_IP:/var/vmail/ \
  /root/iredmail-migration/vmail/
```

### Phase 3: Cold Backup (Clean Cutover)
1. Stop mail services and SOGo on the source VPS (keeping MariaDB running for the SQL dump):
   ```bash
   ssh root@PROD_IP "systemctl stop postfix dovecot amavis nginx sogo 2>/dev/null || true"
   ```
2. Dump `vmail`, export SOGo via `sogo-tool`, and run the final `rsync` with `--delete`:
   ```bash
   ssh root@PROD_IP "mysqldump --single-transaction --routines --triggers vmail > /tmp/vmail.sql"
   ssh root@PROD_IP 'if command -v sogo-tool >/dev/null 2>&1; then mkdir -p /tmp/sogo-backup && chown sogo:sogo /tmp/sogo-backup && sudo -u sogo sogo-tool backup /tmp/sogo-backup ALL; fi'

   scp root@PROD_IP:/tmp/vmail.sql /root/iredmail-migration/sql/vmail.sql
   rsync -aH root@PROD_IP:/tmp/sogo-backup/ /root/iredmail-migration/sogo/ 2>/dev/null || true
   rsync -aHAX --delete root@PROD_IP:/var/vmail/ /root/iredmail-migration/vmail/
   rsync -aH root@PROD_IP:/var/lib/dkim/ /root/iredmail-migration/dkim/
   rsync -aH root@PROD_IP:/etc/letsencrypt/ /root/iredmail-migration/letsencrypt/
   ```
   > **Important (SOGo):** Always use `sogo-tool backup` rather than importing iRedMail's raw `sogo` SQL dump, because `sogo_folder_info` embeds old database DSNs and credentials.
3. **Verify backup integrity** (and keep a second copy off-host) before reinstalling:
   ```bash
   ls -lh /root/iredmail-migration/sql/vmail.sql
   grep -c "INSERT INTO \`mailbox\`" /root/iredmail-migration/sql/vmail.sql
   ls -la /root/iredmail-migration/dkim/ /root/iredmail-migration/letsencrypt/live/
   du -sh /root/iredmail-migration/vmail/
   ```

### Phase 4: Reinstall Clean OS & Install ServerMail
1. Reinstall the VPS with a clean **Debian 13 (Trixie)** (or Ubuntu 24.04) keeping the same IP and PTR.
2. Set the mail FQDN matching PTR:
   ```bash
   hostnamectl set-hostname mail.yourdomain.com
   ```
3. Install ServerMail:
   ```bash
   curl -fsSL https://servermail.es/install.sh | sudo bash -s -- --server
   ```

### Phase 5: Restore Data with `servermail migrate iredmail`
1. Copy backups to the fresh VPS:
   ```bash
   rsync -aH /root/iredmail-migration/sql/ root@PROD_IP:/tmp/mig-sql/
   rsync -aH /root/iredmail-migration/dkim/ root@PROD_IP:/tmp/mig-dkim/
   rsync -aH /root/iredmail-migration/letsencrypt/ root@PROD_IP:/tmp/mig-le/
   rsync -aHAX --numeric-ids /root/iredmail-migration/vmail/ root@PROD_IP:/var/vmail/
   ```
2. Run dry-run then real import:
   ```bash
   servermail migrate iredmail --sql /tmp/mig-sql/vmail.sql --dkim-dir /tmp/mig-dkim --dry-run
   servermail migrate iredmail --sql /tmp/mig-sql/vmail.sql --dkim-dir /tmp/mig-dkim
   ```
   > ServerMail automatically prefixes iRedMail's `storagenode` (typically `vmail1/`) so Dovecot reads `/var/vmail/vmail1/<domain>/.../Maildir` directly without moving files.
3. Fix mailbox/DKIM ownership and rebuild shared mail folder ACL index:
   ```bash
   chown -R vmail:vmail /var/vmail
   chown -R _rspamd:_rspamd /var/lib/rspamd/dkim
   chmod 0640 /var/lib/rspamd/dkim/*.key 2>/dev/null || true
   # Rebuild /var/vmail/shared-mailboxes.db from migrated dovecot-acl files
   doveadm acl recalc -A
   ```
   > **Shared mail folders note**: iRedMail tracked shared mailboxes in its `share_folder` SQL table, while ServerMail uses `/var/vmail/shared-mailboxes.db` (maintained automatically by Dovecot for any newly shared folder). Running `doveadm acl recalc -A` once after syncing `/var/vmail` makes all previously shared folders immediately visible in SOGo and IMAP clients.
4. Restore Let's Encrypt certificates and activate multi-domain SNI:
   ```bash
   rsync -aH /tmp/mig-le/ /etc/letsencrypt/
   systemctl restart servermail-agent servermail-server
   systemctl reload postfix dovecot nginx rspamd
   ```
   Then open the web panel (`https://mail.yourdomain.com/servermail/` → **Domains**) and click **Issue SSL / Verify DNS** on each domain so ServerMail generates Postfix, Dovecot, and Nginx SNI maps from the restored certificates.
5. Enable your preferred **Webmail** (**SOGo**, **Roundcube**, or **SnappyMail**) under **Settings → Webmail**.
6. *(If migrating SOGo)* Restore preferences (`-p`) and contacts/calendars (`-f ALL`):
   ```bash
   rsync -aH /root/iredmail-migration/sogo/ root@PROD_IP:/tmp/sogo-backup/
   # On the production VPS:
   chown -R sogo:sogo /tmp/sogo-backup
   for f in /tmp/sogo-backup/*@*; do
     [ -f "$f" ] || continue
     user="$(basename "$f")"
     sudo -u sogo sogo-tool restore -p /tmp/sogo-backup "$user"
     sudo -u sogo sogo-tool restore -f ALL /tmp/sogo-backup "$user"
   done
   systemctl restart sogo
   ```
7. Clean up temporary directories:
   ```bash
   rm -rf /tmp/mig-sql /tmp/mig-dkim /tmp/mig-le /tmp/sogo-backup
   ```

### Phase 6: Live Verification
```bash
for svc in imap pop3 smtp submission lmtp sieve managesieve; do
  echo -n "$svc: "
  doveadm auth lookup -x service=$svc user@yourdomain.com | tr '\n' ' '
  echo
done

doveadm user user@yourdomain.com
doveadm mailbox status -u user@yourdomain.com "messages unseen" "*"
systemctl is-active postfix dovecot rspamd redis-server nginx mariadb fail2ban servermail-server servermail-agent
postqueue -p
certbot renew --dry-run
```

---

## 5. Procedure D — Changing Both VPS & IP Address

1. **24–48h before:** Check new IP on RBLs, verify port 25, configure PTR/rDNS, lower DNS TTL to `300`, and add both IPs to `SPF`.
2. **Pre-sync:** Install ServerMail on the new VPS, run `servermail migrate iredmail`, and run an initial `rsync` of `/var/vmail/`.
3. **Cutover:** Point `A mail.<domain>` to `NEW_IP`, issue SSL certificates via ServerMail's DNS verifier, and run the final `rsync`.
4. **24–48h after:** Sync any stragglers, remove `ip4:OLD_IP` from `SPF`, restore TTL to `3600`, and shut down the old VPS.

---

## 6. Procedure E — Migrating from Other Mail Servers (Non-iRedMail)

For cPanel, Plesk, Mailcow, manual Postfix/Dovecot, Google Workspace, or Microsoft 365:
1. Create domains and mailboxes in ServerMail.
2. Publish DNS records (`MX`, `A`, `SPF`, `DKIM`, `DMARC`) using the ServerMail DNS Wizard.
3. Sync mailboxes using **`imapsync`** in two passes (initial sync before MX cutover, final delta pass after).

---

## 7. Post-Migration Checklist

- [ ] All core services active: `postfix`, `dovecot`, `rspamd`, `redis-server`/`valkey`, `nginx`, `mariadb`, `fail2ban`.
- [ ] `dig -x <PUBLIC_IP> +short` returns the Postfix `myhostname` (valid FCrDNS).
- [ ] All domains green in ServerMail's live DNS verifier (`A`, `MX`, `SPF`, `DKIM`, `DMARC`).
- [ ] `certbot renew --dry-run` succeeds cleanly.
- [ ] Deliverability tested on **mail-tester.com** (target 9.5–10/10) plus real send/receive tests with Gmail and Outlook.
- [ ] Verified IMAP/SMTP client login and webmail access (plus SOGo contacts/calendars if applicable).
