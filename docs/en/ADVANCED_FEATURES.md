# Advanced Features — ServerMail

ServerMail natively provides enterprise-grade mail administration capabilities built directly on **Postfix + Dovecot + Rspamd/Redis + MariaDB** (with no extra intermediate daemons such as `iredapd`).

---

## 1. Delegated Administration & Self-Service (RBAC)

### Domain-Level Admins
- 3-level permission model:
  - **`global_admin`**: Full control over the server, services, SSL, migration, modules, and all domains.
  - **`domain_admin`**: Restricted strictly to assigned domains (clients/organizations), with optional per-domain limits (max mailboxes, max aliases, total assignable quota).
  - **`mailbox_user`**: Access to the self-service portal for their own mailbox.

### User Self-Service Portal
End users sign in with their email address and password to a focused view of the same panel:
- **Password change** (enforcing minimum complexity policy) and app passwords.
- **Email forwarding** with optional local copy retention, plus **Out-of-Office / Vacation auto-reply** (Dovecot Sieve rules).
- **Personal Whitelists & Blacklists** (by address or domain, synced in real time with Rspamd/Redis).
- **Personal Antispam Policy:** Enable/disable filtering and tune spam actions (tag subject, move to *Junk*, quarantine, or reject).

---

## 2. Advanced Domain Profiles

| Feature | Technical Implementation |
| :--- | :--- |
| **Mailing Lists & Unlimited Aliases** | `aliases` and `mailing_lists` tables in MariaDB queried by Postfix (`virtual_alias_maps`), with configurable access policies (public, domain-only, members-only, moderated). |
| **Domain Forwarding** | Rules in `virtual_alias_maps` for domain-level forwarding. |
| **Domain BCC (Inbound & Outbound)** | `sender_bcc_maps` and `recipient_bcc_maps` in Postfix backed by MariaDB. |
| **Custom Relay / Transport** | Per-domain `transport_maps` in Postfix (e.g., routing a domain to another SMTP server or external relay). |
| **Alias Domain** | `alias_domains` table (`alias-domain.com` → `primary-domain.com`) in Postfix without duplicating mailboxes. |
| **Catch-All** | `@domain.com` entry in `virtual_alias_maps` routing to a designated mailbox (with a spam-risk warning). |

---

## 3. Advanced Mailbox Profiles

| Feature | Technical Implementation |
| :--- | :--- |
| **Per-User Forwarding** | Forward to one or more external/internal recipients with a `keep_local_copy` flag. |
| **Auto-Save Sent Mail (SMTP/PHP)** | Per-mailbox `auto_save_sent` flag: Postfix (`sender_bcc_maps` + `recipient_delimiter = +`) internally BCCs to `+servermail-sent` (blocked from external SMTP) and a global Dovecot Sieve (`sieve_before`) rule files it into `Sent` marked as read (`\Seen`) without triggering vacation replies or forwarding. |
| **Per-User BCC (Inbound & Outbound)** | Per-user `sender_bcc_maps` and `recipient_bcc_maps` in Postfix. |
| **Per-User Relay / Transport** | Per-user `transport_maps` in Postfix. |
| **Alias Addresses** | Multiple additional addresses pointing to the same mailbox (and authorized as sender via `smtpd_sender_login_maps`). |
| **Real-Time Quota Reporting** | Dovecot SQL `dict` (`used_quota`: bytes and message count) + background sync and on-demand `doveadm quota get`, rendered with usage bars and 80% / 95% warnings. |

---

## 4. Traffic Control, Antispam & Security

### Greylisting (Global, Per-Domain, Per-User)
- Managed natively by **Rspamd's `greylist` module** (Redis-backed), configurable globally, per domain, or per user, with automatic allowlisting of known good mail servers.

### Throttling / Rate Limiting (Global, Per-Domain, Per-User)
- Controls outbound and inbound volume (messages per minute/hour/day, max recipients, max message size).
- Implemented via **Rspamd's `ratelimit` module** plus Postfix limits (`message_size_limit`, `smtpd_recipient_limit`) to mitigate compromised accounts early.

### Service Restrictions (Per-Domain & Per-User)
Independent boolean flags (inherited from domain to user, with per-user override):
- `enable_smtp` / `enable_smtp_secured` (submission/SMTPS)
- `enable_imap` / `enable_imap_secured`
- `enable_pop3` / `enable_pop3_secured`
- `enable_sieve` / `enable_managesieve`
- `enable_webmail` (Roundcube / SOGo / SnappyMail)
- `enable_activesync` (SOGo)
- `internal_only` (restrict sending/receiving to local domains only)

Enforced directly inside **Dovecot** SQL queries (`password_query` / `user_query` filtering by `%s` service) and **Postfix** (`smtpd_sender_restrictions` / `check_sender_access`).

---

## 5. Monitoring, Auditing & Quarantine

### Sent & Received Mail Log
- Filterable panel view (by domain, user, date, status, and direction):
  - Sender, recipient, size, timestamp, Rspamd score, and action (`delivered`, `deferred`, `bounced`, `rejected`, `quarantined`).
- Fed efficiently from Rspamd/Postfix events in `servermail-agent` with automatic retention cleanup.

### Mail Quarantine Management
- Retains messages flagged as high-score spam, phishing, or dangerous attachments.
- Quarantine console (global for admins, personal for mailbox users / domain admins):
  - Lists sender, subject, score, and Rspamd reason.
  - Safe preview (sanitized text/HTML without loading remote scripts or images).
  - Actions: **Release** to recipient mailbox, **Delete**, or **Whitelist Sender**.

---

## 6. Architectural Highlights

1. **Unified MariaDB schema:** Native columns for `role`, `domain_admins`, service flags (`enable_imap`, `enable_smtp`, `enable_pop3`, etc.), `used_quota`, `alias_domains`, `bcc`, and `transport`.
2. **Rspamd + Redis as the unified engine:** Handles DKIM signing, Greylisting, Throttling, Whitelists/Blacklists, per-user antispam policies, and quarantine without stacking extra daemons.
3. **RBAC middleware in the Go API:** Every REST endpoint enforces `global_admin`, `domain_admin`, or `mailbox_user` authorization cleanly.
