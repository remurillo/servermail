# UI/UX Design Guide — ServerMail

Full-screen **NOC aesthetic** designed specifically for mail server administration.

---

## 1. Design Principles

- **100% viewport utilization:** No narrow centered containers; fluid layout with compact outer padding (`12px`) scaling cleanly on large and ultrawide monitors.
- **Persistent left sidebar (`~286px`):** Always visible for quick domain switching, global health status, and live activity.
- **Refined NOC aesthetic (Dark Mode by default + Optional Light Mode):**
  - Deep dark canvas with subtle ambient radial glows.
  - Translucent glass-style cards with low-opacity thin borders and rounded corners (`14px` panels, `10px` pills).
  - Crisp, compact typography, uppercase tracked section labels (`1.0px`–`1.5px`), and monospace fonts for DNS records, IPs, and logs.

---

## 2. Color Palette

### Dark Mode (Default)
| Token | Value | Usage |
| :--- | :--- | :--- |
| `--bg-canvas` | `#080A0F` | Main application canvas |
| `--bg-panel` | `rgba(17, 21, 30, 0.84)` (`#11151E`) | Glass cards and sidebar |
| `--bg-panel-elevated` | `#161B26` | Active elements, modals, selected rows |
| `--border-subtle` | `rgba(255, 255, 255, 0.09)` | Card borders and dividers |
| `--text-primary` | `#E2E8F0` | Primary text |
| `--text-muted` | `#94A3B8` | Secondary labels and metadata |
| `--accent-blue` | `#3B82F6` | Primary action, focus, active pill |
| `--accent-cyan` | `#38BDF8` | Informational metrics, modules, links |
| `--status-green` | `#10B981` | DNS OK, valid SSL, services online, health ≥ 85 |
| `--status-amber` | `#F59E0B` | Warnings, SSL expiring soon, DMARC `p=none`, health 55–84 |
| `--status-red` | `#EF4444` | Errors, listed on RBL, DNS failed, service down, health < 55 |

### Ambient Glows (Dark Canvas)
Three subtle radial gradients behind the content:
- Bottom-left (`25%, 78%`): `rgba(91, 50, 86, 0.16)`
- Bottom-right (`72%, 72%`): `rgba(146, 92, 42, 0.15)`
- Top-center (`54%, 26%`): `rgba(29, 78, 216, 0.10)`

### Light Mode (Optional)
- Canvas: `#F8FAFC` · Text: `#0F172A` · Primary accent: `#2563EB`.

---

## 3. Screen Structure (100% Viewport Layout)

```text
+--------------------+------------------------------------------------------------------+
|    LEFT SIDEBAR    |  FLOATING TOP BAR (Pills: Overview | Domains | Queue | ...)      |
|     (~286 px)      |  [+ New Domain] [Alerts] [Settings] [Theme] [Help]               |
|                    +------------------------------------------------------------------+
| [Logo] SERVERMAIL  |                                                                  |
|  Mail NOC & Admin  |                    MAIN WORKSPACE (100% WIDTH)                   |
|                    |                                                                  |
| +----------------+ |  - No domain selected:                                           |
| |  MAIL HEALTH   | |      Global dashboard (Postfix, Dovecot, Rspamd, Nginx, MariaDB, |
| |  (0-100 Ring)  | |      rDNS/PTR status, RBL checks, traffic, and SSL summary).     |
| +----------------+ |                                                                  |
|                    |  - Domain selected (e.g. example.com):                           |
| +----------------+ |      Domain header + full-width tabs:                            |
| | KPIs+Sparkline | |      [Overview] [Mailboxes] [Aliases] [DNS & Verifier]           |
| | Dom | Mbx | Q  | |      [SSL / SNI] [DKIM / DMARC] [Autoconfig]                     |
| +----------------+ |                                                                  |
|                    |                                                                  |
| +----------------+ |                                                                  |
| | DOMAINS (N)  + | |                                                                  |
| | [Filter...]    | |                                                                  |
| | * domain1.com  | |                                                                  |
| | * domain2.com  | |                                                                  |
| | * domain3.com  | |                                                                  |
| +----------------+ |                                                                  |
|                    +------------------------------------------------------------------+
| +----------------+ |  BOTTOM TIMELINE (Live SMTP/IMAP traffic + [Live / Pause])       |
| | LIVE ACTIVITY  | |                                                                  |
| | › Certbot OK   | |                                                                  |
| | › DKIM active  | |                                                                  |
| +----------------+ |                                                                  |
+--------------------+------------------------------------------------------------------+
```

---

## 4. Key Components

### Left Sidebar (Persistent Navigation)
1. **Brand header:** Icon + `SERVERMAIL` + subtitle.
2. **Mail Health Badge:** Reflects active services, valid SSL certificates (>15 days), verified DNS records, RBL status, and Postfix queue size.
3. **Mini KPI Card:** Quick counters for `Domains`, `Services`, and `Queue`.
4. **Domain List (`DOMAINS (N)`):**
   - Instant filter + `+ New` button to launch the **New Domain Wizard**.
   - Each item shows domain name, `mail.*` host, mailbox count, and status indicator (`green` all OK / `amber` pending DNS or DMARC `p=none` / `red` SSL or DNS error).
   - Domain Trash drawer for soft-deleted domains with 1-click restore.

### Main Workspace — Domain Management (Full Width)
- **Mailboxes:** Full-width table with search, visual quota usage bar, active/suspended toggle, fast password reset, and client setup helpers.
- **Aliases & Forwarding:** Visual management of aliases, catch-all entries, and mailing lists.
- **DNS & Live Verifier:** Clean table for every record (`A`, `MX`, `SPF`, `DKIM`, `DMARC`, `Autodiscover`, `Autoconfig`, `PTR`), 1-click copy, and **"Verify DNS Now"** with green/amber/red indicators and detected vs. expected diagnostics.
- **SSL / SNI:** Let's Encrypt certificate status, expiration date, manual issue/renewal, custom SSL upload, and synchronized status across Postfix (`vmail_ssl.map`), Dovecot (`servermail.d/`), and Nginx.
- **DKIM / DMARC:** Key status in Rspamd, existing key import (iRedMail migration), safe rotation, and progressive DMARC wizard (`p=none` → `p=quarantine` → `p=reject`).

---

## 5. Web & Desktop Consistency

- The **Web Admin** (`https://<domain>/servermail/`) implements these exact CSS tokens and layout.
- The **Desktop App** (Tauri v2 reusing the same web frontend) preserves the exact same visual identity while adding a server switcher to manage **multiple ServerMail servers** from a single window.
