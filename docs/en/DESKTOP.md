# ServerMail Desktop (Tauri v2)

**Mail Server Management** — *Domains, accounts, mailboxes, aliases, and security from a single panel.*

Optional multi-server desktop client to manage multiple **ServerMail** VPS instances from a single window with a full-screen NOC interface.

## Features
- **Multi-server management:** Stores VPS profiles in `~/.config/servermail-desktop/servers.json` (`chmod 600`) and switches servers in 1 click.
- **Native Rust HTTP/HTTPS bridge (`reqwest`):** No CORS issues; works both with `https://mail.yourdomain.com` and `http://VPS_IP` before SSL is issued.
- **Full web panel parity:** 1-click Domains, DNS Wizard + live verifier, SSL/SNI, Mailboxes, Aliases/Catch-all, Postfix Queue, `journalctl` Logs, RBL Diagnostics, and **real-time Fail2Ban (5s live refresh)**.

## Linux Requirements (Debian / Ubuntu)
```bash
sudo apt update
sudo apt install -y libwebkit2gtk-4.1-dev librsvg2-dev libayatana-appindicator3-dev libssl-dev pkg-config
```

## Run in Development or Build `.deb` / `AppImage`
```bash
cd desktop
npm install

# Run in development mode
npm run dev

# Build binary + .deb and AppImage bundles in src-tauri/target/release/bundle/
npm run build
```

## Building Windows and macOS Installers

The workflow [`build-desktop-cross-platform.yml`](../../.github/workflows/build-desktop-cross-platform.yml) builds `.msi` installers for Windows x64 and `.dmg` bundles for macOS Apple Silicon and Intel. On GitHub, open **Actions → Build ServerMail Desktop for Windows and macOS → Run workflow**. Packages are available as downloadable artifacts for 14 days.

The workflow produces unsigned artifacts. For public distribution, Windows may display SmartScreen warnings and macOS requires code signing and notarization to avoid Gatekeeper warnings. Signing credentials and certificates are not configured by default.
