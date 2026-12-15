# ServerMail Desktop (Tauri v2)

**Gestión de servidores de correo** — *Dominios, cuentas, buzones, alias y seguridad desde un único panel.*

Cliente de escritorio multi-servidor para gestionar varios VPS de **ServerMail** desde una sola ventana con estética NOC a pantalla completa.

## Características
- **Gestión multi-servidor**: guarda perfiles de tus VPS en `~/.config/servermail-desktop/servers.json` (`chmod 600`) y cambia de servidor en 1 clic.
- **Puente HTTP/HTTPS nativo en Rust (`reqwest`)**: sin problemas de CORS, compatible tanto con `https://mail.tudominio.com` como con `http://IP_VPS` antes de emitir SSL.
- **Mismas funcionalidades completas que la web**: Dominios 1-click, Wizard DNS + verificador en vivo, SSL/SNI, Buzones, Alias/Catch-all, Cola Postfix, Logs `journalctl`, Diagnóstico RBL y **Fail2Ban en tiempo real (Live 5s)**.

## Requisitos en Linux (Debian / Ubuntu)
```bash
sudo apt update
sudo apt install -y libwebkit2gtk-4.1-dev librsvg2-dev libayatana-appindicator3-dev libssl-dev pkg-config
```

## Ejecutar en desarrollo o compilar `.deb` / `AppImage`
```bash
cd desktop
npm install

# Ejecutar en desarrollo
npm run dev

# Compilar binario + paquete .deb y AppImage en src-tauri/target/release/bundle/
npm run build
```

## Generar instaladores para Windows y macOS

El workflow [`build-desktop-cross-platform.yml`](../.github/workflows/build-desktop-cross-platform.yml) prepara instaladores `.msi` para Windows x64 y `.dmg` para macOS Apple Silicon e Intel. Para ejecutarlo, el repositorio debe estar en GitHub: abre **Actions → Build ServerMail Desktop for Windows and macOS → Run workflow**. Los paquetes aparecen como artefactos descargables durante 14 días.

El workflow produce artefactos sin firma. Para distribuirlos públicamente, Windows puede mostrar advertencias de SmartScreen; macOS exige firma y notarización para evitar avisos de Gatekeeper al abrir una descarga. Las credenciales y certificados de firma no están configurados.
