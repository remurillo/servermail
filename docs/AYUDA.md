# Ayuda y Manual de Funciones — ServerMail

**Gestión de servidores de correo** — *Dominios, cuentas, buzones, alias y seguridad desde un único panel.*

Guía práctica y completa de todas las funciones disponibles en **ServerMail** (panel web `/servermail/`, app de escritorio y CLI `servermail`).

---

## 1. Instalación y Primer Acceso

### Instalación en Linux (Debian 12/13, Ubuntu 22.04/24.04/26.04, Fedora 44/45 — `x86_64` / `amd64`)

Instalador recomendado en 1 comando:
```bash
sudo hostnamectl set-hostname mail.tudominio.com
curl -fsSL https://servermail.es/install.sh | sudo bash -s -- --server
```
- Instala y configura automáticamente el stack completo: **Postfix** (25/465/587), **Dovecot** (auto-detecta 2.3 y 2.4+, IMAP/POP3/LMTP/Sieve + cuotas SQL), **Rspamd + Redis** (antispam y DKIM dinámico), **Nginx**, **MariaDB**, **Certbot** (con `deploy-hook` global), **Fail2Ban** (6 jails) y **nftables**.
- Si el VPS tiene un hostname de dominio raíz (ej. `tudominio.com`), el instalador normaliza automáticamente `mail.tudominio.com` para Postfix y PTR.
- Las credenciales iniciales se muestran al final y se guardan en **`/root/servermail-credentials.txt`** (`chmod 600`).

### Primer inicio de sesión
1. Entra a `http://IP_VPS/servermail/` (antes de emitir SSL) con usuario `admin` y la contraseña generada.
2. Al primer acceso aparecerá el banner amarillo de **Cambio obligatorio de contraseña** (mínimo 12 caracteres).
3. Tras emitir el certificado SSL de tu primer dominio, podrás acceder por HTTPS seguro en **`https://mail.tudominio.com/servermail/`**.

---

## 2. Resumen del Servidor y Diagnóstico RBL

Pestaña **«Resumen & RBL»** + panel lateral izquierdo persistente:
- **Panel izquierdo**:
  - Estado de salud general, contadores rápidos (**Dominios**, **Servicios activos**, **Cola Postfix**) y lista filtrable de dominios con etiqueta de estado SSL (`active` / `pending` / `error`).
- **Estado del Stack**: muestra en vivo los 7 servicios (`postfix`, `dovecot`, `rspamd`, `redis-server`, `nginx`, `mariadb`, `fail2ban`) consultados mediante `servermail-agent`.
- **Diagnóstico de Reputación IP (RBL)**:
  - Audita en paralelo tu IP pública (o cualquier IPv4 que introduzcas) frente a **Spamhaus (`zen.spamhaus.org`)**, **Barracuda**, **SpamCop**, **CBL** y **PSBL**.
  - Útil antes de migrar a un VPS nuevo o si detectas problemas de entrega.

---

## 3. Gestión de Dominios (Wizard 1-Click, DNS, SSL/SNI y DMARC)

### Añadir un nuevo dominio (`+ Nuevo` / `+ Añadir Dominio`)
1. Introduce el **dominio principal** (ej. `dominio.com`) y opcionalmente un **subdominio de correo** (por defecto `mail.<dominio>`).
2. **Clave DKIM**:
   - **Dominio nuevo**: no hace falta rellenar nada; se genera automáticamente una clave RSA de 2048 bits en `/var/lib/rspamd/dkim/<dominio>.dkim.key` (`chmod 0400`).
   - **Migración desde iRedMail / otro servidor**: abre **«Opciones avanzadas: importar clave DKIM existente»**, pega el contenido de `/var/lib/dkim/<dominio>.pem` (o sube el archivo `.pem`) e indica el selector (`dkim`). Así **no tienes que cambiar el registro TXT DKIM en tu DNS**.

### Pestaña «DNS & SSL»
Al crear o seleccionar un dominio verás:
- **Tarjeta de estado SSL y SNI**:
  - En `pending`: indica los 3 pasos (*1. Publicar DNS → 2. Comprobar DNS → 3. Emitir SSL*).
  - En `active`: muestra borde verde, días restantes del certificado Let's Encrypt, servicios SNI activos (`Postfix · Dovecot · Nginx`) y enlace directo HTTPS. El botón cambia automáticamente a **«Renovar / Reaplicar SSL»**.
- **Tabla de los 8 registros DNS** (cada fila con botón **Copiar** compatible con HTTP y HTTPS):
  1. **`A`** (`mail` → IP pública): obligatorio antes de emitir SSL. *(En Cloudflare debe ir en **DNS Only / nube gris**).*
  2. **`MX`** (`@` → `mail.<dominio>`, prioridad `10`): enrutador de correo entrante.
  3. **`SPF`** (`TXT @`): autoriza la IP y hostname de tu servidor. En servidores multi-dominio ServerMail sugiere `v=spf1 a:mail.<dominio> ip4:<IP> -all` para mantener cada dominio aislado (sin exponer el dominio principal en DNS de terceros), pero también es 100 % válido usar el hostname principal del servidor (`v=spf1 a:<hostname-principal> ip4:<IP> -all` o sin `ip4`); el verificador acepta ambos como `OK`.
  4. **`DKIM`** (`TXT dkim._domainkey`): firma digital gestionada por Rspamd.
  5. **`DMARC`** (`TXT _dmarc`): política progresiva explicada en la **Guía DMARC**:
     - `p=none` (48h — aparece como `WARN` normal al inicio mientras propagan SPF/rDNS).
     - `p=quarantine` (24–48h — envía correos no autorizados a spam).
     - `p=reject` (estricto — rechaza cualquier suplantación).
     - Etiquetas opcionales `rua` (informes diarios agregados) y `ruf` (informes forenses).
  6. **`AUTODISCOVER`** (`CNAME autodiscover` → `mail.<dominio>`): Outlook / iOS.
  7. **`AUTOCONFIG`** (`CNAME autoconfig` → `mail.<dominio>`): Thunderbird.
  8. **`PTR / rDNS`**: se configura una sola vez en tu proveedor VPS (p. ej. *Hetzner → Networking / Primary IPs → Edit Reverse DNS*) usando el subdominio principal (`mail.<dominio>`), coincidiendo con el registro `A` y `myhostname` de Postfix.
- **Comprobar DNS ahora**: consulta en vivo todos los registros y marca verde (`OK`), ámbar (`WARN`) o rojo (`FAIL`).
- **Auditoría DNS Global (todos los dominios)**: accesible desde el botón **`DNS`** en la barra lateral de Dominios o **`Comprobar DNS (todos)`** en *Resumen & RBL*. Comprueba todos los dominios secuencialmente con barra de progreso en vivo, filtros por estado (`OK` / `WARN` / `FAIL`), píldoras por registro con *hover* para inspeccionar el valor detectado vs esperado, desplegable con botón **Copiar** y re-comprobación de avisos/fallos en 1 clic.
- **Emitir / Ampliar SSL y activar SNI**: ejecuta Certbot automáticamente con barra de progreso en vivo (3 pasos), detecta si `autoconfig.<dominio>` y `autodiscover.<dominio>` apuntan al servidor y los incluye automáticamente en el certificado (`--expand --cert-name`), configura SNI en Postfix (`vmail_ssl.map` + `postmap -F`), Dovecot (`/etc/dovecot/servermail.d/<mail>.conf`) y Nginx HTTPS, y promueve automáticamente el primer certificado SSL válido como certificado global por defecto en Dovecot y Postfix (evitando que clientes sin SNI como Samsung Mail reciban `snakeoil`). Si un dominio antiguo aún no incluye `autoconfig`/`autodiscover`, el panel muestra el aviso y el botón **«Ampliar SSL (autoconfig/autodiscover)»**. La renovación automática queda garantizada por el hook global `/etc/letsencrypt/renewal-hooks/deploy/servermail-cert-deploy.sh`.
- **Perfil iOS/macOS, Autoconfig y Autodiscover (`MobileSync`)**: descarga un archivo `.mobileconfig` listo para configurar Apple Mail en 1 toque. Además el servidor sirve automáticamente `/mail/config-v1.1.xml` y `/.well-known/autoconfig/mail/config-v1.1.xml` (Thunderbird/Android), así como `/autodiscover/autodiscover.xml` (tanto IMAP/SMTP para Outlook clásico como esquema `MobileSync` para Exchange ActiveSync en Samsung Mail, Android, iOS y Outlook).

---

## 4. Buzones, Cuotas y Alias

### Pestaña «Buzones» (dentro de cada dominio)
- **Crear buzón**: indica usuario (sin `@dominio`), nombre visible, contraseña (mín. 8 caracteres, guardada en formato `{SSHA512}` compatible con Dovecot) y cuota en MB.
- **Cuota y último acceso en tiempo real**: barra visual de MB usados frente a cuota máxima y **Last Login Tracking** (última fecha de acceso, protocolo IMAP/POP3/Sieve/Portal e IP).
- **Acciones rápidas**: botón **Perfil Pro** (incluye política de contraseñas: forzar cambio en el portal y fecha de caducidad opcional), **Sync cuota**, **Clave** (cambiar contraseña al instante), **Reset 2FA** (desactiva el doble factor TOTP tanto en ServerMail como en SOGo vía `sogo-tool` + fallback MariaDB, reinicia `memcached` y avisa si hay bloqueos en Fail2Ban `servermail-sogo`) y **Borrar**.
- **Copia automática en Enviados (SMTP/PHP)**: disponible por buzón dentro de **Perfil Pro** (*«Guardar copia automática en Enviados (SMTP/PHP)»*). Permite que los correos enviados desde esa dirección mediante PHP (`mail()`, PHPMailer, Laravel, WordPress), ERP, CRM o scripts SMTP se guarden automáticamente en la carpeta predeterminada **Enviados (`Sent`)** ya marcados como leídos (`\Seen`), sin disparar respuestas de vacaciones ni reenvíos y coexistiendo con reglas BCC.
  - *Aviso de duplicados*: si ese mismo buzón también se utiliza desde un cliente IMAP (Thunderbird, Outlook, Apple Mail, Roundcube, etc.), los correos enviados desde el cliente aparecerán duplicados en Enviados salvo que desactives la opción «Guardar copia en Enviados» en el propio cliente.
- **Aprendizaje automático Spam/Ham (`imapsieve`)**: Dovecot 2.3 y 2.4+ entrenan automáticamente Rspamd (`rspamc learn_spam` / `learn_ham`) al mover correos hacia o desde la carpeta `Junk`, con `mail_max_userip_connections = 50`.
- **Datos para clientes de correo (Thunderbird, Outlook, Samsung Mail, iOS)**:
  - **Exchange / ActiveSync (con SOGo activo)**: servidor `mail.<dominio>` · Puerto **`443`** · **`SSL/TLS`** · Usuario = email completo (`https://mail.<dominio>/Microsoft-Server-ActiveSync`).
  - **IMAP**: `mail.<dominio>` · Puerto **`993`** · **`SSL/TLS`** · Usuario = email completo.
  - **SMTP**: `mail.<dominio>` · Puerto **`587`** · **`STARTTLS`** (o **`465`** con **`SSL/TLS`**) · Usuario = email completo.

### Pestaña «Alias & Catch-all»
- **Alias normal**: introduce la parte local (ej. `ventas`) y uno o varios destinos separados por coma (`info@dominio.com, otro@gmail.com`).
- **Catch-all**: deja el campo de alias **vacío** o escribe **`*`** para crear `@dominio.com` y recoger cualquier dirección inexistente del dominio.

---

## 5. Cola de Correo y Logs en Vivo

Pestaña **«Cola & Logs»**:
- **Cola de Postfix (`postqueue`)**: muestra los correos encolados (ID, cola, remitente, destinatarios, tamaño y motivo del retraso).
- **Forzar reenvío (`postqueue -f`)**: reintenta inmediatamente la entrega de los correos diferidos.
- **Visor de Logs (`journalctl`)**: consulta las últimas 100 líneas filtrables por servicio (`postfix`, `dovecot`, `rspamd`, `nginx`, `fail2ban` o `todos`).

---

## 6. Fail2Ban en Tiempo Real

Pestaña **«Fail2Ban»** (instalado y activado por defecto):
- **6 Jails protegidas**: `servermail` (login del panel web, 5 fallos/10m → baneo 1h), `postfix`, `postfix-sasl`, `dovecot` (IMAP/POP3/LMTP y webmail), `nginx-http-auth` y `sshd`.
- **Monitor Live 5s / Pausa**: refresco automático cada 5 segundos con contador de amenazas en la pestaña superior.
- **Atacantes detectados sin bloquear (24h / ataques lentos)**:
  - Detecta IPs que realizan intentos fallidos repetidos por debajo del umbral rápido (*low-and-slow*).
  - Acciones por IP: **Detalle** (abre modal con todos los logs de Postfix, Dovecot, Panel Web, Fail2Ban y Nginx para esa IP), **Bloquear** (IP individual), **Bloquear /24** (subred completa IPv4) y botón global **Bloquear todas**.
- **Jails activas e IPs baneadas**: listado por jail con botón **Ver** y **Desbanear**, más formulario de **Bloqueo manual (IP o CIDR)**.

---

## 7. Escudo Personalizable (Acceso al Panel + Puertos `nftables`)

Pestaña **«Escudo»**:
1. **Restricción de acceso al Panel Admin (`/servermail` y `/api/v1/`)**:
   - Activa el bloqueo por lista blanca de IPs/CIDR.
   - Muestra **tu IP pública actual** y botón **`+ Añadir mi IP actual`**.
   - **Protección anti-autobloqueo**: impide guardar si activas la restricción sin incluir tu IP actual.
2. **Escudo de Puertos (`nftables`, tabla dedicada `inet servermail_shield`)**:
   - No interfiere con Fail2Ban y se reaplica automáticamente al reiniciar el servidor.
   - Por cada puerto (`22`, `25`, `80`, `443`, `465`, `587`, `993`, `995`, `143`, `110`, `4190` o puertos personalizados con **`+ Añadir puerto`**) puedes elegir:
     - **Abierto (todos)**
     - **Solo IPs permitidas** (ideal para restringir SSH `22` o Sieve `4190` a tus IPs/VPN)
     - **Bloqueado (nadie)** (ideal para cerrar POP3 `110` o IMAP `143` sin cifrar)
   - **Lista negra permanente**: IPs/CIDR bloqueadas en todos los puertos de forma persistente.
3. **Recuperación de emergencia por consola SSH** (o desde la consola web de Hetzner):
   ```bash
   servermail shield status                 # Ver estado actual del escudo
   servermail shield unlock-panel           # Desbloquear acceso IP al panel web
   servermail shield allow-ip TU_NUEVA_IP   # Añadir tu nueva IP al panel y SSH
   servermail shield off                    # Desactivar TODO el escudo (panel + nftables)
   nft delete table inet servermail_shield  # Comando directo nftables sin CLI
   ```

---

## 8. Ajustes del Servidor y Módulos Opcionales

Pestaña **«Ajustes»** (organizada en barra lateral por categorías: *General, Interfaz, Seguridad, Webmail, Alertas, Backups, Módulos, Integraciones, API Keys y Licencia*):
- **Recarga segura (`reload-or-restart`)** individual para `postfix`, `dovecot`, `rspamd`, `nginx` y `fail2ban` sin cortar conexiones activas.
- **Parámetros globales**: editar `Hostname principal (PTR/myhostname)`, `IP pública IPv4 (SPF/RBL)` y cuota por defecto de nuevos buzones.
- **Interfaz**: alternar entre **NOC Clásico** y **Estilo Portal**, **Modo Oscuro / Claro** e idioma (`idiomas/*.conf`).
- **Seguridad**: contraseña de administrador, doble factor **2FA (TOTP)**, **Relays SMTP autenticados por dominio** (`sender_dependent_relayhost_maps` + `smtp_sasl_password_maps` para Amazon SES, Brevo, Mailgun…), **Dovecot Master User** opcional (para migraciones con `imapsync`) y accesos rápidos a Fail2Ban y Escudo.
- **Webmail (Roundcube, SOGo + Exchange ActiveSync, SnappyMail)**: al activar SOGo se instala y configura de serie `sogo-activesync`, proxy Nginx `/Microsoft-Server-ActiveSync` (`3600 s`), `PREFORK=15` (`/etc/default/sogo`), `OCSCacheFolderURL`, cron `expire-sessions` + `sogo-ealarms-notify` (por loopback SMTP con firma DKIM), cuentas auxiliares (`SOGoMailAuxiliaryUserAccountsEnabled = YES`), ruta `/principals` y opción de **aislar el directorio global de SOGo entre dominios**.
- **Tráfico & Antispam (Política Global)**: además de Greylisting y Throttling, incluye **bloqueo configurable de adjuntos peligrosos** en Rspamd (`SERVERMAIL_BLOCKED_EXTENSIONS`) y **auto-limpieza periódica de `Trash` y `Junk`** (`doveadm expunge`).
- **Módulos opcionales (Fail2Ban, Logwatch, Netdata, Unbound y ClamAV)**:
  - **Fail2Ban**: activar/desactivar o desinstalar, configurar `maxretry`, `findtime`, `bantime`, `ignoreip` y jails individuales.
  - **Logwatch**: informes diarios/semanales por correo (HTML o texto), vista previa en el panel y envío de prueba.
  - **Netdata (telemetría en tiempo real)**:
    - **Login y seguridad**: escucha estrictamente en `127.0.0.1:19999` (puerto cerrado al exterior). Al abrirlo desde *Ajustes → Módulos → Abrir Netdata ↗*, ServerMail valida tu sesión de administrador (+ 2FA) y emite una cookie `HttpOnly` firmada de 8 h para `/servermail/netdata/`. Sin sesión válida devuelve `401 Unauthorized` y al pulsar *Salir* en ServerMail se cierra automáticamente. Opcionalmente admite lista blanca de IPs/CIDR.
    - **Desactivar Netdata Cloud (100 % local)**: bloquea la conexión con `app.netdata.cloud` para que todas las métricas se queden 100 % dentro de tu servidor.
    - **Desactivar telemetría anónima y ML**: evita enviar estadísticas anónimas a Netdata y desactiva el motor de *Machine Learning* (detección de anomalías) para reducir el consumo de CPU y RAM.
  - **Unbound (resolver DNS recursivo local)**: blindado en `127.0.0.1:53` para evitar bloqueos RBL/Spamhaus de DNS compartidos e integrado con Rspamd y el comprobador RBL.
  - **ClamAV (antivirus de adjuntos integrado con Rspamd)**: escanea adjuntos en tiempo real (`reject` o `add_header`) con tamaño máximo configurable; recomendado solo en VPS con ≥ 2–4 GB de RAM.

---

## 9. Referencia del CLI `servermail`

Binario instalado en `/usr/local/bin/servermail`:

| Comando | Descripción |
| :--- | :--- |
| `servermail migrate iredmail --sql vmail.sql [--dkim-dir /var/lib/dkim] [--dry-run]` | Importa dominios, buzones (conservando hashes de contraseña Dovecot), alias y claves DKIM desde iRedMail sin cambiar el DNS DKIM. |
| `servermail migrate vps --from root@IP_VIEJA [--final-sync] [--mail-only]` | Traslada un servidor ServerMail completo a otro VPS por SSH/`rsync` en 2 pasadas. |
| `servermail backup export --out backup.tar.gz [--no-maildir]` | Exporta BD MariaDB, claves DKIM, configuración, `/etc/letsencrypt` y (opcionalmente) `/var/vmail` con permisos `0600`. |
| `servermail backup restore --in backup.tar.gz` | Restaura un backup completo en un servidor ServerMail. |
| `servermail shield status \| unlock-panel \| allow-ip <IP> \| off` | Consulta o desbloquea de emergencia el escudo IP del panel y el firewall de puertos `nftables`. |
| `servermail auth reset-2fa <cuenta>` | Desactiva de emergencia el 2FA (TOTP) de un administrador o buzón (ServerMail + SOGo en MariaDB y reinicio de `memcached`). |
| `servermail version` | Muestra la versión instalada del CLI. |

Consulta los procedimientos paso a paso (Hetzner Primary IP, Floating IP, cambio de proveedor/IP) en [docs/MIGRACION.md](./MIGRACION.md).

---

## 10. App de Escritorio Multi-Servidor (Tauri v2)

Ubicada en [desktop/](../desktop/README.md):
- Permite administrar **múltiples VPS de ServerMail** desde una sola ventana de escritorio.
- Guarda perfiles y sesiones en `~/.config/servermail-desktop/servers.json` (`chmod 600`).
- Usa un puente HTTP/HTTPS nativo en Rust (`reqwest`) sin problemas de CORS, funcionando tanto por `https://mail.tudominio.com` como por `http://IP_VPS`.
- Comparte el 100% de las pantallas del panel web sincronizándose con `make sync-desktop`.

---

## 11. Actualizaciones del sistema y resolución de problemas

### Cómo funcionan las actualizaciones desde el panel (v2.2.9+)
Desde **Resumen → Salud del Servidor** (en el panel web o en ServerMail Desktop), el botón **Aplicar actualizaciones** ejecuta `apt-get upgrade` (Debian/Ubuntu) o `dnf upgrade` (Fedora/AlmaLinux) dentro de una unidad transitoria independiente de systemd (`systemd-run --unit=servermail-system-update`).

- Si la actualización incluye una nueva versión de `servermail-server`, los servicios (`servermail-agent`, `servermail-server` y `nginx`) se reinician de forma segura sin interrumpir al gestor de paquetes.
- El panel muestra la salida en vivo, tolera el breve corte durante el reinicio (*«Reiniciando servicios de ServerMail… reconectando automáticamente…»*) y al finalizar valida automáticamente la sintaxis de Postfix, Dovecot, Rspamd y Nginx.
- Si tu servidor aún corre **v2.2.8 o anterior**, realiza ese primer salto a `v2.2.9` por SSH (`apt update && apt upgrade -y` o `dnf upgrade -y`). A partir de `v2.2.9` todas las auto-actualizaciones desde el panel son seguras.

### Solución si `dpkg` quedó interrumpido al actualizar desde `<= v2.2.8`
Si al actualizar `servermail-server` desde el panel/Desktop en una versión `<= v2.2.8` apareció un error de conexión y `apt` indica `E: dpkg was interrupted, you must manually run 'dpkg --configure -a'`:

```bash
# Debian / Ubuntu
DEBIAN_FRONTEND=noninteractive dpkg --configure -a
apt-get check
apt update && apt upgrade -y

# AlmaLinux / Fedora
dnf upgrade -y && rpm -q servermail-server
```
