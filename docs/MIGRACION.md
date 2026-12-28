# Guía de Migración — ServerMail

Documentación paso a paso y fácil de seguir para:
1. **Mover tu servidor ServerMail a otro VPS** (cambio de servidor o proveedor sin perder correos).
2. **Migrar desde iRedMail** (u otros servidores de correo) hacia ServerMail.

---

## Parte 1 — Migrar tu ServerMail a otro VPS (Guía fácil paso a paso)

ServerMail incluye herramientas integradas (desde el **panel web → Migración / Backups** y desde consola con `servermail`) para mover todo tu servidor a un VPS nuevo en minutos, **sin reconfigurar nada a mano**.

### Qué se lleva automáticamente
- Base de datos completa (dominios, usuarios, contraseñas, alias, cuotas, listas, configuraciones y administradores).
- Claves DKIM de Rspamd (`/var/lib/rspamd/dkim/`) — **no tienes que cambiar los registros DKIM en tu DNS**.
- Todos los correos y filtros Sieve (`/var/vmail/`).
- Certificados SSL (`/etc/letsencrypt/`, reutilizables si conservas la IP; si cambias de IP se re-emiten con un clic).
- Configuración de ServerMail (plantillas, políticas Rspamd, greylisting, throttling, etc.).

### Dos formas de pasar los datos al VPS nuevo

#### Forma rápida (directo VPS viejo → VPS nuevo por SSH)
1. Instala ServerMail limpio en el **VPS nuevo**:
   ```bash
   curl -fsSL https://servermail.es/install.sh | sudo bash -s -- --server
   ```
2. En el **VPS nuevo**, lanza el asistente de traslado (hace copia en caliente sin cortar el correo):
   ```bash
   servermail migrate vps --from root@IP_VPS_VIEJO
   ```
3. El asistente copia la BD, claves DKIM, configuración y hace la primera sincronización de `/var/vmail/` con `rsync`, reconstruye Postfix/Dovecot/Rspamd/Nginx y muestra un resumen de verificación.
4. Cuando estés listo para el corte final, ejecutas la pasada rápida de cierre:
   ```bash
   servermail migrate vps --from root@IP_VPS_VIEJO --final-sync
   ```
   *(Detiene brevemente Postfix/Dovecot en el origen, sincroniza los últimos correos llegados en segundos y deja el destino 100% al día).*

#### Forma mediante fichero de Backup (si los VPS no se ven entre sí o prefieres descargar el backup)
1. En el **VPS viejo** (o desde **Ajustes → Backups** en el panel web):
   ```bash
   servermail backup export --out /root/servermail-full.tar.gz
   ```
2. Copia el fichero al **VPS nuevo** y restaura:
   ```bash
   servermail backup restore --in /root/servermail-full.tar.gz
   ```
   ```
   *(También permite exportar solo configuración+BD sin buzones `--no-maildir` y sincronizar `/var/vmail` aparte con `rsync` si tienes muchos GB de correo).*

---

### Paso final según tu caso (con o sin cambio de IP)

#### Caso 1: Misma IP (p. ej. Hetzner Cloud Primary IP o Floating IP) — *El más sencillo*
1. Haz la sincronización final (`--final-sync`) y apaga ambos VPS.
2. En el panel de tu proveedor (p. ej. **Hetzner Cloud → Primary IPs**), mueve la IP del VPS viejo al VPS nuevo.
3. Arranca el VPS nuevo.
4. **Listo**: no tienes que tocar **ningún registro DNS**, ni el PTR, ni los certificados. Si algo fallara, devuelves la IP al VPS viejo y lo arrancas (**rollback en 2 minutos**).

#### Caso 2: Cambias de proveedor o de IP (VPS nuevo con IP distinta)
Sigue esta lista en orden para **no perder ni un correo** y mantener buena reputación:

- **24 horas antes del cambio**:
  1. En el panel web del **VPS nuevo**, abre **Diagnóstico IP** para comprobar que la IP nueva **no está en listas negras (RBL)** y que el **puerto 25** está abierto.
  2. En el panel de tu nuevo proveedor de VPS, configura el **Reverse DNS (PTR)** de la nueva IP con tu hostname de correo (p. ej. `mx.tudominio.com`).
  3. En tu panel de DNS, baja el **TTL** de `A mail.<dominio>` y `TXT SPF` a **`300` segundos** (5 minutos).
  4. Añade temporalmente la nueva IP a tu registro **SPF** junto a la vieja:
     ```txt
     v=spf1 a:mail.tudominio.com ip4:IP_VIEJA ip4:IP_NUEVA -all
     ```
- **En el momento del cambio**:
  5. Ejecuta `servermail migrate vps --from root@IP_VPS_VIEJO` (primera pasada en caliente).
  6. Cambia en tu DNS el registro `A` de `mail.<dominio>` (y `mx.tudominio.com`) a `IP_NUEVA`.
  7. En el panel web del VPS nuevo, entra en **Dominios → Comprobar DNS** y pulsa **"Emitir SSL para todos los dominios"** (Certbot genera los certificados en el nuevo VPS automáticamente).
  8. Ejecuta la sincronización rápida final (`--final-sync`) para traer los correos llegados durante el cambio.
- **24–48 horas después**:
  9. *(Opcional)* Si dejaste el VPS viejo encendido por si llegaba algún correo rezagado por caché DNS, haz una última pasada de sincronización (`servermail migrate vps --from root@IP_VPS_VIEJO --mail-only`).
  10. Quita `ip4:IP_VIEJA` del registro **SPF**, vuelve a poner el TTL en `3600` y ya puedes dar de baja el VPS antiguo.

---

## Parte 2 — Migración desde iRedMail (y otros servidores)

### 1. Principios de la Migración desde iRedMail

La herramienta `servermail migrate iredmail` aprovecha que ambos stacks comparten formatos estándar:

| Elemento en iRedMail | Destino en ServerMail | Impacto para el usuario / DNS |
| :--- | :--- | :--- |
| BD `vmail` (`domain`, `mailbox`, `alias`, `forwardings`) | MariaDB de ServerMail | **Cero**: se preservan los hashes Dovecot (`{SSHA512}`, `{BLF-CRYPT}`, etc.), las contraseñas siguen funcionando igual. |
| Claves DKIM (`/var/lib/dkim/<dominio>.pem`, selector `dkim`) | `/var/lib/rspamd/dkim/<dominio>.dkim.key` (selector `dkim`) | **Cero**: no es necesario modificar los registros `TXT` DKIM en el DNS. |
| Buzones Maildir + Sieve (`/var/vmail/vmail1/...`) | Maildir de Dovecot en ServerMail | **Cero**: se conservan carpetas, estados leído/no leído y reglas Sieve (`rsync` / `doveadm sync`). |
| Certificados SSL (`/etc/letsencrypt/`) | `/etc/letsencrypt/` + regeneración SNI Postfix/Dovecot/Nginx | Si se conserva la IP se copian tal cual; si cambia la IP se re-emiten automáticamente tras actualizar DNS. |
| Contactos, calendarios y preferencias de **SOGo** (`sogo-tool`) | MariaDB de ServerMail (`sogo_*`) vía `sogo-tool restore` | **Cero**: exporta contactos, calendarios, tareas, preferencias y permisos en formato portable sin arrastrar contraseñas ni DSN antiguos de la BD `sogo`. |

---

## 2. Procedimiento A — Hetzner Cloud (Primary IP, misma IP y rollback en 2 min)

**Recomendado para servidores en Hetzner Cloud.** Permite migrar a un SO limpio **sin cambiar de IP, sin cambiar el PTR/rDNS y sin tocar el DNS**.

### Requisitos previos
- El nuevo VPS debe crearse en el **mismo proyecto y misma ubicación** (`fsn1`, `nbg1`, `hel1`, etc.) que el VPS actual.
- Verificar en el nuevo VPS que el **puerto 25 saliente** esté desbloqueado (en el mismo proyecto de Hetzner ya autorizado suele heredarse, pero comprobar siempre antes del corte).

### Pasos
1. **Preparar el VPS nuevo**:
   - Crear VPS limpio (Debian 12 / Ubuntu 24.04) en la misma ubicación.
   - Instalar **ServerMail** (`.deb`).
2. **Importación y primera sincronización en caliente** (sin downtime):
   - Exportar dump de `vmail`, `/var/lib/dkim/` y `/etc/letsencrypt/` desde el VPS de iRedMail al nuevo VPS.
   - Ejecutar `servermail migrate iredmail --sql vmail.sql --dkim-dir /tmp/dkim --certs-dir /tmp/letsencrypt`.
   - Hacer una **primera pasada de `rsync`** de `/var/vmail/` en caliente (copia el 99% del volumen sin parar el servicio).
   - Validar en el panel web que aparecen todos los dominios, buzones, alias y claves DKIM.
3. **Corte final (ventana de 5–10 minutos)**:
   - En el VPS viejo (iRedMail): detener `postfix` y `dovecot` para congelar cambios.
   - Ejecutar el **último `rsync` incremental** (tardará segundos).
   - Apagar ambos VPS desde la consola de Hetzner Cloud (opcional: crear un **Snapshot** del VPS viejo).
   - En **Hetzner Cloud → Primary IPs**: desasignar la IPv4 principal del VPS viejo y asignarla al VPS nuevo (el **rDNS/PTR** se mantiene automáticamente asociado a la Primary IP).
   - Arrancar el VPS nuevo y verificar que toma la IP correctamente (DHCP / `netplan`).
4. **Verificación y Rollback**:
   - Comprobar envío/recepción, estado de servicios (`postfix`, `dovecot`, `rspamd`, `nginx`) y `certbot renew --dry-run`.
   - **Plan de rollback (2 minutos)**: si ocurre cualquier incidencia, apagar el VPS nuevo, reasignar la Primary IP al VPS viejo y arrancarlo.

---

## 3. Procedimiento B — Otros proveedores con Floating / Failover / Elastic IP

Aplica a **OVH (Additional/Failover IP)**, **DigitalOcean (Reserved IP)**, **Vultr (Reserved IP)**, **AWS (Elastic IP)** o **Linode (IP Sharing)**.

1. Crear VPS nuevo limpio en la misma región/datacenter e instalar ServerMail.
2. Importar BD `vmail`, claves DKIM, certificados y ejecutar primera pasada de `rsync` de `/var/vmail/`.
3. Congelar Postfix/Dovecot en el VPS antiguo y ejecutar `rsync` incremental final.
4. Reasignar la Floating/Failover IP al VPS nuevo (verificando en el panel del proveedor que el **PTR/rDNS** sigue apuntando al hostname principal de correo).
5. **Atención al tráfico saliente**: en algunos proveedores (p. ej. DigitalOcean Reserved IP o OVH Failover IP), el tráfico saliente usa por defecto la IP primaria del VPS y no la Floating IP. Configurar la ruta de salida o `smtp_bind_address` en Postfix hacia la Floating IP para que coincida con el PTR y el SPF.

---

## 4. Procedimiento C — Mismo VPS conservando la IP mediante Respaldo en Frío (iRedMail → ServerMail)

**Procedimiento verificado en producción.** Ideal cuando tu IP actual tiene buena reputación (PTR/rDNS, SPF y DNS ya configurados) y **no puedes o no quieres moverla** a otro centro de datos ni cambiar de IP.

### Resumen del enfoque
- **Tipo de migración**: *Migración in-place conservando la misma IP* (respaldo en frío con doble copia → formateo limpio a Debian 13 → instalación de ServerMail vía APT → importación de BD, DKIM, certificados SSL y Maildirs).
- **Ventana de mantenimiento**: ~20–30 minutos (durante los cuales los servidores SMTP emisores encolan automáticamente sin pérdida de correos durante 24–72 h).
- **Impacto en DNS y usuarios**: **Cero**. Se mantienen la misma IP, el mismo PTR/rDNS, los mismos registros `A`/`MX`/`SPF`/`DKIM`/`DMARC`, los mismos certificados Let's Encrypt y las mismas contraseñas (`{SSHA512}` / `{BLF-CRYPT}`) y carpetas IMAP.

---

### Fase 1: Inventario previo en el VPS origen (iRedMail)
Antes de tocar nada, audita qué hay exactamente en el servidor actual:
```bash
# 1. Hostname, sistema y espacio ocupado en buzones
hostnamectl --static
du -sh /var/vmail /var/lib/dkim /etc/letsencrypt

# 2. Listar dominios y cuentas activas en iRedMail (MariaDB)
mysql vmail -e "SELECT domain, active FROM domain;"
mysql vmail -e "SELECT COUNT(*) AS buzones FROM mailbox WHERE active = 1;"
mysql vmail -e "SELECT COUNT(*) AS alias FROM forwardings WHERE active = 1;"

# 3. Revisar claves DKIM y certificados SSL existentes
ls -la /var/lib/dkim/
ls -la /etc/letsencrypt/live/

# 4. Comprobar servicios adicionales ajenos al correo (p. ej. Nginx apps, relays, crons)
systemctl list-units --type=service --state=running
ls -la /etc/nginx/sites-enabled/
```
> **Consejo**: Si el servidor aloja algún microservicio auxiliar (p. ej. un proxy inverso en Nginx o un servicio systemd propio), inclúyelo también en la copia de respaldo (`/etc/systemd/system/...`, `/etc/nginx/...`, binario/datos).

---

### Fase 2: Primera copia en caliente (sin corte de servicio)
Copia el grueso de los buzones (`/var/vmail`) hacia un **VPS puente** (o tu equipo local / Storage Box) mientras el correo sigue funcionando con normalidad, para que la parada final dure solo segundos:
```bash
# Desde el VPS puente (o equipo de respaldo)
mkdir -p /root/migracion-iredmail/{vmail,dkim,letsencrypt,sql,sogo}

rsync -aHAX --numeric-ids --info=progress2 \
  root@IP_PRODUCCION:/var/vmail/ \
  /root/migracion-iredmail/vmail/
```

---

### Fase 3: Respaldo en frío (corte limpio y doble copia verificada)
1. **Detener el correo y SOGo en el VPS origen (iRedMail)** para congelar la base de datos, los Maildirs y los calendarios/contactos sin escrituras a medias (manteniendo MariaDB/PostgreSQL activo para el volcado):
   ```bash
   ssh root@IP_PRODUCCION "systemctl stop postfix dovecot amavis nginx sogo 2>/dev/null || true"
   ```
2. **Volcar la base de datos `vmail`**, exportar **contactos/calendarios de SOGo** (si usas SOGo), DKIM, certificados Let's Encrypt y ejecutar la **pasada incremental final de `rsync`** (con `--delete` para reflejar el estado exacto en frío):
   ```bash
   # En el VPS origen: dump SQL limpio de vmail
   ssh root@IP_PRODUCCION "mysqldump --single-transaction --routines --triggers vmail > /tmp/vmail.sql"

   # (Si usas SOGo en iRedMail) Exportar contactos, calendarios y preferencias con sogo-tool
   ssh root@IP_PRODUCCION 'if command -v sogo-tool >/dev/null 2>&1; then mkdir -p /tmp/sogo-backup && chown sogo:sogo /tmp/sogo-backup && sudo -u sogo sogo-tool backup /tmp/sogo-backup ALL; fi'

   # Desde el VPS puente: sincronizar todo
   scp root@IP_PRODUCCION:/tmp/vmail.sql /root/migracion-iredmail/sql/vmail.sql
   rsync -aH root@IP_PRODUCCION:/tmp/sogo-backup/ /root/migracion-iredmail/sogo/ 2>/dev/null || true
   rsync -aHAX --delete root@IP_PRODUCCION:/var/vmail/ /root/migracion-iredmail/vmail/
   rsync -aH root@IP_PRODUCCION:/var/lib/dkim/ /root/migracion-iredmail/dkim/
   rsync -aH root@IP_PRODUCCION:/etc/letsencrypt/ /root/migracion-iredmail/letsencrypt/
   ```
   > **Importante (SOGo):** utiliza siempre `sogo-tool backup` en lugar de importar directamente un dump SQL de la BD `sogo` de iRedMail, ya que `sogo_folder_info` guarda las rutas y credenciales de la BD antigua (`mysql://sogo:...@.../sogo/...`) y fallaría en la BD `servermail`.
3. **Verificación obligatoria antes de formatear** (y recomendable guardar una **segunda copia** en local o Storage Box):
   ```bash
   # Comprobar integridad del dump SQL, SOGo, DKIM, SSL y conteo de correos
   ls -lh /root/migracion-iredmail/sql/vmail.sql
   grep -c "INSERT INTO \`mailbox\`" /root/migracion-iredmail/sql/vmail.sql
   ls -la /root/migracion-iredmail/sogo/
   ls -la /root/migracion-iredmail/dkim/ /root/migracion-iredmail/letsencrypt/live/
   du -sh /root/migracion-iredmail/vmail/
   ```

---

### Fase 4: Formateo limpio del VPS e instalación de ServerMail
1. Desde el panel del proveedor, **formatea / reinstala el VPS** con **Debian 13 (Trixie)** limpio (conservando la misma IP y PTR).
2. Ajusta el hostname FQDN del servidor de correo para que coincida con el PTR:
   ```bash
   hostnamectl set-hostname mail.tudominio.es
   ```
3. Instala **ServerMail** desde el repositorio oficial APT firmado con GPG:
   ```bash
   apt-get update && apt-get install -y curl ca-certificates gnupg
   install -d -m 0755 /usr/share/keyrings
   curl -fsSL https://repo.servermail.es/apt/servermail.gpg -o /usr/share/keyrings/servermail.gpg
   echo "deb [arch=amd64 signed-by=/usr/share/keyrings/servermail.gpg] https://repo.servermail.es/apt stable main" \
     > /etc/apt/sources.list.d/servermail.list
   apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y servermail-server
   ```
   *(Las credenciales iniciales del panel web quedan guardadas en `/root/servermail-credentials.txt`).*

---

### Fase 5: Restauración de datos y migración con `servermail migrate iredmail`
1. **Copiar el respaldo al VPS recién instalado**:
   ```bash
   # Desde el VPS puente hacia el VPS de producción
   rsync -aH /root/migracion-iredmail/sql/ root@IP_PRODUCCION:/tmp/mig-sql/
   rsync -aH /root/migracion-iredmail/dkim/ root@IP_PRODUCCION:/tmp/mig-dkim/
   rsync -aH /root/migracion-iredmail/letsencrypt/ root@IP_PRODUCCION:/tmp/mig-le/
   rsync -aHAX --numeric-ids /root/migracion-iredmail/vmail/ root@IP_PRODUCCION:/var/vmail/
   ```
2. **Importar dominios, buzones, contraseñas `{SSHA512}`, alias y claves DKIM** en ServerMail:
   ```bash
   # Simulación previa (dry-run) para verificar qué se importará
   servermail migrate iredmail \
     --sql /tmp/mig-sql/vmail.sql \
     --dkim-dir /tmp/mig-dkim \
     --dry-run

   # Importación real (preserva storagenode 'vmail1/', hashes y selector 'dkim')
   servermail migrate iredmail \
     --sql /tmp/mig-sql/vmail.sql \
     --dkim-dir /tmp/mig-dkim
   ```
   > **Nota sobre rutas de Maildir en iRedMail**: ServerMail antepone automáticamente el `storagenode` (habitualmente `vmail1/`) a la ruta `maildir` importada para que Dovecot localice directamente `/var/vmail/vmail1/<dominio>/.../Maildir` sin mover ficheros.
3. **Corregir permisos de buzones/DKIM y reconstruir índice de carpetas compartidas (IMAP ACL)**:
   ```bash
   chown -R vmail:vmail /var/vmail
   chown -R _rspamd:_rspamd /var/lib/rspamd/dkim
   chmod 0640 /var/lib/rspamd/dkim/*.key 2>/dev/null || true
   # Reconstruye /var/vmail/shared-mailboxes.db a partir de los dovecot-acl migrados desde iRedMail
   doveadm acl recalc -A
   ```
   > **Nota sobre carpetas de correo compartidas**: iRedMail guardaba el índice de comparticiones en su tabla SQL `share_folder`, mientras que ServerMail usa `/var/vmail/shared-mailboxes.db` (actualizado automáticamente por Dovecot para cada nueva compartición). Ejecutar `doveadm acl recalc -A` una sola vez tras copiar `/var/vmail` hace visibles inmediatamente todas las carpetas que ya estaban compartidas antes de migrar (tanto en SOGo como en clientes IMAP).
4. **Restaurar certificados Let's Encrypt y activar SNI multi-dominio** (Postfix + Dovecot IMAPS 993 + Nginx):
   ```bash
   rsync -aH /tmp/mig-le/ /etc/letsencrypt/
   systemctl restart servermail-agent servermail-server
   systemctl reload postfix dovecot nginx rspamd
   ```
   A continuación, en el panel web de ServerMail (`https://mail.tudominio.es/servermail` → **Dominios**), pulsa **"Activar SSL / Verificar DNS"** en cada dominio (como los certificados ya existen en `/etc/letsencrypt/live/`, ServerMail los detecta y genera automáticamente los mapas SNI en `/etc/postfix/vmail_ssl.map`, `/etc/dovecot/servermail.d/*.conf` y Nginx).
5. **Webmail** (desde el panel `https://mail.tudominio.es/servermail`):
   - En **Ajustes → Webmail**, activa el motor deseado (**SOGo**, **Roundcube** o **SnappyMail**) y asígnalo a los dominios correspondientes.
6. **Restaurar contactos, calendarios y preferencias de SOGo** (si usabas SOGo en iRedMail, una vez activado SOGo en el paso anterior):
   ```bash
   # Desde el VPS puente: enviar el respaldo de SOGo al VPS de producción
   rsync -aH /root/migracion-iredmail/sogo/ root@IP_PRODUCCION:/tmp/sogo-backup/

   # En el VPS de producción: restaurar preferencias (-p) y contactos/calendarios (-f ALL)
   chown -R sogo:sogo /tmp/sogo-backup
   for f in /tmp/sogo-backup/*@*; do
     [ -f "$f" ] || continue
     user="$(basename "$f")"
     echo "Restaurando SOGo para $user..."
     sudo -u sogo sogo-tool restore -p /tmp/sogo-backup "$user"
     sudo -u sogo sogo-tool restore -f ALL /tmp/sogo-backup "$user"
   done
   systemctl restart sogo
   ```
   *(Recomendado: prueba primero con 1 buzón y verifica en `/webmail` antes de lanzar el bucle para todos. Si había calendarios compartidos entre cuentas, ejecuta una segunda pasada de `sogo-tool restore -f ALL` al terminar.)*
7. **Limpieza de temporales**:
   ```bash
   rm -rf /tmp/mig-sql /tmp/mig-dkim /tmp/mig-le /tmp/sogo-backup
   ```

---

### Fase 6: Verificación exhaustiva en vivo
Antes de dar por cerrada la migración, ejecuta estas comprobaciones en el servidor de producción:
```bash
# 1. Comprobar autenticación Dovecot 2.4 en todos los protocolos
for svc in imap pop3 smtp submission lmtp sieve managesieve; do
  echo -n "$svc: "
  doveadm auth lookup -x service=$svc usuario@tudominio.es | tr '\n' ' '
  echo
done

# 2. Comprobar que Dovecot resuelve el Maildir real y ve carpetas y mensajes
doveadm user usuario@tudominio.es
doveadm mailbox status -u usuario@tudominio.es "messages unseen" "*"

# 3. Comprobar servicios activos y cola vacía
systemctl is-active postfix dovecot rspamd redis-server nginx mariadb fail2ban servermail-server servermail-agent
postqueue -p

# 4. Comprobar renovación automática de certificados
certbot renew --dry-run
```
Por último, verifica el inicio de sesión en **Webmail** (confirmando que aparecen todas las carpetas y correos antiguos), abre un cliente de escritorio/móvil IMAP+SMTP y realiza una prueba de envío y recepción externa (Gmail/Outlook).

---

## 5. Procedimiento D — Cambio de VPS y Cambio de IP (Nuevo Proveedor o Nueva IP)

Cuando cambias de proveedor o necesitas una IP nueva, el objetivo es **cero pérdida de correo** y **cero penalización de entregabilidad**.

### Fase 1: Preparación (24–48 horas antes)
1. **Auditar la nueva IP antes de migrar**:
   - Comprobar en el asistente de ServerMail (o MXToolbox) que la IP nueva **no esté listada en RBLs** (Spamhaus, Barracuda, SpamCop, etc.).
   - Verificar que el **puerto 25** saliente esté abierto.
   - Configurar el **rDNS / PTR** de la nueva IP al hostname principal del nuevo servidor (`mx.tudominio.com`) y crear su registro `A`.
2. **Bajar TTL en DNS**:
   - Reducir el TTL de los registros `A` (`mail.<dominio>`) y `TXT` (`SPF`) de todos los dominios a **`300` segundos (5 min)**.
3. **SPF transitorio con doble IP**:
   - Actualizar temporalmente el SPF de cada dominio para autorizar ambas IPs durante la transición:
     ```txt
     v=spf1 a:mail.dominio.com ip4:IP_VIEJA ip4:IP_NUEVA -all
     ```
4. **Migración inicial en el VPS nuevo**:
   - Instalar ServerMail.
   - Ejecutar `servermail migrate iredmail` (importando BD `vmail` y claves DKIM existentes — **no hace falta cambiar el TXT DKIM**).
   - Primera pasada completa de `rsync` de `/var/vmail/`.

### Fase 2: Corte DNS y SSL
1. Cambiar los registros `A` de `mail.<dominio>` (y `autodiscover`/`autoconfig` si apuntan a IP) hacia `IP_NUEVA`.
2. Usar el verificador DNS en vivo de ServerMail para confirmar propagación y pulsar **"Emitir SSL y activar"** para cada dominio (Certbot emitirá los certificados en el nuevo VPS).
3. Realizar una segunda pasada rápida de `rsync` de `/var/vmail/` para traer el correo recibido justo antes del cambio.

### Fase 3: Período de gracia (24–48 horas) y cierre
1. Mantener el VPS viejo encendido 24–48 h por si algún servidor con caché DNS vieja entrega correo rezagado (o configurar Postfix en el viejo como *relay* hacia `[IP_NUEVA]:25`).
2. Si no se usó relay, ejecutar una **última pasada de `rsync`/`doveadm sync`** pasadas 48 h para recoger rezagados.
3. Retirar `ip4:IP_VIEJA` de los registros `SPF`, restaurar el TTL a `3600` y apagar/dar de baja el VPS antiguo.

---

## 6. Procedimiento E — Migración desde Otros Servidores de Correo (No iRedMail)

Para migrar desde cPanel, Plesk, Mailcow, Postfix/Dovecot manual o proveedores externos (Google Workspace, Microsoft 365, etc.):

1. Crear dominios y cuentas en ServerMail (manualmente o mediante importación **CSV** en el panel).
2. Configurar DNS (`MX`, `A`, `SPF`, `DKIM`, `DMARC`) con el Wizard de ServerMail.
3. Sincronizar buzones mediante **`imapsync`** (conectando por IMAP al servidor origen y destino) en 2 pasadas: una inicial y otra tras el cambio de MX.

---

## 7. Checklist Post-Migración

- [ ] Todos los servicios activos: `postfix`, `dovecot`, `rspamd`, `redis-server`, `nginx`, `mariadb`, `fail2ban`.
- [ ] `dig -x <IP_PUBLICA> +short` devuelve el `myhostname` configurado en Postfix (FCrDNS correcto).
- [ ] Todos los dominios en verde en el verificador DNS de ServerMail (`A`, `MX`, `SPF`, `DKIM`, `DMARC`).
- [ ] `certbot renew --dry-run` finaliza sin errores y ejecuta el `deploy-hook` global.
- [ ] Prueba de entregabilidad en **mail-tester.com** (objetivo: 9.5–10/10) y prueba real de envío/recepción con Gmail y Outlook.
- [ ] Acceso comprobado desde cliente IMAP/SMTP (Thunderbird / móvil) y webmail (si está habilitado).
- [ ] Si migraste desde iRedMail con **SOGo**: contactos, calendarios, tareas y preferencias visibles en `/webmail` (y sincronizados por CalDAV/CardDAV).
