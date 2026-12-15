# Guía de Diseño UI/UX — ServerMail

Diseño de estética **NOC elegante a pantalla completa**, adaptado al dominio de administración de servidores de correo.

---

## 1. Principios de Diseño

- **Aprovechamiento del 100% de la pantalla**: sin contenedores centrados estrechos; layout fluido con padding exterior compacto (`12px`) que se adapta a monitores grandes y ultrawide.
- **Panel lateral izquierdo fijo (`~286px`)** siempre visible para navegación rápida entre dominios, estado global y actividad en vivo.
- **Estética NOC elegante (Dark Mode por defecto + Light Mode opcional)**:
  - Fondo oscuro profundo con resplandores radiales ambientales muy sutiles.
  - Tarjetas translúcidas tipo *glass* con bordes finos de baja opacidad y esquinas redondeadas (`14px` en paneles, `10px` en pills).
  - Tipografía clara y compacta, etiquetas en mayúsculas con *letter-spacing* (`1.0px`–`1.5px`) para cabeceras de sección y fuentes monoespaciadas para registros DNS, IPs y logs.

---

## 2. Paleta de Colores

### Modo Oscuro (Principal)
| Token | Valor | Uso |
| :--- | :--- | :--- |
| `--bg-canvas` | `#080A0F` | Fondo principal de la aplicación |
| `--bg-panel` | `rgba(17, 21, 30, 0.84)` (`#11151E`) | Tarjetas *glass* y sidebar |
| `--bg-panel-elevated` | `#161B26` | Elementos activos, modales, filas seleccionadas |
| `--border-subtle` | `rgba(255, 255, 255, 0.09)` | Bordes de tarjetas y divisores |
| `--text-primary` | `#E2E8F0` | Texto principal |
| `--text-muted` | `#94A3B8` | Etiquetas secundarias y metadatos |
| `--accent-blue` | `#3B82F6` | Acción principal, foco, pill activa |
| `--accent-cyan` | `#38BDF8` | Métricas informativas, módulos, enlaces |
| `--status-green` | `#10B981` | DNS OK, SSL válido, servicios online, salud ≥ 85 |
| `--status-amber` | `#F59E0B` | Avisos, SSL próximo a caducar, DMARC `p=none`, salud 55–84 |
| `--status-red` | `#EF4444` | Errores, RBL listada, DNS fallido, servicio caído, salud < 55 |

### Resplandores ambientales (Canvas Dark)
Tres gradientes radiales suaves detrás del contenido:
- Inferior izquierda (`25%, 78%`): `rgba(91, 50, 86, 0.16)`
- Inferior derecha (`72%, 72%`): `rgba(146, 92, 42, 0.15)`
- Superior centro (`54%, 26%`): `rgba(29, 78, 216, 0.10)`

### Modo Claro (Opcional)
- Canvas: `#F8FAFC` · Texto: `#0F172A` · Acento primario: `#2563EB`.

---

## 3. Estructura de Pantalla (Layout 100% Viewport)

```text
+--------------------+------------------------------------------------------------------+
|  PANEL IZQUIERDO   |  BARRA SUPERIOR FLOTANTE (Pills: Resumen | Dominios | Cola | ...) |
|     (~286 px)      |  [+ Nuevo Dominio] [Alertas] [Ajustes] [Tema] [Ayuda]            |
|                    +------------------------------------------------------------------+
| [Logo] SERVERMAIL    |                                                                  |
|  Mail NOC & Admin  |                                                                  |
|                    |                   ÁREA PRINCIPAL (100% ANCHO)                    |
| +----------------+ |                                                                  |
| | SALUD CORREO   | |  - Sin dominio seleccionado:                                     |
| |  (Anillo 0-100)| |      Dashboard global (Postfix, Dovecot, Rspamd, Nginx, MariaDB, |
| +----------------+ |      estado rDNS/PTR, RBLs, tráfico y resumen de certificados).    |
|                    |                                                                  |
| +----------------+ |  - Con dominio seleccionado (ej. example.com):                  |
| | KPIs+Sparkline | |      Cabecera de dominio + pestañas a pantalla completa:         |
| | Dom | Buz | Q  | |      [Resumen] [Buzones] [Alias] [DNS & Verificador]             |
| +----------------+ |      [SSL / SNI] [DKIM / DMARC] [Autoconfig]                     |
|                    |                                                                  |
| +----------------+ |                                                                  |
| | DOMINIOS (N) + | |                                                                  |
| | [Filtrar...]   | |                                                                  |
| | * dominio1.com | |                                                                  |
| | * dominio2.com | |                                                                  |
| | * dominio3.com | |                                                                  |
| +----------------+ |                                                                  |
|                    +------------------------------------------------------------------+
| +----------------+ |  TIMELINE INFERIOR (Tráfico SMTP/IMAP en vivo + [Live / Pausa])  |
| | ACTIVIDAD LIVE | |                                                                  |
| | › Certbot OK   | |                                                                  |
| | › DKIM activo  | |                                                                  |
| +----------------+ |                                                                  |
+--------------------+------------------------------------------------------------------+
```

---

## 4. Detalle de Componentes Clave

### Panel Izquierdo (Navegación persistente)
1. **Cabecera de marca**: icono + `SERVERMAIL` + subtítulo (`Servidor de correo modular`).
2. **Anillo de Salud del Correo (0–100)**: calcula salud real en base a servicios activos, certificados SSL vigentes (>15 días), registros DNS verificados, estado en listas RBL y tamaño de cola de Postfix. Clicable para abrir el **Centro de Alertas**.
3. **Tarjeta Mini KPI + Sparkline**: contador rápido de `Dominios`, `Buzones`, `Cola` y micro-gráfica de correos/hora.
4. **Lista de Dominios (`DOMINIOS (N)`)**:
   - Buscador instantáneo + botón `+` para abrir el **Wizard de Nuevo Dominio**.
   - Cada fila muestra nombre del dominio, subdominio `mail.*`, conteo de buzones y punto de estado (`verde` todo OK / `ámbar` pendiente DNS o DMARC `p=none` / `rojo` SSL o DNS fallido).
5. **Actividad Reciente**: feed compacto con marca de tiempo `HH:MM` y código de color (emisión SSL, cambios DKIM, alertas Fail2Ban/Rspamd, errores de entrega).

### Área Principal — Gestión de Dominio (Full Width)
Al seleccionar un dominio, el espacio principal se dedica íntegramente a él con pestañas claras:
- **Buzones**: tabla a ancho completo con búsqueda, barra visual de cuota usada/máxima, estado activo/suspendido, reseteo rápido de contraseña y botón de configuración para clientes.
- **Alias y Reenvíos**: gestión visual de alias, catch-all y listas de distribución.
- **DNS y Verificador en vivo**: tabla elegante con cada registro (`A`, `MX`, `SPF`, `DKIM`, `DMARC`, `Autodiscover`, `Autoconfig`, `PTR`), botón de **copiar al portapapeles** con un clic y botón **"Comprobar DNS ahora"** con semáforos verde/ámbar/rojo y diagnóstico exacto del valor detectado vs. esperado.
- **SSL / SNI**: estado del certificado Let's Encrypt, fecha de expiración, botón de emisión/renovación manual y estado sincronizado de Postfix (`vmail_ssl.map`), Dovecot (`servermail.d/`) y Nginx.
- **DKIM / DMARC**: estado de la clave en Rspamd, importación de clave existente (migración iRedMail), rotación segura y asistente progresivo de DMARC (`p=none` → `p=quarantine` → `p=reject`).

---

## 5. Coherencia Web y App de Escritorio

- La **Web Admin** (`https://<dominio>/servermail`) implementa exactamente estos tokens CSS y layout.
- La **App de Escritorio** (Tauri reutilizando el mismo frontend web, o cliente Flutter siguiendo directamente `noc_chrome.dart` de NOC) mantiene la misma identidad visual y añade en la barra superior/izquierda un selector para administrar **múltiples servidores ServerMail** desde una sola ventana.
- Adicionalmente, ServerMail expondrá un endpoint de salud/métricas en su API REST para facilitar en el futuro un módulo acoplable en **NOC**.
