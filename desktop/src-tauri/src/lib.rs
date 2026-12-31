// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Robert Eduardo Murillo Orellana

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;
use tauri::image::Image;
use tauri::menu::{MenuBuilder, MenuItem, MenuItemBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerProfile {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub insecure_tls: bool,
}

fn default_start_mode() -> String {
    "normal".to_string()
}

fn default_true() -> bool {
    true
}

fn default_check_interval_min() -> u32 {
    5
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesktopSettings {
    #[serde(default)]
    pub autostart: bool,
    #[serde(default = "default_start_mode")]
    pub start_mode: String, // "normal" | "maximized" | "minimized"
    #[serde(default = "default_true")]
    pub close_to_tray: bool,
    #[serde(default = "default_true")]
    pub notifications_enabled: bool,
    #[serde(default = "default_check_interval_min")]
    pub check_interval_min: u32,
}

impl Default for DesktopSettings {
    fn default() -> Self {
        Self {
            autostart: false,
            start_mode: default_start_mode(),
            close_to_tray: true,
            notifications_enabled: true,
            check_interval_min: default_check_interval_min(),
        }
    }
}

impl DesktopSettings {
    fn normalize(mut self) -> Self {
        self.start_mode = match self.start_mode.trim().to_ascii_lowercase().as_str() {
            "maximized" => "maximized".to_string(),
            "minimized" | "tray" => "minimized".to_string(),
            _ => "normal".to_string(),
        };
        if self.check_interval_min < 1 {
            self.check_interval_min = 1;
        } else if self.check_interval_min > 60 {
            self.check_interval_min = 60;
        }
        self
    }
}

struct DesktopState {
    settings: Mutex<DesktopSettings>,
    quitting: AtomicBool,
    tray_available: AtomicBool,
    tray_status_item: Mutex<Option<MenuItem<tauri::Wry>>>,
    tray_icon: Mutex<Option<TrayIcon<tauri::Wry>>>,
}

#[derive(Debug, Serialize)]
pub struct ApiResponse {
    pub status: u16,
    pub ok: bool,
    pub body: String,
}

#[derive(Debug, Serialize)]
pub struct LocalLangInfo {
    pub code: String,
    pub name: String,
    pub source: String,
}

#[derive(Debug, Serialize)]
pub struct LocalI18nBundle {
    pub available: Vec<LocalLangInfo>,
    pub messages: std::collections::HashMap<String, String>,
}

fn parse_conf(raw: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    for line in raw.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') || l.starts_with(';') {
            continue;
        }
        if let Some((k, v)) = l.split_once('=') {
            let key = k.trim();
            if !key.is_empty() {
                map.insert(key.to_string(), v.trim().to_string());
            }
        }
    }
    map
}

#[tauri::command]
fn load_local_i18n(lang: String) -> Result<LocalI18nBundle, String> {
    let mut available = Vec::new();
    let mut messages = std::collections::HashMap::new();
    let Some(base) = dirs::config_dir() else {
        return Ok(LocalI18nBundle { available, messages });
    };
    let dir = base.join("servermail-desktop").join("idiomas");
    let _ = fs::create_dir_all(&dir);
    let Ok(entries) = fs::read_dir(&dir) else {
        return Ok(LocalI18nBundle { available, messages });
    };
    let target = lang.trim().to_lowercase();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("conf") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let code = stem.to_lowercase();
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let parsed = parse_conf(&raw);
        let name = parsed
            .get("_meta.name")
            .cloned()
            .unwrap_or_else(|| code.to_uppercase());
        available.push(LocalLangInfo {
            code: code.clone(),
            name,
            source: "external".to_string(),
        });
        if code == target {
            for (k, v) in parsed {
                if !k.starts_with("_meta.") {
                    messages.insert(k, v);
                }
            }
        }
    }
    Ok(LocalI18nBundle { available, messages })
}

fn config_app_dir() -> Result<PathBuf, String> {
    let base = dirs::config_dir()
        .ok_or_else(|| "No se pudo localizar el directorio de configuración".to_string())?;
    let dir = base.join("servermail-desktop");
    fs::create_dir_all(&dir).map_err(|e| format!("create_dir_all: {e}"))?;
    #[cfg(unix)]
    {
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    Ok(dir)
}

fn store_path() -> Result<PathBuf, String> {
    Ok(config_app_dir()?.join("servers.json"))
}

fn settings_path() -> Result<PathBuf, String> {
    Ok(config_app_dir()?.join("settings.json"))
}

#[cfg(target_os = "linux")]
fn autostart_desktop_path() -> Option<PathBuf> {
    dirs::config_dir().map(|base| base.join("autostart").join("servermail-desktop.desktop"))
}

#[cfg(target_os = "linux")]
fn is_autostart_enabled_on_disk() -> bool {
    autostart_desktop_path()
        .map(|p| p.exists())
        .unwrap_or(false)
}

#[cfg(not(target_os = "linux"))]
fn is_autostart_enabled_on_disk() -> bool {
    false
}

#[cfg(target_os = "linux")]
fn sync_autostart_file(enabled: bool) -> Result<(), String> {
    let Some(path) = autostart_desktop_path() else {
        return Err("No se pudo localizar ~/.config/autostart".to_string());
    };
    if !enabled {
        if path.exists() {
            fs::remove_file(&path).map_err(|e| format!("remove autostart file: {e}"))?;
        }
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create autostart dir: {e}"))?;
    }
    let exe_cmd = std::env::current_exe()
        .ok()
        .and_then(|p| p.to_str().map(|s| s.to_string()))
        .filter(|s| !s.contains("target/debug") && !s.contains("target/release"))
        .unwrap_or_else(|| "/usr/bin/servermail-desktop".to_string());
    let content = format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Version=1.0\n\
         Name=ServerMail\n\
         Comment=Gestión de servidores de correo ServerMail\n\
         Exec={exe_cmd}\n\
         Icon=servermail-desktop\n\
         Terminal=false\n\
         Categories=Network;Utility;\n\
         X-GNOME-Autostart-enabled=true\n"
    );
    fs::write(&path, content).map_err(|e| format!("write autostart file: {e}"))?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn sync_autostart_file(_enabled: bool) -> Result<(), String> {
    Ok(())
}

fn read_desktop_settings() -> DesktopSettings {
    let mut cfg = match settings_path() {
        Ok(p) if p.exists() => fs::read_to_string(&p)
            .ok()
            .and_then(|raw| serde_json::from_str::<DesktopSettings>(&raw).ok())
            .unwrap_or_default(),
        _ => DesktopSettings::default(),
    };
    cfg = cfg.normalize();
    #[cfg(target_os = "linux")]
    {
        cfg.autostart = is_autostart_enabled_on_disk();
    }
    cfg
}

fn write_desktop_settings(cfg: &DesktopSettings) -> Result<(), String> {
    let path = settings_path()?;
    let json =
        serde_json::to_string_pretty(cfg).map_err(|e| format!("serialize settings: {e}"))?;
    fs::write(&path, json).map_err(|e| format!("write settings.json: {e}"))?;
    #[cfg(unix)]
    {
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Construye el icono de la bandeja (32x32) añadiendo un indicador circular en la esquina superior derecha
/// cuando hay avisos (`warn`) o alertas críticas (`error`).
fn build_tray_icon_image(level: &str) -> Result<Image<'static>, String> {
    let base = Image::from_bytes(include_bytes!("../icons/32x32.png"))
        .map_err(|e| format!("decode tray icon: {e}"))?;
    let w = base.width();
    let h = base.height();
    let mut rgba = base.rgba().to_vec();

    let badge_rgb: Option<[u8; 3]> = match level {
        "error" | "critical" => Some([239, 68, 68]), // rojo #ef4444
        "warn" | "warning" => Some([245, 158, 11]),  // ámbar #f59e0b
        _ => None,
    };

    if let Some([br, bg, bb]) = badge_rgb {
        let cx = (w as f32) - 7.5;
        let cy = 7.5_f32;
        let r_inner = 4.6_f32;
        let r_outer = 6.2_f32;
        for y in 0..h {
            for x in 0..w {
                let dx = (x as f32) + 0.5 - cx;
                let dy = (y as f32) + 0.5 - cy;
                let dist = (dx * dx + dy * dy).sqrt();
                if dist <= r_outer {
                    let idx = ((y * w + x) * 4) as usize;
                    if dist <= r_inner {
                        rgba[idx] = br;
                        rgba[idx + 1] = bg;
                        rgba[idx + 2] = bb;
                        rgba[idx + 3] = 255;
                    } else {
                        // Borde oscuro nítido para destacar tanto en barras claras como oscuras
                        rgba[idx] = 8;
                        rgba[idx + 1] = 10;
                        rgba[idx + 2] = 15;
                        rgba[idx + 3] = 255;
                    }
                }
            }
        }
    }

    Ok(Image::new_owned(rgba, w, h))
}

fn show_and_focus_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

#[tauri::command]
fn get_desktop_settings(state: State<'_, DesktopState>) -> Result<DesktopSettings, String> {
    let mut cfg = state
        .settings
        .lock()
        .map_err(|_| "settings lock error".to_string())?
        .clone();
    #[cfg(target_os = "linux")]
    {
        cfg.autostart = is_autostart_enabled_on_disk();
    }
    Ok(cfg)
}

#[tauri::command]
fn save_desktop_settings(
    settings: DesktopSettings,
    state: State<'_, DesktopState>,
) -> Result<DesktopSettings, String> {
    let clean = settings.normalize();
    sync_autostart_file(clean.autostart)?;
    write_desktop_settings(&clean)?;
    if let Ok(mut guard) = state.settings.lock() {
        *guard = clean.clone();
    }
    Ok(clean)
}

#[tauri::command]
fn set_tray_status(
    level: String,
    summary: String,
    count: u32,
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    let norm_level = match level.trim().to_ascii_lowercase().as_str() {
        "error" | "critical" => "error",
        "warn" | "warning" => "warn",
        _ => "ok",
    };

    let clean_summary = summary.trim();
    let label = if !clean_summary.is_empty() {
        clean_summary.to_string()
    } else if count > 0 {
        format!("Avisos activos: {count}")
    } else {
        "Estado: todo correcto".to_string()
    };

    if let Ok(guard) = state.tray_status_item.lock() {
        if let Some(item) = guard.as_ref() {
            let _ = item.set_text(&label);
        }
    }

    if let Ok(guard) = state.tray_icon.lock() {
        if let Some(tray) = guard.as_ref() {
            if let Ok(img) = build_tray_icon_image(norm_level) {
                let _ = tray.set_icon(Some(img));
            }
            let tooltip = if count > 0 {
                format!("ServerMail — {label}")
            } else {
                format!("ServerMail — {label}")
            };
            let _ = tray.set_tooltip(Some(tooltip));
        }
    }
    Ok(())
}

#[tauri::command]
fn send_desktop_notification(
    title: String,
    body: String,
    urgency: Option<String>,
) -> Result<(), String> {
    let clean_title = title.trim().to_string();
    let clean_body = body.trim().to_string();
    if clean_title.is_empty() && clean_body.is_empty() {
        return Ok(());
    }

    #[cfg(target_os = "linux")]
    {
        use std::process::Command;
        let urg = match urgency
            .as_deref()
            .unwrap_or("normal")
            .to_ascii_lowercase()
            .as_str()
        {
            "critical" | "error" => "critical",
            "low" => "low",
            _ => "normal",
        };
        let _ = Command::new("notify-send")
            .args([
                "--app-name=ServerMail",
                "--icon=servermail-desktop",
                &format!("--urgency={urg}"),
                &clean_title,
                &clean_body,
            ])
            .spawn();
        return Ok(());
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (clean_title, clean_body, urgency);
        Ok(())
    }
}

#[tauri::command]
fn quit_desktop_app(app: AppHandle, state: State<'_, DesktopState>) {
    state.quitting.store(true, Ordering::SeqCst);
    app.exit(0);
}

fn read_profiles() -> Result<Vec<ServerProfile>, String> {
    let path = store_path()?;
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(&path).map_err(|e| format!("read servers.json: {e}"))?;
    let list: Vec<ServerProfile> =
        serde_json::from_str(&raw).map_err(|e| format!("parse servers.json: {e}"))?;
    Ok(list)
}

fn write_profiles(list: &[ServerProfile]) -> Result<(), String> {
    let path = store_path()?;
    let json = serde_json::to_string_pretty(list).map_err(|e| format!("serialize servers: {e}"))?;
    fs::write(&path, json).map_err(|e| format!("write servers.json: {e}"))?;
    #[cfg(unix)]
    {
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

#[tauri::command]
fn list_servers() -> Result<Vec<ServerProfile>, String> {
    read_profiles()
}

#[tauri::command]
fn save_server(mut profile: ServerProfile) -> Result<Vec<ServerProfile>, String> {
    profile.url = profile.url.trim().trim_end_matches('/').to_string();
    profile.name = profile.name.trim().to_string();
    if profile.name.is_empty() || profile.url.is_empty() {
        return Err("Nombre y URL del servidor son obligatorios".to_string());
    }
    let mut list = read_profiles()?;
    if let Some(existing) = list.iter_mut().find(|s| s.id == profile.id) {
        *existing = profile;
    } else {
        list.push(profile);
    }
    write_profiles(&list)?;
    Ok(list)
}

#[tauri::command]
fn delete_server(id: String) -> Result<Vec<ServerProfile>, String> {
    let mut list = read_profiles()?;
    list.retain(|s| s.id != id);
    write_profiles(&list)?;
    Ok(list)
}

/// Puente HTTP/HTTPS nativo en Rust: evita problemas de CORS y soporta múltiples servidores
/// tanto por HTTPS como por HTTP inicial (antes de emitir SSL).
#[tauri::command]
async fn api_request(
    base_url: String,
    path: String,
    method: Option<String>,
    token: Option<String>,
    body: Option<String>,
    insecure_tls: Option<bool>,
) -> Result<ApiResponse, String> {
    let clean_base = base_url.trim().trim_end_matches('/');
    let clean_path = if path.starts_with('/') {
        path
    } else {
        format!("/{path}")
    };
    let full_url = format!("{clean_base}{clean_path}");

    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(360))
        .danger_accept_invalid_certs(insecure_tls.unwrap_or(false))
        .build()
        .map_err(|e| format!("http client: {e}"))?;

    let verb = method.unwrap_or_else(|| "GET".to_string()).to_uppercase();
    let req_method =
        reqwest::Method::from_bytes(verb.as_bytes()).map_err(|e| format!("method: {e}"))?;

    let mut req = client.request(req_method, &full_url);
    req = req.header("Content-Type", "application/json");
    if let Some(tok) = token {
        if !tok.is_empty() {
            req = req.header("Authorization", format!("Bearer {tok}"));
        }
    }
    if let Some(b) = body {
        if !b.is_empty() {
            req = req.body(b);
        }
    }

    let resp = req
        .send()
        .await
        .map_err(|e| format!("conexión con {full_url}: {e}"))?;
    let status = resp.status().as_u16();
    let ok = resp.status().is_success();
    let text = resp
        .text()
        .await
        .map_err(|e| format!("leer respuesta: {e}"))?;

    Ok(ApiResponse {
        status,
        ok,
        body: text,
    })
}

#[cfg(target_os = "linux")]
fn apply_linux_titlebar(dark: bool) {
    use gtk::prelude::*;
    if let Some(settings) = gtk::Settings::default() {
        settings.set_gtk_application_prefer_dark_theme(dark);
    }
    let (bg, fg) = if dark {
        ("#080A0F", "#E2E8F0")
    } else {
        ("#F8FAFC", "#0F172A")
    };
    let css = format!(
        "headerbar, headerbar:backdrop, .titlebar, .titlebar:backdrop {{ \
         background: {bg}; background-image: none; color: {fg}; \
         border: none; box-shadow: none; min-height: 36px; }} \
         headerbar .title, headerbar:backdrop .title {{ color: {fg}; font-weight: 600; }} \
         headerbar button, headerbar button:backdrop {{ color: {fg}; }}"
    );
    let provider = gtk::CssProvider::new();
    let _ = provider.load_from_data(css.as_bytes());
    if let Some(screen) = gtk::gdk::Screen::default() {
        gtk::StyleContext::add_provider_for_screen(
            &screen,
            &provider,
            gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
    }
}

#[tauri::command]
fn set_titlebar_theme(dark: bool) {
    #[cfg(target_os = "linux")]
    apply_linux_titlebar(dark);
    #[cfg(not(target_os = "linux"))]
    let _ = dark;
}

/// Abre una URL externa (http, https o mailto) en el navegador predeterminado del sistema operativo.
#[tauri::command]
fn open_external_url(url: String) -> Result<(), String> {
    let clean = url.trim().to_string();
    let lower = clean.to_ascii_lowercase();
    if !(lower.starts_with("https://")
        || lower.starts_with("http://")
        || lower.starts_with("mailto:"))
    {
        return Err("URL externa no permitida (solo http://, https:// o mailto:)".to_string());
    }

    #[cfg(target_os = "linux")]
    {
        use std::process::Command;
        if Command::new("xdg-open").arg(&clean).spawn().is_ok() {
            return Ok(());
        }
        if Command::new("gio").args(["open", &clean]).spawn().is_ok() {
            return Ok(());
        }
        return Err("No se pudo abrir el navegador del sistema (xdg-open / gio)".to_string());
    }

    #[cfg(target_os = "macos")]
    {
        use std::process::Command;
        Command::new("open")
            .arg(&clean)
            .spawn()
            .map_err(|e| format!("open: {e}"))?;
        return Ok(());
    }

    #[cfg(target_os = "windows")]
    {
        use std::process::Command;
        Command::new("cmd")
            .args(["/C", "start", "", &clean])
            .spawn()
            .map_err(|e| format!("start: {e}"))?;
        return Ok(());
    }

    #[allow(unreachable_code)]
    Err("Plataforma no soportada para abrir enlaces externos".to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let initial_settings = read_desktop_settings();

    tauri::Builder::default()
        .manage(DesktopState {
            settings: Mutex::new(initial_settings.clone()),
            quitting: AtomicBool::new(false),
            tray_available: AtomicBool::new(false),
            tray_status_item: Mutex::new(None),
            tray_icon: Mutex::new(None),
        })
        .setup(move |app| {
            // 1. Crear icono y menú en la bandeja del sistema (System Tray)
            let show_item = MenuItemBuilder::with_id("tray_show", "Abrir ServerMail").build(app)?;
            let status_item = MenuItemBuilder::with_id("tray_status", "Estado: comprobando…")
                .enabled(false)
                .build(app)?;
            let check_item =
                MenuItemBuilder::with_id("tray_check_now", "Comprobar servidores ahora")
                    .build(app)?;
            let prefs_item =
                MenuItemBuilder::with_id("tray_prefs", "Preferencias de escritorio…").build(app)?;
            let quit_item =
                MenuItemBuilder::with_id("tray_quit", "Salir de ServerMail").build(app)?;

            let tray_menu = MenuBuilder::new(app)
                .item(&show_item)
                .item(&status_item)
                .separator()
                .item(&check_item)
                .item(&prefs_item)
                .separator()
                .item(&quit_item)
                .build()?;

            let icon_res = build_tray_icon_image("ok");
            let tray_res = if let Ok(icon_img) = icon_res {
                TrayIconBuilder::with_id("main-tray")
                    .icon(icon_img)
                    .tooltip("ServerMail — Gestión de servidores de correo")
                    .menu(&tray_menu)
                    .show_menu_on_left_click(false)
                    .on_menu_event(|app, event| match event.id().as_ref() {
                        "tray_show" => show_and_focus_main_window(app),
                        "tray_check_now" => {
                            let _ = app.emit("desktop-check-now", ());
                        }
                        "tray_prefs" => {
                            show_and_focus_main_window(app);
                            let _ = app.emit("desktop-open-prefs", ());
                        }
                        "tray_quit" => {
                            let state = app.state::<DesktopState>();
                            state.quitting.store(true, Ordering::SeqCst);
                            app.exit(0);
                        }
                        _ => {}
                    })
                    .on_tray_icon_event(|tray, event| match event {
                        TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        }
                        | TrayIconEvent::DoubleClick {
                            button: MouseButton::Left,
                            ..
                        } => {
                            let app = tray.app_handle();
                            if let Some(win) = app.get_webview_window("main") {
                                if win.is_visible().unwrap_or(false)
                                    && !win.is_minimized().unwrap_or(false)
                                {
                                    let _ = win.hide();
                                } else {
                                    show_and_focus_main_window(app);
                                }
                            }
                        }
                        _ => {}
                    })
                    .build(app)
            } else {
                Err(tauri::Error::AssetNotFound("icons/32x32.png".to_string()))
            };

            let tray_ok = match tray_res {
                Ok(tray) => {
                    let state = app.state::<DesktopState>();
                    state.tray_available.store(true, Ordering::SeqCst);
                    if let Ok(mut g) = state.tray_status_item.lock() {
                        *g = Some(status_item);
                    }
                    if let Ok(mut g) = state.tray_icon.lock() {
                        *g = Some(tray);
                    }
                    true
                }
                Err(e) => {
                    eprintln!("Aviso: no se pudo iniciar el icono de bandeja del sistema: {e}");
                    false
                }
            };

            // 2. Tema oscuro de barra de título en Linux + modo de arranque de ventana
            #[cfg(target_os = "linux")]
            {
                use gtk::prelude::*;
                apply_linux_titlebar(true);
                if let Some(win) = app.get_webview_window("main") {
                    if let Ok(gtk_win) = win.gtk_window() {
                        let header = gtk::HeaderBar::new();
                        header.set_title(Some("ServerMail — Gestión de servidores de correo"));
                        header.set_show_close_button(true);
                        header.show_all();
                        gtk_win.set_titlebar(Some(&header));
                    }
                }
            }

            if let Some(win) = app.get_webview_window("main") {
                match initial_settings.start_mode.as_str() {
                    "minimized" if tray_ok => {
                        let _ = win.hide();
                    }
                    "minimized" => {
                        let _ = win.show();
                        let _ = win.minimize();
                    }
                    "maximized" => {
                        let _ = win.show();
                        let _ = win.maximize();
                    }
                    _ => {
                        let _ = win.show();
                    }
                }
            }

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let state = window.state::<DesktopState>();
                let quitting = state.quitting.load(Ordering::SeqCst);
                let tray_ok = state.tray_available.load(Ordering::SeqCst);
                let close_to_tray = state
                    .settings
                    .lock()
                    .map(|s| s.close_to_tray)
                    .unwrap_or(true);
                if !quitting && tray_ok && close_to_tray {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            list_servers,
            save_server,
            delete_server,
            api_request,
            set_titlebar_theme,
            load_local_i18n,
            open_external_url,
            get_desktop_settings,
            save_desktop_settings,
            set_tray_status,
            send_desktop_notification,
            quit_desktop_app
        ])
        .run(tauri::generate_context!())
        .expect("error al iniciar ServerMail Desktop");
}
