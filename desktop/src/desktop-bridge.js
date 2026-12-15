// ServerMail Desktop Bridge (Tauri v2 Multi-Servidor)
// Intercepta /api/v1/* y lo enruta vía Rust IPC (reqwest) al servidor activo sin problemas de CORS.
(function () {
  const ACTIVE_KEY = 'servermail_desktop_active_server';
  const LS_SERVERS_KEY = 'servermail_desktop_servers_fallback';
  const nativeFetch = window.fetch.bind(window);

  const hasTauri = () => Boolean(window.__TAURI__ && window.__TAURI__.core && window.__TAURI__.core.invoke);
  const invoke = (cmd, args) => window.__TAURI__.core.invoke(cmd, args || {});
  window.servermailIsDesktop = true;

  function resolveExternalUrl(raw) {
    const s = String(raw || '').trim();
    if (!s || s === '#' || s.startsWith('#') || /^javascript:/i.test(s) || /^blob:/i.test(s) || /^data:/i.test(s)) {
      return '';
    }
    if (/^(https?:|mailto:)/i.test(s)) {
      return s;
    }
    if (s.startsWith('/')) {
      const base = window.servermailGetActiveServerUrl ? window.servermailGetActiveServerUrl() : '';
      return base ? (base + s) : '';
    }
    return '';
  }

  async function openExternalUrl(raw) {
    const resolved = resolveExternalUrl(raw);
    if (!resolved) return false;
    if (hasTauri()) {
      try {
        await invoke('open_external_url', { url: resolved });
        return true;
      } catch (err) {
        console.error('open_external_url error:', err);
        return false;
      }
    }
    nativeOpen(resolved, '_blank', 'noopener');
    return true;
  }

  window.servermailOpenExternal = openExternalUrl;

  const nativeOpen = window.open.bind(window);
  window.open = function (url, target, features) {
    if (hasTauri()) {
      const resolved = resolveExternalUrl(url);
      if (resolved) {
        openExternalUrl(resolved);
        return null;
      }
    }
    return nativeOpen(url, target, features);
  };

  document.addEventListener('click', (ev) => {
    if (!hasTauri()) return;
    if (ev.defaultPrevented) return;
    const anchor = ev.target && ev.target.closest ? ev.target.closest('a[href]') : null;
    if (!anchor || anchor.hasAttribute('download')) return;
    const rawHref = (anchor.getAttribute('href') || '').trim();
    if (!rawHref || rawHref.startsWith('#') || /^javascript:/i.test(rawHref)) return;
    const isExternal = /^(https?:|mailto:)/i.test(rawHref)
      || anchor.getAttribute('target') === '_blank'
      || rawHref.startsWith('/');
    if (!isExternal) return;
    const resolved = resolveExternalUrl(rawHref);
    if (!resolved) return;
    ev.preventDefault();
    ev.stopPropagation();
    openExternalUrl(resolved);
  }, true);

  // Expone carga de idiomas locales desde ~/.config/servermail-desktop/idiomas/*.conf
  window.servermailDesktopI18n = async function (lang) {
    if (!hasTauri()) return null;
    try {
      return await invoke('load_local_i18n', { lang: lang || 'es' });
    } catch (_) {
      return null;
    }
  };

  let servers = [];
  let activeServerId = localStorage.getItem(ACTIVE_KEY) || '';
  let serversReady = null;
  let desktopSettings = {
    autostart: false,
    start_mode: 'normal',
    close_to_tray: true,
    notifications_enabled: true,
    check_interval_min: 5,
  };
  let monitorTimer = null;
  let monitorBusy = false;
  const activeAlertKeys = new Set();
  const CORE_SERVICES = new Set(['postfix', 'dovecot', 'rspamd', 'nginx', 'mariadb', 'redis-server', 'valkey', 'redis']);

  function getActiveServer() {
    return servers.find(s => s.id === activeServerId) || servers[0] || null;
  }

  window.servermailGetActiveServerUrl = function () {
    const s = getActiveServer();
    return s && s.url ? String(s.url).replace(/\/+$/, '') : '';
  };

  async function loadServers() {
    if (hasTauri()) {
      try {
        servers = await invoke('list_servers');
      } catch (_) {
        servers = [];
      }
    } else {
      try {
        servers = JSON.parse(localStorage.getItem(LS_SERVERS_KEY) || '[]');
      } catch (_) {
        servers = [];
      }
    }
    if (!servers.some(s => s.id === activeServerId) && servers.length > 0) {
      activeServerId = servers[0].id;
      localStorage.setItem(ACTIVE_KEY, activeServerId);
    }
    syncTokenForActiveServer();
    renderServerSwitchers();
  }

  serversReady = loadServers();

  async function saveServerProfile(profile) {
    if (hasTauri()) {
      servers = await invoke('save_server', { profile });
    } else {
      const idx = servers.findIndex(s => s.id === profile.id);
      if (idx >= 0) servers[idx] = profile;
      else servers.push(profile);
      localStorage.setItem(LS_SERVERS_KEY, JSON.stringify(servers));
    }
    activeServerId = profile.id;
    localStorage.setItem(ACTIVE_KEY, activeServerId);
    syncTokenForActiveServer();
    renderServerSwitchers();
  }

  async function removeServerProfile(id) {
    if (hasTauri()) {
      servers = await invoke('delete_server', { id });
    } else {
      servers = servers.filter(s => s.id !== id);
      localStorage.setItem(LS_SERVERS_KEY, JSON.stringify(servers));
    }
    if (activeServerId === id) {
      activeServerId = servers.length ? servers[0].id : '';
      localStorage.setItem(ACTIVE_KEY, activeServerId);
    }
    syncTokenForActiveServer();
    renderServerSwitchers();
  }

  function syncTokenForActiveServer() {
    const srv = getActiveServer();
    if (srv && srv.token) {
      localStorage.setItem('servermail_token', srv.token);
    } else {
      localStorage.removeItem('servermail_token');
    }
    const userInput = document.getElementById('username');
    if (srv && srv.username && userInput) {
      userInput.value = srv.username;
    }
  }

  // Enrutar todas las llamadas /api/v1/* hacia el servidor seleccionado (vía Rust IPC en Tauri)
  window.fetch = async function (input, init) {
    const urlStr = typeof input === 'string' ? input : (input && input.url ? input.url : '');
    if (!urlStr.startsWith('/api/v1/')) {
      return nativeFetch(input, init);
    }
    if (serversReady) await serversReady;

    const srv = getActiveServer();
    if (!srv || !srv.url) {
      return new Response(JSON.stringify({ error: 'Añade y selecciona un servidor ServerMail primero' }), {
        status: 503,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    const opts = init || {};
    const method = (opts.method || 'GET').toUpperCase();
    const headers = opts.headers || {};
    const authHeader = headers['Authorization'] || headers['authorization'] || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : '';
    const bodyStr = typeof opts.body === 'string' ? opts.body : '';

    let resp;
    if (hasTauri()) {
      try {
        const res = await invoke('api_request', {
          baseUrl: srv.url,
          path: urlStr,
          method,
          token,
          body: bodyStr,
          insecureTls: Boolean(srv.insecure_tls),
        });
        resp = new Response(res.body, {
          status: res.status,
          headers: { 'Content-Type': urlStr.endsWith('/mobileconfig') ? 'application/x-apple-aspen-config' : 'application/json' },
        });
      } catch (err) {
        return new Response(JSON.stringify({ error: String(err) }), {
          status: 502,
          headers: { 'Content-Type': 'application/json' },
        });
      }
    } else {
      resp = await nativeFetch(srv.url.replace(/\/$/, '') + urlStr, opts);
    }

    // Si la API devuelve 401 (sesión caducada o 2FA recién activado), limpiar el token guardado del servidor activo
    if (resp.status === 401 && urlStr !== '/api/v1/auth/login' && urlStr !== '/api/v1/auth/login-2fa') {
      if (srv.token) {
        srv.token = '';
        saveServerProfile(srv).catch(() => {});
      }
      localStorage.removeItem('servermail_token');
    }

    // Persistir automáticamente el JWT del servidor activo tras login, login-2fa, demo-login, refresh, 2fa/enable o cambio de contraseña
    if (resp.ok && (urlStr === '/api/v1/auth/login' || urlStr === '/api/v1/auth/login-2fa' || urlStr === '/api/v1/auth/demo-login' || urlStr === '/api/v1/auth/refresh' || urlStr === '/api/v1/auth/2fa/enable' || urlStr === '/api/v1/auth/change-password')) {
      try {
        const cloned = await resp.clone().json();
        if (cloned.token) {
          srv.token = cloned.token;
          if (cloned.username) srv.username = cloned.username;
          saveServerProfile(srv).catch(() => {});
        }
      } catch (_) {}
    }

    return resp;
  };

  function injectDesktopUI() {
    // 1. Tarjeta Multi-Servidor en la parte superior del sidebar
    const sidebar = document.querySelector('.sidebar');
    if (sidebar && !document.getElementById('desktop-servers-card')) {
      const card = document.createElement('div');
      card.id = 'desktop-servers-card';
      card.className = 'card';
      card.style.padding = '10px 12px';
      card.innerHTML = `
        <div class="label" style="margin-bottom:6px">
          <span>Servidores (<span id="desk-srv-count">0</span>)</span>
          <div style="display:flex;gap:4px">
            <button id="desk-add-srv" class="btn sm" type="button" style="padding:3px 7px;font-size:11px" title="Añadir servidor">+ Servidor</button>
            <button id="desk-edit-srv" class="btn secondary sm" type="button" style="padding:3px 7px;font-size:11px" title="Editar servidor activo">✎</button>
            <button id="desk-del-srv" class="btn danger sm" type="button" style="padding:3px 7px;font-size:11px" title="Eliminar servidor activo">✕</button>
            <button id="desk-prefs-btn" class="btn secondary sm" type="button" style="padding:3px 7px;font-size:11px" title="Preferencias de escritorio (inicio, bandeja y notificaciones)">⚙</button>
          </div>
        </div>
        <select id="desk-srv-select" style="width:100%;padding:6px 8px;font-size:12px"></select>
        <div id="desk-srv-url" class="mono" style="font-size:10.5px;color:var(--muted);margin-top:5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap"></div>
      `;
      const brand = sidebar.querySelector('.brand');
      if (brand && brand.nextSibling) {
        sidebar.insertBefore(card, brand.nextSibling);
      } else {
        sidebar.prepend(card);
      }
    }

    // 2. Selector de servidor en la pantalla de Login (con Añadir, Editar y Eliminar)
    const loginForm = document.getElementById('login-form');
    if (loginForm && !document.getElementById('desk-login-srv-wrap')) {
      const wrap = document.createElement('div');
      wrap.id = 'desk-login-srv-wrap';
      wrap.className = 'field';
      wrap.innerHTML = `
        <label style="display:flex;justify-content:space-between;align-items:center;gap:6px;flex-wrap:wrap">
          <span>Servidor ServerMail</span>
          <span style="display:inline-flex;gap:4px">
            <button id="desk-login-add-srv" type="button" class="btn secondary sm" style="padding:2px 7px;font-size:10.5px">+ Añadir</button>
            <button id="desk-login-edit-srv" type="button" class="btn secondary sm" style="padding:2px 7px;font-size:10.5px" title="Editar servidor seleccionado">Editar</button>
            <button id="desk-login-del-srv" type="button" class="btn danger sm" style="padding:2px 7px;font-size:10.5px" title="Eliminar servidor seleccionado">✕</button>
            <button id="desk-login-prefs-btn" type="button" class="btn secondary sm" style="padding:2px 7px;font-size:10.5px" title="Preferencias de escritorio">⚙</button>
          </span>
        </label>
        <select id="desk-login-srv-select"></select>
      `;
      const credBox = document.getElementById('login-cred-fields');
      const firstField = loginForm.querySelector('.field');
      if (credBox && credBox.parentNode) {
        credBox.parentNode.insertBefore(wrap, credBox);
      } else if (firstField && firstField.parentNode) {
        firstField.parentNode.insertBefore(wrap, firstField);
      } else {
        loginForm.appendChild(wrap);
      }
    }

    // 3. Modal para añadir/editar Servidor
    if (!document.getElementById('desk-srv-modal')) {
      const modal = document.createElement('div');
      modal.id = 'desk-srv-modal';
      modal.className = 'modal-bg hidden';
      modal.innerHTML = `
        <form id="desk-srv-form" class="card modal" style="max-width:460px">
          <div class="label" style="margin-bottom:0">
            <span id="desk-modal-title">Conectar Servidor ServerMail</span>
            <button type="button" id="desk-modal-close" class="btn secondary sm">✕</button>
          </div>
          <div class="field">
            <label>Nombre descriptivo</label>
            <input id="desk-f-name" placeholder="ej. Servidor Principal (dominio.com)" required />
          </div>
          <div class="field">
            <label>URL base del servidor (sin /servermail)</label>
            <input id="desk-f-url" placeholder="https://mail.dominio.com" required />
          </div>
          <div class="field">
            <label>Usuario por defecto</label>
            <input id="desk-f-user" value="admin" />
          </div>
          <label style="display:flex;align-items:center;gap:8px;font-size:12px;color:var(--muted);cursor:pointer">
            <input id="desk-f-insecure" type="checkbox" style="width:auto" />
            Permitir certificado SSL autofirmado (solo para pruebas)
          </label>
          <div id="desk-f-err" class="err"></div>
          <div style="display:flex;justify-content:flex-end;gap:8px">
            <button type="button" id="desk-modal-cancel" class="btn secondary">Cancelar</button>
            <button type="submit" id="desk-modal-submit" class="btn">Guardar servidor</button>
          </div>
        </form>
      `;
      document.body.appendChild(modal);

      let editingServerId = null;

      const closeModal = () => {
        editingServerId = null;
        modal.classList.add('hidden');
        document.getElementById('desk-f-err').textContent = '';
      };

      const openServerModal = (srvToEdit) => {
        document.getElementById('desk-f-err').textContent = '';
        const titleEl = document.getElementById('desk-modal-title');
        const submitEl = document.getElementById('desk-modal-submit');
        if (srvToEdit) {
          editingServerId = srvToEdit.id;
          titleEl.textContent = 'Editar Servidor ServerMail';
          submitEl.textContent = 'Guardar cambios';
          document.getElementById('desk-f-name').value = srvToEdit.name || '';
          document.getElementById('desk-f-url').value = srvToEdit.url || '';
          document.getElementById('desk-f-user').value = srvToEdit.username || 'admin';
          document.getElementById('desk-f-insecure').checked = Boolean(srvToEdit.insecure_tls);
        } else {
          editingServerId = null;
          titleEl.textContent = 'Añadir Servidor ServerMail';
          submitEl.textContent = 'Guardar servidor';
          document.getElementById('desk-f-name').value = '';
          document.getElementById('desk-f-url').value = '';
          document.getElementById('desk-f-user').value = 'admin';
          document.getElementById('desk-f-insecure').checked = false;
        }
        modal.classList.remove('hidden');
        setTimeout(() => document.getElementById('desk-f-name')?.focus(), 20);
      };

      const confirmDeleteActive = async () => {
        const srv = getActiveServer();
        if (!srv) return;
        let ok = false;
        if (typeof smConfirm === 'function') {
          ok = await smConfirm({
            title: 'Eliminar servidor',
            message: `¿Eliminar "${srv.name}" de la app de escritorio?`,
            details: `Solo se borra el perfil guardado (${srv.url}) en este equipo; el servidor remoto no se modifica.`,
            tone: 'danger',
            confirmLabel: 'Eliminar servidor',
          });
        } else {
          ok = window.confirm(`¿Eliminar el servidor "${srv.name}" de la app de escritorio?`);
        }
        if (!ok) return;
        await removeServerProfile(srv.id);
        window.location.reload();
      };

      document.getElementById('desk-modal-close').addEventListener('click', closeModal);
      document.getElementById('desk-modal-cancel').addEventListener('click', closeModal);
      modal.addEventListener('click', (ev) => { if (ev.target === modal) closeModal(); });

      document.getElementById('desk-add-srv')?.addEventListener('click', () => openServerModal(null));
      document.getElementById('desk-login-add-srv')?.addEventListener('click', () => openServerModal(null));
      document.getElementById('desk-edit-srv')?.addEventListener('click', () => {
        const srv = getActiveServer();
        if (srv) openServerModal(srv);
      });
      document.getElementById('desk-login-edit-srv')?.addEventListener('click', () => {
        const srv = getActiveServer();
        if (srv) openServerModal(srv);
      });
      document.getElementById('desk-del-srv')?.addEventListener('click', confirmDeleteActive);
      document.getElementById('desk-login-del-srv')?.addEventListener('click', confirmDeleteActive);

      document.getElementById('desk-srv-form').addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const rawUrl = document.getElementById('desk-f-url').value.trim().replace(/\/servermail\/?$/i, '').replace(/\/+$/, '');
        if (!/^https?:\/\//i.test(rawUrl)) {
          document.getElementById('desk-f-err').textContent = 'La URL debe empezar por https:// o http://';
          return;
        }
        const prev = editingServerId ? servers.find(s => s.id === editingServerId) : null;
        const keepToken = prev && prev.url === rawUrl ? (prev.token || '') : '';
        try {
          await saveServerProfile({
            id: editingServerId || ('srv_' + Date.now()),
            name: document.getElementById('desk-f-name').value.trim(),
            url: rawUrl,
            username: document.getElementById('desk-f-user').value.trim() || 'admin',
            token: keepToken,
            insecure_tls: document.getElementById('desk-f-insecure').checked,
          });
          closeModal();
          window.location.reload();
        } catch (e) {
          document.getElementById('desk-f-err').textContent = String(e);
        }
      });

      const onSwitch = (ev) => {
        activeServerId = ev.target.value;
        localStorage.setItem(ACTIVE_KEY, activeServerId);
        syncTokenForActiveServer();
        window.location.reload();
      };
      document.getElementById('desk-srv-select')?.addEventListener('change', onSwitch);
      document.getElementById('desk-login-srv-select')?.addEventListener('change', onSwitch);
    }

    // 4. Modal de Preferencias de ServerMail Desktop (inicio, bandeja y notificaciones)
    if (!document.getElementById('desk-prefs-modal')) {
      const pModal = document.createElement('div');
      pModal.id = 'desk-prefs-modal';
      pModal.className = 'modal-bg hidden';
      pModal.innerHTML = `
        <form id="desk-prefs-form" class="card modal" style="max-width:480px;gap:12px">
          <div class="label" style="margin-bottom:0">
            <span>Preferencias de ServerMail Desktop</span>
            <button type="button" id="desk-prefs-close" class="btn secondary sm">✕</button>
          </div>

          <label style="display:flex;align-items:flex-start;gap:9px;font-size:12.5px;color:var(--text);cursor:pointer;padding:8px 10px;border-radius:10px;background:var(--bg-elevated);border:1px solid var(--border)">
            <input id="desk-p-autostart" type="checkbox" style="width:auto;margin-top:2px" />
            <span>
              <strong>Iniciar automáticamente con el sistema</strong>
              <div style="font-size:11px;color:var(--muted);margin-top:2px">Crea el lanzador en <code class="mono">~/.config/autostart</code> al iniciar sesión.</div>
            </span>
          </label>

          <div class="field">
            <label for="desk-p-startmode">Al iniciar, abrir la ventana</label>
            <select id="desk-p-startmode">
              <option value="normal">Normal</option>
              <option value="maximized">Maximizada</option>
              <option value="minimized">Minimizada en la bandeja del sistema</option>
            </select>
          </div>

          <label style="display:flex;align-items:flex-start;gap:9px;font-size:12.5px;color:var(--text);cursor:pointer;padding:8px 10px;border-radius:10px;background:var(--bg-elevated);border:1px solid var(--border)">
            <input id="desk-p-closetray" type="checkbox" style="width:auto;margin-top:2px" />
            <span>
              <strong>Mantener en la bandeja al cerrar la ventana</strong>
              <div style="font-size:11px;color:var(--muted);margin-top:2px">Al pulsar ✕ se oculta en el icono de la barra para seguir vigilando tus servidores.</div>
            </span>
          </label>

          <label style="display:flex;align-items:flex-start;gap:9px;font-size:12.5px;color:var(--text);cursor:pointer;padding:8px 10px;border-radius:10px;background:var(--bg-elevated);border:1px solid var(--border)">
            <input id="desk-p-notify" type="checkbox" style="width:auto;margin-top:2px" />
            <span>
              <strong>Notificaciones de escritorio e indicador en el icono</strong>
              <div style="font-size:11px;color:var(--muted);margin-top:2px">Muestra punto de alerta en el icono de la barra y avisos nativos si cae un servicio, sube el disco/RAM o caduca una licencia.</div>
            </span>
          </label>

          <div class="field">
            <label for="desk-p-interval">Comprobación en segundo plano</label>
            <select id="desk-p-interval">
              <option value="1">Cada 1 minuto</option>
              <option value="2">Cada 2 minutos</option>
              <option value="5">Cada 5 minutos (recomendado)</option>
              <option value="15">Cada 15 minutos</option>
              <option value="30">Cada 30 minutos</option>
            </select>
          </div>

          <div id="desk-p-msg" style="font-size:12px;min-height:16px"></div>

          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
            <div style="display:flex;gap:6px;flex-wrap:wrap">
              <button type="button" id="desk-prefs-test" class="btn secondary sm">Probar aviso</button>
              <button type="button" id="desk-prefs-quit" class="btn danger sm">Salir app</button>
            </div>
            <div style="display:flex;gap:8px">
              <button type="button" id="desk-prefs-cancel" class="btn secondary">Cancelar</button>
              <button type="submit" class="btn">Guardar</button>
            </div>
          </div>
        </form>
      `;
      document.body.appendChild(pModal);

      const closePrefs = () => {
        pModal.classList.add('hidden');
        document.getElementById('desk-p-msg').textContent = '';
      };

      const openPrefs = async () => {
        await loadDesktopSettings();
        document.getElementById('desk-p-autostart').checked = Boolean(desktopSettings.autostart);
        document.getElementById('desk-p-startmode').value = desktopSettings.start_mode || 'normal';
        document.getElementById('desk-p-closetray').checked = desktopSettings.close_to_tray !== false;
        document.getElementById('desk-p-notify').checked = desktopSettings.notifications_enabled !== false;
        const iv = String(desktopSettings.check_interval_min || 5);
        const ivSel = document.getElementById('desk-p-interval');
        ivSel.value = [...ivSel.options].some(o => o.value === iv) ? iv : '5';
        const msgEl = document.getElementById('desk-p-msg');
        msgEl.textContent = '';
        msgEl.style.color = 'var(--muted)';
        pModal.classList.remove('hidden');
      };

      window.servermailOpenDesktopPrefs = openPrefs;

      document.getElementById('desk-prefs-btn')?.addEventListener('click', openPrefs);
      document.getElementById('desk-login-prefs-btn')?.addEventListener('click', openPrefs);
      document.getElementById('desk-prefs-close')?.addEventListener('click', closePrefs);
      document.getElementById('desk-prefs-cancel')?.addEventListener('click', closePrefs);
      pModal.addEventListener('click', (ev) => { if (ev.target === pModal) closePrefs(); });

      document.getElementById('desk-prefs-test')?.addEventListener('click', async () => {
        const msgEl = document.getElementById('desk-p-msg');
        if (!hasTauri()) {
          msgEl.style.color = 'var(--muted)';
          msgEl.textContent = 'Solo disponible dentro de la app de escritorio.';
          return;
        }
        try {
          await invoke('send_desktop_notification', {
            title: 'ServerMail Desktop',
            body: 'Las notificaciones de escritorio están funcionando correctamente.',
            urgency: 'normal',
          });
          msgEl.style.color = 'var(--green)';
          msgEl.textContent = '✓ Notificación de prueba enviada.';
        } catch (e) {
          msgEl.style.color = 'var(--red)';
          msgEl.textContent = 'Error enviando aviso: ' + String(e);
        }
      });

      document.getElementById('desk-prefs-quit')?.addEventListener('click', () => {
        if (hasTauri()) invoke('quit_desktop_app').catch(() => {});
      });

      document.getElementById('desk-prefs-form')?.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const msgEl = document.getElementById('desk-p-msg');
        const next = {
          autostart: document.getElementById('desk-p-autostart').checked,
          start_mode: document.getElementById('desk-p-startmode').value || 'normal',
          close_to_tray: document.getElementById('desk-p-closetray').checked,
          notifications_enabled: document.getElementById('desk-p-notify').checked,
          check_interval_min: Number(document.getElementById('desk-p-interval').value || 5),
        };
        try {
          if (hasTauri()) {
            desktopSettings = await invoke('save_desktop_settings', { settings: next });
          } else {
            desktopSettings = next;
          }
          scheduleBackgroundMonitor();
          runBackgroundHealthCheck(false).catch(() => {});
          msgEl.style.color = 'var(--green)';
          msgEl.textContent = '✓ Preferencias guardadas.';
          setTimeout(closePrefs, 650);
        } catch (e) {
          msgEl.style.color = 'var(--red)';
          msgEl.textContent = 'Error guardando: ' + String(e);
        }
      });
    }
  }

  async function loadDesktopSettings() {
    if (!hasTauri()) return desktopSettings;
    try {
      const s = await invoke('get_desktop_settings');
      if (s) desktopSettings = s;
    } catch (_) {}
    return desktopSettings;
  }

  async function serverJsonGet(srv, path) {
    if (!hasTauri()) return null;
    const res = await invoke('api_request', {
      baseUrl: srv.url,
      path,
      method: 'GET',
      token: srv.token || '',
      body: '',
      insecureTls: Boolean(srv.insecure_tls),
    });
    if (!res || !res.ok) return { _status: res ? res.status : 0 };
    try {
      return JSON.parse(res.body || '{}');
    } catch (_) {
      return null;
    }
  }

  async function runBackgroundHealthCheck(manualTrigger) {
    if (!hasTauri() || monitorBusy) return;
    monitorBusy = true;
    try {
      if (serversReady) await serversReady;
      const withAuth = servers.filter(s => s && s.url && s.token);
      if (!servers.length) {
        await invoke('set_tray_status', { level: 'ok', summary: 'Sin servidores configurados', count: 0 }).catch(() => {});
        return;
      }
      if (!withAuth.length) {
        await invoke('set_tray_status', { level: 'ok', summary: `${servers.length} servidor(es) · inicia sesión para vigilar`, count: 0 }).catch(() => {});
        return;
      }

      const issues = []; // { key, level: 'error'|'warn', title, body }
      for (const srv of withAuth) {
        const srvName = srv.name || srv.url;
        try {
          // 1. Servicios críticos
          const svcs = await serverJsonGet(srv, '/api/v1/system/services');
          if (!svcs || svcs._status === 0) {
            issues.push({
              key: `${srv.id}:unreachable`,
              level: 'error',
              title: `${srvName} no responde`,
              body: `No se pudo conectar con ${srv.url}.`,
            });
            continue;
          }
          if (svcs._status === 401) {
            issues.push({
              key: `${srv.id}:auth`,
              level: 'warn',
              title: `${srvName} · sesión caducada`,
              body: 'Vuelve a iniciar sesión en este servidor para reanudar la vigilancia.',
            });
            continue;
          }
          const down = (svcs.services || []).filter(x => CORE_SERVICES.has(x.name) && !x.active);
          if (down.length) {
            const names = down.map(x => x.name).join(', ');
            issues.push({
              key: `${srv.id}:svc:${names}`,
              level: 'error',
              title: `${srvName} · servicio caído`,
              body: `Servicios detenidos: ${names}.`,
            });
          }

          // 2. Métricas (disco / RAM)
          const met = await serverJsonGet(srv, '/api/v1/system/metrics');
          if (met && met.metrics) {
            const m = met.metrics;
            const disks = m.disks || [];
            for (const d of disks) {
              const pct = Number(d.used_percent || 0);
              if (pct >= 92) {
                issues.push({
                  key: `${srv.id}:disk-crit:${d.mount_point}`,
                  level: 'error',
                  title: `${srvName} · disco crítico (${pct.toFixed(0)}%)`,
                  body: `Partición ${d.mount_point} al ${pct.toFixed(0)}% (${d.used || ''} / ${d.size || ''}).`,
                });
              } else if (pct >= 85) {
                issues.push({
                  key: `${srv.id}:disk-warn:${d.mount_point}`,
                  level: 'warn',
                  title: `${srvName} · disco al ${pct.toFixed(0)}%`,
                  body: `Partición ${d.mount_point} supera el 85% de uso.`,
                });
              }
            }
            const ramPct = Number(m.mem_used_percent || 0);
            if (ramPct >= 92) {
              issues.push({
                key: `${srv.id}:ram-high`,
                level: 'warn',
                title: `${srvName} · RAM alta (${ramPct.toFixed(0)}%)`,
                body: `Uso de memoria al ${ramPct.toFixed(0)}%.`,
              });
            }
          }
        } catch (_) {
          issues.push({
            key: `${srv.id}:err`,
            level: 'error',
            title: `${srvName} no accesible`,
            body: `Error al comprobar ${srv.url}.`,
          });
        }
      }

      const hasErr = issues.some(i => i.level === 'error');
      const hasWarn = issues.some(i => i.level === 'warn');
      const level = hasErr ? 'error' : (hasWarn ? 'warn' : 'ok');
      const showBadge = desktopSettings.notifications_enabled !== false;

      let summary = '';
      if (!issues.length) {
        summary = withAuth.length === 1
          ? `Todo correcto (${withAuth[0].name || '1 servidor'})`
          : `Todo correcto (${withAuth.length} servidores)`;
      } else if (issues.length === 1) {
        summary = issues[0].title;
      } else {
        summary = `${issues.length} avisos activos (${issues[0].title}…)`;
      }

      await invoke('set_tray_status', {
        level: showBadge ? level : 'ok',
        summary,
        count: issues.length,
      }).catch(() => {});

      const currentKeys = new Set(issues.map(i => i.key));
      // Limpiar claves resueltas para volver a avisar si reaparecen
      for (const prevKey of [...activeAlertKeys]) {
        if (!currentKeys.has(prevKey)) activeAlertKeys.delete(prevKey);
      }

      if (desktopSettings.notifications_enabled !== false) {
        const newIssues = issues.filter(i => !activeAlertKeys.has(i.key));
        for (const it of newIssues) activeAlertKeys.add(it.key);
        if (newIssues.length === 1) {
          await invoke('send_desktop_notification', {
            title: newIssues[0].title,
            body: newIssues[0].body,
            urgency: newIssues[0].level === 'error' ? 'critical' : 'normal',
          }).catch(() => {});
        } else if (newIssues.length > 1) {
          const lines = newIssues.slice(0, 3).map(i => `• ${i.title}`).join('\n');
          await invoke('send_desktop_notification', {
            title: `ServerMail · ${newIssues.length} alertas detectadas`,
            body: lines,
            urgency: newIssues.some(i => i.level === 'error') ? 'critical' : 'normal',
          }).catch(() => {});
        } else if (manualTrigger) {
          await invoke('send_desktop_notification', {
            title: 'ServerMail · Comprobación completada',
            body: summary,
            urgency: 'normal',
          }).catch(() => {});
        }
      }
    } finally {
      monitorBusy = false;
    }
  }

  function scheduleBackgroundMonitor() {
    if (monitorTimer) {
      clearInterval(monitorTimer);
      monitorTimer = null;
    }
    if (!hasTauri()) return;
    const mins = Math.max(1, Math.min(60, Number(desktopSettings.check_interval_min || 5)));
    monitorTimer = setInterval(() => {
      runBackgroundHealthCheck(false).catch(() => {});
    }, mins * 60 * 1000);
  }

  function bindTrayEvents() {
    if (!hasTauri() || !window.__TAURI__.event || !window.__TAURI__.event.listen) return;
    window.__TAURI__.event.listen('desktop-open-prefs', () => {
      if (typeof window.servermailOpenDesktopPrefs === 'function') {
        window.servermailOpenDesktopPrefs();
      }
    }).catch(() => {});
    window.__TAURI__.event.listen('desktop-check-now', () => {
      runBackgroundHealthCheck(true).catch(() => {});
    }).catch(() => {});
  }

  function renderServerSwitchers() {
    const countEl = document.getElementById('desk-srv-count');
    if (countEl) countEl.textContent = servers.length;
    const optsHtml = servers.length
      ? servers.map(s => `<option value="${s.id}" ${s.id === activeServerId ? 'selected' : ''}>${s.name}</option>`).join('')
      : '<option value="">— Añade tu primer servidor —</option>';

    const s1 = document.getElementById('desk-srv-select');
    const s2 = document.getElementById('desk-login-srv-select');
    if (s1) s1.innerHTML = optsHtml;
    if (s2) s2.innerHTML = optsHtml;

    const srv = getActiveServer();
    const urlEl = document.getElementById('desk-srv-url');
    if (urlEl) urlEl.textContent = srv ? srv.url : 'Sin servidor activo';
    const hasSrv = Boolean(srv);
    ['desk-edit-srv', 'desk-del-srv', 'desk-login-edit-srv', 'desk-login-del-srv'].forEach(id => {
      const b = document.getElementById(id);
      if (b) b.disabled = !hasSrv;
    });
  }

  window.addEventListener('DOMContentLoaded', () => {
    injectDesktopUI();
    renderServerSwitchers();
    syncTokenForActiveServer();
    if (serversReady) {
      serversReady.then(() => {
        renderServerSwitchers();
        syncTokenForActiveServer();
      });
    }
    // Limpiar también el token persistido en servers.json al pulsar «Salir»
    document.getElementById('logout-btn')?.addEventListener('click', () => {
      const srv = getActiveServer();
      if (srv && srv.token) {
        srv.token = '';
        saveServerProfile(srv).catch(() => {});
      }
    });
    bindTrayEvents();
    loadDesktopSettings().then(() => {
      scheduleBackgroundMonitor();
      setTimeout(() => runBackgroundHealthCheck(false).catch(() => {}), 3500);
    });
  });
})();
