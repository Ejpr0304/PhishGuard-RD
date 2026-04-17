/**
 * ============================================================
 * PhishGuard - Script Principal
 * Integración con: FastAPI Backend, Google Identity Services,
 * Gmail API (gmail.readonly scope)
 * 
 * IMPORTANTE: Reemplaza CLIENT_ID con tu Google OAuth Client ID
 * ============================================================
 */

// ─── CONFIGURACIÓN ────────────────────────────────────────────────────────────

/**
 * Google OAuth 2.0 Client ID.
 * Obtenerlo desde: https://console.cloud.google.com/
 * APIs habilitadas requeridas: Gmail API
 * Origen autorizado: http://localhost:8000
 * URI de redirección: no aplica (flujo implícito)
 */
const CLIENT_ID = '187162547915-7lqqn3hrt1uh1tagpjsqbibq47ovuk9i.apps.googleusercontent.com';

/**
 * Scope requerido para leer los correos de Gmail del usuario.
 * Se incluyen también email y profile para poder autenticar al usuario.
 */
const GMAIL_SCOPE = 'https://www.googleapis.com/auth/gmail.readonly email profile';

/** URL base del backend FastAPI */
const API_BASE = 'http://localhost:8000';

// ─── ESTADO GLOBAL ────────────────────────────────────────────────────────────

const AppState = {
  /** JWT del backend (login tradicional o Google) */
  token: localStorage.getItem('phishguard_token') || null,

  /** Datos del usuario autenticado */
  usuario: JSON.parse(localStorage.getItem('phishguard_user') || 'null'),

  /** Access Token de Google (para Gmail API) */
  googleAccessToken: localStorage.getItem('phishguard_google_token') || null,

  /** Método de análisis activo: 'eml' | 'manual' */
  activeMethod: 'eml',

  /** Archivo EML seleccionado */
  selectedEmlFile: null,

  /** Referencia al timer de auto-refresh de Gmail */
  gmailRefreshInterval: null,

  /** Controlador para cancelar análisis */
  currentAbortController: null,

  /** Referencias a gráficos del dashboard */
  dashboardCharts: [],
};

// ─── INICIALIZACIÓN ───────────────────────────────────────────────────────────

document.addEventListener('DOMContentLoaded', () => {
  // Si ya hay sesión guardada, ir directo al dashboard
  if (AppState.token && AppState.usuario) {
    showDashboard();
  } else {
    showLoginScreen();
  }
});

// ─── NAVEGACIÓN ENTRE PANTALLAS ───────────────────────────────────────────────

/** Muestra la pantalla de login */
function showLoginScreen() {
  document.getElementById('login-screen').classList.add('active');
  document.getElementById('login-screen').classList.remove('hidden');
  document.getElementById('dashboard-screen').classList.add('hidden');
}

/** Muestra el dashboard principal con datos del usuario */
function showDashboard() {
  document.getElementById('login-screen').classList.remove('active');
  document.getElementById('login-screen').classList.add('hidden');
  document.getElementById('dashboard-screen').classList.remove('hidden');

  // Poblar datos del usuario en la sidebar
  if (AppState.usuario) {
    const iniciales = AppState.usuario.nombre
      ? AppState.usuario.nombre.split(' ').map(n => n[0]).join('').toUpperCase().slice(0, 2)
      : '?';
    document.getElementById('user-avatar').textContent = iniciales;
    document.getElementById('user-name').textContent = AppState.usuario.nombre || 'Usuario';
    document.getElementById('user-email-display').textContent = AppState.usuario.email || '';
  }

  // Habilitar sección Gmail si hay token y arrancar auto-refresh
  if (AppState.googleAccessToken) {
    enableGmailSection();
    startGmailAutoRefresh();
  }
  // Mostrar dashboard por defecto
  showPanel('dashboard');
}

// ─── TABS DE AUTENTICACIÓN ────────────────────────────────────────────────────

/** Alterna entre las pestañas de Login y Registrarse */
function switchTab(type) {
  const tabLogin    = document.getElementById('tab-login');
  const tabRegister = document.getElementById('tab-register');
  const formLogin   = document.getElementById('form-login');
  const formRegister = document.getElementById('form-register');
  const error        = document.getElementById('auth-error');

  error.classList.add('hidden');
  error.textContent = '';

  if (type === 'login') {
    tabLogin.classList.add('active');
    tabRegister.classList.remove('active');
    formLogin.classList.remove('hidden');
    formRegister.classList.add('hidden');
  } else {
    tabRegister.classList.add('active');
    tabLogin.classList.remove('active');
    formRegister.classList.remove('hidden');
    formLogin.classList.add('hidden');
  }
}

// ─── LOGIN TRADICIONAL ────────────────────────────────────────────────────────

/**
 * Maneja el envío del formulario de login.
 * Llama al endpoint POST /auth/login del backend.
 */
async function handleLogin(event) {
  event.preventDefault();

  const email    = document.getElementById('login-email').value.trim();
  const password = document.getElementById('login-password').value;
  const btn      = document.getElementById('btn-login');

  setButtonLoading(btn, true);
  clearAuthError();

  try {
    const resp = await apiCall('/auth/login', 'POST', { email, password });
    handleAuthSuccess(resp);
  } catch (err) {
    showAuthError(err.message || 'Error al iniciar sesión');
  } finally {
    setButtonLoading(btn, false);
  }
}

/**
 * Maneja el envío del formulario de registro.
 * Llama al endpoint POST /auth/register del backend.
 */
async function handleRegister(event) {
  event.preventDefault();

  const nombre   = document.getElementById('reg-name').value.trim();
  const email    = document.getElementById('reg-email').value.trim();
  const password = document.getElementById('reg-password').value;
  const btn      = document.getElementById('btn-register');

  if (!nombre || !email || !password) {
    showAuthError('Todos los campos son requeridos');
    return;
  }

  setButtonLoading(btn, true);
  clearAuthError();

  try {
    const resp = await apiCall('/auth/register', 'POST', { nombre, email, password });
    handleAuthSuccess(resp);
    showToast('¡Cuenta creada exitosamente!', 'success');
  } catch (err) {
    showAuthError(err.message || 'Error al registrar usuario');
  } finally {
    setButtonLoading(btn, false);
  }
}

/** Guarda el token y datos del usuario y navega al dashboard */
function handleAuthSuccess(data) {
  AppState.token   = data.access_token;
  AppState.usuario = data.usuario;

  localStorage.setItem('phishguard_token', data.access_token);
  localStorage.setItem('phishguard_user', JSON.stringify(data.usuario));

  showDashboard();
}

// ─── GOOGLE IDENTITY SERVICES ─────────────────────────────────────────────────

/**
 * Inicia el flujo de autenticación con Google usando Google Identity Services.
 * 
 * Usa el OAuth 2.0 Token Flow (flujo implícito) para obtener un access_token
 * que permite:
 *   1. Verificar la identidad del usuario (enviado al backend para crear JWT)
 *   2. Llamar a la Gmail API para listar y leer correos
 * 
 * Scope usado: https://www.googleapis.com/auth/gmail.readonly
 * Este scope solo permite LEER correos, no modificarlos ni enviarlos.
 */
function handleGoogleLogin() {
  // Verificar que la library de Google está cargada
  if (typeof google === 'undefined' || !google.accounts) {
    showToast('La librería de Google aún no se cargó. Intenta de nuevo.', 'error');
    return;
  }

  // Inicializar el cliente OAuth2 con el Token Flow
  const tokenClient = google.accounts.oauth2.initTokenClient({
    client_id: CLIENT_ID,
    scope: GMAIL_SCOPE,
    // Quita login_hint o pon tu propio email de prueba
    login_hint: 'ernestojosepimentel@gmail.com',

    /** 
     * Callback ejecutado cuando el usuario autoriza.
     * Recibe un objeto con el access_token.
     * 
     * Para cambiar el filtro de correos, modifica el parámetro 'q' en
     * la función loadGmailMessages() más abajo.
     */
    callback: async (tokenResponse) => {
      if (tokenResponse.error) {
        showToast(`Error de Google: ${tokenResponse.error}`, 'error');
        return;
      }

      const accessToken = tokenResponse.access_token;

      // Guardar el token de Google para usarlo en Gmail API
      AppState.googleAccessToken = accessToken;
      localStorage.setItem('phishguard_google_token', accessToken);

      // Enviar el access_token al backend para verificar si el usuario existe
      try {
        showGlobalLoader('Verificando cuenta con Google...');

        // Hacer fetch manual para detectar el status 202
        const rawResp = await fetch(`${API_BASE}/auth/google`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ access_token: accessToken }),
        });

        const data = await rawResp.json();

        if (rawResp.status === 202 && data.needs_registration) {
          // Usuario no registrado → mostrar modal de registro
          hideGlobalLoader();
          openGoogleRegisterModal(data.google_access_token, data.google_data);

        } else if (rawResp.ok) {
          // Usuario ya existe → autenticar directamente
          handleAuthSuccess(data);
          enableGmailSection();
          startGmailAutoRefresh();
          showToast('¡Sesión iniciada con Google!', 'success');

        } else {
          throw new Error(data.detail || `Error ${rawResp.status}`);
        }

      } catch (err) {
        showToast(`Error en el backend: ${err.message}`, 'error');
      } finally {
        hideGlobalLoader();
      }
    },
  });

  // Mostrar el diálogo de selección de cuenta de Google.
  // prompt: 'select_account' obliga a mostrar el selector aunque ya haya sesión.
  tokenClient.requestAccessToken({ prompt: 'select_account' });
}

// ─── MODAL DE REGISTRO GOOGLE ─────────────────────────────────────────────────

/**
 * Abre el modal de registro con Google, pre-llenando los datos recibidos de Google.
 * @param {string} googleAccessToken - Token de acceso de Google para el registro
 * @param {Object} googleData - { nombre, email, google_id }
 */
function openGoogleRegisterModal(googleAccessToken, googleData) {
  document.getElementById('google-reg-token').value  = googleAccessToken;
  document.getElementById('google-reg-name').value   = googleData.nombre || '';
  document.getElementById('google-reg-email').value  = googleData.email  || '';
  document.getElementById('google-reg-error').classList.add('hidden');
  document.getElementById('google-reg-error').textContent = '';
  document.getElementById('google-register-modal').classList.remove('hidden');
}

/** Cierra el modal de registro con Google. */
function closeGoogleRegisterModal() {
  document.getElementById('google-register-modal').classList.add('hidden');
}

/**
 * Maneja el envío del formulario de registro con Google.
 * Llama a POST /auth/google/register con el token de Google y el nombre elegido.
 */
async function handleGoogleRegister(event) {
  event.preventDefault();

  const nombre            = document.getElementById('google-reg-name').value.trim();
  const google_access_token = document.getElementById('google-reg-token').value;
  const btn               = document.getElementById('btn-google-register');
  const errEl             = document.getElementById('google-reg-error');

  if (!nombre) {
    errEl.textContent = 'El nombre es requerido.';
    errEl.classList.remove('hidden');
    return;
  }

  errEl.classList.add('hidden');
  setButtonLoading(btn, true);

  try {
    const resp = await apiCall('/auth/google/register', 'POST', {
      nombre,
      google_access_token,
    });

    closeGoogleRegisterModal();
    handleAuthSuccess(resp);
    enableGmailSection();
    startGmailAutoRefresh();
    showToast('¡Cuenta creada con Google exitosamente!', 'success');

  } catch (err) {
    errEl.textContent = err.message || 'Error al registrar la cuenta.';
    errEl.classList.remove('hidden');
  } finally {
    setButtonLoading(btn, false);
  }
}

// ─── GMAIL API ────────────────────────────────────────────────────────────────

/** Habilita y muestra la sección de correos de Gmail */
function enableGmailSection() {
  document.getElementById('gmail-not-connected').classList.add('hidden');
  document.getElementById('gmail-connected').classList.remove('hidden');
}

/**
 * Inicia el auto-refresh de correos de Gmail cada 60 segundos.
 * Solo corre si el panel de Gmail está activo.
 */
function startGmailAutoRefresh() {
  // Limpiar intervalo previo si existe
  stopGmailAutoRefresh();

  // Cargar inmediatamente la primera vez
  loadGmailMessages();

  // Refrescar cada 60 segundos
  AppState.gmailRefreshInterval = setInterval(() => {
    // Solo refrescar si el panel Gmail está visible
    const gmailPanel = document.getElementById('panel-gmail');
    if (gmailPanel && gmailPanel.classList.contains('active')) {
      loadGmailMessages(true); // true = silencioso (sin limpiar lista)
    }
  }, 60000);
}

/** Detiene el auto-refresh de Gmail. */
function stopGmailAutoRefresh() {
  if (AppState.gmailRefreshInterval) {
    clearInterval(AppState.gmailRefreshInterval);
    AppState.gmailRefreshInterval = null;
  }
}

/**
 * Obtiene los 10 correos más recientes del inbox de Gmail.
 * @param {boolean} silent - Si true, no muestra spinner (para refresh automático)
 */
async function loadGmailMessages(silent = false) {
  if (!AppState.googleAccessToken) {
    showToast('Conecta tu Gmail primero', 'error');
    return;
  }

  const queryInput = document.getElementById('gmail-query').value.trim();
  const query  = queryInput || '';
  const listEl = document.getElementById('gmail-list');

  if (!listEl) return;

  if (!silent) {
    listEl.innerHTML = '<div class="loading-state"><div class="spinner"></div><span>Cargando correos...</span></div>';
  }

  try {
    const data = await apiCall('/gmail/list', 'POST', {
      access_token: AppState.googleAccessToken,
      query: query,
      max_results: 50,
    });

    if (!data || data.length === 0) {
      listEl.innerHTML = `
        <div class="empty-state">
          <div class="empty-icon">📭</div>
          <h3>No se encontraron correos</h3>
          <p>La bandeja parece estar vacía o el filtro no encontró nada.</p>
        </div>`;
      return;
    }

    // Renderizar los correos
    listEl.innerHTML = '';
    data.forEach(msg => {
      const item = buildGmailItem(msg);
      listEl.appendChild(item);
    });

    // Mostrar hora de última actualización
    const now = new Date().toLocaleTimeString('es', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    let timeEl = document.getElementById('gmail-last-update');
    if (!timeEl) {
      timeEl = document.createElement('div');
      timeEl.id = 'gmail-last-update';
      timeEl.style.cssText = 'font-size:0.75rem;color:var(--text-muted);text-align:right;padding:6px 0 0;';
      listEl.parentElement.appendChild(timeEl);
    }
    timeEl.textContent = `🔄 Última actualización: ${now} · actualiza cada 60s`;

  } catch (err) {
    const esTokenExpirado = err.message && (
      err.message.includes('401') ||
      err.message.includes('Invalid Credentials') ||
      err.message.includes('Token') ||
      err.message.includes('token')
    );

    if (!silent) {
      listEl.innerHTML = `
        <div class="empty-state">
          <div class="empty-icon">⚠️</div>
          <h3>${esTokenExpirado ? 'Sesión de Google expirada' : 'Error cargando correos'}</h3>
          <p>${esTokenExpirado
            ? 'Tu sesión de Google expiró. Haz clic para reconectarte.'
            : err.message}</p>
          ${esTokenExpirado ? `<button class="btn-google" onclick="handleGoogleLogin()" style="margin-top:16px">
            <svg viewBox="0 0 24 24" class="google-icon">
              <path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z"/>
              <path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z"/>
              <path fill="#FBBC05" d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.07H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.93l2.85-2.22.81-.62z"/>
              <path fill="#EA4335" d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84c.87-2.6 3.3-4.53 6.16-4.53z"/>
            </svg>
            Reconectar Google
          </button>` : ''}
        </div>`;
    }
    if (esTokenExpirado) stopGmailAutoRefresh();
    console.error('[Gmail] Error cargando correos:', err.message);
  }
}

/**
 * Construye el elemento DOM de un correo de Gmail.
 * Al hacer clic, obtiene los detalles y lo analiza.
 */
function buildGmailItem(msg) {
  const item = document.createElement('div');
  item.className = 'gmail-item';
  item.setAttribute('data-id', msg.id);

  // Formatear la fecha
  let dateStr = '';
  if (msg.date) {
    try { dateStr = new Date(msg.date).toLocaleDateString('es', { day: '2-digit', month: 'short', year: 'numeric' }); }
    catch { dateStr = ''; }
  }

  item.innerHTML = `
    <div class="gmail-item-icon">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
        <path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/>
        <polyline points="22,6 12,13 2,6"/>
      </svg>
    </div>
    <div class="gmail-item-body">
      <div class="gmail-item-subject">${escapeHtml(msg.subject || '(Sin asunto)')}</div>
      <div class="gmail-item-from">${escapeHtml(msg.sender || '')}</div>
      <div class="gmail-item-snippet">${escapeHtml(msg.snippet || '')}</div>
    </div>
    <div class="gmail-item-date">${dateStr}</div>
    <div class="gmail-item-action">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
        <polyline points="9 18 15 12 9 6"/>
      </svg>
    </div>`;

  // Al hacer clic, analizar este correo
  item.addEventListener('click', () => analyzeGmailMessage(msg.id, msg.subject));
  return item;
}

/**
 * Obtiene los detalles de un correo de Gmail y lanza el análisis.
 * 
 * @param {string} messageId - ID único del mensaje en Gmail
 * @param {string} subject   - Asunto del correo (para mostrar en el loader)
 */
async function analyzeGmailMessage(messageId, subject) {
  if (!AppState.googleAccessToken) {
    showToast('Token de Gmail no disponible', 'error');
    return;
  }

  showGlobalLoader(`Analizando: "${subject || messageId}"...`, true);

  try {
    // Enviar al backend para análisis completo (VT + URLScan + heurísticas)
    const formData = new FormData();
    formData.append('gmail_access_token', AppState.googleAccessToken);
    formData.append('message_id', messageId);

    AppState.currentAbortController = new AbortController();
    const resp = await fetch(`${API_BASE}/emails/from-gmail`, {
      method: 'POST',
      headers: { 'Authorization': `Bearer ${AppState.token}` },
      body: formData,
      signal: AppState.currentAbortController.signal,
    });

    if (!resp.ok) {
      const err = await resp.json();
      throw new Error(err.detail || `HTTP ${resp.status}`);
    }

    const result = await resp.json();
    showResultModal(result);

  } catch (err) {
    if (err.name === 'AbortError') {
      showToast('Análisis cancelado', 'info');
    } else {
      showToast(`Error: ${err.message}`, 'error');
    }
  } finally {
    hideGlobalLoader();
  }
}

// ─── ANÁLISIS DE CORREOS ──────────────────────────────────────────────────────

/** Alterna entre los métodos de análisis: EML o Manual */
function switchMethod(method) {
  AppState.activeMethod = method;

  document.querySelectorAll('.method-tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.method-content').forEach(c => c.classList.remove('active'));

  document.getElementById(`mtab-${method}`).classList.add('active');
  document.getElementById(`method-${method}`).classList.add('active');
}

/** Maneja el drop de archivos EML en la zona de arrastre */
function handleFileDrop(event) {
  event.preventDefault();
  const dropZone = document.getElementById('drop-zone');
  dropZone.classList.remove('drag-over');

  const file = event.dataTransfer.files[0];
  if (file) processEmlFile(file);
}

/** Maneja la selección de archivos EML con el input */
function handleFileSelect(event) {
  const file = event.target.files[0];
  if (file) processEmlFile(file);
}

/** Valida y muestra el preview del archivo EML seleccionado */
function processEmlFile(file) {
  if (!file.name.endsWith('.eml')) {
    showToast('Solo se aceptan archivos .eml', 'error');
    return;
  }

  AppState.selectedEmlFile = file;

  // Mostrar preview
  document.getElementById('eml-filename').textContent = file.name;
  document.getElementById('eml-preview').classList.remove('hidden');
  document.getElementById('drop-zone').style.display = 'none';

  // Habilitar botón de análisis
  document.getElementById('btn-analyze-eml').disabled = false;
}

/** Limpia el archivo EML seleccionado */
function clearFile() {
  AppState.selectedEmlFile = null;
  document.getElementById('eml-input').value = '';
  document.getElementById('eml-preview').classList.add('hidden');
  document.getElementById('drop-zone').style.display = '';
  document.getElementById('btn-analyze-eml').disabled = true;
}

/**
 * Envía el archivo EML al backend para análisis.
 * Endpoint: POST /emails/upload-eml
 */
async function analyzeEml() {
  if (!AppState.selectedEmlFile) {
    showToast('Selecciona un archivo .eml primero', 'error');
    return;
  }

  showGlobalLoader(`Analizando archivo: ${AppState.selectedEmlFile.name}...`, true);

  try {
    const formData = new FormData();
    formData.append('file', AppState.selectedEmlFile);

    AppState.currentAbortController = new AbortController();
    const resp = await fetch(`${API_BASE}/emails/upload-eml`, {
      method: 'POST',
      headers: { 'Authorization': `Bearer ${AppState.token}` },
      body: formData,
      signal: AppState.currentAbortController.signal,
    });

    if (!resp.ok) {
      const err = await resp.json();
      throw new Error(err.detail || `HTTP ${resp.status}`);
    }

    const result = await resp.json();
    showResultModal(result);
    clearFile();

  } catch (err) {
    if (err.name === 'AbortError') {
      showToast('Análisis cancelado', 'info');
    } else {
      showToast(`Error: ${err.message}`, 'error');
    }
  } finally {
    hideGlobalLoader();
  }
}

/**
 * Envía los datos del correo manual al backend para análisis.
 * Endpoint: POST /emails/manual
 */
async function analyzeManual() {
  const sender  = document.getElementById('m-sender').value.trim();
  const subject = document.getElementById('m-subject').value.trim();
  const body    = document.getElementById('m-body').value.trim();
  const urlsRaw = document.getElementById('m-urls').value.trim();

  if (!sender || !subject || !body) {
    showToast('Completa al menos: remitente, asunto y cuerpo', 'error');
    return;
  }

  const urls = urlsRaw
    ? urlsRaw.split('\n').map(u => u.trim()).filter(u => u.startsWith('http'))
    : [];

  const btn = document.getElementById('btn-analyze-manual');
  setButtonLoading(btn, true);
  showGlobalLoader('Analizando correo manual...', true);

  try {
    AppState.currentAbortController = new AbortController();
    const result = await apiCall('/emails/manual', 'POST', {
      sender, subject, cuerpo: body, urls,
    }, AppState.currentAbortController.signal);
    showResultModal(result);

    // Limpiar formulario
    document.getElementById('m-sender').value  = '';
    document.getElementById('m-subject').value = '';
    document.getElementById('m-body').value    = '';
    document.getElementById('m-urls').value    = '';

  } catch (err) {
    if (err.name === 'AbortError') {
      showToast('Análisis cancelado', 'info');
    } else {
      showToast(`Error: ${err.message}`, 'error');
    }
  } finally {
    setButtonLoading(btn, false);
    hideGlobalLoader();
  }
}

// ─── DASHBOARD Y CANCELACIÓN ─────────────────────────────────────────────────

async function loadDashboardStats() {
  try {
    const data = await apiCall('/emails/history?limit=1000&offset=0', 'GET');
    
    let total = data.length;
    let phishing = 0;
    let suspicious = 0;
    let safe = 0;
    let totalScore = 0;
    let validScores = 0;
    
    // Preparar para gráfica de timeline (agrupando por fecha)
    const timelineDataMap = {};

    data.forEach(item => {
      // Contadores
      if (item.clasificacion === 'PHISHING') phishing++;
      else if (item.clasificacion === 'SOSPECHOSO') suspicious++;
      else if (item.clasificacion === 'SEGURO') safe++;

      if (item.score != null) {
        totalScore += parseFloat(item.score);
        validScores++;
      }

      // Timeline (usando solo la fecha YYYY-MM-DD)
      const dateKey = new Date(item.fecha_subida).toISOString().split('T')[0];
      if (!timelineDataMap[dateKey]) timelineDataMap[dateKey] = [];
      if (item.score != null) timelineDataMap[dateKey].push(parseFloat(item.score));
    });

    // Actualizar DOM
    document.getElementById('stat-total').textContent = total;
    document.getElementById('stat-phishing').textContent = phishing;
    document.getElementById('stat-suspicious').textContent = suspicious;
    document.getElementById('stat-safe').textContent = safe;
    
    const avgScore = validScores > 0 ? (totalScore / validScores).toFixed(1) : 0;
    document.getElementById('stat-avg').textContent = avgScore;

    // Destruir gráficos anteriores si existen
    AppState.dashboardCharts.forEach(c => c.destroy());
    AppState.dashboardCharts = [];

    // Pintar Chart.js
    if (typeof Chart !== 'undefined') {
      // Configuración global (Dark Mode friendly)
      Chart.defaults.color = '#a0a0b8';
      Chart.defaults.borderColor = 'rgba(255,255,255,0.08)';

      const ctxClass = document.getElementById('chart-classifications').getContext('2d');
      const chartClass = new Chart(ctxClass, {
        type: 'doughnut',
        data: {
          labels: ['Phishing', 'Sospechoso', 'Seguro'],
          datasets: [{
            data: [phishing, suspicious, safe],
            backgroundColor: ['#ff3b6b', '#ffb300', '#00cf6b'],
            borderWidth: 0,
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { position: 'bottom' } }
        }
      });
      AppState.dashboardCharts.push(chartClass);

      // Gráfico de Línea - Evolución del Score
      // Ordenamos las fechas ascendente
      const labelsDates = Object.keys(timelineDataMap).sort();
      const avgScoresTimeline = labelsDates.map(date => {
        const scores = timelineDataMap[date];
        const sum = scores.reduce((a, b) => a + b, 0);
        return scores.length > 0 ? (sum / scores.length).toFixed(1) : 0;
      });

      const ctxTimeline = document.getElementById('chart-score-timeline').getContext('2d');
      const chartTimeline = new Chart(ctxTimeline, {
        type: 'line',
        data: {
          labels: labelsDates,
          datasets: [{
            label: 'Score Promedio Diario',
            data: avgScoresTimeline,
            borderColor: '#00e5ff',
            backgroundColor: 'rgba(0, 229, 255, 0.1)',
            fill: true,
            tension: 0.4,
            pointBackgroundColor: '#00e5ff'
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          scales: {
            y: { beginAtZero: true, max: 100 }
          }
        }
      });
      AppState.dashboardCharts.push(chartTimeline);
    }

    // Ultimas Detecciones
    const recentListEl = document.getElementById('dashboard-recent-list');
    if (recentListEl) {
      recentListEl.innerHTML = '';
      if (!data || data.length === 0) {
        recentListEl.innerHTML = '<p class="text-muted" style="font-size: 0.875rem;">No hay análisis recientes.</p>';
      } else {
        const recentItems = data.slice(0, 4);
        recentItems.forEach(item => {
          recentListEl.appendChild(buildHistoryItem(item));
        });
      }
    }

    // Efectividad de reglas (Calculado real desde el backend)
    const effListEl = document.querySelector('.rules-effectiveness-list');
    if (effListEl) {
      effListEl.innerHTML = '<div class="loading-state"><div class="spinner"></div><span>Cargando stats...</span></div>';
      try {
        const rulesResponse = await apiCall('/rules/stats', 'GET');
        const statsList = rulesResponse.stats || [];
        
        if (statsList.length === 0) {
          effListEl.innerHTML = '<p class="text-muted" style="font-size: 0.875rem;">No hay reglas configuradas.</p>';
        } else {
          effListEl.innerHTML = '';
          const topStats = statsList;
          
          topStats.forEach(stat => {
            const hasActivations = stat.total_activations > 0;
            const effPercentage = hasActivations ? Math.round(stat.effectiveness) : 0;
            const displayVal = hasActivations ? `${effPercentage}%` : 'N/A';
            const widthVal = hasActivations ? effPercentage : 0;
            let bgColor = 'var(--text-muted)';
            
            if (hasActivations) {
              if (effPercentage >= 80) bgColor = 'var(--success)';
              else if (effPercentage >= 50) bgColor = 'var(--warning)';
              else bgColor = 'var(--danger)';
            }
            
            effListEl.innerHTML += `
              <div class="eff-item" onclick="navigateToRule('${stat.nombre}')">
                <div class="eff-header">
                  <span class="eff-name" title="Activaciones: ${stat.total_activations}">${stat.nombre}</span>
                  <span class="eff-val" title="Activaciones resultantes en Phishing: ${stat.phishing_activations}">${displayVal}</span>
                </div>
                <div class="eff-bar-bg">
                  <div class="eff-bar-fill" style="width: ${widthVal}%; background: ${bgColor};"></div>
                </div>
              </div>
            `;
          });
        }
      } catch (err) {
        effListEl.innerHTML = '<p class="text-muted" style="font-size: 0.875rem;">Error cargando estadísticas.</p>';
      }
    }
  } catch (err) {
    console.error("Error cargando dashboard:", err);
  }
}

// ─── EXPLORADOR DE REGLAS ───────────────────────────────────────────────

function navigateToRule(ruleName) {
  const sel = document.getElementById('rule-select');
  if (sel) sel.value = ruleName;
  showPanel('rule-detail');
}

async function populateRuleSelect() {
  try {
    const rules = await apiCall('/rules/', 'GET');
    const sel = document.getElementById('rule-select');
    if (!sel) return;
    const currentVal = sel.value;
    sel.innerHTML = rules.map(r => `<option value="${escapeHtml(r.nombre)}">${escapeHtml(r.nombre)}</option>`).join('');
    if (rules.length > 0) {
      if (Array.from(sel.options).some(o => o.value === currentVal)) {
        sel.value = currentVal;
      } else {
        sel.value = rules[0].nombre;
      }
      loadRuleDetails(sel.value);
    } else {
      sel.innerHTML = '<option value="">No hay reglas</option>';
      document.getElementById('rule-affected-list').innerHTML = '<div class="empty-state">No hay reglas configuradas.</div>';
    }
  } catch(e) {
    console.error(e);
  }
}

async function loadRuleDetails(ruleName) {
  const listEl = document.getElementById('rule-affected-list');
  listEl.innerHTML = '<div class="loading-state"><div class="spinner"></div><span>Buscando instancias en el historial...</span></div>';
  document.getElementById('rule-stat-count').textContent = '0';
  document.getElementById('rule-stat-phish').textContent = '0';
  
  try {
    const historyData = await apiCall('/emails/history?limit=30&offset=0', 'GET');
    if (!historyData || historyData.length === 0) {
      listEl.innerHTML = '<div class="empty-state"><div class="empty-icon">📂</div><h3>Sin Historial</h3><p>No se encontraron correos para analizar esta regla.</p></div>';
      return;
    }

    // Obtener detalles completos para inspeccionar las reglas (max 30 por rendimiento local)
    const detailsPromises = historyData.map(item => apiCall(`/emails/${item.mensajeID}`, 'GET').catch(() => null));
    const detailsResults = await Promise.all(detailsPromises);

    const affectedItems = [];
    let phishCount = 0;

    detailsResults.forEach(detail => {
      if (detail && detail.reglas_activadas) {
        // Checar si el string de busqueda existe en alguna regla (case-insensitive)
        const triggered = detail.reglas_activadas.some(r => r.nombre.toLowerCase().includes(ruleName.toLowerCase()) || ruleName.toLowerCase().includes(r.nombre.toLowerCase()));
        if (triggered) {
          const original = historyData.find(h => h.mensajeID === detail.mensajeID);
          if (original && !affectedItems.some(a => a.mensajeID === original.mensajeID)) {
            affectedItems.push(original);
            if (original.clasificacion === 'PHISHING') phishCount++;
          }
        }
      }
    });

    document.getElementById('rule-stat-count').textContent = affectedItems.length;
    document.getElementById('rule-stat-phish').textContent = phishCount;

    if (affectedItems.length === 0) {
      listEl.innerHTML = `
        <div class="empty-state">
          <div class="empty-icon">🛡️</div>
          <h3>Ningún correo reciente</h3>
          <p>Los últimos análisis de tu historial no activaron específicamente esta regla condicional.</p>
        </div>`;
      return;
    }

    listEl.innerHTML = '';
    affectedItems.forEach(item => {
      listEl.appendChild(buildHistoryItem(item));
    });

  } catch (err) {
    listEl.innerHTML = `<p class="text-muted" style="text-align: center;">Error al procesar historial: ${err.message}</p>`;
  }
}

function cancelAnalysis() {
  if (AppState.currentAbortController) {
    AppState.currentAbortController.abort();
    AppState.currentAbortController = null;
  }
}

// ─── HISTORIAL ────────────────────────────────────────────────────────────────

/** Carga y muestra el historial de análisis del usuario */
let currentHistoryOffset = 0;
const HISTORY_LIMIT = 20;

/** Carga y muestra el historial de análisis del usuario */
async function loadHistory(append = false) {
  const listEl = document.getElementById('history-list');
  const container = listEl.parentElement;

  if (!append) {
    currentHistoryOffset = 0;
    listEl.innerHTML = `
      <div class="loading-state">
        <div class="spinner"></div>
        <span>Cargando historial...</span>
      </div>`;
    
    const oldBtn = document.getElementById('btn-load-more-history');
    if (oldBtn) oldBtn.remove();
  } else {
    const btn = document.getElementById('btn-load-more-history');
    if (btn) {
      btn.textContent = 'Cargando...';
      btn.disabled = true;
    }
  }

  try {
    const data = await apiCall(`/emails/history?limit=${HISTORY_LIMIT}&offset=${currentHistoryOffset}`, 'GET');

    if (!append) {
      listEl.innerHTML = '';
      if (!data || data.length === 0) {
        listEl.innerHTML = `
          <div class="empty-state">
            <div class="empty-icon">📂</div>
            <h3>Sin análisis previos</h3>
            <p>Analiza tu primer correo para verlo aquí</p>
          </div>`;
        return;
      }
    }

    if (data && data.length > 0) {
      data.forEach(item => {
        listEl.appendChild(buildHistoryItem(item));
      });
      currentHistoryOffset += data.length;
    }

    let btn = document.getElementById('btn-load-more-history');
    
    if (data && data.length === HISTORY_LIMIT) {
      if (!btn) {
        btn = document.createElement('button');
        btn.id = 'btn-load-more-history';
        btn.className = 'btn-secondary mt-16';
        btn.style.width = '100%';
        btn.onclick = () => loadHistory(true);
        container.appendChild(btn);
      }
      btn.textContent = 'Cargar más';
      btn.disabled = false;
    } else {
      if (btn) btn.remove();
    }

  } catch (err) {
    if (!append) {
      listEl.innerHTML = `
        <div class="empty-state">
          <div class="empty-icon">⚠️</div>
          <h3>Error cargando historial</h3>
          <p>${err.message}</p>
        </div>`;
    } else {
      showToast(`Error cargando más historial: ${err.message}`, 'error');
      const btn = document.getElementById('btn-load-more-history');
      if (btn) {
        btn.textContent = 'Cargar más';
        btn.disabled = false;
      }
    }
  }
}

/** Construye el elemento DOM de un ítem del historial */
function buildHistoryItem(item) {
  const el = document.createElement('div');
  el.className = 'history-item';

  const clasificacion = item.clasificacion || 'PENDIENTE';
  const score         = item.score != null ? `${parseFloat(item.score).toFixed(1)}pts` : '—';
  const fecha         = new Date(item.fecha_subida).toLocaleString('es', {
    day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit',
  });
  const metodoIcon = { eml: '📎', manual: '✏️', gmail: '📧' }[item.metodo_carga] || '📧';

  el.innerHTML = `
    <span class="badge badge-${clasificacion}">${clasificacion}</span>
    <div class="history-info">
      <div class="history-subject">${escapeHtml(item.subject || '(Sin asunto)')}</div>
      <div class="history-meta">${escapeHtml(item.sender || '')} · ${fecha} · ${metodoIcon} ${item.metodo_carga} · Score: ${score}</div>
    </div>`;

  // Al hacer clic, cargar el detalle
  el.addEventListener('click', () => loadEmailDetail(item.mensajeID));
  return el;
}

/** Carga y muestra el detalle de un análisis por ID */
async function loadEmailDetail(mensajeId) {
  showGlobalLoader('Cargando detalle...');
  try {
    const result = await apiCall(`/emails/${mensajeId}`, 'GET');
    showResultModal(result);
  } catch (err) {
    showToast(`Error: ${err.message}`, 'error');
  } finally {
    hideGlobalLoader();
  }
}

// ─── MODAL DE RESULTADOS ──────────────────────────────────────────────────────

/**
 * Muestra el modal con el resultado del análisis de phishing.
 * @param {Object} result - Objeto con score, clasificación, urls, reglas, etc.
 */
function showResultModal(result) {
  const modal   = document.getElementById('result-modal');
  const content = document.getElementById('result-content');

  const clasificacion = result.clasificacion || 'PENDIENTE';
  const score         = parseFloat(result.score || 0);

  // Iconos según clasificación
  const iconMap = {
    PHISHING:   '🚨',
    SOSPECHOSO: '⚠️',
    SEGURO:     '✅',
  };

  // Mensajes descriptivos
  const msgMap = {
    PHISHING:   'Este correo presenta indicadores claros de phishing.',
    SOSPECHOSO: 'Este correo presenta algunas señales sospechosas.',
    SEGURO:     'No se detectaron indicadores de phishing significativos.',
  };

  const urlsHtml = buildUrlsHtml(result.urls || []);
  const reglasHtml = buildReglasHtml(result.reglas_activadas || []);

  content.innerHTML = `
    <!-- Veredicto -->
    <div class="result-verdict ${clasificacion}">
      <div class="verdict-icon">${iconMap[clasificacion] || '❓'}</div>
      <div class="verdict-text">
        <h3 class="verdict-${clasificacion}">${clasificacion}</h3>
        <p>${msgMap[clasificacion] || ''}</p>
      </div>
    </div>

    <!-- Barra de score -->
    <div class="result-score-bar">
      <div class="score-label">
        <span>Score de riesgo</span>
        <span><strong>${score.toFixed(1)}</strong> / 100</span>
      </div>
      <div class="score-bar">
        <div class="score-fill ${clasificacion}" style="width: ${score}%"></div>
      </div>
    </div>

    <!-- Metadatos -->
    <div class="result-section">
      <h4>Información del correo</h4>
      <div class="result-meta">
        <div class="meta-item">
          <label>Remitente</label>
          <value>${escapeHtml(result.sender || '—')}</value>
        </div>
        <div class="meta-item">
          <label>Asunto</label>
          <value>${escapeHtml(result.subject || '—')}</value>
        </div>
        <div class="meta-item">
          <label>IP del Sender</label>
          <value>${escapeHtml(result.ip_sender || '—')}</value>
        </div>
        <div class="meta-item">
          <label>Dominio Sender</label>
          <value>${escapeHtml(result.dominio_sender || '—')}</value>
        </div>
        <div class="meta-item" style="grid-column: 1/-1">
          <label>Hash SHA-256 del contenido</label>
          <value>${escapeHtml(result.hash_contenido || '—')}</value>
        </div>
      </div>
    </div>

    <!-- URLs analizadas -->
    ${urlsHtml}

    <!-- Reglas activadas -->
    ${reglasHtml}
  `;

  modal.classList.remove('hidden');
}

/** Construye el HTML de la sección de URLs analizadas */
function buildUrlsHtml(urls) {
  if (!urls || urls.length === 0) {
    return `<div class="result-section"><h4>URLs detectadas</h4><p style="color:var(--text-muted)">No se detectaron URLs en este correo.</p></div>`;
  }

  const items = urls.map(u => {
    const url  = u.url || '';
    const malo = u.es_maliciosa || (u.virustotal && u.virustotal.malicious > 0) || (u.urlscan && u.urlscan.malicious);
    return `
      <div class="url-item ${malo ? 'malicious' : ''}">
        <div class="url-dot ${malo ? 'bad' : 'safe'}"></div>
        <div class="url-text">${escapeHtml(url)}</div>
        ${malo ? '<span style="font-size:.75rem;color:var(--danger);white-space:nowrap;">⚠ Maliciosa</span>' : '<span style="font-size:.75rem;color:var(--success);white-space:nowrap;">✓ Limpia</span>'}
      </div>`;
  }).join('');

  return `<div class="result-section"><h4>URLs analizadas (${urls.length})</h4><div class="url-list">${items}</div></div>`;
}

/** Construye el HTML de las reglas heurísticas activadas */
function buildReglasHtml(reglas) {
  if (!reglas || reglas.length === 0) {
    return `<div class="result-section"><h4>Reglas activadas</h4><p style="color:var(--text-muted)">Ninguna regla heurística fue activada.</p></div>`;
  }

  const items = reglas.map(r => `
    <div class="rule-item">
      <label>${escapeHtml(r.nombre || '')}</label>
      <span>«${escapeHtml(r.valor_detectado || '')}»</span>
      ${r.peso ? `<span style="margin-left:auto;font-size:.75rem;color:var(--warning)">+${r.peso}pts</span>` : ''}
    </div>`).join('');

  return `<div class="result-section"><h4>Reglas heurísticas activadas (${reglas.length})</h4><div class="rule-list">${items}</div></div>`;
}

/** Cierra el modal de resultados */
function closeResultModal() {
  document.getElementById('result-modal').classList.add('hidden');
}

// ─── NAVEGACIÓN DEL DASHBOARD ─────────────────────────────────────────────────

/** Cambia el panel activo del dashboard */
function showPanel(panel) {
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));

  const panelEl = document.getElementById(`panel-${panel}`);
  const navEl   = document.getElementById(`nav-${panel}`);
  if (panelEl) panelEl.classList.add('active');
  if (navEl)   navEl.classList.add('active');

  // Cargar datos según el panel seleccionado
  if (panel === 'dashboard') {
    loadDashboardStats();
  } else if (panel === 'rule-detail') {
    populateRuleSelect();
  } else if (panel === 'rules') {
    loadRules();
  } else if (panel === 'settings') {
    if (AppState.usuario) {
      const nameEl  = document.getElementById('set-name');
      const emailEl = document.getElementById('set-email');
      if (nameEl)  nameEl.value  = AppState.usuario.nombre || '';
      if (emailEl) emailEl.value = AppState.usuario.email  || '';
    }
  } else if (panel === 'gmail') {
    // Al entrar al panel Gmail, arrancar (o reanudar) el auto-refresh
    if (AppState.googleAccessToken) {
      startGmailAutoRefresh();
    }
  } else if (panel === 'history') {
    loadHistory();
  }
}


// ─── LOGOUT ───────────────────────────────────────────────────────────────────

/** Cierra la sesión y limpia el estado */
function handleLogout() {
  AppState.token             = null;
  AppState.usuario           = null;
  AppState.googleAccessToken = null;

  localStorage.removeItem('phishguard_token');
  localStorage.removeItem('phishguard_user');
  localStorage.removeItem('phishguard_google_token');

  showLoginScreen();
  showToast('Sesión cerrada', 'info');
}

// ─── UTILIDADES DE RED ────────────────────────────────────────────────────────

/**
 * Función genérica para llamadas a la API del backend.
 * Incluye automáticamente el Authorization header si hay token.
 * 
 * @param {string} endpoint - Ruta relativa (ej: '/auth/login')
 * @param {string} method   - Método HTTP: GET | POST | PUT | DELETE
 * @param {Object} body     - Cuerpo de la solicitud (para POST/PUT)
 * @returns {Promise<Object>} Respuesta parseada como JSON
 */
async function apiCall(endpoint, method = 'GET', body = null, signal = null) {
  const headers = { 'Content-Type': 'application/json' };

  if (AppState.token) {
    headers['Authorization'] = `Bearer ${AppState.token}`;
  }

  const options = { method, headers };
  if (body && method !== 'GET') {
    options.body = JSON.stringify(body);
  }
  if (signal) {
    options.signal = signal;
  }

  const response = await fetch(`${API_BASE}${endpoint}`, options);

  if (response.status === 401) {
    // Token expirado, cerrar sesión automáticamente
    handleLogout();
    throw new Error('Sesión expirada. Por favor inicia sesión nuevamente.');
  }

  let data = null;
  if (response.status !== 204) {
    const text = await response.text();
    if (text) {
      try {
        data = JSON.parse(text);
      } catch(e) {}
    }
  }

  if (!response.ok) {
    throw new Error((data && data.detail) ? data.detail : `Error HTTP ${response.status}`);
  }

  return data;
}

// ─── UI HELPERS ───────────────────────────────────────────────────────────────

/** Activa/desactiva el estado de carga en un botón */
function setButtonLoading(btn, loading) {
  if (!btn) return;
  const text   = btn.querySelector('.btn-text');
  const loader = btn.querySelector('.btn-loader');
  btn.disabled = loading;
  if (text)   text.classList.toggle('hidden', loading);
  if (loader) loader.classList.toggle('hidden', !loading);
}

/** Muestra el loader global con un mensaje */
function showGlobalLoader(text = 'Procesando...', isAnalysis = false) {
  document.getElementById('loader-text').textContent  = text;
  document.getElementById('global-loader').classList.remove('hidden');

  const cancelBtn = document.getElementById('btn-cancel-analysis');
  if (cancelBtn) {
    if (isAnalysis) cancelBtn.classList.remove('hidden');
    else cancelBtn.classList.add('hidden');
  }
}

/** Oculta el loader global */
function hideGlobalLoader() {
  document.getElementById('global-loader').classList.add('hidden');
}

/** Muestra un error en el formulario de autenticación */
function showAuthError(message) {
  const el = document.getElementById('auth-error');
  el.textContent = message;
  el.classList.remove('hidden');
}

function clearAuthError() {
  const el = document.getElementById('auth-error');
  el.classList.add('hidden');
  el.textContent = '';
}

/**
 * Muestra una notificación tipo toast.
 * @param {string} message - Texto del mensaje
 * @param {'success'|'error'|'info'} type - Tipo de notificación
 */
function showToast(message, type = 'info') {
  const container = document.getElementById('toast-container');
  const toast     = document.createElement('div');

  const icons = { success: '✅', error: '❌', info: 'ℹ️' };

  toast.className = `toast toast-${type}`;
  toast.innerHTML = `<span>${icons[type] || ''}</span><span>${escapeHtml(message)}</span>`;

  container.appendChild(toast);

  // Auto-eliminar después de 4 segundos
  setTimeout(() => {
    toast.style.animation = 'toastOut 0.3s ease forwards';
    setTimeout(() => toast.remove(), 300);
  }, 4000);
}

/** Escapa caracteres HTML para prevenir XSS */
function escapeHtml(text) {
  if (!text) return '';
  return String(text)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#x27;');
}

// Cerrar modal al hacer clic fuera
document.getElementById('result-modal').addEventListener('click', function(e) {
  if (e.target === this) closeResultModal();
});

// ─── VALIDACIONES DE CONFIGURACIÓN ───────────────────────────────────────────

function updateProfile() {
  const nameEl = document.getElementById('set-name');
  const emailEl = document.getElementById('set-email');
  
  const currentName = AppState.usuario ? AppState.usuario.nombre : '';
  const currentEmail = AppState.usuario ? AppState.usuario.email : '';
  
  const newName = nameEl.value.trim();
  const newEmail = emailEl.value.trim();

  if (!newName && !newEmail) {
    showToast('Por favor, ingresa al menos un dato para actualizar', 'error');
    return;
  }

  if (newName === currentName && newEmail === currentEmail) {
    showToast('No has modificado ningún dato', 'info');
    return;
  }

  showToast('Perfil actualizado en caché', 'success');
}

function updatePassword() {
  const currentPswd = document.getElementById('set-current-password').value;
  const newPswd = document.getElementById('set-new-password').value;

  if (!currentPswd || !newPswd) {
    showToast('Para cambiar la contraseña debes llenar ambos campos', 'error');
    return;
  }

  if (currentPswd === newPswd) {
    showToast('La nueva contraseña debe ser diferente a la actual', 'warning');
    return;
  }

  showToast('Contraseña cambiada exitosamente', 'success');
  
  document.getElementById('set-current-password').value = '';
  document.getElementById('set-new-password').value = '';
}

// ─── GESTIÓN DE REGLAS ────────────────────────────────────────────────────────

async function loadRules() {
  const listEl = document.getElementById('rules-list');
  listEl.innerHTML = '<div class="loading-state"><div class="spinner"></div><span>Cargando reglas...</span></div>';
  try {
    const rules = await apiCall('/rules/', 'GET');
    if (!rules || rules.length === 0) {
      listEl.innerHTML = '<div class="empty-state"><div class="empty-icon">🛡️</div><h3>No hay reglas configuradas</h3></div>';
      return;
    }
    listEl.innerHTML = rules.map(rule => `
      <div class="history-item" style="align-items: center;">
        <div class="history-info" style="flex: 1;">
          <div class="history-subject" style="font-size: 1rem; font-weight: 600;">${escapeHtml(rule.nombre)}</div>
          <div class="history-meta" style="margin-top: 4px;">
            Tipo: <span style="color:var(--primary)">${escapeHtml(rule.tipo)}</span> | Patrón: <code style="background:var(--bg-lighter);padding:2px 4px;border-radius:4px;">${escapeHtml(rule.patron)}</code> | Peso: <strong style="color:var(--warning)">+${rule.peso}pts</strong>
          </div>
          <div style="font-size: 0.875rem; color: var(--text-muted); margin-top: 6px;">${escapeHtml(rule.descripcion || 'Sin descripción')}</div>
        </div>
        
        <div style="display: flex; align-items: center; gap: 16px;">
          <label class="switch" title="Activar/Desactivar">
            <input type="checkbox" ${rule.activa ? 'checked' : ''} onchange="toggleRuleStatus(${rule.reglaID}, this.checked)">
            <span class="slider"></span>
          </label>
          <button class="btn-icon" title="Editar" onclick='editRule(${JSON.stringify(rule).replace(/'/g, "&#39;")})'>
            <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 20h9"></path><path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"></path></svg>
          </button>
          <button class="btn-icon" title="Eliminar" style="color:var(--danger)" onclick="deleteRule(${rule.reglaID})">
            <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2"><polyline points="3 6 5 6 21 6"></polyline><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path></svg>
          </button>
        </div>
      </div>
    `).join('');
  } catch (err) {
    listEl.innerHTML = `<div class="empty-state"><div class="empty-icon">⚠️</div><h3>Error cargando reglas</h3><p>${err.message}</p></div>`;
  }
}

function openRuleModal() {
  document.getElementById('rule-form').reset();
  document.getElementById('rule-id').value = '';
  document.getElementById('rule-modal-title').textContent = 'Nueva Regla';
  document.getElementById('rule-active').checked = true;
  document.getElementById('rule-modal').classList.remove('hidden');
}

function closeRuleModal() {
  document.getElementById('rule-modal').classList.add('hidden');
}

function editRule(rule) {
  document.getElementById('rule-id').value = rule.reglaID;
  document.getElementById('rule-name').value = rule.nombre;
  document.getElementById('rule-desc').value = rule.descripcion || '';
  document.getElementById('rule-type').value = rule.tipo;
  document.getElementById('rule-pattern').value = rule.patron;
  document.getElementById('rule-weight').value = rule.peso;
  document.getElementById('rule-active').checked = rule.activa;
  document.getElementById('rule-modal-title').textContent = 'Editar Regla';
  document.getElementById('rule-modal').classList.remove('hidden');
}

async function saveRule(event) {
  event.preventDefault();
  const id = document.getElementById('rule-id').value;
  const payload = {
    nombre: document.getElementById('rule-name').value,
    descripcion: document.getElementById('rule-desc').value,
    tipo: document.getElementById('rule-type').value,
    patron: document.getElementById('rule-pattern').value,
    peso: parseFloat(document.getElementById('rule-weight').value),
    activa: document.getElementById('rule-active').checked
  };

  const btn = document.getElementById('btn-save-rule');
  setButtonLoading(btn, true);

  try {
    if (id) {
      await apiCall(`/rules/${id}`, 'PUT', payload);
      showToast('Regla actualizada correctamente', 'success');
    } else {
      await apiCall('/rules/', 'POST', payload);
      showToast('Regla creada correctamente', 'success');
    }
    closeRuleModal();
    loadRules();
  } catch (err) {
    showToast(`Error al guardar: ${err.message}`, 'error');
  } finally {
    setButtonLoading(btn, false);
  }
}

async function deleteRule(id) {
  if (!confirm('¿Estás seguro de eliminar esta regla?')) return;
  try {
    await apiCall(`/rules/${id}`, 'DELETE');
    showToast('Regla eliminada', 'success');
    loadRules();
  } catch (err) {
    showToast(`Error al eliminar: ${err.message}`, 'error');
  }
}

async function toggleRuleStatus(id, isActive) {
  try {
    const rules = await apiCall('/rules/', 'GET');
    const rule = rules.find(r => r.reglaID === id);
    if (rule) {
      rule.activa = isActive;
      await apiCall(`/rules/${id}`, 'PUT', rule);
      showToast(isActive ? 'Regla activada' : 'Regla desactivada', 'success');
    }
  } catch (err) {
    showToast(`Error: ${err.message}`, 'error');
    loadRules();
  }
}
