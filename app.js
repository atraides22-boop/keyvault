/**
 * KeyVault - Gestor de Contraseñas PWA Cifrado Local
 * Cifrado AES-GCM 256 bits + PBKDF2 WebCrypto API
 */

(function() {
  'use strict';

  // --- ESTADO GLOBAL DE LA APLICACIÓN ---
  const STORAGE_KEY = 'KEYVAULT_ENCRYPTED_VAULT_V1';
  let activeMasterKey = null; // Guardado solo en memoria mientras la sesión está abierta
  let currentVault = [];      // Arreglo desprotegido de entradas en memoria

  // DOM Elements
  const setupScreen = document.getElementById('setup-screen');
  const unlockScreen = document.getElementById('unlock-screen');
  const appScreen = document.getElementById('app-screen');
  
  const setupForm = document.getElementById('setup-form');
  const setupPassword = document.getElementById('setup-password');
  const setupPasswordConfirm = document.getElementById('setup-password-confirm');
  const setupStrengthBar = document.getElementById('setup-strength-bar');

  const unlockForm = document.getElementById('unlock-form');
  const unlockPassword = document.getElementById('unlock-password');

  const passwordList = document.getElementById('password-list');
  const emptyState = document.getElementById('empty-state');
  const searchInput = document.getElementById('search-input');
  const entriesCount = document.getElementById('entries-count');
  
  const openAddBtn = document.getElementById('open-add-btn');
  const fabAddBtn = document.getElementById('fab-add-btn');
  const lockBtn = document.getElementById('lock-btn');
  const pwaInstallBtn = document.getElementById('pwa-install-btn');

  // Modal Elements
  const entryModal = document.getElementById('entry-modal');
  const entryForm = document.getElementById('entry-form');
  const entryModalTitle = document.getElementById('entry-modal-title');
  const entryId = document.getElementById('entry-id');
  const entrySite = document.getElementById('entry-site');
  const entryUser = document.getElementById('entry-user');
  const entryPassword = document.getElementById('entry-password');
  const entryNotes = document.getElementById('entry-notes');
  const entryStrengthBar = document.getElementById('entry-strength-bar');
  const quickGenerateBtn = document.getElementById('quick-generate-btn');

  const generatorModal = document.getElementById('generator-modal');
  const generatorModalBtn = document.getElementById('generator-modal-btn');
  const genOutput = document.getElementById('gen-output');
  const genCopyBtn = document.getElementById('gen-copy-btn');
  const genRefreshBtn = document.getElementById('gen-refresh-btn');
  const genLength = document.getElementById('gen-length');
  const genLengthVal = document.getElementById('gen-length-val');
  const genUpper = document.getElementById('gen-upper');
  const genLower = document.getElementById('gen-lower');
  const genNums = document.getElementById('gen-nums');
  const genSyms = document.getElementById('gen-syms');
  const genUseBtn = document.getElementById('gen-use-btn');

  const backupModal = document.getElementById('backup-modal');
  const backupModalBtn = document.getElementById('backup-modal-btn');
  const exportBtn = document.getElementById('export-btn');
  const importBtn = document.getElementById('import-btn');
  const importFileInput = document.getElementById('import-file-input');

  let deferredPwaPrompt = null;
  let targetPasswordInputForGenerator = null;

  // --- BLOQUEO AUTOMÁTICO POR INACTIVIDAD (5 MINUTOS) ---
  const INACTIVITY_TIMEOUT_MS = 5 * 60 * 1000;    // 5 minutos (300,000 ms)
  const WARNING_THRESHOLD_MS = 4.5 * 60 * 1000;   // 4 min 30 s (270,000 ms)
  let lastActivityTime = Date.now();
  let autolockInterval = null;
  let isAutolockWarningVisible = false;

  const autolockWarning = document.getElementById('autolock-warning');
  const autolockCountdown = document.getElementById('autolock-countdown');
  const autolockStayBtn = document.getElementById('autolock-stay-btn');

  function resetInactivityTimer() {
    lastActivityTime = Date.now();
    if (isAutolockWarningVisible) {
      hideAutolockWarning();
    }
  }

  function hideAutolockWarning() {
    if (autolockWarning) {
      autolockWarning.style.display = 'none';
    }
    isAutolockWarningVisible = false;
  }

  function startAutolockMonitor() {
    stopAutolockMonitor();
    lastActivityTime = Date.now();
    
    ['mousemove', 'keydown', 'mousedown', 'touchstart', 'scroll', 'click'].forEach(evt => {
      window.addEventListener(evt, resetInactivityTimer, { passive: true });
    });

    autolockInterval = setInterval(checkInactivity, 1000);
  }

  function stopAutolockMonitor() {
    if (autolockInterval) {
      clearInterval(autolockInterval);
      autolockInterval = null;
    }
    ['mousemove', 'keydown', 'mousedown', 'touchstart', 'scroll', 'click'].forEach(evt => {
      window.removeEventListener(evt, resetInactivityTimer);
    });
    hideAutolockWarning();
  }

  function checkInactivity() {
    if (!activeMasterKey) {
      stopAutolockMonitor();
      return;
    }

    const elapsed = Date.now() - lastActivityTime;

    if (elapsed >= INACTIVITY_TIMEOUT_MS) {
      stopAutolockMonitor();
      activeMasterKey = null;
      currentVault = [];
      showToast('🔒 Bóveda bloqueada por inactividad (5 min)', 'warning');
      showScreen('unlock');
    } else if (elapsed >= WARNING_THRESHOLD_MS) {
      const remainingSec = Math.ceil((INACTIVITY_TIMEOUT_MS - elapsed) / 1000);
      if (autolockCountdown) {
        autolockCountdown.textContent = remainingSec;
      }
      if (!isAutolockWarningVisible && autolockWarning) {
        autolockWarning.style.display = 'block';
        isAutolockWarningVisible = true;
      }
    }
  }

  if (autolockStayBtn) {
    autolockStayBtn.addEventListener('click', resetInactivityTimer);
  }

  // --- HELPERS CRIPTOGRÁFICOS (WebCrypto API) ---

  function arrayBufferToBase64(buffer) {
    let binary = '';
    const bytes = new Uint8Array(buffer);
    for (let i = 0; i < bytes.byteLength; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
  }

  function base64ToArrayBuffer(base64) {
    const binaryString = atob(base64);
    const bytes = new Uint8Array(binaryString.length);
    for (let i = 0; i < binaryString.length; i++) {
      bytes[i] = binaryString.charCodeAt(i);
    }
    return bytes.buffer;
  }

  // Derivación PBKDF2 (600,000 iteraciones SHA-256)
  async function deriveMasterKey(passwordStr, saltUint8Array) {
    const encoder = new TextEncoder();
    const rawPasswordKey = await crypto.subtle.importKey(
      'raw',
      encoder.encode(passwordStr),
      'PBKDF2',
      false,
      ['deriveKey']
    );

    return await crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: saltUint8Array,
        iterations: 600000,
        hash: 'SHA-256'
      },
      rawPasswordKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  // Cifrado de datos JSON con AES-GCM
  async function encryptData(dataObj, aesKey) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const encoder = new TextEncoder();
    const encodedData = encoder.encode(JSON.stringify(dataObj));

    const ciphertextBuffer = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: iv },
      aesKey,
      encodedData
    );

    return {
      iv: arrayBufferToBase64(iv),
      ciphertext: arrayBufferToBase64(ciphertextBuffer)
    };
  }

  // Descifrado de datos JSON con AES-GCM
  async function decryptData(ivBase64, ciphertextBase64, aesKey) {
    const iv = new Uint8Array(base64ToArrayBuffer(ivBase64));
    const ciphertext = base64ToArrayBuffer(ciphertextBase64);

    const decryptedBuffer = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: iv },
      aesKey,
      ciphertext
    );

    const decoder = new TextDecoder();
    const jsonString = decoder.decode(decryptedBuffer);
    return JSON.parse(jsonString);
  }

  // --- GESTIÓN DEL ALMACENAMIENTO Y BÓVEDA ---

  function getStoredPayload() {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return null;
    try {
      return JSON.parse(raw);
    } catch (e) {
      return null;
    }
  }

  async function saveVaultToStorage() {
    if (!activeMasterKey) return;
    const stored = getStoredPayload();
    if (!stored) return;

    const encryptedVault = await encryptData(currentVault, activeMasterKey);
    const updatedStoragePayload = {
      ...stored,
      iv: encryptedVault.iv,
      ciphertext: encryptedVault.ciphertext,
      updatedAt: new Date().toISOString()
    };

    localStorage.setItem(STORAGE_KEY, JSON.stringify(updatedStoragePayload));
  }

  // --- FLUJO DE INICIALIZACIÓN ---

  async function initApp() {
    const stored = getStoredPayload();
    if (!stored) {
      showScreen('setup');
    } else {
      showScreen('unlock');
    }
    
    setupEventListeners();
    initPasswordVisibilityToggles();
    registerServiceWorker();
  }

  function showScreen(name) {
    setupScreen.style.display = name === 'setup' ? 'flex' : 'none';
    unlockScreen.style.display = name === 'unlock' ? 'flex' : 'none';
    appScreen.style.display = name === 'app' ? 'block' : 'none';
    fabAddBtn.style.display = name === 'app' ? 'flex' : 'none';

    if (name === 'app') {
      startAutolockMonitor();
    } else {
      stopAutolockMonitor();
    }
  }

  // --- EVENTOS DE AUTENTICACIÓN Y REGISTRO ---

  setupForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const pass = setupPassword.value;
    const passConf = setupPasswordConfirm.value;

    if (pass.length < 6) {
      showToast('La contraseña maestra debe tener al menos 6 caracteres', 'danger');
      return;
    }

    if (pass !== passConf) {
      showToast('Las contraseñas maestras no coinciden', 'danger');
      return;
    }

    try {
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const key = await deriveMasterKey(pass, salt);

      // Cifrado de verificación para validar desbloqueos posteriores
      const verificationObj = { check: 'KEYVAULT_VALID_SESSION' };
      const encryptedVerification = await encryptData(verificationObj, key);

      // Cifrado de bóveda inicial vacía
      const initialVault = [];
      const encryptedVault = await encryptData(initialVault, key);

      const storagePayload = {
        salt: arrayBufferToBase64(salt),
        verificationIv: encryptedVerification.iv,
        verificationCiphertext: encryptedVerification.ciphertext,
        iv: encryptedVault.iv,
        ciphertext: encryptedVault.ciphertext,
        createdAt: new Date().toISOString()
      };

      localStorage.setItem(STORAGE_KEY, JSON.stringify(storagePayload));
      
      activeMasterKey = key;
      currentVault = initialVault;
      
      showToast('¡Bóveda creada exitosamente!', 'success');
      renderVault();
      showScreen('app');
    } catch (err) {
      console.error(err);
      showToast('Error al crear la bóveda', 'danger');
    }
  });

  unlockForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const pass = unlockPassword.value;
    const stored = getStoredPayload();

    if (!stored) {
      showScreen('setup');
      return;
    }

    try {
      const salt = new Uint8Array(base64ToArrayBuffer(stored.salt));
      const key = await deriveMasterKey(pass, salt);

      // Probar descifrado de verificación
      const verification = await decryptData(stored.verificationIv, stored.verificationCiphertext, key);
      if (verification && verification.check === 'KEYVAULT_VALID_SESSION') {
        // Descifrar la bóveda completa
        currentVault = await decryptData(stored.iv, stored.ciphertext, key);
        activeMasterKey = key;
        unlockPassword.value = '';
        
        showToast('Bóveda desbloqueada', 'success');
        renderVault();
        showScreen('app');
      } else {
        showToast('Contraseña maestra incorrecta', 'danger');
      }
    } catch (err) {
      console.error(err);
      showToast('Contraseña maestra incorrecta o datos corruptos', 'danger');
    }
  });

  lockBtn.addEventListener('click', () => {
    activeMasterKey = null;
    currentVault = [];
    showToast('Bóveda bloqueada', 'success');
    showScreen('unlock');
  });

  // --- GESTIÓN DE ENTRADAS (AÑADIR, EDITAR, BORRAR, COPIAR, BUSCAR) ---

  function renderVault(filterText = '') {
    passwordList.innerHTML = '';
    const query = filterText.trim().toLowerCase();

    const filtered = currentVault.filter(entry => {
      return entry.site.toLowerCase().includes(query) || 
             entry.user.toLowerCase().includes(query) ||
             (entry.notes && entry.notes.toLowerCase().includes(query));
    });

    entriesCount.textContent = currentVault.length;

    if (filtered.length === 0) {
      emptyState.style.display = 'block';
      return;
    }

    emptyState.style.display = 'none';

    filtered.forEach(entry => {
      const card = document.createElement('div');
      card.className = 'password-card';

      const initial = (entry.site || '?').charAt(0).toUpperCase();
      const color = getDeterministicColor(entry.site);

      card.innerHTML = `
        <div class="card-main">
          <div class="site-icon" style="background: ${color};">
            ${escapeHtml(initial)}
          </div>
          <div class="site-details">
            <div class="site-title" title="${escapeHtml(entry.site)}">${escapeHtml(entry.site)}</div>
            <div class="site-user" title="${escapeHtml(entry.user)}">
              <svg width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M16 7a4 4 0 11-8 0 4 4 0 018 0zM12 14a7 7 0 00-7 7h14a7 7 0 00-7-7z"/></svg>
              ${escapeHtml(entry.user)}
            </div>
          </div>
        </div>

        <div class="card-actions">
          <button class="action-btn action-btn-copy-user" data-id="${entry.id}" title="Copiar Usuario">
            <svg width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M16 7a4 4 0 11-8 0 4 4 0 018 0zM12 14a7 7 0 00-7 7h14a7 7 0 00-7-7z"/></svg>
            Usuario
          </button>
          <button class="action-btn action-btn-copy-pwd" data-id="${entry.id}" title="Copiar Contraseña">
            <svg width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2m-6 12h8a2 2 0 002-2v-8a2 2 0 00-2-2h-8a2 2 0 00-2 2v8a2 2 0 002 2z"/></svg>
            Contraseña
          </button>
          <button class="btn-icon action-btn-edit" data-id="${entry.id}" title="Editar Entrada">
            <svg width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M11 5H6a2 2 0 00-2 2v11a2 2 0 002 2h11a2 2 0 002-2v-5m-1.414-9.414a2 2 0 112.828 2.828L11.828 15H9v-2.828l8.586-8.586z"/></svg>
          </button>
          <button class="btn-icon action-btn-delete" data-id="${entry.id}" title="Borrar Entrada">
            <svg width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16"/></svg>
          </button>
        </div>
      `;

      passwordList.appendChild(card);
    });

    // Event listeners para botones de tarjetas
    passwordList.querySelectorAll('.action-btn-copy-user').forEach(btn => {
      btn.addEventListener('click', () => {
        const id = btn.getAttribute('data-id');
        const entry = currentVault.find(e => e.id === id);
        if (entry) copyToClipboard(entry.user, '¡Usuario copiado!');
      });
    });

    passwordList.querySelectorAll('.action-btn-copy-pwd').forEach(btn => {
      btn.addEventListener('click', () => {
        const id = btn.getAttribute('data-id');
        const entry = currentVault.find(e => e.id === id);
        if (entry) copyToClipboard(entry.password, '¡Contraseña copiada!');
      });
    });

    passwordList.querySelectorAll('.action-btn-edit').forEach(btn => {
      btn.addEventListener('click', () => {
        const id = btn.getAttribute('data-id');
        openEditEntryModal(id);
      });
    });

    passwordList.querySelectorAll('.action-btn-delete').forEach(btn => {
      btn.addEventListener('click', () => {
        const id = btn.getAttribute('data-id');
        deleteEntry(id);
      });
    });
  }

  // Búsqueda instantánea
  searchInput.addEventListener('input', (e) => {
    renderVault(e.target.value);
  });

  // Abrir Modal Añadir
  openAddBtn.addEventListener('click', openAddEntryModal);
  fabAddBtn.addEventListener('click', openAddEntryModal);

  function openAddEntryModal() {
    entryForm.reset();
    entryId.value = '';
    entryModalTitle.textContent = 'Añadir Contraseña';
    updateStrengthMeter('', entryStrengthBar);
    openModal('entry-modal');
  }

  function openEditEntryModal(id) {
    const entry = currentVault.find(e => e.id === id);
    if (!entry) return;

    entryId.value = entry.id;
    entrySite.value = entry.site;
    entryUser.value = entry.user;
    entryPassword.value = entry.password;
    entryNotes.value = entry.notes || '';

    entryModalTitle.textContent = 'Editar Contraseña';
    updateStrengthMeter(entry.password, entryStrengthBar);
    openModal('entry-modal');
  }

  entryForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const id = entryId.value;
    const site = entrySite.value.trim();
    const user = entryUser.value.trim();
    const password = entryPassword.value;
    const notes = entryNotes.value.trim();

    if (!site || !user || !password) {
      showToast('Por favor completa todos los campos obligatorios', 'danger');
      return;
    }

    if (id) {
      // Modificar existente
      const index = currentVault.findIndex(e => e.id === id);
      if (index !== -1) {
        currentVault[index] = {
          ...currentVault[index],
          site,
          user,
          password,
          notes,
          updatedAt: new Date().toISOString()
        };
      }
    } else {
      // Crear nueva entrada
      const newEntry = {
        id: crypto.randomUUID ? crypto.randomUUID() : 'id_' + Date.now() + '_' + Math.random().toString(36).substr(2, 9),
        site,
        user,
        password,
        notes,
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString()
      };
      currentVault.unshift(newEntry);
    }

    await saveVaultToStorage();
    renderVault(searchInput.value);
    closeModal('entry-modal');
    showToast(id ? 'Entrada actualizada' : 'Entrada guardada de forma segura', 'success');
  });

  async function deleteEntry(id) {
    const entry = currentVault.find(e => e.id === id);
    if (!entry) return;

    if (confirm(`¿Estás seguro de que deseas eliminar la entrada para "${entry.site}"?`)) {
      currentVault = currentVault.filter(e => e.id !== id);
      await saveVaultToStorage();
      renderVault(searchInput.value);
      showToast('Entrada eliminada', 'success');
    }
  }

  // --- GENERADOR DE CONTRASEÑAS ---

  generatorModalBtn.addEventListener('click', () => {
    targetPasswordInputForGenerator = null;
    genUseBtn.style.display = 'none';
    generateRandomPassword();
    openModal('generator-modal');
  });

  quickGenerateBtn.addEventListener('click', () => {
    targetPasswordInputForGenerator = entryPassword;
    genUseBtn.style.display = 'inline-flex';
    generateRandomPassword();
    openModal('generator-modal');
  });

  genRefreshBtn.addEventListener('click', generateRandomPassword);
  genLength.addEventListener('input', () => {
    genLengthVal.textContent = genLength.value;
    generateRandomPassword();
  });

  [genUpper, genLower, genNums, genSyms].forEach(cb => {
    cb.addEventListener('change', generateRandomPassword);
  });

  function generateRandomPassword() {
    const length = parseInt(genLength.value, 10);
    const upper = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    const lower = 'abcdefghijklmnopqrstuvwxyz';
    const nums = '0123456789';
    const syms = '!@#$%^&*()_+-=[]{}|;:,.<>?';

    let validChars = '';
    if (genUpper.checked) validChars += upper;
    if (genLower.checked) validChars += lower;
    if (genNums.checked) validChars += nums;
    if (genSyms.checked) validChars += syms;

    if (!validChars) {
      genOutput.textContent = 'Selecciona al menos una opción';
      return;
    }

    const randomValues = new Uint32Array(length);
    crypto.getRandomValues(randomValues);

    let password = '';
    for (let i = 0; i < length; i++) {
      password += validChars[randomValues[i] % validChars.length];
    }

    genOutput.textContent = password;
  }

  genCopyBtn.addEventListener('click', () => {
    if (genOutput.textContent && genOutput.textContent !== 'Selecciona al menos una opción') {
      copyToClipboard(genOutput.textContent, '¡Contraseña generada copiada!');
    }
  });

  genUseBtn.addEventListener('click', () => {
    if (targetPasswordInputForGenerator && genOutput.textContent) {
      targetPasswordInputForGenerator.value = genOutput.textContent;
      updateStrengthMeter(genOutput.textContent, entryStrengthBar);
      closeModal('generator-modal');
      showToast('Contraseña aplicada al formulario', 'success');
    }
  });

  // --- COPIA DE SEGURIDAD (EXPORTAR E IMPORTAR) ---

  backupModalBtn.addEventListener('click', () => {
    openModal('backup-modal');
  });

  exportBtn.addEventListener('click', () => {
    const stored = getStoredPayload();
    if (!stored) {
      showToast('No hay datos para exportar', 'danger');
      return;
    }

    const jsonStr = JSON.stringify(stored, null, 2);
    const blob = new Blob([jsonStr], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `keyvault-backup-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);

    showToast('Copia de seguridad exportada', 'success');
  });

  importBtn.addEventListener('click', () => {
    importFileInput.click();
  });

  importFileInput.addEventListener('change', (e) => {
    const file = e.target.files[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = async (event) => {
      try {
        const payload = JSON.parse(event.target.result);
        if (!payload.salt || !payload.iv || !payload.ciphertext || !payload.verificationIv) {
          throw new Error('Formato de copia de seguridad no válido');
        }

        if (confirm('Importar esta copia de seguridad reemplazará la bóveda cifrada local. ¿Deseas continuar?')) {
          localStorage.setItem(STORAGE_KEY, JSON.stringify(payload));
          activeMasterKey = null;
          currentVault = [];
          closeModal('backup-modal');
          showToast('Copia importada con éxito. Por favor desbloquea con la contraseña maestra correspondiente.', 'success');
          showScreen('unlock');
        }
      } catch (err) {
        console.error(err);
        showToast('Error al importar: El archivo no es válido o está corrupto', 'danger');
      }
    };
    reader.readAsText(file);
    importFileInput.value = '';
  });

  // --- MEDIDOR DE FORTALEZA DE CONTRASEÑA ---

  setupPassword.addEventListener('input', (e) => {
    updateStrengthMeter(e.target.value, setupStrengthBar);
  });

  entryPassword.addEventListener('input', (e) => {
    updateStrengthMeter(e.target.value, entryStrengthBar);
  });

  function updateStrengthMeter(password, barElement) {
    if (!barElement) return;
    let score = 0;
    if (!password) {
      barElement.style.width = '0%';
      return;
    }

    if (password.length >= 8) score += 25;
    if (password.length >= 12) score += 25;
    if (/[A-Z]/.test(password) && /[a-z]/.test(password)) score += 20;
    if (/[0-9]/.test(password)) score += 15;
    if (/[^A-Za-z0-9]/.test(password)) score += 15;

    barElement.style.width = `${score}%`;
    if (score < 40) {
      barElement.style.backgroundColor = 'var(--danger)';
    } else if (score < 75) {
      barElement.style.backgroundColor = 'var(--warning)';
    } else {
      barElement.style.backgroundColor = 'var(--success)';
    }
  }

  // --- VISIBILIDAD DE CONTRASEÑA (MOSTRAR/OCULTAR Y OJO) ---

  function initPasswordVisibilityToggles() {
    document.querySelectorAll('.toggle-visibility-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        const targetId = btn.getAttribute('data-target');
        const input = document.getElementById(targetId);
        if (!input) return;

        if (input.type === 'password') {
          input.type = 'text';
          btn.innerHTML = `<svg width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M13.875 18.825A10.05 10.05 0 0112 19c-7 0-11-8-11-8a18.45 18.45 0 015.06-5.94M9.9 4.24A9.12 9.12 0 0112 4c7 0 11 8 11 8a18.5 18.5 0 01-2.16 3.19m-6.72-1.07a3 3 0 11-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/></svg>`;
        } else {
          input.type = 'password';
          btn.innerHTML = `<svg width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>`;
        }
      });
    });
  }

  // --- MODALES (APERTURA / CIERRE) ---

  function openModal(id) {
    const modal = document.getElementById(id);
    if (modal) modal.classList.add('active');
  }

  function closeModal(id) {
    const modal = document.getElementById(id);
    if (modal) modal.classList.remove('active');
  }

  function setupEventListeners() {
    document.querySelectorAll('[data-close]').forEach(btn => {
      btn.addEventListener('click', () => {
        const targetId = btn.getAttribute('data-close');
        closeModal(targetId);
      });
    });

    document.querySelectorAll('.modal-overlay').forEach(overlay => {
      overlay.addEventListener('click', (e) => {
        if (e.target === overlay) {
          overlay.classList.remove('active');
        }
      });
    });
  }

  // --- UTILDADES DE UI & PORTAPAPELES ---

  function copyToClipboard(text, successMessage) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(() => {
        showToast(successMessage, 'success');
      }).catch(() => {
        fallbackCopyTextToClipboard(text, successMessage);
      });
    } else {
      fallbackCopyTextToClipboard(text, successMessage);
    }
  }

  function fallbackCopyTextToClipboard(text, successMessage) {
    const textArea = document.createElement('textarea');
    textArea.value = text;
    textArea.style.position = 'fixed';
    textArea.style.top = '0';
    textArea.style.left = '0';
    document.body.appendChild(textArea);
    textArea.focus();
    textArea.select();

    try {
      document.execCommand('copy');
      showToast(successMessage, 'success');
    } catch (err) {
      showToast('Error al copiar', 'danger');
    }

    document.body.removeChild(textArea);
  }

  function showToast(message, type = 'info') {
    const container = document.getElementById('toast-container');
    const toast = document.createElement('div');
    toast.className = `toast toast-${type}`;
    toast.textContent = message;

    container.appendChild(toast);

    setTimeout(() => {
      toast.style.opacity = '0';
      toast.style.transform = 'translate(-50%, -10px)';
      toast.style.transition = 'all 0.3s ease';
      setTimeout(() => toast.remove(), 300);
    }, 2800);
  }

  function escapeHtml(str) {
    if (!str) return '';
    return str.replace(/[&<>"']/g, function(m) {
      return {
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#039;'
      }[m];
    });
  }

  function getDeterministicColor(stringInput) {
    let hash = 0;
    if (!stringInput || stringInput.length === 0) return '#6366f1';
    for (let i = 0; i < stringInput.length; i++) {
      hash = stringInput.charCodeAt(i) + ((hash << 5) - hash);
    }
    const colors = [
      '#6366f1', '#8b5cf6', '#ec4899', '#f43f5e',
      '#10b981', '#06b6d4', '#3b82f6', '#f59e0b',
      '#14b8a6', '#a855f7'
    ];
    return colors[Math.abs(hash) % colors.length];
  }

  // --- SERVICE WORKER & SOPORTE PWA ---

  function registerServiceWorker() {
    if ('serviceWorker' in navigator) {
      navigator.serviceWorker.register('sw.js')
        .then(() => console.log('Service Worker registrado correctamente'))
        .catch(err => console.error('Error en Service Worker:', err));
    }

    window.addEventListener('beforeinstallprompt', (e) => {
      e.preventDefault();
      deferredPwaPrompt = e;
      pwaInstallBtn.style.display = 'inline-flex';
    });

    pwaInstallBtn.addEventListener('click', () => {
      if (deferredPwaPrompt) {
        deferredPwaPrompt.prompt();
        deferredPwaPrompt.userChoice.then((choiceResult) => {
          if (choiceResult.outcome === 'accepted') {
            showToast('¡Gracias por instalar KeyVault!', 'success');
          }
          deferredPwaPrompt = null;
          pwaInstallBtn.style.display = 'none';
        });
      }
    });
  }

  // Inicializar al cargar la página
  document.addEventListener('DOMContentLoaded', initApp);

})();
