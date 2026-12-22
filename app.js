import { deriveKey, deriveAuthToken, encrypt, decrypt, randomBytes, toBase64, fromBase64 } from "./crypto.js";
import { getItem, setItem, deleteItem } from "./storage.js";
import * as remote from "./sync.js";

const $ = (id) => document.getElementById(id);
const AUTH = $("auth-screen");
const VAULT = $("vault-screen");
const AUTH_FORM = $("auth-form");
const MASTER = $("master-password");
const CONFIRM = $("confirm-password");
const CONFIRM_WRAP = $("confirm-wrap");
const AUTH_TITLE = $("auth-title");
const AUTH_DESC = $("auth-description");
const AUTH_SUBMIT = $("auth-submit");
const AUTH_ERROR = $("auth-error");
const ENTRY_DIALOG = $("entry-dialog");
const GENERATOR_DIALOG = $("generator-dialog");
const USERNAME = $("username");
const AUTH_TOGGLE = $("auth-toggle");

let sessionKey = null;
let currentUser = null;
let authToken = null;
let vaultVersion = 0;
let readOnly = false;
let offlineReason = "";
let snapshot = "[]";
let knownUsers = [];
let lastUserName = "";
let entries = [];
let isFirstSetup = false;
let idleTimer = null;
let toastTimer = null;
const AUTO_LOCK_MS = 5 * 60 * 1000;
const COMMON_PASSWORDS = new Set(["password123456", "123456789012", "qwerty123456", "admin123456", "contraseña123"]);

function updateMasterStrength() {
  const box = $("master-strength"), value = MASTER.value;
  box.classList.toggle("hidden", !isFirstSetup || !value);
  let score = 0;
  if (value.length >= 12) score++;
  if (value.length >= 16) score++;
  if (/[a-z]/.test(value) && /[A-Z]/.test(value)) score++;
  if (/\d/.test(value) || /[^a-zA-Z0-9]/.test(value)) score++;
  if (COMMON_PASSWORDS.has(value.toLowerCase())) score = 0;
  const labels = ["Muy débil", "Débil", "Aceptable", "Buena", "Excelente"];
  box.dataset.score = score;
  box.querySelector("small").textContent = COMMON_PASSWORDS.has(value.toLowerCase()) ? "Evita contraseñas comunes." : `${labels[score]} · ${value.length} caracteres`;
}
MASTER.addEventListener("input", updateMasterStrength);

function showToast(message) {
  const toast = $("toast");
  toast.textContent = message;
  toast.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove("show"), 2600);
}

function showError(element, message) {
  element.textContent = message;
  element.classList.remove("hidden");
}
function clearError(element) {
  element.textContent = "";
  element.classList.add("hidden");
}

const USERNAME_RE = /^[\p{L}\p{N}._-]{3,40}$/u;
const BACKUP_FORMAT = "PassVault encrypted backup";
const normalizeUser = (value = "") => value.trim().normalize("NFC").toLowerCase();
const userKey = (user, name) => `u:${user}:${name}`;
const loadUsers = async () => (await getItem("users")) || [];

// Migra la bóveda de la versión anterior (una sola, sin usuario) al usuario "principal".
async function migrateLegacyVault() {
  const legacySalt = await getItem("salt");
  if (!legacySalt) return;
  const legacyVerifier = await getItem("verifier");
  if (!legacyVerifier) return;
  const users = await loadUsers();
  if (users.includes("principal")) return;
  const legacyEntries = await getItem("entries");
  await setItem(userKey("principal", "salt"), legacySalt);
  await setItem(userKey("principal", "verifier"), legacyVerifier);
  if (legacyEntries) await setItem(userKey("principal", "entries"), legacyEntries);
  await setItem("users", [...users, "principal"]);
  await deleteItem("salt"); await deleteItem("verifier"); await deleteItem("entries");
}

function updateAuthMode(firstSetup, hasUsers = true) {
  isFirstSetup = firstSetup;
  CONFIRM_WRAP.classList.toggle("hidden", !firstSetup);
  AUTH_TOGGLE.classList.toggle("hidden", !hasUsers);
  AUTH_TOGGLE.textContent = firstSetup ? "Ya tengo un usuario · Iniciar sesión" : "Crear un usuario nuevo";
  AUTH_TITLE.textContent = firstSetup ? "Crea tu bóveda segura." : "Bienvenido de nuevo.";
  AUTH_DESC.textContent = firstSetup
    ? "Elige un usuario y una contraseña maestra fuerte para proteger tus credenciales."
    : "Introduce tu usuario y tu contraseña maestra para acceder.";
  AUTH_SUBMIT.textContent = firstSetup ? "Crear bóveda" : "Desbloquear bóveda";
  $("first-time-note").textContent = firstSetup
    ? "Tu contraseña maestra no se puede recuperar. Guárdala de forma segura y crea un backup cifrado después de añadir tus accesos."
    : "Si olvidaste tu contraseña maestra, solo podrás recuperar tus datos mediante un backup y la contraseña correcta.";
  MASTER.autocomplete = firstSetup ? "new-password" : "current-password";
  USERNAME.autocomplete = "username";
  clearError(AUTH_ERROR);
  updateMasterStrength();
}

async function refreshAuthMode() {
  knownUsers = await loadUsers();
  const last = await getItem("lastUser");
  lastUserName = last && knownUsers.includes(last) ? last : "";
  USERNAME.value = lastUserName;
  updateAuthMode(false, true);
}

AUTH_TOGGLE.addEventListener("click", () => {
  MASTER.value = "";
  CONFIRM.value = "";
  const goingToRegister = !isFirstSetup;
  USERNAME.value = goingToRegister ? "" : lastUserName;
  updateAuthMode(goingToRegister, true);
  USERNAME.focus();
});

async function initialize() {
  try {
    await migrateLegacyVault();
    await refreshAuthMode();
  } catch (error) {
    showError(AUTH_ERROR, "No se pudo inicializar el almacenamiento local: " + error.message);
  }
}

const GENERIC = "Usuario o contraseña maestra incorrectos.";

async function cacheLocal(username, salt, verifier, encEntries, version) {
  const users = await loadUsers();
  await setItem(userKey(username, "salt"), salt);
  await setItem(userKey(username, "verifier"), verifier);
  await setItem(userKey(username, "entries"), encEntries);
  await setItem(userKey(username, "version"), version);
  if (!users.includes(username)) await setItem("users", [...users, username]);
}

async function openVault(password, salt, verifier, encEntries) {
  const key = await deriveKey(password, fromBase64(salt));
  let check;
  try { check = await decrypt(key, verifier); } catch { throw new Error(GENERIC); }
  if (check.purpose !== "PassVault verification") throw new Error(GENERIC);
  return { key, list: encEntries ? await decrypt(key, encEntries) : [] };
}

async function readLocal(username) {
  const [salt, verifier, encEntries] = await Promise.all(["salt", "verifier", "entries"].map(n => getItem(userKey(username, n))));
  if (!salt || !verifier) throw new Error("La bóveda de este usuario está incompleta.");
  return { salt, verifier, encEntries };
}

AUTH_FORM.addEventListener("submit", async (event) => {
  event.preventDefault();
  clearError(AUTH_ERROR);
  const password = MASTER.value;
  const username = normalizeUser(USERNAME.value);
  AUTH_SUBMIT.disabled = true;
  AUTH_SUBMIT.textContent = "Procesando…";
  try {
    if (!remote.syncEnabled) throw new Error("Falta configurar Supabase en config.js.");
    if (!USERNAME_RE.test(username)) throw new Error("El usuario debe tener de 3 a 40 caracteres: letras, números, punto, guion o guion bajo.");
    let key, list, version;
    readOnly = false;
    authToken = null;
    if (isFirstSetup) {
      if (password.length < 12) throw new Error("Usa al menos 12 caracteres para tu contraseña maestra.");
      if (COMMON_PASSWORDS.has(password.toLowerCase()) || password.length < 14 || !/[a-zA-Z]/.test(password) || !/[0-9\W]/.test(password)) throw new Error("Elige una contraseña maestra de al menos 14 caracteres, con letras y números o símbolos, y que no sea común.");
      if (password !== CONFIRM.value) throw new Error("Las contraseñas no coinciden.");
      const salt = toBase64(randomBytes(16));
      key = await deriveKey(password, fromBase64(salt));
      authToken = await deriveAuthToken(password, fromBase64(salt));
      const verifier = await encrypt(key, { purpose: "PassVault verification", version: 1 });
      const encEntries = await encrypt(key, []);
      try { version = await remote.create(username, authToken, salt, verifier, encEntries); }
      catch (e) { throw new Error(e.message === "USER_EXISTS" ? "Ese usuario ya existe. Inicia sesión o elige otro nombre." : e.offline ? "Necesitas conexión a internet para crear el usuario." : e.message); }
      list = [];
      await cacheLocal(username, salt, verifier, encEntries, version);
    } else {
      let salt, verifier, encEntries, offline = false, migrate = false;
      try { salt = await remote.getSalt(username); } catch (e) { if (!e.offline) throw e; offline = true; offlineReason = e.message; }
      if (offline || !salt) {
        if (!(await loadUsers()).includes(username)) throw new Error(offline ? "Sin conexión. Conéctate a internet para iniciar sesión en este dispositivo." : GENERIC);
        ({ salt, verifier, encEntries } = await readLocal(username));
        offline ? (readOnly = true) : (migrate = true);
      } else {
        authToken = await deriveAuthToken(password, fromBase64(salt));
        let data;
        try { data = await remote.get(username, authToken); }
        catch (e) { throw new Error(e.message === "BAD_AUTH" ? GENERIC : e.message); }
        ({ salt, verifier, entries: encEntries, version } = data);
      }
      ({ key, list } = await openVault(password, salt, verifier, encEntries));
      if (migrate) {
        authToken = await deriveAuthToken(password, fromBase64(salt));
        version = await remote.create(username, authToken, salt, verifier, encEntries);
      }
      if (!readOnly) await cacheLocal(username, salt, verifier, encEntries, version);
    }
    sessionKey = key;
    entries = list;
    snapshot = JSON.stringify(list);
    vaultVersion = version || 0;
    currentUser = username;
    await setItem("lastUser", username);
    $("current-user").textContent = username;
    setSyncStatus(readOnly ? "Solo lectura: " + offlineReason : `Sincronizado · versión ${vaultVersion} · ${entries.length} accesos`);
    MASTER.value = "";
    CONFIRM.value = "";
    AUTH.classList.add("hidden");
    VAULT.classList.remove("hidden");
    renderEntries();
    resetIdleTimer();
    showToast(readOnly ? "Modo solo lectura (no se puede guardar)" : isFirstSetup ? "Bóveda creada correctamente" : "Bóveda desbloqueada");
  } catch (error) {
    sessionKey = null;
    currentUser = null;
    authToken = null;
    showError(AUTH_ERROR, error instanceof DOMException ? "No se pudo desbloquear. Comprueba tu usuario y contraseña maestra." : error.message);
  } finally {
    AUTH_SUBMIT.disabled = false;
    AUTH_SUBMIT.textContent = isFirstSetup ? "Crear bóveda" : "Desbloquear bóveda";
  }
});

function setSyncStatus(message, isError = false) {
  const el = $("sync-status");
  el.textContent = message;
  el.style.color = isError ? "var(--danger)" : "";
}

$("sync-button").addEventListener("click", async () => {
  try {
    if (!authToken || readOnly) throw new Error("Sin conexión o sesión de solo lectura.");
    await reloadRemote();
    setSyncStatus(`Sincronizado · versión ${vaultVersion} · ${entries.length} accesos`);
    showToast("Bóveda actualizada desde el servidor");
  } catch (error) { setSyncStatus("Error al sincronizar: " + error.message, true); }
});

async function reloadRemote() {
  const data = await remote.get(currentUser, authToken);
  entries = await decrypt(sessionKey, data.entries);
  snapshot = JSON.stringify(entries);
  vaultVersion = data.version;
  await setItem(userKey(currentUser, "entries"), data.entries);
  await setItem(userKey(currentUser, "version"), data.version);
  renderEntries();
}

async function persistEntries() {
  if (!sessionKey || !currentUser) throw new Error("La bóveda está bloqueada.");
  try {
    if (readOnly || !authToken) throw new Error("Solo lectura: " + (offlineReason || "sin conexión con el servidor") + " Vuelve a iniciar sesión cuando haya conexión.");
    const enc = await encrypt(sessionKey, entries);
    try { vaultVersion = await remote.save(currentUser, authToken, enc, vaultVersion); }
    catch (e) {
      if (e.message === "CONFLICT") { await reloadRemote(); throw new Error("Otro dispositivo modificó la bóveda. Se recargó; repite tu cambio."); }
      throw new Error(e.offline ? "Sin conexión: no se guardó el cambio." : e.message);
    }
    snapshot = JSON.stringify(entries);
    await setItem(userKey(currentUser, "entries"), enc);
    await setItem(userKey(currentUser, "version"), vaultVersion);
    setSyncStatus(`Sincronizado · versión ${vaultVersion} · ${entries.length} accesos`);
  } catch (error) {
    setSyncStatus("Error al sincronizar: " + error.message, true);
    entries = JSON.parse(snapshot);
    renderEntries();
    throw error;
  }
}

function lockVault(message = "Bóveda bloqueada") {
  sessionKey = null;
  currentUser = null;
  authToken = null;
  readOnly = false;
  entries = [];
  clearTimeout(idleTimer);
  ENTRY_DIALOG.close();
  GENERATOR_DIALOG.close();
  VAULT.classList.add("hidden");
  AUTH.classList.remove("hidden");
  MASTER.value = "";
  CONFIRM.value = "";
  clearError(AUTH_ERROR);
  refreshAuthMode();
  showToast(message);
}

function resetIdleTimer() {
  clearTimeout(idleTimer);
  if (sessionKey) idleTimer = setTimeout(() => lockVault("Bloqueo automático por inactividad"), AUTO_LOCK_MS);
}
["pointerdown", "keydown", "touchstart", "mousemove"].forEach(type =>
  document.addEventListener(type, () => { if (sessionKey) resetIdleTimer(); }, { passive: true })
);
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "hidden" && sessionKey) {
    clearTimeout(idleTimer);
    idleTimer = setTimeout(() => lockVault("Bóveda bloqueada al dejar la aplicación"), 60 * 1000);
  } else if (sessionKey) resetIdleTimer();
});
$("lock-button").addEventListener("click", () => lockVault());

function escapeHTML(value = "") {
  return String(value).replace(/[&<>"']/g, char => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  })[char]);
}

// Nombres de archivo dentro de /icons/ (Vercel distingue mayúsculas: X.svg ≠ x.svg).
const SERVICE_ICONS = [
  [["google", "gmail"], "google"],
  [["github"], "github"],
  [["facebook"], "facebook"],
  [["instagram"], "instagram"],
  [["telegram"], "telegram"],
  [["tiktok", "tik-tok"], "tik-tok"],
  [["twitter", "x.com"], "X"],
  [["youtube"], "youtube"],
  [["correo", "mail", "outlook", "hotmail", "yahoo"], "correo"]
];

const iconCandidates = (name) => ["/icons/services/", "/icons/"].flatMap(dir => ["svg", "png", "webp", "jpg"].map(ext => `${dir}${name}.${ext}`));

function serviceIcon(item) {
  const letter = (item.title || "?").trim().slice(0, 1).toUpperCase();
  const text = `${item.title || ""} ${item.url || ""}`.toLowerCase();
  const isX = (item.title || "").trim().toLowerCase() === "x";
  const match = isX ? "X" : SERVICE_ICONS.find(([names]) => names.some(name => text.includes(name)))?.[1];
  if (match) return `<img src="${iconCandidates(match)[0]}" alt="" data-name="${match}" data-fallback="${escapeHTML(letter)}">`;
  return escapeHTML(letter);
}

// Los eventos "error" no burbujean y el CSP bloquea onerror en línea: se escucha en captura.
$("entries-list").addEventListener("error", (event) => {
  const img = event.target;
  if (img.tagName !== "IMG" || !img.dataset.name) return;
  const list = iconCandidates(img.dataset.name), next = Number(img.dataset.i || 0) + 1;
  if (next < list.length) { img.dataset.i = next; img.src = list[next]; }
  else { console.warn("Ícono no encontrado:", img.dataset.name); img.replaceWith(document.createTextNode(img.dataset.fallback || "?")); }
}, true);

function renderEntries() {
  const query = $("search-input").value.trim().toLowerCase();
  const categoryFilter = $("category-filter").value;
  const categories = [...new Set(entries.map(item => item.category || "Sin categoría"))].sort((a,b) => a.localeCompare(b,"es"));
  const filter = $("category-filter"), previous = filter.value;
  filter.innerHTML = '<option value="">Todas las categorías</option>' + categories.map(c => `<option value="${escapeHTML(c)}">${escapeHTML(c)}</option>`).join("");
  filter.value = categories.includes(previous) ? previous : "";
  const filtered = entries.filter(item =>
    (!filter.value || (item.category || "Sin categoría") === filter.value) &&
    [item.title, item.username, item.category, item.url].join(" ").toLowerCase().includes(query)
  ).sort((a, b) => a.title.localeCompare(b.title, "es"));
  $("total-count").textContent = entries.length;
  $("category-count").textContent = new Set(entries.map(item => item.category || "Sin categoría")).size;
  $("result-count").textContent = `${filtered.length} ${filtered.length === 1 ? "elemento" : "elementos"}`;
  const groups = filtered.reduce((result, item) => {
    const category = item.category || "Sin categoría";
    (result[category] ||= []).push(item);
    return result;
  }, {});
  $("entries-list").innerHTML = Object.entries(groups).sort(([a], [b]) => a.localeCompare(b, "es")).map(([category, items]) => `
    <section class="category-group"><div class="category-heading"><h3>${escapeHTML(category)}</h3><span>${items.length}</span></div>
    <div class="category-items">${items.map(item => `
    <article class="entry-card">
      <div class="entry-avatar">${serviceIcon(item)}</div>
      <div class="entry-main">
        <h3>${escapeHTML(item.title)}</h3>
        <div class="entry-sub">${escapeHTML(item.username || "Sin usuario")}</div>
        <div class="entry-meta">${escapeHTML(item.category || "Sin categoría")}</div>
      </div>
      <div class="entry-actions">
        <button class="mini-button" data-action="copy" data-id="${escapeHTML(item.id)}" type="button">Copiar</button>
        <button class="mini-button" data-action="edit" data-id="${escapeHTML(item.id)}" type="button">Editar</button>
        <button class="mini-button" data-action="delete" data-id="${escapeHTML(item.id)}" type="button" aria-label="Eliminar ${escapeHTML(item.title)}">×</button>
      </div>
    </article>`).join("")}</div></section>`).join("");
  $("empty-state").classList.toggle("hidden", entries.length > 0);
  $("entries-list").classList.toggle("hidden", filtered.length === 0);
  if (entries.length > 0 && filtered.length === 0) {
    $("entries-list").innerHTML = "";
    $("empty-state").classList.remove("hidden");
    $("empty-state").querySelector("h3").textContent = "No encontramos resultados";
    $("empty-state").querySelector("p").textContent = "Prueba con otro término de búsqueda.";
    $("empty-state").querySelector("button").classList.add("hidden");
  } else {
    $("empty-state").querySelector("h3").textContent = "Tu bóveda está lista";
    $("empty-state").querySelector("p").textContent = "Añade tu primera cuenta para empezar a organizar tus accesos.";
    $("empty-state").querySelector("button").classList.remove("hidden");
  }
}

$("search-input").addEventListener("input", renderEntries);
$("category-filter").addEventListener("change", renderEntries);
$("add-button").addEventListener("click", () => openEntryDialog());
$("empty-add-button").addEventListener("click", () => openEntryDialog());

function openEntryDialog(item = null) {
  clearError($("entry-error"));
  $("entry-form").reset();
  $("entry-id").value = item?.id || "";
  $("entry-dialog-title").textContent = item ? "Editar acceso" : "Añadir acceso";
  $("entry-title").value = item?.title || "";
  $("entry-username").value = item?.username || "";
  $("entry-category").value = item?.category || "";
  $("category-options").innerHTML = [...new Set(entries.map(e => e.category).filter(Boolean))]
    .sort((a, b) => a.localeCompare(b, "es")).map(c => `<option value="${escapeHTML(c)}">`).join("");
  $("entry-password").value = item?.password || "";
  $("entry-url").value = item?.url || "";
  $("entry-notes").value = item?.notes || "";
  $("entry-password").classList.add("masked");
  $("toggle-entry-password").textContent = "Mostrar";
  ENTRY_DIALOG.showModal();
  $("entry-title").focus();
}

function normalizeCategory(value) {
  const typed = value.trim().replace(/\s+/g, " ").slice(0, 40);
  if (!typed) return "Sin categoría";
  const existing = entries.map(e => e.category).find(c => c && c.toLowerCase() === typed.toLowerCase());
  return existing || typed;
}

$("entry-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  clearError($("entry-error"));
  const id = $("entry-id").value || crypto.randomUUID();
  const item = {
    id,
    title: $("entry-title").value.trim(),
    username: $("entry-username").value.trim(),
    category: normalizeCategory($("entry-category").value),
    password: $("entry-password").value,
    url: $("entry-url").value.trim(),
    notes: $("entry-notes").value.trim(),
    updatedAt: new Date().toISOString()
  };
  try {
    if (!item.title || !item.password) throw new Error("El servicio y la contraseña son obligatorios.");
    const index = entries.findIndex(entry => entry.id === id);
    if (index >= 0) entries[index] = item; else entries.push(item);
    await persistEntries();
    ENTRY_DIALOG.close();
    renderEntries();
    showToast(index >= 0 ? "Acceso actualizado" : "Acceso guardado");
  } catch (error) { showError($("entry-error"), error.message); }
});

$("entries-list").addEventListener("click", async (event) => {
  const button = event.target.closest("button[data-action]");
  if (!button) return;
  const item = entries.find(entry => entry.id === button.dataset.id);
  if (!item) return;
  if (button.dataset.action === "edit") openEntryDialog(item);
  if (button.dataset.action === "delete") {
    if (!confirm(`¿Eliminar el acceso de "${item.title}"? Esta acción no se puede deshacer.`)) return;
    entries = entries.filter(entry => entry.id !== item.id);
    try { await persistEntries(); renderEntries(); showToast("Acceso eliminado"); }
    catch (error) { showToast(error.message); }
  }
  if (button.dataset.action === "copy") await copySecret(item.password);
});

async function copySecret(secret) {
  try {
    if (!navigator.clipboard?.writeText) throw new Error("Portapapeles no disponible");
    await navigator.clipboard.writeText(secret);
    showToast("Copiado. Se intentará limpiar el portapapeles en 30 segundos.");
    setTimeout(async () => {
      try {
        // Solo limpia si el portapapeles aún contiene el secreto copiado.
        if (navigator.clipboard.readText && await navigator.clipboard.readText() === secret) {
          await navigator.clipboard.writeText("");
        }
      } catch { /* El navegador puede bloquear la lectura/escritura posterior. */ }
    }, 30000);
  } catch {
    showToast("No se pudo acceder al portapapeles. Comprueba los permisos del navegador.");
  }
}

$("toggle-entry-password").addEventListener("click", () => {
  const input = $("entry-password");
  input.classList.toggle("masked");
  $("toggle-entry-password").textContent = input.classList.contains("masked") ? "Mostrar" : "Ocultar";
});
$("inline-generate").addEventListener("click", () => {
  $("entry-password").value = generatePassword(20, true, true, true, true);
  $("entry-password").classList.remove("masked");
  $("toggle-entry-password").textContent = "Ocultar";
});

function generatePassword(length, upper, lower, numbers, symbols) {
  let alphabet = "";
  const groups = [];
  if (upper) groups.push("ABCDEFGHJKLMNPQRSTUVWXYZ");
  if (lower) groups.push("abcdefghijkmnopqrstuvwxyz");
  if (numbers) groups.push("23456789");
  if (symbols) groups.push("!@#$%^&*()-_=+[]{}?");
  groups.forEach(group => alphabet += group);
  if (!alphabet) throw new Error("Selecciona al menos un tipo de carácter.");
  const randomIndex = max => {
    const limit = Math.floor(256 / max) * max;
    let value;
    do { value = crypto.getRandomValues(new Uint8Array(1))[0]; } while (value >= limit);
    return value % max;
  };
  const chars = groups.map(group => group[randomIndex(group.length)]);
  while (chars.length < length) chars.push(alphabet[randomIndex(alphabet.length)]);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomIndex(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

$("generator-button").addEventListener("click", () => {
  GENERATOR_DIALOG.showModal();
  refreshGenerated();
});
$("generator-length").addEventListener("input", () => {
  $("length-value").textContent = $("generator-length").value;
  refreshGenerated();
});
["gen-upper", "gen-lower", "gen-numbers", "gen-symbols"].forEach(id => $(id).addEventListener("change", refreshGenerated));
$("regenerate-button").addEventListener("click", refreshGenerated);
function refreshGenerated() {
  try {
    $("generated-password").value = generatePassword(
      Number($("generator-length").value), $("gen-upper").checked,
      $("gen-lower").checked, $("gen-numbers").checked, $("gen-symbols").checked
    );
  } catch { $("generated-password").value = ""; }
}
$("copy-generated").addEventListener("click", () => copySecret($("generated-password").value));
$("use-generated").addEventListener("click", () => {
  $("entry-password").value = $("generated-password").value;
  GENERATOR_DIALOG.close();
  if (!ENTRY_DIALOG.open) openEntryDialog();
  $("entry-password").value = $("generated-password").value;
  $("entry-password").classList.remove("masked");
});

$("export-button").addEventListener("click", async () => {
  try {
    if (!currentUser) throw new Error("Inicia sesión primero.");
    const [salt, verifier, vault] = await Promise.all([
      getItem(userKey(currentUser, "salt")), getItem(userKey(currentUser, "verifier")), getItem(userKey(currentUser, "entries"))
    ]);
    const backup = { format: BACKUP_FORMAT, version: 2, username: currentUser, exportedAt: new Date().toISOString(), salt, verifier, entries: vault };
    const blob = new Blob([JSON.stringify(backup, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `passvault-${currentUser}-${new Date().toISOString().slice(0,10)}.json`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    showToast("Backup cifrado exportado");
  } catch (error) { showToast("No se pudo exportar: " + error.message); }
});

async function importBackup(file) {
  try {
    if (!sessionKey || !currentUser) throw new Error("Inicia sesión primero para importar un backup.");
    if (readOnly || !authToken) throw new Error("No se puede importar sin conexión con el servidor.");
    const backup = JSON.parse(await file.text());
    if (backup.format !== BACKUP_FORMAT || ![1, 2].includes(backup.version) || !backup.salt || !backup.verifier || !backup.entries) {
      throw new Error("El archivo no es un backup válido de PassVault.");
    }
    const password = prompt("Introduce la contraseña maestra con la que se creó este backup:");
    if (password === null) return;
    const key = await deriveKey(password, fromBase64(backup.salt));
    const check = await decrypt(key, backup.verifier);
    if (check.purpose !== "PassVault verification") throw new Error("La contraseña no corresponde a este backup.");
    const imported = await decrypt(key, backup.entries);
    if (!Array.isArray(imported)) throw new Error("El contenido del backup no es válido.");
    const ids = new Set(entries.map(e => e.id));
    const fresh = imported.filter(e => e && e.id && e.title && !ids.has(e.id));
    if (!fresh.length) { showToast("No hay accesos nuevos que importar"); return; }
    if (!confirm(`Se añadirán ${fresh.length} accesos a la bóveda de "${currentUser}". ¿Continuar?`)) return;
    entries.push(...fresh);
    await persistEntries();
    renderEntries();
    showToast(`${fresh.length} accesos importados y sincronizados`);
  } catch (error) {
    showToast(error instanceof DOMException ? "No se pudo descifrar. Revisa la contraseña y el archivo." : error.message);
  }
}
["import-input"].forEach(id => $(id).addEventListener("change", async (event) => {
  const file = event.target.files?.[0];
  event.target.value = "";
  if (file) await importBackup(file);
}));

document.querySelectorAll("[data-close]").forEach(button => {
  button.addEventListener("click", () => $(button.dataset.close).close());
});
[ENTRY_DIALOG, GENERATOR_DIALOG].forEach(dialog => {
  dialog.addEventListener("click", event => {
    if (event.target === dialog) dialog.close();
  });
});

if ("serviceWorker" in navigator && location.protocol === "https:") {
  window.addEventListener("load", () => navigator.serviceWorker.register("/sw.js").catch(() => {}));
}
initialize();
