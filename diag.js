import * as cfg from "./config.js";
import { getItem } from "./storage.js";

const out = document.getElementById("out");
const log = (ok, text) => { out.textContent += `${ok === true ? "✅" : ok === false ? "❌" : "•"} ${text}\n`; };
const url = cfg.SUPABASE_URL.trim().replace(/\/+$/, "");
const key = cfg.SUPABASE_ANON_KEY;

async function rpc(name, args) {
  try {
    const res = await fetch(`${url}/rest/v1/rpc/${name}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", apikey: key, ...(key.startsWith("eyJ") ? { Authorization: `Bearer ${key}` } : {}) },
      body: JSON.stringify(args)
    });
    return { status: res.status, body: (await res.text()).slice(0, 120) };
  } catch (e) { return { status: 0, body: e.message }; }
}

async function run() {
  out.textContent = "";
  log(null, "1) Código publicado en Vercel");
  const marks = { "app.js": ["sync-status", "remote.save"], "sync.js": ["vault_save"], "sw.js": ["passvault-static-v5"], "index.html": ["sync-button"], "config.js": ["SUPABASE_URL"] };
  for (const [file, needles] of Object.entries(marks)) {
    try {
      const res = await fetch(`/${file}`, { cache: "no-store" });
      const text = await res.text();
      const missing = needles.filter(n => !text.includes(n));
      log(res.ok && !missing.length, `${file}: ${!res.ok ? "no se pudo leer (" + res.status + ")" : missing.length ? "VERSIÓN VIEJA, falta " + missing.join(", ") : "versión nueva"}`);
    } catch (e) { log(false, `${file}: ${e.message}`); }
  }

  log(null, "\n2) Configuración de Supabase");
  log(/^https:\/\/[a-z0-9]+\.supabase\.co$/.test(url), `URL: ${url}`);
  let kind = key.includes("COMPLETA") ? "SIN COMPLETAR" : key.startsWith("sb_publishable_") ? "publishable" : key.startsWith("sb_secret_") ? "SECRET (no la uses aquí)" : "desconocida";
  let keyOk = kind === "publishable";
  if (key.startsWith("eyJ")) {
    try {
      const role = JSON.parse(atob(key.split(".")[1].replace(/-/g, "+").replace(/_/g, "/"))).role;
      kind = `JWT con rol "${role}"`;
      keyOk = role === "anon";
    } catch { kind = "JWT ilegible (¿está cortada?)"; }
  }
  log(keyOk, `Clave: ${kind}`);
  try {
    const csp = (await fetch("/", { cache: "no-store" })).headers.get("content-security-policy") || "";
    log(csp.includes(new URL(url).host), `CSP (vercel.json) permite conectar a ${new URL(url).host}`);
  } catch { log(false, "No se pudo leer el CSP"); }

  log(null, "\n3) Funciones en la base de datos");
  const tests = [
    ["vault_salt", { p_user: "zz-diag" }, r => r.status === 200],
    ["vault_get", { p_user: "zz-diag", p_auth: "x" }, r => r.body.includes("BAD_AUTH")],
    ["vault_save", { p_user: "zz-diag", p_auth: "x", p_entries: {}, p_version: 1 }, r => r.body.includes("BAD_AUTH")],
    ["vault_create", { p_user: "zz-diag", p_auth: "x", p_salt: "x", p_verifier: {}, p_entries: {} }, r => r.body.includes("BAD_REQUEST")]
  ];
  for (const [name, args, check] of tests) {
    const r = await rpc(name, args);
    log(check(r), `${name}: ${check(r) ? "responde bien" : `HTTP ${r.status} ${r.body}`}`);
  }

  log(null, "\n4) Íconos en /icons");
  for (const n of ["google", "github", "facebook", "instagram", "telegram", "tik-tok", "X", "youtube", "correo"]) {
    try {
      const res = await fetch(`/icons/${n}.svg`, { cache: "no-store" });
      const type = res.headers.get("content-type") || "";
      log(res.ok && type.includes("svg"), `${n}.svg: HTTP ${res.status} ${type}`);
    } catch (e) { log(false, `${n}.svg: ${e.message}`); }
  }

  log(null, "\n5) Datos guardados en este dispositivo");
  try {
    const users = (await getItem("users")) || [];
    log(null, `Usuarios locales: ${users.join(", ") || "ninguno"}`);
    for (const u of users) log(null, `  ${u}: versión local ${(await getItem(`u:${u}:version`)) ?? "ninguna (bóveda anterior a la sincronización)"}`);
  } catch (e) { log(false, e.message); }

  log(null, "\n6) Service worker y caché");
  const regs = await navigator.serviceWorker.getRegistrations();
  log(null, `Service workers: ${regs.length} · controla esta página: ${navigator.serviceWorker.controller ? "sí" : "no"}`);
  log(null, `Cachés: ${(await caches.keys()).join(", ") || "ninguna"}`);
}

document.getElementById("rerun").addEventListener("click", run);
document.getElementById("reset").addEventListener("click", async () => {
  for (const r of await navigator.serviceWorker.getRegistrations()) await r.unregister();
  for (const k of await caches.keys()) await caches.delete(k);
  location.reload();
});
run();
