import { SUPABASE_URL as RAW_URL, SUPABASE_ANON_KEY } from "./config.js";

const SUPABASE_URL = RAW_URL.trim().replace(/\/+$/, "");

export const syncEnabled = SUPABASE_URL.startsWith("https://") && !SUPABASE_URL.includes("TU-PROYECTO") && !SUPABASE_ANON_KEY.includes("TU_CLAVE") && !SUPABASE_URL.includes("COMPLETA") && !SUPABASE_ANON_KEY.includes("COMPLETA");

async function rpc(name, args) {
  let res;
  try {
    res = await fetch(`${SUPABASE_URL}/rest/v1/rpc/${name}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        apikey: SUPABASE_ANON_KEY,
        // Las claves antiguas (eyJ...) son JWT y van también como Bearer; las nuevas (sb_publishable_...) solo en apikey.
        ...(SUPABASE_ANON_KEY.startsWith("eyJ") ? { Authorization: `Bearer ${SUPABASE_ANON_KEY}` } : {})
      },
      body: JSON.stringify(args)
    });
  } catch {
    const error = new Error(navigator.onLine ? "No se pudo conectar con Supabase: revisa SUPABASE_URL en config.js y connect-src en vercel.json." : "Sin conexión a internet.");
    error.offline = true;
    throw error;
  }
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.message || "Error del servidor.");
  }
  return res.json();
}

export const getSalt = (user) => rpc("vault_salt", { p_user: user });
export const create = (user, auth, salt, verifier, entries) => rpc("vault_create", { p_user: user, p_auth: auth, p_salt: salt, p_verifier: verifier, p_entries: entries });
export const get = (user, auth) => rpc("vault_get", { p_user: user, p_auth: auth });
export const save = (user, auth, entries, version) => rpc("vault_save", { p_user: user, p_auth: auth, p_entries: entries, p_version: version });
