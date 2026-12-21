const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function randomBytes(length) {
  return crypto.getRandomValues(new Uint8Array(length));
}

export function toBase64(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

export function fromBase64(value) {
  return Uint8Array.from(atob(value), char => char.charCodeAt(0));
}

export async function deriveKey(masterPassword, salt) {
  const material = await crypto.subtle.importKey(
    "raw", encoder.encode(masterPassword), "PBKDF2", false, ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 600000, hash: "SHA-256" },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export async function encrypt(key, value) {
  const iv = randomBytes(12);
  const plaintext = encoder.encode(JSON.stringify(value));
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plaintext);
  return { iv: toBase64(iv), data: toBase64(new Uint8Array(ciphertext)) };
}

export async function decrypt(key, payload) {
  const iv = fromBase64(payload.iv);
  const ciphertext = fromBase64(payload.data);
  const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
  return JSON.parse(decoder.decode(plaintext));
}

// Clave de acceso al servidor: derivada con otra sal, independiente de la clave que cifra los datos.
export async function deriveAuthToken(masterPassword, salt) {
  const material = await crypto.subtle.importKey("raw", encoder.encode(masterPassword), "PBKDF2", false, ["deriveBits"]);
  const authSalt = new Uint8Array([...salt, ...encoder.encode("passvault-auth")]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: authSalt, iterations: 600000, hash: "SHA-256" }, material, 256);
  return toBase64(new Uint8Array(bits));
}
