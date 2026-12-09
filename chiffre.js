// Chiffrement des réglages (AES-GCM 256, clé dérivée du code d'accès par PBKDF2)
// Sans le code du QR, config.json est illisible : numéro, tarif, dispos restent cachés.
const Chiffre = (() => {
  const ITERATIONS = 250000;
  const ALPHABET = "23456789abcdefghjkmnpqrstuvwxyz"; // sans 0/o/1/l/i pour éviter les confusions

  const versB64 = octets => btoa(String.fromCharCode(...new Uint8Array(octets)));
  const depuisB64 = t => Uint8Array.from(atob(t), c => c.charCodeAt(0));

  async function cle(code, sel) {
    const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(code), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey({ name: "PBKDF2", salt: sel, iterations: ITERATIONS, hash: "SHA-256" },
      base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }

  // Objet → { v, sel, iv, donnees } (tout en base64)
  async function chiffrer(objet, code) {
    const sel = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const donnees = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await cle(code, sel),
      new TextEncoder().encode(JSON.stringify(objet)));
    return { v: 1, sel: versB64(sel), iv: versB64(iv), donnees: versB64(donnees) };
  }

  // Lève une erreur si le code est faux
  async function dechiffrer(paquet, code) {
    const clair = await crypto.subtle.decrypt({ name: "AES-GCM", iv: depuisB64(paquet.iv) },
      await cle(code, depuisB64(paquet.sel)), depuisB64(paquet.donnees));
    return JSON.parse(new TextDecoder().decode(clair));
  }

  // Code aléatoire de 10 caractères (~49 bits)
  function nouveauCode() {
    const octets = crypto.getRandomValues(new Uint8Array(10));
    return [...octets].map(o => ALPHABET[o % ALPHABET.length]).join("");
  }

  const estChiffre = c => !!(c && c.v === 1 && c.donnees);

  return { chiffrer, dechiffrer, nouveauCode, estChiffre };
})();
