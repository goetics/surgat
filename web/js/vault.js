// IndexedDB AES-256-GCM vault for {ssh_ca_privkey, sops_age_key}.
// Supports WebAuthn PRF key derivation (HKDF-SHA256) and passphrase fallback (PBKDF2-SHA256).

const DB_NAME = "surgat-vault-v1";
const STORE_NAME = "vault";
const RECORD_KEY = "secrets";
const PBKDF2_ITERATIONS = 600_000;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

function openDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => {
      if (!req.result.objectStoreNames.contains(STORE_NAME)) {
        req.result.createObjectStore(STORE_NAME);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function idbGet(key) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readonly");
    const req = tx.objectStore(STORE_NAME).get(key);
    let value = null;
    req.onsuccess = () => {
      value = req.result ?? null;
    };
    tx.oncomplete = () => {
      db.close();
      resolve(value);
    };
    tx.onerror = () => {
      const err = tx.error ?? req.error;
      db.close();
      reject(err);
    };
    tx.onabort = () => {
      const err = tx.error ?? new Error("IndexedDB transaction aborted");
      db.close();
      reject(err);
    };
  });
}

async function idbPut(key, value) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readwrite");
    const req = tx.objectStore(STORE_NAME).put(value, key);
    tx.oncomplete = () => {
      db.close();
      resolve();
    };
    tx.onerror = () => {
      const err = tx.error ?? req.error;
      db.close();
      reject(err);
    };
    tx.onabort = () => {
      const err = tx.error ?? new Error("IndexedDB transaction aborted");
      db.close();
      reject(err);
    };
  });
}

async function idbDelete(key) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readwrite");
    const req = tx.objectStore(STORE_NAME).delete(key);
    tx.oncomplete = () => {
      db.close();
      resolve();
    };
    tx.onerror = () => {
      const err = tx.error ?? req.error;
      db.close();
      reject(err);
    };
    tx.onabort = () => {
      const err = tx.error ?? new Error("IndexedDB transaction aborted");
      db.close();
      reject(err);
    };
  });
}

function toB64(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

function fromB64(b64) {
  const s = atob(b64);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

async function deriveAesKeyFromPrf(prfSecret, salt) {
  const baseKey = await crypto.subtle.importKey("raw", prfSecret, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt,
      info: textEncoder.encode("surgat-vault-v1"),
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function deriveAesKeyFromPassphrase(passphrase, salt) {
  const baseKey = await crypto.subtle.importKey(
    "raw",
    textEncoder.encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt,
      iterations: PBKDF2_ITERATIONS,
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export async function getVaultMetadata() {
  const rec = await idbGet(RECORD_KEY);
  if (!rec) return null;
  return {
    mode: rec.mode,
    caPubkeySsh: rec.caPubkeySsh,
    prfSalt: fromB64(rec.prfSaltB64),
    createdAt: rec.createdAt,
  };
}

export async function clearVault() {
  await idbDelete(RECORD_KEY);
}

export async function wrapVault({
  sshCaPrivkeyPem,
  sopsAgeKey,
  caPubkeySsh,
  prfSecret = null,
  prfSalt = null,
  passphrase = null,
}) {
  const salt = new Uint8Array(32);
  crypto.getRandomValues(salt);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);

  let mode;
  let aesKey;
  if (prfSecret) {
    mode = "prf";
    aesKey = await deriveAesKeyFromPrf(prfSecret, salt);
  } else if (passphrase) {
    mode = "passphrase";
    aesKey = await deriveAesKeyFromPassphrase(passphrase, salt);
  } else {
    throw new Error("Either prfSecret or passphrase is required to wrap vault");
  }

  const plaintext = textEncoder.encode(
    JSON.stringify({ sshCaPrivkeyPem, sopsAgeKey }),
  );
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv }, aesKey, plaintext),
  );

  const effectivePrfSalt = prfSalt ?? new Uint8Array(32);
  await idbPut(RECORD_KEY, {
    mode,
    caPubkeySsh,
    saltB64: toB64(salt),
    prfSaltB64: toB64(effectivePrfSalt),
    ivB64: toB64(iv),
    ciphertextB64: toB64(ciphertext),
    createdAt: new Date().toISOString(),
  });

  return { mode, caPubkeySsh };
}

export async function unwrapVault({ prfSecret = null, passphrase = null }) {
  const rec = await idbGet(RECORD_KEY);
  if (!rec) throw new Error("No vault stored in IndexedDB");

  const salt = fromB64(rec.saltB64);
  const iv = fromB64(rec.ivB64);
  const ciphertext = fromB64(rec.ciphertextB64);

  let aesKey;
  if (rec.mode === "prf") {
    if (!prfSecret) throw new Error("WebAuthn PRF output required to unwrap vault");
    aesKey = await deriveAesKeyFromPrf(prfSecret, salt);
  } else {
    if (!passphrase) throw new Error("Passphrase required to unwrap vault");
    aesKey = await deriveAesKeyFromPassphrase(passphrase, salt);
  }

  const plaintextBuf = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, aesKey, ciphertext);
  const parsed = JSON.parse(textDecoder.decode(new Uint8Array(plaintextBuf)));
  return {
    sshCaPrivkeyPem: parsed.sshCaPrivkeyPem,
    sopsAgeKey: parsed.sopsAgeKey,
    caPubkeySsh: rec.caPubkeySsh,
    mode: rec.mode,
  };
}
