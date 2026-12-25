// OpenSSH ssh-ed25519-cert-v01@openssh.com user certificate signer (PROTOCOL.certkeys).
// Tries native WebCrypto Ed25519 first and falls back transparently to pure-JS RFC 8032 Ed25519.

import { ed25519GetPublicKey, ed25519Sign } from "./ed25519.js";

const SSH_ED25519 = "ssh-ed25519";
const SSH_ED25519_CERT = "ssh-ed25519-cert-v01@openssh.com";
const OPENSSH_AUTH_MAGIC = "openssh-key-v1\0";
const SSH_CERT_TYPE_USER = 1;

// PKCS#8 prefix for a 32-byte Ed25519 private seed (RFC 8410)
const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

function concatBytes(...arrays) {
  const total = arrays.reduce((acc, a) => acc + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

function uint32BE(n) {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n >>> 0, false);
  return out;
}

function uint64BE(n) {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(n), false);
  return out;
}

function sshBytes(bytes) {
  return concatBytes(uint32BE(bytes.length), bytes);
}

function sshStr(str) {
  return sshBytes(textEncoder.encode(str));
}

function bytesToBase64(bytes) {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes).toString("base64");
  }
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToBytes(b64) {
  const clean = b64.replace(/\s+/g, "");
  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(clean, "base64"));
  }
  const binary = atob(clean);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

class SSHReader {
  constructor(bytes) {
    this.bytes = bytes;
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    this.offset = 0;
  }

  get remaining() {
    return this.bytes.length - this.offset;
  }

  readUint32() {
    if (this.remaining < 4) throw new Error("unexpected EOF reading uint32");
    const v = this.view.getUint32(this.offset, false);
    this.offset += 4;
    return v;
  }

  readBytes() {
    const len = this.readUint32();
    if (len > this.remaining) throw new Error("length exceeds buffer");
    const slice = this.bytes.subarray(this.offset, this.offset + len);
    this.offset += len;
    return slice;
  }

  readStr() {
    return textDecoder.decode(this.readBytes());
  }
}

export function parseOpenSSHEd25519Pubkey(sshPub) {
  const parts = sshPub.trim().split(/\s+/);
  if (parts.length < 2 || parts[0] !== SSH_ED25519) {
    throw new Error("expected ssh-ed25519 public key");
  }
  const reader = new SSHReader(base64ToBytes(parts[1]));
  const keyType = reader.readStr();
  if (keyType !== SSH_ED25519) throw new Error(`unexpected key type: ${keyType}`);
  const pub = reader.readBytes();
  if (pub.length !== 32 || reader.remaining !== 0) {
    throw new Error("invalid ssh-ed25519 public key blob");
  }
  return new Uint8Array(pub);
}

export function formatOpenSSHEd25519Pubkey(pub32, comment = "") {
  const blob = concatBytes(sshStr(SSH_ED25519), sshBytes(pub32));
  const b64 = bytesToBase64(blob);
  return comment ? `${SSH_ED25519} ${b64} ${comment}` : `${SSH_ED25519} ${b64}`;
}

export function parseOpenSSHEd25519PrivateKey(pem) {
  const lines = pem
    .trim()
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("-----"));
  const raw = base64ToBytes(lines.join(""));

  const magicBytes = textEncoder.encode(OPENSSH_AUTH_MAGIC);
  if (raw.length < magicBytes.length) throw new Error("truncated OpenSSH private key");
  for (let i = 0; i < magicBytes.length; i++) {
    if (raw[i] !== magicBytes[i]) throw new Error("invalid OpenSSH private key magic");
  }

  const reader = new SSHReader(raw.subarray(magicBytes.length));
  const cipherName = reader.readStr();
  const kdfName = reader.readStr();
  reader.readBytes(); // kdfoptions
  if (cipherName !== "none" || kdfName !== "none") {
    throw new Error(`encrypted OpenSSH private keys are not supported (${cipherName}/${kdfName})`);
  }
  const numKeys = reader.readUint32();
  if (numKeys !== 1) throw new Error(`expected 1 key in OpenSSH file, got ${numKeys}`);
  reader.readBytes(); // outer public key blob
  const privBlock = reader.readBytes();

  const privReader = new SSHReader(privBlock);
  const check1 = privReader.readUint32();
  const check2 = privReader.readUint32();
  if (check1 !== check2) throw new Error("OpenSSH private key checkint mismatch");

  const keyType = privReader.readStr();
  if (keyType !== SSH_ED25519) throw new Error(`expected ${SSH_ED25519} private key, got ${keyType}`);
  const pub32 = new Uint8Array(privReader.readBytes());
  const priv64 = privReader.readBytes();
  if (pub32.length !== 32 || priv64.length !== 64) {
    throw new Error("invalid Ed25519 private key length");
  }
  const seed32 = new Uint8Array(priv64.subarray(0, 32));
  return { seed32, pub32 };
}

function formatOpenSSHEd25519PrivateKey(seed32, pub32, comment = "surgat-smoke-ca") {
  const pubBlob = concatBytes(sshStr(SSH_ED25519), sshBytes(pub32));
  const checkInt = new Uint8Array(4);
  globalThis.crypto.getRandomValues(checkInt);

  const priv64 = concatBytes(seed32, pub32);
  let privInner = concatBytes(
    checkInt,
    checkInt,
    sshStr(SSH_ED25519),
    sshBytes(pub32),
    sshBytes(priv64),
    sshStr(comment),
  );
  // OpenSSH padding to 8-byte boundary: 1, 2, 3, ...
  const padLen = (8 - (privInner.length % 8)) % 8;
  if (padLen > 0) {
    const pad = new Uint8Array(padLen);
    for (let i = 0; i < padLen; i++) pad[i] = i + 1;
    privInner = concatBytes(privInner, pad);
  }

  const full = concatBytes(
    textEncoder.encode(OPENSSH_AUTH_MAGIC),
    sshStr("none"),
    sshStr("none"),
    sshBytes(new Uint8Array(0)),
    uint32BE(1),
    sshBytes(pubBlob),
    sshBytes(privInner),
  );

  const b64 = bytesToBase64(full);
  const wrapped = b64.match(/.{1,70}/g)?.join("\n") ?? b64;
  return `-----BEGIN OPENSSH PRIVATE KEY-----\n${wrapped}\n-----END OPENSSH PRIVATE KEY-----\n`;
}

async function signEd25519WithFallback(message, seed32, forcePureJs = false) {
  if (!forcePureJs && globalThis.crypto?.subtle) {
    try {
      const pkcs8 = concatBytes(ED25519_PKCS8_PREFIX, seed32);
      const key = await globalThis.crypto.subtle.importKey(
        "pkcs8",
        pkcs8,
        { name: "Ed25519" },
        false,
        ["sign"],
      );
      const sigBuf = await globalThis.crypto.subtle.sign("Ed25519", key, message);
      return { sig: new Uint8Array(sigBuf), backend: "webcrypto" };
    } catch {
      // Fall through to pure-JS RFC 8032 Ed25519
    }
  }
  const sig = await ed25519Sign(message, seed32);
  return { sig, backend: "pure-js" };
}

export async function generateEd25519CaKeypair(comment = "surgat-smoke-ca") {
  const seed32 = new Uint8Array(32);
  globalThis.crypto.getRandomValues(seed32);

  let backend = "pure-js";
  if (globalThis.crypto?.subtle) {
    try {
      const pkcs8 = concatBytes(ED25519_PKCS8_PREFIX, seed32);
      await globalThis.crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, false, [
        "sign",
      ]);
      backend = "webcrypto";
    } catch {
      backend = "pure-js";
    }
  }

  const pub32 = await ed25519GetPublicKey(seed32);
  return {
    privateKeyPem: formatOpenSSHEd25519PrivateKey(seed32, pub32, comment),
    publicKeySsh: formatOpenSSHEd25519Pubkey(pub32, comment),
    backend,
  };
}

export async function signOpenSSHEd25519Cert({
  caPrivateKeyPem,
  userPublicKeySsh,
  keyId = "surgat",
  principals = ["infra"],
  validAfter,
  validBefore,
  sourceAddress = null,
  serial = 0,
  forcePureJs = false,
}) {
  const { seed32, pub32: caPub32 } = parseOpenSSHEd25519PrivateKey(caPrivateKeyPem);
  const userPub32 = parseOpenSSHEd25519Pubkey(userPublicKeySsh);

  const nonce = new Uint8Array(32);
  globalThis.crypto.getRandomValues(nonce);

  const principalsBlob = concatBytes(...principals.map((p) => sshStr(p)));

  const critEntries = [];
  if (sourceAddress) {
    critEntries.push(concatBytes(sshStr("source-address"), sshBytes(sshStr(sourceAddress))));
  }
  const criticalOptionsBlob = concatBytes(...critEntries);
  const extensionsBlob = new Uint8Array(0); // Zero extensions
  const reservedBlob = new Uint8Array(0);
  const caSigKeyBlob = concatBytes(sshStr(SSH_ED25519), sshBytes(caPub32));

  const body = concatBytes(
    sshStr(SSH_ED25519_CERT),
    sshBytes(nonce),
    sshBytes(userPub32),
    uint64BE(serial),
    uint32BE(SSH_CERT_TYPE_USER),
    sshStr(keyId),
    sshBytes(principalsBlob),
    uint64BE(validAfter),
    uint64BE(validBefore),
    sshBytes(criticalOptionsBlob),
    sshBytes(extensionsBlob),
    sshBytes(reservedBlob),
    sshBytes(caSigKeyBlob),
  );

  const { sig, backend } = await signEd25519WithFallback(body, seed32, forcePureJs);
  const sigBlob = concatBytes(sshStr(SSH_ED25519), sshBytes(sig));
  const fullCert = concatBytes(body, sshBytes(sigBlob));

  return {
    certLine: `${SSH_ED25519_CERT} ${bytesToBase64(fullCert)} ${keyId}`,
    backend,
  };
}
