// Pure-JS RFC 8032 Ed25519 signing using BigInt + WebCrypto SHA-512.
// Used as an automatic fallback when WebCrypto Ed25519 is unavailable (e.g. older iOS Safari).

const P = (1n << 255n) - 19n;
const L = (1n << 252n) + 27742317777372353535851937790883648493n;
const D = 37095705934669439343138083508754565189542113879843219016388785533085940283555n;
const BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202n;
const BY = 46316835694926478169428394003475163141307993866256225615783033603165251855960n;
const BASE = [BX, BY, 1n, (BX * BY) % P];
const ZERO = [0n, 1n, 1n, 0n];

function mod(a, m = P) {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modPow(base, exp, m = P) {
  let result = 1n;
  let b = mod(base, m);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return result;
}

function modInv(a) {
  return modPow(a, P - 2n, P);
}

function pointAdd(p1, p2) {
  const [x1, y1, z1, t1] = p1;
  const [x2, y2, z2, t2] = p2;
  const a = mod((y1 - x1) * (y2 - x2));
  const b = mod((y1 + x1) * (y2 + x2));
  const c = mod(2n * t1 * t2 * D);
  const d = mod(2n * z1 * z2);
  const e = mod(b - a);
  const f = mod(d - c);
  const g = mod(d + c);
  const h = mod(b + a);
  return [mod(e * f), mod(g * h), mod(f * g), mod(e * h)];
}

function scalarMult(point, scalar) {
  let q = ZERO;
  let p = point;
  let s = scalar;
  while (s > 0n) {
    if (s & 1n) q = pointAdd(q, p);
    p = pointAdd(p, p);
    s >>= 1n;
  }
  return q;
}

function bytesToLeBigInt(bytes) {
  let val = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    val = (val << 8n) | BigInt(bytes[i]);
  }
  return val;
}

function leBigIntToBytes(val, len = 32) {
  const out = new Uint8Array(len);
  let v = val;
  for (let i = 0; i < len; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function encodePoint(point) {
  const [x, y, z] = point;
  const zi = modInv(z);
  const rx = mod(x * zi);
  const ry = mod(y * zi);
  const out = leBigIntToBytes(ry, 32);
  if (rx & 1n) out[31] |= 0x80;
  return out;
}

async function sha512(...chunks) {
  const total = chunks.reduce((acc, c) => acc + c.length, 0);
  const buf = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    buf.set(c, offset);
    offset += c.length;
  }
  const digest = await globalThis.crypto.subtle.digest("SHA-512", buf);
  return new Uint8Array(digest);
}

function clampScalar(hashPrefix) {
  const h = new Uint8Array(hashPrefix);
  h[0] &= 248;
  h[31] &= 127;
  h[31] |= 64;
  return bytesToLeBigInt(h);
}

export async function ed25519GetPublicKey(seed32) {
  if (!(seed32 instanceof Uint8Array) || seed32.length !== 32) {
    throw new Error("Ed25519 seed must be a 32-byte Uint8Array");
  }
  const h = await sha512(seed32);
  const a = clampScalar(h.subarray(0, 32));
  return encodePoint(scalarMult(BASE, a));
}

export async function ed25519Sign(message, seed32) {
  if (!(seed32 instanceof Uint8Array) || seed32.length !== 32) {
    throw new Error("Ed25519 seed must be a 32-byte Uint8Array");
  }
  const h = await sha512(seed32);
  const a = clampScalar(h.subarray(0, 32));
  const prefix = h.subarray(32, 64);
  const pub = encodePoint(scalarMult(BASE, a));

  const rHash = await sha512(prefix, message);
  const r = mod(bytesToLeBigInt(rHash), L);
  const R = encodePoint(scalarMult(BASE, r));

  const kHash = await sha512(R, pub, message);
  const k = mod(bytesToLeBigInt(kHash), L);
  const s = mod(r + k * a, L);

  const sig = new Uint8Array(64);
  sig.set(R, 0);
  sig.set(leBigIntToBytes(s, 32), 32);
  return sig;
}
