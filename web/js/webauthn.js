// WebAuthn registration + authentication with PRF extension helpers for iOS Safari.

export function b64urlToBytes(b64url) {
  const pad = "=".repeat((4 - (b64url.length % 4)) % 4);
  const b64 = (b64url + pad).replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function bytesToB64url(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = "";
  for (let i = 0; i < arr.length; i++) bin += String.fromCharCode(arr[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export async function registerPasskey(serverOptions) {
  const publicKey = {
    ...serverOptions,
    challenge: b64urlToBytes(serverOptions.challenge),
    user: {
      ...serverOptions.user,
      id: b64urlToBytes(serverOptions.user.id),
    },
    excludeCredentials: (serverOptions.excludeCredentials ?? []).map((c) => ({
      ...c,
      id: b64urlToBytes(c.id),
    })),
    extensions: { prf: {} },
  };

  const cred = await navigator.credentials.create({ publicKey });
  if (!cred) throw new Error("Passkey registration cancelled");

  const extResults = cred.getClientExtensionResults?.() ?? {};
  const prfSupported = Boolean(extResults.prf?.enabled);

  return {
    prfSupported,
    credential: {
      id: cred.id,
      rawId: bytesToB64url(cred.rawId),
      type: cred.type,
      response: {
        attestationObject: bytesToB64url(cred.response.attestationObject),
        clientDataJSON: bytesToB64url(cred.response.clientDataJSON),
        transports: cred.response.getTransports?.() ?? [],
      },
    },
  };
}

export async function authenticatePasskey(serverOptions, prfSalt = null) {
  const publicKey = {
    ...serverOptions,
    challenge: b64urlToBytes(serverOptions.challenge),
    allowCredentials: (serverOptions.allowCredentials ?? []).map((c) => ({
      ...c,
      id: b64urlToBytes(c.id),
    })),
  };

  if (prfSalt) {
    publicKey.extensions = {
      prf: {
        eval: {
          first: prfSalt,
        },
      },
    };
  }

  const assertion = await navigator.credentials.get({ publicKey });
  if (!assertion) throw new Error("Passkey authentication cancelled");

  const extResults = assertion.getClientExtensionResults?.() ?? {};
  const prfFirst = extResults.prf?.results?.first ?? null;
  let prfOutput = null;
  if (prfFirst) {
    const normalized = ArrayBuffer.isView(prfFirst)
      ? new Uint8Array(prfFirst.buffer, prfFirst.byteOffset, prfFirst.byteLength)
      : new Uint8Array(prfFirst);
    if (normalized.length > 0) {
      prfOutput = normalized;
    }
  }

  return {
    prfOutput,
    assertion: {
      id: assertion.id,
      rawId: bytesToB64url(assertion.rawId),
      type: assertion.type,
      response: {
        authenticatorData: bytesToB64url(assertion.response.authenticatorData),
        clientDataJSON: bytesToB64url(assertion.response.clientDataJSON),
        signature: bytesToB64url(assertion.response.signature),
        userHandle: assertion.response.userHandle
          ? bytesToB64url(assertion.response.userHandle)
          : null,
      },
    },
  };
}
