import {
  generateEd25519CaKeypair,
  parseOpenSSHEd25519PrivateKey,
  formatOpenSSHEd25519Pubkey,
  signOpenSSHEd25519Cert,
} from "./ssh_cert.js";
import { clearVault, getVaultMetadata, unwrapVault, wrapVault } from "./vault.js";
import { authenticatePasskey, registerPasskey } from "./webauthn.js";

const $ = (id) => document.getElementById(id);

let serverConfig = null;
let prfSupportedByPasskey = false;

async function apiJson(path, options = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json", ...(options.headers ?? {}) },
    ...options,
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(`${res.status} ${JSON.stringify(body.detail ?? body)}`);
  }
  return body;
}

async function refreshVaultUi() {
  const meta = await getVaultMetadata();
  if (!meta) {
    $("vault-status").textContent = "No vault stored in IndexedDB.";
    $("unlock-pass-field").hidden = true;
    return;
  }
  $("vault-status").textContent =
    `Vault ready (mode=${meta.mode}, created=${meta.createdAt})\nCA pubkey: ${meta.caPubkeySsh}`;
  $("unlock-pass-field").hidden = meta.mode !== "passphrase";
}

async function init() {
  try {
    serverConfig = await apiJson("/api/smoke/config");
    const policy = serverConfig.cert_policy;
    $("server-meta").textContent =
      `RP: ${serverConfig.rp_id} | principal=${policy.principal} | ` +
      `source-address=${policy.source_address ?? "(none)"} | ` +
      `client-test-ca=${serverConfig.allow_client_test_ca}`;
    if (serverConfig.has_registered_passkey) {
      $("reg-status").textContent = "Server already has a registered passkey in RAM.";
    }
  } catch (err) {
    $("server-meta").textContent = `Failed to load config: ${err.message}`;
  }
  await refreshVaultUi();
}

$("btn-register").addEventListener("click", async () => {
  $("reg-status").textContent = "Requesting Face ID passkey registration…";
  try {
    const opts = await apiJson("/api/smoke/register/options", {
      method: "POST",
      body: JSON.stringify({ label: "iPhone Safari" }),
    });
    const { credential, prfSupported } = await registerPasskey(opts);
    const verified = await apiJson("/api/smoke/register/verify", {
      method: "POST",
      body: JSON.stringify({ credential, prf_supported: prfSupported }),
    });
    prfSupportedByPasskey = prfSupported;
    $("reg-status").textContent =
      `Registered! credential_id=${verified.credential_id}\n` +
      `PRF supported: ${prfSupported ? "YES (Face ID can unwrap vault directly)" : "NO (use passphrase fallback)"}`;
  } catch (err) {
    $("reg-status").textContent = `Registration error: ${err.message}`;
  }
});

$("btn-gen-ca").addEventListener("click", async () => {
  const { privateKeyPem, publicKeySsh, backend } = await generateEd25519CaKeypair();
  $("ca-pem").value = privateKeyPem;
  $("ca-pub").value = publicKeySsh;
  $("age-key").value = "AGE-SECRET-KEY-1SURGATSMOKETESTDUMMYKEY000000000000000000000000000";
  $("vault-status").textContent = `Generated dummy CA keypair (Ed25519 backend=${backend}). Ready to wrap.`;
});

function readVaultInputs() {
  const sshCaPrivkeyPem = $("ca-pem").value.trim();
  const sopsAgeKey = $("age-key").value.trim();
  if (!sshCaPrivkeyPem || !sopsAgeKey) {
    throw new Error("Generate or paste both an OpenSSH Ed25519 CA private key and a dummy Age key.");
  }
  const { pub32 } = parseOpenSSHEd25519PrivateKey(sshCaPrivkeyPem);
  const caPubkeySsh = formatOpenSSHEd25519Pubkey(pub32, "surgat-smoke-ca");
  $("ca-pub").value = caPubkeySsh;
  return { sshCaPrivkeyPem, sopsAgeKey, caPubkeySsh };
}

$("btn-wrap-prf").addEventListener("click", async () => {
  $("vault-status").textContent = "Prompting Face ID for WebAuthn PRF secret…";
  try {
    const { sshCaPrivkeyPem, sopsAgeKey, caPubkeySsh } = readVaultInputs();
    const prfSalt = new Uint8Array(32);
    crypto.getRandomValues(prfSalt);

    // Fetch a throwaway server challenge solely to evaluate PRF on the registered passkey
    const ch = await apiJson("/api/smoke/challenge", { method: "POST" });
    const { prfOutput } = await authenticatePasskey(ch.options, prfSalt);
    if (!prfOutput) {
      throw new Error(
        "Authenticator did not return PRF output. Use 'Wrap with Passphrase' fallback instead.",
      );
    }
    await wrapVault({ sshCaPrivkeyPem, sopsAgeKey, caPubkeySsh, prfSecret: prfOutput, prfSalt });
    $("ca-pem").value = "";
    $("age-key").value = "";
    await refreshVaultUi();
  } catch (err) {
    $("vault-status").textContent = `PRF wrap error: ${err.message}`;
  }
});

$("btn-wrap-pass").addEventListener("click", async () => {
  $("vault-status").textContent = "Deriving PBKDF2-SHA256 key and wrapping vault…";
  try {
    const { sshCaPrivkeyPem, sopsAgeKey, caPubkeySsh } = readVaultInputs();
    const passphrase = $("passphrase").value;
    if (passphrase.length < 8) {
      throw new Error("Enter a passphrase of at least 8 characters.");
    }
    await wrapVault({ sshCaPrivkeyPem, sopsAgeKey, caPubkeySsh, passphrase });
    $("ca-pem").value = "";
    $("age-key").value = "";
    $("passphrase").value = "";
    await refreshVaultUi();
  } catch (err) {
    $("vault-status").textContent = `Passphrase wrap error: ${err.message}`;
  }
});

$("btn-clear-vault").addEventListener("click", async () => {
  await clearVault();
  await refreshVaultUi();
});

$("btn-smoke-approve").addEventListener("click", async () => {
  const t0 = performance.now();
  $("approve-status").textContent = "1/4 Fetching ephemeral keypair & WebAuthn challenge…";
  try {
    const meta = await getVaultMetadata();
    if (!meta) throw new Error("Wrap a vault first in Step 2.");

    const ch = await apiJson("/api/smoke/challenge", { method: "POST" });
    $("approve-status").textContent = "2/4 Prompting Face ID assertion…";

    const prfSalt = meta.mode === "prf" ? meta.prfSalt : null;
    const { assertion, prfOutput } = await authenticatePasskey(ch.options, prfSalt);

    $("approve-status").textContent = "3/4 Unwrapping vault & signing OpenSSH cert…";
    const secrets = await unwrapVault({
      prfSecret: prfOutput,
      passphrase: meta.mode === "passphrase" ? $("unlock-passphrase").value : null,
    });

    const nowSec = Math.floor(Date.now() / 1000);
    const ttl = Math.min(900, ch.cert_policy.max_ttl_seconds);
    const backdate = Math.min(30, Math.floor(ttl / 4));
    const validAfter = nowSec - backdate;
    const validBefore = validAfter + ttl;
    const { certLine, backend } = await signOpenSSHEd25519Cert({
      caPrivateKeyPem: secrets.sshCaPrivkeyPem,
      userPublicKeySsh: ch.ephemeral_pubkey_ssh,
      keyId: `surgat-smoke-${ch.session_id.slice(0, 8)}`,
      principals: [ch.cert_policy.principal],
      validAfter,
      validBefore,
      sourceAddress: ch.cert_policy.source_address,
      serial: nowSec,
    });

    $("approve-status").textContent = "4/4 Verifying assertion + cert on server…";
    const result = await apiJson("/api/smoke/verify", {
      method: "POST",
      body: JSON.stringify({
        session_id: ch.session_id,
        assertion,
        ssh_cert: certLine,
        age_key_present: secrets.sopsAgeKey.startsWith("AGE-SECRET-KEY-"),
        prf_used: meta.mode === "prf" && Boolean(prfOutput),
        ed25519_backend: backend,
        test_ca_pubkey_ssh: serverConfig?.allow_client_test_ca ? secrets.caPubkeySsh : null,
      }),
    });

    const elapsedMs = Math.round(performance.now() - t0);
    $("approve-status").textContent =
      `PASS in ${elapsedMs}ms\n` +
      `PRF used: ${result.prf_used} | Ed25519 backend: ${result.ed25519_backend} | Age key unwrapped: ${result.age_key_present}\n` +
      `CA fingerprint: ${result.cert.ca_fingerprint_sha256}\n\n` +
      `--- ssh-keygen -L -f ---\n${result.ssh_keygen_output}`;
  } catch (err) {
    $("approve-status").textContent = `FAIL: ${err.message}`;
  }
});

init();
