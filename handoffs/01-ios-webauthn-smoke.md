# Handoff `01-ios-webauthn-smoke`

- **Status & Base:** `VERIFIED` | Base `HEAD`: `c08292a` | Assurance: `standard` | Sensitivity: `nonsensitive`
- **Completed Scope:**
  - `src/surgat/crypto.py`: RAM-only Ed25519 ephemeral keygen, OpenSSH pubkey parser/formatter, canonical SHA-256 smoke challenge derivation, and strict `ssh-ed25519-cert-v01@openssh.com` user certificate verifier (`CertPolicy`, `VerifiedCert`, `CertVerificationError`).
  - `src/surgat/smoke.py` & `src/surgat/cli.py`: Standalone FastAPI smoke harness (`surgat smoke`) with RAM-only passkeys, atomic single-use sessions (`409` on replay/expiry), WebAuthn assertion verification, OpenSSH cert verification + `ssh-keygen -L -f` inspection, and static PWA serving.
  - `web/` zero-build ES-module PWA: `index.html`, `styles.css`, `manifest.webmanifest`, `js/ed25519.js` (RFC 8032 pure-JS fallback), `js/ssh_cert.js` (OpenSSH cert signer + CA keygen with WebCrypto-first + pure-JS fallback), `js/vault.js` (IndexedDB AES-256-GCM vault with HKDF-PRF + PBKDF2-600k passphrase fallback), `js/webauthn.js`, and `js/smoke.js`.
  - `tests/test_crypto_and_cert.py` & `tests/test_smoke_api.py`: 12 offline tests including real `ssh-keygen -L -f` & `ssh-keygen -y -f` verification of both WebCrypto and pure-JS certs, 12 negative security boundary checks, and API replay/expiry/error tests.
- **Contract & Invariant Deltas:** Stabilized `surgat.crypto` public API (`EphemeralKeypair`, `CertPolicy`, `VerifiedCert`, `CertVerificationError`, `verify_ssh_cert`) and `web/js/ssh_cert.js` (`signOpenSSHEd25519Cert`, `generateEd25519CaKeypair`).
- **Verification & Review Disposition:**
  - `Gate G1`: `make check` (`ruff check`, `ruff format --check`, `mypy --strict src`, `pytest -q`) -> 12 passed in ~0.35s offline.
  - `Cold Review`: `Gemini Neon (Medium)` read-only reviewer surfaced 2 `HIGH` defects (outbound `clientExtensionResults` potentially leaking PRF secret; `validBefore - validAfter = ttl + 30` exceeding `max_ttl_seconds` when `<= 900`) and 3 `LOW` notes (DataView PRF normalization, multiline cert smuggling, structured `403` detail). All 5 fixed + regression test added.
- **Uncertainties & Blockers:** `[ASSUMPTION]` Real iPhone Safari WebAuthn PRF & WebCrypto Ed25519 behavior ready to test over Tailscale HTTPS via `surgat smoke`.
- **Next-Session Minimal Read List:** `STATE.json`, `PLAN.md`, `SPEC.md`, `src/surgat/crypto.py`, `src/surgat/smoke.py`.
- **Next Executable Action:** Validate Slice 1 on iPhone Safari over Tailscale HTTPS, then start Slice 2 (`02-core-state-crypto-webauthn`).
- **Resource Delta:** unavailable (`null`)
