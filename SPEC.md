# surgat Technical Specification (`SPEC.md`)

Epistemic tags: `[REQ]` user requirement, `[ASSUMPTION]` premise to verify, `[DECISION: ADR-NNN]` chosen architecture, `[OPEN]` unresolved question.

## 1. Functional & Nonfunctional Requirements

- `[REQ]` Zero standing credentials at rest: container never persists `ssh_ca_privkey`, static SSH private keys, ephemeral SSH keys/certs, or `SOPS_AGE_KEY`. Persistent storage holds only registered WebAuthn passkey public keys and non-sensitive metadata.
- `[REQ]` Single small Python 3.12+ container serving both the FastAPI backend and zero-build static PWA on the same origin (fronted by Caddy over Tailscale HTTPS).
- `[REQ]` Two-stage approval workflow:
  1. Stage 1 (`check`): ephemeral Ed25519 keypair `pubkey_1` + WebAuthn challenge bound to `(job_id, commit_sha, scope, pubkey_1, nonce_1)` -> client unwraps `{ssh_ca_privkey, sops_age_key}` via WebAuthn PRF (or passphrase fallback), signs `pubkey_1` into an OpenSSH user cert (`ssh-ed25519-cert-v01@openssh.com`, principal `infra`, zero extensions, `source-address` critical option, 10m–30m TTL), and POSTs `{assertion, ssh_cert, age_key}`. Server verifies assertion + cert, runs `ansible-playbook --check --diff`, wipes creds in `finally`, and computes `plan_hash = sha256(commit_sha || "\n" || scope || "\n" || normalized_diff)`.
  2. Stage 2 (`apply`): fresh ephemeral keypair `pubkey_2` + WebAuthn challenge bound to `(job_id, commit_sha, scope, plan_hash, pubkey_2, nonce_2)` -> second Face ID approval runs `ansible-playbook` apply, wipes creds, and notifies pass/fail.
- `[REQ]` Strict single-use state machine: `PENDING_CHECK -> CHECKING -> AWAITING_APPLY -> APPLYING -> DONE | FAILED | EXPIRED | SUPERSEDED`. Replays and concurrent runs return `409`.
- `[REQ]` RAM-only pending approvals with 30m TTL (process restart fails closed).
- `[REQ]` Browser-independent execution: closing Safari never cancels a running job; SSE (`GET /api/jobs/{id}/stream`) reattaches to buffered logs.
- `[REQ]` Hard subprocess wall-clock timeout (default 20m: `SIGTERM` -> grace -> `SIGKILL` process group) with guaranteed `finally` cleanup.
- `[REQ]` Pinned `known_hosts` + retained non-secret `<tmpfs>/cert.pub` with `ANSIBLE_SSH_ARGS="-o IdentitiesOnly=yes -o IdentityFile=<tmpfs>/cert.pub -o StrictHostKeyChecking=yes -o UserKnownHostsFile=<path>"`.
- `[ASSUMPTION]` iOS Safari supports WebAuthn PRF extension on iOS 18+ passkeys; a PBKDF2-SHA256 passphrase-unwrap fallback is required for older devices or non-PRF authenticators. Validate on real iPhone Safari in Slice 1.
- `[ASSUMPTION]` iOS Safari WebCrypto `Ed25519` support may vary by iOS version; `web/js/ssh_cert.js` auto-detects WebCrypto `Ed25519` and falls back to a minimal pure-JS RFC 8032 Ed25519 implementation. Validate in Slice 1.

## 2. Module Boundaries & Dependency Rules

- `src/surgat/crypto.py`: Pure cryptographic primitives (ephemeral Ed25519 keygen, OpenSSH public key encoding, canonical challenge derivation, OpenSSH user cert parsing & verification, `plan_hash`). Zero I/O, zero FastAPI imports.
- `src/surgat/smoke.py`: Slice 1 standalone smoke router & in-memory session harness (depends on `crypto.py` and `webauthn`).
- `src/surgat/cli.py`: CLI entrypoint (`surgat smoke`, later `surgat serve`, `surgat enroll-token`).
- `web/`: Zero-build static ES modules (`index.html`, `manifest.webmanifest`, `styles.css`, `js/{ed25519,ssh_cert,vault,webauthn,smoke}.js`). No npm build step or bundler.

## 3. Domain Invariants & State Transitions

### Slice 1 (Smoke Test Harness) Invariants
- Every smoke challenge session is single-use and RAM-only with a 10m TTL.
- Re-submitting `/api/smoke/verify` for an already-consumed session returns `409 Conflict`.
- `verify_ssh_cert()` rejects any certificate where:
  - key type != `ssh-ed25519-cert-v01@openssh.com`
  - cert type != `1` (`SSH_CERT_TYPE_USER`)
  - certified public key != expected ephemeral `pubkey`
  - signing CA key != expected trusted `ca_pubkey`
  - `valid_principals` != `[expected_principal]`
  - `extensions` is non-empty
  - `critical_options.get("source-address")` != `expected_source_address` (when configured)
  - `valid_before <= valid_after`, `now < valid_after`, `now > valid_before`, or `(valid_before - valid_after) > max_ttl_seconds`
  - Ed25519 signature over the certificate body fails verification under `ca_pubkey`
  - trailing unparsed bytes exist in the certificate blob

## 4. Public Interface Contracts (Slice 1)

### `surgat.crypto`
- `EphemeralKeypair(private_key_bytes: bytes, public_key_bytes: bytes, public_key_ssh: str)`
- `CertPolicy(ca_pubkey_ssh: str, principal: str = "infra", source_address: str | None = None, max_ttl_seconds: int = 1800, clock_skew_seconds: int = 30)`
- `VerifiedCert(serial: int, key_id: str, principals: tuple[str, ...], valid_after: int, valid_before: int, critical_options: dict[str, str], extensions: dict[str, str], ca_fingerprint_sha256: str)`
- `CertVerificationError(ValueError)` with `.code: str`
- `generate_ephemeral_ed25519() -> EphemeralKeypair`
- `parse_openssh_ed25519_pubkey(ssh_pub: str) -> bytes` (returns raw 32-byte Ed25519 public key)
- `format_openssh_ed25519_pubkey(raw_pub: bytes, comment: str = "") -> str`
- `derive_smoke_challenge(session_id: str, pubkey_ssh: str, nonce: str) -> bytes` (32-byte SHA-256)
- `verify_ssh_cert(cert_line: str, expected_pubkey_bytes: bytes, policy: CertPolicy, now: int | None = None) -> VerifiedCert`

### `surgat.smoke` HTTP API
- `GET /healthz` -> `200 {"status": "ok"}`
- `GET /api/smoke/config` -> `200 {"rp_id", "rp_name", "origin", "cert_policy"}`
- `POST /api/smoke/register/options` -> `200 {challenge, rp, user, ...}`
- `POST /api/smoke/register/verify` -> `201 {"credential_id", "sign_count", "prf_supported"}` | `400`
- `POST /api/smoke/challenge` -> `201 {"session_id", "ephemeral_pubkey_ssh", "nonce", "challenge_b64url", "options", "cert_policy", "expires_at"}` | `400` (if no passkey registered)
- `POST /api/smoke/verify` -> `200 {"ok": true, "cert": {...}, "ssh_keygen_output": "...", "prf_used": bool, "ed25519_backend": str, "age_key_present": bool}` | `403` (bad assertion or cert) | `404` (unknown session) | `409` (replayed/expired session)

## 5. Concurrency & Ordering Model
- Slice 1 smoke sessions live in an in-memory dict guarded by an `asyncio.Lock` for atomic consume-once state transitions.

## 6. Resource Ceilings
- Smoke session TTL: 600s; max concurrent in-memory smoke sessions: 128 (oldest expired pruned on create).

## 7. Failure Isolation & Recovery
- Invalid WebAuthn assertions or invalid SSH certs never crash the server; they return structured `403` JSON with a machine-readable `code` and still wipe/discard ephemeral private keys on terminal consumption.

## 8. Acceptance Criteria (Slice 1)
- `web/js/ssh_cert.js` signs a test ephemeral Ed25519 pubkey using an OpenSSH Ed25519 CA key and passes real `ssh-keygen -L -f` with exact expected fields (`Principals: infra`, `source-address`, `Extensions: (none)`).
- `surgat.crypto.verify_ssh_cert()` accepts valid certs from both `ssh-keygen -s` and `web/js/ssh_cert.js`, and rejects all negative boundary cases with typed `CertVerificationError`.
- `/api/smoke/*` enforces single-use sessions (`409` on replay) and validates certs end-to-end.
- Zero-build `web/` smoke UI loads cleanly on iOS Safari over HTTPS and guides Face ID registration -> PRF/passphrase vault wrap -> Face ID approval + cert signing -> server verification.
