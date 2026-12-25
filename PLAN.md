# surgat Implementation Plan

## 1. Stack Decision: Python vs. Go + Python

**Decision: Single Python 3.12+ runtime** (FastAPI + uvicorn + `cryptography` + `webauthn` + `httpx` + `pydantic`, managed with `uv` and a committed `uv.lock`) sharing the container with `ansible-core`, `community.sops`, `truenas_api_client`, `sops`, and `openssh-client`.

**Why not Go + Python side-by-side:**
- The container must already ship Python 3.12+ for `ansible-core` and `truenas_api_client`.
- `surgat` is a single-operator, strictly serialized (`asyncio.Lock`) approval gate handling low request volume; Go's concurrency and throughput advantages do not move the needle here.
- Python's `cryptography` (Rust-backed Ed25519), `py_webauthn`, and `asyncio.create_subprocess_exec(..., start_new_session=True)` cover every crypto, WebAuthn, and process-group primitive cleanly in one language and one test suite.
- Adding Go would introduce a second toolchain, dual-language CI, and IPC/container supervision overhead without reducing attack surface (the container still executes Python Ansible). Revisit Go only if the approval gate is ever split onto a separate scratch host from the Ansible runner.

---

## 2. Module Layout

```text
surgat/
├── pyproject.toml                 # Dependencies, ruff, mypy, pytest config
├── uv.lock                        # Committed reproducible lockfile (added in Slice 1)
├── Makefile                       # Single offline `make check` gate
├── Dockerfile                     # Non-root python:3.12-slim + ansible-core + sops + openssh-client
├── surgat.example.toml            # Generic config template (no house hostnames or secrets)
├── .github/workflows/
│   └── ci.yml                     # Offline checks, JS cert vs ssh-keygen test, GHCR publish
├── src/surgat/
│   ├── __init__.py
│   ├── cli.py                     # `surgat serve`, `surgat enroll-token`
│   ├── config.py                  # TOML + SURGAT_* env config loader and strict validator
│   ├── models.py                  # State machine, transition guards, job/stage DTOs, log ring buffer
│   ├── store.py                   # Persistent SQLite (passkey pubkeys only) + RAM-only job/challenge store
│   ├── crypto.py                  # Ephemeral Ed25519 keys, challenge binding, OpenSSH cert verifier, plan_hash
│   ├── webauthn_gate.py           # Passkey registration & UV-required assertion verification
│   ├── executor.py                # Detached git checkout, per-job tmpfs + ssh-agent, SOPS env, timeout/killpg
│   ├── webhooks.py                # Forgejo HMAC-SHA256 inbound + hermes-bridge outbound notifier
│   └── app.py                     # FastAPI ASGI app, global asyncio.Lock, REST + SSE + static PWA mount
├── web/                           # Zero-build static PWA (native ES modules, same origin)
│   ├── index.html
│   ├── manifest.webmanifest
│   ├── sw.js                      # App-shell cache only; never caches /api/*
│   ├── styles.css
│   └── js/
│       ├── app.js                 # Mobile-first UI: vault setup, job card, diff view, SSE tail
│       ├── webauthn.js            # Face ID passkey + PRF extension + passphrase-unwrap fallback
│       ├── vault.js               # IndexedDB AES-256-GCM wrapper for {ssh_ca_privkey, sops_age_key}
│       ├── ssh_cert.js            # OpenSSH ssh-ed25519-cert-v01@openssh.com signer
│       └── vendor/                # Single-file audited Ed25519 fallback if iOS Safari WebCrypto lacks Ed25519
└── tests/
    ├── test_init.py
    ├── test_state_machine.py      # Transitions, 409 replays, superseding, TTL expiry, restart fail-closed
    ├── test_crypto_and_cert.py    # Challenge binding, plan_hash, Python cert verifier, JS cert vs ssh-keygen -L
    ├── test_webauthn_gate.py      # Registration token guard, assertion verification, origin/RP/challenge checks
    ├── test_executor.py           # Fake ansible-playbook: success, error, SIGTERM->SIGKILL timeout, tmpfs/agent wipe
    ├── test_webhooks.py           # Forgejo HMAC verification, hermes-bridge payloads
    └── test_api_e2e.py            # Full 2-stage flow, global lock 409, SSE disconnect/reattach
```

---

## 3. Security & Lifecycle Invariants

1. **Zero standing credentials at rest:**
   - Persistent volume (`/var/lib/surgat/state.db`) stores **only** registered WebAuthn passkey public keys (`credential_id`, `public_key_cose`, `sign_count`, `transports`, `label`) and non-sensitive job metadata.
   - Config/env supplies only non-privileged or scoped items: trusted `ssh_ca_pubkey`, Forgejo webhook HMAC secret, optional read-only git fetch token, and `hermes-bridge` notification URL/token.
   - Never persists `ssh_ca_privkey`, ephemeral SSH keys, SSH certs, or `SOPS_AGE_KEY`.
2. **RAM-only pending approvals (30m TTL):**
   - Pending jobs, ephemeral Ed25519 keypairs, nonces, and WebAuthn challenges live exclusively in `InMemoryJobStore`. Container restart drops all pending approvals (fail-closed).
3. **Strict single-use state machine:**
   - States: `PENDING_CHECK -> CHECKING -> AWAITING_APPLY -> APPLYING -> DONE | FAILED | EXPIRED | SUPERSEDED`.
   - Any approve request against a non-matching state, replayed challenge, wrong stage, or while global `asyncio.Lock` is held returns `409 Conflict`.
4. **Cryptographic challenge binding:**
   - Stage 1: `challenge_1 = sha256("surgat:v1:check\0" || job_id || commit_sha || scope || pubkey_1 || nonce_1)`
   - Stage 2: `challenge_2 = sha256("surgat:v1:apply\0" || job_id || commit_sha || scope || plan_hash || pubkey_2 || nonce_2)`
   - `plan_hash = sha256(commit_sha || "\n" || scope || "\n" || normalized_diff)`
   - Stage 2 generates a **brand-new** ephemeral Ed25519 keypair (`pubkey_2 != pubkey_1`).
5. **OpenSSH certificate enforcement (`crypto.py`):**
   - Must be `ssh-ed25519-cert-v01@openssh.com`, `SSH_CERT_TYPE_USER (1)`, signed by configured `ssh_ca_pubkey`.
   - Certified public key must equal the job stage's exact `pubkey_i`.
   - `valid_principals` must equal configured principal (`["infra"]`).
   - `extensions` must be empty (`{}`).
   - `critical_options["source-address"]` must match configured CIDR/IP.
   - `valid_after <= now <= valid_before` and `valid_before - valid_after <= max_cert_ttl` (configurable 10m–30m).
6. **Ephemeral execution & guaranteed cleanup (`executor.py`):**
   - Per-job directory under `tmpfs` (`/dev/shm/surgat-<job_id>-<rand>`, `0700`).
   - Spawns per-job `ssh-agent -D -a <tmpfs>/agent.sock`, loads ephemeral key + cert via `ssh-add`, and immediately unlinks the **private** key file before invoking `ansible-playbook` while retaining the non-secret public `<tmpfs>/cert.pub` for the job duration.
   - Supports a pinned `known_hosts` path/list in `surgat.toml` and sets `ANSIBLE_SSH_ARGS="-o IdentitiesOnly=yes -o IdentityFile=<tmpfs>/cert.pub -o StrictHostKeyChecking=yes -o UserKnownHostsFile=<path>"` in the child env (overriding any repo `ansible.cfg` path and guaranteeing attempt-#1 auth against hosts with `MaxAuthTries 3`).
   - Injects `SSH_AUTH_SOCK`, `ANSIBLE_SSH_ARGS`, and `SOPS_AGE_KEY` **only** into the child `ansible-playbook` process environment; redacts `SOPS_AGE_KEY` from streamed log lines.
   - Runs in a detached process group (`start_new_session=True`); hard wall-clock timeout (default 20m) sends `SIGTERM` to `-pgid`, waits 15s grace, then `SIGKILL` to `-pgid`.
   - `finally:` unconditionally terminates `ssh-agent`, wipes and removes `<tmpfs>` dir (including `cert.pub`) and detached git worktree, and clears in-memory secret references.
7. **Browser-independent execution & SSE reattach:**
   - Approval returns `202` after spawning an `asyncio.Task`; closing iPhone Safari never cancels the run.
   - `GET /api/jobs/{id}/stream` replays buffered log events (with `Last-Event-ID` support) before tailing live output.

---

## 4. HTTP API & Webhook Contracts

### 4.1 Inbound: Forgejo Push Webhook
- **Endpoint:** `POST /webhooks/push`
- **Headers:** `X-Hub-Signature-256: sha256=<hex>` (fallback `X-Forgejo-Signature`), `X-Forgejo-Event: push`
- **Verification:** Constant-time HMAC-SHA256 over raw request body; invalid/missing signature -> `401`.
- **Behavior:**
  - Ignores non-configured branch refs or branch deletions (`202 {"ignored": true}`).
  - Extracts 40-char hex `after` (`commit_sha`), fetches repo read-only, verifies `commit_sha` resolves.
  - Marks any existing `PENDING_CHECK` job for the same `(repo, scope)` as `SUPERSEDED`.
  - Creates a `PENDING_CHECK` job (30m TTL, fresh `pubkey_1` + `challenge_1`), fires `job.check_pending` to `hermes-bridge`, returns `201 {"job_id", "commit_sha", "state", "approve_url"}`.

### 4.2 Outbound: `hermes-bridge` Notification Webhook
- **Target:** Configured `notify.url` (`POST`, `Content-Type: application/json`, 10s timeout, bounded retry on 5xx/network).
- **Headers:** `X-Surgat-Event: <event>`, optional `Authorization: Bearer <token>` and `X-Surgat-Signature-256: sha256=<hex>`.
- **Events:** `job.check_pending`, `job.apply_pending`, `job.completed`, `job.failed`, `job.expired`.
- **Payload (read-only metadata, never secrets):**
  ```json
  {
    "event": "job.apply_pending",
    "job_id": "01J...",
    "repo": "org/example-deployment",
    "branch": "main",
    "scope": "site.yml",
    "commit_sha": "a1b2c3d4...",
    "commit_short": "a1b2c3d4",
    "commit_message": "chore: bump caddy image digest",
    "author": "operator",
    "state": "AWAITING_APPLY",
    "plan_hash": "sha256:...",
    "diff_summary": { "changed": 2, "ok": 14, "failed": 0, "excerpt": "..." },
    "approve_url": "https://surgat.example.ts.net/#/jobs/01J...",
    "expires_at": "2026-12-25T05:00:00Z",
    "timestamp": "2026-12-25T04:30:00Z"
  }
  ```

### 4.3 Operator REST & SSE API (Same-Origin PWA)
| Method & Path | Purpose | Status Codes |
| :--- | :--- | :--- |
| `GET /healthz` | Liveness probe | `200` |
| `GET /api/config/public` | RP ID, scopes, cert policy, CA fingerprint, enrollment status | `200` |
| `POST /api/webauthn/register/options` | Begin passkey registration (requires one-time CLI `enroll_token`) | `200`, `401` |
| `POST /api/webauthn/register/verify` | Verify & persist passkey public key, consume `enroll_token` | `201`, `400`, `401` |
| `GET /api/jobs` | List active and recent jobs (metadata only) | `200` |
| `POST /api/jobs` | Manual PWA trigger (`{scope, ref?}` -> fetch + pin `commit_sha`) | `201`, `400`, `502` |
| `GET /api/jobs/{job_id}` | Job details, diff summary, `plan_hash`, and active stage challenge + `ephemeral_pubkey_ssh` | `200`, `404` |
| `POST /api/jobs/{job_id}/approve` | Submit `{stage, assertion, ssh_cert, age_key}` to start Stage 1 or Stage 2 | `202`, `403`, `404`, `409` |
| `POST /api/jobs/{job_id}/cancel` | Cancel pending job (or request abort on running job) | `200`, `404`, `409` |
| `GET /api/jobs/{job_id}/stream` | SSE log stream (`id`, `event: log|state`, `data`); supports `Last-Event-ID` replay | `200`, `404` |

---

## 5. Verification Strategy

All unit and integration tests run **offline** under `make check` (`ruff check`, `ruff format --check`, `mypy src`, `pytest`):

1. **JS OpenSSH cert signer vs. real `ssh-keygen -L -f`:**
   - `tests/test_crypto_and_cert.py` invokes `web/js/ssh_cert.js` (via `node` or `bun`) with a freshly generated test CA key and ephemeral pubkey, writes the resulting `ssh-ed25519-cert-v01@openssh.com` cert to disk, runs `ssh-keygen -L -f <cert>`, and asserts exit code `0` plus exact `Type`, `Signing CA`, `Principals: infra`, `Critical Options: source-address <cidr>`, `Extensions: (none)`, and validity window.
   - Cross-checks the same cert against Python's `surgat.crypto.verify_ssh_cert()`, plus negative tests (wrong CA, extra extension, wrong principal, wrong `source-address`, pubkey mismatch, expired/excessive TTL, flipped signature bit).
2. **TOCTOU & replay rejection (`409`):**
   - Double-submit Stage 1 approve -> first `202`, second `409`.
   - Concurrent approve on a second job while `asyncio.Lock` is held -> `409`.
   - Stage 2 approve with Stage 1 cert/pubkey or mutated `plan_hash` -> `403`/`409`.
   - Expired job (clock-injected past 30m TTL) -> transitions to `EXPIRED`, approve returns `409`.
   - Superseded job approve -> `409`.
   - Fresh `InMemoryJobStore` (simulating restart) -> `404` (fail-closed).
3. **`tmpfs`, `ssh-agent`, and `SOPS_AGE_KEY` cleanup:**
   - Fake `ansible-playbook` executable verifies `ssh-add -L` sees the ephemeral cert and `SOPS_AGE_KEY` is present in child env.
   - Tests three outcomes: (a) clean exit `0`, (b) non-zero exit `2`, (c) `SIGTERM`-ignoring hang exceeding wall-clock timeout -> verifies `SIGKILL` kills the whole process group, `ssh-agent` process is gone, `<tmpfs>` directory is deleted, and `SOPS_AGE_KEY` never appears in parent env or SSE output.
4. **SSE detach/reattach & webhook authenticity:**
   - Client disconnects mid-run; run completes in background; new SSE client receives full buffered log + terminal `state` event.
   - Forgejo webhook tests cover valid HMAC, bad HMAC (`401`), wrong event/branch (`202`), and superseding prior pending jobs.

---

## 6. Ordered Implementation Slices

1. **Slice 1 — iOS Safari WebAuthn PRF + OpenSSH Cert Smoke Test (validate iPhone ergonomics first)**
   - Add core Python dependencies (`fastapi`, `uvicorn`, `cryptography`, `webauthn`, `httpx`, `pydantic`, `ruff`, `mypy`) and commit `uv.lock`.
   - Build minimal smoke server + `web/js/webauthn.js`, `web/js/vault.js`, `web/js/ssh_cert.js` (with passphrase-unwrap fallback if PRF is unavailable).
   - Test end-to-end on real iPhone Safari over Tailscale HTTPS: Face ID enroll -> PRF wrap/unwrap of dummy `{ssh_ca_privkey, sops_age_key}` -> sign ephemeral pubkey -> server verifies cert with `ssh-keygen -L -f` and `crypto.verify_ssh_cert()`. Confirm whether native iOS Safari WebCrypto `Ed25519` works or if the single-file JS Ed25519 fallback is needed.
2. **Slice 2 — Core State Machine, Crypto Binding, Persistent Passkey Store, & WebAuthn Gate**
   - Implement `config.py`, `models.py`, `store.py`, `crypto.py`, `webauthn_gate.py`, and `surgat enroll-token`.
   - Full offline test coverage for state transitions, `plan_hash`, challenge binding, cert validation, TTL expiry, and `409` replay rejection.
3. **Slice 3 — Ephemeral Ansible Executor & SSE Log Streaming**
   - Implement `executor.py` (detached git checkout, per-job `tmpfs` + `ssh-agent`, pinned `known_hosts`, retained non-secret `<tmpfs>/cert.pub` with `ANSIBLE_SSH_ARGS="-o IdentitiesOnly=yes -o IdentityFile=<tmpfs>/cert.pub -o StrictHostKeyChecking=yes -o UserKnownHostsFile=<path>"`, `SOPS_AGE_KEY` env injection, log redaction, `SIGTERM -> SIGKILL` process-group timeout, guaranteed `finally` wipe), global `asyncio.Lock`, and `GET /api/jobs/{id}/stream`.
   - Automated tests with fake `ansible-playbook` for success, failure, timeout cleanup, and SSE reattach.
4. **Slice 4 — Webhooks & Full Two-Stage Orchestration**
   - Implement `webhooks.py` (Forgejo HMAC inbound + `hermes-bridge` outbound), `POST /webhooks/push`, manual `POST /api/jobs`, and Stage 1 -> `AWAITING_APPLY` -> Stage 2 lifecycle.
   - End-to-end API tests covering both stages.
5. **Slice 5 — Production Zero-Build PWA**
   - Finish `web/` mobile-first UI: vault onboarding/passphrase fallback/wipe, pending job card, diff summary & `plan_hash` view, Face ID Stage 1 & Stage 2 approval buttons, live SSE terminal log, manual trigger.
6. **Slice 6 — Container Image, Example Config, & GHCR CI**
   - Add `Dockerfile` (`python:3.12-slim` + `ansible-core==2.21.5` + `community.sops` pre-installed into `/usr/share/ansible/collections` for offline deploys + `truenas_api_client @ git+https://github.com/truenas/api_client.git@TS-25.10.7` (or pinned build-arg; avoids SCRAM auth default absent in TrueNAS 25.10) + pinned `sops` + `openssh-client`), `surgat.example.toml`, and `.github/workflows/ci.yml` (offline `make check`, JS cert `ssh-keygen` gate, GHCR build/push by digest).
