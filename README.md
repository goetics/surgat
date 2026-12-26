<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/surgat-lockup-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/surgat-lockup-light.svg">
    <img alt="surgat" src="assets/surgat-lockup-light.svg" width="240">
  </picture>
</p>

**Status:** `active`

Zero-standing-credentials, Face ID (WebAuthn) human-in-the-loop approval gate and ephemeral Ansible deploy runner.

## What `surgat` Does

`surgat` runs Ansible deployments from a single Python 3.12+ container that holds **no standing SSH private keys or SOPS age keys at rest**. On each deployment (triggered by a Forgejo push webhook or manually from the mobile-first PWA), an operator approves two separate Face ID (WebAuthn) stages from their phone:

1. **Stage 1 (`check`):** The browser unwraps `{ssh_ca_privkey, sops_age_key}` from its local vault (WebAuthn PRF with passphrase fallback), signs a fresh ephemeral Ed25519 keypair into a short-lived OpenSSH user certificate, and submits the assertion + cert + age key. `surgat` runs `ansible-playbook --check --diff`, computes a canonical `plan_hash`, and wipes all credentials in `finally`.
2. **Stage 2 (`apply`):** After reviewing the diff summary and `plan_hash`, a second Face ID approval binds a brand-new ephemeral keypair to `plan_hash`, runs `ansible-playbook` apply, wipes credentials, and notifies pass/fail.

## Architecture & Security Invariants

- **Zero standing credentials at rest:** Persistent SQLite (`/var/lib/surgat/state.db`) stores only registered WebAuthn passkey public keys and non-sensitive metadata. The container never persists `ssh_ca_privkey`, ephemeral SSH keys, SSH certs, or `SOPS_AGE_KEY`.
- **Two-stage Face ID WebAuthn + ephemeral Ed25519 SSH certs:**
  - Stage 1 challenge binds `(job_id, commit_sha, scope, pubkey_1, nonce_1)`.
  - Stage 2 challenge binds `(job_id, commit_sha, scope, plan_hash, pubkey_2, nonce_2)` with a new keypair (`pubkey_2 != pubkey_1`).
  - Certificates must be `ssh-ed25519-cert-v01@openssh.com` (`SSH_CERT_TYPE_USER`), signed by the configured `ssh_ca_pubkey`, exact principal (`infra` by default), empty extensions, matching `source-address` critical option, and bounded TTL (10m–30m).
- **RAM-only pending approvals:** Jobs, ephemeral keys, nonces, and challenges live strictly in memory with a 30m TTL; container restart fails closed.
- **Strict single-use state machine:** `PENDING_CHECK -> CHECKING -> AWAITING_APPLY -> APPLYING -> DONE | FAILED | EXPIRED | SUPERSEDED`. Replays and concurrent runs return `409 Conflict`.
- **Ephemeral execution & cleanup:** Per-job `0700` tmpfs directory with a dedicated `ssh-agent`, pinned `known_hosts`, `SOPS_AGE_KEY` injected only into the child process env (and redacted from logs), detached process group (`start_new_session=True`), wall-clock timeout (`SIGTERM` -> grace -> `SIGKILL`), and unconditional `finally` wipe.
- **Browser-independent SSE streaming:** Approvals return `202`; closing Safari never cancels a running job, and `GET /api/jobs/{id}/stream` replays buffered events via `Last-Event-ID`.

## Quickstart

### 1. Configure

Copy the template config and mount it read-only at `/etc/surgat/surgat.toml`:

```bash
cp surgat.example.toml surgat.toml
```

Supply only non-privileged settings in TOML (`rp_id`, `origin`, trusted `ca_pubkey_path`, `known_hosts_path`, repo URL, scopes) and scoped secrets via environment variables (`SURGAT_GIT_TOKEN`, `SURGAT_FORGEJO_WEBHOOK_SECRET`, `SURGAT_NOTIFY_TOKEN`, `SURGAT_NOTIFY_HMAC_SECRET`).

### 2. Enroll a Passkey

Mint a one-time enrollment token against the SQLite passkey store:

```bash
surgat enroll-token --config /etc/surgat/surgat.toml --label iPhone
```

### 3. Run the Server

```bash
surgat serve --config /etc/surgat/surgat.toml --web-dir web
```

### 4. Container

Build and run the non-root container (ships `ansible-core`, `community.sops`, `truenas_api_client`, pinned `sops`, and `openssh-client`):

```bash
docker build -t surgat:local .
docker run --rm -p 8080:8080 \
  --tmpfs /dev/shm:rw,noexec,nosuid,size=64m \
  -v "$(pwd)/surgat.toml:/etc/surgat/surgat.toml:ro" \
  -v "$(pwd)/ca.pub:/etc/surgat/ca.pub:ro" \
  -v "$(pwd)/known_hosts:/etc/surgat/known_hosts:ro" \
  -v surgat-state:/var/lib/surgat \
  surgat:local
```

## Development & Verification

Run the offline lint, format, typecheck, and test suite:

```bash
make check
```

## Documentation

- [docs/SPEC.md](docs/SPEC.md) — technical specification, invariants, and interface contracts
- [docs/PLAN.md](docs/PLAN.md) — architecture, module layout, API/webhook contracts, and verification strategy

## License

[MIT](LICENSE)
