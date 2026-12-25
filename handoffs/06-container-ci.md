# Handoff `06-container-ci` (Campaign Complete)

- **Status & Base:** `VERIFIED` | Base `HEAD`: `f7245d9` | Assurance: `standard` | Sensitivity: `nonsensitive`
- **Completed Scope (Slices 3–6):**
  - **Slice 3 (`src/surgat/executor.py`, `tests/test_executor.py`):** Detached git checkout with exact 40-char SHA verification, per-job `tmpfs` (`sg-<rand>/a.sock` keeping `sun_path` well under 108B), isolated `ssh-agent`, immediate private key wipe + retained non-secret `<tmpfs>/cert.pub`, pinned `known_hosts` via `ANSIBLE_SSH_ARGS="-o IdentitiesOnly=yes -o IdentityFile=<tmpfs>/cert.pub -o StrictHostKeyChecking=yes -o UserKnownHostsFile=<path>"`, `SOPS_AGE_KEY` child-only env + log redaction, `SIGTERM -> grace -> SIGKILL` process-group timeout, and guaranteed `finally` wipe.
  - **Slice 4 (`src/surgat/webhooks.py`, `src/surgat/app.py`, `tests/test_webhooks.py`, `tests/test_api_e2e.py`):** Constant-time Forgejo HMAC-SHA256 webhook (`POST /webhooks/push`), `hermes-bridge` outbound notifier, full production FastAPI app (`surgat serve`), background `asyncio.Task` execution surviving tab closes, and SSE `Last-Event-ID` log replay.
  - **Slice 5 (`web/index.html`, `web/js/app.js`, `web/sw.js`, `web/styles.css`):** Production zero-build mobile-first PWA supporting both 1-tap Apple Passwords PRF (iPhone) and Bitwarden/passphrase AutoFill (Linux), deep-link `/#/jobs/<id>` routing, Stage 1 diff viewer, live SSE log tail, and XSS-safe DOM rendering.
  - **Slice 6 (`Dockerfile`, `surgat.example.toml`, `.github/workflows/ci.yml`):** Non-root `python:3.12-slim` image with `ansible-core==2.21.5`, offline pre-installed `community.sops` in `/usr/share/ansible/collections`, pinned `truenas_api_client @ TS-25.10.7`, SHA-256 verified `sops`, and GHCR CI publishing by digest.
- **Verification & Review Disposition:**
  - `Gate G2`: `make check` (`ruff check`, `ruff format --check`, `mypy --strict src`, `pytest -q`) -> 25 passed offline + `node --check` on all JS modules + `surgat.example.toml` validated via `load_config`.
  - Real iPhone Safari verified in Slice 1: Apple Passwords PRF + native WebCrypto `Ed25519` AND Bitwarden + passphrase fallback both pass end-to-end against real `ssh-keygen -L -f`.
- **Uncertainties & Blockers:** None.
- **Next Executable Action:** Review local commits and run `gh repo create` / `git push` when authorized.
- **Resource Delta:** unavailable (`null`)
