# Handoff `02-core-state-crypto-webauthn`

- **Status & Base:** `VERIFIED` | Base `HEAD`: `90f032b` | Assurance: `standard` | Sensitivity: `nonsensitive`
- **Completed Scope:**
  - `src/surgat/config.py`: Strict TOML + `SURGAT_*` env config loader (`ConfigDict(extra="forbid")`, `ServerConfig`, `SSHConfig` with `known_hosts_path`, `RepoConfig`, `WebhookConfig`).
  - `src/surgat/crypto.py`: Added `derive_check_challenge`, `derive_apply_challenge`, `normalize_diff`, and `compute_plan_hash`.
  - `src/surgat/models.py`: Strict `JobState` / `Stage` enums, `ALLOWED_TRANSITIONS` state machine, `StageChallenge`, `DiffSummary`, `JobRecord`, `StoredPasskey`, and bounded `JobLogBuffer` (replay + SSE fan-out).
  - `src/surgat/store.py`: `PersistentPasskeyStore` (SQLite WAL holding only passkey public keys + SHA-256 hashed single-use enroll tokens) and RAM-only `InMemoryJobStore` (atomic `run_lock` acquisition, superseding, 30m TTL expiry, fresh Stage 2 keypair, restart fail-closed).
  - `src/surgat/webauthn_gate.py` & `src/surgat/cli.py`: Multi-passkey `WebAuthnGate` (supports Apple Passwords PRF on iPhone + Bitwarden passphrase fallback on Linux) and `surgat enroll-token` CLI subcommand.
  - `tests/test_state_machine.py`, `tests/test_webauthn_gate.py`, `tests/test_crypto_and_cert.py`: 20 offline tests covering all Slice 1 & 2 security invariants.
- **Verification & Review Disposition:**
  - `Gate G1`: `make check` (`ruff check`, `ruff format --check`, `mypy --strict src`, `pytest -q`) -> 20 passed.
  - `Cold Review`: `Gemini Neon (Medium)` read-only reviewer caught 1 `HIGH` TOCTOU race on `run_lock` in `claim_stage_for_execution()` (fixed via atomic `await self.run_lock.acquire()` inside `_state_lock` + concurrent `asyncio.gather` regression test) and 4 `LOW` hardening items (`JobLogBuffer.close` full-queue eviction, SQLite WAL + connection closing, `fail_job` transition-before-mutate, hashed `_pending_reg` keys + `IntegrityError` mapping).
- **Next-Session Minimal Read List:** `STATE.json`, `PLAN.md`, `SPEC.md`, `src/surgat/store.py`, `src/surgat/models.py`, `src/surgat/config.py`.
- **Next Executable Action:** Begin Slice 3 (`03-ephemeral-executor-sse`).
- **Resource Delta:** unavailable (`null`)
