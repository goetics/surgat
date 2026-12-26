# AGENTS.md

- **Verify:** Run `make check` offline before committing changes. Do not weaken, skip, or delete tests or linters to pass.
- **Public repo:** No secrets, PII, or personal paths.
- **Standards:** Follow [goetics/.github/STANDARDS.md](https://github.com/goetics/.github/blob/main/STANDARDS.md).
- **Visual Identity:** Follow [goetics/.github/BRAND.md](https://github.com/goetics/.github/blob/main/BRAND.md) for marks, favicons, and social cards.
- **Docs:** Architecture and requirements live in [docs/SPEC.md](docs/SPEC.md) and [docs/PLAN.md](docs/PLAN.md). Future Legion campaign state belongs under `/.state/legion/<cid>/` (gitignored).
- **Boundaries:**
  - Owned source: `src/`, `tests/`, `web/`
  - Never commit local data, caches, or run artifacts (`data/`, `artifacts/`, `results/`, `.state/`, `.env`).
  - Keep dependencies minimal; prefer stdlib and commit lockfiles (`uv.lock`).
- **Commits:** Small, imperative commits (`feat:`, `fix:`, `docs:`, `refactor:`). Never run `git push`, tag, or publish without explicit user authorization.
