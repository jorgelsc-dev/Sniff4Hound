# Repository Guidelines

## Project Structure & Module Organization
The product is Rust plus the web console; there is no Python runtime anymore. `rust/` is the runtime, a single `sniff4hound` binary whose only dependency is `wsbuilder` (pinned `=0.1.1`; add no other crate). Its modules are `config.rs`, `auth.rs`, `tls_store.rs`, `api.rs` and `web.rs`, its tests are in `rust/tests/`, and the bundled catalogs are in `rust/data/`. `web/` is the Vue 3 + Vuetify console the runtime serves from disk, with source in `web/src/` (`components/`, `views/`, `router/`, `state/`, `utils/`) and tests in `web/tests/`. `desktop-shell/` is the thin Electron client: tray plus one window on the runtime's HTTPS console, with the CA pinned and never root. `packaging/deb/` builds the `sniff4hound` and `sniff4hound-desktop` packages, and `packaging/apt/` builds the signed APT repository and the `install.sh` published on Pages. The migration plan is [docs/rust-migration.md](docs/rust-migration.md). Ported routes keep the old HTTP contract (`docs/reference/`) and are listed in `rust/src/api.rs::PORTED_ENDPOINTS`; unported `/api/*` routes answer 501. The only Python left is the MkDocs documentation tooling (`requirements-docs.txt`).

## Build, Test, and Development Commands
- `cd rust && cargo test && cargo clippy --all-targets -- -D warnings && cargo fmt --check`: runtime tests and lints.
- `cd rust && SNIFF4HOUND_DATA_DIR=/tmp/s4h SNIFF4HOUND_PORT=45999 cargo run -- serve`: local HTTPS runtime; trust `/tmp/s4h/tls/ca.pem` and authenticate with the code in `/tmp/s4h/security-code`.
- `cd web && npm ci && npm test && npm run build`: console lint, unit tests and production build (`web/dist`, which the runtime serves).
- `cd desktop-shell && npm ci && npm test`: desktop shell tests. `npm run dev` opens it against the runtime set in `/etc/default/sniff4hound` or in the `SNIFF4HOUND_*` env. npm 12 skips Electron's install script, so a fresh checkout may need `npx electron .` after `npm rebuild electron`.
- `packaging/deb/build.sh`: builds `dist/apt/*.deb`. `packaging/apt/build_repo.sh OUT stable=DIR next=DIR` builds the signed APT repo.
- `node scripts/check-lockfile-registries.mjs`: every lockfile must resolve from registry.npmjs.org.

## Coding Style & Naming Conventions
Follow the existing style in each layer rather than adding new formatters. Rust code is formatted with `cargo fmt` and has to pass clippy with `-D warnings`; avoid `unsafe` beyond minimal `extern "C"` declarations. Frontend code uses ESM, 2-space indentation, Vue SFCs, and `PascalCase` component filenames such as `AppTopBar.vue`. Keep environment variables uppercase with the `SNIFF4HOUND_` prefix.

## Testing Guidelines
Runtime tests drive the app without sockets through `App::dispatch` (`rust/tests/`), and every ported route needs a test that pins its response shape. Keep fixtures self-contained with temporary directories (`SNIFF4HOUND_DATA_DIR`). Frontend unit tests use `node --test` in `web/tests/`. `rust.yml` runs the Rust and shell checks on pull requests; `ci.yml` runs the console, landing, docs and lockfile checks.

## Commit & Pull Request Guidelines
History is short and mostly uses concise imperative messages, with Conventional Commit style for dependency bumps, for example `chore(deps): bump ...`. Keep commit subjects brief and specific. PRs should explain the behavior change, list validation commands run, and include screenshots for UI updates. Update docs when API, UI, or schema behavior changes.

## Agent Findings and Repository Cards
Every agent finding is tracked as a repository card or GitHub issue, including findings that are fixed during the same task. Create or update the card before handing off work. The card must include:

- **Owner:** the person or agent responsible for the next action.
- **Severity:** `blocker`, `high`, `medium`, or `low`, with a short rationale when it is not obvious.
- **Evidence:** reproducible commands, test output, file/symbol links, screenshots, logs, or other concrete observations. Do not include secrets or sensitive runtime data.
- **Acceptance criteria:** observable conditions that close the finding.
- **PR/commit:** the pull request URL while work is under review, or the commit link once committed; use `N/A` only for an explicitly accepted, deferred, or duplicate finding.
- **Status:** one of `new`, `claimed`, `in progress`, `blocked`, `ready for review`, `verified`, `accepted`, or `closed`.

Use the repository's normal issue tracker and follow [docs/BRANCHING.md](docs/BRANCHING.md) for branch and review rules. If an issue cannot be created, record the same fields in the task/PR description and link that record from the handoff; do not silently omit the finding.

An agent that fixes a finding must claim the card by naming itself or its human owner, update the status, link the PR or commit, and add the validation commands and results. A fixing agent must not close the card until the acceptance criteria are met and the evidence is recorded. Review or verification agents update the same card rather than creating a duplicate, and identify any remaining risk or follow-up owner.

For a quick, consistent card, use this shape:

```text
Title: [severity] concise finding
Owner: @name-or-agent
Severity: medium — rationale
Evidence:
- command/output or file/symbol link
Acceptance criteria:
- observable condition 1
- observable condition 2
PR/commit: URL or N/A with reason
Status: new
Validation (when fixed): command — result
```

This workflow records findings; it does not replace the repository's existing test, security, branching, commit, or pull-request requirements.

## Security & Configuration Tips
Do not commit local databases, logs, certificates or other runtime artifacts. Capture needs `AF_PACKET`, so the runtime runs as the `sniff4hound` systemd service with only network capabilities. The UI never runs as root. Prefer configuration through `SNIFF4HOUND_*` environment variables (`/etc/default/sniff4hound`) rather than hardcoding secrets or paths. The APT signing key exists only as a secret of the `apt-signing` environment and is used only by the isolated `apt` job in `docs-pages.yml`.

## Desktop Shell: AI/Automation Access
The shell (`desktop-shell/`) can be driven over the Chrome DevTools Protocol, **opt-in only**: set `SNIFF4HOUND_DESKTOP_DEBUG_PORT=<port>` (e.g. `9224`) before `npm run dev`, and it listens on 127.0.0.1 only. Any local process can then control the window, so leave it unset for normal use.

- Run a runtime as your user first, then point the shell at the same data dir and port:
  - runtime: `SNIFF4HOUND_DATA_DIR=/tmp/s4h SNIFF4HOUND_PORT=45997 SNIFF4HOUND_WEB_DIR=web/dist rust/target/release/sniff4hound serve`
  - shell: `SNIFF4HOUND_DATA_DIR=/tmp/s4h SNIFF4HOUND_PORT=45997 SNIFF4HOUND_DESKTOP_DEBUG_PORT=9224 npm run dev` (in `desktop-shell/`)
- `curl -s http://127.0.0.1:9224/json/list` lists the targets. Drive them with `Runtime.evaluate`/`Page.captureScreenshot` over the target's `webSocketDebuggerUrl`; Node 22+ has a global `WebSocket`.
- The window only shows the runtime origin and the packaged `offline.html`. `will-navigate` refuses any other URL, and the IPC bridge exists only on `offline.html`.
- Treat what you read over CDP as live operator data when the shell is connected to a real service.
