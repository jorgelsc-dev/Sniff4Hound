# Branching model

`main` is the only long-lived branch. It is protected, always releasable, and
never committed to directly — every change arrives through a pull request from
a short-lived auxiliary branch.

## Auxiliary branches

Branch off `main`, do the work, open a PR, delete the branch on merge.

| Prefix | For | Example |
| --- | --- | --- |
| `feat/` | New capability | `feat/quic-decoder` |
| `fix/` | Bug fix | `fix/capture-db-lock` |
| `sec/` | Security fix or hardening | `sec/jwt-key-rotation` |
| `docs/` | Documentation only | `docs/protocol-catalog` |
| `chore/` | Tooling, deps, CI, packaging | `chore/bump-vite` |
| `refactor/` | Behaviour-preserving cleanup | `refactor/store-transactions` |
| `test/` | Test-only changes | `test/decoder-fuzzing` |

Keep one concern per branch. A branch that fixes a bug *and* renames a module
is two reviews wearing one hat, and the bug fix is the one that gets rushed.

## Rules on `main`

- No direct pushes, including by the owner. Use a PR.
- No force pushes and no deletion.
- A pull request must be up to date with `main` and green on every required
  check before it can merge.
- Every commit needs a DCO sign-off (`git commit -s`). CI enforces this.
- `CODEOWNERS` review is required; the owner owns every path.

## Tests

`rust.yml` runs the Rust runtime and desktop shell checks (fmt, clippy
`-D warnings`, `cargo test`, `npm test`) on pull requests that touch them, and
builds the Debian packages. `ci.yml` runs the web console (lint, unit tests,
build), the landing, the strict docs build and the lockfile check.

## Required checks

These must pass before merge (see
[`.github/workflows/`](https://github.com/jorgelsc-dev/Sniff4Hound/tree/main/.github/workflows)).
They are listed below by the job name GitHub reports, which is what branch
protection matches on — not by workflow name:

- `Frontend lint + build` — ESLint with `--max-warnings=0`, production build
  of `web/`
- `Landing lint + build` — the same for `landing/`. `docs-pages.yml` only runs
  on push to `main`, so without this check a broken landing page would reach
  the published site before anything caught it.
- `Authorship and provenance` — DCO sign-off and the provenance checklist
- `Analyze (rust)` and `Analyze (javascript-typescript)` — CodeQL static analysis.
  Both jobs carry `if: visibility == 'public'`; on a private repo they are
  skipped rather than run.
- `dependency-review` — blocks pulling in vulnerable dependencies. It needs
  the repository dependency graph enabled.

## Releases

Every push to `main` that touches the runtime, the console, the shell or the
packaging runs `rust.yml`. It builds `sniff4hound` and `sniff4hound-desktop`
as `1.0.0~next.<UTC timestamp>` and publishes them as a `next-*` prerelease
(build jobs are read-only; only the publish job gets `contents: write`). It
then dispatches `docs-pages.yml`, which rebuilds the signed APT repository
(suite `next`) from the releases. `v*` releases feed the `stable` suite, and
the first will be `v1.0.0` at feature parity (see
[docs/rust-migration.md](rust-migration.md)).

## Security issues

Do not open a public pull request for an unfixed vulnerability. Follow
[SECURITY.md](https://github.com/jorgelsc-dev/Sniff4Hound/blob/main/SECURITY.md) and report it privately first.
