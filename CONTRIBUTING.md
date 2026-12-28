# Contributing to komainu

## Branches

| Branch | Role |
| --- | --- |
| `develop` | Integration branch. All day-to-day work is merged here. |
| `main` | The latest release. It is also the production branch of <https://komainu.id>. |
| `hotfix/*` | An urgent fix to what is already released, branched from `main`. |

The website is built from `docs/` and `Cargo.toml` and deployed whenever `main` changes. Work
therefore collects on `develop` and reaches `main` only as part of a release, so the site never
describes a version that is not on crates.io yet.

Both `develop` and `main` are protected: changes go through a pull request, and the `check` CI job
must pass. CI rejects a pull request to `main` unless its head branch is `develop` or `hotfix/*`.

### Day-to-day work

1. Branch from `develop`. Name the branch `feature/...`, `fix/...`, `docs/...` or similar.
2. Open the pull request against `develop`.
3. Merge it with a merge commit. Squash and rebase merges are disabled.

### Releasing

Follow [docs/releasing.md](docs/releasing.md). In short: bump the version and the changelog on
`develop`, open a pull request from `develop` to `main`, merge it, then publish from `main`.

### Hotfixes

Use a hotfix when the released site or crates need a fix and `develop` already holds changes that
must not be published yet.

1. Branch `hotfix/...` from `main` and open the pull request against `main`.
2. After it is merged, open a pull request from `main` to `develop` so `develop` has the fix too.

## Checks

Run these before you open a pull request:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --features pg-tests -- -D warnings
cargo test --workspace
cargo test --workspace --features pg-tests   # needs Docker (a shared PostgreSQL container)
```

The database tests share one PostgreSQL container (`komainu-test-postgres-16-v1`, started by the private `komainu-test-support` crate) and create an empty database per test. The container is left running after the tests so that later runs reuse it. Remove it when you no longer need it:

```sh
docker rm -f -v komainu-test-postgres-16-v1
```

If you changed `site/`, `docs/` or `Cargo.toml`, also build the site:

```sh
cd site && npm ci && npm run build && npm run check:links
```

## Dependency updates

Dependabot opens pull requests against `develop` every Monday. It is configured in
[.github/dependabot.yml](.github/dependabot.yml).

- Cargo patch updates in the workspace arrive grouped, and so do minor and patch updates for npm
  and GitHub Actions. The updates for the fuzz crates are grouped into one pull request, whatever
  the size of the version bump. Every other update arrives in its own pull request.
- Security updates do not wait for Monday and are never grouped.
- Before merging, look at the results of `mcp-e2e` and `deny` as well as `check`. Neither of the two
  is a required check.
- Dependabot pull requests do not need an issue reference or a changelog entry. If an update has a
  user-visible effect, a maintainer adds it to the changelog.
- Some crates have to be upgraded together (the RustCrypto crates, for example), so CI may fail on
  the separate pull requests. In that case, upgrade them by hand in one pull request. Dependabot
  closes its own pull requests once they are no longer needed.
- When you add a GitHub Action, pin it to a commit SHA and put the version in a comment.
- Dependabot does not update the Rust toolchain or the images in `conformance/`. Update them by
  hand.

## Commits and changelog

- Commit subjects follow [Conventional Commits](https://www.conventionalcommits.org/)
  (`feat(scope): ...`, `fix: ...`, `docs: ...`). Reference the issue in the body with `Refs #123`.
- Add user-visible changes to the `[Unreleased]` section of [CHANGELOG.md](CHANGELOG.md).

## Security issues

Do not open a public issue for a vulnerability. See [SECURITY.md](SECURITY.md).
