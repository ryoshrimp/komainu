# Releasing to crates.io

komainu is published as eighteen crates. They depend on each other, so they are published in this
order (the order is encoded in `scripts/release.py`):

1. `komainu-jose`
2. `komainu-cose`
3. `komainu-status-list`
4. `komainu-mdoc`
5. `komainu-sd-jwt`
6. `komainu-domain`
7. `komainu-application`
8. `komainu-adapter-std`
9. `komainu-adapter-reqwest`
10. `komainu-testkit`
11. `komainu-adapter-postgres`
12. `komainu-resource-server`
13. `komainu-vci`
14. `komainu-vc-postgres`
15. `komainu-vc-http`
16. `komainu-http`
17. `komainu`
18. `komainu-server`

`komainu-jose` does not depend on the other crates, so it goes first.
`komainu-cose` and `komainu-sd-jwt` depend only on `komainu-jose`, `komainu-status-list` depends
only on `komainu-jose` and `komainu-cose`, and `komainu-mdoc` depends only on `komainu-jose` and
`komainu-cose`, so they follow right after (`komainu-status-list` and `komainu-mdoc` after
`komainu-cose`).

`komainu-testkit` comes before `komainu-adapter-postgres` and `komainu-http` because
`komainu-adapter-postgres`, `komainu-http`, `komainu` and `komainu-server` all have a versioned
dev-dependency on `komainu-testkit`, which `cargo publish -p` resolves from the registry.

`scripts/release.py` checks `ORDER` against `cargo metadata` before it does anything else: every
workspace crate that is published must be listed exactly once, and each crate must come after every
crate it depends on with a version requirement, including dev-dependencies. Dependencies without a
version requirement (path only) are dropped from the package and are not checked.

## Before publishing

- Set the new version in `[workspace.package]` and in the `version = "..."` of every internal
  crate in `[workspace.dependencies]` of the root `Cargo.toml`.
- Move the entries under `[Unreleased]` in `CHANGELOG.md` to a section for the new version with
  the release date, and update the links at the bottom of the file.
- Run the checks in the README's Development section, then merge that PR to `develop`.
- Open a pull request from `develop` to `main` and merge it with a merge commit. `main` is the
  production branch of the website, which is built from `docs/` and `Cargo.toml`, so merge it
  only when you are ready to publish. See [CONTRIBUTING.md](../CONTRIBUTING.md#branches).
- Run `python3 scripts/release.py` (dry-run, no token needed). It runs
  `cargo publish --workspace --dry-run --locked`, which packages and verifies every crate against
  a local overlay of the others, so crates that depend on a not-yet-published version still pass.

`komainu-application` lists `komainu-testkit` as a path-only dev-dependency. `komainu-testkit`
depends on `komainu-application`, so a versioned dev-dependency would make `cargo package` fail
on the cycle; without a version, the dev-dependency is dropped from the package.

## One-time Trusted Publishing setup

Publishing uses GitHub Actions OIDC, not a stored crates.io API token.

1. Create the GitHub `crates-io` deployment environment. Restrict deployment branches to `main`;
   enable required reviewers if your plan supports it.
2. As an owner on crates.io, open the **Trusted Publishing** settings of **each** of the eighteen
   crates above and add the same GitHub publisher:

   | Field | Value |
   | --- | --- |
   | Repository owner | `ryoshrimp` |
   | Repository name | `komainu` |
   | Workflow filename | `release.yml` (not the full path) |
   | Environment | `crates-io` |

   A brand-new crate must be published once manually with a token before Trusted Publishing can
   be configured for it. If a crate has no version on crates.io yet, do the first release locally
   with `python3 scripts/release.py --publish` and your local cargo credentials, then set up
   Trusted Publishing.

   As described above, `komainu-sd-jwt`, `komainu-vci`, `komainu-vc-postgres` and `komainu-vc-http` are new
   crates, so publish them manually with a token at the next release, before you set up Trusted
   Publishing for them.
   `komainu-cose` and `komainu-status-list` need the same procedure at the next release.
3. Do not add a `CARGO_REGISTRY_TOKEN` secret; there is intentionally no fallback to a long-lived
   token.

These account-side settings must be configured by a maintainer; the workflow file does not
configure crates.io or GitHub environment protections.

### Security model

- There is no long-lived publishing secret to leak or rotate. crates.io verifies the repository,
  workflow filename, and environment using GitHub's signed OIDC identity.
- The exchanged token is short-lived and revoked by the auth action's post-job cleanup.
  Authentication happens after verification, immediately before publication.
- Only the `publish` job has `id-token: write`. It runs only on `main` from a manual dispatch,
  uses the protected environment, restores no build cache, and does not persist checkout
  credentials. Actions are pinned to full commit SHAs; review the pins periodically.

This reduces credential exposure; it does not make a compromised workflow safe. Protect `main`
and review changes to the release workflow and scripts.

## Release with one operation

From Actions, select **Release**, choose `main`, enable **publish**, and run. The workflow runs
fmt, clippy, tests and the script's unit tests before publishing. Without **publish**, it runs
the dry-run (`python3 scripts/release.py`) and needs no token.

The script skips exact versions already on crates.io, so a partially completed release is
resumed by re-running the same workflow. Cargo waits for each crate to appear in the index before
publishing the next. Yanked versions and registry errors fail the run rather than being skipped.
Publishing cannot be rolled back (a version can only be yanked); if a published version is wrong,
prepare a new version.

Equivalent local commands (use a clean, committed tree):

```sh
python3 scripts/release.py            # dry-run by default
python3 scripts/release.py --publish  # irreversible; local cargo credentials required
```

This workflow does not create Git tags or GitHub Releases.
