# komainu

Rust で書いた OAuth 2.0 認可サーバー。`crates/` 配下の 19 クレート（公開する 18 crate と、公開しない `komainu-test-support`）のワークスペースと、
`site/`（Astro 製の https://komainu.id）からなる。

## ブランチと開発フロー

人間向けの説明は [CONTRIBUTING.md](CONTRIBUTING.md) にある。ここは要点だけ。

- **作業の起点は `develop`**。ブランチは `origin/develop` から切る。worktree が `main` から
  作られていたら、作業を始める前に `git fetch origin && git rebase origin/develop` で載せ替える。
- **PR の向き先は `develop`**。`gh pr create --base develop` と必ず明示する。
- **`main` に向けた PR を作らない**。`main` は最新リリースで、Cloudflare の本番ブランチでもある。
  サイトは `docs/` と `Cargo.toml` から作るので、`main` に入った時点で公開される。
  `main` に入れてよいのは `develop`（リリース時）と `hotfix/*`（緊急修正）だけで、CI の
  `base-branch` ジョブがそれ以外を落とす。どちらもユーザーから頼まれたときだけ行う。
- `develop` と `main` は保護されている。直接 push、force push はできない。
- マージはマージコミットのみ（squash と rebase は無効）。マージはユーザーが行う。
- リリースの手順は [docs/releasing.md](docs/releasing.md)。crates.io への公開、タグ、
  GitHub Release はユーザーから頼まれたときだけ行う。

## コミット

- 件名は Conventional Commits の形で書く（例：`feat(site): ...`、`fix: ...`）。
- 本文に `Refs #<Issue 番号>` を入れる。
- 利用者に見える変更は `CHANGELOG.md` の `[Unreleased]` に書く。

## 確認

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --features pg-tests -- -D warnings
cargo nextest run --workspace --features pg-tests   # Docker が要る。nextest がなければ cargo test
cargo test --doc --workspace --features pg-tests
```

`site/`、`docs/`、`Cargo.toml` を変えたらサイトも確認する。

```sh
cd site && npm ci && npm run build && npm run check:links
```

必須チェックは CI の `check` ジョブ（`.github/workflows/ci.yml`）。

## 文書の言語

README、`docs/`、CHANGELOG、CONTRIBUTING は英語。コミット、Issue、PR の言語は決めていない。
メンテナーとの作業では日本語で書くが、コントリビューターには求めない。
