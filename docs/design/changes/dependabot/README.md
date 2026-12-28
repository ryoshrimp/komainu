# Dependabot 設計書

- 状態: レビュー済み
- 最終更新: 2026-12-28
- 関連: [#334](https://github.com/ryoshrimp/komainu/issues/334)、[#163](https://github.com/ryoshrimp/komainu/issues/163)（開発フロー）、[Dependabot options reference](https://docs.github.com/en/code-security/reference/supply-chain-security/dependabot-options-reference)

## 1. 概要

依存の更新と脆弱性の修正を、Dependabot の PR で受け取れるようにする。今は Dependabot のアラートだけが有効で、更新は手で行っている。あわせて、GitHub Actions の参照をコミット SHA で固定し、これまで CI で確かめていなかった fuzz の crate を必須の CI でビルド確認する。

## 2. 要件

### 2.1 利用者と目的

メンテナーが、依存の更新を週に 1 回、確かめやすい単位の PR で受け取り、CI の結果を見てマージする。

### 2.2 スコープ

やること:

- `.github/dependabot.yml` を足す（Cargo、npm、GitHub Actions）
- 全ワークフローの Actions を SHA で固定する
- fuzz の 3 crate を必須の CI で `cargo check` し、古くなった `Cargo.lock` を更新する
- `CONTRIBUTING.md` に Dependabot の PR の扱いを書く

やらないこと:

- PR の自動承認と自動マージ（マージはメンテナーが行う）
- `rust-toolchain.toml` の更新。CI の `toolchain: "1.100"` と同時に変える必要があり、Dependabot の PR だけではそろわない
- `conformance/` のイメージの更新。版は `conformance/common/versions.env` と環境変数で決まり、Dependabot は読めない
- `ci.yml` の `postgres:17` の更新
- Actions の版を上げること。固定するのは今のタグが指すコミットで、更新は導入後の Dependabot の PR に任せる
- `domutils` と `css-what` のアラートの解消（§5）
- fuzz の実行。CI ではビルドだけを確かめる
- `CHANGELOG.md` への記載（利用者に見える変更ではない）

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | Dependabot の設定が有効である | `.github/dependabot.yml` が §4.1 の内容と一致し、Dependabot の設定のスキーマの検証を通る。PR が実際に届くことは、マージ後に §5 で確かめる |
| F-2 | Actions が SHA で固定されている | `.github/workflows/*.yml` のすべての `uses:` が 40 桁の SHA を指す |
| F-3 | fuzz の crate が壊れたら必須チェックが落ちる | `features` ジョブが 3 つの fuzz crate を `cargo check` する（`features` は必須の `check` が見ている） |
| F-4 | fuzz の `Cargo.lock` が今の依存と合っている | この変更をマージする時点で、3 つの fuzz crate の `cargo check --locked` が通る。その後にリリースや本体の依存の更新でずれるのは許す（§3.1） |
| F-5 | コントリビューターが Dependabot の PR の扱いを知れる | `CONTRIBUTING.md` に §4.4 の節がある |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | CI の権限 | 権限や secret を足さない。Dependabot の PR は読み取り専用のトークンで動く | 差分に `permissions` と `secrets` の追加がない |
| N-2 | Actions の動作 | SHA の固定で Actions の版が変わらない | §4.2 の SHA が、固定前のタグ（`dtolnay/rust-toolchain` は `master`）の指すコミットと一致する |

### 2.5 前提と制約

- 既定ブランチは `develop`。`target-branch` を書かなければ PR は `develop` に向く。書くとその設定がセキュリティ更新に効かなくなるので、書かない。
- `develop` はマージ前の最新化が必須。PR が 1 つ入るたびに、ほかの PR は rebase と CI のやり直しになる。
- Dependabot は `0.10 → 0.11` を minor と数える。Cargo では破壊的な更新である。
- `check` が見るのは `base-branch`、`lint`、`test`、`features`、`site` だけである。`mcp-e2e` と `deny` は落ちてもマージできる。
- 設定がなくても、版の更新は公開から 3 日待つ（Dependabot の既定の cooldown）。セキュリティ更新は待たない。

## 3. 全体構成

| コンポーネント | 責務 | 配置 |
|---|---|---|
| Dependabot の設定 | 対象、頻度、まとめ方 | `.github/dependabot.yml` |
| ワークフロー | Actions の固定、fuzz のビルド確認 | `.github/workflows/` |
| fuzz の lock | 今の依存との一致 | `crates/{jose,cose,mdoc}/fuzz/Cargo.lock` |
| 説明 | PR の扱い | `CONTRIBUTING.md` |

### 3.1 設計判断

| 判断 | 理由 | 見送った候補 |
|---|---|---|
| Cargo は patch だけをまとめ、minor 以上は個別 | 0.x の破壊的な更新が、まとめの PR に混ざらない | 0.x の crate を名前で除外する（一覧の保守が要る）、minor もまとめる |
| npm と Actions は minor と patch をまとめ、major は個別 | 直接の依存がほぼ 1.x 以上で、minor が互換とみなせる。例外の `budoux`（0.x）は `site` ジョブのビルドで確かめる | すべて個別 |
| fuzz は 3 つのディレクトリを 1 PR にする | 直接の依存は `libfuzzer-sys` と、`jose` の `time`、`serde_json` だけで（path の依存の先は対象にならない）、CI がまとめて確かめる。`group-by: dependency-name` は依存ごとに PR を分けるので使わない | crate ごとに 1 PR |
| fuzz の CI に `--locked` を付けない | fuzz の lock には本体の crate の版と依存も入る。付けると、リリースや本体の依存の更新のたびに落ちる | `--locked` を付けて毎回 lock を直す |
| fuzz の確認は `features` ジョブに足す | `check` の対象を変えずに必須にできる | 新しいジョブ |
| セキュリティ更新はまとめない | 急ぎの修正を、ほかの更新の失敗で止めない | `applies-to: security-updates` のグループ |

## 4. 契約

### 4.1 `.github/dependabot.yml`

```yaml
version: 2
updates:
  # Cargo treats 0.x minor bumps as breaking, but Dependabot calls them "minor",
  # so only patch updates are grouped. Everything else gets its own pull request.
  - package-ecosystem: cargo
    directory: /
    schedule:
      interval: weekly
      day: monday
      time: "09:00"
      timezone: Asia/Tokyo
    commit-message:
      prefix: chore
      include: scope
    groups:
      cargo-patch:
        update-types: [patch]

  # The fuzz crates are outside the workspace and have their own lockfiles.
  - package-ecosystem: cargo
    directories:
      - /crates/jose/fuzz
      - /crates/cose/fuzz
      - /crates/mdoc/fuzz
    schedule:
      interval: weekly
      day: monday
      time: "09:00"
      timezone: Asia/Tokyo
    commit-message:
      prefix: chore
      include: scope
    groups:
      cargo-fuzz:
        patterns: ["*"]

  - package-ecosystem: npm
    directories:
      - /site
      - /scripts/mcp-e2e
    schedule:
      interval: weekly
      day: monday
      time: "09:00"
      timezone: Asia/Tokyo
    commit-message:
      prefix: chore
      include: scope
    groups:
      npm-minor-patch:
        update-types: [minor, patch]

  - package-ecosystem: github-actions
    directory: /
    schedule:
      interval: weekly
      day: monday
      time: "09:00"
      timezone: Asia/Tokyo
    commit-message:
      prefix: chore
      include: scope
    groups:
      actions-minor-patch:
        update-types: [minor, patch]
```

`directories` に複数を書いたグループは、ディレクトリをまたいで 1 つの PR になる想定である（§5 で確かめる）。npm も `site` と `scripts/mcp-e2e` の minor と patch が 1 つの PR になる。

件名は `chore(deps): ...` になる。書いていない項目（ラベル、PR の上限 5、cooldown 3 日、`versioning-strategy`）は Dependabot の既定に任せる。

### 4.2 Actions の固定

`uses: <action>@<SHA> # <版>` の形で書く。Dependabot は同じ行のコメントの版も更新する。

| 今の参照 | SHA | コメント |
|---|---|---|
| `actions/checkout@v4` | `11d5960a326750d5838078e36cf38b85af677262` | `v4.4.0` |
| `actions/setup-node@v4` | `49933ea5288caeca8642d1e84afbd3f7d6820020` | `v4.4.0` |
| `actions/upload-artifact@v4` | `ea165f8d65b6e75b540449e92b4886f43607fa02` | `v4.6.2` |
| `dtolnay/rust-toolchain@master` | `d915a31d3cb64096b97269d1c7dd6373c82e7d31` | `v1` |
| `Swatinem/rust-cache@v2` | `d1527c8f67ef9af357290475d4af4b0fab8f12e0` | `v2.9.3` |
| `taiki-e/install-action@v2` | `b36b4e6350e00acc48a8ae693c5e5a637a0b4786` | `v2.91.11` |
| `EmbarkStudios/cargo-deny-action@v2` | `bb119f768ea239e765aeaef5769558d4f21213aa` | `v2.1.5` |

- 対象は `ci.yml`、`conformance-fapi2.yml`、`conformance-vci.yml`。`release.yml` はすでに SHA で固定されているので変えない。`dtolnay/rust-toolchain` の SHA が `ci.yml` と違うことと、版のコメントがないことも、そのまま残す。
- SHA は 2026-12-28 に GitHub の API で調べた。実装するときにタグが動いていても、この表の値を使う（N-2 の「固定前」はこの時点を指す）。

### 4.3 fuzz のビルド確認

`ci.yml` の `features` ジョブの最後に、次のステップを足す。`--target-dir target` は、ジョブのキャッシュとビルド済みの依存を使い回すためである。

```yaml
      # The fuzz crates are outside the workspace. Not --locked: their lockfiles also record the workspace crates' versions and dependencies.
      - name: The fuzz crates build
        run: |
          set -e
          for crate in jose cose mdoc; do
            cargo check --manifest-path "crates/$crate/fuzz/Cargo.toml" --target-dir target
          done
```

3 つの `Cargo.lock` は、`cargo check`（`--locked` なし）が書き換えた結果を元にする。`cargo update` は、yank された版と既知の脆弱性のある版を上げるときだけ、crate を指定して使う（mdoc の `p521` 0.14.1 と `ecdsa` 0.17.1、3 つの `serde` 系 1.0.230）。更新後に `cargo deny` で勧告と yank を確かめる。CI の `deny` ジョブはルートの lock しか見ない。

### 4.4 `CONTRIBUTING.md` の節

`## Commits and changelog` の前に `## Dependency updates` を足し、英語で次のことを書く。

- Dependabot が毎週月曜に `develop` へ PR を開く。設定は `.github/dependabot.yml`
- ワークスペースの Cargo の patch、npm と Actions の minor と patch はまとめて届き、それ以外は 1 件ずつ届く。fuzz の crate の更新は、版の上がり方によらず 1 つにまとまる
- `check` のほかに、`mcp-e2e` と `deny` の結果も見てからマージする（どちらも必須チェックではない）
- Dependabot の PR には、Issue への参照と CHANGELOG の記載は要らない。利用者に見える影響があるときは、メンテナーが CHANGELOG に書く
- 同時に上げる必要がある crate（RustCrypto の crate など）は、個別の PR では CI が通らないことがある。そのときは 1 つの PR で手で上げる。Dependabot の PR は、不要になれば自動で閉じる
- Actions を足すときは、コミット SHA で固定し、版をコメントに書く
- Rust のツールチェーンと `conformance/` のイメージは Dependabot の対象外で、手で更新する

## 5. マージ後の手順

メンテナーが行う。手順は、PR を作る人が本文にも書く。

1. セキュリティ更新を有効にする: `gh api -X PUT repos/ryoshrimp/komainu/automated-security-fixes`（または Settings → Advanced Security → Dependabot security updates）
2. Insights → Dependency graph → Dependabot で、4 つの設定がエラーなく動いたことを確かめる。特に fuzz は path の依存を持つので、ログを見る。fuzz と npm のグループがディレクトリごとの PR に分かれたときは、そのまま受け入れ、`CONTRIBUTING.md` の説明を合わせる。PR の上限（エコシステムの設定ごとに 5）に達したというエラーは想定内で、PR をマージするか閉じれば続きが届く
3. `hono` のアラートの修正 PR が届くことを確かめる。`domutils` と `css-what` は、親の `svgo`、`css-select`、`htmlparser2` が修正版を許さないので、PR は届かない見込みである。この 2 つの対応は、この設計の対象外とする

適合テストのワークフローは PR では動かない。Actions の更新 PR がこの 2 つのファイルを変えたときは、マージ後に手動で起動して確かめる。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2 --> T3
```

### T1. Actions を SHA で固定する

- 依存: なし
- 対象: `.github/workflows/ci.yml`、`conformance-fapi2.yml`、`conformance-vci.yml`
- 内容: §4.2 の表のとおりに置き換える（F-2、N-1、N-2）
- 完了条件: SHA でない `uses:` がなく、`uses:` 以外の行が変わっていない
- 検証: `grep -rnE 'uses:' .github/workflows | grep -vE '@[0-9a-f]{40}( |$)'` が何も出さない。`git diff` で変更行を確かめる

### T2. fuzz の crate を CI でビルド確認する

- 依存: T1（同じ `ci.yml` を変えるため）
- 対象: `.github/workflows/ci.yml`、`crates/{jose,cose,mdoc}/fuzz/Cargo.lock`
- 内容: §4.3 のステップを足し、lock を更新する（F-3、F-4）
- 完了条件: ステップのコマンドが手元で通り、その後 `--locked` でも通る
- 検証: §4.3 のコマンドを実行し、続けて `cargo check --locked` を同じ引数で実行する。3 つの fuzz crate で `cargo deny --manifest-path crates/<crate>/fuzz/Cargo.toml --config deny.toml check advisories` を実行する

### T3. Dependabot の設定と説明を足す

- 依存: T2
- 対象: `.github/dependabot.yml`、`CONTRIBUTING.md`、`docs/design/changes/dependabot/README.md`（状態欄だけ）
- 内容: §4.1 と §4.4 のとおりに書く（F-1、F-5）
- 完了条件: スキーマの検証とサイトの確認が通る。設計書の状態欄を「実装済み」にする
- 検証: `uvx check-jsonschema --builtin-schema vendor.dependabot .github/dependabot.yml`。`uvx` がなければ `pipx run` を使う。続けて `cd site && npm ci && npm run build && npm run check:links`

## 7. 未決事項

なし
