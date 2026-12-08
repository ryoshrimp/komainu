# crate の境界と feature の整理 設計書

- 状態: 草案
- 最終更新: 2026-12-08
- 関連: #213（この整理）、#214（設計書の統合。この後に行う）、#35（ロードマップ）、#170（vci は AS の crate に依存しない）、
  [library](../../library/README.md)（facade と crate 構成の現状）、[token-status-list](../token-status-list/README.md)、
  [credential-endpoint](../credential-endpoint/README.md)、[wallet-attestation](../wallet-attestation/README.md)
- 基準: develop `78d993f` の構成

## 1. 概要

M2 で VC 側の crate（`komainu-vci`、`komainu-sd-jwt`、`komainu-cose`、`komainu-mdoc`、`komainu-status-list`）を仕様ごとの PR で足した結果、
AS 側（ヘキサゴナル構成で、アダプターを crate に分ける）と VC 側（アダプターを feature で crate の中に持つ）で形が揃っていない。
M2 を閉じてリリースする前に、公開 API が動く整理をまとめて行う。

この設計書は方針と、方針に沿った後続の PR（タスク）を決める。VC 側にも AS と同じくアダプター crate（`komainu-vc-postgres`、`komainu-vc-http`）を作り、
VC の部品から axum・sqlx・`komainu-resource-server` への依存を外す。AS の中心（`komainu-application`）からは VC 側の crate への依存を外す。
あわせて facade の範囲、feature 名、`komainu-server` のモジュール、テストの不安定さと重複を直す。

## 2. 要件

### 2.1 利用者と目的

- **ライブラリ利用者（AS を組み込む）**: facade `komainu` だけを依存に入れ、feature で VC の機能を足す。crate の境界と feature の意味が一貫していて、どの型がどこにあるか予想できること。
- **ライブラリ利用者（VC の部品だけを使う）**: AS を使わず、`komainu-vci`・`komainu-status-list` などを単体で使う。HTTP フレームワークや DB を自分で選べること（使わないなら axum・sqlx を引かない）。
- **メンテナー**: crate ごとの責務が一文で言え、どこに何を書くかで迷わないこと。CI と公開手順が crate の構成と食い違わないこと。

### 2.2 スコープ

- やること:
  - VC 側のアダプター crate 2 つを新設し、`komainu-vci`・`komainu-status-list` から Postgres と HTTP（axum）の実装を移す
  - `komainu-vci` に HTTP を使わない入口（エンドポイントの処理を呼ぶメソッド）を設け、`komainu-resource-server` への依存を外す
  - `komainu-application` に Wallet Attestation の失効確認の port を定義し、`komainu-status-list` への依存を外す
  - `BoxFuture` を他の crate から借りるのをやめる
  - `komainu-vci` の feature を `qr`、`mdoc`、`status-list` の 3 つにする（`mso-mdoc` は `mdoc` に改名）
  - facade `komainu` が、feature で引き込む公開 crate をすべて直下に再エクスポートする。`komainu-vci` の中の再エクスポート（`mdoc`、`status_list`）を消す
  - `komainu-server` の `config.rs` をセクションごとのモジュールに分け、Credential Issuer の組み込みを 1 つのモジュールにまとめる
  - `komainu-server` がソケットを引き継いで起動できるようにし（systemd の `LISTEN_FDS`）、テストのポート衝突をなくす
  - テストの補助関数の重複（`public_setup` と `public_flow`、`http/tests/par.rs`）を共通化する
  - 公開順（`scripts/release.py`、`docs/releasing.md`）、CI の依存の検査、`CLAUDE.md` の crate 数、CHANGELOG、library 設計書を新しい構成に合わせる
- やらないこと:
  - `Clock` trait の統合。`komainu-application`、`komainu-resource-server`、`komainu-status-list` は別々の `Clock` を持ったままにする（扱う時刻の意味と、依存させたくない向きが crate ごとに違う）。`komainu-vci` も自前の `Clock` を持つ（§4.4）
  - 共通の型だけを置く crate（`komainu-core` など）を作ること
  - `komainu-vci` をさらに分けること（メタデータと発行を別 crate にするなど）
  - AS 側のアダプター crate の統合や改名（`komainu-adapter-reqwest` を `komainu-adapter-std` に統合する件は library §2 のまま残す）
  - 振る舞い（HTTP の状態コード、本文、ヘッダー、ログ、DB のスキーマ）の変更。移動と API の形の変更だけを行う。例外は、server の起動ログ `komainu started` の `listen`・`ops_listen` を実際に待ち受けている `local_addr` にし（`:0` の設定でも実ポートが出る）、`inherited` のフィールドを足すこと（T9）
  - マイグレーションの履歴テーブル名とマイグレーションの SQL の変更
  - `pg-tests` feature の廃止（公開 crate にも残す。CI と開発の手順がこの名前を使っている）
  - `docs/design/` の領域の文書への統合（#214 で行う。ここでは library 設計書のうち crate 構成に関わる §1、§2、§3、§4.6、§5 だけを直す）
  - 互換のための別名（旧 feature 名、旧 crate のパスの再エクスポート）。0.1.0-alpha のため設けない

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | VC の Postgres の store が `komainu-vc-postgres` にある | `komainu_vc_postgres::{PostgresIssuanceStore, PostgresCredentialOfferStore}`（feature `vci`）と `komainu_vc_postgres::PostgresStatusListStore`（feature `status-list`）で使える。`komainu-vci` と `komainu-status-list` に feature `postgres` と `pg-tests` がない |
| F-2 | 既存の DB がそのまま使える | 移動前の版で `migrate` 済みの DB に、移動後の版の `migrate` が成功し、履歴テーブル `_komainu_vci_migrations`・`_komainu_status_list_migrations` の行が増えない。マイグレーションの SQL ファイルは内容が 1 バイトも変わらない（`git diff -M` で 100% の改名） |
| F-3 | VC の HTTP の入口が `komainu-vc-http` にある | `komainu_vc_http` の関数（§4.3）で、Credential Issuer メタデータ・JWT VC Issuer メタデータ・Nonce・Credential・Deferred・Notification・Credential Offer・Status List の各エンドポイントの `Router` が作れる。`komainu-vci` と `komainu-status-list` が `axum` に依存しない |
| F-4 | HTTP の振る舞いが変わらない | 移動前に `crates/vci/tests/`、`crates/vci/src/nonce.rs` の単体テストと `crates/status-list/tests/router.rs` にあった HTTP のテストを `crates/vc-http/`（`tests/` と、nonce の単体テストは `src/nonce.rs`）に移し、組み立ての呼び出し以外の期待値（状態コード、本文、ヘッダー）を変えずに通る |
| F-5 | `komainu-vci` を HTTP なしで使える | `komainu_vci::CredentialEndpoint::credential` などのメソッド（§4.4）に要求の本文と `AccessToken` を渡すと、応答の内容（`EndpointResponse`）が返る。`komainu-vci` は `komainu-resource-server` に依存しない |
| F-6 | AS の中心が VC の crate に依存しない | `cargo tree -p komainu-application -e normal --prefix none` の 2 行目以降（根を除く）に、`komainu-` で始まる crate が `komainu-domain` と `komainu-jose` しかない |
| F-7 | Wallet Attestation の失効確認の結果が変わらない | 判定の順序と拒否の理由（`attestation_status`、`attestation_revoked`、`status_list_unavailable`、`status_unchecked`）が今と同じ（[as.md §1.2](as.md#12-振る舞い) の表）。application のテストは port の偽物で表の各行を、取得と検証の組み合わせ（今 application のテストで確かめているケース）は `crates/adapter-reqwest/tests/attestation_status.rs` で確かめる。`crates/komainu/tests/wallet_attestation.rs` は、取得器の偽物を `AttestationStatusCheck` の偽物に書き直す以外は変えずに通る |
| F-8 | `komainu-vci` の feature が 3 つ | `komainu-vci` の feature が `qr`、`mdoc`、`status-list` だけである。feature なしで Credential Endpoint・Deferred・Notification・Credential Offer（store とエンドポイントの処理）が使える |
| F-9 | facade の feature と再エクスポートが一貫する | facade の feature が直接の依存として有効にする公開 crate が、すべて `komainu::<crate 名の komainu- を除き - を _ にしたもの>` で使える（§4.6 の表）。例外は `komainu-vc-postgres` で、`postgres` と `vci` の両方が有効なときだけ再エクスポートする（片方だけでは型を持たないため）。`komainu::vci::mdoc` と `komainu::vci::status_list` はない |
| F-10 | feature 名が規則どおり | 任意の crate を引き込む feature は、その crate 名から `komainu-` を除いた名前である（`mdoc`、`status-list`）。`mso-mdoc` はどの crate にもない |
| F-11 | server のモジュールが整理されている | `crates/server/src/config.rs` が `crates/server/src/config/` の複数のファイルに分かれ、どのファイルも 1,000 行以下（テストを含む。テストの置き方は [as.md §4.1](as.md#41-モジュールの分割)）。Credential Issuer の組み込みが `crates/server/src/credential_issuer/` にある。`komainu_server::config` の公開項目のパスは変わらない |
| F-12 | server がソケットを引き継げる | 環境変数 `LISTEN_FDS=2`（`LISTEN_PID` は未設定か自分の PID）で起動すると、fd 3 を `server.listen`、fd 4 を `ops.listen` の代わりに使い、bind しない。`LISTEN_FDS` がないか、`LISTEN_PID` が別の PID なら今までどおり bind する |
| F-13 | server のテストがポートで衝突しない | `crates/server/tests/` の起動を伴うテストが、bind したままのソケットを子に渡して起動する（`e2e_scenario.rs` の自前の起動と、`e2e_cimd.rs` のプロセス内の待ち受けも含む）。`cargo nextest run -p komainu-server --features pg-tests` を 20 回続けて走らせて `Address already in use` で落ちない |
| F-14 | テストの補助関数の重複がない | `crates/application/tests/` の public クライアントの準備が 1 つの補助関数にまとまっている。`crates/http/tests/par.rs` のログインと同意の POST が 1 つの補助関数を通る |
| F-15 | 公開と CI が構成に合う | `scripts/release.py` の `ORDER` に新しい 2 crate があり、`python3 -m unittest discover -s scripts -p 'test_*.py'` が通る。CI の依存の検査（§4.8）が新しい構成を検査する |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 依存の最小化 | 各 crate の通常の依存が §4.8 の表の範囲に収まる | CI の `cargo tree` の検査 |
| N-2 | 安全 | `unsafe_code = "forbid"` を全 crate で保つ。ソケットの引き継ぎに要る `unsafe` は外部 crate（`listenfd`、`command-fds`）の中に閉じる | `cargo clippy --workspace --all-targets --features pg-tests -- -D warnings` |
| N-3 | 移植性 | ソケットの引き継ぎは Unix だけ。Unix 以外では `LISTEN_FDS` を無視して今までどおり bind する。サーバーのテストは Unix で走る（今も testcontainers の都合で Linux の CI だけ） | `cargo check -p komainu-server --target x86_64-pc-windows-gnu` は求めない。`#[cfg(unix)]` で分ける |
| N-4 | PR の大きさ | 1 タスク 1 PR。crate をまたぐ移動は §6 の順に直列で出す | PR ごとに必須チェック `check` が通る |

### 2.5 前提と制約

- Rust 1.100（CI の toolchain）、edition 2024、axum 0.8、sqlx 0.9。全 crate は同じ版（lockstep、`0.1.0-alpha.*`）で、0.x の semver。
- 公開 API を変えたら `CHANGELOG.md` の `[Unreleased]` に英語で書く。VC 側の crate（`komainu-vci`、`komainu-status-list`、`komainu-cose`、`komainu-mdoc`、`komainu-sd-jwt`）と Wallet Attestation はまだリリースされておらず、`[Unreleased]` の `### Added` に項目がある。これらの名前・場所・feature を変えたときは、`### Changed` に足さず、`### Added` の既存の項目を新しい形に書き直す。0.1.0-alpha.4 以前にリリース済みの API（facade の feature の組み方、`KomainuBuilder` の既存のメソッドなど）を変えたときだけ `### Changed` に書く。リリース済みの型に未リリースの値を足した項目（`### Changed` にある `BuildError::MissingStatusListFetcher` など）は、その `### Changed` の既存の項目を新しい名前に書き直す。新しい crate は `### Added` に 1 項目ずつ足す。
- crate を足したら、その PR で `Cargo.toml` の `members` と `[workspace.dependencies]`、`scripts/release.py` の `ORDER`、`docs/releasing.md` の公開順、`CLAUDE.md` の crate 数を直す（`scripts/test_release.py` がワークスペースと `ORDER` を照合するので、同じ PR でないと CI が落ちる）。
- 既存の設計判断で引き継ぐもの: facade は axum を再エクスポートしない（library §5）、adapter の crate 名と feature 名は実装の技術名（library §5）、`komainu-vci` は AS の crate に依存しない（#170）、Status List の Postgres は adapter-postgres と別の履歴テーブル（token-status-list）。

## 3. 全体構成

### 依存の形（変更後）

```mermaid
graph BT
  subgraph 仕様のライブラリ
    jose[komainu-jose]
    cose[komainu-cose] --> jose
    sdjwt[komainu-sd-jwt] --> jose
    mdoc[komainu-mdoc] --> cose
    sl[komainu-status-list] --> cose
  end
  subgraph VC
    vci[komainu-vci] --> sdjwt
    vci -.mdoc.-> mdoc
    vci -.status-list.-> sl
    vcpg[komainu-vc-postgres] -.vci.-> vci
    vcpg -.status-list.-> sl
    vchttp[komainu-vc-http] --> vci
    vchttp --> rs
    vchttp -.status-list.-> sl
  end
  subgraph AS
    domain[komainu-domain] --> jose
    app[komainu-application] --> domain
    std[komainu-adapter-std] --> app
    req[komainu-adapter-reqwest] --> app
    req --> sl
    pg[komainu-adapter-postgres] --> app
    testkit[komainu-testkit] --> app
    rs[komainu-resource-server]
    http[komainu-http] --> app
    http --> rs
  end
  facade[komainu] --> app
  facade -.-> vchttp
  facade -.-> vcpg
  server[komainu-server] --> facade
```

点線は feature で有効になる依存。`komainu-resource-server` は feature `jwt`・`dpop` で `komainu-jose` に依存する（今のまま）。

### 置き場所の原則

| 層 | 原則 | 当てはまる crate |
|---|---|---|
| 仕様のライブラリ | 1 つの仕様（群）の型と処理。I/O をしない（取得は trait で受ける）。どの crate からも依存してよい | `komainu-jose`、`komainu-cose`、`komainu-sd-jwt`、`komainu-mdoc`、`komainu-status-list` |
| 部品の中心 | プロトコルの処理を、HTTP と永続化から切り離して持つ。外部とのやりとりは trait（port） | AS: `komainu-domain`、`komainu-application`。VC: `komainu-vci`。`komainu-status-list` の `StatusListManager` もここに当たる |
| アダプター | port の実装（DB、HTTP の取得）と、HTTP の入口（axum の `Router`）。実装の技術名を crate 名の末尾に付ける | AS: `komainu-adapter-postgres`、`komainu-adapter-std`、`komainu-adapter-reqwest`、`komainu-http`。VC: `komainu-vc-postgres`、`komainu-vc-http`。`komainu-resource-server` は保護リソースの入口で、AS にも VC にも属さない |
| 組み立て | 再エクスポートと、部品をつなぐコード（builder、AS の鍵を VC の署名に使う配線）。ほかの crate から依存されない | `komainu`、`komainu-server` |

- AS の crate（`komainu-domain`、`komainu-application`、AS のアダプター）は VC の部品の中心・VC のアダプターに依存しない。例外は `komainu-adapter-reqwest` → `komainu-status-list`（仕様のライブラリへの依存なので原則どおり）。
- VC の crate は AS の crate に依存しない（#170 を引き継ぐ）。`komainu-vc-http` → `komainu-resource-server` は保護リソースの入口への依存で、AS の crate ではない。
- 1 つのアダプター crate が複数の部品の実装を持つときは、部品ごとの feature で切る（`komainu-vc-postgres` の `vci`、`status-list`）。

### コンポーネント一覧

| コンポーネント | 責務 | 配置 | 詳細 |
|---|---|---|---|
| `komainu-vci`（変更） | OID4VCI のメタデータ・Nonce・Credential Offer・発行の処理。HTTP と DB を持たない | `crates/vci/` | [vc.md §1](vc.md#1-komainu-vci) |
| `komainu-status-list`（変更） | Token Status List の型、発行側の `StatusListManager`、検証側の `StatusListChecker`。HTTP と DB を持たない | `crates/status-list/` | [vc.md §2](vc.md#2-komainu-status-list) |
| `komainu-vc-postgres`（新規） | VC の store の Postgres 実装とマイグレーション | `crates/vc-postgres/` | [vc.md §3](vc.md#3-komainu-vc-postgres) |
| `komainu-vc-http`（新規） | VC のエンドポイントの axum の `Router` | `crates/vc-http/` | [vc.md §4](vc.md#4-komainu-vc-http) |
| `komainu-application`（変更） | Wallet Attestation の失効確認を port で受ける | `crates/application/` | [as.md §1](as.md#1-komainu-application-の失効確認の-port) |
| `komainu-adapter-reqwest`（変更） | 失効確認の port の実装を足す | `crates/adapter-reqwest/` | [as.md §2](as.md#2-komainu-adapter-reqwest) |
| `komainu`（変更） | feature と再エクスポートの整理、builder の失効確認の差し替え口 | `crates/komainu/` | [as.md §3](as.md#3-facade-komainu) |
| `komainu-server`（変更） | モジュールの分割、ソケットの引き継ぎ、新しい crate への切り替え | `crates/server/` | [as.md §4](as.md#4-komainu-server) |
| テスト | ポート衝突の解消、補助関数の共通化 | `crates/server/tests/`、`crates/application/tests/`、`crates/http/tests/` | [as.md §5](as.md#5-テスト) |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| VC のアダプターの形 | crate（`komainu-vc-postgres`、`komainu-vc-http`） | AS と同じ形にそろい、部品の中心が axum・sqlx を引かない | feature のまま文書化（境界が AS とそろわない）、AS 側も feature に寄せる（破壊的変更が大きい） |
| Postgres の crate の数 | 1 つ（`vci`・`status-list` の feature で切る） | 増える crate と公開順が 1 つで済む。sqlx を使う利用者は両方を同じ DB に置くことが多い | 部品ごとに 2 crate、`komainu-adapter-postgres` に合流（VC だけの利用者に domain・application の依存が付く） |
| crate 名 | `komainu-vc-postgres`、`komainu-vc-http` | `vc-` で VC 側と分かり、末尾が技術名で library §5 の規則と合う | `komainu-vc-adapter-postgres`（長い）、`komainu-vci-*`（status-list も含むので内容とずれる） |
| application の失効確認 | application が port を定義し、実装は `komainu-adapter-reqwest` | ヘキサゴナル構成どおり。取得と検証の実装はもともと adapter-reqwest と status-list にある | status-list を仕様のライブラリとして application から使い続ける、検証側を別 crate に分ける |
| `BoxFuture` | 各 crate が同じ定義の型エイリアスを自前で持つ | エイリアスなので型は同一で、相互に使える。共通 crate を作らずに済む | 共通の小 crate、`komainu-jose` に置く（責務がにじむ） |
| ソケットの引き継ぎ（server） | `listenfd` 1（server の依存）、`command-fds` 0.3（server の dev-dependency） | どちらも `unsafe` を中に閉じ、workspace の `unsafe_code = "forbid"` を保てる。systemd のソケット起動にもそのまま使える | `:0` で bind して実アドレスを出す（テストの設定の `public_base_url` にポートが要り、書く時点で分からない）、起動に失敗したら再試行（競合の窓が残る）、nextest で直列化（遅く、`cargo test` では効かない） |

### 3.2 主要な流れ

- **Credential の発行（HTTP）**: wallet → `komainu-vc-http` の router（`BearerLayer` でアクセストークンを検証）→ `VerifiedToken` を `komainu_vci::AccessToken` に写す → 本文を上限まで読む → `CredentialEndpoint::credential` → `EndpointResponse` を axum の `Response` に写し、すべての応答に `Cache-Control: no-store` を付ける。
- **Wallet Attestation の失効確認**: `komainu-application` の client_attestation が `AttestationStatusCheck::check` を呼ぶ → `komainu-adapter-reqwest` の `StatusListAttestationCheck` が `komainu_status_list::StatusListChecker`（取得は `ReqwestStatusListFetcher`）で確かめる → 結果を application の拒否の理由に写す。
- **server の起動（テスト）**: テストが 2 つのポートを bind したまま設定を書く → `command-fds` で fd 3・4 に渡し `LISTEN_FDS=2` で `komainu serve` を起動 → server は `listenfd` で受け取ったソケットで待ち受ける。

## 4. コンポーネント間の契約

### 4.1 crate と feature の一覧（変更後）

| crate | feature（既定） | 通常の依存のうち komainu の crate |
|---|---|---|
| `komainu-vci` | `qr`、`mdoc`、`status-list`、`test-util`（既定なし） | `komainu-jose`、`komainu-sd-jwt`。`mdoc` で `komainu-mdoc`・`komainu-cose`、`status-list` で `komainu-status-list` |
| `komainu-status-list` | `test-util`（既定なし） | `komainu-jose`、`komainu-cose` |
| `komainu-vc-postgres` | `vci`、`status-list`、`pg-tests`（既定なし） | `vci` で `komainu-vci`、`status-list` で `komainu-status-list` |
| `komainu-vc-http` | `status-list`（既定なし） | `komainu-vci`、`komainu-resource-server`（既定の feature なし）。`status-list` で `komainu-status-list` と `komainu-vci/status-list` |
| `komainu-application` | なし | `komainu-domain`、`komainu-jose` |
| `komainu-adapter-reqwest` | なし | `komainu-application`、`komainu-domain`、`komainu-jose`、`komainu-status-list`（`time` も足す） |
| `komainu` | `http`、`postgres`、`std`、`reqwest`（既定）、`vci`、`mdoc`、`status-list`、`test-util` | §4.6 |

`pg-tests` は `komainu-vc-postgres`（`vci` と `status-list` も有効にする）、`komainu-adapter-postgres`、`komainu-server` に残る。`test-util` は store の適合性テスト（[vc.md §3.6](vc.md#36-適合性テスト)）を公開する feature で、`komainu-jose` の `test-util` と同じく本番では使わない。

### 4.2 公開順

`scripts/release.py` の `ORDER` と `docs/releasing.md` を、最終的に次の順にする。

```
komainu-jose, komainu-cose, komainu-status-list, komainu-mdoc, komainu-sd-jwt,
komainu-domain, komainu-application, komainu-adapter-std, komainu-adapter-reqwest,
komainu-testkit, komainu-adapter-postgres, komainu-resource-server, komainu-vci,
komainu-vc-postgres, komainu-vc-http, komainu-http, komainu, komainu-server
```

T3 で `komainu-vc-postgres` を `komainu-vci` の直後に、T5 で `komainu-vc-http` を `komainu-vc-postgres` の直後に足す。それ以外の順は変えない（`komainu-adapter-reqwest` は `komainu-status-list` より後なので、T2 で依存が増えても順序の検査に合う）。

### 4.3 `komainu-vc-http` の公開関数

[vc.md §4](vc.md#4-komainu-vc-http) に定義する。各関数は、移動前の `router` メソッドと同じパス・メソッド・応答を返す `axum::Router<S>` を返す。

### 4.4 `komainu-vci` の HTTP を使わない入口

[vc.md §1.3](vc.md#13-http-を使わない入口) に定義する。`komainu-vc-http` はこの入口だけを使い、`komainu-vci` の `pub(crate)` の項目を使わない。

### 4.5 application の失効確認の port

[as.md §1](as.md#1-komainu-application-の失効確認の-port) に定義する。`komainu-adapter-reqwest` が実装し、facade の builder が既定の実装を組み立てる。

### 4.6 facade の feature と再エクスポート

| feature | 有効にするもの | 再エクスポート |
|---|---|---|
| （常に） | `komainu-domain`、`komainu-application`、`komainu-jose` | `domain`、`application`、`jose` |
| `std` | `komainu-adapter-std` | `adapter_std` |
| `postgres` | `komainu-adapter-postgres`、`komainu-vc-postgres` | `adapter_postgres`。`vci` も有効なら `vc_postgres` |
| `reqwest` | `komainu-adapter-reqwest` | `adapter_reqwest` |
| `http` | `komainu-http`、`axum`、`komainu-resource-server`（`dpop`） | `http`、`resource_server` |
| `vci` | `komainu-vci`（`qr`）、`komainu-vc-http`、`komainu-sd-jwt`、`komainu-resource-server`、`komainu-vc-postgres?/vci` | `vci`、`vc_http`、`sd_jwt`、`resource_server`（`credential_router` に渡す `BearerLayer` を組み立てるため。`http` と同じパス） |
| `mdoc` | `vci`、`komainu-vci/mdoc`、`komainu-mdoc`、`komainu-cose` | `mdoc`、`cose` |
| `status-list` | `vci`、`komainu-vci/status-list`、`komainu-vc-http/status-list`、`komainu-status-list`、`komainu-vc-postgres?/status-list` | `status_list` |
| `test-util` | `komainu-jose/test-util` | なし |

詳細は [as.md §3](as.md#3-facade-komainu)。

### 4.7 型の写し替え

| 元 | 先 | 写す場所 |
|---|---|---|
| `komainu_resource_server::VerifiedToken` | `komainu_vci::AccessToken`（`client_id`、`subject`、`scopes`、`authorization_details`） | `komainu-vc-http`（非公開の関数） |
| `komainu_vci::EndpointResponse::InsufficientScope { scopes }` | `Authenticated::insufficient_scope(&scopes.iter().map(String::as_str).collect::<Vec<_>>())` の `BearerRejection`（引数は `&[&str]`）に `Cache-Control: no-store` を付けたもの | `komainu-vc-http` |
| `komainu_application::AttestationStatusError` | `ClientAuthRejection`（理由の文字列は今と同じ） | `komainu-application` |
| `komainu_status_list::CheckError` | `komainu_application::AttestationStatusError` | `komainu-adapter-reqwest` |

### 4.8 CI の検査

`.github/workflows/ci.yml` のうち、crate と feature に関わる段は `lint` ジョブ（clippy と `cargo tree` の検査）と `features` ジョブ（feature ごとの test・check）にある（`check` ジョブは結果を集めるだけ）。最終的な形（T7 の後）を次に示す。途中のタスクで直す段は、下の「タスクごとの変更」に従う。

`lint` ジョブの `cargo tree` の検査。「許す」にない `komainu-` の crate と、「禁止」の crate が出たら落とす（根の crate は `tail -n +2` で除く。今の段と同じ書き方）。

| 対象 | 許す komainu の crate | 禁止 |
|---|---|---|
| `-p komainu-vci` | `komainu-jose`、`komainu-sd-jwt` | `axum`、`sqlx`、`reqwest`、`qrcode` |
| `-p komainu-vci --features qr,mdoc,status-list` | `komainu-jose`、`komainu-sd-jwt`、`komainu-mdoc`、`komainu-cose`、`komainu-status-list` | `axum`、`sqlx`、`reqwest` |
| `-p komainu-status-list --all-features` | `komainu-jose`、`komainu-cose` | `axum`、`sqlx`、`reqwest` |
| `-p komainu-vc-postgres --all-features` | `komainu-vci`、`komainu-status-list`、`komainu-jose`、`komainu-sd-jwt`、`komainu-cose` | `axum`、`reqwest` |
| `-p komainu-vc-http --all-features` | `komainu-vci`、`komainu-resource-server`、`komainu-status-list`、`komainu-jose`、`komainu-sd-jwt`、`komainu-cose` | `sqlx`、`reqwest` |
| `-p komainu-application` | `komainu-domain`、`komainu-jose` | なし |
| `-p komainu-resource-server`（feature なし、`introspection`） | 今のまま | 今のまま |

`lint` ジョブの clippy の段（`-- -D warnings`、`--all-targets`）:

- `-p komainu-vci`（feature なし）、`-p komainu-vci --all-features`
- `-p komainu-status-list --all-features`
- `-p komainu-vc-postgres --features vci`、`-p komainu-vc-postgres --features status-list`
- `-p komainu-vc-http`、`-p komainu-vc-http --all-features`
- `-p komainu --features vci`、`-p komainu --no-default-features --features vci`、`-p komainu --all-features`
- `komainu-resource-server` の 3 段は今のまま

`features` ジョブ:

- `cargo test -p komainu-vci`、`cargo test -p komainu-vci --all-features`
- `cargo test -p komainu-status-list --all-features`
- `cargo test -p komainu-vc-http`、`cargo test -p komainu-vc-http --all-features`
- `cargo check -p komainu-vc-postgres --features vci`、`cargo check -p komainu-vc-postgres --features status-list`
- `cargo test -p komainu --features vci`、`cargo test -p komainu --features mdoc,test-util`、`cargo check -p komainu --features status-list`、`cargo check -p komainu --no-default-features --features vci`、`cargo test -p komainu --no-default-features --features vci --test vci_minimal`
- `cargo test -p komainu --no-default-features --features http,std --test builder` と `... --features http,std,test-util --test wallet_attestation`、`cargo test -p komainu-resource-server --all-features` は今のまま

タスクごとの変更（そのタスクの PR で CI が通る状態にする）:

| タスク | `lint` | `features` |
|---|---|---|
| T2 | `-p komainu-application` の tree の段を足す | なし |
| T3 | `komainu-vci --features postgres` の tree と clippy の段を消す。`komainu-status-list --all-features` の tree の段の禁止に `sqlx` を足す（`axum` はまだ許す）。`komainu-vc-postgres` の clippy 2 段と tree の段を足す（この時点の禁止は `reqwest` だけ。vci が axum と `komainu-resource-server` を引くので、許す crate に `komainu-resource-server` を足す） | `cargo check -p komainu-vci --features postgres` を消す。`cargo check -p komainu-vc-postgres --features vci`・`--features status-list` を足す |
| T5 | vci の tree の各段（この時点の feature 名 `credential-endpoint`、`credential-offer`、`status-list`、`mso-mdoc` のまま）の禁止に `axum` を足し、許す crate から `komainu-resource-server` を消す。`komainu-status-list` の段の禁止に `axum` を足す。`komainu-vc-postgres` の段を最終形にする。`komainu-vc-http` の clippy 2 段と tree の段を足す | `cargo test -p komainu-status-list --features axum` を `--all-features` に替える。`cargo test -p komainu-vc-http`・`--all-features` を足す |
| T6 | vci の tree と clippy の段を最終形（上の表と一覧）にする。`-p komainu-vci --no-default-features --features credential-offer` の clippy を `-p komainu-vci` に替える | vci の 3 行（`credential-endpoint`、`status-list`、`credential-offer,qr`）を最終形の 2 行に替える。`mso-mdoc,test-util` を `mdoc,test-util` に替える |
| T7 | `-p komainu --no-default-features --features vci` の clippy を足す | `cargo check -p komainu --no-default-features --features vci` と `cargo test -p komainu --no-default-features --features vci --test vci_minimal` を足す |

## 5. コンポーネント詳細

- [vc.md](vc.md): `komainu-vci`、`komainu-status-list`、`komainu-vc-postgres`、`komainu-vc-http`
- [as.md](as.md): `komainu-application`、`komainu-adapter-reqwest`、facade `komainu`、`komainu-server`、テスト

## 6. タスク計画

1 タスク 1 PR。PR は `develop` に向け、前のタスクの PR がマージされてから次を `origin/develop` から切る。下の順に直列で出す（T8〜T10 も、T2〜T7 と `crates/server/`・ルートの `Cargo.toml`・`docs/` で触るファイルが重なるので、並べて出さない）。server のモジュールの移動（T8）を先に済ませ、T2 以降の対象のパスは T8 の後のパスで書く。

```mermaid
graph LR
  T1 --> T8 --> T9 --> T10 --> T2 --> T3 --> T4 --> T5 --> T6 --> T7
```

各タスクの共通の検証（CLAUDE.md の「確認」と CI の `features` ジョブ）:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --features pg-tests -- -D warnings
cargo nextest run --workspace --features pg-tests
cargo test --doc --workspace --features pg-tests
python3 -m unittest discover -s scripts -p 'test_*.py'
```

あわせて、そのタスクの PR の時点の `.github/workflows/ci.yml` の `lint` と `features` の段（§4.8 の「タスクごとの変更」を反映したもの）をローカルで走らせる。`docs/`、`README.md`、`site/`、`Cargo.toml` を変えたタスクは `cd site && npm ci && npm run build && npm run check:links` も走らせる。公開 API が変わるタスクは CHANGELOG を §2.5 の規則で直す。

### T1. `BoxFuture` の借用をやめる

- 依存: なし
- 対象: `crates/vci/src/credential/{store,postgres,signer,notification,data}.rs`
- 内容: `komainu-vci` の中で `komainu_resource_server::BoxFuture` を使っている箇所を `crate::future::BoxFuture` に替える。`komainu_vci::BoxFuture` の公開は今のまま。ほかの crate はすでに自前の定義を使っている
- 完了条件: `git grep -n 'BoxFuture' -- crates/vci/src | grep komainu_resource_server` が何も出さない。公開 API は変わらない（エイリアスが同一のため）ので CHANGELOG は不要
- 検証: 共通の検証

### T8. `komainu-server` のモジュールを分ける

- 依存: T1
- 対象: `docs/security/haip.md` など `crates/server/src/config.rs`・`crates/server/src/credential_issuer.rs` へリンクしている文書、`crates/server/src/config.rs` → `crates/server/src/config/{mod.rs,oauth.rs,clients.rs,metadata.rs,credential_issuer.rs}` と `crates/server/src/config/tests/{mod.rs,general.rs,oauth.rs,clients.rs,metadata.rs,credential_issuer.rs}`、`crates/server/src/{credential_issuer.rs,credential_data.rs,issuer_state.rs}` → `crates/server/src/credential_issuer/{mod.rs,data.rs,issuer_state.rs}`、`crates/server/src/lib.rs`、それらを `use` している server 内の箇所
- 内容: [as.md §4.1](as.md#41-モジュールの分割)。振る舞いは変えない。F-11
- 完了条件: `git grep -nE 'crates/server/src/(config|credential_issuer|credential_data|issuer_state)\.rs' -- docs README.md ':!docs/design/changes'` が何も出さない。F-11 の受け入れ条件を満たす。`wc -l crates/server/src/config/*.rs crates/server/src/config/tests/*.rs` がどれも 1,000 以下。テストの件数が分割の前後で同じ（`cargo nextest list -p komainu-server --features pg-tests | wc -l` を前後で比べる）
- 検証: 共通の検証

### T9. server のソケットの引き継ぎと、テストのポート衝突の解消

- 依存: T8
- 対象: `crates/server/{Cargo.toml,src/serve.rs}`、`crates/server/tests/common/mod.rs`、`free_addr` を使うすべてのテスト（`crates/server/tests/{serve,cleanup,signing,credential_data,credential_key,config_exit,cli,e2e_registration,e2e_cimd,e2e_scenario,credential_issuer}.rs` のうち該当するもの）、ルートの `Cargo.toml`（`listenfd`、`command-fds` をワークスペースの依存に足す）、`docs/getting-started.md`（`## 4. Run` に一段落）、`CHANGELOG.md`（`### Added`）
- 内容: [as.md §4.2](as.md#42-ソケットの引き継ぎ) と [as.md §5.1](as.md#51-server-のテストのポート)。F-12、F-13
- 完了条件: F-12、F-13 の受け入れ条件を満たす。`git grep -n free_addr -- crates/server` が何も出さない
- 検証: 共通の検証と `for i in $(seq 20); do cargo nextest run -p komainu-server --features pg-tests || break; done`

### T10. テストの補助関数を共通化する

- 依存: T9
- 対象: `crates/application/tests/{token.rs,token_dpop.rs,authorization.rs,common/mod.rs}`、`crates/http/tests/par.rs`
- 内容: [as.md §5.2](as.md#52-補助関数の共通化)。F-14
- 完了条件: F-14 の受け入れ条件を満たす。テストの件数が前後で同じ
- 検証: 共通の検証

### T2. application の失効確認を port にする

- 依存: T10
- 対象: `crates/application/src/port/{mod.rs,status_list.rs → attestation_status.rs}`、`crates/application/src/client_attestation/{auth.rs,config.rs,status.rs}`、`crates/application/Cargo.toml`、`crates/application/tests/wallet_attestation.rs`、`crates/adapter-reqwest/{Cargo.toml,src/lib.rs,src/status_list.rs,tests/attestation_status.rs（新規）}`、`crates/komainu/src/{builder.rs,lib.rs}`、`crates/komainu/tests/wallet_attestation.rs`、`.github/workflows/ci.yml`、`CHANGELOG.md`
- 内容: [as.md §1〜§3](as.md#1-komainu-application-の失効確認の-port) のうち失効確認に関わる部分。F-6、F-7。`crates/server/src/credential_issuer/mod.rs` は `ReqwestStatusListFetcher` を `komainu_status_list::StatusListChecker` に渡しているだけで、trait は同じものなので変更は要らない
- 完了条件: F-6 と F-7 の受け入れ条件を満たす。`komainu-application` の `Cargo.toml` に `komainu-status-list` がない。CI に `-p komainu-application` の tree の段（§4.8）がある
- 検証: 共通の検証と、`cargo tree -p komainu-application -e normal --prefix none | tail -n +2 | grep '^komainu-'`

### T3. `komainu-vc-postgres` を作る

- 依存: T2
- 対象:
  - 新規 `crates/vc-postgres/`（`Cargo.toml`、`README.md`、`src/{lib.rs,issuance.rs,offer.rs,status_list.rs,migrations.rs}`、`migrations/`、`tests/{vci.rs,status_list.rs}`）
  - `crates/vci/{Cargo.toml,README.md,src/lib.rs,src/migrations.rs,src/credential/{mod.rs,postgres.rs},src/offer/{mod.rs,postgres.rs},src/conformance.rs（新規）,migrations/,tests/{postgres.rs,store.rs,common/store.rs}}`
  - `crates/status-list/{Cargo.toml,README.md,src/lib.rs,src/postgres.rs,src/conformance.rs（新規）,migrations/,tests/{postgres.rs,memory.rs,common/conformance.rs}}`
  - ルートの `Cargo.toml`、`crates/komainu/{Cargo.toml,src/lib.rs}`、`crates/server/{Cargo.toml,src/serve.rs,src/credential_issuer/mod.rs,src/cli/credential_offer.rs}`
  - `scripts/release.py`、`docs/releasing.md`（crate 数を seventeen に、`komainu-vc-postgres` を初回は手で公開する旨を「One-time Trusted Publishing setup」の新しい crate の段落に足す）、`CLAUDE.md`（17 クレート）、ルートの `README.md`（Crates の表に行を足し、`komainu-vci`・`komainu-status-list` の行から Postgres を消す）、`docs/security/status-list.md` のうち `PostgresStore` を書いている箇所、`.github/workflows/ci.yml`、`CHANGELOG.md`
- 内容: [vc.md §3](vc.md#3-komainu-vc-postgres)。facade は `postgres` が `komainu-vc-postgres` を有効にし、`vci`・`status-list` が `komainu-vc-postgres?/vci`・`komainu-vc-postgres?/status-list` を有効にする（再エクスポート `vc_postgres` は T7 で足す。この時点では facade の中で使う箇所がなければ依存の追加だけでよい）。F-1、F-2
- 完了条件: F-1、F-2 の受け入れ条件を満たす。`ORDER` に `komainu-vc-postgres` がある。メモリ版の store のテスト（`crates/vci/tests/store.rs`、`crates/status-list/tests/memory.rs`）と `crates/vc-postgres/tests/` が、同じ公開の適合性テスト（vc.md §3.6）を呼ぶ
- 検証: 共通の検証と、`git diff -M --stat origin/develop -- '*.sql'` で SQL が 100% の改名であること

### T4. `komainu-vci` に HTTP を使わない入口を作る

- 依存: T3
- 対象: `crates/vci/src/{lib.rs,clock.rs（新規）,token.rs（新規）,response.rs（新規）,metadata.rs,offer/endpoint.rs,credential/{endpoint,deferred,notification,data,request}.rs}`、`crates/vci/tests/credential.rs`（HTTP を使わないテストを足す）と `CredentialDataRequest::token` の型が変わる箇所、`CredentialDataSource` を実装している `crates/komainu/examples/{pre_authorized_offer,mdoc_issuance}.rs`、`crates/komainu/tests/{pre_authorized_flow,credential_keys}.rs`、`crates/server/src/credential_issuer/data.rs`、`CHANGELOG.md`
- 内容: [vc.md §1.3](vc.md#13-http-を使わない入口) の入口を足し、`komainu-vci` の中の `router` メソッドをその入口の上に書き直す（`router` はこのタスクでは `komainu-vci` に残す）。`AccessToken` と自前の `Clock`・`SystemClock` を足し、`CredentialDataRequest::token`、`CredentialEndpointBuilder::clock` の型をそれに替える。新しいファイルのうち Credential Endpoint にだけ関わるもの（`token.rs`、`response.rs`、`clock.rs`）は、T6 までは今の `credential-endpoint` の cfg で囲む。F-5 の前半
- 完了条件: `crates/vci/tests/` の既存の HTTP のテストが期待値を変えずに通る。`router` メソッドの中身が入口を呼んで写すだけになっている（`Inner` の処理を直接呼ばない）。vc.md §1.5 の 2 件目と 3 件目のテストが `crates/vci/tests/credential.rs` にある（1 件目は T5 で満たす）
- 検証: 共通の検証

### T5. `komainu-vc-http` を作り、HTTP を移す

- 依存: T4
- 対象:
  - 新規 `crates/vc-http/`（`Cargo.toml`、`README.md`、`src/{lib.rs,metadata.rs,jwt_vc_issuer.rs,nonce.rs,offer.rs,credential.rs,status_list.rs}`、`tests/`）
  - `crates/vci/{Cargo.toml,README.md,src/**,tests/**}`（`router` と axum・`komainu-resource-server` の除去、HTTP のテストと doc の例の移動）
  - `crates/status-list/{Cargo.toml,README.md,src/{lib.rs,router.rs,manager.rs},tests/router.rs}`
  - ルートの `Cargo.toml`、`crates/komainu/{Cargo.toml,src/lib.rs,examples/*.rs,tests/*.rs}`、`crates/server/{Cargo.toml,src/credential_issuer/mod.rs}`
  - `docs/security/{haip,iso18013-5,oid4vci,sd-jwt-vc}.md` など、移すテスト（`crates/vci/tests/*.rs`）へのリンク。移し先のパスに替える
  - `scripts/release.py`、`docs/releasing.md`（eighteen、`komainu-vc-http` の初回の手での公開）、`CLAUDE.md`（18 クレート）、ルートの `README.md`（Crates の表）、`docs/security/status-list.md`・`docs/security/oid4vci.md` と `site/src/data/specs.ts` のうち「axum の Router」を `komainu-vci`・`komainu-status-list` のものとして書いている箇所、`.github/workflows/ci.yml`、`CHANGELOG.md`
- 内容: [vc.md §4](vc.md#4-komainu-vc-http) と [vc.md §2](vc.md#2-komainu-status-list)。`komainu-vci` から `axum`、`komainu-resource-server` への依存と、`BearerLayer`・`VerifiedToken` の再エクスポートを消す。`komainu-status-list` の feature `axum` を消す。F-3、F-4、F-5 の後半
- 完了条件: F-3〜F-5 の受け入れ条件を満たす。`ORDER` に `komainu-vc-http` がある。`python3 scripts/check_md_links.py` と `npm run check:links` が通り、`docs/` のリンクが移したテストの新しいパスを指している。`git grep -n 'axum' -- crates/vci crates/status-list` が `Cargo.toml` にも `src/` にも出ない
- 検証: 共通の検証

### T6. `komainu-vci` の feature を整理する

- 依存: T5
- 対象: `crates/vci/{Cargo.toml,src/**,tests/**,README.md}`、`crates/vc-http/Cargo.toml`（`komainu-vci` の feature 指定）、`crates/vc-postgres/Cargo.toml`（`vci` feature）、`crates/komainu/{Cargo.toml,src/lib.rs,src/credential_signer.rs,examples/*.rs,tests/*.rs}`、`crates/server/Cargo.toml`、`.github/workflows/ci.yml`、`CHANGELOG.md`、ルートの `README.md`・`docs/`（`docs/design/changes/` を除く）・`site/src/data/specs.ts` のうち feature 名として `mso-mdoc`・`credential-endpoint`・`credential-offer` を書いている箇所
- 内容: [vc.md §1.1](vc.md#11-feature) のとおり feature を `qr`、`mdoc`、`status-list`（と T3 で足した `test-util`）にする。facade の `mso-mdoc` を `mdoc` に改名する。F-8、F-10
- 完了条件: F-8、F-10 の受け入れ条件を満たす。次の 3 つが何も出さない。
  - `git grep -nE '"(mso-mdoc|credential-endpoint|credential-offer)"' -- '*.toml' '*.yml'`
  - `git grep -nE -- '--(all-)?features[ =][^ ]*(mso-mdoc|credential-endpoint|credential-offer)' -- '*.yml' '*.md'`（引用符なしの CLI の書き方）
  - `git grep -nE 'feature = "(mso-mdoc|credential-endpoint|credential-offer)"' -- '*.rs'`

  地の文は `git grep -nE '(mso-mdoc|credential-endpoint)|feature[^.]{0,40}credential-offer' -- README.md docs site CHANGELOG.md 'crates/*/README.md' 'crates/*/src' ':!docs/design/changes'` の出力を見て直す（例: `crates/komainu/src/lib.rs` の feature の表、`crates/komainu/src/credential_signer.rs` の doc、`crates/vci/README.md`）。CLI のサブコマンド `credential-offer` と設計書へのリンクのパスは対象外
- 検証: 共通の検証

### T7. facade の再エクスポートを整え、library 設計書を直す

- 依存: T6
- 対象: `crates/komainu/{Cargo.toml,src/lib.rs,tests/facade_paths.rs（新規）,tests/vci_minimal.rs（新規）,tests/*.rs,examples/*.rs}`、`crates/vci/{src/lib.rs,README.md}`、`docs/design/library/README.md`（§1、§2、§3、§4.6、§5）、`docs/getting-started.md`・ルートの `README.md` のうち `komainu::vci::mdoc`・`komainu::vci::status_list`・`komainu_vci::mdoc`・`komainu_vci::status_list` のパスを書いている箇所、`.github/workflows/ci.yml`、`CHANGELOG.md`
- 内容: [as.md §3](as.md#3-facade-komainu) の再エクスポートと、`komainu-vci` の `pub use komainu_mdoc as mdoc` と `pub use komainu_status_list as status_list` の削除。library 設計書に §3 の「置き場所の原則」と、§5 の設計判断（VC にもアダプター crate を作る、application は VC の crate に依存しない、facade は再エクスポートと組み立てを持つ、任意の crate の feature 名は crate 名から取る）を足す。`crates/vc-http/tests/` は T5 で直接の crate のパス（`komainu_mdoc`、`komainu_status_list`）を使っているので、ここでは直さない。F-9
- 完了条件: F-9 の受け入れ条件を満たす。`crates/komainu/tests/facade_paths.rs` が §4.6 の各パスを `use` してコンパイルできる（`required-features = ["http","postgres","std","reqwest","vci","mdoc","status-list"]`）。`git grep -nE 'komainu(_vci|::vci)::(mdoc|status_list)' -- crates docs README.md ':!docs/design/changes'` が何も出さない
- 検証: 共通の検証と `cargo test -p komainu --all-features --test facade_paths`

## 7. 未決事項

なし。
