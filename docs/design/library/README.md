# ライブラリ facade の設計

- 最終更新: 2026-12-28
- 関連仕様: [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414)（AS メタデータ）、[RFC 9700](https://www.rfc-editor.org/rfc/rfc9700)（OAuth 2.0 セキュリティ BCP）、[RFC 9728](https://www.rfc-editor.org/rfc/rfc9728)（Protected Resource Metadata）
- 関連 crate: `komainu`、`komainu-http`、`komainu-application`、`komainu-testkit`、`komainu-adapter-std`、`komainu-adapter-postgres`、`komainu-adapter-reqwest`、`komainu-vc-postgres`、`komainu-vc-http`、`komainu-vci`、`komainu-status-list`、`komainu-resource-server`、`komainu-server`
- 関連する設計書: [ロードマップと領域の一覧](../README.md)、[core](../core/README.md)、[clients](../clients/README.md)、[tokens](../tokens/README.md)、[metadata](../metadata/README.md)、[keys](../keys/README.md)、[resource-server](../resource-server/README.md)、[credential-issuer](../credential-issuer/README.md)、[credential-formats](../credential-formats/README.md)

## 1. 概要

komainu を crates.io に公開し、利用者が自分のバイナリ crate で組み立てられるようにする。入口は facade crate `komainu` である。公開する crate（全部で 18）のうち、facade の feature が有効にする crate を直下に再エクスポートし、`KomainuBuilder` に部品（永続化、時計、乱数、パスワードハッシュ、認証、画面、設定）を渡すと、axum の `Router` とユースケースのサービスをまとめた `Komainu` が得られる。

ブラウザの画面（ログイン、同意、エラー、ログアウト完了、エラーリダイレクトの確認）は `ScreenRenderer` trait を渡して差し替えられる。CSRF、Cookie、リダイレクト、状態コード、セキュリティヘッダーは komainu が持つので、差し替えても守りは崩れない。

`komainu-server` は同じ builder を通って組み立てる参考実装であり、バイナリ `komainu` としても使える。テスト用の部品と store の適合性テストは公開 crate `komainu-testkit` が提供する。Verifiable Credential の crate（`komainu-vci` など）も facade の feature（`vci`、`mdoc`、`status-list`）で引き込め、再エクスポートされる。

この文書は、ライブラリ利用者から見た API の面と、crate・feature の構成、公開の手順を扱う。画面の中身とセキュリティヘッダーは [core §4.12](../core/README.md#412-画面とセキュリティヘッダー)、永続化の port は core が主題である。

## 2. 責務と範囲

### やっていること

- facade crate `komainu` が、feature で引き込む公開 crate をすべて、`komainu-` を除き `-` を `_` にした名前で直下に再エクスポートする。`domain`、`application`、`jose`（常に）、`adapter_std`（feature `std`）、`adapter_postgres`（`postgres`）、`adapter_reqwest`（`reqwest`）、`http`（`http`）、`resource_server`（`http`、`vci`、`http-signatures` のどれか）、`vci`、`vc_http`、`sd_jwt`（`vci`）、`vc_postgres`（`postgres` と `vci` の両方）、`mdoc`、`cose`（`mdoc`）、`status_list`（`status-list`）である。例外は `vc_postgres` だけで、`postgres` か `vci` の片方では型を持たないので、両方が有効なときだけ再エクスポートする
- `KomainuBuilder` で部品を一か所に集め、既定の部品（システム時計、OS の乱数、Argon2id、内蔵の認証、既定の画面、reqwest の取得器）を補う。`komainu-server` も同じ経路で組み立てる
- 画面を `ScreenRenderer` で差し替えられる。HTML 文字列だけを返させ、フォームの宛先・隠しフィールド・CSRF トークンは komainu が決めて渡す
- `ContentSecurityPolicy` で HTML 応答の CSP を設定できる。`frame-ancestors 'none'` は必ず付く
- 公開の設定型とコンテキスト型に `#[non_exhaustive]` を付け、コンストラクターと `with_*` で組み立てさせる
- `komainu-testkit` が、インメモリの store、固定の時計・乱数などの部品と、store 実装用の適合性テスト `run_store_conformance` を提供する
- 全 crate を同じ版で公開できる状態にし、`scripts/release.py` が公開順を `cargo metadata` で検証する

### やらないこと

- 外部 IdP へのリダイレクト型の認証と、ログインと同意の委譲。今差し替えられるのは `ResourceOwnerAuthenticator`（ID とパスワードの検証）だけである。委譲は komainu の外でログインと同意の画面を持つ構成で、画面の差し替え（`ScreenRenderer`）の範囲を超える。OIDC の IdP 連携は同梱すると決めた（#140、[IdP 連携](../changes/oidc-groundwork/identity-provider.md)）。ログインと同意の委譲は HTTP API で提供し、ログインの完了はプロセス内の API でも提供すると決めた（#155、[委譲 API](../changes/oidc-groundwork/delegation.md)、[ログインの完了](../changes/oidc-groundwork/authentication.md)）。どちらもまだ実装していない
- 静的ファイル（CSS、画像、JS）の配信。利用者が別の場所から配信し、CSP で許可する
- `komainu-server` の CLI と設定ファイルを再利用できる API として出すこと。これらはサーバー内部のもので、組み込み利用者は自分のバイナリで同じ役割を持つ
- 組み込み利用者向けの ops エンドポイント（`/healthz`、`/readyz`、`/metrics`）と定期削除ジョブを facade で出すこと。今は `komainu-server` の内部にだけあり、提供するかは未定である（#156）
- `cargo publish` の実行。取り消せない操作なので、人が手で行う。`scripts/release.py` はドライランまでである
- 非同期の画面描画。`ScreenRenderer` は同期である。必要なデータは起動時に読み込めるためである
- 同梱画面の翻訳ファイルの提供。同梱画面は英語だけで、翻訳は `ScreenRenderer` の実装で行う（#157）
- `axum` の再エクスポート。利用者が自分で axum の版を選ぶので、komainu が再エクスポートすると版が衝突する。komainu は axum 0.8 を前提とする
- 取得の crate（`komainu-adapter-reqwest`）を `komainu-adapter-std` へ統合することと、リソースサーバー向けの crate の取得処理と共通にすること。
- 画面の差し替えにおける CSRF・Cookie・状態コードの上書き。差し替えの範囲は HTML 文字列だけである
- 共通の型だけを置く crate（`komainu-core` など）を作ること。理由の記録はない
- `komainu-vci` をさらに分けること（メタデータと発行を別の crate にするなど）。理由の記録はない
- `Clock` trait の統合。`komainu-application`、`komainu-resource-server`、`komainu-status-list`、`komainu-vci` は別々の `Clock` を持つ。扱う時刻の意味と、依存させたくない向きが crate ごとに違うためである（→ [credential-issuer の「時刻の源を `komainu-vci` 自前の `Clock` にする」](../credential-issuer/crates.md#時刻の源を-komainu-vci-自前の-clock-にする)）
- `pg-tests` feature の廃止。公開する crate にも残す。CI と開発の手順がこの名前を使っているためである
- 互換のための別名（旧 feature 名、旧 crate のパスの再エクスポート）。0.1.0-alpha のため設けない
- `DpopReplayCache` と `SignatureNonceCache`（公開の trait）の統合。理由は [同じ処理は 1 つにし、公開の trait は統合しない](#同じ処理は-1-つにし公開の-trait-は統合しない)にある
- AS 側のアダプター crate の改名。名前は [adapter の feature 名と crate 名は実装の技術名にする](#adapter-の-feature-名と-crate-名は実装の技術名にする)の規則による
- マイグレーションの履歴の表の名前と SQL を変えること（→ [credential-issuer の「マイグレーションの履歴を変えない」](../credential-issuer/crates.md#マイグレーションの履歴を変えない)）

## 3. 構成

| 層 | 型 | 役割 |
|---|---|---|
| facade（`komainu`） | `Komainu` | 組み立て済みのサービス（`authorization`、`token`、`admin`、`registration`、`maintenance`、`signing_keys`）と `router`、メタデータの取得を持つ。`Clone` できる |
| facade | `KomainuBuilder` | 部品を集めて `build` で `Komainu` にする。同じ部品を 2 回渡すと後の値が残る |
| facade | `BuildError` | `build` の失敗。`#[non_exhaustive]` |
| http（`komainu-http`） | `ScreenRenderer` | 画面の差し替え口。`login`、`consent`、`error`、`logged_out` は必須で、`error_redirect` は既定の実装を呼ぶ |
| http | `LoginScreen`、`ConsentScreen`、`ErrorRedirectScreen`、`ErrorScreen`、`LoggedOutScreen` | 各画面の入力。komainu だけが作り、すべて `#[non_exhaustive]` である |
| http | `ScreenRequest`、`FormTarget` | 全画面に共通のリクエスト情報と、フォームの宛先・隠しフィールドの値 |
| http | `ErrorKind`、`LoginErrorKind`、`RenderError` | エラー画面の種別、ログイン失敗の種別、描画の失敗 |
| http | `DefaultScreens` | 同梱の英語の画面（askama） |
| http | `HttpConfig`、`ContentSecurityPolicy` | 公開 URL・Cookie・本文上限・CSRF Cookie の寿命・CSP の設定 |
| http | `form_fields` | フォームの項目名の定数 |
| testkit（`komainu-testkit`） | `InMemoryUnitOfWorkFactory`、`InMemoryState` | インメモリの store |
| testkit | `FixedClock`、`SequenceRandom`、`PlainPasswordHasher`、`TestKeySealer`、`TestEnv` | テスト用の時計、乱数、パスワードハッシュ、鍵の封印、全部品の束 |
| testkit | `StaticJwksFetcher`、`StaticMetadataDocumentFetcher` | 取得を固定の応答で置き換える部品。呼ばれた回数も数える |
| testkit | `conformance::run_store_conformance`、`conformance::store_cases`、`StoreCase`、`CaseFailure` | store 実装の適合性テスト |

crate の依存は、`komainu-jose`（JOSE）と domain が土台で、application は domain と `komainu-jose` に依存する。adapter と `komainu-resource-server`（JWT の検証には `komainu-jose` を使う）がその上にあり、`komainu-http` は application と `komainu-resource-server` に依存する（`TokenServiceVerifier` と、信頼するプロキシの処理のため）。facade `komainu` と `komainu-server` が最上位で、どの crate からも依存されない。`komainu-testkit` は application に依存する。
VC 側の仕様のライブラリ（`komainu-cose`、`komainu-sd-jwt`、`komainu-mdoc`、`komainu-status-list`）は `komainu-jose` の上にある。VC の部品の中心 `komainu-vci` はそれらに依存し、アダプター `komainu-vc-postgres`・`komainu-vc-http` は `komainu-vci` と `komainu-status-list` に依存する（`komainu-vc-http` は `komainu-resource-server` にも依存する）。application は VC の crate に依存しない。

非公開の crate `komainu-test-support`（`publish = false`）が、DB を使うテストに共有の PostgreSQL と、テストごとの空の DB を渡す。`komainu-adapter-postgres`、`komainu-vc-postgres`、`komainu-server` の dev 依存だけが使い、公開の順序（§4.6）には入らない。ワークスペースの依存には `version` を付けず `path` だけで書く（公開する crate の dev 依存から `cargo publish` が取り除けるようにするため）。`komainu-testkit` には置かない（公開する crate で、利用者に `testcontainers` と `sqlx` の依存が付くため）。

feature で有効になる依存がある。`komainu-vci` は `mdoc` で `komainu-mdoc`・`komainu-cose` に、`status-list` で `komainu-status-list` に依存する。`komainu-vc-postgres` は `vci` で `komainu-vci` に、`status-list` で `komainu-status-list` に依存する。`komainu-vc-http` は `status-list` で `komainu-status-list` に依存する。facade `komainu` は feature で `komainu-vc-http` と `komainu-vc-postgres` などを引き込む（下の feature の表）。

#### 置き場所の原則

| 層 | 原則 | 当てはまる crate |
|---|---|---|
| 仕様のライブラリ | 1 つの仕様（群）の型と処理。I/O をしない（取得は trait で受ける）。どの crate からも依存してよい | `komainu-jose`、`komainu-cose`、`komainu-sd-jwt`、`komainu-mdoc`、`komainu-status-list` |
| 部品の中心 | プロトコルの処理を、HTTP と永続化から切り離して持つ。外部とのやりとりは trait（port） | AS: `komainu-domain`、`komainu-application`。VC: `komainu-vci`。`komainu-status-list` の `StatusListManager` もここに当たる |
| アダプター | port の実装（DB、HTTP の取得）と、HTTP の入口（axum の `Router`）。実装の技術名を crate 名の末尾に付ける | AS: `komainu-adapter-postgres`、`komainu-adapter-std`、`komainu-adapter-reqwest`、`komainu-http`。VC: `komainu-vc-postgres`、`komainu-vc-http`。`komainu-resource-server` は保護リソースの入口で、AS にも VC にも属さない |
| 組み立て | 再エクスポートと、部品をつなぐコード（builder、AS の鍵を VC の署名に使う配線）。ほかの crate から依存されない | `komainu`、`komainu-server` |

- AS の crate（`komainu-domain`、`komainu-application`、AS のアダプター）は VC の部品の中心・VC のアダプターに依存しない。例外は `komainu-adapter-reqwest` → `komainu-status-list`（仕様のライブラリへの依存なので原則どおり）。
- VC の crate は AS の crate に依存しない。`komainu-vc-http` → `komainu-resource-server` は保護リソースの入口への依存で、AS の crate ではない。
- 1 つのアダプター crate が複数の部品の実装を持つときは、部品ごとの feature で切る（`komainu-vc-postgres` の `vci`、`status-list`）。

#### feature

feature は次のとおりである。既定で有効なのは `std`、`postgres`、`reqwest`、`http` である。

| feature | 有効にするもの | 無効にすると |
|---|---|---|
| `std` | `komainu-adapter-std`（システム時計、OS の乱数、Argon2id） | 時計・乱数・パスワードハッシュを builder に必ず渡す |
| `postgres` | `komainu-adapter-postgres`、`komainu-vc-postgres` | PostgreSQL の store が付かない。store は自前で渡す |
| `reqwest` | `komainu-adapter-reqwest`（SSRF を防ぐ JWKS と Client ID Metadata Document の取得器） | 取得器を渡さない限り、Client ID Metadata Document は有効にできない |
| `http` | `komainu-http`、`axum`、`komainu-resource-server`（`dpop`、`mtls`） | `Router` と画面が付かない。応用設定を必ず渡す |
| `vci` | `komainu-vci`（`qr`）、`komainu-vc-http`、`komainu-sd-jwt`、`komainu-resource-server`。`postgres` も有効なら `komainu-vc-postgres` の `vci` | Credential Issuer の部品が付かない |
| `http-signatures` | `komainu-resource-server` の `http-signatures`（HTTP メッセージ署名、RFC 9421。`komainu::resource_server::http_signatures`）。`reqwest`（`JwksUriClientKeys` が使う）は facade の `reqwest` が無効でも入る | HTTP メッセージ署名が付かない |
| `mdoc` | `vci`、`komainu-mdoc`、`komainu-cose`（`mso_mdoc` の発行） | `mso_mdoc` の Credential を発行できない |
| `status-list` | `vci`、`komainu-status-list`（`komainu-vci`、`komainu-vc-http`、`komainu-vc-postgres` の `status-list` も） | Token Status List が付かない |
| `test-util` | `komainu-jose/test-util`（テスト用の CA） | テスト用の CA が付かない |

`vci`、`http-signatures`、`mdoc`、`status-list`、`test-util` は既定では無効である。`default-features = false` にすると、sqlx、axum、askama を引かない構成になる。`--no-default-features --features vci` では、`komainu::resource_server::BearerLayer` を組み立てて `komainu::vc_http::credential_router` に渡せる。

crate の名前は、実装の技術名（`adapter-postgres`、`adapter-std`、`adapter-reqwest`、`vc-postgres`、`vc-http`）で揃える。adapter を引き込む feature の名前は、対応する adapter の技術名と同じである。adapter でない crate を引き込む feature の名前は、その crate 名から `komainu-` を除いたものである（`mdoc`、`status-list`）。

`komainu-resource-server` の feature は次のとおりである。既定の feature はなく、選んだ方法の依存だけが入る。

| feature | 有効にするもの | 依存 |
|---|---|---|
| `jwt` | `jwt::JwtVerifier`（RFC 9068 の JWT のローカル検証） | `komainu-jose`、`reqwest` |
| `introspection` | `introspection::IntrospectionVerifier`（RFC 7662） | `reqwest` |
| `introspection-jwt` | `introspection` に加え、署名付きの応答（RFC 9701）の検証 | `introspection`、`komainu-jose` |
| `dpop` | `BearerConfig::with_dpop`（RFC 9449） | `komainu-jose`（`reqwest` は入らない） |
| `mtls` | `BearerConfig::with_mtls` と `proxy`（RFC 8705、RFC 9440） | `base64`、`ipnet`、`sfv`、`sha2`（`komainu-jose` と `reqwest` は入らない） |
| `http-signatures` | `http_signatures`（RFC 9421、RFC 9530） | `komainu-jose`、`reqwest`、`sfv`、`sha2` |

規則は次の 4 つである。

1. 1 つの feature は 1 つの仕組みを有効にし、その仕組みの名前を付ける。crate を引き込む feature の命名の規則（`mdoc`、`status-list`）は、この crate には当たらない。
2. 既定の feature は置かない。どの検証方法を使うかは利用者が選び、選んだ方法の依存だけが入る。
3. ある feature の API を広げる feature は、元の名前を頭に付け、元の feature を有効にする（`introspection-jwt` は `introspection` を有効にする）。
4. `cfg` の付いていない項目の rustdoc から、`cfg` の付いた項目へのリンクを張らない（同じ `cfg` の中のリンクはよい）。コードの書体で書き、feature の名前を添える。リンクが切れて、feature ごとの `cargo doc` が警告を出すためである。CI の `lint` が、feature なし、6 つの単独、全部の 8 通りで `cargo doc` と clippy を走らせて確かめる。

`postgres` は `vci` が無効でも `komainu-vc-postgres` を引き込む（`vci` も `status-list` もない `komainu-vc-postgres` は型を持たない）。cargo の feature は「両方が有効なとき」という条件を書けないためで、`sqlx` は `komainu-adapter-postgres` がすでに引くので依存は増えない。

## 4. 振る舞いの決定

### 4.1 builder と組み立て

#### 部品と既定値

- `store` と `store_arc`（`Arc` を共有したいとき）だけが常に必須である。
- `application_config` を渡さないと、`http` が有効なとき `ApplicationConfig::new(公開 URL)` を使う。`http` が無効なときは `BuildError::MissingApplicationConfig` になる。
- `clock`、`random`、`password_hasher` は `std` が有効なときに既定値（`SystemClock`、`OsSecureRandom`、`Argon2PasswordHasher`）を補う。無効なときは `BuildError::MissingComponent("clock" | "random" | "password_hasher")` になる。
- `authenticator` の既定は、パスワードハッシュを使う内蔵の認証である。独自の認証を渡しても、管理操作でのパスワード設定に使うので、パスワードハッシュは `Dependencies` に残る。
- `http_config` は `http` が有効なときの必須である。足りなければ `BuildError::MissingHttpConfig` になる。
- `screens` の既定は `DefaultScreens` である。
- `reqwest` が有効なとき、JWKS の取得器（`jwks_fetcher`）は渡さなければ常に既定のものを作り、Client ID Metadata Document の取得器（`with_metadata_document_fetcher`）は `client_metadata_document.enabled` のときだけ既定のものを作る。後者を有効にしていて取得器がなければ `BuildError::MissingMetadataDocumentFetcher` になる。
- `key_sealer`、`subject_resolver`、`with_metadata_config` は [keys](../keys/README.md)、[clients](../clients/README.md)、[metadata](../metadata/README.md) の機能の部品である。署名を有効にして `key_sealer` がなければ `BuildError::MissingKeySealer` になる。

#### build の順序と失敗

- `build` は I/O をしない。PostgreSQL への接続とマイグレーションは、`build` の前に利用者が行う。
- 失敗は起動時のプログラムの誤りだけで、`BuildError`（`#[non_exhaustive]`）で返す。種別は、`MissingStore`、`MissingComponent`、`MissingHttpConfig`、`MissingApplicationConfig`、`MissingKeySealer`、`MissingMetadataDocumentFetcher`、`InvalidConfig`、`SignedMetadataRequiresSigning`、`PasswordHasher`、`IssuerMismatch`、`JwksFetcher`、`MetadataDocumentFetcher` である。
- 検証は、store、`std` の部品、認証の既定値、`http_config`（`MissingHttpConfig`）、設定の検査（`ApplicationConfig::validate`）、署名付きメタデータの前提、取得器、鍵の封印、公開 URL と発行者の一致の順に行う。

#### 画面と Cookie の寿命

- `HttpConfig` の CSRF Cookie の寿命は、builder が `ApplicationConfig` の認可リクエストの有効期間で上書きする。CSRF Cookie の寿命は認可リクエストの寿命と同じでなければならないためである。`HttpConfig::with_csrf_cookie_ttl` に渡した値は builder 経由では効かない。

#### 使い方の流れ

- 利用者は、PostgreSQL に接続してマイグレーションし（`PgStoreConfig`）、`Komainu::builder()` に部品を渡して `build` し、`router()` を自分の axum アプリへ merge か nest する。`router()` は呼ぶたびに同じ状態の新しいルーターを返す。
- 運用の入口は `maintenance()`（`check_ready`、`purge_expired` など）である。`/healthz`、`/readyz`、`/metrics` は facade には付かず、利用者が自前で用意する（提供するかは未定。#156）。メトリクスは `metrics` crate の記録を利用者の exporter で出す。
- 発行者にパスがあり `Router::nest` で mount するときは、RFC 8414 §3.1 のメタデータの URL を利用者のルートで返す。`Komainu::metadata_response` が、署名付きメタデータを含むルーターと同じ応答を返す（→ [metadata](../metadata/README.md)）。
- 監査ログの `client_ip` を残すには、`axum::serve` に `into_make_service_with_connect_info::<SocketAddr>()` を渡す。
- example は、PostgreSQL を使う最小の組み立て（`minimal`）、画面とCSPの差し替え（`custom_screens`）、リソースサーバー（`resource_server`）の 3 つである。`minimal` は機密クライアントを登録し、リダイレクト URI にはループバックの `127.0.0.1` の https の URL を使う。

### 4.2 画面の差し替え

画面の中身、既定の画面、セキュリティヘッダーは [core §4.12](../core/README.md#412-画面とセキュリティヘッダー) にある。ここでは、差し替える側から見た契約を書く。

#### ScreenRenderer の契約

- `ScreenRenderer` は `Send + Sync + 'static` で、各メソッドは画面の入力を受けて `Result<String, RenderError>`（完全な HTML 文書）を返す。応答の `Content-Type` は常に `text/html; charset=utf-8` である。
- 1 画面だけを差し替えるには、`DefaultScreens` に委譲する wrapper を書く。`error_redirect` は既定の実装が `DefaultScreens` を呼ぶので、書かなくてよい。
- 実装が守ることは 3 つである。フォームの宛先・メソッド・隠しフィールドを渡された値のまま出力する。利用者や外部に由来する値（クライアント名、ユーザー名、リダイレクト先のホストなど）を HTML エスケープする。完全な HTML 文書の文字列を返す。komainu はエスケープの関数を出さない。askama のような自動エスケープのテンプレートエンジンを使うことを勧める。
- 呼び出しは非同期ハンドラーの中の同期呼び出しである（`spawn_blocking` しない）。重い処理や待ちを入れない。
- 実装の panic は捕まえない。axum の既定の動作（接続が切れる）になる。

#### 画面の入力

- すべての入力型は `#[non_exhaustive]` で、フィールドは公開、作るのは komainu だけである。項目の追加は破壊的変更にならない。
- `ScreenRequest` は、`Accept-Language` の生の値（ヘッダーがない、または ASCII でなければ `None`）、公開 URL（末尾の `/` なし）、request id を持つ。
- `FormTarget` は、フォームの宛先（絶対 URL、メソッドは `POST`）、認可リクエストの ID（隠しフィールド `request_id`）、CSRF トークン（`csrf_token`）を持つ。
- 各画面の入力は、ログインが `ScreenRequest`、`FormTarget`、クライアント名、未確認のクライアントかどうか、リダイレクト先のホスト、ユーザー名（再表示用）、`LoginErrorKind`（`InvalidCredentials`）である。同意は、クライアント名、スコープ、リソースなどである。エラーは `ErrorKind` と状態コード、エラーリダイレクトの確認は宛先と認可エラーの名前、ログアウト完了は `ScreenRequest` だけである。
- `ErrorKind` は、`DuplicateParameter`、`MissingClientId`、`UnknownClient`、`InvalidRedirectUri`、`RedirectUriMismatch`、`MissingRedirectUri`、`RedirectUriSchemeNotAllowed`、`RequestNotFound`、`CsrfMismatch`、`LoginRequired`、`TemporarilyUnavailable`（500）、`InvalidClientMetadataDocument`、`ClientMetadataUnavailable`（503）である。`default_message()` が英語の既定の文言を返す。翻訳は `ErrorKind` で分岐して行う。

#### フォームの契約

- フォームの項目名は `form_fields`（`REQUEST_ID`、`CSRF_TOKEN`、`USERNAME`、`PASSWORD`、`DECISION`、`DECISION_APPROVE`、`DECISION_DENY`）の定数で出す。
- ログインは `{公開 URL}/login` へ `POST` し、`request_id`、`csrf_token`、`username`、`password` を送る。同意は `{公開 URL}/authorize/decision` へ `request_id`、`csrf_token`、`decision`（`approve` か `deny`）を送る。
- ログアウトは `{公開 URL}/logout` へ `POST` し、項目は要らない（セッションの Cookie だけを使う）。ログアウトのフォームは komainu の画面に含まれず、利用者のアプリが置く。
- 項目が欠けると、`RequestNotFound` の 400 のエラー画面になる。CSRF の不一致は `CsrfMismatch` の 400 になる。差し替えた画面でもこの契約は変わらない。

#### 描画の失敗

- 描画が `Err` を返すと、`tracing::error!` でログに書き、`500` の `text/plain; charset=utf-8` で `Internal Server Error` を返す。`RenderError` の中身は応答に出さない。エラー画面の描画が失敗したときも同じで、エラー画面を再帰して呼ばない。
- この `500` にはセキュリティヘッダーを付けない。リダイレクト先の `Location` が作れないときも同じ応答になる。

### 4.3 HttpConfig と CSP

- `HttpConfig::new` は公開 URL に `https` を要求し、ホストがあること、クエリとフラグメントがないことを検査する。末尾の `/` は落とす。`HttpConfig::new_insecure` は `http` も許し、Cookie の `Secure` を既定で外す。検査の失敗は `HttpConfigError`（`NotAbsolute`、`QueryOrFragment`、`InsecureScheme`、`UnsupportedScheme`、`MissingHost`）である。
- フィールドは非公開にする。検証を通した公開 URL を、あとから書き換えられないようにするためである。`with_cookie_secure`、`with_max_body_bytes`（既定 16384）、`with_csrf_cookie_ttl`（既定 600 秒）、`with_content_security_policy` と読み取りメソッドで扱う。`komainu-server` は設定 `session.cookie_secure` の値で `cookie_secure` を上書きする。公開 URL が https で `session.cookie_secure` が false のときは、起動時に警告を出す。
- `ContentSecurityPolicy::strict()` は `default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'` である。`ContentSecurityPolicy::custom(directives)` は前後の空白と末尾の `;` を取り、残りの末尾に `; frame-ancestors 'none'` を足す。
- `custom` は、空なら `CspError::Empty`、`frame-ancestors` のディレクティブ（大文字小文字を区別しない）があれば `CspError::FrameAncestorsNotAllowed`、ヘッダー値にできなければ `CspError::InvalidHeaderValue` を返す。ディレクティブの中身は検証しない。
- 差し替えた画面の CSP は利用者の責任だが、`frame-ancestors 'none'` と、`X-Frame-Options: DENY`、`Cache-Control: no-store`、`Referrer-Policy: no-referrer`、`X-Content-Type-Options: nosniff` は外せない。クライアントごとの埋め込みの許可は [core §4.21](../core/README.md#画面の埋め込みframe_ancestors) が決める。
- 同梱の `DefaultScreens` はインラインの `<style>` を使う。画面を差し替えて CSP を変えるときは、`DefaultScreens` に委譲する画面のために `style-src 'unsafe-inline'` を残す。
- `komainu-server` は、任意の設定 `server.content_security_policy`（環境変数 `KOMAINU_SERVER__CONTENT_SECURITY_POLICY`）を受ける。`CspError` は設定のエラーとして起動時に返す。

### 4.4 公開上の API の形

- `ApplicationConfig`、`HttpConfig` と各画面の入力型、`BuildError`、`CspError`、`HttpConfigError`、`ErrorKind`、`LoginErrorKind`、`StoreCase` は `#[non_exhaustive]` で、項目や種別を足しても破壊的変更にならない。
- `ApplicationConfig` はフィールドが公開で、`new` と `with_*` で組み立てる。`with_*` は検証せず、検査は `build` の中の `validate` が行う。
- `ScopeDefinition` には `#[non_exhaustive]` を付けない。項目が 2 つで、増える見込みがないためである。
- `Dependencies` は構造体式で作れるままにする。利用者が application のサービスを手で組むことがあるためである。port を足すと破壊的変更になる。
- 既存のエラー列挙（`StoreError`、`AuthorizeError` など）と `RequestContext` には `#[non_exhaustive]` を付けない（→ §6 の #92）。
- 版は全 crate が同じ（lockstep）で、0.x の semver である。

### 4.5 testkit

- `komainu-testkit` は公開されている。説明は `In-memory adapters and store conformance tests for komainu` である。本番では使わない。`PlainPasswordHasher` は平文を扱い、`SequenceRandom` は予測できる。
- `InMemoryUnitOfWorkFactory` を `builder.store` に渡すと、PostgreSQL なしで認可の流れ全体が動く。`custom_screens` の example がこれを使う。
- `run_store_conformance(make_store)` は、`store_cases()` の全ケースを順に実行し、失敗を集めて、`N of M store conformance cases failed:` に続けて各ケース名と理由を書いて panic する。`make_store` はケースごとに 1 回呼ばれ、空で、ほかと独立した store を返す。
- ケースは呼び出し側のランタイム上で動く。タスクを spawn しないので、`current_thread` でも `multi_thread` でも動く。ケースごとにテストを分けたいときは `store_cases()` から `StoreCase`（名前と実行関数）を取る。
- ケースは application の port だけを通して確かめる。記録の往復、破棄した作業単位のロールバック、一意制約違反が `StoreError::Conflict` になること、期限切れの削除、監査の削除、1 つの認可コードが並行しても 1 回だけ引き換えられること、署名鍵の扱いなどである。
- 並行の引換えのケースは、2 つの future を同時に走らせ、勝者がちょうど 1 つであることを確かめる。負けた側の `StoreError::Conflict` は、楽観ロックの store では「負け」として数える。
- PostgreSQL の実装はこのケースを feature `pg-tests` で、ケースごとに新しい DB を作って実行する。PostgreSQL 固有の確認（マイグレーションの二重実行、トークンがハッシュだけで保存されること）は adapter 自身のテストに残る。
- 適合性テスト自体にも、壊れた store がケース名つきで失敗することを確かめる自己テストがある。

### 4.6 公開の順序の検証

- `scripts/release.py` は、公開の順序 `ORDER`（`komainu-jose`、`komainu-cose`、`komainu-status-list`、`komainu-mdoc`、`komainu-sd-jwt`、`komainu-domain`、`komainu-application`、`komainu-adapter-std`、`komainu-adapter-reqwest`、`komainu-testkit`、`komainu-adapter-postgres`、`komainu-resource-server`、`komainu-vci`、`komainu-vc-postgres`、`komainu-vc-http`、`komainu-http`、`komainu`、`komainu-server`）を持つ。
- `komainu-testkit` を `komainu-adapter-postgres`、`komainu-http`、`komainu`、`komainu-server` より前に置く。この 4 つは `komainu-testkit` をバージョンつきの dev-dependency に持ち、`cargo publish -p` はそれをレジストリから解決するためである（`docs/releasing.md`）。
- `komainu-application` は `komainu-testkit` を、バージョンを書かないパスだけの dev-dependency として持つ。testkit が application に依存していて循環するためである。この依存は順序の検査の対象にしない。
- `check_order` は `cargo metadata --no-deps --format-version 1 --locked`（`load_packages`）の結果と `ORDER` を、cargo や crates.io を呼ぶ前に照合する。見つける問題は、`ORDER` にない crate、未知の crate、重複、公開しない crate が `ORDER` にあること、依存する crate より前に置かれていること、の 5 種類である。
- バージョンを持たない（`*` の）パスだけの依存は順序の対象にしない。`publish = []` の crate は公開しないものとして扱い、`publish = ["別のレジストリ"]` は公開するものとして扱う。
- 問題があると `release()` が `ORDER does not match the workspace:` に続けて一覧を `RuntimeError` で出し、計画の表示も subprocess の実行もしない。
- テストは、ワークスペースの実体に対する `check_order` が空であることも確かめる。

### 4.7 CI の依存の検査

`.github/workflows/ci.yml` の `lint` ジョブが、各 crate の通常の依存を最小に保つため、`cargo tree -e normal` で依存を検査する。次の表にない komainu の crate と、「禁止」の外部 crate が出たら落ちる。正は `ci.yml` である。

| 対象 | 許す komainu の crate | 禁止 |
|---|---|---|
| `komainu-vci`（feature なし） | `komainu-jose`、`komainu-sd-jwt` | `axum`、`sqlx`、`reqwest`、`qrcode` |
| `komainu-vci`（`qr`、`mdoc`、`status-list`） | 上に `komainu-mdoc`、`komainu-cose`、`komainu-status-list` | `axum`、`sqlx`、`reqwest` |
| `komainu-status-list`（全 feature） | `komainu-jose`、`komainu-cose` | `axum`、`sqlx`、`reqwest` |
| `komainu-vc-postgres`（全 feature） | `komainu-vci`、`komainu-status-list`、`komainu-jose`、`komainu-sd-jwt`、`komainu-cose` | `axum`、`reqwest` |
| `komainu-vc-http`（全 feature） | `komainu-vci`、`komainu-resource-server`、`komainu-status-list`、`komainu-jose`、`komainu-sd-jwt`、`komainu-cose` | `sqlx`、`reqwest` |
| `komainu-application` | `komainu-domain`、`komainu-jose` | なし |
| `komainu-resource-server`（全 feature） | `komainu-jose` | なし（feature なしは `reqwest` と `komainu-jose`、`introspection` は `komainu-jose`、`dpop` は `reqwest`、`mtls` は `reqwest` と `komainu-jose` も禁止） |

### 4.8 crate の境界での型の写し替え

crate をまたぐ型の写し替えは次の箇所にある。

- `komainu-vc-http` が、リソースサーバーの検証済みトークンを `komainu-vci` のアクセストークンに写し、`komainu-vci` の scope 不足の応答を `BearerLayer` と同じ 403 に写す（`Cache-Control: no-store` つき）。詳細は [credential-issuer の「型の写し替えを `komainu-vc-http` に置く」](../credential-issuer/crates.md#型の写し替えを-komainu-vc-http-に置く)にある。
- `komainu-adapter-reqwest` が、`komainu-status-list` の確認の失敗を application の `AttestationStatusError` に写す。`komainu-application` は、その `AttestationStatusError` をクライアント認証の拒否の理由に写す。理由の文字列は clients にある（→ [clients の Status List の確認](../clients/wallet-attestation.md#status-list-の確認)）。

### 4.9 失効確認の crate の分担

- Wallet Attestation の失効確認は、`komainu-application` が port（`AttestationStatusCheck`）を定義し、`komainu-adapter-reqwest` の `StatusListAttestationCheck` が実装する。詳細は [clients の Status List の確認](../clients/wallet-attestation.md#status-list-の確認)にある。
- `StatusListAttestationCheck` は `komainu-status-list` の確認器の結果を、有効、有効でない、index が範囲外、確認できない、の 4 つに写す。取得器 `ReqwestStatusListFetcher` は `komainu-status-list` の `StatusListFetcher` を直接実装する。`komainu-application` は `StatusListFetcher` を持たない。
- facade の `KomainuBuilder` は `attestation_status_check` で実装を差し替えられる。渡さず `reqwest` が有効なら、`StatusListAttestationCheck` を `ReqwestStatusListFetcher` の既定値で作る。Wallet Attestation の失効確認が有効で、どちらもなければ `build` が `BuildError::MissingAttestationStatusCheck` で失敗する（→ [clients の Wallet Attestation](../clients/wallet-attestation.md)）。

## 5. 設計判断の記録

### facade crate は各 crate を再エクスポートする

- 決めたこと: `komainu` は各 crate を `pub use komainu_x as x` の形のモジュールとして再エクスポートする。各 crate も個別に公開する。アダプター作者は `komainu-application` だけに依存できる。
- 理由: crate の境界（domain ← application ← adapter と http）を保ったまま、組み込み利用者には入口を 1 つにできる。
- 却下した案: 全部を 1 つの crate にまとめる（境界が弱くなる）。facade を持たない（組み立てのコードが利用者ごとに散る）。`*` での一括再エクスポート（名前が衝突し、どの crate の型か利用者に分からなくなる）。`pub use komainu_http::axum` で axum を再エクスポートする（利用者が axum の版を選ぶときに衝突する。利用者は axum 0.8 を自分で依存に入れる）。
- 出どころ: PR #6

### VC にもアダプター crate を作る

- 決めたこと: Verifiable Credential の store の Postgres 実装は `komainu-vc-postgres`、HTTP（axum の `Router`）の入口は `komainu-vc-http` に置く。部品の中心（`komainu-vci`）と `komainu-status-list` は HTTP も DB も持たない。
- 理由: AS 側（ヘキサゴナル構成でアダプターを crate に分ける）と形がそろい、VC の部品だけを使う利用者が axum・sqlx を引かない。
- 却下した案: VC のアダプターを feature のまま crate の中に持つ（境界が AS とそろわない）。AS 側も feature に寄せる（破壊的変更が大きい）。1 つの Postgres の crate を部品ごとに 2 つに分ける、`komainu-adapter-postgres` に合流させる（VC だけの利用者に domain と application の依存が付く）。
- 出どころ: #213

### application は VC の crate に依存しない

- 決めたこと: `komainu-application` が依存する komainu の crate は `komainu-domain` と `komainu-jose` だけにする。Wallet Attestation の失効確認は application が port（`AttestationStatusCheck`）を定義し、実装は `komainu-adapter-reqwest` が持つ。VC の crate も AS の crate に依存しない。
- 理由: AS の中心が VC の仕様のライブラリに依存すると、AS だけを使う利用者にも VC の依存が付く。依存の向きを置き場所の原則（§3）に合わせる。失効確認の port は、ヘキサゴナル構成どおり application が定義する。取得と検証の実装は `komainu-adapter-reqwest` と `komainu-status-list` にある。
- 却下した案: `komainu-status-list` を仕様のライブラリとして application から使い続ける。検証側を別 crate に分ける。
- 出どころ: #213、#170

### facade は再エクスポートと組み立てを持つ

- 決めたこと: `komainu` は、feature で引き込む公開 crate の再エクスポートと、部品をつなぐ組み立て（`KomainuBuilder`、AS の鍵を VC の署名に使う `StoreCredentialSigner` など）を持つ。ほかの crate の再エクスポートを別の crate の中に置かない（`komainu-vci` の中の `mdoc` と `status_list` をやめ、`komainu::mdoc` と `komainu::status_list` にした）。
- 理由: 型の場所が、facade では常に `komainu::<crate 名>` で予想でき、単体で使うときは依存に crate を入れるだけで済む。「再エクスポートだけ」のままだと、AS の鍵を VC の署名に使う配線の置き場所がない。
- 却下した案: `komainu-vci` が `komainu-mdoc` などを再エクスポートし続ける（facade 経由と単体で道が二つになる）。旧パスの別名を残す（公開前なので不要）。
- 出どころ: #213

### 任意の crate の feature 名は crate 名から取る

- 決めたこと: adapter でない crate を引き込む feature の名前は、その crate 名から `komainu-` を除いたものにする（`mdoc`、`status-list`）。`mso-mdoc` はどの crate にもない名前なので `mdoc` に改めた。
- 理由: feature 名から引き込まれる crate が分かり、「adapter の feature 名と crate 名は実装の技術名にする」の規則と合わせて、feature 名が crate 名から決まる。
- 例外: 再エクスポートする crate の feature を素通しする feature は、その feature と同じ名前にする（`http-signatures` は `komainu-resource-server` の `http-signatures` をそのまま有効にする。`status-list` と同じ形の名前だが、対応する crate はない）。
- 却下した案: 仕様の用語で名前を付ける（`mso-mdoc`。crate 名と対応しない）。
- 出どころ: #213

### 組み立ては KomainuBuilder に集める

- 決めたこと: 既定の部品（時計、乱数、Argon2id、内蔵の認証、既定の画面）を builder の一か所に置き、`komainu-server` も同じ経路を通る。
- 理由: サーバーが利用者と同じ経路を使うので、参考実装として検証され、既定値の食い違いが起きない。
- 却下した案: 再エクスポートだけで builder を持たない。
- 出どころ: PR #6

### 画面は HTML 文字列を返す trait で差し替える

- 決めたこと: `ScreenRenderer` が HTML 文字列だけを返し、CSRF、Cookie、リダイレクト、状態コード、ヘッダーは komainu が持つ。
- 理由: 差し替えで安全の仕組みを壊せないようにするためである。
- 却下した案: Hydra 型のログイン・同意の委譲（画面の差し替えの方法としては採らない。別の機能として提供すると決めたが、まだ実装していない。#155、[委譲 API](../changes/oidc-groundwork/delegation.md)）。実行時にテンプレートファイルを差し替える方式（askama はコンパイル時にテンプレートを取り込む）。`axum::Response` を返させる方式（Cookie や CSRF を壊せる）。
- 出どころ: PR #6

### ScreenRenderer は同期にする

- 決めたこと: `ScreenRenderer` のメソッドは同期である。
- 理由: 描画に必要なデータは起動時に読み込める。`dyn` 互換にするのも簡単である。
- 却下した案: `BoxFuture` を返す非同期の trait。
- 出どころ: PR #6

### 適合性テストは関数にする

- 決めたこと: `run_store_conformance` は関数で、ケースを順に走らせ、失敗を集めて名前つきで panic する。ケースごとに分けたい利用者には `store_cases()` を出す。
- 理由: 関数のほうが単純で、テストランナーに依存しない。
- 却下した案: テストを生成するマクロ。
- 出どころ: PR #6

### CSRF Cookie の寿命は builder が決める

- 決めたこと: builder が `HttpConfig` の CSRF Cookie の寿命を、認可リクエストの有効期間で上書きする。
- 理由: CSRF Cookie の寿命は認可リクエストの寿命と同じでなければならない。`HttpConfig::with_csrf_cookie_ttl` は `komainu-http` を直接使う利用者のために残り、builder 経由では値が使われない。
- 出どころ: PR #6

### adapter の feature 名と crate 名は実装の技術名にする

- 決めたこと: SSRF を防ぐ JWKS と Client ID Metadata Document の取得を行う crate は `komainu-adapter-reqwest`、facade の feature は `reqwest`、再エクスポートは `komainu::adapter_reqwest` である。型と振る舞いは変えない。
- 理由（今の名前にした理由）: `komainu-http`（HTTP の入口）と紛らわしくならず、`adapter-postgres`、`adapter-std` と同じく実装の技術名で揃う。feature は JWKS だけでなく Client ID Metadata Document の取得も有効にするので、用途の名前では内容と合わなくなる。
- 却下した案: feature 名を `fetch` にする（用途の名前で、命名の規則と合わない）。JWKS の取得だけを表す名前のまま残す（Client ID Metadata Document の取得も配線するため、名前と内容が合わない）。互換のための別名（公開前の crate なので不要）。
- 出どころ: #114、#35、PR #124

### 公開順は cargo metadata で検証する

- 決めたこと: `scripts/release.py` が、公開前に `ORDER` の欠落・未知・重複・順序違反を `cargo metadata` で検証する。
- 理由: 順序の間違いが公開の途中で初めて見つかると、一部の crate だけが公開された状態になる。
- 却下した案: 欠落だけを検査する（順序の誤りは公開の途中でわかる）。
- 出どころ: #87、#35、PR #124

### VC の Postgres の crate は 1 つにする

- 決めたこと: `komainu-vc-postgres` が、`vci` と `status-list` の 2 つの部品の store を feature で切って持つ。
- 理由: 増える crate と公開順が 1 つで済む。sqlx を使う利用者は両方を同じ DB に置くことが多い。
- 却下した案: [VC にもアダプター crate を作る](#vc-にもアダプター-crate-を作る)の、部品ごとに 2 つの crate にする案と `komainu-adapter-postgres` に合流させる案。
- 出どころ: #213、PR #215〜#218

### VC のアダプター crate の名前は `komainu-vc-<技術名>` にする

- 決めたこと: `komainu-vc-postgres`、`komainu-vc-http`。
- 理由: `vc-` で VC 側の crate と分かり、末尾が実装の技術名で、adapter の命名の規則（[adapter の feature 名と crate 名は実装の技術名にする](#adapter-の-feature-名と-crate-名は実装の技術名にする)）と合う。
- 却下した案: `komainu-vc-adapter-postgres`（長い）。`komainu-vci-*`（`komainu-status-list` の実装も含むので、内容とずれる）。
- 出どころ: #213、PR #215〜#218

### `BoxFuture` は crate ごとに持つ

- 決めたこと: `BoxFuture` を使う crate が、同じ定義の型エイリアスを自前で持つ。ほかの crate から借りない（`komainu-vci` は `komainu-resource-server` の `BoxFuture` を借りない）。
- 理由: エイリアスなので型は同一で、crate 同士で相互に使える。共通の crate を作らずに済む。
- 却下した案: 共通の小さな crate を作る。`komainu-jose` に置く（責務がにじむ）。
- 出どころ: #213、PR #216

### RFC 9440 と信頼するプロキシは `komainu-resource-server` に置く

- 決めたこと: 信頼する範囲の解析と判定（`TrustedNetworks`）と、`Client-Cert` と `Client-Cert-Chain` の読み取りと除去を、`komainu-resource-server` の公開モジュール `proxy`（feature `mtls`）に置く。`komainu-http` はそれを使い、`ipnet` と RFC 9440 の解析を自前で持たない。
- 理由: 信頼境界の処理が 1 か所になり、片方だけ直す事故が起きない。`komainu-http` → `komainu-resource-server` の依存はすでにあり、RS の crate は AS の crate に依存しないままである。
- 却下した案: 分けたままにする（解析が 2 つあり、判定がずれうる）。小さな crate を足す（公開する crate と公開順が増える）。
- `TrustedNetworksError` と `ClientCertificateError` は `#[non_exhaustive]` にしない。`TrustedNetworksError` は `komainu-http` と `mtls.rs` が、`ClientCertificateError` は `komainu-http` が、漏れなく自分のエラーに写すためである。
- 出どころ: #288、#35

### RS の feature は 1 つの仕組みに 1 つにし、既定を置かない

- 決めたこと: `komainu-resource-server` の feature は、6 つの名前を保ち、既定を置かない。1 つの feature は 1 つの仕組みを有効にし、API を広げる feature は元の名前を頭に付ける。`cfg` のない項目の rustdoc から `cfg` のある項目へリンクを張らない。規則は [feature](#feature) の表の下にある。CI が feature なし、6 つの単独、全部の 8 通りで `cargo doc` と clippy を走らせる。
- 理由: 名前から有効になるものが分かり、選んだ方法の依存だけが入る。`sfv` と `sha2` が 2 つの feature に出ても、ビルドは 1 回で済む。リンクの警告は `mtls` だけでなく `dpop` を含まない 6 通りすべてで出ていて、docs.rs は全 feature で作るので気づけなかった。
- 却下した案: `jwt` を既定にする（`introspection` だけの利用者に余分な依存が付く）。`introspection-jwt` の改名。`dpop` と `mtls` の統合。リンクの警告を放っておく。
- 出どころ: #288、#35

### facade に載せる RS の feature は `http-signatures` だけにする

- 決めたこと: facade の feature `http-signatures` が `komainu-resource-server` の `http-signatures` を有効にし、`komainu::resource_server::http_signatures` を使えるようにする。`jwt`、`introspection`、`introspection-jwt` は載せない。`komainu::resource_server` の再エクスポートの条件は `http`、`vci`、`http-signatures` のどれかである。
- 理由: HTTP メッセージ署名は同じプロセスの API でも使う。`jwt` と `introspection` は別プロセスの RS の検証器で、facade は検証器を載せない（[resource-server §5](../resource-server/README.md#5-設計判断の記録)）。
- 検査: 小さなテスト `http_signatures_minimal`（`required-features` がこの feature だけ）と、CI の `features` ジョブの `--no-default-features --features http-signatures` の実行で、この feature だけで `HttpSignatureLayer` が使えることを確かめる。`facade_paths` の `required-features` は増やさない。増やすと `test` ジョブで飛ばされるためである。
- 却下した案: 何も足さない（署名を使うのに `komainu-resource-server` を別に依存させることになる）。検証器も含めて全部足す。
- 出どころ: #288、#35

### `Client` の属性は 3 つの型にまとめる

- 決めたこと: `Client` を役割ごとのファイルに分け、平らに並んでいた 13 の属性を `AccessTokenSettings`、`IntrospectionSettings`、`AuthorizationSettings` にまとめる。`NewClient`、`ClientRecord`、`RegisterClient`、`ClientView` はこの 3 つを持ち、`ClientUpdate` は同じ名前のフィールドを `Option` にした更新用の型（`AccessTokenUpdate` など）を持つ。登録のメンバー、DB の列、エラーの文言のフィールド名は変えない。
- 平らなまま残す属性: `security_profile`（3 つの型にまたがる）、クライアント認証（`auth_method`、`keys`、`tls_client_auth_subject`）、`authorization_details_types`（認可とトークンの両方で使う）、`allowed_origins`、`frame_ancestors`、スコープとグラント。`Client` には、属性ごとの読み取りのメソッドと、3 つの型をまとめて写すための取得メソッドがある。
- `Client` の不変条件の検査は、呼ぶ順序を固定し、関心ごとに集め直さない。集め直すと、違反が複数あるときに返るエラーが変わるためである。検査の区切りの境ごとに、両方に違反する入力で先の区切りのエラーが返ることをテストで確かめる。
- 3 つの型の `Default` は、DB の列の既定と同じ値である。入口（CLI の `client create`、DCR、CIMD）の既定は `Default` と違うものがある（FAPI モードかどうかでも変わる）ので、この 3 か所は `..Default::default()` を使わず、全フィールドを書く。値は [clients の入口ごとの既定値と正規化](../clients/fapi2.md#入口ごとの既定値と正規化)と [core の JARM の `authorization_signed_response_alg` の既定](../core/jarm.md#authorization_signed_response_alg-の既定を入口ごとに分け常に保存する)にある。
- 理由: 属性が 1 つ増えるたびに、平らな 5 つの型と写し替えを直していた。入力、更新、永続化、表示の型を同じ形にすると、触る場所が分かる。
- 却下した案: ファイルだけを分ける。`ClientUpdate` だけ平らに残す（ほかの型と形が合わず、写し替えが残る）。
- 出どころ: #288、#35

### 同じ処理は 1 つにし、公開の trait は統合しない

- 決めたこと: 仕様ごとの実装で 2 か所以上に出た同じ処理を、次のとおり 1 つにする。
  - 全クライアントの走査: `AdminService` の非公開のメソッド 1 つが、`clients().list` を 1000 件ずつ `client_id` の順に読み、クロージャが `Some` を返したものを集める。署名が無効なときに DB を読まずに空を返すのは `introspection_clients_with_disabled_alg` だけである。
  - アクセストークンと認可応答の署名鍵の束: `PreparedSigners` 1 つにし、失敗の文言は使う側が作る。
  - Introspection の応答の `cnf`: アクセストークンと同じ `SenderBinding::confirmation` を使う。
  - `InMemoryDpopReplayCache` と `InMemorySignatureNonceCache` の記憶: `(String, String)` を期限まで覚える非公開の `replay` を共有し、公開の 2 つの型が包む。
  - CLI のテストの出力の読み取り: `crates/server/tests/common` の `field` 1 つにする。
- 公開の trait（`DpopReplayCache` と `SignatureNonceCache`）は統合しない。
- 理由: キャッシュの trait は、記録する値（`jkt` と `jti`、`client_id` と `nonce`）と失敗の意味が違う。
- 却下した案: 2 つのキャッシュの trait を 1 つにまとめる。
- 出どころ: #288、#35、PR #291

### DB のテストは 1 つの Postgres を共有する

- 決めたこと: 非公開の crate `komainu-test-support` が、1 つの PostgreSQL のコンテナを全テストで使い回し、テストごとに空の DB を作って、終わりに消す。コンテナはテストが終わっても止めない。
- コンテナを止めないのは、nextest がテストごとに別のプロセスで走らせ、全体の終わりに止める場所がないためである。止まっていれば起動し直す。片付けは `docker rm -f -v` で人が行う（[CONTRIBUTING.md](../../../CONTRIBUTING.md)）。
- コンテナの名前とラベルに版（`v1`）を入れ、イメージや引数を変えたら上げる。使い回すときに `testcontainers` が名前とラベルだけでコンテナを探し、イメージと引数を比べないためである。
- 起動は、一時ディレクトリのファイルロックで排他し、その中で接続できるまで待つ。使い回しの経路では `testcontainers` が準備完了を待たず、ポートも起動し直すと変わるためである。
- テストごとの DB は `Drop` で強制的に消す。消すのに失敗しても panic せず、標準エラーに書く。
- `komainu-adapter-postgres` の適合性テストは、ケースごとに `database()` を呼ぶ。`run_store_conformance` の `make_store` は、ケースごとに空で独立した store を返す契約である（§4.5）。この形なら `komainu-testkit` の API を変えずに済む。
- 理由: DB のテストごとにコンテナを起動すると、並列数だけ `initdb` が重なって、並列数を上げると落ちることがある。共有するのはコンテナだけで、DB はテストごとに分けるので、テストは互いに影響しない。#77 はポートの取り合いで、ソケットの引き継ぎで解けている別の問題である。
- 却下した案: nextest の test-groups で同時実行数を絞る（`cargo test` に効かず、遅いまま）。`komainu-testkit` に置く（公開する crate に `testcontainers` と `sqlx` の依存が付く）。
- 出どころ: #288、#35

## 6. 未対応と今後

| 内容 | Issue |
|---|---|
| ログインと同意を別々に任せられる HTTP API（Hydra 型）を提供する。専用リスナーとクライアント認証の両方で守る。ログインの完了はプロセス内の API でも出す。方針は決まっていて、まだ実装していない（[委譲 API](../changes/oidc-groundwork/delegation.md)、[ログインの完了](../changes/oidc-groundwork/authentication.md)）。リダイレクト型の外部 IdP は core §6 で扱う | #155 |
| 組み込み利用者向けに ops エンドポイント（`/healthz`、`/readyz`、`/metrics`）と定期削除ジョブを facade で出すか | #156 |
| 同梱画面の多言語化（翻訳の仕組みか、翻訳済みの画面の同梱か） | #157 |
| 画面に渡す情報の追加（クライアントのロゴ、利用規約・ポリシーの URL）。入力型は `#[non_exhaustive]` なので、追加は破壊的変更にならない | #130 |
| 既存の crate の rustdoc の整備、`missing_docs` の強制、既存のエラー列挙と `RequestContext` への `#[non_exhaustive]` | #92 |
| `komainu-server` のテストの補助関数（`wait_ready` など）に、同じ処理の重複が残っている。共通にするか | #323 |
