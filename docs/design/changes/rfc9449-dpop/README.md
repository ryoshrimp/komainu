# RFC 9449 DPoP 設計書

- 状態: レビュー済み
- 最終更新: 2026-12-02
- 関連: Issue #32（トラッキング #35）、[cnf クレームと JWK Thumbprint URI](../cnf-claim-jwk-thumbprint-uri/README.md)、[RAR](../rfc9396-rar/README.md)、[リソースサーバー](../../resource-server/README.md)、RFC 9449、RFC 7800、RFC 7638、RFC 9728

## 1. 概要

RFC 9449（OAuth 2.0 Demonstrating Proof of Possession, DPoP）に対応する。トークンエンドポイントで
`DPoP` ヘッダーの Proof を検証し、その公開鍵に結び付けた（sender-constrained）アクセストークンを
`token_type: DPoP` で発行する。認可要求の `dpop_jkt`、サーバーの DPoP-Nonce、クライアントの
`dpop_bound_access_tokens` にも対応する。リソースサーバー側では `BearerLayer` に DPoP モードを足し、
`Authorization: DPoP` と Proof を検証できるようにする。盗まれたアクセストークンや refresh token を、
鍵を持たない者が使えないようにするのが目的。

## 2. 要件

### 2.1 利用者と目的

- komainu を認可サーバーとして運用する人: 公開クライアント（SPA、ネイティブアプリ、MCP クライアント）の
  トークンを鍵に結び付け、漏えい時の被害を減らしたい。
- クライアント開発者: RFC 9449 どおりに DPoP Proof を送れば DPoP トークンが得られることを期待する。
- `komainu-resource-server` を使うリソースサーバーの開発者: DPoP トークンを数行の設定で受け付けたい。

### 2.2 スコープ

- やること
  - DPoP Proof の検証（`komainu-jose` の新しい `dpop` モジュール。AS と RS で共用）
  - トークンエンドポイント: Proof の検証、jti の再送防止、DPoP トークンの発行（`token_type: DPoP`、
    JWT の `cnf.jkt`、opaque は DB に jkt を保存）、public クライアントの refresh token の結び付け
  - DPoP-Nonce（設定で有効化。既定は無効。サーバーは状態を持たない）
  - 認可要求の `dpop_jkt` パラメーター（RFC 9449 §10）
  - クライアントメタデータ `dpop_bound_access_tokens`（RFC 9449 §5.2）。DCR、CIMD、CLI から設定できる
  - Introspection の `token_type: DPoP` と `cnf.jkt`
  - AS メタデータの `dpop_signing_alg_values_supported`
  - CORS で `DPoP` ヘッダーを許可し、`DPoP-Nonce` を公開する
  - リソースサーバー: `BearerLayer` の DPoP モード、jti 再送防止の trait とメモリ内実装、
    `WWW-Authenticate: DPoP`、保護リソースメタデータの DPoP 項目、Introspection 応答の `token_type: DPoP`
  - 文書: `docs/security/rfc9449.md`、`docs/security/rfc7800.md` の更新、CHANGELOG、ロードマップ
- やらないこと
  - PAR（RFC 9126）での `DPoP` ヘッダー（PAR が未実装のため）
  - 認可エンドポイントでの `DPoP` ヘッダー（RFC 9449 は認可要求に Proof を求めない）
  - リソースサーバー側の DPoP-Nonce（AS 側だけ対応する）
  - ES256 と RS256 以外の alg（`komainu-jose` が対応していない）
  - mTLS（RFC 8705。#40）
  - Proof の失敗を監査ログに残すこと（メトリクスのエラーコードで数える）

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 正しい Proof 付きのトークン要求に DPoP トークンを返す | 応答の `token_type` が `DPoP`。JWT 形式なら `cnf.jkt` が Proof の公開鍵の RFC 7638 thumbprint と一致する。opaque なら Introspection が同じ `cnf.jkt` を返す |
| F-2 | Proof なしのトークン要求は従来どおり Bearer を返す | `dpop_bound_access_tokens` が false のクライアントで、応答と保存内容が変わらない |
| F-3 | 不正な Proof を拒否する | §5.1 の検証のどれかに失敗すると 400 `invalid_dpop_proof`。トークンは発行されない |
| F-4 | 同じ Proof の再送を拒否する | 同じ `jkt` と `jti` の Proof を 2 回目に送ると 400 `invalid_dpop_proof` |
| F-5 | DPoP-Nonce を要求できる | Nonce を有効にすると、`nonce` なし・期限切れ・改ざんの Proof に 400 `use_dpop_nonce` と `DPoP-Nonce` ヘッダーを返す。返した Nonce を入れた Proof は通る |
| F-6 | public クライアントの refresh token を鍵に結び付ける | Proof 付きで発行した public クライアントの refresh token は、同じ鍵の Proof がないと `invalid_grant`。confidential クライアントの refresh token は結び付けない |
| F-7 | 認可要求の `dpop_jkt` で認可コードを鍵に結び付ける | `dpop_jkt` 付きで得た認可コードは、同じ鍵の Proof がないと `invalid_grant`。形式が不正な `dpop_jkt` は `invalid_request` |
| F-8 | `dpop_bound_access_tokens` が true のクライアントは Proof を必須にする | Proof なしのトークン要求が 400 `invalid_dpop_proof` |
| F-9 | `dpop_bound_access_tokens` を設定できる | DCR の登録・更新、CIMD、CLI（`client create`、`client update`）で設定でき、DCR の応答と CLI の表示に出る |
| F-10 | Introspection が DPoP トークンを表す | DPoP トークンに `token_type: DPoP` と `cnf: {"jkt": ...}` を返す。Bearer トークンは従来どおり |
| F-11 | メタデータで DPoP を公開する | AS メタデータに `dpop_signing_alg_values_supported: ["ES256", "RS256"]` |
| F-12 | ブラウザーから DPoP を使える | CORS のプリフライトが `DPoP` ヘッダーを許可し、トークン応答で `DPoP-Nonce` を読める |
| F-13 | RS が DPoP トークンを受け付ける | `DpopMode::Allowed` または `Required` の `BearerLayer` が、`Authorization: DPoP` と正しい Proof の要求を通し、ハンドラーに `Authenticated` を渡す |
| F-14 | RS が不正な DPoP 利用を拒否する | Proof なし、Proof 不正、`ath` 不一致、jkt 不一致、再送、cnf のないトークンを DPoP で出す、のいずれも 401 と `WWW-Authenticate: DPoP error=...` |
| F-15 | RS がダウングレードを拒否する | cnf 付きトークンを `Bearer` で出すと従来どおり 401 `invalid_token`。`Required` では Bearer トークンも 401 |
| F-16 | RS のメタデータに DPoP を出す | DPoP モードのとき、保護リソースメタデータに `dpop_signing_alg_values_supported`、`Required` なら `dpop_bound_access_tokens_required: true` |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | セキュリティ | Proof の `jwk` に秘密鍵のパラメーターがあれば拒否する。`alg` は `none` と HS 系を拒否する | `komainu-jose` の単体テスト |
| N-2 | セキュリティ | jti を記録した後の失敗（クライアント認証、グラントの処理など）でも記録は残る（その Proof は再利用できない）。Nonce の失敗など記録より前の失敗では記録しない | アプリケーション層のテスト（認証失敗後の再送が `invalid_dpop_proof`、`use_dpop_nonce` の後は同じ jti を使える） |
| N-3 | セキュリティ | Nonce は秘密鍵なしに作れない。比較は定数時間 | 単体テスト（改ざん・別の秘密鍵の Nonce を拒否） |
| N-4 | 互換性 | DPoP を使わないクライアントの挙動、既存の DB 行、既存の設定ファイルを変えない | 既存のテストがそのまま通る（シグネチャ変更に伴う呼び出しの修正を除く）。マイグレーションは NULL 可・既定値付きの列追加と、`used_assertions` の CHECK の拡張だけ |
| N-7 | 可用性 | RS の再送キャッシュは有効なトークンを持たない者には埋められない。満杯なら 503 で断り、再送防止を弱めない | RS の単体テスト（無効なトークンの要求は記録しない、満杯で 503） |
| N-5 | 性能 | Proof の長さは 8192 バイトまで（jws の既定と同じ） | 単体テスト |
| N-6 | 運用 | Proof の失敗はメトリクスの `code` ラベル（`invalid_dpop_proof`、`use_dpop_nonce`）で数えられる | HTTP 層のテスト |

### 2.5 前提と制約

- Rust（ワークスペースの MSRV）、axum、tower、sqlx（PostgreSQL）。既存の層構成（domain → application → http / adapter）を守る。
- `komainu-jose` は ES256 と RS256 だけに対応する。`VerifyingKey::from_jwk` は秘密鍵のパラメーターを拒否する。
- `cnf`、`JwkThumbprint`、`Confirmation` は実装済み（[cnf 設計書](../cnf-claim-jwk-thumbprint-uri/README.md)）。
- 再送防止は既存の `used_assertions` テーブルと `UsedAssertionRepository` を使う。
- 次のマイグレーション番号は 0017。
- 文書（`docs/`、CHANGELOG）は英語、設計書は日本語。

## 3. 全体構成

```mermaid
graph LR
  C[クライアント] -- "POST /token + DPoP" --> H[komainu-http token.rs]
  H -- "proof: Option<String>" --> A[application TokenService]
  A -- verify_proof --> J[komainu-jose dpop]
  A -- record jti --> U[(used_assertions)]
  A -- DpopNonces --> N[nonce HMAC]
  A -- "dpop_jkt" --> T[(access_tokens / refresh_tokens)]
  C -- "Authorization: DPoP + DPoP" --> R[resource-server BearerLayer]
  R -- verify_proof --> J
  R -- DpopReplayCache --> M[(メモリ)]
```

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| jose dpop | Proof の構文・署名・クレームを検証し、thumbprint を返す | `crates/jose/src/dpop.rs` | §5.1 |
| domain | `Jkt` 型、各エンティティの `dpop_jkt`、クライアントの `dpop_bound_access_tokens` | `crates/domain/src/` | §5.2 |
| postgres | 列の追加、`used_assertions.kind` の拡張 | `crates/adapter-postgres/` | §5.2 |
| application DPoP | 設定、Nonce、Proof の受け付けと jti 記録 | `crates/application/src/dpop.rs`（新規）、`config.rs` | §5.3 |
| application token | 結び付けの規則、発行、Introspection | `crates/application/src/token/` | §5.4 |
| application authorization | `dpop_jkt` の受け付けと保存 | `crates/application/src/authorization/` | §5.5 |
| registration / CIMD / CLI | `dpop_bound_access_tokens` の設定 | `crates/application/src/registration/`、`client_metadata/`、`crates/server/src/cli/` | §5.6 |
| http | `DPoP` ヘッダーの取り出し、エラー応答、`DPoP-Nonce`、CORS、メタデータ | `crates/http/src/` | §5.7 |
| server | `[dpop]` 設定の読み込みと配線 | `crates/server/src/` | §5.7 |
| resource-server | `BearerLayer` の DPoP モード、再送防止、チャレンジ、メタデータ、Introspection | `crates/resource-server/src/` | §5.8 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| Proof の検証 | `komainu-jose` に `dpop` モジュール | AS と RS で同じ検証を使える。jws の分割・署名検証を内部で再利用できる | application と resource-server に別々に書く（重複する） |
| Nonce | HMAC-SHA256（`hmac` クレートを追加）で時刻に署名した値 | 状態を持たず、複数インスタンスで共有できる。`hmac` は既存の `sha2` と同じ RustCrypto | DB に Nonce を保存（書き込みが増える）、AES-GCM で暗号化（秘匿が不要） |
| jti の保存（AS） | `used_assertions` に kind `dpop_proof` | 既存の期限切れ削除と原子的な記録をそのまま使える | 専用テーブル（ほぼ同じ形の重複） |
| jti の保存（RS） | `DpopReplayCache` trait とメモリ内実装 | RS は DB を持たない。複数台構成では利用者が共有ストアを実装できる | Redis などを同梱（依存が増える） |
| `jkt` の保存 | 各テーブルに `dpop_jkt text NULL` | 結び付きはトークンごと。NULL が Bearer を表す | `grants` に保存（refresh で鍵を変えられない・confidential の扱いと合わない） |

### 3.2 主要な流れ

**トークン要求（AS）**

1. http が `DPoP` ヘッダーを取り出し（0 個なら `None`、2 個以上・ASCII でない値は `invalid_dpop_proof`）、
   `TokenRequest::with_dpop_proof` で要求に入れる。
2. `TokenService::exchange` が、重複パラメーターの確認の後、Proof があれば `verify_proof` で検証する
   （`htm` = `POST`、`htu` = メタデータの `token_endpoint`、`ath` は要求しない）。
3. Nonce が有効なら、Proof の `nonce` を検証する。失敗なら `use_dpop_nonce`（新しい Nonce 付き）。
4. Proof の jti を `used_assertions` に記録する。独自の UoW で記録して確定し、閉じてから次へ進む
   （接続を同時に 2 本持たない）。再送なら `invalid_dpop_proof`。認証前に記録する理由は §5.4。
5. クライアント認証、`supports_grant` の確認（従来どおり）。
6. クライアントが `dpop_bound_access_tokens` で Proof がなければ `invalid_dpop_proof`。
7. グラントの処理。認可コード・refresh token に jkt があれば、`redeem` / `rotate` の前に Proof の jkt と一致するか確かめる。
8. 発行。Proof があればアクセストークンに jkt を結び付け `token_type: DPoP`。public クライアントの
   新しい refresh token にも結び付ける。
9. http が応答する。Nonce が有効なら、成功・失敗のどちらにも新しい `DPoP-Nonce` を付ける。

**リソースへのアクセス（RS）**

1. `Authorization` のスキームが `DPoP` なら、`DPoP` ヘッダー（ちょうど 1 個）を取り出す。
2. `verify_proof`（`htm` = 要求のメソッド、`htu` = 設定のオリジン + 要求のパス、`ath` = トークンのハッシュ）。
3. `TokenVerifier` でトークンを検証し、`confirmation` が `Jkt` で Proof の jkt と一致するか確かめる。
4. audience を確かめる。
5. `DpopReplayCache` で jti を確かめて記録する（有効なトークンの要求だけを記録する）。
6. `Authenticated`（スキームは DPoP）を拡張に入れる。

## 4. コンポーネント間の契約

### 4.1 `komainu-jose::dpop`（AS と RS が使う）

```rust
pub const DPOP_TYP: &str = "dpop+jwt";
/// 対応する alg。メタデータの `dpop_signing_alg_values_supported` にこの順で出す。
pub const DPOP_ALGORITHMS: [Algorithm; 2] = [Algorithm::Es256, Algorithm::Rs256];

#[derive(Debug, Clone)]
pub struct DpopValidation<'a> {
    pub method: &'a str,                 // 期待する htm（大文字小文字を区別して比較）
    pub uri: &'a str,                    // 期待する htu（normalize_htu 済みの値）
    pub now: OffsetDateTime,
    pub iat_leeway: std::time::Duration, // |iat - now| <= iat_leeway（jws/jwt の leeway と同じ型）
    pub access_token: Option<&'a str>,   // Some なら ath を必須にし、一致を確かめる
}

#[derive(Debug, Clone)]
pub struct DpopProof { /* private */ }
impl DpopProof {
    pub fn jkt(&self) -> &JwkThumbprint;
    pub fn key(&self) -> &VerifyingKey;
    pub fn jti(&self) -> &str;
    pub fn issued_at(&self) -> OffsetDateTime;
    pub fn nonce(&self) -> Option<&str>;
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DpopError {
    Malformed,            // JWS Compact でない、長すぎる、JSON でない、crit がある
    InvalidType,          // typ が dpop+jwt でない
    UnsupportedAlgorithm, // alg が DPOP_ALGORITHMS にない
    InvalidKey,           // jwk がない、秘密鍵のパラメーターがある、alg と鍵の種類が合わない
    InvalidSignature,
    MissingClaim(&'static str), // jti, htm, htu, iat（ath を求めたときは ath）
    MethodMismatch,
    UriMismatch,
    IatOutOfRange,
    AccessTokenHashMismatch,
}

pub fn verify_proof(proof: &str, validation: &DpopValidation<'_>) -> Result<DpopProof, DpopError>;
/// `ath`: base64url(SHA-256(ASCII のアクセストークン))
pub fn access_token_hash(access_token: &str) -> String;
/// htu の比較用の正規化。scheme と host を小文字にし、既定ポートを除き、クエリとフラグメントを除く。
/// URL として読めなければ None。
pub fn normalize_htu(uri: &str) -> Option<String>;
```

`JwkThumbprint` の文字列表現（既存の `as_inner()`）が jkt の値（43 文字の base64url）になる。`as_str()` は足さない。

### 4.2 `komainu-domain`

```rust
// crates/domain/src/shared/jkt.rs
/// JWK SHA-256 Thumbprint（RFC 7638）。43 文字の base64url（パディングなし）。
pub struct Jkt(String);
impl Jkt {
    /// 43 文字の base64url で、32 バイトに戻り、末尾の未使用ビットが 0（正規形）のときだけ受け付ける。
    /// komainu-jose の `JwkThumbprint` と resource-server の `is_thumbprint` と同じ基準。
    pub fn parse(value: &str) -> Result<Self, InvalidJkt>;
    pub fn as_str(&self) -> &str;
}
```

application では `Jkt::parse(proof.jkt().as_inner())` で `JwkThumbprint` から変換する（失敗しない）。
domain は komainu-jose に依存しない。

追加するフィールド（Record と getter も同名で足す）:

| 型 | フィールド | 意味 |
|---|---|---|
| `NewAuthorizationRequest` / `AuthorizationRequest(Record)` | `dpop_jkt: Option<Jkt>` | 認可要求の `dpop_jkt` |
| `AuthorizationCode(Record)` | `dpop_jkt: Option<Jkt>` | 要求から引き継ぐ |
| `AccessToken(Record)` | `dpop_jkt: Option<Jkt>` | Some なら DPoP トークン |
| `RefreshToken(Record)` | `dpop_jkt: Option<Jkt>` | Some なら同じ鍵の Proof が必要。ローテーション時の引き継ぎは application が `issue` に渡して行う（`rotate` は変えない） |
| `Client` | `dpop_bound_access_tokens: bool` | 既定 false |
| `AssertionKind`（application の port） | `DpopProof`（`as_str` は `"dpop_proof"`） | jti 記録の種類 |

`AccessToken::issue` と `RefreshToken::issue` は引数に `dpop_jkt: Option<Jkt>` を足す。

### 4.3 アプリケーション層

```rust
// crates/application/src/config.rs
use std::time::Duration; // ApplicationConfig の他の期間（time::Duration）と違い、jose の leeway に渡す型にそろえる

#[derive(Debug, Clone)]
pub struct DpopPolicy { /* private: iat_leeway, nonce: Option<DpopNonceConfig> */ }
impl DpopPolicy {
    pub fn new() -> Self;                                     // iat_leeway 60 秒、Nonce なし（Default も同じ）
    /// 1〜600 秒。範囲外は Err。
    pub fn with_iat_leeway(self, leeway: Duration) -> Result<Self, DpopPolicyError>;
    /// lifetime は 10〜3600 秒。範囲外は Err。
    pub fn with_nonce(self, secret: DpopNonceSecret, lifetime: Duration) -> Result<Self, DpopPolicyError>;
    pub fn iat_leeway(&self) -> Duration;
    pub fn nonce(&self) -> Option<&DpopNonceConfig>;
}
#[derive(Debug, Clone)]
pub struct DpopNonceConfig { /* private */ }
impl DpopNonceConfig { pub fn lifetime(&self) -> Duration; }   // 秘密値は外に出さない
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum DpopPolicyError { IatLeewayOutOfRange, NonceLifetimeOutOfRange }

/// 32 バイト以上の秘密値。中身は既存の `ddd_toolkit::secret::Secret<Vec<u8>>`。Debug で値を出さない。
#[derive(Clone)]
pub struct DpopNonceSecret(/* Secret<Vec<u8>> */);
impl DpopNonceSecret { pub fn new(bytes: Vec<u8>) -> Result<Self, InvalidNonceSecret>; }
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("DPoP nonce secret must be at least 32 bytes")]
pub struct InvalidNonceSecret;
// ApplicationConfig に `dpop: DpopPolicy`（既定 DpopPolicy::new()）と `with_dpop` を足す。
// 範囲は上のコンストラクターで確かめるので、ApplicationConfig::validate には足さない。

// crates/application/src/token/request.rs
impl TokenRequest {
    /// DPoP ヘッダーの値。http が 1 個だけのときに入れる。`from_pairs`（フォーム）からは入らない。
    pub fn with_dpop_proof(self, proof: String) -> Self;
}
// `TokenService::exchange` のシグネチャは変えない。

// crates/application/src/token/mod.rs
impl TokenService {
    /// Nonce が有効なら新しい Nonce を返す。http が応答ヘッダーに使う。
    pub fn dpop_nonce(&self) -> Option<String>;
}

// TokenError に追加（TokenError は non_exhaustive でないため破壊的変更。CHANGELOG に書く）
InvalidDpopProof,                 // 400 invalid_dpop_proof
UseDpopNonce,                     // 400 use_dpop_nonce（http が DPoP-Nonce を付ける）

// TokenResponse.token_type: &'static str は "Bearer" か "DPoP"（rustdoc の "Always Bearer" を直す）
// AccessTokenInfo / IntrospectedToken に dpop_jkt: Option<Jkt> を足す
```

### 4.4 HTTP の契約

- トークン要求: `DPoP` ヘッダー（任意）。
- エラー: `{"error":"invalid_dpop_proof","error_description":...}` または `use_dpop_nonce`、どちらも 400、
  `Cache-Control: no-store`。`use_dpop_nonce` には `DPoP-Nonce` ヘッダー。
- 成功: `{"token_type":"DPoP", ...}`。Nonce が有効なら `DPoP-Nonce` ヘッダー。
- AS メタデータ: `"dpop_signing_alg_values_supported": ["ES256","RS256"]`（常に出す）。
- 認可要求: `dpop_jkt`（任意）。
- DCR 要求・応答、CIMD: `"dpop_bound_access_tokens": bool`（省略時 false。応答には常に出す）。
- Introspection 応答（active）: DPoP トークンなら `"token_type":"DPoP"` と `"cnf":{"jkt":"..."}` を足す。
  Bearer トークンの応答は変えない（今と同じく `"token_type":"Bearer"`）。署名付き Introspection 応答
  （`introspection_signed_response_alg`）の `token_introspection` にも同じ項目を入れる。
- JWT アクセストークン: DPoP なら `"cnf":{"jkt":"..."}` クレーム。
- CORS: プリフライトの `Access-Control-Allow-Headers: Content-Type, DPoP`（プリフライトは `/token` と
  `/revoke` で共用なので `/revoke` にも許可が付くが、害はないのでそのままにする）。`/token` の実際の応答には
  成功・エラーのどちらにも `Access-Control-Expose-Headers: DPoP-Nonce` を付ける。

### 4.5 DB（マイグレーション 0017）

```sql
-- crates/adapter-postgres/migrations/0017_dpop.sql
ALTER TABLE authorization_requests ADD COLUMN dpop_jkt text;
ALTER TABLE authorization_codes ADD COLUMN dpop_jkt text;
ALTER TABLE access_tokens ADD COLUMN dpop_jkt text;
ALTER TABLE refresh_tokens ADD COLUMN dpop_jkt text;
ALTER TABLE clients ADD COLUMN dpop_bound_access_tokens boolean NOT NULL DEFAULT false;
ALTER TABLE used_assertions DROP CONSTRAINT used_assertions_kind_check;
ALTER TABLE used_assertions ADD CONSTRAINT used_assertions_kind_check
    CHECK (kind IN ('client_authentication', 'authorization_grant', 'dpop_proof'));
```

`used_assertions_kind_check` は 0004 の列 CHECK に Postgres が付けた名前。

`dpop_jkt` には `CHECK (dpop_jkt IS NULL OR octet_length(dpop_jkt) = 43)` を付ける。

### 4.6 `komainu-resource-server`（feature `dpop`）

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum DpopMode { #[default] Disabled, Allowed, Required }

pub struct DpopConfig { /* private */ }
impl DpopConfig {
    /// origin: 外から見えるオリジン（例 https://api.example）。htu は origin + 要求のパス。
    /// https か loopback の http。パスは空か "/" だけ。クエリ、フラグメント、ユーザー情報があれば Err。
    pub fn new(mode: DpopMode, origin: Url, replay: Arc<dyn DpopReplayCache>) -> Result<Self, DpopConfigError>;
    /// 既定 60 秒。1〜600 秒以外は Err。
    pub fn with_iat_leeway(self, leeway: std::time::Duration) -> Result<Self, DpopConfigError>;
}
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum DpopConfigError { InvalidOrigin(&'static str), IatLeewayOutOfRange }

impl BearerConfig {
    /// チャレンジとメタデータにもモードを反映する。with_challenge / with_metadata との呼び出し順によらず
    /// 同じ結果になる（既存の sync_challenge と同じ方式）。
    pub fn with_dpop(self, dpop: DpopConfig) -> Self;
}

/// 要求がどのスキームで認証されたか。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthScheme { Bearer, Dpop }
impl Authenticated {
    pub fn scheme(&self) -> AuthScheme;   // require_scopes の 403 はこのスキームのチャレンジに error を付ける
}

impl Challenge {
    // 既存の header_value / response は変えない（Bearer のチャレンジ 1 つ。DPoP モードが Disabled のときの形）。
    /// モードに応じた WWW-Authenticate の値をすべて返す。error 属性は `scheme` の側にだけ付ける。
    pub fn header_values(&self, error: &BearerError, scheme: AuthScheme) -> Vec<HeaderValue>;
    /// header_values のすべてを WWW-Authenticate に付けた応答。
    pub fn response_for(&self, error: &BearerError, scheme: AuthScheme) -> Response;
}
// Challenge は DPoP モードを pub(crate) のフィールドで持つ（with_dpop が設定する）。

pub trait DpopReplayCache: Send + Sync + 'static {
    /// 初めての (jkt, jti) なら記録して Ok(true)、記録済みなら Ok(false)。
    fn check_and_record<'a>(&'a self, jkt: &'a str, jti: &'a str, expires_at: OffsetDateTime)
        -> BoxFuture<'a, Result<bool, Box<dyn std::error::Error + Send + Sync>>>;
}
pub struct InMemoryDpopReplayCache { /* Mutex<HashMap<(String,String), OffsetDateTime>> */ }
impl InMemoryDpopReplayCache {
    pub fn new() -> Self;                         // 上限 100_000 件
    pub fn with_capacity_limit(limit: usize) -> Self;
}

// BearerError に追加: InvalidDpopProof（401, error="invalid_dpop_proof"）
// 再送キャッシュが Err を返したら 503（本文なし）。
```

`dpop` feature は `dep:komainu-jose` を有効にする。`introspection` と `jwt` とは独立。

feature による公開範囲: `AuthScheme`、`Authenticated::scheme()`、`Challenge::header_values` / `response_for`、
`BearerError::InvalidDpopProof` は feature によらず常に公開する（feature なしでは `scheme()` は常に `Bearer`、
チャレンジは Bearer だけ）。`DpopMode`、`DpopConfig`、`DpopConfigError`、`DpopReplayCache`、
`InMemoryDpopReplayCache`、`BearerConfig::with_dpop` は `#[cfg(feature = "dpop")]`。

## 5. コンポーネント詳細

### 5.1 jose dpop

**振る舞い**（`verify_proof`。この順で確かめ、最初の失敗を返す）

1. 長さが 8192 バイトを超えたら `Malformed`。JWS Compact に分け、ヘッダーを JSON として読む。`crit` があれば `Malformed`。
2. `typ` が `dpop+jwt`（ASCII の大文字小文字を区別しない。`application/` 接頭辞は認めない）でなければ `InvalidType`。
3. `alg` が `DPOP_ALGORITHMS` になければ `UnsupportedAlgorithm`。
4. `jwk` がオブジェクトでなければ `InvalidKey`。`jwk.rs` の `from_jwk_map` を `pub(crate)` にして Map から読み、失敗なら `InvalidKey`。`from_jwk_map` が行う検査（秘密鍵のパラメーター、JWK 内の `alg` / `use` / `kid` の形。例: `use: "enc"`）による拒否もそのまま `InvalidKey` とする。鍵の種類が `alg` と合わなければ `InvalidKey`。
5. 署名を検証する。失敗は `InvalidSignature`。
6. ペイロードを読む。`jti`（空でない文字列）、`htm`（文字列）、`htu`（文字列）、`iat`がなければ `MissingClaim(名前)`。あっても型が違う（`iat` が整数でない、負、範囲外を含む）なら `Malformed`。
7. `htm != validation.method` なら `MethodMismatch`。
8. `normalize_htu(htu) != Some(validation.uri)` なら `UriMismatch`。
9. `|iat - now| > iat_leeway` なら `IatOutOfRange`。
10. `access_token` が Some なら、`ath` がなければ `MissingClaim("ath")`、`access_token_hash` と一致しなければ（定数時間比較）`AccessTokenHashMismatch`。
11. `nonce` は文字列なら取り出すだけ（検証は呼び出し側）。文字列以外なら `Malformed`。

jws の `Header` は公開型のまま `jwk` を足さない。`dpop.rs` は crate 内部の `split` と、ヘッダーを `serde_json::Map` として読む関数で処理する。

**受け入れ条件**: 上の各分岐のテスト。ES256 と RS256 の両方で正しい Proof が通る。`jwk` に `d` があると `InvalidKey`。`alg: none`、`HS256` は `UnsupportedAlgorithm`。`htu` のクエリ違いは通り、パス違いは `UriMismatch`。`normalize_htu("HTTPS://Example.com:443/token?x#y") == Some("https://example.com/token")`。

### 5.2 domain と postgres

- `Jkt::parse` は §4.2 の基準で確かめる。
- `RefreshToken::issue` は渡された `dpop_jkt` を保持する。`rotate` は変えない（引き継ぎは §5.4）。
- `AuthorizationCode::issue` は要求の `dpop_jkt` を引き継ぐ。
- postgres アダプターは各列を読み書きし、`AssertionKind::DpopProof` を `'dpop_proof'` として書く。
- 既存の行は `dpop_jkt` が NULL、`dpop_bound_access_tokens` が false になる。

### 5.3 application DPoP（`crates/application/src/dpop.rs`）

**Nonce**

- 値: `base64url(ts || tag)`。`ts` は発行時刻の Unix 秒（u64 big-endian 8 バイト）、`tag` は
  `HMAC-SHA256(secret, "komainu-dpop-nonce\0" || ts)` の先頭 16 バイト。
- 検証: 復号でき、tag が定数時間比較で一致し、`now - lifetime <= ts <= now + 5 秒` なら有効。
- 発行: `issue(now) -> String`、検証: `verify(value, now) -> bool`。
- lifetime の既定は 300 秒。秘密値を変えると発行済みの Nonce は無効になる（クライアントは `use_dpop_nonce` を受けて再送する）。

**Proof の受け付け**（`TokenService` の内部）

```rust
pub(crate) struct AcceptedProof { pub jkt: Jkt, pub jti: String, pub expires_at: OffsetDateTime }
```

- `verify_proof` の失敗はすべて `TokenError::InvalidDpopProof`（`tracing::debug!` に `DpopError` を出す）。
- jti が 255 バイトを超えたら `InvalidDpopProof`。
- jti の記録: `UsedAssertion { kind: DpopProof, issuer: jkt, jti, expires_at: iat + iat_leeway }`。
  記録は独自の UoW で行い、確定して閉じてから、クライアント認証の UoW を開く（1 要求が接続を同時に 2 本
  持たないようにする）。`Replayed` なら `InvalidDpopProof`。
- 認証前に記録するので、認証されていない者も（自分の鍵の正しい Proof を作れば）行を書き込める。これは許容する。
  理由: public クライアントはそもそも認証がなく、認証後に回しても防げない。行は `iat + iat_leeway` で期限切れになり
  既存の purge で消える。要求数の制限は前段（リバースプロキシなど）で行う。

### 5.4 application token

**`exchange` の順序**

1. 重複パラメーター → `InvalidRequest`
2. グラントの選択（従来どおり）
3. Proof があれば `verify_proof`（`htu` = `config.issuer` から作る token endpoint の URL を `normalize_htu` した値）
4. Nonce が有効なら、Proof の `nonce` を検証。ないか無効なら `UseDpopNonce`
5. Proof の jti を記録（§5.3）
6. 署名鍵の準備、クライアント認証、`supports_grant`（従来どおり）
7. `client.dpop_bound_access_tokens()` が true で Proof がなければ `InvalidDpopProof`
8. グラントの処理（`GrantHandler::handle` に `dpop: Option<&Jkt>` を渡す）

Nonce の検証を jti の記録より前に置くのは、Nonce を取りに来るだけの最初の要求で jti を消費しないため。
Proof がない要求には Nonce を求めない（Proof が要るかどうかは 7 で決まる）。

**結び付けの規則**

| グラント | 条件 | 結果 |
|---|---|---|
| authorization_code | コードに `dpop_jkt` があり、Proof がないか jkt が違う | `InvalidGrant`。`redeem` の前に確かめ、コードは消費せず、再送検出（グラントの失効）も起こさない |
| refresh_token | refresh token に `dpop_jkt` があり、Proof がないか jkt が違う | `InvalidGrant`。`rotate` の前に確かめ、refresh token は消費せず、再送検出（グラントの失効）も起こさない |
| すべて | Proof あり | アクセストークンに jkt を結び付け、`token_type: DPoP` |
| authorization_code ほか新規発行 | Proof あり、public クライアント（`token_endpoint_auth_method` が `none`）、refresh token を発行 | refresh token に Proof の jkt を結び付ける |
| refresh_token | 古い refresh token に `dpop_jkt` がある | 新しい refresh token に同じ jkt を引き継ぐ |
| refresh_token | 古い refresh token が未結び付けで、public クライアントが Proof 付きで来た | 新しい refresh token に Proof の jkt を結び付ける（RFC 9449 §5: public クライアントの refresh token は結び付ける） |
| refresh_token | confidential クライアント | 新しい refresh token は結び付けない（NULL） |
| すべて | Proof なし | 従来どおり Bearer |

- `issue_tokens` に `access_jkt: Option<&Jkt>` と `refresh_jkt: Option<&Jkt>` を足す。`refresh_jkt` は呼び出し側
  （各グラント）が上の表で決めて渡し、`RefreshToken::issue(..., dpop_jkt)` にそのまま入れる。
- JWT アクセストークンの `AccessTokenClaims` に `cnf: Option<{"jkt": ...}>` を足す。
- 監査 `token.issued` の詳細に `dpop_jkt`（DPoP のときだけ）を足す。詳細は `token/mod.rs` の `issued_event`
  （`issued()` から呼ぶ）で組み立てている。
- Introspection: `AccessTokenInfo.dpop_jkt`、`IntrospectedToken.dpop_jkt` を足す。`dpop_jkt` があるときだけ
  `token_type: "DPoP"` と `cnf: {"jkt": ...}` を出す（Bearer は今と同じく `"Bearer"`。§4.4）。JWT トークンの
  Introspection も DB の値（`access_tokens.dpop_jkt`）を使う。署名付き応答にも同じ項目を入れる。
- `crates/http/src/bearer.rs` の `TokenServiceVerifier` は `dpop_jkt` を `Confirmation::Jkt` に入れる。

**エラー**

| 状況 | TokenError | HTTP |
|---|---|---|
| Proof の検証失敗、jti の再送、jti が長すぎる、必須なのに Proof がない | `InvalidDpopProof` | 400 `invalid_dpop_proof` |
| Nonce なし・無効 | `UseDpopNonce` | 400 `use_dpop_nonce` + `DPoP-Nonce` |
| コード・refresh token の jkt 不一致 | `InvalidGrant` | 400 `invalid_grant` |

### 5.5 application authorization

- `params.rs` に `dpop_jkt: Option<String>` を足し、重複を拒否する。
- `Jkt::parse` に失敗したら `invalid_request`（リダイレクトで返す。説明は "dpop_jkt is malformed"）。
- 要求 → 認可コードへ引き継ぐ。同意画面には出さない。

### 5.6 クライアントメタデータ

- DCR（`registration/metadata.rs`、`validate.rs`）: `dpop_bound_access_tokens` を読み、bool 以外は
  `invalid_client_metadata`。応答に常に出す。RFC 7592 の更新でも同じ。
- CIMD（`client_metadata/document.rs`）: 同じ項目を読む。
- CLI（`crates/server/src/cli/client.rs`）: `client create` と `client update` に
  `--dpop-bound-access-tokens <true|false>`。`client show` の出力（`output.rs`）に出す。
- 管理 API（`admin/`）で登録・更新する経路があれば同じ項目を通す。

### 5.7 http と server

- `token.rs`: `DPoP` ヘッダーを `headers.get_all("dpop")` で読む。2 個以上、または `to_str` に失敗したら、
  アプリケーションを呼ばずに `invalid_dpop_proof` を返す。
- `oauth_error.rs`: 2 つのエラーの説明文と、`UseDpopNonce` のときの `DPoP-Nonce` ヘッダー。
- 成功・失敗の応答に、`state.token.dpop_nonce()` が Some なら `DPoP-Nonce` を付ける。
- メトリクス: 既存の `count_token_request(label, code)` に新しいコードがそのまま入る。
- `cors.rs`: Allow-Headers に `DPoP`。`/token` の成功・エラーの応答に Expose-Headers `DPoP-Nonce`（§4.4）。
- `metadata.rs`: `dpop_signing_alg_values_supported`。
- server の設定:

| キー | 型 | 既定値 | 意味 |
|---|---|---|---|
| `dpop.iat_leeway_secs` | u64 | 60 | Proof の `iat` の許容幅（1〜600） |
| `dpop.nonce_secret` | 秘密の文字列（標準の base64、パディングあり。復号して 32 バイト以上） | `""` | 空なら Nonce を使わない。`signing.encryption_key` と同じ形式なので `komainu key generate-encryption-key` の出力をそのまま使える |
| `dpop.nonce_lifetime_secs` | u64 | 300 | Nonce の有効期間（10〜3600） |

`crates/server/src/config.rs` の `DEFAULTS` に `[dpop]` 節（上の既定値）を足す。範囲外・短すぎる秘密値・
base64 として読めない秘密値は、起動時の設定エラーにする。

### 5.8 resource-server

**モードと受け付ける資格情報**

| モード | `Bearer`（ヘッダー・フォーム） | `DPoP` |
|---|---|---|
| `Disabled`（既定） | 従来どおり（cnf 付きは拒否） | スキームを認識しない（従来どおり Missing） |
| `Allowed` | 従来どおり（cnf 付きは拒否） | 検証する |
| `Required` | verifier を呼ばずに 401。チャレンジは `DPoP error="invalid_token"` | 検証する |

**DPoP の検証**（`Authorization: DPoP <token>`）

1. トークンの形は Bearer と同じ（b64token）。`Authorization` が 2 個以上なら従来どおり `invalid_request`。
2. `DPoP` ヘッダーがちょうど 1 個でなければ `InvalidDpopProof`。フォームにもトークンがあれば `MultipleMethods`。
3. `verify_proof`: `method` = 要求のメソッド、`uri` = `normalize_htu(origin + パス)`（パスは `OriginalUri`
   拡張があればそれ、なければ `req.uri().path()`）、`access_token` = トークン。失敗は `InvalidDpopProof`。
4. `TokenVerifier::verify`（従来どおり、Err なら 500、None なら `InvalidToken`）。`confirmation` が `Some(Jkt(x))` で
   `x == proof.jkt` でなければ `InvalidToken`。
5. audience の確認（従来どおり）。
6. `check_and_record(jkt, jti, iat + leeway)`: false なら `InvalidDpopProof`、Err なら 503。トークン検証の後に
   置くのは、有効なトークンを持たない者がキャッシュを埋められないようにするため（N-7）。
7. `Authenticated`（`scheme()` は `Dpop`）の挿入。

**チャレンジ**: `Disabled` は従来どおり。`Allowed` は `Bearer ...` と `DPoP algs="ES256 RS256"` の 2 つの
`WWW-Authenticate` を返し、エラー属性はエラーの起きたスキームの側に付ける（資格情報がない `Missing` はどちらにも
付けない）。`Required` は DPoP だけ。`require_scopes` の 403 は `Authenticated::scheme()` の側に `insufficient_scope` を付ける。
`InvalidDpopProof` は `DPoP error="invalid_dpop_proof"`。`realm` と `scope`、`resource_metadata` は両方のスキームに付ける。

**メタデータ**: `with_dpop` で `ProtectedResourceMetadata` に `dpop_signing_alg_values_supported: ["ES256","RS256"]`、
`Required` なら `dpop_bound_access_tokens_required: true`。

**Introspection**: `IntrospectionVerifier` は `token_type` が `Bearer` に加え `DPoP`（大文字小文字を区別しない）も受け付ける。
`DPoP` なのに `cnf.jkt` がなければ無効とする。

**InMemoryDpopReplayCache**: 記録のたびに期限切れを掃除する。上限に達して空きがなければ Err（レイヤーは 503。
古いものを追い出すと再送防止が弱まるため、追い出さない）。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T4
  T2 --> T3
  T2 --> T4
  T3 --> T4
  T4 --> T5
  T2 --> T6
  T4 --> T7
  T1 --> T8
  T5 --> T9
  T6 --> T9
  T7 --> T9
  T8 --> T9
```

### T1. jose: DPoP Proof の検証

- 依存: なし
- 対象: `crates/jose/src/dpop.rs`（新規）、`crates/jose/src/lib.rs`、`crates/jose/src/jws.rs`、`crates/jose/src/jwk.rs`（内部関数の公開範囲の調整のみ）
- 内容: §4.1 と §5.1。N-1、N-5。
- 完了条件: §5.1 の受け入れ条件のテストが通る。公開 API に rustdoc（英語）がある。
- 検証: `cargo nextest run -p komainu-jose`、`cargo clippy -p komainu-jose --all-targets -- -D warnings`、`cargo test --doc -p komainu-jose`

### T2. domain と postgres: jkt の保存とクライアント設定

- 依存: なし
- 対象: `crates/domain/src/shared/jkt.rs`（新規）、`crates/domain/src/shared/mod.rs`、`crates/domain/src/authorization/{request,code}.rs`、`crates/domain/src/token/{access_token,refresh_token}.rs`、`crates/domain/src/client/client.rs`、`crates/application/src/port/repository.rs`（`AssertionKind::DpopProof`）、`crates/adapter-postgres/migrations/0017_dpop.sql`、`crates/adapter-postgres/src/`（該当リポジトリ）、`crates/adapter-postgres/tests/`、`crates/testkit/`（インメモリ実装と `src/conformance/`）。シグネチャ変更の呼び出し元として `crates/application/src/token/mod.rs`、`crates/application/src/authorization/mod.rs`、`crates/domain/src/token/mod.rs` のテスト
- 内容: §4.2、§4.5、§5.2。この時点では呼び出し側はすべて `None` / `false` を渡す。N-4。
- 完了条件: 各列の往復（保存して読み戻す）テストが pg-tests で通る。`RefreshToken::issue` / `AccessToken::issue` が渡した jkt を保持する単体テスト。`Jkt::parse` の正規形の検査のテスト。`dpop_proof` の jti を記録・再送検出できる。既存テストが通る。
- 検証: `cargo nextest run --workspace --features pg-tests`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`

### T3. application: DPoP の設定と Nonce

- 依存: T2
- 対象: `crates/application/src/dpop.rs`（新規）、`crates/application/src/config.rs`、`crates/application/src/lib.rs`、`Cargo.toml`（`hmac`）、`crates/application/Cargo.toml`
- 内容: §4.3 の `DpopPolicy`、`DpopNonceSecret`、§5.3 の Nonce。N-3。
- 完了条件: Nonce の発行・検証、期限切れ、未来すぎる時刻、改ざん、別の秘密値の各テストが通る。`DpopNonceSecret` の Debug が値を出さない。
- 検証: `cargo nextest run -p komainu-application`、clippy

### T4. トークンエンドポイントの DPoP

- 依存: T1、T2、T3
- 対象: `crates/application/src/token/{mod,grant,error,request,access_jwt}.rs` と各グラント、`crates/application/src/dpop.rs`、`crates/application/tests/`（新しいテスト）、`crates/http/src/{token,oauth_error,cors,bearer,introspect}.rs`、`crates/http/tests/`、`CHANGELOG.md`（`TokenError` のバリアント追加が破壊的変更であること）
- 内容: §4.3、§4.4（トークン要求・応答・エラー・CORS・JWT の cnf）、§5.3 の Proof の受け付け、§5.4（Introspection と `AccessTokenInfo` も含む）、§5.7 の http 部分。`dpop_bound_access_tokens` の強制（F-8）。F-1〜F-6、F-8、F-10、F-12、N-2、N-6。
- 完了条件: HTTP 層の結合テストで、F-1〜F-6、F-8、F-10、F-12 の受け入れ条件と、`exchange` の順序（Nonce 要求時に jti を消費しない、jti 記録後に失敗した要求の Proof は再利用できない）を確かめる。
- 検証: `cargo nextest run --workspace --features pg-tests`、clippy、`cargo test --doc --workspace --features pg-tests`

### T5. 認可要求の `dpop_jkt`

- 依存: T4
- 対象: `crates/application/src/authorization/{params,mod}.rs`、`crates/application/src/token/`（authorization_code グラントの jkt 確認）、`crates/http/tests/`
- 内容: §5.5 と §5.4 の authorization_code の行。F-7。
- 完了条件: `dpop_jkt` 付きのフロー全体で、同じ鍵の Proof なら DPoP トークン、違う鍵・Proof なしなら `invalid_grant`、不正な `dpop_jkt` なら `invalid_request` のリダイレクト。
- 検証: T4 と同じ

### T6. `dpop_bound_access_tokens` の登録経路

- 依存: T2
- 対象: `crates/application/src/registration/`、`crates/application/src/client_metadata/`、`crates/application/src/admin/`、`crates/server/src/cli/{client,output}.rs`、`crates/http/tests/`（DCR）
- 内容: §5.6。F-9。
- 完了条件: DCR の登録・更新・読み出し、CIMD、CLI の作成・更新・表示で値が往復するテスト。bool 以外は `invalid_client_metadata`。
- 検証: T4 と同じ

### T7. メタデータと server の配線

- 依存: T4
- 対象: `crates/http/src/metadata.rs`、`crates/application/src/capabilities.rs`（必要なら）、`crates/server/src/{config,wiring}.rs`（`DEFAULTS` の `[dpop]` 節を含む）、`crates/komainu/src/builder.rs`（設定を通す口があれば）、スナップショット
- 内容: §4.4 のメタデータ、§5.7 の server 設定。F-11。
- 完了条件: メタデータのスナップショットに `dpop_signing_alg_values_supported` が出る。`[dpop]` 設定の既定値、範囲外の拒否、`nonce_secret` が短いときの拒否のテスト。
- 検証: T4 と同じ

### T8. リソースサーバーの DPoP モード

- 依存: T1
- 対象: `crates/resource-server/Cargo.toml`（feature `dpop`）、`crates/resource-server/src/{dpop.rs（新規）,config.rs,layer.rs,extract.rs,error.rs,challenge.rs,metadata.rs,lib.rs}`、`crates/resource-server/src/{authenticated,introspection/response}.rs`、`crates/resource-server/tests/`（`introspection_verify.rs` の `token_type: "DPoP"` を拒否するテストの期待値を変える）
- 内容: §4.6、§5.8。F-13〜F-16。
- 完了条件: 各モードの受け付け表、DPoP の検証の各失敗、チャレンジの形（`with_dpop` と `with_challenge` / `with_metadata` の順序によらない）、`require_scopes` の 403 のスキーム、メタデータ、Introspection の `token_type: DPoP`、再送キャッシュ（期限切れの掃除、上限で 503、無効なトークンでは記録しない）のテストが通る。feature の組み合わせ（`dpop` 単独、`--all-features`、なし）でビルドできる。
- 検証: `cargo nextest run -p komainu-resource-server --all-features`、`cargo build -p komainu-resource-server --no-default-features --features dpop`、clippy、doc テスト

### T9. 文書

- 依存: T5、T6、T7、T8
- 対象: `docs/security/rfc9449.md`（新規）、`docs/security/README.md`、`docs/security/rfc7800.md`、`docs/design/README.md`（ロードマップ）、`docs/getting-started.md`（設定項目があれば）、`CHANGELOG.md`、本設計書の状態欄
- 内容: RFC 9449 の各要件への対応表（既存のチェックリストの形式に合わせる）、rfc7800.md の「AS は cnf を発行しない (#32)」の更新、CHANGELOG の `[Unreleased]`、ロードマップに DPoP の行、設計書の状態を「実装済み」に。
- 完了条件: サイトのビルドとリンク検査が通る。
- 検証: `cd site && npm ci && npm run build && npm run check:links`

## 7. 未決事項

なし。
