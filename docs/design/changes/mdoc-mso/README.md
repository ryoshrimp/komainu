# mdoc の MSO の生成と発行者証明書 設計書

- 状態: 実装済み
- 最終更新: 2026-12-05
- 関連: Issue #38（mdoc の発行）、#35（ロードマップ M2）、ISO/IEC 18013-5:2021（§8.3.2.1.2.2 IssuerSigned、§9.1.2 Issuer data authentication、Annex B 証明書プロファイル）、[OpenID4VCI 1.0 Appendix A.2](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html)、[draft-ietf-oauth-status-list-21 §6.3](https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/)、[RFC 5280](https://www.rfc-editor.org/rfc/rfc5280)、[RFC 2986](https://www.rfc-editor.org/rfc/rfc2986)、CBOR と COSE の設計書 [`changes/cbor-cose`](../cbor-cose/README.md)、Credential エンドポイントの設計書 [`changes/credential-endpoint`](../credential-endpoint/README.md)、Token Status List の設計書 [`changes/token-status-list`](../token-status-list/README.md)、鍵の設計書 [`keys`](../../keys/README.md)

## 1. 概要

#38 の残りとして、mdoc（ISO/IEC 18013-5）の発行者側を作る。新しい crate `komainu-mdoc` が IssuerSignedItem、MSO（Mobile Security Object）、`issuerAuth`（COSE_Sign1）、IssuerSigned を組み立てる。Credential エンドポイントは `mso_mdoc` の構成で mdoc を発行できるようになり、MSO には Token Status List の参照も入る。発行者の鍵（Document Signer、DS）は署名鍵ストアに持たせる。鍵はストアの中で作って CSR を出し、外の CA（mdoc では IACA）が発行した証明書を後から取り付ける。取り付けるときに信頼アンカーまでのチェーンを検証し、mdoc の鍵には Annex B の DS 証明書プロファイルも検査する。同じ仕組みで、SD-JWT VC を `x5c` つきで署名する鍵も持てる。

## 2. 要件

### 2.1 利用者と目的

- komainu をライブラリーとして使い、OpenID4VCI で mdoc（mDL など）を発行したい開発者。`CredentialDataSource` から名前空間ごとの要素を CBOR で返し、Credential エンドポイントに発行させる。
- 発行者の鍵を運用する管理者。`komainu credential-key` で鍵を作って CSR を CA に出し、届いた証明書を取り付け、期限を見て次の鍵に切り替える。秘密鍵はサーバーの外に出ない。
- SD-JWT VC を X.509 証明書（`x5c`）つきで発行したい開発者（HAIP の発行者の鍵の解決）。

### 2.2 スコープ

- やること
  - 新しい crate `komainu-mdoc`（`crates/mdoc/`）: IssuerSignedItem、MSO、ValidityInfo、`issuerAuth`、IssuerSigned の組み立てと CBOR への書き出し。外部署名（署名対象を出して署名を付け戻す）。発行した IssuerSigned を読み、署名と digest を検査する関数（信頼の判断はしない）。
  - `komainu-jose` の `x509` モジュール: CSR（PKCS#10）の作成、証明書の読み取り、信頼アンカーまでのチェーンの検証（RFC 5280 §6 の要点）、ISO/IEC 18013-5 Annex B の DS 証明書プロファイルの検査。チェーンの署名は ECDSA（P-256、P-384、P-521、SHA-256/384/512）と RSA（PKCS#1 v1.5、SHA-256/384/512）を受ける。
  - `komainu-status-list`: `StatusReference::to_cbor`。
  - `komainu-vci`: `MdocSigner` トレイト、`CredentialData` の mdoc の要素、Credential エンドポイントでの `mso_mdoc` の発行（feature `mso-mdoc`）。
  - 発行者の鍵のストア: domain の `CredentialSigningKey`、application の `CredentialKeyService` と `CredentialSigningKeyRepository` port、PostgreSQL のテーブル `credential_signing_keys`、testkit のインメモリ実装。
  - `komainu`（ファサード）: `KomainuBuilder::credential_keys`、`Komainu::credential_keys()`、ストアの鍵で署名する `StoreCredentialSigner`（`CredentialSigner` と `MdocSigner` を実装）。
  - `komainu-server`: 設定 `[credential_keys]`（用途ごとの信頼アンカーの PEM ファイル）と CLI `komainu credential-key create|attach-cert|list|revoke`。
  - チェックリスト `docs/security/iso18013-5.md`（新規）、`oid4vci.md` と `status-list.md` の更新、サイトの仕様ページ、ロードマップ、CHANGELOG、公開の順序、例（`crates/komainu/examples/mdoc_issuance.rs`）。
- やらないこと
  - Combined Issuance（同じリクエストで SD-JWT VC と mdoc を出す）。
  - mdoc の提示（DeviceResponse、DeviceSigned、DeviceAuth、SessionTranscript）、ISO 18013-7、Verifier 側の信頼の判断。
  - IACA の運用（IACA 証明書や CRL の発行）、証明書の失効の確認（CRL、OCSP）。
  - 鍵の取り込み（外で作った秘密鍵の PKCS#8）と、ES256 以外の発行者の鍵。P-384 と P-521 は証明書の検証にだけ使う。
  - 発行者の鍵の自動作成と自動ローテーション。期限の 30 日前からの警告だけにする。
  - SHA-384 / SHA-512 の digest、decoy digest、`expectedUpdate` の設定。
  - CBOR のクレームを JSON から変換すること。mdoc の要素はデータソースが `cbor::Value` で渡す。
  - `komainu-server` での Credential エンドポイントの提供（今と同じくライブラリーと例だけ）。
  - 発行者の鍵の JWKS への掲載。AS の署名鍵（`signing_keys`）とは混ぜない。
  - `mso_mdoc` の `credential_signing_alg_values_supported` の ES256（-7）以外の値。

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | IssuerSignedItem を作れる | 要素ごとに `{"digestID": uint, "random": bstr(32), "elementIdentifier": tstr, "elementValue": any}` のマップを作り、tag 24 で包む。digestID は名前空間ごとに重複しない `0..2^31` の乱数、random は OS の乱数の 32 バイト |
| F-2 | MSO を ISO/IEC 18013-5 §9.1.2.4 の形で作れる | `version: "1.0"`、`digestAlgorithm: "SHA-256"`、`valueDigests: {ns: {digestID: SHA-256(IssuerSignedItemBytes)}}`、`deviceKeyInfo: {"deviceKey": COSE_Key}`、`docType`、`validityInfo: {signed, validFrom, validUntil}`（各 tdate、tag 0）、任意の `status`。digest は tag 24 で包んだ全体（`d818 58..` から）の SHA-256 である |
| F-3 | `issuerAuth` を作れる | COSE_Sign1 で、ペイロードは MSO を tag 24 で包んだもののバイト列（MobileSecurityObjectBytes）、保護ヘッダーは `{1: -7}`、非保護ヘッダーは `{33: x5chain}`。`komainu-cose` の外部署名で 64 バイトの署名を付け戻せる。署名が x5chain の先頭の鍵で検証できなければエラー |
| F-4 | IssuerSigned を書き出し、読み戻して検査できる | `{"nameSpaces": {ns: [IssuerSignedItemBytes...]}, "issuerAuth": COSE_Sign1}`。`IssuerSigned::from_slice` → `verify` が、署名（x5chain の先頭の鍵）、各要素の digest、docType の指定を検査する。要素を 1 バイト変える、要素を足す、MSO の digest を変えると失敗する |
| F-5 | tdate が UTC の秒までになる | `2026-12-05T01:02:03Z` の形（小数なし、`Z`）で、tag 0 のテキスト。秒の端数は切り捨てる |
| F-6 | CSR を作れる | ES256 の `SigningKey` と RFC 4514 形式の主体者名（例 `CN=Example DS,O=Example,C=JP`）から、PEM（`CERTIFICATE REQUEST`）の CSR を作る。`openssl req -verify` が通り、公開鍵が鍵のものと一致する |
| F-7 | 証明書のチェーンを信頼アンカーまで検証できる | 葉から順に、各証明書の署名が次の証明書（最後は信頼アンカー）の鍵で検証できること、発行者名と主体者名の一致、検証時刻での有効期間、中間と信頼アンカーの `basicConstraints cA=TRUE` と `keyUsage keyCertSign`（あれば）、`pathLenConstraint`、未知の critical な拡張がないこと、葉が CA でなく `keyUsage` に `digitalSignature` があることを検査する。P-256/P-384/P-521 の ECDSA と RSA 2048 以上の PKCS#1 v1.5（SHA-256/384/512）の署名を受け、それ以外は `UnsupportedAlgorithm` |
| F-8 | DS 証明書のプロファイルを検査できる | mdoc の用途では F-7 に加えて、Annex B.1.4 の要点を検査する: v3、正の 20 バイト以下のシリアル、有効期間 457 日以下、主体者名に `countryName` があり発行者（IACA）の `countryName` と同じ、`authorityKeyIdentifier` があり IACA の `subjectKeyIdentifier` と一致、`subjectKeyIdentifier` がある、`keyUsage` が critical で `digitalSignature` だけ、`extKeyUsage` が critical で `1.0.18013.5.1.2` を含む、`cRLDistributionPoints` と `issuerAltName` がある、チェーンが DS 1 枚（IACA は信頼アンカー） |
| F-9 | 発行者の鍵をストアで作り、CSR を出せる | `CredentialKeyService::create(usage, subject)` が ES256 の鍵を作って封印して保存し、`kid`（JWK サムプリント）と CSR の PEM を返す。鍵の状態は `pending_certificate` |
| F-10 | 証明書を取り付けられる | `attach_certificate(kid, pem)` が、葉の公開鍵が鍵と一致すること、用途の信頼アンカーまでのチェーン（mdoc はプロファイルも）を検査して保存する。取り付け済みの鍵に新しい証明書を付け直せる。信頼アンカーと同じ証明書はチェーンの末尾から除いて保存する |
| F-11 | 署名に使う鍵が決まる | 用途ごとに、証明書の有効期間内（`not_before <= now < not_after`）の鍵のうち `not_before` が最新の鍵（同点は `kid` が大きい方）を使う。なければ `NoActiveKey`。`not_after - now < 30 日` なら、鍵を読み込むたびに（キャッシュは 60 秒）`tracing::warn!` を出す |
| F-12 | 一覧と失効ができる | `list` が全鍵を `created_at` 順に、状態（`pending_certificate`、`not_yet_valid`、`active`、`expired`）と証明書の主体者名・期限つきで返す。`revoke(kid)` が行を削除する |
| F-13 | Credential エンドポイントが `mso_mdoc` を発行できる | feature `mso-mdoc` で、`mso_mdoc` の構成への有効なリクエストに `200` と `{"credentials":[{"credential":"<IssuerSigned の CBOR の base64url（パディングなし）>"}]}` を返す。docType は構成の `doctype`、要素はデータソースの `CredentialData::mdoc_namespace`、`deviceKey` は proof の鍵の COSE_Key。バッチでは proof ごとに 1 つ発行する |
| F-14 | 有効期間を決める | `signed` は今、`validFrom` は `max(not_before, 今)`（`not_before` がなければ今。ISO は `validFrom >= signed` を求める）、`validUntil` は `expires_at` かなければ `validFrom + mdoc_validity`（既定 365 日）。既定のときは DS 証明書の `notAfter` で打ち切る。明示した `expires_at` が `notAfter` を超える、`validUntil <= validFrom`、今が証明書の有効期間の外、のどれかなら 500 |
| F-15 | MSO に Token Status List の参照を入れる | `status_list` を設定したエンドポイントでは、MSO に `"status": {"status_list": {"idx": uint, "uri": tstr}}` を入れる。SD-JWT VC と同じく Credential ごとに 1 つ割り当てる |
| F-16 | 構成の誤りを build で拒む | `mso_mdoc` の構成があるのに `mdoc_signer` がない、`key_binding` がない（`cryptographic_binding_methods_supported` が空）、`credential_signing_alg_values_supported` に -7 も -9 もない、proof の `proof_signing_alg_values_supported` に `ES256` 以外がある、のどれかで `build` がエラーになる。feature `mso-mdoc` がないときは今と同じ `UnsupportedFormat` |
| F-17 | ストアの鍵で署名できる | `StoreCredentialSigner::mdoc(service)` を `mdoc_signer` に渡すと、ストアの `mdoc` の現役の鍵と証明書で `issuerAuth` を作る。`StoreCredentialSigner::sd_jwt_vc(service)` を signer に渡すと、`sd-jwt-vc` の鍵で `x5c` つきの SD-JWT VC を作る |
| F-18 | CLI で鍵を管理できる | `komainu credential-key create --usage <mdoc\|sd-jwt-vc> --subject <DN>` が `kid` と CSR を出し、`attach-cert <KID> --chain <FILE>`、`list [--format text\|json]`、`revoke <KID>` が動く。終了コードは §5.6 のとおり |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 相互運用 | 発行した IssuerSigned が独立した実装で読める | テストで、`komainu-cose` の `CoseSign1::from_slice` と `verify` で `issuerAuth` を検証し、`openssl x509` で作ったテスト用の IACA と DS で通る。CBOR の各キー名・型が §4.2 のとおりであることを `Value` の比較で確かめる |
| N-2 | 秘密の扱い | 発行者の秘密鍵は封印して保存し、`Debug`、ログ、監査、CLI の出力に出ない | `SealedPrivateKey` の `Debug` は長さだけ。監査の詳細は `kid`・`usage` だけ |
| N-3 | 乱数 | digestID と random は OS の暗号論的乱数 | コードレビュー（jose と同じ `rand::rngs::SysRng`） |
| N-4 | 依存 | 追加は `p384`、`p521`、`x509-cert` の feature `builder`（推移的に `sha1` が入る）と、`komainu-application` への `tracing`（ワークスペースに既にある）だけ | `Cargo.toml` の差分 |
| N-5 | 検証の堅さ | 証明書の読み取りとチェーン検証、IssuerSigned の読み取りがパニックしない | proptest（任意のバイト列）と、`crates/mdoc/fuzz` の fuzz 対象 `issuer_signed` |
| N-6 | 互換性 | 既存の SD-JWT VC の発行と AS の署名鍵の振る舞いが変わらない | 既存のテストがそのまま通る |

### 2.5 前提と制約

- Rust（ワークスペースの edition と MSRV）、`komainu-cose` の CBOR と COSE_Sign1（ES256 だけ）、`komainu-jose` の `SigningKey`、`VerifyingKey`、`CertificateChain`。
- `komainu-cose` の COSE_Key は EC2 P-256 だけなので、`deviceKey` にできる proof の鍵は ES256 だけになる（F-16）。
- `UnitOfWork` に `credential_signing_keys()` を足すのは、`UnitOfWork` を自分で実装しているライブラリー利用者への破壊的変更になる（0.1.0-alpha の間なので許し、CHANGELOG に書く）。
- 発行者の鍵の封印は、AS の署名鍵と同じ `KeySealer`（`signing.encryption_key`）を使う。AAD の接頭辞だけ変える。
- 公開の順序（`scripts/release.py` の `ORDER`）では `komainu-mdoc` を `komainu-status-list` の後、`komainu-vci` より前に置く。

## 3. 全体構成

```mermaid
graph LR
  jose[komainu-jose<br/>x509: CSR, chain validation]
  cose[komainu-cose]
  mdoc[komainu-mdoc<br/>MSO, IssuerSigned]
  sl[komainu-status-list<br/>to_cbor]
  vci[komainu-vci<br/>MdocSigner, mso_mdoc]
  domain[komainu-domain<br/>CredentialSigningKey]
  app[komainu-application<br/>CredentialKeyService]
  pg[adapter-postgres<br/>credential_signing_keys]
  facade[komainu<br/>StoreCredentialSigner]
  server[komainu-server<br/>credential-key CLI]
  cose --> jose
  mdoc --> cose
  sl --> cose
  vci --> mdoc
  vci --> sl
  app --> domain
  app --> jose
  pg --> app
  facade --> app
  facade --> vci
  server --> facade
```

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| komainu-jose `x509` | CSR の作成、証明書の読み取り、チェーンとプロファイルの検証 | `crates/jose/src/x509/` | 本書 §5.1 |
| komainu-mdoc | MSO と IssuerSigned の組み立て、外部署名、読み戻しと検査 | `crates/mdoc/` | 本書 §5.2 |
| komainu-status-list | `StatusReference::to_cbor` | `crates/status-list/src/manager.rs` | 本書 §5.3 |
| komainu-vci | `MdocSigner`、`CredentialData` の mdoc、エンドポイントでの発行 | `crates/vci/src/credential/` | 本書 §5.4 |
| 発行者の鍵のストア | domain のモデル、application のサービスと port、Postgres、testkit | `crates/domain/src/credential_key/`、`crates/application/src/credential_key/`、`crates/adapter-postgres/`、`crates/testkit/` | 本書 §5.5 |
| サーバーとファサード | 設定、CLI、ビルダー、`StoreCredentialSigner` | `crates/server/`、`crates/komainu/` | 本書 §5.6 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| CSR | `x509-cert` の feature `builder`（`RequestBuilder`） | 既に依存している。DER の組み立てを自作しない | 自前の DER 組み立て |
| P-384、P-521 の検証 | RustCrypto の `p384`、`p521`（0.14、feature `ecdsa`） | `p256` と同じ系列で API がそろう | `ring`（別の系列で依存が重い） |
| チェーン検証 | `komainu-jose` に自作（RFC 5280 §6 の要点） | 必要な検査が少なく、Annex B の検査と一体にしたい。I/O を持たない jose の方針に合う | `webpki`（ECDSA P-521 と任意の EKU の扱いが合わない）、`x509-verify` |
| digest | `sha2`（SHA-256） | 既に依存している | — |
| テスト用の CA | `komainu-jose` の feature `test-util` の `x509::test_util::TestCa`（`x509-cert` の builder で、実行時の時刻から IACA と DS を作る） | 固定の証明書は Annex B の 457 日で期限が切れ、例とテストが壊れる。例と各 crate のテストで同じものを使える | 固定の PEM ファイルと時計の注入 |
| 乱数 | `rand` の OS の乱数 | jose の鍵生成と同じ。注入しないので、テストは構造と性質で確かめる | `SecureRandom` の注入（mdoc は application に依存しない） |

### 3.2 主要な流れ

**鍵の準備（管理者）**

1. `komainu credential-key create --usage mdoc --subject "CN=Example DS,O=Example,C=JP"` → `CredentialKeyService::create` が鍵を作り、封印して `credential_signing_keys` に保存し、CSR を返す。CLI は `kid` と CSR の PEM を出す。
2. 管理者が CSR を IACA に出し、DS 証明書を受け取る。
3. `komainu credential-key attach-cert <KID> --chain ds.pem` → `attach_certificate` が、`[credential_keys] mdoc_trust_anchors` の IACA までのチェーンと Annex B のプロファイルを検査し、証明書と有効期間を保存する。状態は `active`（または `not_yet_valid`）になる。

**発行（Wallet → Credential エンドポイント）**

1. 今と同じく、Bearer、本文、構成の選択、proof の検証を行う。
2. `CredentialDataSource` が `CredentialData::mdoc_namespace(...)` で要素を返す。
3. proof ごとに: `MdocSigner::begin` → `MdocSigning`（証明書チェーンと署名の口）。有効期間を決め（F-14）、Status List の参照を割り当て（F-15）、`komainu_mdoc::IssuerSignedBuilder` で MSO を組み立てて `prepare(chain)` → `to_be_signed()` を `MdocSigning::sign` で署名 → `attach_signature` → IssuerSigned の CBOR を base64url にする。
4. `{"credentials":[{"credential": ...}, ...]}` を返す。

`StoreCredentialSigner` の `begin` は `CredentialKeyService::current(Mdoc)` から復号済みの鍵と証明書チェーンを取り（60 秒のキャッシュ）、`sign` は `SigningKey::sign_message` で 64 バイトの署名を作る。

## 4. コンポーネント間の契約

### 4.1 `komainu-jose` の `x509` モジュール

```rust
pub mod x509 {
    /// RFC 4514 の文字列から CSR（PKCS#10）を作る。ES256 の鍵だけ。
    pub fn certificate_signing_request(key: &SigningKey, subject: &str) -> Result<Csr, X509Error>;

    pub struct Csr { /* DER */ }
    impl Csr {
        pub fn to_der(&self) -> &[u8];
        pub fn to_pem(&self) -> String; // "-----BEGIN CERTIFICATE REQUEST-----"
    }

    /// 信頼アンカー（自己署名でなくてもよい CA 証明書の集合）。
    #[derive(Debug, Clone)]
    pub struct TrustAnchors { /* Vec<Certificate> */ }
    impl TrustAnchors {
        /// 1 枚以上の `CERTIFICATE` の PEM。0 枚はエラー。
        pub fn from_pem(pem: &str) -> Result<Self, X509Error>;
        pub fn from_der(certificates: &[Vec<u8>]) -> Result<Self, X509Error>;
        pub fn len(&self) -> usize;
        /// 常に `false`（空の集合は作れない）。
        pub fn is_empty(&self) -> bool;
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum CertificateProfile {
        /// RFC 5280 の検査だけ。
        Basic,
        /// ISO/IEC 18013-5 Annex B.1.4 の Document Signer 証明書。
        MdocDocumentSigner,
    }

    /// 検証に通ったチェーン。
    #[derive(Debug, Clone)]
    pub struct ValidatedChain { /* .. */ }
    impl ValidatedChain {
        /// 信頼アンカーと同じ証明書を末尾から除いたチェーン（葉が先頭）。
        pub fn chain(&self) -> &CertificateChain;
        pub fn not_before(&self) -> OffsetDateTime; // 葉の notBefore
        pub fn not_after(&self) -> OffsetDateTime;  // 葉の notAfter
        pub fn subject(&self) -> String;            // 葉の主体者名（RFC 4514）
        pub fn issuer(&self) -> String;
    }

    /// `chain` は葉が先頭。`now` で有効期間を見る。
    pub fn validate_chain(
        chain: &CertificateChain,
        anchors: &TrustAnchors,
        profile: CertificateProfile,
        now: OffsetDateTime,
    ) -> Result<ValidatedChain, X509Error>;

    #[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
    #[non_exhaustive]
    pub enum X509Error {
        #[error("invalid certificate: {0}")]            Malformed(String),
        #[error("invalid subject name: {0}")]           InvalidName(String),
        #[error("unsupported key: {0}")]                UnsupportedKey(&'static str),
        #[error("unsupported signature algorithm: {0}")] UnsupportedAlgorithm(String),
        #[error("no trust anchor for the chain")]       UntrustedChain,
        #[error("certificate signature is invalid at depth {0}")] InvalidSignature(usize),
        #[error("certificate at depth {0} is not valid at the given time")] NotValidAtTime(usize),
        #[error("certificate at depth {0} violates the profile: {1}")] Profile(usize, &'static str),
    }
}
```

テスト用の CA（feature `test-util`。本番のコードからは使わない）:

```rust
pub mod test_util {
    /// 実行時に作るテスト用の CA。`now` から前後に有効期間をとる。
    pub struct TestCa { /* 鍵と証明書 */ }
    impl TestCa {
        /// IACA（自己署名、`basicConstraints cA=TRUE`、`keyUsage keyCertSign, cRLSign`、SKI、`countryName=JP`）。
        /// `curve` は P-256 / P-384 / P-521 / RSA 3072。
        pub fn iaca(curve: TestCurve, now: OffsetDateTime) -> Self;
        /// 中間 CA（Basic のチェーンのテスト用）。
        pub fn intermediate(&self, now: OffsetDateTime) -> Self;
        pub fn certificate_pem(&self) -> String;
        pub fn trust_anchors(&self) -> TrustAnchors;
        /// `key` の DS 証明書。既定は Annex B.1.4 どおり（有効期間 `now - 1 日`〜`now + 365 日`）。
        /// `DsOptions` で各プロファイル違反（表の各行）と有効期間を作れる。
        pub fn issue(&self, key: &VerifyingKey, options: &DsOptions, now: OffsetDateTime) -> CertificateChain;
        /// CSR から発行する（CLI と `attach_certificate` のテスト用）。
        pub fn issue_csr(&self, csr_pem: &str, options: &DsOptions, now: OffsetDateTime) -> String;
    }
    pub enum TestCurve { P256, P384, P521, Rsa3072 }
    #[derive(Default)]
    pub struct DsOptions { /* 違反の種類、有効期間、mdoc か Basic か */ }
}
```

ファサードは `komainu-jose` を dev-dependency から通常の依存に移し、`pub use komainu_jose as jose;` を足す。そのうえで feature `test-util = ["komainu-jose/test-util"]` を足し、`komainu` の例と結合テスト、サーバーのテストはそれを使う。`komainu-mdoc` と `komainu-vci` のテストは、dev-dependencies の `komainu-jose = { workspace = true, features = ["test-util"] }` で使う。

- `CertificateChain`（既存）に `pub fn not_before(&self) -> OffsetDateTime` と `pub fn not_after(&self) -> OffsetDateTime`（葉）を足す。実装では、さらに `pub fn leaf_subject(&self) -> &str` と `pub fn leaf_issuer(&self) -> &str`（葉の主体者名と発行者名、RFC 4514）も足した（鍵の一覧の `subject`、`issuer` に使う。`ValidatedChain::subject` と `issuer` は `String` を返す）。
- `Profile` の第 2 要素の文言は §5.1 の表のとおりで、テストはこの文言で照合する。

### 4.2 `komainu-mdoc` の公開 API

```rust
pub use komainu_cose::cbor::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidityInfo {
    pub signed: OffsetDateTime,
    pub valid_from: OffsetDateTime,
    pub valid_until: OffsetDateTime,
}

/// IssuerSigned を組み立てる。
#[derive(Debug, Clone)]
pub struct IssuerSignedBuilder { /* .. */ }
impl IssuerSignedBuilder {
    pub fn new(doc_type: impl Into<String>, device_key: CoseKey, validity: ValidityInfo) -> Self;
    /// 要素を足す。順序は保つ。
    pub fn element(self, name_space: impl Into<String>, identifier: impl Into<String>, value: Value) -> Self;
    /// MSO の `status`（そのまま入れる）。
    pub fn status(self, status: Value) -> Self;
    /// digestID と random を決め、MSO と `issuerAuth` の署名対象を作る。
    /// `x5chain` は非保護ヘッダーに入れる。
    pub fn prepare(self, x5chain: &CertificateChain) -> Result<UnsignedIssuerSigned, MdocError>;
    /// `prepare` と、`key` での署名（`key` は ES256、x5chain の先頭の鍵と同じ）。
    pub fn sign(self, key: &SigningKey, x5chain: &CertificateChain) -> Result<IssuerSigned, MdocError>;
}

#[derive(Debug)]
pub struct UnsignedIssuerSigned { /* .. */ }
impl UnsignedIssuerSigned {
    pub fn mso(&self) -> &MobileSecurityObject;
    /// COSE の Sig_structure（RFC 9052 §4.4）。
    pub fn to_be_signed(&self) -> &[u8];
    /// 64 バイトの ES256 の署名（r || s）を付ける。x5chain の先頭の鍵で検証する。
    pub fn attach_signature(self, signature: &[u8]) -> Result<IssuerSigned, MdocError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobileSecurityObject {
    pub doc_type: String,
    pub value_digests: BTreeMap<String, BTreeMap<u32, [u8; 32]>>,
    pub device_key: CoseKey,
    pub validity_info: ValidityInfo,
    pub status: Option<Value>,
}
impl MobileSecurityObject {
    pub fn to_value(&self) -> Value;
    pub fn from_value(value: &Value) -> Result<Self, MdocError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuerSignedItem {
    pub digest_id: u32,
    pub random: Vec<u8>,
    pub element_identifier: String,
    pub element_value: Value,
}

#[derive(Debug, Clone)]
pub struct IssuerSigned { /* name_spaces: Vec<(String, Vec<Value /* tag 24 */>)>, issuer_auth: CoseSign1 */ }
impl IssuerSigned {
    pub fn to_value(&self) -> Value;
    pub fn to_vec(&self) -> Vec<u8>;
    pub fn from_slice(bytes: &[u8]) -> Result<Self, MdocError>;
    pub fn issuer_auth(&self) -> &CoseSign1;
    /// 名前空間ごとの要素（読み取った順）。
    pub fn items(&self) -> Result<Vec<(String, IssuerSignedItem)>, MdocError>;
    /// 署名（x5chain の先頭の鍵）、MSO の形、docType、全要素の digest を検査し、MSO を返す。
    /// 証明書の信頼と有効期間は見ない。
    pub fn verify(&self, doc_type: &str) -> Result<MobileSecurityObject, MdocError>;
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MdocError {
    #[error("no data elements")]                         Empty,
    #[error("empty name space or identifier")]           EmptyName,
    #[error("duplicate data element: {0}/{1}")]          DuplicateElement(String, String),
    #[error("validity is out of order")]                  InvalidValidity,
    #[error("invalid mdoc structure: {0}")]              Malformed(&'static str),
    #[error("digest mismatch for {0}/{1}")]              DigestMismatch(String, u32),
    #[error("doctype mismatch")]                          DocTypeMismatch,
    #[error("the random number generator failed")]        Random,
    #[error(transparent)]                                 Cose(#[from] CoseError),
    #[error(transparent)]                                 Cbor(#[from] CborError),
}
```

`InvalidValidity` は `signed <= valid_from < valid_until` でないとき（`signed` と `valid_from` は同じ時刻でもよい。ISO は `validFrom >= signed` を求める）。

CBOR の形（ISO/IEC 18013-5 §8.3.2.1.2.2、§9.1.2.4）:

```
IssuerSigned = { "nameSpaces": { + tstr => [ + #6.24(bstr .cbor IssuerSignedItem) ] },
                 "issuerAuth": COSE_Sign1 }                ; タグなしの 4 要素配列
IssuerSignedItem = { "digestID": uint, "random": bstr, "elementIdentifier": tstr, "elementValue": any }
issuerAuth の payload = #6.24(bstr .cbor MobileSecurityObject) のバイト列
MobileSecurityObject = { "version": "1.0", "digestAlgorithm": "SHA-256",
  "valueDigests": { + tstr => { + uint => bstr } }, "deviceKeyInfo": { "deviceKey": COSE_Key },
  "docType": tstr, "validityInfo": { "signed": tdate, "validFrom": tdate, "validUntil": tdate },
  ? "status": any }
tdate = #6.0(tstr)   ; "YYYY-MM-DDThh:mm:ssZ"
```

マップのキーは `komainu-cose` の決定的エンコーディングで並ぶ。IssuerSignedItem のマップも同じ。

### 4.3 `komainu-status-list`

```rust
impl StatusReference {
    /// `{"status_list": {"idx": <idx>, "uri": <uri>}}`（draft-21 §6.3）
    pub fn to_cbor(&self) -> komainu_cose::cbor::Value;
}
```

### 4.4 `komainu-vci`

feature `mso-mdoc = ["credential-endpoint", "dep:komainu-mdoc", "dep:komainu-cose"]`。`komainu_vci::mdoc` で `komainu-mdoc` を再エクスポートする（`pub use komainu_mdoc as mdoc`）。

```rust
/// mdoc の `issuerAuth` の署名器。ES256 だけ。
pub trait MdocSigner: Send + Sync + 'static {
    /// 1 つの Credential の署名を始める。証明書チェーンと鍵を対で固定する。
    fn begin<'a>(&'a self) -> BoxFuture<'a, Result<Box<dyn MdocSigning>, SignerError>>;
}

pub trait MdocSigning: Send + Sync {
    /// 葉が先頭。葉の鍵が署名の鍵。
    fn certificate_chain(&self) -> &CertificateChain;
    /// Sig_structure に ES256 で署名し、64 バイト（r || s）を返す。
    fn sign<'a>(&'a self, to_be_signed: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, SignerError>>;
}

impl MdocSigner for KeySigner { /* ES256 の鍵と with_x5c のチェーンを使う。どちらかがなければ begin がエラー */ }

impl CredentialData {
    /// mdoc の名前空間の要素を足す（順序は保つ）。同じ名前空間を複数回呼んでよい。
    pub fn mdoc_namespace(
        mut self,
        name_space: impl Into<String>,
        elements: impl IntoIterator<Item = (String, komainu_cose::cbor::Value)>,
    ) -> Self;
}

impl CredentialEndpointBuilder {
    pub fn mdoc_signer(self, signer: Arc<dyn MdocSigner>) -> Self;
    /// `expires_at` がないときの validUntil までの長さ。既定 365 日。0 以下は build エラー。
    pub fn mdoc_validity(self, validity: time::Duration) -> Self;
}

pub enum CredentialEndpointError { // 追加
    MdocSignerMissing(String),          // "mso_mdoc configuration {0} needs an mdoc signer"
    MdocKeyBindingRequired(String),     // "mso_mdoc configuration {0} must require key binding"
    MdocProofAlgorithmNotSupported(String), // "mso_mdoc configuration {0} may only accept ES256 proofs"
    // 署名アルゴリズムに -7 も -9 もない構成は、新しいエラーではなく既存の `SigningAlgorithmNotSupported`（`MdocKeyBindingRequired` の後に検査する）
    InvalidMdocValidity,                // "mdoc validity must be positive"
}
```

`CredentialData` の項目の扱い（構成の形式ごと）:

| 項目 | `dc+sd-jwt` | `mso_mdoc` |
|---|---|---|
| `claims`（`new` の引数） | 使う | 空でなければ 500 |
| `mdoc_namespace` | あれば 500 | 1 つ以上の要素が要る。なければ 500 |
| `disclosable`、`subject`、`status` | 使う | あれば 500 |
| `expires_at`、`not_before` | `exp`、`nbf` | `validUntil`、`validFrom`（F-14） |

実装では、識別子（要素名）の重複や空、`mso_mdoc` の構成なのに要素が 0 の `CredentialData` はどれも 500 になる（`MdocError` の `DuplicateElement`、`EmptyName`、`Empty` を `internal()` に落とす）。

mdoc の Credential に `status` を付けられるのは `status_list` を設定したエンドポイントだけにする（自前の status を CBOR で渡す口は作らない。必要になったら足す）。`CredentialData` の `Debug` は、mdoc の要素も名前空間と要素名だけを出し、値を出さない。

`mdoc_namespace` だけのデータのために `CredentialData::new(Map::new())` を使う（`CredentialData::mdoc()` という空のデータを作る関数を足す）。

### 4.5 発行者の鍵のストア

domain（`komainu_domain::credential_key`）:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CredentialKeyUsage { Mdoc, SdJwtVc }      // "mdoc" | "sd-jwt-vc"（as_str / FromStr）

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialKeyStatus { PendingCertificate, NotYetValid, Active, Expired } // snake_case の文字列

pub struct CredentialCertificate {
    pub chain: Vec<Vec<u8>>,          // DER、葉が先頭、1〜10 枚
    pub not_before: OffsetDateTime,
    pub not_after: OffsetDateTime,
}

pub struct CredentialSigningKeyRecord {
    pub kid: SigningKeyId,            // 既存の型（43 文字の JWK サムプリント）
    pub usage: CredentialKeyUsage,
    pub algorithm: SigningAlgorithm,  // Es256 だけ
    pub sealed_private_key: SealedPrivateKey,
    pub public_jwk: PublicJwk,
    pub certificate: Option<CredentialCertificate>,
    pub created_at: OffsetDateTime,
}

pub struct CredentialSigningKey { /* record を検査して持つ */ }
impl CredentialSigningKey {
    /// 保存済みの行から検査なしで作る（`from_record`）、行に戻す（`to_record`）もある。
    pub fn new(record: CredentialSigningKeyRecord) -> Result<Self, DomainError>; // ES256 以外、空や 11 枚以上のチェーン、not_before >= not_after は拒む
    pub fn status(&self, now: OffsetDateTime) -> CredentialKeyStatus;
    /// 署名に使う鍵（F-11）。
    pub fn select_current<'a>(keys: &'a [CredentialSigningKey], usage: CredentialKeyUsage, now: OffsetDateTime) -> Option<&'a CredentialSigningKey>;
    // アクセサー
}
```

application の port（`crates/application/src/port/repository.rs`）:

```rust
pub trait CredentialSigningKeyRepository: Send {
    /// `created_at`、`kid` の昇順。
    fn list(&mut self) -> BoxFuture<'_, Result<Vec<CredentialSigningKey>, StoreError>>;
    fn get(&mut self, kid: &SigningKeyId) -> BoxFuture<'_, Result<Option<CredentialSigningKey>, StoreError>>;
    /// 重複した `kid` は `Conflict`。
    fn insert(&mut self, key: &CredentialSigningKey) -> BoxFuture<'_, Result<(), StoreError>>;
    /// 証明書だけを置き換える。行がなければ `false`。
    fn set_certificate(&mut self, kid: &SigningKeyId, certificate: &CredentialCertificate) -> BoxFuture<'_, Result<bool, StoreError>>;
    fn delete(&mut self, kid: &SigningKeyId) -> BoxFuture<'_, Result<bool, StoreError>>;
}
// UnitOfWork に追加
fn credential_signing_keys(&mut self) -> &mut dyn CredentialSigningKeyRepository;
```

application のサービス（`komainu_application::CredentialKeyService`）:

```rust
#[derive(Debug, Clone, Default)]
pub struct CredentialKeyConfig { /* 用途ごとの TrustAnchors */ }
impl CredentialKeyConfig {
    pub fn trust_anchors(self, usage: CredentialKeyUsage, anchors: TrustAnchors) -> Self;
}

pub struct CredentialKeyService { /* store, sealer, clock, config, cache */ }
impl CredentialKeyService {
    pub fn new(store: Arc<dyn UnitOfWorkFactory>, sealer: Arc<dyn KeySealer>, clock: Arc<dyn Clock>, random: Arc<dyn SecureRandom>, config: CredentialKeyConfig) -> Self;
    pub async fn create(&self, usage: CredentialKeyUsage, subject: &str, actor: AuditActor) -> Result<CreatedCredentialKey, CredentialKeyError>;
    pub async fn attach_certificate(&self, kid: &str, chain_pem: &str, actor: AuditActor) -> Result<CredentialKeySummary, CredentialKeyError>;
    pub async fn list(&self) -> Result<Vec<CredentialKeySummary>, CredentialKeyError>;
    pub async fn revoke(&self, kid: &str, actor: AuditActor) -> Result<(), CredentialKeyError>;
    /// 署名に使う鍵（60 秒のキャッシュ）。
    pub async fn current(&self, usage: CredentialKeyUsage) -> Result<CurrentCredentialKey, CredentialKeyError>;
}

pub struct CreatedCredentialKey { pub kid: String, pub csr_pem: String }
#[derive(Debug, Clone, serde::Serialize)]
pub struct CredentialKeySummary {
    pub kid: String, pub usage: CredentialKeyUsage, pub status: CredentialKeyStatus,
    pub created_at: OffsetDateTime,
    pub not_before: Option<OffsetDateTime>, pub not_after: Option<OffsetDateTime>,
    pub subject: Option<String>, pub issuer: Option<String>,
}
// 時刻は RFC 3339 の文字列で直列化する（`created_at`、`not_before`、`not_after`。`None` は null）。
#[derive(Clone)]
pub struct CurrentCredentialKey { pub key: komainu_jose::SigningKey /* kid つき */, pub chain: CertificateChain }

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CredentialKeyError {
    #[error("no trust anchors are configured for {0}")]        TrustAnchorsNotConfigured(CredentialKeyUsage),
    #[error("invalid subject name: {0}")]                       InvalidSubject(String),
    #[error("credential signing key not found")]                NotFound,
    #[error("the certificate does not match the key")]          CertificateKeyMismatch,
    #[error("certificate rejected: {0}")]                       CertificateRejected(X509Error),
    #[error("no active credential signing key for {0}")]        NoActiveKey(CredentialKeyUsage),
    #[error("key operation failed: {0}")]                       Crypto(String),
    #[error("store error: {0}")]                                Store(#[from] StoreError),
}
```

`CredentialKeyUsage` の `Display` は `as_str` と同じ。

### 4.6 PostgreSQL（`crates/adapter-postgres/migrations/0020_credential_signing_keys.sql`）

```sql
-- Issuer (Document Signer) keys with X.509 certificates for mdoc and SD-JWT VC.
CREATE TABLE credential_signing_keys (
    kid text PRIMARY KEY CHECK (octet_length(kid) = 43),
    usage text NOT NULL CHECK (usage IN ('mdoc', 'sd-jwt-vc')),
    algorithm text NOT NULL CHECK (algorithm = 'ES256'),
    sealed_private_key bytea NOT NULL,
    public_jwk text NOT NULL,
    certificate_chain bytea[] CHECK (certificate_chain IS NULL OR cardinality(certificate_chain) BETWEEN 1 AND 10),
    not_before timestamptz,
    not_after timestamptz,
    created_at timestamptz NOT NULL,
    CHECK ((certificate_chain IS NULL) = (not_before IS NULL)
       AND (certificate_chain IS NULL) = (not_after IS NULL)),
    CHECK (not_before IS NULL OR not_before < not_after)
);
```

### 4.7 ファサード（`komainu`）

```rust
impl KomainuBuilder {
    /// 発行者の鍵のストアを有効にする。`key_sealer` が要る。
    pub fn credential_keys(self, config: CredentialKeyConfig) -> Self;
}
impl Komainu {
    pub fn credential_keys(&self) -> Option<&CredentialKeyService>;
}

/// feature `vci`。ストアの現役の鍵で署名する。
pub struct StoreCredentialSigner { /* service, usage */ }
impl StoreCredentialSigner {
    pub fn mdoc(service: CredentialKeyService) -> Self;       // MdocSigner（feature `mso-mdoc`）
    pub fn sd_jwt_vc(service: CredentialKeyService) -> Self;  // CredentialSigner（algorithm は "ES256"）
}
```

`CredentialKeyService` は `Clone`（中身は `Arc`）。`StoreCredentialSigner` を用途と違うトレイトで使ったとき（`mdoc` で作ったものを `CredentialSigner` として、またはその逆）は、署名時に `SignerError`（`credential signing key usage mismatch`）になる。`credential_keys` を呼んで `key_sealer` がないと `BuildError::MissingKeySealer`。ファサードの feature `mso-mdoc = ["vci", "komainu-vci/mso-mdoc"]` を足す。

### 4.8 サーバーの設定と CLI

```toml
[credential_keys]
mdoc_trust_anchors = ""        # IACA 証明書の PEM ファイルのパス。空は未設定
sd_jwt_vc_trust_anchors = ""   # CA 証明書の PEM ファイルのパス
```

環境変数は `KOMAINU_CREDENTIAL_KEYS__MDOC_TRUST_ANCHORS` など。ファイルは CLI の起動時に読み、読めない・PEM として正しくないときは `credential_keys.mdoc_trust_anchors: {理由}` で終了コード 2。

| コマンド | 動作 | 出力 |
|---|---|---|
| `komainu credential-key create --usage <mdoc\|sd-jwt-vc> --subject <DN> [--format text\|json]` | 鍵を作り CSR を出す | text: 1 行目 `kid: {kid}`、続けて CSR の PEM。json: `{"kid": ..., "csr": ...}` |
| `komainu credential-key attach-cert <KID> --chain <FILE>` | 証明書を取り付ける（`-` は標準入力） | `{kid}  {usage}  {status}  not_before=…  not_after=…  subject=…` |
| `komainu credential-key list [--format text\|json]` | 一覧 | text は上と同じ形の行（証明書がなければ `pending_certificate` と `created=…`）、json は `CredentialKeySummary` の配列 |
| `komainu credential-key revoke <KID>` | 行を削除する | `revoked {kid}` |

鍵暗号化鍵は `signing.encryption_key` を共用する。サーバーではこの鍵を設定すると AS の署名鍵も有効になるので、`credential-key` を使うと AS の JWT 署名も有効になる（`docs/getting-started.md` に書く）。`signing.encryption_key` が空なら、どのサブコマンドも DB に接続する前に `Exit::usage("credential keys need signing.encryption_key")`（2）で終わる。終了コードは、`TrustAnchorsNotConfigured`・`InvalidSubject`・`CertificateKeyMismatch`・`CertificateRejected` が 2、`NotFound` が 3、それ以外が 1 である。

## 5. コンポーネント詳細

### 5.1 komainu-jose `x509`

- 責務: CSR の作成と、証明書チェーンの検証。失効の確認と I/O はしない。
- 配置: `crates/jose/src/x509/`（`mod.rs`、`csr.rs`、`validate.rs`、`profile.rs`、`signature.rs`）
- 関連要件: F-6、F-7、F-8、N-4、N-5

#### 振る舞い

- CSR: 主体者名は `x509_cert::name::Name` の `FromStr`（RFC 4514）で読み、読めなければ `InvalidName`。署名は ecdsa-with-SHA256。ES256 以外の鍵は `UnsupportedKey("ES256 only")`。属性は空にする（extensionRequest を入れない。DS の拡張は IACA が決める）。`RequestBuilder` は空でも extensionRequest を入れるので使わず、`x509_cert::request::CertReqInfo` を自分で組み立て、その DER に jose 内部の `p256::ecdsa::SigningKey` で署名して `CertReq` にする。
- チェーンの検証（`validate_chain`）:
  1. `chain` の各証明書を読む（`Malformed`）。末尾から、信頼アンカーと DER が同じものを除く。残りが空なら `Malformed("no end-entity certificate")`。
  2. 末尾の証明書の発行者名と一致する主体者名を持つ信頼アンカーを探す（複数なら署名を検証できる最初のもの）。なければ `UntrustedChain`。
  3. 深さ 0（葉）から順に、次の証明書（最後は信頼アンカー）の公開鍵で署名を検証する（`InvalidSignature(depth)`）。発行者名と主体者名は DER のバイト列で比べる。`signatureAlgorithm` と `tbsCertificate.signature` が違えば `Malformed`。
  4. 各証明書と信頼アンカーの有効期間に `now` が入る（`NotValidAtTime(depth)`、信頼アンカーは depth = チェーンの長さ）。
  5. 深さ 1 以上と信頼アンカー: `basicConstraints` が `cA=TRUE`、`keyUsage` があれば `keyCertSign`、`pathLenConstraint` があればその下の CA の数以下。違えば `Profile(depth, "not a CA")` か `Profile(depth, "path length exceeded")`。
  6. 葉: `basicConstraints cA=TRUE` なら `Profile(0, "end-entity is a CA")`。`keyUsage` がない、または `digitalSignature` がないなら `Profile(0, "digitalSignature is required")`。
  7. どの証明書にも、知らない critical な拡張があれば `Profile(depth, "unknown critical extension")`。知っている拡張は `basicConstraints`、`keyUsage`、`extKeyUsage`、`subjectKeyIdentifier`、`authorityKeyIdentifier`、`subjectAltName`、`issuerAltName`、`cRLDistributionPoints`、`certificatePolicies`、`nameConstraints`（nameConstraints は critical なら未対応として拒む）。
- `MdocDocumentSigner` のプロファイル（チェーンの検証の後、葉と、その発行者である信頼アンカーに対して）:

| 検査 | 文言（`Profile(0, ...)`） |
|---|---|
| チェーンが葉 1 枚（信頼アンカーを除く） | `the document signer must be issued by the IACA directly` |
| v3 | `version must be v3` |
| シリアルが正で 20 バイト以下 | `invalid serial number` |
| `notAfter - notBefore <= 457 日` | `validity exceeds 457 days` |
| 主体者名に `countryName` があり、IACA の `countryName` と同じ | `countryName must match the IACA` |
| `authorityKeyIdentifier` の `keyIdentifier` が IACA の `subjectKeyIdentifier` と同じ | `authorityKeyIdentifier must match the IACA` |
| `subjectKeyIdentifier` がある | `subjectKeyIdentifier is required` |
| `keyUsage` が critical で `digitalSignature` だけ | `keyUsage must be critical digitalSignature only` |
| `extKeyUsage` が critical で `1.0.18013.5.1.2` を含む | `extKeyUsage must include mdlDS` |
| `cRLDistributionPoints` がある | `cRLDistributionPoints is required` |
| `issuerAltName` がある | `issuerAltName is required` |
| 葉の鍵が P-256 | `document signer key must be P-256` |

- 署名アルゴリズム: `ecdsa-with-SHA256/384/512`（1.2.840.10045.4.3.2/3/4）は発行者の鍵の曲線（P-256/384/521）と組み合わせを問わず検証する（ハッシュの値をそのまま prehash として渡す）。`sha256/384/512WithRSAEncryption`（1.2.840.113549.1.1.11/12/13）は RSA 2048 ビット以上。それ以外（RSA-PSS、Ed25519 など）は `UnsupportedAlgorithm(OID)`。

#### 受け入れ条件

- テストの証明書は `TestCa` で実行時に作る。IACA（P-256、P-384、P-521、RSA 3072 の 4 種）と、それぞれが発行した DS（P-256、Annex B どおり）、プロファイル違反の DS（表の各行に 1 つ）、期限切れ、中間 CA つきの SD-JWT VC 用のチェーン。CSR は `openssl req -verify` 相当の検査として、x509-cert で読み戻して署名を自分の公開鍵で検証する（`openssl` が CI にあれば追加で確かめる）。
- 表の各行の違反が、その文言の `Profile` になる。Basic のプロファイルでは同じ証明書が通る（チェーン 1 枚の検査とプロファイル固有の検査を除く）。
- 任意のバイト列の `TrustAnchors::from_der` と `validate_chain` がパニックしない（proptest）。

#### 実装メモ

- `x509-cert` の `builder` feature は `TestCa`（`CertificateBuilder`）で使う。署名器は `p256`/`p384`/`p521` の `ecdsa::SigningKey` と `rsa` の `pkcs1v15::SigningKey`（DER の署名を出すための feature が要るか、実装時に確かめる）。
- 時刻の比較は `x509_cert::time::Time::to_unix_duration` から `OffsetDateTime` を作る。

### 5.2 komainu-mdoc

- 責務: MSO と IssuerSigned の組み立て、署名、読み戻しと整合性の検査。鍵の選択、証明書の信頼、提示はしない。
- 配置: `crates/mdoc/`（`lib.rs`、`builder.rs`、`mso.rs`、`issuer_signed.rs`、`tdate.rs`、`error.rs`、`README.md`、`fuzz/`）
- 関連要件: F-1〜F-5、N-1、N-3、N-5
- 依存: `komainu-cose`、`komainu-jose`、`sha2`、`time`、`rand`、`thiserror`

#### 振る舞い

- `element` で受けた要素を、`prepare` で名前空間ごとにまとめる。IssuerSigned の `nameSpaces` の各配列の要素の順は追加した順にする（マップのキーの順は決定的エンコーディングで決まり、`MobileSecurityObject::value_digests` は `BTreeMap`）。`items()` は名前空間をキーの順、要素を配列の順で返す。要素が 0 なら `Empty`、空の名前空間名・要素名は `EmptyName`、同じ名前空間の同じ要素名は `DuplicateElement`。`signed <= valid_from < valid_until` でなければ `InvalidValidity`。
- digestID: 名前空間ごとに `rand` の OS の乱数から `0..2^31` を引き、重複したら引き直す。random は 32 バイト。
- IssuerSignedItemBytes = `Value::embed(&item)`。digest = `SHA-256(cbor::to_vec(&IssuerSignedItemBytes))`（tag 24 のヘッダーから含む）。
- MSO を `Value` にし、`Value::embed` したもののバイト列を COSE_Sign1 のペイロードにする（`Sign1Builder::new(bytes).unprotected(x5chain つきのヘッダー).unsigned(Algorithm::Es256)`）。
- tdate は秒未満を切り捨てた UTC で `YYYY-MM-DDThh:mm:ssZ`。`ValidityInfo` の各値も `prepare` の時点で切り捨てる。
- `verify(doc_type)`: `issuer_auth` の `x5chain`（非保護ヘッダー）の先頭の鍵で署名を検証、ペイロードを `unembed` して MSO を読む（`version` が `"1.0"`、`digestAlgorithm` が `"SHA-256"`、必須のキーと型）、`docType` を比べる、各 IssuerSignedItemBytes の digest が `valueDigests` の同じ名前空間・digestID にあって一致することを確かめる。MSO の `valueDigests` にあって IssuerSigned にない要素は許す（選択的開示）。
- `from_slice` は `nameSpaces` と `issuerAuth` の 2 つのキーだけを持つマップを読み、各要素が tag 24 のバイト列であることを確かめる。
- `x5chain` がない、または `HeaderMap::x5chain()` が失敗したとき（葉の鍵が P-256 / RSA でないものを含む）は `MdocError::Cose` をそのまま返す。

#### 受け入れ条件

- 2 名前空間・3 要素（tag 1004 の日付、バイト列、入れ子のマップ）で作った IssuerSigned を `to_vec` → `from_slice` → `verify` が通り、`items()` が元の要素を返す。
- digest を手で計算した値（`Sha256::digest(to_vec(embed(item)))`）が MSO の `valueDigests` と一致する。
- 要素の値、random、digestID を 1 つ変えた IssuerSigned、MSO の docType を変えたもの、署名を変えたものが `verify` で失敗する。
- `MobileSecurityObject::to_value` のキーが §4.2 のとおり（`version`、`digestAlgorithm`、`valueDigests`、`deviceKeyInfo`、`docType`、`validityInfo`、任意の `status`）。
- fuzz 対象 `issuer_signed`（`IssuerSigned::from_slice` → `verify`）。

### 5.3 komainu-status-list

`StatusReference::to_cbor` を足す。`Value::Map` に `"status_list"` → `{"idx": Integer(idx), "uri": Text(uri)}`。テストは `to_vec` のバイト列で照合する。

### 5.4 komainu-vci

- 責務: `MdocSigner`、`CredentialData` の mdoc の要素、エンドポイントでの `mso_mdoc` の発行。
- 配置: `crates/vci/src/credential/{signer.rs,data.rs,endpoint.rs}` と、mdoc の発行を分けた `crates/vci/src/credential/mdoc.rs`
- 関連要件: F-13〜F-17

#### 振る舞い

- build（feature `mso-mdoc`）: `mso_mdoc` の構成ごとに、`mdoc_signer` があること、`key_binding` があること（`cryptographic_binding_methods_supported` が空でない）、`credential_signing_alg_values_supported` があればその中に `-7` か `-9`（ESP256、RFC 9864。`issuerAuth` の `alg` は -7 のまま）、proof の `proof_signing_alg_values_supported` が `ES256` だけ、を検査する（エラーは §4.4）。`Configuration` に `Format::MsoMdoc { doctype }` を持たせる。`dc+sd-jwt` の構成だけのときは `mdoc_signer` は要らない。`mdoc_signer` を渡し、`mso_mdoc` の構成がないのはエラーにしない。
- 発行: 構成が `mso_mdoc` なら §4.4 の表でデータを検査し、proof ごとに次を行う。
  1. `signer.begin()`（失敗は 500）。
  2. 葉の `not_before`・`not_after` を読む。`now` が外なら 500。
  3. ValidityInfo を F-14 で決める。
  4. `status_list` があれば `manager.allocate(context)` → `reference.to_cbor()` を `status` にする。実装では、割り当ては `begin()` と有効期間の確認（2、3）の後に遅延で行う（失敗した発行で Status List の枠を使わないため）。
  5. proof の鍵の `p256_coordinates` から kid のない `VerifyingKey` を作り直し、`CoseKey::from_verifying_key` で deviceKey にする（`from_verifying_key` は kid を写すため）。
  6. `IssuerSignedBuilder` → `prepare(chain)` → `signing.sign(to_be_signed)` → `attach_signature`（失敗は 500）。
  7. `base64url（パディングなし）(issuer_signed.to_vec())`。
- 500 は今と同じ `internal()`（本文なし、`tracing::error!` に `Display` だけ）。要素の値はログに出さない。
- `KeySigner` の `MdocSigner`: 鍵が ES256 で `with_x5c` があれば、その鍵とチェーンを返す。なければ `begin` が `SignerError`（`KeySigner needs an ES256 key and an x5c chain for mdoc`）。

#### 受け入れ条件

- `KeySigner`（テストの DS 鍵と証明書）で、pre-authorized の流れから `mso_mdoc` を発行し、応答の Credential を `IssuerSigned::from_slice` → `verify(doctype)` でき、要素、deviceKey（proof の鍵）、validityInfo（F-14 の各場合）、`status`（Status List あり）が期待どおり。
- §4.4 の表の各 500 と、F-16 の各 build エラー。
- バッチ（proof 2 つ）で 2 つの Credential の deviceKey がそれぞれの鍵になる。
- feature `mso-mdoc` なしでは今のテストがそのまま通る（`UnsupportedFormat`）。

### 5.5 発行者の鍵のストア

- 責務: 発行者の鍵の作成、封印しての保存、証明書の取り付けと検査、選択、失効、監査。自動作成とローテーションはしない。
- 配置: `crates/domain/src/credential_key/`、`crates/application/src/credential_key/`（`mod.rs`、`config.rs`、`error.rs`）、`crates/application/src/port/repository.rs`、`crates/application/src/port/store.rs`、`crates/adapter-postgres/src/credential_signing_key.rs` とマイグレーション、`crates/testkit/`
- 関連要件: F-9〜F-12、N-2

#### 振る舞い

- `create`: `subject` を `x509::certificate_signing_request` の前に読めるか確かめ（`InvalidSubject`）、ES256 の鍵を作る。`kid` は JWK サムプリント。秘密鍵（PKCS#8 DER）を `KeySealer` で封印する（AAD は `komainu:credential-key:` に `kid`）。行を挿入し、監査 `credential_key.created`（詳細 `kid`、`usage`）を記録して commit する。CSR の PEM を返す。用途の信頼アンカーが未設定でも作れる（取り付けの時に要る）。
- `attach_certificate`: PEM を `CertificateChain::from_pem` で読み（`CertificateRejected(Malformed)`）、鍵を読み（`NotFound`）、葉の鍵の JWK サムプリントが `kid` と違えば `CertificateKeyMismatch`、用途の信頼アンカーがなければ `TrustAnchorsNotConfigured`、`validate_chain(.., profile, now)`（mdoc は `MdocDocumentSigner`、sd-jwt-vc は `Basic`）が失敗すれば `CertificateRejected`。通れば `ValidatedChain::chain()` と葉の期間を `set_certificate` で保存し、監査 `credential_key.certificate_attached`（`kid`、`usage`、`not_after`）を記録する。まだ有効でない（`not_before > now`）証明書は `validate_chain` で `NotValidAtTime` になるので、検証の時刻は `max(now, 葉の not_before)` にする（未来に有効になる証明書を事前に取り付けられる）。この時刻は IACA と中間 CA の有効期間の検査にも使う（その時点でチェーン全体が有効であることを求める）。キャッシュを捨てる。
- `revoke`: 行を削除（なければ `NotFound`）、監査 `credential_key.revoked`、キャッシュを捨てる。
- `current(usage)`: キャッシュ（用途ごと、60 秒）がなければ一覧を読み、`select_current` で選び、開封して `SigningKey`（`with_kid`）とチェーンを作る。開封の失敗は `Crypto`。`not_after - now < 30 日` なら `tracing::warn!(kid, usage, not_after, "credential signing key certificate expires soon")`。期限は読み込みの時点ではなくキャッシュを返すたびに比べ、`not_after <= now` になったらキャッシュを捨てて読み直す。
- 監査の操作者は呼び出し側が渡す（CLI は `admin`）。
- `select_current` と `status` は domain の純粋関数。

#### 受け入れ条件

- testkit のインメモリと PostgreSQL（`pg-tests`）の両方で、create → attach → current → revoke の流れが通る。
- `kid` の違う証明書、別の IACA の DS、プロファイル違反、信頼アンカー未設定がそれぞれのエラーになる。
- 2 つの鍵（`not_before` が違う）で新しい方が選ばれ、新しい方の `not_before` 前は古い方が選ばれる。期限切れは選ばれない。
- 監査の詳細に秘密が入らない。

### 5.6 サーバーとファサード

- 責務: 設定、CLI、`KomainuBuilder` の口、`StoreCredentialSigner`、例。
- 配置: `crates/komainu/src/{builder.rs,lib.rs,credential_signer.rs}`、`crates/komainu/examples/mdoc_issuance.rs`、`crates/server/src/{config.rs,wiring.rs}`、`crates/server/src/cli/credential_key.rs`
- 関連要件: F-17、F-18

#### 振る舞い

- `KomainuBuilder::credential_keys(config)` があるとき、`build()` が `CredentialKeyService` を作る（`key_sealer` がなければ `MissingKeySealer`）。署名（`signing`）の有効・無効とは独立。
- サーバーの CLI は、`signing.encryption_key` から `AesGcmKeySealer` を作り、`[credential_keys]` の PEM ファイルを読んで `CredentialKeyConfig` を作る。サブコマンドの出力は §4.8。
- 例 `mdoc_issuance.rs`（feature `http`、`std`、`mso-mdoc`、`test-util`）: `TestCa` で IACA と DS をその場で作り、`KeySigner::with_x5c` で `mso_mdoc` の構成（`org.iso.18013.5.1.mDL`）から発行する。ストアの経路は結合テスト（`crates/komainu/tests/`）で、インメモリのストアに `create` → `TestCa::issue_csr` → `attach_certificate` し、`StoreCredentialSigner::mdoc` で同じ構成を通す。
- ファサードは `CredentialKeyConfig`、`CredentialKeyService`、`CredentialKeyUsage`、`CredentialKeyStatus`、`CredentialKeySummary`、`CreatedCredentialKey`、`CredentialKeyError` を再エクスポートし（`SigningKeyService` と同じ場所）、`komainu::jose::x509::TrustAnchors` を使えるようにする（`komainu-jose` を通常の依存にして `pub use komainu_jose as jose;`。サーバーは jose に直接依存しない）。例は `Cargo.toml` の `[[example]] name = "mdoc_issuance"` に `required-features = ["http", "std", "mso-mdoc", "test-util"]` を付ける（結合テスト `credential_keys` も同じ）。CI（`.github/workflows/ci.yml`）には `cargo test -p komainu --features mso-mdoc,test-util` と `cargo clippy -p komainu --all-targets --all-features -- -D warnings` を足した。

#### 受け入れ条件

- `assert_cmd` で `credential-key create`（text と json）、`attach-cert`（成功と各エラーの終了コード）、`list`、`revoke` を確かめる（`pg-tests`）。
- `signing.encryption_key` が空のときの終了コード 2 と文言。
- `StoreCredentialSigner::sd_jwt_vc` で発行した SD-JWT VC のヘッダーに `x5c` があり、`kid` が鍵の `kid`。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
  T2 --> T4
  T3 --> T4
  T1 --> T5
  T4 --> T6
  T5 --> T6
  T6 --> T7
```

### T1. `komainu-jose` の `x509`（CSR とチェーン検証）

- 依存: なし
- 対象: `Cargo.toml`（`p384`、`p521`、`x509-cert` の `builder`）、`crates/jose/Cargo.toml`（feature `test-util`）、`crates/jose/src/x509/`（`test_util.rs` を含む）、`crates/jose/src/x5c.rs`、`crates/jose/src/lib.rs`、`crates/jose/tests/`
- 内容: §4.1、§5.1。F-6、F-7、F-8、N-4、N-5
- 完了条件: §5.1 の受け入れ条件のテストが通る。rustdoc を英語で書く（既存の jose と同じ）
- 検証: `cargo nextest run -p komainu-jose`、`cargo clippy -p komainu-jose --all-targets -- -D warnings`、`cargo test --doc -p komainu-jose`

### T2. `komainu-mdoc` crate

- 依存: T1（`CertificateChain` の期間のアクセサー、テストの `TestCa`）
- 対象: `crates/mdoc/`（新規、`fuzz/` を含む。dev-dependencies に jose の `test-util`）、`Cargo.toml`（members、`exclude` への `crates/mdoc/fuzz`、`komainu-mdoc` の workspace 依存）、`scripts/release.py`
- 内容: §4.2、§5.2。F-1〜F-5、N-1、N-3、N-5
- 完了条件: §5.2 の受け入れ条件のテストが通る。`scripts/release.py` の `ORDER` に入り、`python3 -m unittest discover -s scripts -p 'test_*.py'` が通る
- 検証: `cargo nextest run -p komainu-mdoc`、`cargo clippy -p komainu-mdoc --all-targets -- -D warnings`、`cargo test --doc -p komainu-mdoc`、`cd crates/mdoc/fuzz && cargo check`（fuzz は既存の cose と同じ扱い）

### T3. `StatusReference::to_cbor`

- 依存: なし
- 対象: `crates/status-list/src/manager.rs`
- 内容: §4.3、§5.3。F-15 の一部
- 完了条件: バイト列で照合するテストが通る
- 検証: `cargo nextest run -p komainu-status-list --all-features`

### T4. Credential エンドポイントでの `mso_mdoc` の発行

- 依存: T1、T2、T3
- 対象: `crates/vci/Cargo.toml`（dev-dependencies に jose の `test-util`）、`crates/vci/src/credential/`、`crates/vci/src/lib.rs`、`crates/vci/tests/`
- 内容: §4.4、§5.4。F-13〜F-16、`KeySigner` の `MdocSigner`
- 完了条件: §5.4 の受け入れ条件のテストが通る。`UnsupportedFormat` を期待する既存のテストは `#[cfg(not(feature = "mso-mdoc"))]` にする
- 検証: `cargo nextest run -p komainu-vci --all-features`、`cargo nextest run -p komainu-vci --no-default-features --features credential-endpoint`、`cargo clippy -p komainu-vci --all-targets --all-features -- -D warnings`

### T5. 発行者の鍵のストア（domain、application、Postgres、testkit）

- 依存: T1
- 対象: `crates/domain/src/credential_key/`、`crates/domain/src/lib.rs`、`crates/application/Cargo.toml`（`tracing`）、`crates/application/src/credential_key/`、`crates/application/src/audit.rs`（`AuditKind` に `credential_key.created`、`credential_key.certificate_attached`、`credential_key.revoked`。Postgres の監査の保存で kind の文字列を許す箇所があればそこも）、`crates/application/src/port/{repository.rs,store.rs}`、`crates/application/src/lib.rs`、`crates/adapter-postgres/`（`src/uow.rs`、新しいリポジトリ、マイグレーション `0020_credential_signing_keys.sql`）、`crates/testkit/`（`src/store.rs`、`tests/in_memory_conformance.rs`）
- 内容: §4.5、§4.6、§5.5。F-9〜F-12、N-2
- 完了条件: §5.5 の受け入れ条件のテストが通る（Postgres は `pg-tests`）
- 検証: `cargo nextest run -p komainu-domain -p komainu-application -p komainu-testkit -p komainu-adapter-postgres --features pg-tests`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`

### T6. ファサードとサーバー（`StoreCredentialSigner`、設定、CLI、例）

- 依存: T4、T5
- 対象: `crates/komainu/`（`Cargo.toml` の feature `mso-mdoc` と `test-util`、`komainu-jose` の通常の依存への移動、`[[example]]` の `required-features`、`lib.rs` の `pub use komainu_jose as jose`、`builder.rs`、`lib.rs`、`credential_signer.rs`、`examples/mdoc_issuance.rs`、`tests/`）、`crates/server/`（設定、`cli/credential_key.rs`、`cli/mod.rs`、テスト）
- 内容: §4.7、§4.8、§5.6。F-17、F-18
- 完了条件: §5.6 の受け入れ条件のテストが通る。例が `cargo run -p komainu --example mdoc_issuance --features mso-mdoc,test-util` で動く
- 検証: `cargo nextest run --workspace --features pg-tests`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo test --doc --workspace --features pg-tests`、`cargo fmt --all -- --check`

### T7. 文書、チェックリスト、サイト

- 依存: T6
- 対象: `CHANGELOG.md`、`README.md`（crate の一覧）、`docs/getting-started.md`（`credential-key` の運用）、`docs/releasing.md`（crate の一覧があれば）、`docs/security/iso18013-5.md`（新規）、`docs/security/README.md`、`docs/security/oid4vci.md`（§8、App. A.2 の行を実装済みに）、`docs/security/status-list.md`（§6.3 の mdoc の行）、`docs/design/README.md`（ロードマップ）、本書の状態、`site/src/data/specs.ts`、`crates/vci/README.md`、`crates/jose/README.md`
- 内容: 利用者向けの説明（英語）、ISO/IEC 18013-5 の発行者側のチェックリスト（§8.3.2.1.2.2、§9.1.2.4、Annex B.1.4 の各項目と状態）、サイトの仕様ページ
- 完了条件: 文書が実装と一致し、サイトのビルドとリンクのチェックが通る
- 検証: `cd site && npm ci && npm run build && npm run check:links`

## 7. 未決事項

なし。
