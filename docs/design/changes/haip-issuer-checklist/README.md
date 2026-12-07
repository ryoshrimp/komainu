# HAIP 1.0 発行側の準拠表 設計書

- 状態: レビュー済み
- 最終更新: 2026-12-07
- 関連: [#39](https://github.com/ryoshrimp/komainu/issues/39)（Wallet / Key Attestation と HAIP 1.0 の発行側）、[#38](https://github.com/ryoshrimp/komainu/issues/38)（mdoc の発行と Combined Issuance）、[HAIP 1.0](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html)、[チェックリストの書き方](../../../security/README.md)、[Wallet Attestation のチェックリスト](../../../security/wallet-attestation.md)、[OpenID4VCI のチェックリスト](../../../security/oid4vci.md)、[適合テストの記録](../../../conformance/oid4vci.md)

## 1. 概要

OpenID4VC High Assurance Interoperability Profile（HAIP）1.0 は 2025-12-24 に Final になった。その発行側（Credential Issuer と認可サーバー）の要件を、`docs/security/` の他のチェックリストと同じ形の準拠表 `docs/security/haip.md` にまとめ、komainu が満たしているかを点検する。満たしていない MUST と SHOULD には Issue を作る。

あわせて、#38 の残りの項目「Combined Issuance」を確かめた。Final にも残っているが、§3.2「Additional scenarios」の箇条書き（"Combined Issuance of IETF SD-JWT VC and ISO mdoc"）と §1 の一文（両形式を 1 回の認可で発行できる）だけで、規範的な仕組み（BCP 14 のキーワードを持つ要件）はない。komainu では 1 つのアクセストークンで `dc+sd-jwt` と `mso_mdoc` を続けて発行できる。この変更では、そのことを示す結合テストを足し、準拠表の 1 行にする。

## 2. 要件

### 2.1 利用者と目的

- HAIP に沿った発行者を komainu で作る運用者と、ライブラリーの利用者。どの要件を komainu が満たし、どれを運用者の設定に任せ、どれが未対応かを一覧で知る。
- メンテナー。#39 の「HAIP の発行側の要件を準拠表にして点検する」と、#38 の「Combined Issuance」を閉じるかを判断する材料にする。チェックボックスの更新と Issue のクローズは人が行う。

### 2.2 スコープ

- やること
  - 準拠表 `docs/security/haip.md` を新しく作る（§4「準拠表の契約」）。
  - 準拠表を書く中で見つかった MUST と SHOULD のギャップに、`docs/security/README.md` の規約どおり Issue を作り、行に番号を書く。
  - `wallet-attestation.md` で Issue のない SHOULD・RECOMMENDED の 2 行（§10.4、§10.8）に Issue を作り、行を直す（§4.6）。
  - Combined Issuance の結合テストを `crates/server/tests/credential_issuer.rs` に足す（§5.1）。
  - `docs/security/README.md` の一覧表、`wallet-attestation.md` と `oid4vci.md` の相互リンク、ルートの `README.md`、`CHANGELOG.md`、サイト（`site/src/data/specs.ts`、必要なら `site/src/i18n/doc-headings.ts`）を更新する（§5.3）。
- やらないこと
  - ギャップの修正。ギャップは Issue を作るだけにする（`docs/security/README.md` の Decisions のとおり）。
  - FAPI 2.0 Security Profile 全体の準拠表。HAIP §4 が FAPI 2.0 を参照する部分は、PKCE、PAR、`iss`、DPoP などの既存のチェックリストを指す行にする。
  - OpenID4VP（HAIP §5）、Wallet と Verifier の要件の点検。末尾の 1 行にまとめる。
  - HAIP が固定している SD-JWT VC draft-13 と Token Status List draft-14 への合わせ込み。komainu は新しい draft（SD-JWT VC draft-28、Status List draft-21）に従ったまま、違いを `## Notes` に書く（§4.5）。
  - #38・#39 のチェックボックスの更新、Issue へのコメント、Issue のクローズ。結果は PR 本文に書く。
  - Combined Issuance のための新しい機能（1 回の Credential Request で複数形式を返すなど）。HAIP は求めていない。

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 準拠表が HAIP の発行側の要件を漏れなく持つ | §4.3 の「載せる要件」のすべてに対応する行が `haip.md` にある。各行の `Section` は HAIP の節番号（`§3.2`、`§4.1` など）。末尾の 1 行だけ `—` |
| F-2 | 準拠表が `docs/security/README.md` の書き方に従う | 見出し、導入、箇条書き（Checked on、Keep it current、Design notes、See also）、`Status` の定義、表の列、`Status` の値が README の規約どおり。使う `Status` の値だけを定義している |
| F-3 | 他のチェックリストと重なる行は参照で書く | 重なる行の `Notes` が `See <節> of the [<名前> checklist](<file>.md).` で始まる。`Status` は §4.4 の規則で決める（キーワードが参照先と同じなら参照先の行と同じ） |
| F-4 | ギャップに Issue がある | `Gap (#n)` の行と、MUST・SHOULD の `Partially met` の行（`The rest is tracked by #n.` で終わる）のすべてに、開いた Issue がある。既存の開いた Issue があればそれを使う。#39 は追跡用で、Gap の番号には使わない（§4.6） |
| F-5 | Combined Issuance を 1 回の認可で確かめる | §5.1 のテストで、別々の scope（`pid` と `mdl`）を 1 回の認可で得たアクセストークンで、`pid` の Credential Request が `dc+sd-jwt`、`mdl` が `mso_mdoc` の Credential を 200 で返す。`authorization_details` 2 件で得たトークンでも、それぞれの `credential_identifier` で同じく 2 つの形式が返る |
| F-6 | 一覧と相互リンクが新しい準拠表を指す | `docs/security/README.md` の表、`wallet-attestation.md` と `oid4vci.md` の `See also`、ルート `README.md`、サイトの仕様一覧に HAIP がある。リンクチェックとサイトのビルドが通る |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | リンク | `docs/security/*.md` の相対リンクとアンカーがすべて解決する | `python3 -I scripts/check_md_links.py docs/security/*.md` が何も出さず 0 で終わる |
| N-2 | サイト | サイトがビルドでき、リンク切れがない | `cd site && npm ci && npm run build && npm run check:links` |
| N-3 | 既存の検査 | CLAUDE.md の確認コマンドが通る | `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo nextest run --workspace --features pg-tests`、`cargo test --doc --workspace --features pg-tests` |

### 2.5 前提と制約

- 対象は HAIP 1.0 の基本 URL（`https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html`）。§1.2 のとおり、基本 URL は errata を含む最新の版で、引用には基本 URL が勧められている。Final として承認された本文は `-final.html` にある。2026-12-07 の時点で両者に違いはない（Status: Final、Published: 24 December 2025）。
- 準拠表は英語で書く（CLAUDE.md の「文書の言語」）。Issue は日本語で書く（`docs/security/README.md`）。
- 規約は [CLAUDE.md](../../../../CLAUDE.md) と [docs/security/README.md](../../../security/README.md) に従う。README の書き方と食い違う場合は README を優先する。
- コードへのリンクはファイル単位で、行番号を付けない（README の `Notes` の規約）。

## 3. 全体構成

| コンポーネント | 責務 | 配置 | 詳細 |
|---|---|---|---|
| 準拠表 | HAIP の発行側の要件と komainu の対応 | `docs/security/haip.md` | 本書 §4 |
| ギャップの Issue | 満たしていない MUST・SHOULD の追跡 | GitHub Issues | 本書 §4.6 |
| Combined Issuance のテスト | 1 回の認可で 2 つの形式を発行できることの証拠 | `crates/server/tests/credential_issuer.rs` | 本書 §5.1 |
| 一覧・相互リンク・サイト | 新しい準拠表への入り口 | `docs/security/README.md` ほか | 本書 §5.3 |

### 3.1 技術選定

該当なし（文書と既存のテストハーネスへのテストの追加だけ）。

### 3.2 主要な流れ

1. T1 で Combined Issuance のテストを足す。テスト名は準拠表の §3.2 の行で引く。
2. T2 で HAIP の本文を節ごとに読み、§4.3 の要件ごとにコードと既存のチェックリストを確かめて行を書く。ギャップは既存の Issue を探し、なければ作る。
3. T3 で一覧、README、CHANGELOG、サイトを更新する。

## 4. 準拠表の契約

### 4.1 ファイルと見出し

- ファイル: `docs/security/haip.md`
- 見出し: `# HAIP 1.0 checklist`
- 導入: 仕様へのリンクと斜体の正式名（*OpenID4VC High Assurance Interoperability Profile 1.0*）、何を定めるかの一文（OpenID4VCI と OpenID4VP を、SD-JWT VC と mdoc について、高い保証が要る場面向けに絞り込むプロファイル）、「このページは **Credential Issuer** と、その **authorization server** にかかわる要件を挙げ、komainu が満たすかを書く」という一文。続けて、対象外（OpenID4VP、Wallet、Verifier の要件、FAPI 2.0 全体）と、追跡 Issue が #39 であることを書く。
- 箇条書き:
  - `Checked on`: `2026-12-07, against the code at the commit that adds this file.`（作業日がずれたら、その日付）
  - `Keep it current`: README の決まり文句
  - `Design notes`: この設計書 `../design/changes/haip-issuer-checklist/README.md`
  - `See also`: [Wallet Attestation](wallet-attestation.md)、[OpenID4VCI](oid4vci.md)、[RFC 9126](rfc9126.md)、[RFC 9449](rfc9449.md)、[RFC 7636](rfc7636.md)、[RFC 9207](rfc9207.md)、[RFC 8414](rfc8414.md)、[SD-JWT VC](sd-jwt-vc.md)、[Token Status List](status-list.md)、[ISO/IEC 18013-5](iso18013-5.md) の各チェックリスト。README の書式（``the [RFC 9449 checklist](rfc9449.md)``）で書く。
- `Status` の定義: 表で使う値だけを、README の「Status」の表の意味で定義する。

### 4.2 表

`| Section | Requirement | Status | Notes |`。各列の書き方は README の「Columns」に従う。

- `Section`: HAIP の節（`§4.1`）。HAIP が他の仕様を参照する要件は、HAIP の節を書く（参照先は `Requirement` か `Notes` に書く）。
- `Requirement`: キーワードを先頭に（`MUST: ...`）。キーワードのない §3.2 の Combined Issuance は `Scenario (no keyword): ...` とする。
- 行の順序: HAIP の節の順。同じ節の中は本文の順。
- 同じ節の行が参照先に複数あるとき（wallet-attestation.md の `HAIP §4.4.1` の行など）は、`See <節> (<Requirement の要約>) of the [...]` のように要約を添えて、どの行かを一意にする。
- 末尾の 1 行: `| — | Wallet and Verifier requirements not listed above, and OpenID4VP (§5) | Not applicable | ... |`。`Notes` には、含めた節（§4.1 の画像形式、§4.5.1 の Wallet の Key Attestation 対応、§5、§6.1.1.1、§7 の Verifier と Wallet の検証、§11.1 など）を一文で書く。

### 4.3 載せる要件

HAIP の本文から、発行側（Credential Issuer、認可サーバー、両者を含む「all entities」）に向けた BCP 14 のキーワードを持つ要件を、すべて 1 行ずつ載せる。次は 2026-12-07 に本文から拾った一覧で、行の最低限の集合とする。書くときに本文を読み直し、漏れていれば足す（この一覧を本文より優先しない）。

| 節 | キーワード | 要件（要約） | 主に確かめる場所 |
|---|---|---|---|
| §3 | MUST | 実装するフローの要件と、フローによらない節の要件をすべて満たす | 表全体の結論。`Notes` は「この表の行による」 |
| §3 | MUST | フローごとに §6 のクレデンシャルのプロファイル（SD-JWT VC か mdoc）を 1 つ以上サポートする | `komainu-vci` の `dc+sd-jwt` と `mso_mdoc` |
| §3.2 | なし | Combined Issuance（SD-JWT VC と mdoc を 1 回の認可で発行する） | §5.1 のテスト |
| §4 | MUST | 認可コードフローをサポートする | rfc6749.md |
| §4 | MUST / SHOULD | SD-JWT VC か mdoc の少なくとも一方をサポートする（どちらが要るかはエコシステムが決める SHOULD） | `komainu-vci` |
| §4 | MUST | FAPI 2.0 Security Profile の当てはまる規定に従う。PKCE（`S256`）、PAR（当てはまる場合）、認可応答の `iss` を含む | rfc7636.md、rfc9126.md、rfc9207.md、§4.5 の `### FAPI 2.0` |
| §4 | MUST | 送信者制約に DPoP をサポートする。Nonce Endpoint などからの `DPoP-Nonce` を扱う | rfc9449.md、`komainu-vci` の Nonce Endpoint |
| §4 | MUST | Issuer 起点のフローをサポートするなら、OpenID4VCI §4.1 の Credential Offer を使う | oid4vci.md の §4.1 の行 |
| §4 | MUST | バッチ発行のサポートを `batch_credential_issuance` の有無で示す | `komainu-vci` の `metadata.rs` |
| §4.1 | MUST | 認可サーバーが RFC 8414 のメタデータをサポートする | rfc8414.md |
| §4.1 | MUST | Credential Issuer が OpenID4VCI §12.2.2 のメタデータの取得をサポートする | oid4vci.md |
| §4.1 | MUST | メタデータのすべての Credential Configuration に `scope` がある | ビルダーの `CredentialConfiguration::scope`（任意）と、`komainu-server` の `[[credential_issuer.configurations]]` の `scope`（既定で空）。必須でなければ `Met when configured` |
| §4.1 | MUST（条件付き） | エコシステムが TLS 以上の発行者認証を求めるとき、署名付き Credential Issuer Metadata（OpenID4VCI §11.2.3）をサポートし、`x5c` で鍵を解決し、`x5c` にトラストアンカーを入れず、署名証明書は自己署名でない | `komainu-vci` に署名付き Credential Issuer Metadata があるか（`crates/http/src/metadata.rs` の `signed_metadata` は RFC 8414 の AS メタデータのもので、これとは別）。oid4vci.md の §12.2.3 の行 |
| §4.1 | MUST | 鍵の結び付けを求める Configuration があるなら、`nonce_endpoint` をメタデータに入れる | `metadata.rs`（`has_key_binding` で入る） |
| §4.2 | MUST | Credential Offer で `authorization_code` グラントをサポートする | oid4vci.md、`komainu credential-offer create` |
| §4.2 | MUST | Credential Offer の対象を Wallet が `scope` で要求できるように、Issuer が `scope` の値を示す | §4.1 の `scope` の行と同じ根拠 |
| §4.2 | MAY | `haip-vci://` の URI スキームをサポートする | `komainu-vci` の `offer/uri.rs`（`haip-vci` の文字列はない。任意のスキームを渡せるか、`komainu credential-offer create` で選べるかを確かめる。例は `crates/vci/tests/offer.rs`） |
| §4.2 | MUST | 同一端末と別端末の両方の Credential Offer をサポートする | Offer の URI と QR コード、`credential_offer_uri` |
| §4.3 | MUST | `scope` で Credential Type を伝え、1 つの `scope` の値が 1 つの Credential Type に対応する | 設定の検査（同じ `scope` を複数の Configuration に付けられるか） |
| §4.3 | MUST（Wallet） | PAR のエンドポイントで、トークンエンドポイントと同じ規則でクライアント認証する | `Not applicable`（Wallet の要件）。`Notes` に、komainu の `/par` が `/token` と同じクライアント認証を受け付けることを書く |
| §4.4 | RECOMMENDED | Credential の更新にリフレッシュトークンを使う | rfc6749.md、refresh-token-rotation の設計 |
| §4.4 | SHOULD / NOT RECOMMENDED | リフレッシュトークンを使える期間を考える。元の発行から 1 年を超える更新は勧めない | `komainu-server` の `[oauth]` の `refresh_token_ttl_secs`、`refresh_token_max_lifetime_secs` |
| §4.4.1 | MUST | Issuer が PAR とトークンエンドポイントでクライアント認証を求める | wallet-attestation.md の HAIP §4.4.1 の行 |
| §4.4.1 | SHOULD | エコシステムが OpenID4VCI 付録 E を求める | wallet-attestation.md |
| §4.4.1 | MUST | 付録 E の Wallet Attestation の `x5c` に署名証明書（とトラストアンカーを除くチェーン）を入れる | wallet-attestation.md |
| §4.4.1 | MUST NOT / MUST | Attestation を Issuer をまたいで使い回さない、インスタンス固有の識別子を入れない、`sub` は同じ種類のウォレットで共通 | wallet-attestation.md |
| §4.4.1 | MUST | PAR の `client_id` が Client Attestation の `sub` と一致する | wallet-attestation.md |
| §4.5.1 | SHOULD | エコシステムが付録 D の Key Attestation（`jwt` proof の `key_attestation` と proof type `attestation`）を求める | oid4vci.md の付録 D の行 |
| §4.5.1 | MUST（Wallet・KSP） | Key Attestation の署名を検証する公開鍵が `x5c` にある | oid4vci.md、`key_attestation.rs` |
| §4.5.1 | MUST NOT（Wallet・KSP） | Key Attestation の `x5c` にトラストアンカーがない | wallet-attestation.md の HAIP §4.5.1 の行（末尾のトラストアンカーは落として受け入れる） |
| §4.5.1 | MUST NOT（Wallet・KSP） | Key Attestation の署名証明書が自己署名でない | チェーンの検証で自己署名の末端を拒否するか |
| §4.5.1 | SHOULD | バッチ発行で鍵の結び付けを求めるとき、Credential Request のすべての鍵を 1 つの Key Attestation で証明する | `attestation` proof type の扱い |
| §5.3.1 | MAY / MUST | mdoc に MSO の失効の仕組みを入れるなら、ISO/IEC 18013-5 の仕組みを使う | iso18013-5.md、status-list.md |
| §6.1 | MUST / MAY | SD-JWT の compact serialization をサポートする（JSON serialization は MAY） | rfc9901.md |
| §6.1 | RECOMMENDED / MUST | 有効期間を限るのが推奨で、限るときは `exp` か `status`（または両方）を使う | sd-jwt-vc.md、status-list.md |
| §6.1 | MUST | `cnf` は SD-JWT VC の定義に従い、鍵の結び付けを求める Configuration では `jwk` を入れる | sd-jwt-vc.md、rfc7800.md |
| §6.1 | MUST | `status` があれば Token Status List の `status_list` を入れる | status-list.md |
| §6.1 | MUST / MUST NOT | Status List Token の検証鍵を `x5c` に入れ、トラストアンカーを入れず、署名証明書は自己署名でない | `komainu-status-list` の署名（`x5c` を付けるか） |
| §6.1 | MUST | Credential ごとに一意で予測できない Status List のインデックスを使う | status-list.md（ランダムで再利用しない割り当て） |
| §6.1 | SHOULD（注） | 検証状態と身元確認の情報を伝えるなら OIDF ekyc-ida の構文を使う | `CredentialData` が任意のクレームを持てるか |
| §6.1 | MAY（注） | 発行者の付けた主体識別子に `sub` を使える | sd-jwt-vc.md |
| §6.1.1 | MUST / MUST NOT | SD-JWT VC の `x5c` に発行者の署名証明書とチェーンを入れ、トラストアンカーを入れず、署名証明書は自己署名でない | sd-jwt-vc.md、`credential_signing_keys` と `CertificateChain` |
| §7 | MUST | ES256（P-256 と SHA-256。COSE では -7 か -9）をサポートする | `komainu-jose`、`komainu-cose` |
| §7 | MUST | ES256 で Wallet Attestation と PoP、Key Attestation、`jwt` proof を検証する | wallet-attestation.md、oid4vci.md |
| §7 | MAY / SHOULD | 追加の暗号スイートを使うなら、メタデータで示す | `credential_signing_alg_values_supported`、`proof_signing_alg_values_supported`、AS メタデータの `*_alg_values_supported` |
| §8 | MUST | SD-JWT VC と mdoc のダイジェストに SHA-256 をサポートする | rfc9901.md、iso18013-5.md |
| §8 | MAY / SHOULD | 追加のハッシュアルゴリズムを使うなら、メタデータで示す | `_sd_alg`、MSO の `digestAlgorithm` |

キーワードが 2 つある要件（`MAY / MUST` など）は、本文の文が分かれていれば 2 行、1 文なら 1 行にする。

主語が Wallet、KSP（Key Attestation の発行者）、運用者、エコシステムの要件（表の「MUST（Wallet・KSP）」など）は、README の「Which requirements are listed」に合わせ、komainu が強制するか komainu の振る舞いにかかわるものだけを `Not applicable` の行として残し、`Notes` に komainu の振る舞い（受け入れるか、拒否するか）を書く。この規則は §4.4 の参照先の `Status` を写す規則より優先する。komainu がその要件を検証で拒んでいない場合（例: §4.5.1 の自己署名の署名証明書。`crates/jose/src/x509` と `crates/vci/src` に拒む処理は見当たらない）も `Not applicable` のままにし、Issuer が拒むべきかを決める Issue（ラベル `question`、題は `〜を拒むかを決める（HAIP 1.0 §x）`）を作って、`Notes` の末尾に `Whether komainu should refuse it is tracked by #n.` と書く。§4.5.1 の 3 行の期待する `Status` は、`x5c` に公開鍵がある行が `Not applicable`（komainu は `x5c` の末端の鍵で検証する）、トラストアンカーを入れない行が `Not applicable`（komainu は末尾のトラストアンカーを落として受け入れる）、自己署名でない行が `Not applicable`＋決定の Issue。

§6.1 と §6.1.1 の `x5c` の行は、komainu が `x5c` を組み立てる（署名鍵のストアと `CertificateChain`）ので Issuer 側の要件としてコードの事実で判定する。トラストアンカーを入れない、自己署名でないことを komainu が組み立てや `komainu credential-key attach-cert` の検査で保証していれば `Met`、運用者の渡すチェーンの内容しだいなら `Not applicable` にせず `Partially met` とし、`Notes` に `attach-cert` が何を検査し、何を検査しないかを書き、残りに Issue を作る。

### 4.4 Status の決め方

- 判定は README の「Status」の表に従う。HAIP 固有の決まりは次のとおり。
  - 次の項目の優先順位は、上に書いたものが先。§4.3 末尾の相手側の要件の規則は、これらすべてより先。
  - 運用者の設定で満たせる要件（クライアント認証の要求、`scope` の付与、PAR の必須化など）は、HAIP が Issuer に求めているなら `Met when configured` とし（参照先が `Met` でも、HAIP が「必ず要求する」ことを求めるなら設定に頼る点で `Met when configured`）、`Notes` に設定のキーか CLI のオプションを書く。
  - 既存のチェックリストと重なる行（F-3）は、HAIP のキーワードが参照先と同じなら参照先の行と同じ `Status` にする。HAIP がキーワードを強めた行（参照先の MAY が HAIP の MUST、など）は HAIP のキーワードで判定する（例: 署名付き Credential Issuer Metadata は oid4vci.md では `Not implemented` でも、ここでは `Gap (#n)`）。参照先が複数あるときは、いちばん弱い `Status` を使う（強い順に `Met`、`Met when configured`、`Partially met`、`Gap`）。参照先の行が `Not implemented` か `Not applicable` のときは写さず、HAIP のキーワードとコードの事実で判定する。
  - 参照先が `Gap (#n)` で #n が開いていれば同じ番号を使う。#n が閉じていれば、§4.6 のとおり新しい Issue を作り、参照先の行は直さず、そのことを T2 の報告と PR 本文に書く。
  - komainu がライブラリーとして機能を持ち、`komainu-server` が提供しない場合は、ライブラリーで満たせば `Met` とし、`Notes` にそのことを書く（oid4vci.md と同じ扱い）。
  - 条件付きの MUST（§4.1 の署名付きメタデータなど）は、komainu がその機能を持たなければ `Gap (#n)` にする（条件はエコシステムが満たしうるので、`Not applicable` にしない）。
- 判定の根拠は、コード（関数、型、設定キー、テスト名）か、既存のチェックリストの行。推測では `Met` にしない。確かめられないものは `Partially met` にして、何が確かめられていないかを書く。

### 4.5 `## Notes` の小節

次の 3 つを、この順で置く。見出しはこのとおりにする。サイトの見出しの対訳（T3 で `site/src/i18n/doc-headings.ts` に足す）は、`Pinned drafts` → `固定された draft の版`、`Combined Issuance` → `Combined Issuance`、`FAPI 2.0` → `FAPI 2.0` とする。`## Notes` は対訳が既にある。

- `### Pinned drafts`: HAIP §9.4 が固定する SD-JWT VC と Token Status List の版（本文で番号と日付を確かめて書く）と、komainu が従う版（SD-JWT VC draft-28、Token Status List draft-21）。行は komainu の版で判定したこと。HAIP の行に影響する違いがあればその行と違いを書き、なければ「影響する違いは見つからなかった」と書く。適合テストは補助の根拠にとどめる。SD-JWT VC と Status List にかかわるモジュールが通っていることだけを書き、既知の失敗とスキップは [適合テストの記録](../conformance/oid4vci.md) へのリンクで示す（スイートがどの版の draft で検証しているかは記録にないので、版の一致の根拠にはしない）。
- `### Combined Issuance`: Final でも §3.2 の Additional scenarios に残っていること、規範的な仕組みはないこと、komainu では 1 つのアクセストークン（別々の `scope`、または `authorization_details` 2 件）で、Credential Request を形式ごとに送れば両方が発行されること、テスト名。
- `### FAPI 2.0`: HAIP §4 が FAPI 2.0 の当てはまる規定を求めること、HAIP が除く部分（MTLS、OpenID Connect、§7 が FAPI 2.0 §5.4.1 の 1 項を置き換えること）、この表では PKCE、PAR、`iss`、DPoP、クライアント認証、リフレッシュトークンの行で扱い、FAPI 2.0 全体のチェックリストはないこと。

### 4.6 ギャップの Issue

- README の「Gaps and issues」に従い、1 つのギャップに 1 つの Issue を作る。#39 は追跡用の Issue で、Gap の番号には使わない。新しい Issue の本文の末尾に `- トラッキング: #39` と書く。作る前に `gh issue list --state all --search "<keyword>"` で既存の Issue を探す。
- タイトル: すること＋括弧で節（例: `署名付き Credential Issuer Metadata に対応する（HAIP 1.0 §4.1）`）。判断から始めるものは `〜かを決める（HAIP 1.0 §x SHOULD）`。
- 本文: 背景（行、今の振る舞い、キーワードつきの要件）、やること（修正のチェックボックスと、準拠表の行のチェックボックス）、参考（`docs/security/haip.md`、コード、仕様の URL）。日本語で書く。
- ラベル: MUST のギャップは `bug`、SHOULD は `enhancement`、判断は `question`。マイルストーンは付けない。
- 作った Issue の番号と題を、T2 の報告と PR 本文に並べる。
- wallet-attestation.md の規約違反の 2 行も直す（ユーザーの決定）。§10.8（SHOULD、`Partially met`、Issue なし）には `kid` と `jku`、クライアントのメタデータによる Client Attester の鍵の解決の Issue（`enhancement`）を作り、`Notes` を `The rest is tracked by #n.` で終える。§10.4（RECOMMENDED、`Not implemented`、Issue なし）には認可コードなどをクライアントインスタンス鍵に結び付ける Issue（`enhancement`）を作り、`Status` を `Gap (#n)` にする。どちらも本文の末尾に `- トラッキング: #39` と書く。wallet-attestation.md の `Status` の定義に `Gap (#n)` を足し、`Checked on` に再点検の一文（README の「Reviewing」5）を足す。
- `docs/security/README.md` の一覧表の wallet-attestation の行の `Open gaps` は、`#39` を上の 2 つの番号に置き換える。

## 5. コンポーネント詳細

### 5.1 Combined Issuance のテスト

- 配置: `crates/server/tests/credential_issuer.rs`（`e2e` モジュールのハーネスを使う。新しいファイルは作らない）
- テスト名: `combined_issuance_issues_sd_jwt_vc_and_mdoc_from_one_authorization`
- 前提の変更（ハーネス）:
  - 今の `SD_JWT_CONFIGURATION` と `MDOC_CONFIGURATION` はどちらも `scope = "read"` で、HAIP §4.3 の「1 つの `scope` は 1 つの Credential Type」に合わない。このテストでは `scope` が `pid` と `mdl` の Configuration を使う（新しい定数を足すか、既存の定数を文字列置換して使う。既存のテストの振る舞いは変えない）。
  - `komainu-server` は Configuration の `scope` が `[[scopes]]` に定義されていないと起動しない（`crates/server/src/config/credential_issuer.rs`）。テストの設定（`crates/server/tests/common/mod.rs` の `write_config`）は `read` と `write` だけを定義しているので、`Options.extra` に `[[scopes]]` の `pid` と `mdl` を足す。
  - クライアントの `--scope` は今 `read` に固定されている。`Options` に `client` の scope を足し（既定は今と同じ `read`）、このテストでは `client` を `--scope "pid mdl"` で作る。`unbound_client` と `details_client` は `read` のまま変えない。
  - `Issuer::token` は `scope` を `read` に固定している。scope を渡せる版を足す（既存の呼び出しは変えない）。場面 2 は今の `Issuer::token(Some(details))` をそのまま使う（`details_client`、`scope=read`）。`credential_identifier` で選ぶ経路は scope を確かめない（`crates/vci/src/credential/endpoint.rs` の `select`）ので、`authorization_details` の Configuration の scope が `pid`・`mdl` でも発行できる。
- 振る舞い（2 つの場面を 1 つのテストで確かめる）:
  1. scope: 1 回の認可要求で `scope=pid mdl` を求めてアクセストークンを得る。同じトークンと DPoP 鍵で、`credential_configuration_id: "pid"` と `"mdl"` の Credential Request をそれぞれ送る（proof は毎回新しい `c_nonce` で作る）。
  2. `authorization_details`: `openid_credential` の 2 件（`pid` と `mdl`）で 1 回の認可要求を送り、トークン応答の `authorization_details` から 2 つの `credential_identifiers` を取り出す。それぞれの `credential_identifier` で Credential Request を送る。
- 受け入れ条件:
  - どちらの場面でも、`pid` の応答が 200 で、`sd_jwt_payload(..)["vct"]` が `pid` の Configuration の `vct`。
  - どちらの場面でも、`mdl` の応答が 200 で、`e2e_base64` でデコードしたバイト列に `b"1990-01-31"` が入っている（`Issuer::mdoc_claims` の値）。
  - 場面 2 のトークン応答の `authorization_details` が 2 件で、それぞれに `credential_identifiers` が 1 つ以上ある。

### 5.2 準拠表

§4 のとおり。

### 5.3 一覧、相互リンク、README、CHANGELOG、サイト

| ファイル | 変更 |
|---|---|
| `docs/security/README.md` | 一覧表に `| OpenID4VC High Assurance Interoperability Profile 1.0 (HAIP) | [haip.md](haip.md) | Credential issuer and authorization server | <Gap の番号、なければ —> |` を足す。位置は OpenID4VCI の行の後 |
| `docs/security/wallet-attestation.md` | §4.6 の 2 行を直す。`See also` に the [HAIP 1.0 checklist](haip.md) を足す。導入の後の文を `Out of this checklist: the CWT form of a Status List Token and the checks of a resource server. The other items of HAIP are in the [HAIP 1.0 checklist](haip.md), and the tracking issue is #39.` に置き換える |
| `docs/security/oid4vci.md` | `See also` に the [HAIP 1.0 checklist](haip.md) を足す |
| `README.md`（ルート） | 対応する仕様の一覧の、Wallet Attestation の項目の後に、HAIP 1.0 の発行側の項目を 1 つ足す（何をサポートし、何が未対応かを 1〜3 行。チェックリストへのリンク） |
| `CHANGELOG.md` | `[Unreleased]` の `### Added` に、HAIP 1.0 の発行側のチェックリストを 1 項目で書く（既存の項目と同じく `The checklist is [docs/security/haip.md](docs/security/haip.md).` で終える）。テストの追加は利用者に見えないので書かない |
| `site/src/data/specs.ts` | `Verifiable credentials` のグループの `oid4vci` の直後に `id: 'haip'` の項目を足す。`numbers: ['HAIP 1.0']`、`urls` は基本 URL、`title`、`summary`、`plain`（en と ja の 2 段落ずつ。1 段落目は HAIP が何か、2 段落目は komainu が何を満たし、何が Gap か）、`related`（`oid4vci`、`wallet-attestation`、`sd-jwt-vc`、`iso18013-5`）、`guides: []`。`wallet-attestation` の項目の `plain` にある「the other HAIP items ... are not part of it」（ja も）は、他の項目は HAIP のチェックリストにある、という文にし、`related` に `haip` を足す（今は 3 個なので 4 個になる） |
| `site/src/i18n/doc-headings.ts` | §4.5 の 3 つの見出しの対訳を `docs/security/*.md に共通` の後ろに足す。足りなければビルドが失敗する（`docHeading` が例外を投げる） |

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2 --> T3
```

### T1. Combined Issuance のテストを足す

- 依存: なし
- 対象: `crates/server/tests/credential_issuer.rs`
- 内容: §5.1 のテストと、ハーネスの変更（Configuration の scope、クライアントの scope、`Issuer::token` の scope）。F-5
- 完了条件: 新しいテストが通り、既存のテストの振る舞いが変わらない
- 検証: `cargo nextest run -p komainu-server --features pg-tests -E 'binary(credential_issuer)'`（nextest がなければ `cargo test -p komainu-server --features pg-tests --test credential_issuer`）、`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`

### T2. 準拠表を書き、ギャップの Issue を作る

- 依存: T1（テストが通ったことを確かめてから §3.2 の行を `Met` にし、`### Combined Issuance` にテストで確かめた経路を書く）
- 対象: `docs/security/haip.md`（新規）、`docs/security/README.md`、`docs/security/wallet-attestation.md`、`docs/security/oid4vci.md`、GitHub Issues
- 内容: §4 のとおり準拠表を書く。HAIP の本文（基本 URL）を読み直し、§4.3 の一覧に漏れがあれば行を足す。ギャップの Issue を §4.6 のとおり作り、wallet-attestation.md の 2 行を直す。§5.3 の docs/security の 3 ファイルを更新する。F-1〜F-4、F-6 の一部
- 完了条件: F-1〜F-4 を満たす。報告に、作った Issue の一覧（番号、題、ラベル）、§4.3 の各行と `haip.md` の行の対応、本文を読み直して足した行の一覧、閉じた Issue を指す参照先の行（§4.4）があればその一覧を出す
- 検証: `python3 -I scripts/check_md_links.py docs/security/*.md` が何も出さず 0 で終わる。`gh issue view <n>` で各 Issue が開いていて、ラベルが §4.6 のとおり

### T3. README、CHANGELOG、サイトを更新する

- 依存: T2（Gap の番号と見出しが決まってから書く）
- 対象: `README.md`、`CHANGELOG.md`、`site/src/data/specs.ts`、`site/src/i18n/doc-headings.ts`
- 内容: §5.3 の残りの行。F-6
- 完了条件: サイトのビルドとリンクチェックが通る。`site/dist` に `specs/haip` と `ja/specs/haip` のページが生成される
- 検証: `cd site && npm ci && npm run build && npm run check:links`

## 7. 未決事項

なし。
