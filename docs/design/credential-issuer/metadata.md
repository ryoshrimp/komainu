# Credential Issuer の役割とメタデータ

- 最終更新: 2026-12-08
- 関連仕様: [OpenID for Verifiable Credential Issuance 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html)（以下 OID4VCI）§12.2 と Appendix A（`dc+sd-jwt`、`mso_mdoc` のメタデータ）、Appendix B.2・B.3（表示と claims の経路）、[RFC 6749 §3.3](https://www.rfc-editor.org/rfc/rfc6749#section-3.3)（scope-token）、[RFC 8414 §3.1](https://www.rfc-editor.org/rfc/rfc8414#section-3.1)（well-known のパスの挿入）
- 関連 crate: `komainu-vci`、`komainu-vc-http`
- 関連する設計書: [credential-issuer](README.md)、[nonce-and-proof.md](nonce-and-proof.md)、[credential-endpoint.md](credential-endpoint.md)、[resource-server §4.4 Protected Resource Metadata](../resource-server/README.md#44-protected-resource-metadata)（識別子の規則の手本）、[metadata（認可サーバーのメタデータ）](../metadata/README.md)、チェックリスト [OpenID4VCI](../../security/oid4vci.md)

Credential Issuer のメタデータ（OID4VCI §12.2）を、型と builder で組み立て、`/.well-known/openid-credential-issuer` で配信する。builder の `build()` がすべての値を検査し、検査済みの値だけが JSON になる。形式は `dc+sd-jwt`（SD-JWT VC）と `mso_mdoc`（mdoc）の 2 つを型で持ち、構成ごとの署名アルゴリズム、鍵の束縛、表示、claims を宣言できる。Issuer を AS の crate に依存しない別の crate（`komainu-vci`）に置く判断は、この文書の設計判断の記録に書く。

## 振る舞いの決定

### 識別子と URL

- Issuer の識別子（`credential_issuer`）と `authorization_servers` の各要素は、https の URL で、正規形（`.`・`..` のセグメントを含まない）、クエリ・フラグメント・ユーザー情報を持たず、パスのセグメントが `:` か `*` で始まらない。開発用に、ホストが `localhost`・`127.0.0.1`・`[::1]` のときだけ http を許す。規則は Protected Resource Metadata の識別子と同じで、依存を増やさないために `komainu-vci` が同じ規則を持つ。出力は受け取った文字列のまま（正規化しない）である。
- エンドポイントの URL は識別子から導き、設定では受けない。パスの末尾の `/` を除いた識別子に、`/credential`、`/nonce`、`/deferred_credential`、`/notification` を付ける。識別子にパスがあれば、その下になる（`https://issuer.example/tenant` なら `https://issuer.example/tenant/credential`）。
- well-known のパスは、識別子のパスが `/` だけなら `/.well-known/openid-credential-issuer`、パスがあるなら `/.well-known/openid-credential-issuer` に識別子のパスをそのまま続ける（`/a/` の末尾の `/` は残す）。識別子が `https://issuer.example/` のとき `/.well-known/openid-credential-issuer/` では答えない。RFC 8414 §3.1 と同じ解釈である。

### メンバーの出どころ

- `credential_endpoint` は常に載せる（OID4VCI §12.2.4 の必須）。`authorization_servers` は `authorization_server` を呼んだ順に出し、1 回も呼ばなければメンバーを出さない（仕様では Issuer 自身が AS の issuer であることを意味する）。AS の issuer が Issuer の識別子と違うなら、必ず呼ぶ。同じ識別子を 2 回渡すとエラーである。
- `nonce_endpoint` は、鍵の束縛（`key_binding`）を持つ構成が 1 つでもあれば載せる。`deferred_credential_endpoint` と `notification_endpoint` は、builder で宣言したときだけ載せる。`batch_credential_issuance` は `batch_size`（2 以上）を宣言したときだけ載せ、1 以下は `build()` が拒む。Credential Request・Response の暗号化のメンバーは [encryption.md](encryption.md)、Key Attestation のメンバーは [key-attestation.md](key-attestation.md#構成とメタデータ) に書く。
- 実装していない機能をメタデータに載せない。宣言するのは、対応するエンドポイントや port を組み立てるときだけである。
- メンバーの順は OID4VCI §12.2.4 の表の順に固定する（`credential_issuer`、`authorization_servers`、`credential_endpoint`、`nonce_endpoint`、`deferred_credential_endpoint`、`notification_endpoint`、`batch_credential_issuance`、`display`、`credential_configurations_supported`）。JSON の意味は変えない。構成のマップは追加した順に出す。
- Issuer と claim の表示の `name` は、仕様では任意だが必須にする。名前のない表示は使い道がないためである。

### Credential の構成

- 構成は ID を持つ。ID は空でなく制御文字を含まず、重複しない。構成が 1 つもなければ `build()` が拒む。`dc+sd-jwt` は `vct`、`mso_mdoc` は `doctype` を必須とし、空か制御文字を含むと拒む。
- `scope` は RFC 6749 の scope-token（空でなく、`%x21 / %x23-5B / %x5D-7E` の文字だけ）に限る。付けなければメンバーを出さない。
- 同じ `scope` を持つ構成どうしは、Credential Type が同じでなければならない。Credential Type は形式と型の値（`dc+sd-jwt` は `vct`、`mso_mdoc` は `doctype`）の組で、型の値が文字列として一致し、形式も同じときに同じとする（正規化はしない）。違うものに同じ `scope` を付けると、`build()` が `ScopeForSeveralCredentialTypes`（`scope` と先の構成の ID、後の構成の ID を持つ）で拒む。構成を追加した順に、ID、重複、構成自身の検査のあとで、それより前の構成の中で `scope` が等しく型が違う最初のものを探す。`scope` のない構成は比べない（`authorization_details` でしか要求できないため）。Credential Type が同じ構成が `scope` を共有するのは許す（`vct` が同じで `claims` や `key_binding` が違う 2 つの `dc+sd-jwt` など）。検査の有効・無効を選ぶ設定はなく、常に効く。`komainu-server` は設定の読み込みで同じ規則を検査する（[server.md](server.md#検査)）。
- `credential_signing_alg_values_supported` は、SD-JWT VC では JOSE のアルゴリズム名、mdoc では COSE の整数で宣言する。形式と合わない値、空のリスト、重複、JOSE のアルゴリズム名として不正な名前（空、`none`、MAC の `HS256`・`HS384`・`HS512`、空白・制御文字・ASCII 以外を含むもの）を拒む。MAC を拒むのは、Appendix F.1 が proof に禁じていて、Credential の署名にも使えないためである。比較は大文字小文字を区別する。
- `key_binding` は、鍵の束縛の方法（SD-JWT VC は `jwk`、mdoc は `cose_key`）と `proof_types_supported` の `jwt`（`proof_signing_alg_values_supported`）を同時に宣言する。渡せるアルゴリズムは komainu が検証できる `ES256` と `RS256` に限り、空のリストと重複も拒む。呼ばなければどちらのメンバーも出ない。
- 表示（`display`）は、Issuer・構成・claim のそれぞれで次を検査する。名前・説明・代替テキストは空でなく制御文字を含まない。`locale` は `-` で区切った各部分が ASCII 英数字 1〜8 文字で、同じリストの中で重複しない（大文字小文字を区別せずに比べ、locale なし同士も重複とみなす）。ロゴと背景画像の URI は scheme が `https` か `data` に限る（`http` を拒む）。色は空と制御文字だけを拒み、CSS の色として正しいかは確かめない。
- claims の `path` は空でなく、mdoc では長さ 2 以上で先頭の 2 要素が名前である。要素は名前（文字列）、配列の添字（非負の整数）、配列の全要素（`null`）のどれか。同じ構成で同じパスを 2 回宣言すると拒む。Appendix B.3 に従い、ある位置までの要素が等しく、その位置の要素の種類が違う（名前と添字、名前と全要素、添字と全要素）2 つのパスも拒む。`["a", 0]` と `["a", 1]` は矛盾でない。
- 検査は `build()` が次の順に行い、最初のエラーを返す。識別子、AS の識別子（追加順）、Issuer の表示、構成が 1 つ以上あること、構成を追加順に（ID、`vct` か `doctype`、`scope`、署名アルゴリズム、鍵の束縛、構成の表示、claims）。表示のリストは、要素を先頭から、フィールドを出力順に検査し、locale の重複を最後に見る。

### 配信

- HTTP の入口は `komainu-vc-http` の `metadata_router` で、`GET`（と `HEAD`）に答える。応答は 200、`Content-Type: application/json;charset=UTF-8`、`Cache-Control: public, max-age=3600`、`Access-Control-Allow-Origin: *`。`HEAD` は同じヘッダーで本文なし、`POST` は 405、別のパスは 404 である。
- 全ロケールの表示を常に返し、`Accept-Language` で絞らない（OID4VCI §12.2.2 が許す）。`Content-Language` も付けない。
- `key_binding` を使う構成があるときは、`nonce_router` も同じアプリに載せる。載せないと、メタデータが答えのない `nonce_endpoint` を広告する。

## 設計判断の記録

### Issuer を AS の crate に依存しない別の crate に置く

- 決めたこと: Credential Issuer は新しい crate `komainu-vci` に置き、AS の crate（domain、application、http）に依存させない。Issuer は OAuth の保護されたリソースにあたり、アクセストークンは `komainu-resource-server` の検証器で確かめる。同じプロセスなら AS 自身の検証器、別のプロセスなら JWT か Introspection の検証器を使う。
- 理由: AS だけを使う利用者に Issuer のコードを入れずに済む。Issuer は同じプロセスの komainu とも、別のプロセスの komainu や他社の AS とも組める。
- 却下した案: 既存の application と http に足す（AS だけの利用者にも入る）。層ごとに 3 crate に分ける（crate が増えるわりに得がない）。`komainu-application` のストアを直接使う（別プロセスや他の AS と組めない）。
- 関連: 現在の crate の分け方（HTTP の入口は `komainu-vc-http`、Postgres は `komainu-vc-postgres`）は [library §5 VC にもアダプター crate を作る](../library/README.md#vc-にもアダプター-crate-を作る)。
- 出どころ: #36、PR #170、#213

### 形式を型で持つ

- 決めたこと: 構成の形式は `dc+sd-jwt` と `mso_mdoc` の 2 つを型で持ち、必須の `vct` と `doctype` を型で強制する。形式の型は `#[non_exhaustive]` にして、後から足せる形にする。
- 理由: HAIP と #37、#38 が使う形式である。
- 却下した案: 任意の JSON（必須項目を検査できない）。型と任意の JSON の併用。
- 出どころ: #36、PR #170

### builder と `build()` の検査

- 決めたこと: メタデータは builder で組み立て、最後の `build()` でまとめて検査する。
- 理由: 項目が多く、相互の検査（ID の重複、パスの矛盾など）を 1 か所にまとめられる。
- 却下した案: メソッドごとに `Result` を返す（Protected Resource Metadata の形。呼ぶ側の `?` が増える）。
- 出どころ: #36、PR #170

### `credential_endpoint` を識別子から導く

- 決めたこと: `credential_endpoint` は識別子から導き、変えられない。ほかのエンドポイントも同じである。
- 理由: AS メタデータがエンドポイントを導くのと同じ形にそろえる。
- 却下した案: 設定で受ける。
- 出どころ: #36、PR #170

### `key_binding` で束縛の方法と proof の種類を同時に宣言する

- 決めたこと: `key_binding` 1 つで、鍵の束縛の方法と `proof_types_supported` の `jwt` を同時に入れる。
- 理由: OID4VCI §12.2.4 の「片方があればもう片方も必須」を型で守る。
- 却下した案: 別々のメソッド。
- 出どころ: #36、PR #170

### JSON を `serde` の `Serialize` で出し、構成のマップを追加順にする

- 決めたこと: `Serialize` で出力し、構成のマップは追加順に書く。
- 理由: `serde_json` の `preserve_order` を足さずに順序を保てる。
- 却下した案: `serde_json::Map`（キーの順が変わる）。
- 出どころ: #36、PR #170

### 配信の範囲を絞る

- 決めたこと: 表示は全ロケールを返し、`Accept-Language` では絞らない。ロゴと背景画像の `http` の URI は拒む。色は CSS として正しいかを確かめない。CORS のプリフライト（`OPTIONS`）には答えない。これは AS メタデータと Protected Resource Metadata と同じ扱いである。応じるかは Credential Issuer の配信について決める（起票予定: C-credential-issuer-3。Protected Resource Metadata については #154 が関連する）。
- 理由: 全ロケールを返すことは §12.2.2 が許す。`http` の画像を拒むのは、ウォレットが平文で画像を取りに行くのを避けるためである。
- 出どころ: #36、PR #170

### メタデータに持たないもの

- 決めたこと: `jwt_vc_json`、`jwt_vc_json-ld`、`ldp_vc` の形式は持たない（起票予定: C-credential-issuer-4）。proof の種類 `di_vp` は持たない（起票予定: C-security-1）。binding method の `did:*` も持たない（起票予定: C-security-2）。署名付きのメタデータ（`signed_metadata`、`application/jwt` の応答）は #203 で扱う。
- 出どころ: #36、PR #170

### 1 つの `scope` を 1 つの Credential Type に限る

- 決めたこと: 同じ `scope` を持つ構成の Credential Type は同じでなければならず、違えば `build()` が常に拒む。`komainu-server` の設定の読み込みも、同じ規則で `[[credential_issuer.configurations]]` を拒む。
- 理由: HAIP 1.0 §4.3 は `scope` の値が特定の Credential Type に対応することを MUST とする。OID4VCI §12.2.4 は `scope` を複数の構成で同じにしてよいとするので、型の違う共有を拒むのは OID4VCI が許す構成の一部を拒むことになる。komainu は HAIP を目標にしており、型の違う共有は 1 つのトークンで別の型の Credential を取れる構成なので、常に拒む。`komainu-server` が自前で同じ規則を検査するのは、メタデータの組み立ての失敗でも起動は止まるが、ほかの設定の誤りと同じく設定ファイルの項目名つきのメッセージで、設定の読み込みの時点で知らせるためである。
- 却下した案: 型が同じ構成の共有まで拒む（OID4VCI が許し、HAIP にも反しない）。検査を切り替える設定を持つ。`vct` と `doctype` の正規化（大文字小文字、末尾の `/`、URL）を行う（文字列の完全一致で比べる）。
- 対応しないもの: `scope` を持つ構成が 1 つもない構成を拒むこと（HAIP 1.0 §4.1 の「すべての構成に `scope`」。運用者に任せ、チェックリストの行は設定したときに満たす扱いのままである）。Credential エンドポイントの `credential_configuration_id` とトークンの `scope` の照合（`insufficient_scope`）、Credential Offer、認可サーバーの `[[scopes]]` の検査は変えない（`[[scopes]]` は Credential Issuer の外の `scope` にも使う）。
- 出どころ: #204、#39、PR #211
