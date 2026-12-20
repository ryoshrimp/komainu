# Credential 発行の手引きと example `wallet_proofs`（OpenID4VCI 1.0、HAIP 1.0）

- 最終更新: 2026-12-20
- 関連仕様: [OID4VCI 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html)、[HAIP 1.0](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html)
- 関連 crate: `komainu`（example `wallet_proofs`）、`komainu-server`
- 関連する設計書: [credential-issuer](README.md)、[server.md](server.md)、[crates.md](crates.md)、[encryption.md](encryption.md)、[issuance-time.md](issuance-time.md)、[credential-formats 発行者の鍵と証明書](../credential-formats/issuer-keys.md)、[conformance](../conformance/README.md)、[site](../site/README.md)。手本にした手引き: [docs/mcp.md](../../mcp.md)

`komainu-server` で Credential を発行するまでを一続きで読める英語の手引き [docs/credential-issuance.md](../../credential-issuance.md) と、手引きの手順で使うウォレット側の補助 `crates/komainu/examples/wallet_proofs.rs` の設計である。章の中身（コマンド、設定、出力の例）は手引きが正なので、ここには写さない。ここには、手引きが何を扱い何を扱わないか、AS 一般の記述との分担、example の判断、手引きを直すときに守ることを書く。

## 振る舞いの決定

### 手引きの範囲

- 読み手は、`komainu-server` を Credential Issuer として動かす運用者である。ローカルで SD-JWT VC と mDL を発行するところまで試し、そこから HAIP や任意の機能の設定へ進む。ライブラリーとして組み込む人には、入口の節（crate、examples、Pre-Authorized Code）だけを用意する。
- 手順の環境は、ローカルの http（`allow_insecure_http = true`）、Docker の PostgreSQL 16、`cargo build --release` した `komainu`、`openssl` 3 系、`curl`、`jq` である。AS の起動までは getting-started と同じ前提を置き、その節を終えたところから始める。
- 3 つの範囲に分ける。どれに入るかで、書いた人が確かめる強さが違う。手引きを直すときの確かめ方も、この表に従う。

  | 範囲 | 手引きの章 | 確かめ方 |
  |---|---|---|
  | 最初から最後まで通す | 準備、鍵と証明書、設定、クレームの保存、ウォレットの登録、SD-JWT VC の発行、Credential Offer、mDL | 書いた通りにすべてのコマンドを実行して期待どおりの結果を得る |
  | 断片を足して、観測できる値を確かめる | 暗号化、任意の機能（バッチ、Deferred、Notification、Status List、Key Attestation、発行時刻）、HAIP の設定、ライブラリーの節の 2 つの example（`pre_authorized_offer`、`mdoc_issuance`） | 設定の断片は起動してメタデータなどの値を確かめる。Key Attestation と HAIP の断片は、確かめたら設定を戻す。Batch、Deferred、Notification、Status List は残してよい。Status List は発行し直して `credential-status list` に行が出ることで確かめる。2 つの example は実行できることを確かめる |
  | 参照用 | https、Wallet Attestation、CRL など、上のほかの断片 | 適合テストと既存のテストが確かめる |

- 手引きのテスト用 CA は、最初から mdoc の IACA の形（主体者名の `countryName`、`pathlen:0`、`keyUsage`、`subjectKeyIdentifier` など）にし、SD-JWT VC と mDL の両方の署名に使う。mDL を足すときに CA を作り直さないためである。この CA の証明書の `notBefore` は作った時点なので、発行してすぐは [発行時刻](issuance-time.md#署名証明書の有効期間) の前倒しが証明書で頭打ちになり、`iat` の幅が狭くなる。ローカルで試す分には問題ないので、手引きは一文で書くだけにする。
- 暗号化の章は、設定とメタデータに出るところまでを示す。
- ブラウザーでのログインと同意は、URL を開いて `code` をアドレスバーから写す形で書く。書いた人が確かめるときは、curl のクッキーで同じ要求を送ってよい。

### やらないこと

- `komainu-server` の Pre-Authorized Code。サーバーにない（理由は [server.md](server.md#設計判断の記録) の「サーバーで対応しないもの」）。手引きは、そう書いたうえでライブラリーの `pre_authorized_offer` example へ案内する。
- HAIP の構成を手元で端から端まで通すこと（Wallet Attestation、PAR の必須化、https）。その流れは適合テスト（`conformance/vci/run.sh`、[conformance](../conformance/README.md)）が確かめるので、手引きの HAIP の節は設定が読み込まれるところまでにする。
- 本番用の PKI の作り方。手引きの openssl の手順はローカルで試すためのテスト用 CA に限ると明記し、本番では自分の CA を使うと書く。
- 手引きの日本語訳。#246 が扱う。
- 暗号化した Credential Request を作って送ることと、応答の復号。ウォレットやライブラリーの役目だからである（起票予定: C-credential-issuer-2）。

### AS 一般の記述との分担

- DPoP、Wallet Attestation、Rich authorization requests の節は、AS 一般の機能として getting-started に置く。それぞれの末尾から、Credential Issuer での使い方を書いた手引きの章（ウォレットの登録、発行、HAIP）へリンクする。
- 発行者の鍵（`[credential_keys]`、`credential-key`）と Credential Request・Response の暗号化は、手引きに書く。getting-started には `## Issuing Credentials` の節を 1 つだけ置き、`[credential_issuer]` で Credential Issuer になることと手引きへのリンクを書く。
- 手引きは AS の設定の説明が必要なとき、getting-started の節へリンクする（準備、Wallet Attestation など）。

### 手引きを保守するときに守ること

- 見出しは原則として変えない。英語の見出しのアンカーを、README、getting-started、`docs/security/*.md`、サイトが参照している。やむを得ず変えるときは、参照元のアンカーも直す。
- `##` の見出しを変えたら `site/src/lib/guide-sections.ts` を、サイトに出る見出し（`###` を含む）を足すか変えたら `site/src/i18n/doc-headings.ts` を直す。合わないとサイトのビルドが止まる。詳細は [site](../site/README.md)。
- 手順を変えたら、変えた範囲を上の表の確かめ方で確かめる。出力の例とエラーの名前と原因は、実際に起こして得たものだけを載せる。
- コマンドは、読み手がそのまま貼れる形にする。前の手順の出力は shell の変数に入れて次で使う。応答の例は、実際に得た出力を短く切って載せる（秘密や長い値は `...`）。順に試す章では、区切りの確かめ方を `Check:` で始まる一文で書く。
- 手引きの例に本物の秘密を書かない。秘密は環境変数で渡す形にする（`KOMAINU_SIGNING__ENCRYPTION_KEY` など）。
- 文体と見出しの番号の付け方は `docs/mcp.md` に合わせる。

### example `wallet_proofs`

- ウォレット側の鍵、DPoP proof、Credential の proof を作り、受け取った SD-JWT VC の中身を見せる。手引きの curl の手順でウォレットの役を果たすための補助であり、ウォレットの実装ではない。
- コマンドは 5 つで、`key`（ES256 の鍵）、`jwk`（鍵の JWK）、`dpop`、`proof`、`show` である。引数なしで実行すると使い方が出る。手引きは一度ビルドしたバイナリーを使う。
- 鍵は ES256（P-256）だけを扱う。読んだ鍵が ES256 でなければ失敗にする。
- `jwk` は、手引きの暗号化の章で、サーバーの JWK Set に載せる復号鍵（`alg` が `ECDH-ES`、`use` が `enc`）を作るために持つ。`--kid`、`--alg`、`--use` で指定した値だけを足し、値は検査しない。鍵が持つ `use` と `alg` は出さない。秘密の成分 `d` は `--private` を付けたときだけ出す。
- `dpop` の `htu` と `proof` の `aud` は、渡された文字列をそのまま入れる。ウォレットの鍵の JWK は、署名した JWS のヘッダーに埋め込む。
- `show` は署名を検証しない。デコードして見せるだけで、ウォレットが検証する代わりにならないことを、冒頭のコメントと使い方の表示に書く。disclosure は 3 要素のものも 2 要素のものもそのまま出す。末尾の空の要素と Key Binding JWT は無視する。
- 終了コードは、使い方の誤り（引数がない、知らないコマンドやオプション、`--help` を含む）が 2、それ以外の失敗（鍵が読めない、SD-JWT として読めない）が 1 である。
- 引数の解析は手で書く。新しい依存を足さない。
- 配置は facade `komainu` の example で、`required-features = ["std"]`、`test = true` にする。`std` は乱数（`OsSecureRandom`）のために要る。
- README の `Embedding as a library` の examples には載せない。ライブラリーの利用例ではなく、手引きの補助だからである。
- CI では、`cargo clippy --workspace --all-targets` でビルドされ、`cargo nextest run --workspace` でテストが走る。`komainu::jose` の API が変わると、example のビルドかテストが落ちる。

## 設計判断の記録

### ウォレット側の JWT を facade の example で作る

- 決めたこと: ウォレット側の鍵、DPoP proof、Credential の proof は、facade `komainu` の example（`komainu::jose` を使う）で作る。HTTP の部分は手引きの curl で見せる。
- 理由: CI の `clippy --all-targets` でビルドされ、API が変わっても手引きの補助が腐らない。HTTP の中身が手引きから見える。
- 却下した案: shell と openssl（DER の署名の変換が長く、環境差で壊れやすい）、Python（CI で検査されない）、ウォレット一式の example（HTTP の中身が手引きから見えない）。
- 出どころ: #254、PR #255

### 最小構成のウォレットを public クライアントにする

- 決めたこと: 手引きの最小構成は public クライアント（`--type public`、PKCE、DPoP）で通す。
- 理由: 実際のウォレットアプリに近く、curl で秘密を扱わずに済む。
- 却下した案: confidential クライアント（アプリに秘密を持たせる形は現実的でない）。Wallet Attestation は HAIP の章で扱う。
- 出どころ: #254、PR #255

### 主な例を SD-JWT VC、次に mDL にする

- 決めたこと: 最小構成の例は PID 風の SD-JWT VC で、mDL は後の章で足す。
- 理由: SD-JWT VC は証明書のプロファイルが緩く、入口が軽い。
- 却下した案: 最初から両方を並べる、HAIP の構成を既定にする。
- 出どころ: #254、PR #255

### AS 一般の節は getting-started に残す

- 決めたこと: DPoP、Wallet Attestation、Rich authorization requests の節は getting-started に残し、手引きの章へリンクする。発行者の鍵と暗号化の節だけ手引きに置く。
- 理由: DPoP、Wallet Attestation、RAR は AS 一般の機能なので、getting-started を正にする。Credential の発行に固有の説明（発行者の鍵、暗号化）は、手引きを正にする。
- 却下した案: なし
- 出どころ: #254、PR #255

### 手引きの手順は書いた人が実際に動かして確かめる

- 決めたこと: 手引きの手順は、書いた人が実際に動かして確かめる（確かめる範囲は振る舞いの決定の表）。実行して分かった出力の形、エラーの文言、必要な設定は手引きに反映する。
- 理由: 理由の記録はない。
- 却下した案: なし。手引きのコマンドを CI で確かめるかは決めていない（起票予定: C-credential-issuer-1）。
- 出どころ: #254、PR #255
