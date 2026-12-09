# SD-JWT

- 最終更新: 2026-12-08
- 関連仕様: [RFC 9901](https://www.rfc-editor.org/rfc/rfc9901)（SD-JWT）、[RFC 6901](https://www.rfc-editor.org/rfc/rfc6901)（JSON Pointer）、[RFC 7800](https://www.rfc-editor.org/rfc/rfc7800)（`cnf`）
- 関連 crate: `komainu-sd-jwt`、`komainu-jose`
- 関連する設計書: [credential-formats](README.md)、[SD-JWT VC（`sd-jwt-vc.md`）](sd-jwt-vc.md)、[keys §4.14 JWS の検証](../keys/README.md#414-jws-の検証)、チェックリスト [RFC 9901](../../security/rfc9901.md)

`komainu-sd-jwt` は RFC 9901 の SD-JWT を Issuer の立場で作る。呼び出し側はクレームの JSON と、選択的開示にする箇所の JSON Pointer（RFC 6901）を渡す。crate は Disclosure を作って digest に置き換え、署名前のペイロードを返す。署名は `komainu-jose` の `SigningKey` でその場で行うか、署名鍵のストアなど外で署名した JWS を付け戻す。

## 振る舞いの決定

### 開示する箇所の指定と処理の順

- 開示にする箇所は JSON Pointer の一覧で指す。オブジェクトのプロパティも配列の要素も、入れ子の中も同じ書き方で指せる。Pointer の解釈は crate の中で行い、`~0`・`~1` のエスケープの誤りと、Pointer の書式の誤りと、指す値がないことを別のエラーにする。
- Pointer は長い順（深いものが先）に処理する。子を先に Disclosure にして、親の Disclosure の値の中に子の digest を入れる（RFC 9901 §4.2.6 の再帰的な Disclosure）。間の祖先を開示にしない場合（`/a/b/c` と `/a`、`/a/b` は開示にしない）や、配列の要素の中のオブジェクト（`/arr/0/x` と `/arr/0`）でも、それぞれの `_sd` はちょうど 1 回だけ確定する。
- オブジェクトのプロパティは、親からキーを取り除き、`[salt, name, value]` の Disclosure に置き換える。配列の要素は、`[salt, value]` の Disclosure にして、その要素を `{"...": "<digest>"}` に置き換える。配列の添字は変わらないので、同じ配列の別の Pointer に影響しない。
- Disclosure は、JSON を compact にして UTF-8 のバイト列にし、base64url（パディングなし）にしたものである。digest は、その base64url 文字列の SHA-256 を base64url（パディングなし）にしたものである。ペイロードの直下に `_sd_alg: "sha-256"` をいつも入れる（`_sd` が 1 つもなくても入れる）。
- Compact Serialization は `<JWS>~<D1>~…~<Dn>~` で、末尾の `~` を省かない（RFC 9901 §4）。Disclosure が 0 個なら `<JWS>~` になる。

### 入力の検査

- クレームがオブジェクトでないもの、クレームの中（入れ子を含む）に `_sd`・`...`・`_sd_alg` という名前のキーがあるもの、`holder_key` を渡したのに `cnf` がすでにあるもの、Pointer が空（ルート）・書式の誤り・値がない・重複するものを拒む。
- 検証に要るクレーム（RFC 9901 §9.7）は開示にできない。先頭のトークンが `iss`・`exp`・`nbf`・`cnf` の Pointer は深さに関わらず拒む。`aud` は、`aud` が配列で Pointer が `/aud/<添字>` のときだけ開示にできる（`/aud` 全体、配列でない `aud`、要素より深い Pointer は拒む）。この検査は Pointer の指す値の有無の検査より先に行うので、`cnf` がなくても `/cnf/jwk` は拒む。
- エラーの表示と `Debug` に、クレームの値とソルトを出さない（RFC 9901 §10.2）。出すのは Pointer とクレームの名前だけである。

### ソルトとデコイ

- ソルトは OS の暗号論的乱数の 128 ビットを base64url（パディングなし、22 文字）にしたもので、Disclosure ごとに独立に作る。
- `_sd` を持つオブジェクトには、既定で 1〜3 個のデコイの digest を入れる。デコイは 32 バイトの乱数を base64url にした文字列の SHA-256 を base64url にしたもので、Disclosure の digest と同じ関数で作る。デコイの数は `Decoys` で変えられ、入れないこともできる。下限が上限より大きい指定は拒む。`_sd` の候補がないオブジェクトには、`_sd` もデコイも入れない。
- `_sd` の digest は辞書順に並べる。元のクレームの順が漏れない。

### 署名

- 署名は 2 つの口で受ける。`komainu-jose` の `SigningKey` で署名するときは、`SignOptions` で `typ` を指定する。外で署名するときは、署名前のペイロードを渡して得た Compact JWS を付け戻す。付け戻すとき、JWS が 3 つに分かれること、`alg` が `komainu-jose` の対応するものであること、ペイロードが署名前のものと一致することだけを確かめる。署名そのものは検証しない（鍵を持たないため）。
- `komainu-jose` の署名は RS256 と ES256 だけである。RFC 9901 §9.4 の「ハッシュ関数の衝突耐性を署名のハッシュに合わせる」は、どちらも SHA-256 なので `sha-256` で揃う。
- Holder の鍵は `holder_key` で `cnf`（`{"jwk": ...}`）として入れる。`jwk` には鍵の `kid`・`use`・`alg` もそのまま入る。
- `typ`、`iat`・`exp`・`nbf` の値、時刻の丸めやランダム化（RFC 9901 §10.1）は呼び出し側が決める。`SdJwtBuilder` は `typ` を付けない。SD-JWT VC は [`sd-jwt-vc.md`](sd-jwt-vc.md) の `vc` モジュールが `dc+sd-jwt` を固定で付ける。

### 一括発行

- 1 回の `build` が 1 枚を作り、ソルトは毎回新しく作る。同じクレームの複数の Credential は、呼び出し側が回数ぶん `build` を呼んで作る（RFC 9901 §10.1 の batch の扱いは呼び出し側）。

## 設計判断の記録

### SD-JWT を `komainu-jose` と別の crate にする

- 決めたこと: `komainu-sd-jwt` を専用の crate にする。
- 理由: SD-JWT は JOSE の上に載る別の仕様で、SD-JWT VC と KB-JWT の検証が続く。`komainu-jose` を小さく保てる。
- 却下した案: `komainu-jose` のモジュールにする（crate は増えないが、JOSE の crate に JOSE 以外の仕様が混ざる）。
- 出どころ: #37、PR #168

### 開示する箇所を JSON Pointer の一覧で指す

- 決めたこと: 開示する箇所は JSON Pointer の一覧で渡し、Pointer の解釈は crate の中で行う（`serde_json::Value::pointer` は使わない）。
- 理由: クレームの JSON をそのまま渡せ、配列の要素も入れ子も 1 つの書き方で指せる。標準で、呼び出し側の設定ファイルにも書ける。`Value::pointer` は書式の誤りと値がないことを区別しないので、エスケープの解釈と書式の誤りを区別したエラーにするために自前で解釈する。
- 却下した案: 型付きのツリー（`SdValue` などで JSON を組み直す。表現力は同じだが既存の JSON を変換する手間が要る）、ビルダーのメソッドの入れ子。
- 出どころ: #37、PR #168

### 署名を `SigningKey` で行う口と、外の JWS を付け戻す口の 2 つにする

- 決めたこと: `SigningKey` で署名する `sign` と、外で署名した JWS を付け戻す `attach` の 2 つにする。
- 理由: 認可サーバーの鍵は暗号化されて `SigningKeyService` の外に出ないので、ペイロードを渡して JWS を受け取る形が要る。
- 却下した案: `SigningKey` だけを受ける（認可サーバーの鍵で署名できない）、署名関数のクロージャーを受ける（エラー型が呼び出し側ごとに違って扱いにくい）。
- 出どころ: #37、PR #168

### ハッシュは SHA-256 だけにする

- 決めたこと: `_sd_alg` は `sha-256` だけを出す。乱数は `komainu-jose` の鍵生成と同じ OS の暗号論的乱数を使う。
- 理由: SHA-256 は RFC 9901 が実装を必須にしていて、`komainu-jose` の署名のハッシュと揃う。
- 却下した案: `sha-384` などの選択肢（必要になるまで足さない）、乱数源を呼び出し側から渡す（テスト以外に使い道がない）。
- 出どころ: #37、PR #168

### 対象は Issuer の側だけにする

- 決めたこと: Holder 側（Disclosure の選択、Key Binding JWT の作成）と Verifier 側（SD-JWT と KB-JWT の検証）は持たない。JWS JSON Serialization（RFC 9901 §8）は出さず、Compact Serialization だけを出す。配列の要素へのデコイ（RFC 9901 §4.2.5 の MAY）は入れない。チェックリストでは Holder と Verifier の要件を最後の 1 行で `Not applicable` にまとめる。
- 出どころ: #37、PR #168

### 呼び出し側が決めるものはチェックリストで `Not applicable` にする

- 決めたこと: `typ` の選択、時刻の丸め、一括発行ごとの鍵、鍵の公開、Credential の保存と転送路（RFC 9901 §9.8、§9.11、§10.1〜§10.3）は呼び出し側の責任とし、チェックリストで `Not applicable` にして crate がしていること（`typ` を通す、`Debug` に値を出さない）を書く。条件によって入らないクレームの有無を隠すためのデコイ（§10.4）も `Not applicable` にし、crate は `_sd` を持つオブジェクトにだけデコイを入れる。
- 理由: §10.4 は、どのクレームが条件つきかを知っているのが呼び出し側であるため。
- 出どころ: #37、PR #168
