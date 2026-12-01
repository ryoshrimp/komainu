# 起票の候補

統合中に見つけた、Issue として起票する候補の一覧。

| ID | タイトル案 | 本文の要点 | 出どころ（旧文書と節） | ラベル | 記載した新しい節 |
|---|---|---|---|---|---|
| C-core-1 | ddd-toolkit の次の破壊的変更の版への追従方針を決める | 今は crates.io の 0.5 を使う。次の破壊的変更の版（0.6 以降）が出たときに、ドメイン層だけを直すか、いつ追従するかを決める | `authorization-server/README.md` Q-1 | question | core §6 |
| C-core-3 | 外部 IdP へのリダイレクト型の認証を認証 port でどう扱うかを決める | `ResourceOwnerAuthenticator` はユーザー名とパスワードの検証だけを表す。SAML や OIDC のリダイレクト型を足すとき、port の形をどう広げるかを決める（OIDC の着手前に） | `authorization-server/README.md` Q-4 | question | core §6 |
| C-core-4 | 管理用の REST API と画面を用意するかを決める | 管理は CLI だけである。RFC 7591 の対応が済んだ今、運用者向けの管理 API や画面を足すかを決める | `authorization-server/README.md` §2.2（やらないこと） | question | core §2、§6 |
| C-core-5 | OIDC 対応のときの機密クライアントの PKCE の扱いを決める | 今はすべてのクライアントに PKCE（S256）を求める。OIDC で `nonce` を使う機密クライアントに PKCE を免除するかを、OIDC の着手前に決める | `pkce/README.md` U-1 | question | core §6 |
| C-core-6 | 公開クライアントと機密クライアントで別のリフレッシュトークンの方針を持たせるかを決める（RFC 10017 §6.3.2.3 MAY） | 今は TTL と最大寿命が全クライアント共通。公開クライアントだけ短くする設定を足すかを決める | `browser-based-apps/README.md` §2.2、§3.1 | question | core §6 |
| C-tokens-1 | アクセストークンの有効期間をクライアントごとに持たせるかを決める | 今は全クライアントで `access_token_ttl` が共通。クライアントごとに変えられる項目を足すかを決める | `jwt-access-tokens/README.md` §2.2（やらないこと） | question | tokens §2、§6 |
| C-tokens-2 | JWT アクセストークンと JWT 形式の Introspection 応答の暗号化（JWE）に対応するかを決める | RFC 9701 §6 の `introspection_encrypted_response_alg` / `enc` に対応せず、トークンも応答も署名だけである。`komainu-jose` に JWE がないため、対応するなら JWE の実装が要る | `jwt-access-tokens/README.md` と `jwt-introspection-response/README.md` §2.2（やらないこと） | question | tokens §2、§6 |
| C-tokens-3 | resource に応じて scope を縮小するかを決める | Introspection の `scope` の絞り込み（#67）とは別に、トークン発行時に resource ごとの scope へ縮小（downscoping）するかを決める。今は認可した scope のままである | `resource-indicators/README.md` §2.2（やらないこと） | question | tokens §2、§6 |
