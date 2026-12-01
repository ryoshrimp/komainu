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
| C-metadata-1 | メタデータの `max-age` を設定できるようにするか、エンドポイントを無効にできるようにするかを決める | 今は `Cache-Control: public, max-age=3600` 固定で、エンドポイントは常に提供する。運用で変えたい要望があるかを見て決める | `authorization-server-metadata/README.md` U-3、§2.2（やらないこと） | question | metadata §2、§6 |
| C-metadata-2 | メタデータの言語タグ付きメンバー（`service_documentation#ja` など）に対応するかを決める | RFC 8414 §2 の言語タグ付きメンバーに対応しておらず、運用者が書くメンバーは言語を一つだけ持つ | `authorization-server-metadata-members/README.md` §2.2（やらないこと） | question | metadata §2、§6 |
| C-metadata-3 | `signed_metadata` の署名アルゴリズムの個別選択と `exp` の付与を決める | 署名アルゴリズムは `[signing].algorithms` の先頭で、`exp` と `aud` はつけない | `authorization-server-metadata-members/README.md` §2.2（やらないこと） | question | metadata §6 |
| C-keys-1 | 外部の KMS / HSM で秘密鍵を封印する `KeySealer` を用意するかを決める | `KeySealer` の port を差し替えれば対応できる形だが、実装は AES-256-GCM の `AesGcmKeySealer` だけである。#91 の「外部 KMS / HSM（`KeySealer` の差し替え）との関係」と一部重なる | `signing-keys/README.md` §2.2（やらないこと） | question | keys §2、§6 |
| C-keys-2 | `GrantHandler` と `ClientAuthMethod` の拡張ポイントをライブラリ利用者へ公開するかを決める | 今は `pub(crate)` で、利用者は独自のグラント種別や認証方式を足せない | `signing-keys/extension-points.md` 方針（公開は後で決める） | question | keys §2、§6 |
| C-resource-server-1 | AS が JWT 形式の Introspection 応答を出せる（#29。既定の設定で 500 になる不具合は #118）ので、RS の `IntrospectionVerifier` でも RFC 9701 の応答を受けるかを決める | 今は JSON の応答だけを受ける。JWT の応答を受けると JWT 検証の鍵のキャッシュを重ねて持つことになる | `bearer-introspection/README.md` §2.2（やらないこと） | question | resource-server §2、§6 |
| C-resource-server-2 | Introspection の RS のクライアント認証に `private_key_jwt` を足すか、`introspection_endpoint_auth_methods_supported` で方式を選ぶかを決める | 今は `client_secret_basic`（既定）と `client_secret_post` を設定で選ぶ。`private_key_jwt` は RS の鍵管理が増える。必要なら `ClientAuthMethod` に足せる | `bearer-introspection/README.md` §2.2（やらないこと） | question | resource-server §2、§6 |
| C-resource-server-3 | Protected Resource Metadata の配信で CORS プリフライト（OPTIONS）に応じるかを決める | ブラウザー上の MCP クライアント向けの要望。今は GET だけを 200 で返し、`Access-Control-Allow-Origin: *` を付け、OPTIONS は 405 | `protected-resource-metadata/README.md` §2.2（やらないこと） | question | resource-server §2、§6 |
| C-library-1 | Hydra 型のログイン・同意の委譲をライブラリ利用者に提供するかを決める | 今は `ResourceOwnerAuthenticator`（ID とパスワードの検証）の差し替えだけである。委譲は規模が大きく、OIDC Core（#34）の設計の前に決める。リダイレクト型の外部 IdP は C-core-3 で扱う | `library-facade/README.md` Q-1 | question | library §2、§6 |
| C-library-2 | 組み込み利用者向けに ops エンドポイント（`/healthz`、`/readyz`、`/metrics`）と定期削除ジョブを facade で出すかを決める | 今は `komainu-server` の内部にだけある。組み込み利用者は `Komainu::maintenance()` の `check_ready` と `purge_expired` を自分で呼び、メトリクスは `metrics` crate の記録を自前の exporter で出す | `library-facade/README.md` Q-2 | question | library §2、§4.1、§6 |
| C-library-3 | 同梱画面の多言語化の方針を決める | 今の `DefaultScreens` は英語だけで、翻訳は `ScreenRenderer` の実装で行う。翻訳の仕組みや翻訳済みの画面を同梱すると、保守する範囲が増える | `library-facade/README.md` Q-3 | question | library §2、§6 |
