# 設計書

## 領域
| 領域 | 内容 |
|---|---|
| [core/](core/README.md) 認可サーバーのコア | ドメインモデル、port と adapter、認可コード・クライアントクレデンシャル・リフレッシュトークン、ログイン・同意・セッション、監査、サーバーと管理 CLI |
| [clients/](clients/README.md) クライアント登録と認証 | 動的クライアント登録（RFC 7591 / 7592）、Client ID Metadata Document、登録ポリシーの検査、自己申告のクライアントの画面の警告と認可エラーの保留、JWT アサーション（`private_key_jwt`、`jwt-bearer` グラント、信頼する発行者） |
| [tokens/](tokens/README.md) トークン | アクセストークンの形式（opaque と JWT）、audience と Resource Indicators（RFC 8707）、Introspection（RFC 7662）と JWT 形式の応答（RFC 9701）、失効（RFC 7009） |
| [metadata/](metadata/README.md) 認可サーバーメタデータ | `GET /.well-known/oauth-authorization-server`（RFC 8414）のメンバーと出どころ、運用者が書くメンバー、`signed_metadata`、パスを持つ issuer |
| [keys/](keys/README.md) 署名鍵と JOSE | AS の署名鍵の生成・暗号化保存・ローテーション・`GET /jwks`、グラント種別と認証方式の内部レジストリ、`komainu-jose`（JWS・JWK・JWT） |
| [resource-server/](resource-server/README.md) リソースサーバー | `komainu-resource-server`（`BearerLayer`、JWT と Introspection の検証器）、RFC 9728 のメタデータ、MCP サーバーの example・結合確認・手引き |
| [library/](library/README.md) ライブラリ facade | facade crate `komainu` と `KomainuBuilder`、feature と crate の構成、`ScreenRenderer` による画面の差し替え、`komainu-testkit`、公開順の検証 |

## 運用
- 領域の文書は main の実装の現状を表し、状態欄を持たない
- 新しい機能や変更の設計は `docs/design/changes/<名前>/` に、状態欄（草案／レビュー済み／実装済み）つきで書く
- マイルストーンの区切りで、`changes/` の文書を領域の文書に統合して消す。統合の直前のコミットにタグ `design-docs-<マイルストーン>` を打つ

## ロードマップ
RFC 6749 コアの後に足していく機能の順番。上から順に進める。

| 順番 | 内容 | 状態 |
|---|---|---|
| 済 | トークン失効エンドポイント（RFC 7009）。設計は [tokens §4.6](tokens/README.md#46-失効) | 0.1.0-alpha.2 で実装済み |
| 済 | JOSE クレート `komainu-jose`（JWS / JWK / JWT）。設計は [keys §4.12〜§4.18](keys/README.md#412-komainu-jose-の対象) | 0.1.0-alpha.3 で実装済み |
| 済 | PKCE（RFC 7636）。設計は [core §4.20](core/README.md#420-pkce) | 次のリリースで実装済み（Unreleased） |
| 済 | 認可サーバーメタデータ（RFC 8414）。設計は [metadata](metadata/README.md) | 次のリリースで実装済み（Unreleased） |
| 済 | JWT アサーションによるクライアント認証（`private_key_jwt`）と認可グラント（RFC 7521 / 7523）。設計は [clients §4.11](clients/README.md#411-jwt-アサーション)、[#19](https://github.com/ryoshrimp/komainu/issues/19) | 次のリリースで実装済み（Unreleased） |
| 済 | AS 署名鍵・JWKS・グラントと認証方式の拡張ポイント（[#27](https://github.com/ryoshrimp/komainu/issues/27)）。設計は [keys](keys/README.md) | 次のリリースで実装済み（Unreleased） |
| 済 | 認可応答の `iss` パラメータ（RFC 9207）と `authorization_response_iss_parameter_supported`。設計は [core §4.21](core/README.md#認可応答の-iss) | 次のリリースで実装済み（Unreleased） |
| 済 | ネイティブアプリ対応（RFC 8252）。設計は [core §4.21](core/README.md#リダイレクト-uri-の照合と登録) | 次のリリースで実装済み（Unreleased） |
| 済 | OAuth 2.0 セキュリティ BCP（RFC 9700）の点検と対応。設計は [core §4.21](core/README.md#421-クライアントが動く環境)、[チェックリスト](../security/rfc9700.md) | 次のリリースで実装済み（Unreleased） |
| 済 | ブラウザベースのアプリ対応（RFC 10017）: `/token`・`/revoke` の CORS とリフレッシュトークンの最大寿命。設計は [core §4.21](core/README.md#ブラウザベースのアプリcors)、[チェックリスト](../security/rfc10017.md) | 次のリリースで実装済み（Unreleased） |
| 済 | JWT アクセストークン（RFC 9068）。クライアントごとの形式・audience・署名アルゴリズム。設計は [tokens §4.1](tokens/README.md#41-アクセストークンの形式)、[チェックリスト](../security/rfc9068.md)、[#29](https://github.com/ryoshrimp/komainu/issues/29) | 次のリリースで実装済み（Unreleased） |
| 済 | トークン Introspection（RFC 7662）。`POST /introspect`、クライアントの `introspection_allowed`。設計は [tokens §4.4](tokens/README.md#44-introspection)、[チェックリスト](../security/rfc7662.md)、[#29](https://github.com/ryoshrimp/komainu/issues/29) | 次のリリースで実装済み（Unreleased） |
| 済 | JWT 形式の Introspection 応答（RFC 9701）。クライアントの `introspection_signed_response_alg`、`Accept: application/token-introspection+jwt`。設計は [tokens §4.5](tokens/README.md#45-jwt-形式の-introspection-応答)、[チェックリスト](../security/rfc9701.md)、[#29](https://github.com/ryoshrimp/komainu/issues/29) | 次のリリースで実装済み（Unreleased） |
| 済 | Resource Indicators（RFC 8707）。`resource` による audience の決定、クライアントの `introspection_resources`、Introspection の audience による絞り込み。設計は [tokens §4.2](tokens/README.md#42-audience-と-resource-indicators)、[チェックリスト](../security/rfc8707.md)、[#28](https://github.com/ryoshrimp/komainu/issues/28) | 次のリリースで実装済み（Unreleased） |
| 済 | 動的クライアント登録（RFC 7591 / 7592）。`POST /register`、`GET/PUT/DELETE /register/{client_id}`、初期アクセストークン、software statement、未確認クライアントの表示と、RFC 9700 §4.11.2 のエラー保留。設計は [clients §4.1〜§4.5、§4.8](clients/README.md#41-登録のモードとエンドポイント)、[RFC 7591 チェックリスト](../security/rfc7591.md)、[RFC 7592 チェックリスト](../security/rfc7592.md)、[#30](https://github.com/ryoshrimp/komainu/issues/30) | 次のリリースで実装済み（Unreleased） |
| 済 | Client ID Metadata Document（draft-ietf-oauth-client-id-metadata-document-03）。URL の `client_id`、SSRF 対策付きの文書の取得、`[client_metadata_document]` の設定、AS メタデータの `client_id_metadata_document_supported`。設計は [clients §4.6、§4.7](clients/README.md#46-client-id-metadata-document)、[チェックリスト](../security/client-id-metadata-document.md)、[#30](https://github.com/ryoshrimp/komainu/issues/30) | 次のリリースで実装済み（Unreleased） |
| 済 | リソースサーバー向けの Bearer トークンヘルパー（RFC 6750）。トークンの取り出し、audience の確認、`WWW-Authenticate` の失敗応答と `scope`。設計は [resource-server §4.1〜§4.3](resource-server/README.md#41-トークンの取り出し)、[チェックリスト](../security/rfc6750.md)、[#11](https://github.com/ryoshrimp/komainu/issues/11) | 次のリリースで実装済み（Unreleased） |
| 済 | Protected Resource Metadata（RFC 9728）。設計は [resource-server §4.4](resource-server/README.md#44-protected-resource-metadata)、[チェックリスト](../security/rfc9728.md)、[#30](https://github.com/ryoshrimp/komainu/issues/30) | 次のリリースで実装済み（Unreleased） |
| 済 | リソースサーバー向けの検証器: JWT の手元検証（`JwtVerifier`、RFC 9068）と Introspection での検証（`IntrospectionVerifier`、RFC 7662）。設計は [resource-server §4.5](resource-server/README.md#45-jwt-の手元検証jwtverifier)、[§4.6](resource-server/README.md#46-introspection-での検証introspectionverifier)、[#71](https://github.com/ryoshrimp/komainu/issues/71)、[#70](https://github.com/ryoshrimp/komainu/issues/70) | 次のリリースで実装済み（Unreleased） |
| 済 | MCP の認可仕様との対応: MCP サーバーの example、公式 SDK での結合確認、手引き [docs/mcp.md](../mcp.md)。設計は [resource-server §4.9〜§4.11](resource-server/README.md#49-mcp-サーバーの-example)、[チェックリスト](../security/mcp-authorization.md)、[#88](https://github.com/ryoshrimp/komainu/issues/88) | 次のリリースで実装済み（Unreleased） |
| 済 | Credential Issuer の crate `komainu-vci` と Credential Issuer メタデータ（OpenID4VCI 1.0 §12.2）。設計は [changes/credential-issuer-metadata](changes/credential-issuer-metadata/README.md)、[#36](https://github.com/ryoshrimp/komainu/issues/36) | 次のリリースで実装済み（Unreleased） |
| 済 | OpenID4VCI の Nonce エンドポイントと `jwt` proof の検証（`komainu-vci`、`komainu-jose` の `verify_embedded_jwk`）。設計は [changes/nonce-endpoint-jwt-proof](changes/nonce-endpoint-jwt-proof/README.md)、[#36](https://github.com/ryoshrimp/komainu/issues/36) | 次のリリースで実装済み（Unreleased） |
| 済 | OpenID4VCI の Credential エンドポイント（`komainu-vci` の `CredentialEndpoint`、`dc+sd-jwt` の即時発行）、AS の `openid_credential` と `CredentialDatasets`、`VerifiedToken::authorization_details`、ファサードの feature `vci`。設計は [changes/credential-endpoint](changes/credential-endpoint/README.md)、[#36](https://github.com/ryoshrimp/komainu/issues/36)、[#37](https://github.com/ryoshrimp/komainu/issues/37) | 次のリリースで実装済み（Unreleased） |
| 済 | OpenID4VCI の Pre-Authorized Code グラントと Credential Offer（AS の `pre-authorized_code`・`tx_code`・`issuer_state`、`PreAuthorizationService`、`komainu-vci` の `CredentialOffer`・`CredentialOfferEndpoint`・QR）、拡張ポイントの公開（`ExtensionGrant`、`ExtensionClientAuth`）。設計は [changes/credential-offer-pre-authorized-code](changes/credential-offer-pre-authorized-code/README.md)、[#36](https://github.com/ryoshrimp/komainu/issues/36)、[#151](https://github.com/ryoshrimp/komainu/issues/151) | 次のリリースで実装済み（Unreleased） |
| 済 | Rich Authorization Requests（RFC 9396）。認可要求・トークン要求の `authorization_details`、`AuthorizationDetailsPolicy`、クライアントごとの許可 `type`、同意画面・トークン応答・JWT・Introspection への反映、AS メタデータの `authorization_details_types_supported`。PAR は含まない（[RFC 9126](changes/rfc9126-par/README.md) で別に実装）。設計は [changes/rfc9396-rar](changes/rfc9396-rar/README.md)、[チェックリスト](../security/rfc9396.md)、[#31](https://github.com/ryoshrimp/komainu/issues/31) | 次のリリースで実装済み（Unreleased） |
| 済 | DPoP（RFC 9449）。トークンエンドポイントの Proof 検証と jti の再送防止、DPoP トークン（`cnf.jkt`）、公開クライアントの refresh token の結び付け、任意の DPoP-Nonce、認可要求の `dpop_jkt`、クライアントメタデータ `dpop_bound_access_tokens`、AS メタデータ、`komainu-resource-server` の DPoP モード。PAR は含まない。設計は [changes/rfc9449-dpop](changes/rfc9449-dpop/README.md)、[チェックリスト](../security/rfc9449.md)、[#32](https://github.com/ryoshrimp/komainu/issues/32) | 次のリリースで実装済み（Unreleased） |
| 済 | Pushed Authorization Requests（RFC 9126）。`POST /par`、`/authorize` の `request_uri`（1 回限り）、サーバー全体とクライアントごとの PAR の必須化、AS メタデータの `pushed_authorization_request_endpoint` と `require_pushed_authorization_requests`。JAR は含まない。設計は [changes/rfc9126-par](changes/rfc9126-par/README.md)、[チェックリスト](../security/rfc9126.md) | 次のリリースで実装済み（Unreleased） |
| 済 | Token Status List（draft-ietf-oauth-status-list-21、[#37](https://github.com/ryoshrimp/komainu/issues/37) の一部）。Credential Endpoint が発行した SD-JWT VC を失効・一時停止できるよう、Status Issuer と Status Provider を `komainu-status-list` に実装（Status List の符号化、JWT と CWT の Status List Token、HTTP の配布と Aggregation、インデックスの割り当て、メモリと Postgres の保存）。`komainu-vci` と `komainu` の feature `status-list` が Credential ごとに `status` を書く。Verifier 側、`time` クエリ、状態を変える HTTP の API、AS メタデータは対象外（Unreleased）。設計は [changes/token-status-list](changes/token-status-list/README.md)、チェックリストは [Token Status List](../security/status-list.md) |
| 済 | OpenID4VCI の Deferred Credential エンドポイントと Notification エンドポイント（`komainu-vci` の `deferred_credential_endpoint`・`notification_endpoint`、`CredentialIssuance`、`IssuanceStore`・`InMemoryIssuanceStore`・`PostgresIssuanceStore`、`NotificationHandler`、`komainu-resource-server` の `Authenticated::insufficient_scope`）。Credential Response の暗号化は対象外。設計は [changes/deferred-credential-notification](changes/deferred-credential-notification/README.md)、[#36](https://github.com/ryoshrimp/komainu/issues/36) | 次のリリースで実装済み（Unreleased） |
| 済 | mdoc の MSO の生成と発行者証明書（ISO/IEC 18013-5 の発行者側、[#38](https://github.com/ryoshrimp/komainu/issues/38)）。`komainu-mdoc` が IssuerSignedItem、MSO、`issuerAuth`、IssuerSigned を組み立て、Credential Endpoint が `mso_mdoc` で発行する（MSO に Token Status List の参照も入る）。`komainu-jose` の `x509` が CSR とチェーンの検証（Annex B.1.4 の DS 証明書プロファイルを含む）を、署名鍵ストアが発行者の鍵と証明書の取り付けを受け持ち、サーバーに `komainu credential-key` を足した。DeviceResponse と提示、失効の確認は対象外（Unreleased）。設計は [changes/mdoc-mso](changes/mdoc-mso/README.md)、チェックリストは [ISO/IEC 18013-5](../security/iso18013-5.md) |
| 次 | M2: VC 発行基盤（PAR、DPoP、OpenID4VCI など）。割り当ては [#35](https://github.com/ryoshrimp/komainu/issues/35) | 着手。SD-JWT の発行（RFC 9901）と SD-JWT VC の発行（draft-28、[#37](https://github.com/ryoshrimp/komainu/issues/37) の一部）を実装済み（Unreleased）。設計は [changes/sd-jwt](changes/sd-jwt/README.md)、[changes/sd-jwt-vc](changes/sd-jwt-vc/README.md)、チェックリストは [RFC 9901](../security/rfc9901.md)、[SD-JWT VC](../security/sd-jwt-vc.md)。mdoc の土台として、CBOR と COSE（`komainu-cose`、[#38](https://github.com/ryoshrimp/komainu/issues/38) の一部）を実装済み（Unreleased）。設計は [changes/cbor-cose](changes/cbor-cose/README.md)、チェックリストは [RFC 8949](../security/rfc8949.md)、[RFC 9052 と RFC 9053](../security/rfc9052.md)。OpenID4VCI は Credential Issuer メタデータ、Nonce、Credential エンドポイント、Credential Offer、Pre-Authorized Code、Deferred、Notification まで実装済み（チェックリストは [OpenID4VCI](../security/oid4vci.md)）。`mso_mdoc` の発行は上の行のとおり。残りは暗号化など |
| 未定 | OIDC | 順番は未定 |
| 保留 | SAML 2.0 アサーション（RFC 7522） | 保留。XML 署名の検証が要るため。需要が出たら RFC 7521 の共通部分に足す |

## 旧文書との対応
旧文書はタグ `design-docs-m1` で開ける（`git show design-docs-m1:docs/design/<旧パス>`、または GitHub でタグを選ぶ）。
| 旧文書 | 出どころ | 新しい節 | 参照している開いた Issue |
|---|---|---|---|
| `assertion/` | #19, PR #26 | [clients §4.11 JWT アサーション](clients/README.md#411-jwt-アサーション)、[clients §5 設計判断の記録](clients/README.md#5-設計判断の記録)、[clients §3 構成](clients/README.md#3-構成)、[clients §6 未対応と今後](clients/README.md#6-未対応と今後) | #51, #89, #135 |
| `assertion/README.md` F-4 | #136 | [clients §4.11 JWT アサーション](clients/README.md#411-jwt-アサーション) | #136 |
| `authorization-response-iss/` | #28, PR #52 | [core §4.21 クライアントが動く環境（認可応答の iss）](core/README.md#認可応答の-iss) | |
| `authorization-server/` | PR #1 | [core §1 概要](core/README.md#1-概要)、[core §2 責務と範囲](core/README.md#2-責務と範囲)、[core §3 構成](core/README.md#3-構成)、[core §4 振る舞いの決定](core/README.md#4-振る舞いの決定)、[core §5 設計判断の記録](core/README.md#5-設計判断の記録)、[core §6 未対応と今後](core/README.md#6-未対応と今後) | |
| `authorization-server/README.md` §8 | #35 | [ロードマップ](README.md#ロードマップ) | #35 |
| `authorization-server/README.md` Q-2 | #93 | [core §6 未対応と今後](core/README.md#6-未対応と今後) | #93 |
| `authorization-server/README.md` Q-6 | #94 | [core §6 未対応と今後](core/README.md#6-未対応と今後) | #94 |
| `authorization-server/README.md` Q-7 | #95 | [core §6 未対応と今後](core/README.md#6-未対応と今後) | #95 |
| `authorization-server/README.md` Q-8 | #2 | [core §6 未対応と今後](core/README.md#6-未対応と今後) | #2 |
| `authorization-server/README.md` Q-9 | #96 | [core §6 未対応と今後](core/README.md#6-未対応と今後) | #96 |
| `authorization-server/README.md` Q-10 | #3 | [core §6 未対応と今後](core/README.md#6-未対応と今後) | #3 |
| `authorization-server/application.md` 発行する値の形式と長さ | #134 | [core §4.10 発行する値の形式と長さ](core/README.md#410-発行する値の形式と長さ) | #134 |
| `authorization-server-metadata/` | #23, PR #24 | [metadata §1 概要](metadata/README.md#1-概要)、[metadata §2 責務と範囲](metadata/README.md#2-責務と範囲)、[metadata §3 構成](metadata/README.md#3-構成)、[metadata §4.1 エンドポイントと応答](metadata/README.md#41-エンドポイントと応答)、[metadata §4.2 メンバーと出どころ](metadata/README.md#42-メンバーと出どころ)、[metadata §4.5 パスを持つ issuer](metadata/README.md#45-パスを持つ-issuer)、[metadata §5 設計判断の記録](metadata/README.md#5-設計判断の記録)、[metadata §6 未対応と今後](metadata/README.md#6-未対応と今後) | |
| `authorization-server-metadata-members/` | #23, PR #85 | [metadata §4.3 運用者が書くメンバー](metadata/README.md#43-運用者が書くメンバー)、[metadata §4.4 signed_metadata](metadata/README.md#44-signed_metadata)、[metadata §5 設計判断の記録](metadata/README.md#5-設計判断の記録)、[metadata §6 未対応と今後](metadata/README.md#6-未対応と今後) | #84 |
| `bearer-introspection/` | #70, PR #99 | [resource-server §3 構成](resource-server/README.md#3-構成)、[resource-server §4.6 Introspection での検証](resource-server/README.md#46-introspection-での検証introspectionverifier)、[resource-server §4.7 共通の部品](resource-server/README.md#47-共通の部品)、[resource-server §5 設計判断の記録](resource-server/README.md#5-設計判断の記録)、[resource-server §6 未対応と今後](resource-server/README.md#6-未対応と今後) | |
| `bearer-jwt/` | #71, PR #83 | [resource-server §4.5 JWT の手元検証](resource-server/README.md#45-jwt-の手元検証jwtverifier)、[resource-server §4.7 共通の部品](resource-server/README.md#47-共通の部品)、[resource-server §5 設計判断の記録](resource-server/README.md#5-設計判断の記録) | |
| `bearer-token/` | #11, PR #69 | [resource-server §2 責務と範囲](resource-server/README.md#2-責務と範囲)、[resource-server §4.1 トークンの取り出し](resource-server/README.md#41-トークンの取り出し)、[resource-server §4.2 検証と audience](resource-server/README.md#42-検証と-audience)、[resource-server §4.3 失敗応答](resource-server/README.md#43-失敗応答)、[resource-server §4.8 同一プロセスの検証](resource-server/README.md#48-同一プロセスの検証)、[resource-server §5 設計判断の記録](resource-server/README.md#5-設計判断の記録) | |
| `browser-based-apps/` | #28, #2, PR #60 | [core §4.21 クライアントが動く環境（ブラウザベースのアプリ）](core/README.md#ブラウザベースのアプリcors)、[core §4.21 クライアントが動く環境（リフレッシュトークンの最大寿命）](core/README.md#リフレッシュトークンの最大寿命) | |
| `challenge-scope/` | #100, #88, PR #107 | [resource-server §4.3 失敗応答](resource-server/README.md#43-失敗応答)、[resource-server §5 設計判断の記録](resource-server/README.md#5-設計判断の記録) | |
| `cimd-fetcher-required/` | #79, #30, PR #75, PR #82 | [clients §4.9 ポリシーの設定と検査](clients/README.md#49-ポリシーの設定と検査) | |
| `cimd-localhost-warning/` | #102, PR #108 | [clients §4.8 自己申告のクライアントの画面と認可エラー](clients/README.md#48-自己申告のクライアントの画面と認可エラー) | |
| `client-id-metadata-document/` | #30, PR #75 | [clients §4.6 Client ID Metadata Document](clients/README.md#46-client-id-metadata-document)、[clients §4.7 取得の安全性](clients/README.md#47-取得の安全性)、[clients §4.8 自己申告のクライアントの画面と認可エラー](clients/README.md#48-自己申告のクライアントの画面と認可エラー)、[clients §4.10 監査と保存](clients/README.md#410-監査と保存)、[clients §6 未対応と今後](clients/README.md#6-未対応と今後) | #80, #90, #129 |
| `duration-limits/` | #76, PR #72, PR #75, PR #81 | [core §4.21 クライアントが動く環境（時間の設定の上限）](core/README.md#時間の設定の上限) | |
| `dynamic-client-registration/` | #30, PR #72 | [clients §4.1 登録のモードとエンドポイント](clients/README.md#41-登録のモードとエンドポイント)、[clients §4.2 初期アクセストークン](clients/README.md#42-初期アクセストークン)、[clients §4.3 クライアントメタデータの検証](clients/README.md#43-クライアントメタデータの検証)、[clients §4.4 更新と削除](clients/README.md#44-更新と削除)、[clients §4.5 software statement](clients/README.md#45-software-statement)、[clients §4.8 自己申告のクライアントの画面と認可エラー](clients/README.md#48-自己申告のクライアントの画面と認可エラー)、[clients §4.10 監査と保存](clients/README.md#410-監査と保存) | |
| `framing-and-pkce-reuse/` | #56, #57, PR #86 | [core §4.20 PKCE](core/README.md#420-pkce)、[core §4.21 クライアントが動く環境（画面の埋め込み）](core/README.md#画面の埋め込みframe_ancestors) | |
| `jose/` | PR #16 | [keys §2 責務と範囲](keys/README.md#2-責務と範囲)、[keys §4.12 komainu-jose の対象](keys/README.md#412-komainu-jose-の対象)、[keys §4.13 識別子と型](keys/README.md#413-識別子と型)、[keys §4.14 JWS の検証](keys/README.md#414-jws-の検証)、[keys §4.15 JWT の復号と符号化](keys/README.md#415-jwt-の復号と符号化)、[keys §4.16 鍵の読み込みと JWK](keys/README.md#416-鍵の読み込みと-jwk)、[keys §4.17 エラー](keys/README.md#417-エラー)、[keys §4.18 検証と運用上の注意](keys/README.md#418-検証と運用上の注意)、[keys §5 設計判断の記録](keys/README.md#5-設計判断の記録) | |
| `jose/README.md` U2 | #98 | [keys §6 未対応と今後](keys/README.md#6-未対応と今後) | #98 |
| `jose/README.md` U3 | #98 | [keys §6 未対応と今後](keys/README.md#6-未対応と今後) | #98 |
| `jose/README.md` U6 | #98 | [keys §6 未対応と今後](keys/README.md#6-未対応と今後) | #98 |
| `jwt-access-token-for-dcr-cimd/` | #101, PR #110 | [tokens §4.9 DCR と CIMD のクライアントのポリシー](tokens/README.md#49-dcr-と-cimd-のクライアントのポリシー)、[tokens §5 設計判断の記録](tokens/README.md#5-設計判断の記録) | |
| `jwt-access-tokens/` | #29, PR #61 | [tokens §4.1 アクセストークンの形式](tokens/README.md#41-アクセストークンの形式)、[tokens §4.3 失効と JWT](tokens/README.md#43-失効と-jwt)、[tokens §4.8 運用](tokens/README.md#48-運用)、[tokens §5 設計判断の記録](tokens/README.md#5-設計判断の記録) | |
| `jwt-bearer-mark-used/` | #115, #30, PR #123 | [clients §5 jwt-bearer でも使用を記録する（mark_used）](clients/README.md#jwt-bearer-でも使用を記録するmark_used) | |
| `jwt-introspection-response/` | #29, PR #65 | [tokens §4.5 JWT 形式の Introspection 応答](tokens/README.md#45-jwt-形式の-introspection-応答)、[tokens §4.7 メタデータ](tokens/README.md#47-メタデータ)、[tokens §5 設計判断の記録](tokens/README.md#5-設計判断の記録)、[tokens §6 未対応と今後](tokens/README.md#6-未対応と今後) | |
| `library-facade/` | PR #6 | [library §1 概要](library/README.md#1-概要)、[library §2 責務と範囲](library/README.md#2-責務と範囲)、[library §3 構成](library/README.md#3-構成)、[library §4.1 builder と組み立て](library/README.md#41-builder-と組み立て)、[library §4.2 画面の差し替え](library/README.md#42-画面の差し替え)、[library §4.3 HttpConfig と CSP](library/README.md#43-httpconfig-と-csp)、[library §4.4 公開上の API の形](library/README.md#44-公開上の-api-の形)、[library §4.5 testkit](library/README.md#45-testkit)、[library §5 設計判断の記録](library/README.md#5-設計判断の記録)、[library §6 未対応と今後](library/README.md#6-未対応と今後) | |
| `library-facade/README.md` Q-5 | #92 | [library §6 未対応と今後](library/README.md#6-未対応と今後) | #92 |
| `library-facade/README.md` Q-6 | #92 | [library §6 未対応と今後](library/README.md#6-未対応と今後) | #92 |
| `mcp-authorization/` | #88, #70, #80, PR #106 | [resource-server §4.9 MCP サーバーの example](resource-server/README.md#49-mcp-サーバーの-example)、[resource-server §4.10 結合確認](resource-server/README.md#410-結合確認)、[resource-server §4.11 手引き docs/mcp.md](resource-server/README.md#411-手引き-docsmcpmd)、[resource-server §5 設計判断の記録](resource-server/README.md#5-設計判断の記録)、[resource-server §6 未対応と今後](resource-server/README.md#6-未対応と今後)、[security How a checklist is written](../security/README.md#how-a-checklist-is-written) | |
| `native-apps/` | #28, PR #54 | [core §4.21 クライアントが動く環境（リダイレクト URI の照合と登録）](core/README.md#リダイレクト-uri-の照合と登録) | |
| `pkce/` | PR #21 | [core §4.20 PKCE](core/README.md#420-pkce) | |
| `pkce/README.md` U-3 | #97 | [core §6 未対応と今後](core/README.md#6-未対応と今後) | #97 |
| `policy-access-token-audiences-validation/` | #109, #101, PR #112 | [clients §4.9 ポリシーの設定と検査](clients/README.md#49-ポリシーの設定と検査) | |
| `private-use-redirect-schemes/` | #103, PR #122 | [core §4.21 クライアントが動く環境（リダイレクト URI の照合と登録）](core/README.md#リダイレクト-uri-の照合と登録) | |
| `protected-resource-metadata/` | #30, PR #73 | [resource-server §4.4 Protected Resource Metadata](resource-server/README.md#44-protected-resource-metadata)、[resource-server §5 設計判断の記録](resource-server/README.md#5-設計判断の記録)、[resource-server §6 未対応と今後](resource-server/README.md#6-未対応と今後) | |
| `rename-adapter-reqwest/` | #114, #87, #35, PR #124 | [library §1 概要](library/README.md#1-概要)、[library §3 構成](library/README.md#3-構成)、[library §4.6 公開の順序の検証](library/README.md#46-公開の順序の検証)、[library §5 設計判断の記録](library/README.md#5-設計判断の記録) | |
| `resource-indicators/` | #28, PR #68 | [tokens §4.2 audience と Resource Indicators](tokens/README.md#42-audience-と-resource-indicators)、[tokens §4.4 Introspection](tokens/README.md#44-introspection)、[tokens §4.8 運用](tokens/README.md#48-運用)、[tokens §5 設計判断の記録](tokens/README.md#5-設計判断の記録)、[tokens §6 未対応と今後](tokens/README.md#6-未対応と今後) | #67 |
| `resource-server-crate/` | #113, PR #125 | [resource-server §1 概要](resource-server/README.md#1-概要)、[resource-server §2 責務と範囲](resource-server/README.md#2-責務と範囲)、[resource-server §3 構成](resource-server/README.md#3-構成)、[resource-server §5 設計判断の記録](resource-server/README.md#5-設計判断の記録) | |
| `security-bcp/` | #28, PR #58 | [core §4.21 クライアントが動く環境（リダイレクト URI の照合と登録）](core/README.md#リダイレクト-uri-の照合と登録)、[core §4.21 クライアントが動く環境（リダイレクトの状態コード）](core/README.md#リダイレクトの状態コード)、[security How a checklist is written](../security/README.md#how-a-checklist-is-written) | |
| `signing-keys/` | #27, PR #49 | [keys §1 概要](keys/README.md#1-概要)、[keys §2 責務と範囲](keys/README.md#2-責務と範囲)、[keys §3 構成](keys/README.md#3-構成)、[keys §4.1 署名を有効にする条件](keys/README.md#41-署名を有効にする条件)、[keys §4.2 鍵の状態と寿命](keys/README.md#42-鍵の状態と寿命)、[keys §4.3 鍵の生成と保存](keys/README.md#43-鍵の生成と保存)、[keys §4.4 複数のサーバーでの排他](keys/README.md#44-複数のサーバーでの排他)、[keys §4.5 署名器のキャッシュ](keys/README.md#45-署名器のキャッシュ)、[keys §4.6 GET /jwks](keys/README.md#46-get-jwks)、[keys §4.7 CLI](keys/README.md#47-cli)、[keys §4.8 監査](keys/README.md#48-監査)、[keys §4.9 サーバーの設定と鍵暗号化鍵](keys/README.md#49-サーバーの設定と鍵暗号化鍵)、[keys §4.10 ライブラリの組み込み](keys/README.md#410-ライブラリの組み込み)、[keys §4.11 グラント種別とクライアント認証方式のレジストリ](keys/README.md#411-グラント種別とクライアント認証方式のレジストリ)、[keys §5 設計判断の記録](keys/README.md#5-設計判断の記録) | |
| `signing-keys/README.md` §2.2 | #91 | [keys §6 未対応と今後](keys/README.md#6-未対応と今後) | #91 |
| `signing-keys/README.md` §3.3 | #91 | [keys §4.9 サーバーの設定と鍵暗号化鍵](keys/README.md#49-サーバーの設定と鍵暗号化鍵)、[keys §6 未対応と今後](keys/README.md#6-未対応と今後) | #91 |
| `spec-checklists/` | #121, #35, PR #138 | [security How a checklist is written](../security/README.md#how-a-checklist-is-written)、[security Reviewing the checklists](../security/README.md#reviewing-the-checklists)、[security Decisions](../security/README.md#decisions) | |
| `token-introspection/` | #29, PR #64 | [tokens §4.4 Introspection](tokens/README.md#44-introspection)、[tokens §4.7 メタデータ](tokens/README.md#47-メタデータ)、[tokens §5 設計判断の記録](tokens/README.md#5-設計判断の記録) | |
| `token-revocation/` | PR #13 | [tokens §4.6 失効](tokens/README.md#46-失効)、[tokens §5 設計判断の記録](tokens/README.md#5-設計判断の記録) | |
| `token-revocation/README.md` U-1 | #92 | [tokens §6 未対応と今後](tokens/README.md#6-未対応と今後) | #92 |
| `changes/consolidate-design-docs/` | #111 | [運用](README.md#運用) | |
