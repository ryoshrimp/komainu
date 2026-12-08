# M2 の統合の起票の候補

| ID | タイトル案 | 本文の要点 | 出どころ（旧文書と節） | ラベル | 記載した新しい節 |
|---|---|---|---|---|---|
| C-core-1 | `/par` の検証の失敗を監査に残すかを決める | `/par` が残す監査は成功（`authorization_request.pushed`）と、クライアント認証の失敗、PKCE の challenge の再利用だけで、`invalid_scope` や `invalid_authorization_details` などの検証の失敗は残さない。残すか、残すならイベントの形をどうするかを決める。PKCE の失敗の監査（#97）と合わせて考える | `rfc9126-par/README.md` §2.2（やらないこと） | `question` | `docs/design/core/par.md`（`POST /par`）、`docs/design/core/README.md` §6 |
| C-core-2 | 管理者が設定した DCR・CIMD クライアントの `require_pushed_authorization_requests` を維持するかを決める | 管理 CLI で DCR・CIMD のクライアントの値を `true` にしても、クライアント自身の RFC 7592 の更新（省略すると `false`）や CIMD の文書の再取得で書き戻される。サーバー全体の `oauth.require_pushed_authorization_requests` なら強制できるが、クライアント単位の強制を管理者の設定として維持するかを決める | `rfc9126-par/README.md` §5（実装で確かめた事実） | `question` | `docs/design/core/par.md`（PAR の必須化）、`docs/design/core/README.md` §6 |
| C-tokens-1 | DPoP の Proof の失敗を監査に残すかを決める | `/token` と `/par` で Proof の検証に失敗しても（`invalid_dpop_proof`、`use_dpop_nonce`）、監査には残さず、メトリクスのエラーコード別の数だけで数える。成功時は `token.issued` と `authorization_request.pushed` が `dpop_jkt` を残す。失敗を残すか、残すならイベントの形をどうするかを決める。PKCE の失敗の監査（#97）、`/par` の検証の失敗（C-core-1）と合わせて考える | `rfc9449-dpop/README.md` §2.2（やらないこと）、`par-dpop-proof/README.md` §2.2（やらないこと） | `question` | `docs/design/tokens/README.md` §2・§4.11・§6 |
