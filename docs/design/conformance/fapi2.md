# conformance: FAPI 2.0 Security Profile の環境

- 最終更新: 2026-12-11
- 関連仕様: [FAPI 2.0 Security Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html)、[RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)（DPoP）、[RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)（Introspection）、OpenID Foundation conformance suite `release-v5.3.5`（`fapi2-security-profile-final-test-plan`）
- 関連 crate: `komainu-server`（テストの対象）、`komainu-resource-server`（example `fapi_resource_server`）
- 関連する設計書: [conformance の設計](README.md)、[FAPI モードの設計](../changes/fapi2-mode/README.md)、[resource-server の設計](../resource-server/README.md)、チェックリスト [FAPI 2.0 Security Profile](../../security/fapi2-security-profile.md)

komainu-server を、スイートの FAPI 2.0 Security Profile の認可サーバー向けプランに向けて走らせる。スイートが FAPI クライアント役になり、komainu-server が認可サーバー、`komainu-resource-server` の example `fapi_resource_server` がリソースサーバーになる。環境は `conformance/fapi2/`、ワークフローは `.github/workflows/conformance-fapi2.yml`、英語の手順書は [docs/conformance/fapi2.md](../../conformance/fapi2.md) にある。手順と結果はそちらが正で、ここには決めた理由を書く。枠（compose、`run.sh`、想定ファイル、ブラウザ操作）は [vci の環境](README.md#41-環境と実行)と同じで、共通の部品は `conformance/common/` にある。

## 振る舞いの決定

- **バリアント**: `openid=plain_oauth`、`client_auth_type=private_key_jwt`、`sender_constrain=dpop`、`fapi_profile=plain_fapi` の 1 プラン。`fapi_request_method` と `fapi_response_mode` はプランが固定する。komainu は mTLS、OpenID Connect、JAR、JARM に対応していないので、`mtls`、`openid_connect`、Message Signing のプランは走らせない。ディスカバリは RFC 8414 のメタデータを使う。
- **リソースサーバー**: `komainu-resource-server` の example `fapi_resource_server`（`IntrospectionVerifier`、`DpopMode::Required`）を Caddy の `https://komainu.test/resource*` に置く。TLS の葉と名前を vci と同じにできる。scope は確かめない。スイートが scope 不足の否定系を試さないため。
- **Introspection を選んだ理由**: 毎回 komainu に問い合わせるので、認可コードの再利用による取り消しが次の要求に反映され、`attempt-reuse-authorization-code-after-one-second` を実際に試せる。JWT の手元検証だと取り消しが `exp` まで見えず、そのモジュールが `WARNING` になる。
- **Introspection の宛先**: `resource` サービスを `network_mode: "service:komainu"` にし、`http://127.0.0.1:8080/introspect` に送る。`komainu-resource-server` は `https` かループバックの `http` しか受けないので、ループバックなら本体も example の HTTP クライアントも変えずに済む。
- **クライアント**: `security_profile = "fapi2"` の `private_key_jwt`（ES256）が 2 つ（スイートの `client` と `client2`）。DPoP 束縛、PAR の必須、ES256 はプロファイルが付ける。同意を拒否するモジュールのため `--skip-consent` は付けない。
- **想定ファイル**: [4.4](README.md#44-想定する失敗とスキップ)と同じ基準。ただし fapi2 はプランが 1 つなので、「4 プランすべてで起きるもの」という条件は当てはまらない。想定するスキップは 2 つで、`...ensure-holder-of-key-required-at-non-alias-token-endpoint`（この組み合わせでは TLS クライアント証明書を使わないため、スイートが飛ばす）と `...ensure-signed-client-assertion-with-RS256-fails`（クライアントの鍵が PS256 のときだけ走る。komainu の FAPI クライアントは ES256 だけ）。失敗と警告はない。
- **ブラウザ操作**: vci の `plans/haip.json` と同じ 3 タスクと、同じ 5 モジュールの `override`。`REVIEW` になるのは `par-attempt-reuse-request_uri`、`par-attempt-to-use-expired-request_uri`、`par-attempt-to-use-request_uri-for-different-client` の 3 つで、komainu のエラーページを取り込むためである。`run-test-plan.py` は `REVIEW` を想定外と数えない。
- **ワークフロー**: 手動と週 1 回（月曜 04:00 UTC。vci の 03:00 とずらす）。必須チェックに入れず、権限は `contents: read` だけ。
- **結果**: 47 モジュールで、`PASSED` 42、`REVIEW` 3、想定どおりの `SKIPPED` 2、`FAILED` と `WARNING` は 0。komainu の不足が原因の失敗はなく、Issue は作っていない。スイートの集計行は「ran 48 test modules」と出るが、モジュールは 47 である。

## 未対応

- mTLS のバリアント（#40）。komainu が mTLS に対応したら足す。
