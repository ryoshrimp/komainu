// docs の英語の見出しを、日本語ページで表示するときの対訳表。
// 本文は英語のままで、見出し（h2〜h4 と表の題名）だけを置き換える。
// キーは Markdown の見出しをプレーンテキストにしたもの。id は英語の見出しから作るので、アンカーは変わらない。
// docs に見出しを足したり、見出しを書き換えたりしたら、ここにも足す。足りないとビルドが失敗する。
import type { Lang } from './index';

const ja: Record<string, string> = {
  // README.md、docs/getting-started.md
  'Dynamic client registration': '動的クライアント登録',
  'Client ID metadata documents': 'Client ID Metadata Document',
  'A signed JWT answer': '署名付き JWT のレスポンス',
  'An encrypted JWT answer': '暗号化した JWT のレスポンス',
  'Encrypted access tokens': '暗号化したアクセストークン',

  // docs/credential-issuance.md
  '2. Before you start': '2. 始める前に',
  '3. Issuer keys and certificates': '3. 発行者の鍵と証明書',
  '4. Configure the Credential Issuer': '4. Credential Issuer を設定する',
  '5. Store the claims': '5. クレームを保存する',
  '6. Register the wallet': '6. ウォレットを登録する',
  '7. Issue a Credential': '7. Credential を発行する',
  '8. Start from a Credential Offer': '8. Credential Offer から始める',
  'Batch issuance': 'バッチ発行',
  'Deferred issuance': '遅延発行',
  Notification: 'Notification',
  'Token Status List': 'Token Status List',
  'Key Attestation': 'Key Attestation',
  'Issuance time': '発行時刻',

  // docs/credential-issuance.md の「10. Encrypt Credential Requests and Responses」の中
  'On the server': 'サーバーで',
  'In a library': 'ライブラリーで',

  // docs/mcp.md
  '1. Overview': '1. 概要',
  '2. Configure komainu for MCP clients': '2. MCP クライアント向けに komainu を設定する',
  '3. Protect your MCP server': '3. MCP サーバーを保護する',
  '4. Choosing a verifier': '4. 検証方法を選ぶ',
  '5. Try it locally': '5. ローカルで試す',
  '6. Known gaps': '6. 未対応の項目',

  // docs/fapi2.md（「1. Overview」と「2. Before you start」は docs/mcp.md と docs/credential-issuance.md のものを共用）
  '3. Register a FAPI client': '3. FAPI クライアントを登録する',
  'Register the resource server': 'リソースサーバーを登録する',
  '4. Get a token': '4. トークンを取得する',
  '5. Set up the proxy for mutual TLS': '5. mTLS 用のプロキシを用意する',
  '6. Authenticate with a certificate': '6. 証明書で認証する',
  'With a certificate from a CA': 'CA が発行した証明書を使う',
  'With a self-signed certificate': '自己署名証明書を使う',
  '7. Certificate-bound access tokens': '7. 証明書に結び付いたアクセストークン',
  '8. Sign the authorization request': '8. 認可リクエストに署名する',
  '9. Sign the authorization response': '9. 認可レスポンスに署名する',
  '10. Sign the introspection response': '10. イントロスペクションのレスポンスに署名する',
  '11. Protect an API': '11. API を保護する',
  'DPoP-bound tokens': 'DPoP に結び付いたトークン',
  'Certificate-bound tokens': '証明書に結び付いたトークン',
  'In your own service': '自前のサービスで',
  '12. Sign HTTP messages': '12. HTTP メッセージに署名する',
  '13. Conformance tests': '13. 適合テスト',

  // docs/security/*.md に共通
  Notes: '補足',
  'Using it': '使い方',
  'Known gaps': '未対応の項目',
  Configuration: '設定',
  'Known limits': '既知の制限',
  Limits: '制限',

  // docs/security/rfc8628.md と rfc10027.md
  'Mitigations of §6.1': '§6.1 の緩和策',
  'Review of the screens and lifetimes': '画面と有効期間の点検',

  // docs/security/haip.md
  'Pinned drafts': '固定された draft の版',
  'Combined Issuance': 'Combined Issuance',
  'FAPI 2.0': 'FAPI 2.0',

  // docs/security/rfc9701.md
  'FAPI 2.0 Message Signing': 'FAPI 2.0 Message Signing',

  // docs/security/fapi2-message-signing.md
  'Requiring signed messages': '署名を必須にする',
  'Conformance suite': '適合テスト',

  // docs/security/fapi2-security-profile.md
  'Per-client profile': 'クライアント単位のプロファイル',
  'Mutual TLS': 'mTLS（相互 TLS）',

  // docs/security/rfc8705.md
  'Receiving the certificate': '証明書の受け取り',
  'Certificate checks': '証明書の検査',
  'Certificate-bound access tokens': '証明書に結び付いたアクセストークン',
  HAIP: 'HAIP',

  // docs/security/mcp-authorization.md
  'Authorization server': '認可サーバー',
  'Resource server': 'リソースサーバー',
  'MCP client': 'MCP クライアント',

  // docs/security/client-id-metadata-document.md
  'Admin: delete and disable': '管理: 削除と無効化',

  // docs/security/rfc10017.md
  'Refresh token lifetime': 'リフレッシュトークンの有効期間',
  CORS: 'CORS',

  // docs/security/rfc7591.md、rfc7592.md
  'What a dynamic client can and cannot be': '動的クライアントの権限と制限',
  'Rate limiting': 'レート制限',
  'Who can use the management endpoint': '管理エンドポイントを使えるクライアント',
  'Lost registration access token': '登録アクセストークンを失った場合',

  // docs/security/rfc7662.md、rfc8707.md、rfc9068.md
  'Registering a resource server': 'リソースサーバーの登録',
  Upgrading: 'アップグレード',
  Revocation: '失効',
  'What a resource server checks': 'リソースサーバーが検証する項目',
  'What the token holds': 'トークンに含まれる内容',

  // docs/security/rfc9700.md
  '§4.16: framing': '§4.16: フレーム内での表示',
  '§2.1.1: constant PKCE challenges': '§2.1.1: 固定値の PKCE チャレンジ',
  '§4.11.2: error redirect before the user is authenticated': '§4.11.2: ユーザー認証前のエラーリダイレクト',
  '§4.14.2: logout': '§4.14.2: ログアウト',
  'Logout and CSRF': 'ログアウトと CSRF',
  '§4.13: forwarded headers': '§4.13: Forwarded ヘッダー',
  'Audience restriction': 'audience の制限',

  // docs/security/status-list.md
  'Compressing the response (§8.2)': 'レスポンスの圧縮（§8.2）',

  // docs/security/jarm.md、rfc9101.md、rfc9126.md、rfc9396.md、rfc9449.md
  'Where komainu is stricter than the RFC': 'komainu が RFC より厳密な点',
  'Where komainu is stricter than the specification': 'komainu が仕様より厳密な点',
  'Single use': '1 回限りの使用',
  'Requiring PAR': 'PAR を必須にする',
  'Numbers and key order': '数値とキーの順序',
  'Locations and the audience': 'locations と audience',
  'Where DPoP applies': 'DPoP が適用される範囲',
  'Out of scope': '対象外',

  // docs/security/rfc7800.md、rfc9278.md
  'What komainu reads': 'komainu が読む内容',
  'Not read: §3.3 and §3.4': '読まない項目: §3.3 と §3.4',
  'Audience (§4)': 'audience（§4）',
  'A token with cnf is not a Bearer token': 'cnf を持つトークンは Bearer トークンではない',
  'A certificate-bound token with with_mtls': 'with_mtls による証明書に結び付いたトークン',
  'Issuing cnf': 'cnf の発行',
  'The form of the URI (§3)': 'URI の形（§3）',
  'SHA-256 (§5)': 'SHA-256（§5）',
  'Several public keys per private key (§7.1)': '1 つの秘密鍵に複数の公開鍵（§7.1）',

  // docs/security/rfc9421.md
  'FAPI 2.0 Http Signatures': 'FAPI 2.0 Http Signatures',
  'Key resolution': '鍵の解決',
  Replay: 'リプレイ',
  'Publishing the response key': 'レスポンスの署名鍵の公開',
};

/** docs の見出しを `lang` で表示する文言にする。英語はそのまま返す。 */
export function docHeading(text: string, lang: Lang, source: string): string {
  if (lang === 'en') return text;
  const found = ja[text];
  if (found === undefined) {
    throw new Error(`${source}: 見出し「${text}」の日本語訳が src/i18n/doc-headings.ts にありません。`);
  }
  return found;
}
