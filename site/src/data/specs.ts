// サイトに載せる仕様の一覧。対応状況の正本は README.md と docs/security/*.md。
// 全部の仕様について docs/security/<id>.md から仕様ごとのページを作る。
import type { Localized } from '../i18n';
import { guidePages } from '../lib/guide-sections';

export interface Spec {
  /** URL とチェックリストのファイル名（docs/security/<id>.md）。 */
  id: string;
  /** 一覧と題字に出す番号。RFC は 'RFC 9728'、それ以外は短い名前。 */
  numbers: string[];
  /** numbers と同じ順の、仕様の本文の URL。 */
  urls: string[];
  title: Localized;
  /** 予備知識のない人に向けた 1 行の説明。 */
  summary: Localized;
  /** 概要の説明。各言語 2 段落。 */
  plain: Localized<[string, string]>;
  mcp?: boolean;
  /** OpenID4VCI と HAIP での Credential の発行に必要。一覧の絞り込みとバッジ VC に使う。 */
  vc?: boolean;
  /** FAPI 2.0 の準拠表で、認可サーバーかリソースサーバーの MUST を満たすのに使う。一覧の絞り込みとバッジ FAPI に使う。 */
  fapi?: boolean;
  /** 関連仕様の id（1〜4 個）。 */
  related: string[];
  /** 「In komainu」に出すガイドの slug（0〜3 個）。'' は Run the server。 */
  guides: string[];
}

export interface SpecGroup {
  title: Localized;
  specs: Spec[];
}

const rfc = (n: number) => `https://www.rfc-editor.org/rfc/rfc${n}`;

export const specGroups: SpecGroup[] = [
  {
    title: { en: 'Core', ja: '基本' },
    specs: [
      {
        id: 'rfc6749',
        numbers: ['RFC 6749'],
        urls: [rfc(6749)],
        title: { en: 'The OAuth 2.0 Authorization Framework', ja: 'The OAuth 2.0 Authorization Framework' },
        summary: {
          en: 'The base: how an app gets a token to act for a user. No implicit or password grant.',
          ja: 'ベースとなる仕様です。アプリがユーザーに代わって API にアクセスするためのトークンを取得するフローを定義しています。インプリシットグラントとパスワードグラントには対応していません。',
        },
        plain: {
          en: [
            'OAuth 2.0 answers one question: how can an app act for a user without ever seeing the user\'s password? The user signs in at the authorization server, the server hands the app a token, and the app shows that token to an API. This spec defines the endpoints, the way a client proves who it is, and the grants, which are the different ways of asking for a token.',
            'komainu supports the authorization code grant (always with PKCE), the client credentials grant and the refresh token grant, plus the JWT bearer grant of RFC 7523 and the Pre-Authorized Code grant of OpenID4VCI. A library user can also register their own grant types and client authentication methods. It has no implicit grant and no password grant, because both are known to be unsafe.',
          ],
          ja: [
            'OAuth 2.0 は、アプリがユーザーのパスワードを扱うことなく、ユーザーに代わって API にアクセスするための仕組みです。ユーザーは認可サーバーでサインインし、認可サーバーがアプリにトークンを発行し、アプリはそのトークンを API に提示します。この仕様は、そのためのエンドポイント、クライアント認証の方法、トークンの取得方法であるグラントタイプを定義しています。',
            'komainu は、認可コードグラント（PKCE 必須）、クライアントクレデンシャルグラント、リフレッシュトークングラントに対応し、RFC 7523 の JWT Bearer グラントと OpenID4VCI の Pre-Authorized Code グラントも利用できます。ライブラリーの利用者は、独自のグラントタイプやクライアント認証方式を登録することもできます。インプリシットグラントとパスワードグラントは、安全でないことが知られているため実装していません。',
          ],
        },
        related: ['rfc9700', 'rfc7636', 'rfc6750', 'rfc8252'],
        guides: ['authorization-code'],
      },
      {
        id: 'rfc7636',
        numbers: ['RFC 7636'],
        urls: [rfc(7636)],
        title: { en: 'Proof Key for Code Exchange (PKCE)', ja: 'Proof Key for Code Exchange (PKCE)' },
        summary: {
          en: 'Stops a stolen authorization code from being used. S256 only, required for every client.',
          ja: '窃取された認可コードの悪用を防ぐ仕組みです。S256 のみに対応し、すべてのクライアントで必須です。',
        },
        plain: {
          en: [
            'During sign-in the authorization server gives the app a one-time code, and the app trades it for a token. If someone intercepts the code on the way, they could trade it too. PKCE closes that hole: the app makes up a secret, sends only a fingerprint of it at the start, and has to show the secret itself when it trades the code. Only the app that started the sign-in knows it.',
            'komainu requires PKCE for every client, public or confidential, and accepts only the S256 method. There is no setting to turn PKCE off and no plain method.',
          ],
          ja: [
            'サインインの途中で、認可サーバーはアプリに 1 回限りの認可コードを発行し、アプリはそれをトークンと交換します。このコードが途中で窃取されると、攻撃者もトークンと交換できてしまいます。PKCE はこれを防ぎます。アプリはランダムな値（code_verifier）を生成し、最初のリクエストではそのハッシュ値（code_challenge）だけを送り、コードを交換するときに元の値を提示します。元の値を知っているのは、サインインを開始したアプリだけです。',
            'komainu は、パブリッククライアントかコンフィデンシャルクライアントかを問わず、すべてのクライアントに PKCE を要求し、S256 方式のみを受け付けます。PKCE を無効化する設定はなく、plain 方式にも対応していません。',
          ],
        },
        mcp: true,
        vc: true,
        fapi: true,
        related: ['rfc9700', 'rfc6749'],
        guides: ['authorization-code', 'native-apps', 'browser-based-apps'],
      },
      {
        id: 'rfc9207',
        numbers: ['RFC 9207'],
        urls: [rfc(9207)],
        title: { en: 'Authorization Server Issuer Identification', ja: 'Authorization Server Issuer Identification' },
        summary: {
          en: 'Tells the client which server answered, so two servers cannot be mixed up.',
          ja: 'レスポンスを返した認可サーバーをクライアントに伝え、複数のサーバーの取り違えを防ぎます。',
        },
        plain: {
          en: [
            'An app that works with several authorization servers can be tricked. An attacker runs one of the servers and makes the app send a code meant for an honest server to the attacker, or the other way around. This is called a mix-up attack. The fix is small: every authorization response carries an iss value that names the server it came from, and the app checks it.',
            'komainu always supports it. Every authorization response that goes back to a client by redirect carries iss, and the server metadata says so. There is no option to turn it off.',
          ],
          ja: [
            '複数の認可サーバーを利用するアプリは、ミックスアップ攻撃（mix-up attack）の対象になります。攻撃者が自分の管理する認可サーバーを紛れ込ませ、正規のサーバーが発行したコードを攻撃者のサーバーへ送らせる、あるいはその逆を行わせる攻撃です。対策はシンプルで、すべての認可レスポンスに発行元を示す iss パラメーターを含め、アプリがそれを検証します。',
            'komainu はこれに常時対応しています。リダイレクトでクライアントに返す認可レスポンスにはすべて iss が含まれ、サーバーメタデータでも対応を宣言しています。無効化する設定はありません。',
          ],
        },
        vc: true,
        fapi: true,
        related: ['rfc9700', 'rfc8414'],
        guides: [],
      },
      {
        id: 'rfc9126',
        numbers: ['RFC 9126'],
        urls: [rfc(9126)],
        title: {
          en: 'OAuth 2.0 Pushed Authorization Requests (PAR)',
          ja: 'OAuth 2.0 Pushed Authorization Requests (PAR)',
        },
        summary: {
          en: 'Lets a client send the authorization request straight to the server, so its parameters never pass through the browser.',
          ja: 'クライアントが認可リクエストのパラメーターを認可サーバーに直接送れるようにし、ブラウザーを経由させない仕組みです。',
        },
        plain: {
          en: [
            'Normally a client starts sign-in by sending the user\'s browser to the authorization server with every request parameter in the URL. The URL can be seen in the browser history and in a referrer, and anyone who can read or change it can read or change the request. PAR takes the parameters out of the browser: the client POSTs them to the server directly, the server checks them and answers with a request_uri, and the client puts only that reference on the URL. The client authenticates when it pushes, so the server knows who sent the request.',
            'komainu has a PAR endpoint at {issuer}/par and lists it in the server metadata. It authenticates the client the way the token endpoint does and checks a pushed request like any authorization request (redirect URI, scope, PKCE). A request_uri must be one that /par issued, is used up when the authorization completes, and lives for 60 seconds by default (600 at most). To make PAR mandatory, set require_pushed_authorization_requests for all clients, or require it for one client. A client can also push a signed Request Object (JAR) in the request parameter; see RFC 9101.',
          ],
          ja: [
            '通常、クライアントは、すべてのリクエストパラメーターを URL に入れて、ユーザーのブラウザーを認可サーバーに向かわせることでサインインを始めます。URL はブラウザーの履歴や Referer に残り、それを読める、または書き換えられる人がいれば、リクエストを読まれたり書き換えられたりします。PAR は、パラメーターをブラウザーの外に出します。クライアントがパラメーターを認可サーバーに直接 POST し、認可サーバーはそれを検証して request_uri を返し、クライアントは URL にその参照だけを載せます。クライアントは送るときに認証するので、認可サーバーはリクエストの送り主を確かめられます。',
            'komainu は {issuer}/par に PAR エンドポイントを持ち、サーバーメタデータにも載せています。クライアントの認証はトークンエンドポイントと同じ方法で行い、送られたリクエストは、通常の認可リクエストと同じように（リダイレクト URI、スコープ、PKCE）検証します。request_uri は /par が発行したものに限り、認可が完了すると使用済みになり、有効期間はデフォルトで 60 秒（最大 600 秒）です。PAR を必須にするには、require_pushed_authorization_requests ですべてのクライアントに要求するか、特定のクライアントにだけ要求します。クライアントは request パラメーターで署名付き Request Object（JAR）を送ることもできます（RFC 9101 を参照）。',
          ],
        },
        vc: true,
        fapi: true,
        related: ['rfc9449', 'haip', 'rfc6749', 'rfc9101'],
        guides: ['haip'],
      },
      {
        id: 'rfc9101',
        numbers: ['RFC 9101'],
        urls: [rfc(9101)],
        title: {
          en: 'JWT-Secured Authorization Request (JAR)',
          ja: 'JWT-Secured Authorization Request (JAR)',
        },
        summary: {
          en: 'Lets a client send its authorization request as a signed JWT, so the server can check who sent it and that nobody changed it.',
          ja: 'クライアントが認可リクエストを署名付き JWT として送れるようにし、認可サーバーが送り主と改ざんの有無を確かめられるようにする仕組みです。',
        },
        plain: {
          en: [
            'An ordinary authorization request is a list of parameters in a URL, and nothing proves who made it or that it is unchanged. JAR puts the parameters into the claims of a JWT, called a Request Object, that the client signs with its own key. The server verifies the signature, so it knows the request came from that client and was not altered on the way.',
            'komainu accepts a signed Request Object at POST /par, in the request parameter, signed with RS256 or ES256 (ES256 only for a FAPI client) by a key of the client. Only its claims are used, and it must follow the rules of FAPI 2.0 Message Signing: aud is the issuer, and nbf and exp are required, nbf at most 60 minutes in the past and exp at most 60 minutes after nbf. A bad one is refused with invalid_request_object. The operator can require a signed Request Object for all clients (require_signed_request_object in the server settings) or for one client. A request parameter at /authorize, encrypted Request Objects and a request_uri that the server fetches are not supported.',
          ],
          ja: [
            '通常の認可リクエストは URL に並べたパラメーターで、誰が作ったか、書き換えられていないかを確かめる手段がありません。JAR は、パラメーターを JWT のクレームに入れた Request Object をクライアントが自分の鍵で署名して送る仕組みです。認可サーバーは署名を検証するので、リクエストがそのクライアントから来たこと、途中で変えられていないことを確かめられます。',
            'komainu は POST /par の request パラメーターで署名付き Request Object を受け取ります。署名はクライアントの鍵による RS256 または ES256（FAPI クライアントは ES256 のみ）で、使うのはクレームだけです。FAPI 2.0 Message Signing の規則に従い、aud は issuer、nbf と exp は必須で、nbf は 60 分以内の過去、exp は nbf から 60 分以内です。不正なものは invalid_request_object で拒みます。運用者は、すべてのクライアント（サーバー設定の require_signed_request_object）または特定のクライアントに署名付き Request Object を必須にできます。/authorize の request パラメーター、暗号化された Request Object、サーバーが取得する request_uri には対応していません。',
          ],
        },
        fapi: true,
        related: ['jarm', 'rfc9126', 'fapi2-security-profile', 'fapi2-message-signing'],
        guides: ['fapi2-message-signing'],
      },
      {
        id: 'jarm',
        numbers: ['JARM'],
        urls: ['https://openid.net/specs/oauth-v2-jarm-final.html'],
        title: {
          en: 'JWT Secured Authorization Response Mode (JARM)',
          ja: 'JWT Secured Authorization Response Mode (JARM)',
        },
        summary: {
          en: 'Lets the authorization server return its answer as a signed JWT, so the client can check who sent it and that nobody changed it.',
          ja: '認可サーバーが認可レスポンスを署名付き JWT で返せるようにし、クライアントが送り主と改ざんの有無を確かめられるようにする仕組みです。',
        },
        plain: {
          en: [
            'An ordinary authorization response is a few parameters in the redirect URL, such as code and state, and nothing proves who sent them or that they are unchanged. JARM puts them into the claims of a JWT that the server signs, together with the issuer (iss), the audience (aud, the client) and an expiry time (exp). The client verifies the signature, so it knows the answer came from that server and was meant for it.',
            'komainu returns it when the client asks for response_mode=jwt (or query.jwt): the redirect has one parameter, response, and no separate iss. The JWT carries code and state, or error, error_description and state, and lives 5 minutes. The algorithm is the client\'s authorization_signed_response_alg (ES256 or RS256, ES256 only for a FAPI client), and signing must be on. The operator can require it for a client with response_modes. The server metadata lists query.jwt and jwt in response_modes_supported and authorization_signing_alg_values_supported. Encrypted responses, fragment and form_post are not supported.',
          ],
          ja: [
            '通常の認可レスポンスは、リダイレクト URL に並んだ code や state などのパラメーターで、誰が送ったか、書き換えられていないかを確かめる手段がありません。JARM は、それらを issuer（iss）、audience（aud、クライアント）、有効期限（exp）とともに JWT のクレームに入れ、サーバーが署名して返す仕組みです。クライアントは署名を検証するので、レスポンスがそのサーバーから来て、自分宛てであることを確かめられます。',
            'komainu は、クライアントが response_mode=jwt（または query.jwt）を指定したときに返します。リダイレクトのパラメーターは response だけで、別の iss は付きません。JWT のクレームは code と state、または error、error_description、state で、有効期間は 5 分です。署名アルゴリズムはクライアントの authorization_signed_response_alg（ES256 または RS256、FAPI クライアントは ES256 のみ）で、署名が有効である必要があります。運用者は response_modes でクライアントに必須にできます。サーバーメタデータの response_modes_supported に query.jwt と jwt を、authorization_signing_alg_values_supported に署名アルゴリズムを載せます。暗号化したレスポンス、fragment、form_post には対応していません。',
          ],
        },
        fapi: true,
        related: ['rfc9101', 'rfc9207', 'fapi2-security-profile', 'fapi2-message-signing'],
        guides: ['fapi2-message-signing'],
      },
      {
        id: 'rfc9396',
        numbers: ['RFC 9396'],
        urls: [rfc(9396)],
        title: {
          en: 'OAuth 2.0 Rich Authorization Requests (RAR)',
          ja: 'OAuth 2.0 Rich Authorization Requests (RAR)',
        },
        summary: {
          en: 'Adds authorization_details, so a client can ask for fine-grained permissions that a scope cannot express.',
          ja: 'authorization_details を加え、スコープでは表せない細かい権限をクライアントが求められるようにします。',
        },
        plain: {
          en: [
            'A scope is a short word such as read, so it says what kind of access a client wants but not exactly what. "Transfer this amount from this account" does not fit in one. RAR adds an authorization_details parameter to the authorization request and the token request. It is a JSON array, and each element has a type and the details for that type, such as the amount and the account. The user sees what is asked, and the token response lists what was granted.',
            'In komainu, the operator defines the types the server supports and gives each client the ones it may use. A client with no registered types cannot use the parameter, and the metadata lists the types in authorization_details_types_supported. komainu is stricter than the RFC: an empty array is refused, the parameter is at most 2048 bytes and 10 elements, every locations value must be one of the client\'s allowed audiences, and a request that has authorization_details always shows the consent screen, unless the client is set to skip consent (skip_consent). Write amounts as strings, because the notation of numbers and the order of keys are not kept. For checks that depend on a type, a library user implements AuthorizationDetailsPolicy.',
          ],
          ja: [
            'スコープは read のような短い語なので、クライアントがどんな種類のアクセスを求めているかは表せても、具体的に何を求めているかは表せません。「この口座からこの金額を送金する」は、スコープには収まりません。RAR は、認可リクエストとトークンリクエストに authorization_details パラメーターを加えます。これは JSON の配列で、各要素に type と、その type ごとの詳細（金額、口座など）を持ちます。ユーザーは何が求められているかを確認でき、トークンのレスポンスには、許可された内容が載ります。',
            'komainu では、運用者がサーバーの対応する type を定義し、クライアントごとに使ってよい type を割り当てます。type が登録されていないクライアントはこのパラメーターを使えず、メタデータの authorization_details_types_supported に type が載ります。komainu は RFC より厳密です。空の配列は拒否し、パラメーターは 2048 バイトと 10 要素までで、locations の値はすべてクライアントに許可された audience のどれかでなければならず、authorization_details を含むリクエストでは、常に同意画面を表示します（skip_consent を設定したクライアントを除く）。数値の表記とキーの順序は保持されないため、金額は文字列で書いてください。type に応じた検証が必要なときは、ライブラリーの利用者が AuthorizationDetailsPolicy を実装します。',
          ],
        },
        vc: true,
        related: ['oid4vci', 'rfc8707', 'rfc9068', 'rfc7662'],
        guides: ['rich-authorization-requests', 'issue-a-credential'],
      },
      {
        id: 'rfc8628',
        numbers: ['RFC 8628'],
        urls: [rfc(8628)],
        title: { en: 'OAuth 2.0 Device Authorization Grant', ja: 'OAuth 2.0 Device Authorization Grant' },
        summary: {
          en: 'Lets a TV or a command-line tool get a token: the user enters a short code on another device.',
          ja: 'テレビやコマンドラインツールがトークンを取得できるようにします。ユーザーは別の端末で短いコードを入力します。',
        },
        plain: {
          en: [
            'A television, a printer or a command-line tool may have no browser and no comfortable way to type a password. With this grant, the device asks the authorization server for two codes, shows the short one and a web address, and keeps asking whether the user is done. The user opens the address on a phone or a computer, signs in, types the short code and allows or denies the request.',
            'komainu has the endpoint /device_authorization, the screens at /device and the device_code grant. The flow is off by default, and only a client that an administrator registered can use it. Codes live for 10 minutes by default, wrong entries are limited, and the user is asked every time.',
          ],
          ja: [
            'テレビ、プリンター、コマンドラインツールには、ブラウザーがない、またはパスワードを入力しにくいものがあります。このグラントでは、端末が認可サーバーから 2 つのコードを受け取り、短いコードと Web アドレスを表示して、ユーザーの操作が終わったかを繰り返し問い合わせます。ユーザーはスマートフォンやパソコンでそのアドレスを開き、サインインして短いコードを入力し、リクエストを許可または拒否します。',
            'komainu は /device_authorization エンドポイント、/device の画面、device_code グラントを持ちます。このフローはデフォルトで無効で、管理者が登録したクライアントだけが使えます。コードの有効期間はデフォルトで 10 分、入力ミスの回数には上限があり、同意は毎回求めます。',
          ],
        },
        related: ['rfc10027', 'rfc6749', 'rfc8414', 'rfc9700'],
        guides: ['device-authorization'],
      },
      {
        id: 'rfc10027',
        numbers: ['RFC 10027'],
        urls: [rfc(10027)],
        title: { en: 'Cross-Device Flows: Security Best Current Practice', ja: 'Cross-Device Flows: Security Best Current Practice' },
        summary: {
          en: 'Best practices against phishing in flows that span two devices.',
          ja: '2 台の端末にまたがるフローをフィッシングから守るためのベストプラクティスです。',
        },
        plain: {
          en: [
            'When a sign-in starts on one device and is approved on another, nothing proves that the two belong to the same person. An attacker can start the flow and persuade someone else to approve it, for example by sending them the code. This document describes these attacks and the ways to limit them, such as checking that the devices are near each other, short codes and clear screens.',
            'komainu applies it to the Device Authorization Grant: off by default, short lifetimes, a warning on the confirmation screen and a warning when the networks differ. It cannot prove proximity, so it does not stop every attack. The operator decides which resources may be protected with this flow.',
          ],
          ja: [
            'ある端末で始めたサインインを別の端末で承認する場合、2 台の端末が同じ人のものであることは何も保証されません。攻撃者がフローを開始し、コードを送りつけるなどして、ほかの人に承認させることができます。この文書は、こうした攻撃と、端末が近くにあることの確認、有効期間の短いコード、わかりやすい画面といった緩和策を説明しています。',
            'komainu はこれを Device Authorization Grant に適用しています。デフォルトで無効にし、有効期間を短くし、確認画面に注意書きを出し、ネットワークが違うときは警告します。端末が近くにあることは証明できないため、すべての攻撃は防げません。このフローで保護してよいリソースは、運用者が判断します。',
          ],
        },
        related: ['rfc8628', 'rfc9700'],
        guides: ['device-authorization'],
      },
      {
        id: 'rfc9700',
        numbers: ['RFC 9700'],
        urls: [rfc(9700)],
        title: { en: 'Best Current Practice for OAuth 2.0 Security', ja: 'Best Current Practice for OAuth 2.0 Security' },
        summary: {
          en: 'The current security best practice for OAuth 2.0. komainu follows it by default.',
          ja: 'OAuth 2.0 のセキュリティに関する現行のベストプラクティスです。komainu はデフォルトでこれに従います。',
        },
        plain: {
          en: [
            'OAuth 2.0 has been around for a long time, and people have learned which ways of using it get attacked. This document collects that experience as recommendations for authorization servers, clients and resource servers: match redirect URIs exactly, use PKCE, drop the implicit grant, keep tokens short-lived, and so on. Each recommendation answers a real attack.',
            'komainu follows these recommendations by default, so most of the safe choices need no setting. The checklist goes through the recommendations that concern an authorization server, and any item komainu does not yet meet is tracked in an issue.',
          ],
          ja: [
            'OAuth 2.0 は長く使われる中で、どのような使い方が攻撃されやすいかが明らかになってきました。この文書は、その知見を認可サーバー、クライアント、リソースサーバー向けの推奨事項としてまとめたものです。リダイレクト URI を完全一致で照合する、PKCE を使う、インプリシットグラントを使わない、トークンの有効期間を短くする、などです。いずれも実際に起きた攻撃への対策です。',
            'komainu はデフォルトでこの推奨事項に従っているため、安全な構成の大半は設定なしで有効になります。チェックリストでは、認可サーバーに関わる推奨事項を 1 つずつ確認しており、未対応のものは Issue で管理しています。',
          ],
        },
        related: ['rfc6749', 'rfc7636', 'rfc8707', 'rfc6750'],
        guides: [],
      },
      {
        id: 'fapi2-security-profile',
        numbers: ['FAPI 2.0 SP'],
        urls: ['https://openid.net/specs/fapi-security-profile-2_0-final.html'],
        title: { en: 'FAPI 2.0 Security Profile', ja: 'FAPI 2.0 Security Profile' },
        summary: {
          en: 'A profile that narrows OAuth 2.0 to the choices that APIs with a high level of security need.',
          ja: '高い安全性が求められる API のために、OAuth 2.0 の選択肢を絞り込んだプロファイルです。',
        },
        plain: {
          en: [
            'OAuth 2.0 leaves many choices open, and some of them are unsafe for APIs that guard money or personal data. This profile closes them: authorization requests go through PAR, PKCE is mandatory, tokens are bound to the sender, and clients authenticate with an asymmetric key instead of a shared secret.',
            'komainu has a checklist of the requirements that concern an authorization server, with the status of each. Most are met as shipped; the others are met by registering the client and by server settings. A client with security_profile = "fapi2" (FAPI mode) gets the constraints on the client and the lifetimes at once, and a registration that breaks one is refused. Tokens are bound to the sender with DPoP or with a TLS client certificate (mutual TLS, which also works for client authentication). The conformance test plans have been run with the mutual TLS variants as well, with no unexpected failures.',
          ],
          ja: [
            'OAuth 2.0 は選択の余地が多く残っており、お金や個人情報を守る API にとっては安全でない選び方もあります。このプロファイルはそれを絞ります。認可リクエストは PAR で送り、PKCE を必須にし、トークンには送信者制約をかけ、クライアントは共有シークレットではなく非対称鍵で認証します。',
            'komainu には、認可サーバーに関わる要件を 1 つずつ挙げ、それぞれの状態を示したチェックリストがあります。多くの要件はそのままで満たし、残りはクライアントの登録とサーバーの設定で満たせます。security_profile = "fapi2" を持つクライアント（FAPI モード）には、クライアントに関する制約と有効期間の上限が一度に適用され、1 つでも破る登録は拒まれます。トークンの送信者制約は、DPoP と、TLS クライアント証明書（mTLS。クライアント認証にも使えます）のどちらでもかけられます。適合テストは mTLS の 3 つの組み合わせでも実行しており、想定外の失敗はありません。',
          ],
        },
        fapi: true,
        related: ['rfc9700', 'rfc9126', 'rfc9449', 'haip'],
        guides: ['fapi2', 'fapi2-mtls'],
      },
      {
        id: 'fapi2-message-signing',
        numbers: ['FAPI 2.0 MS'],
        urls: ['https://openid.net/specs/fapi-message-signing-2_0-final.html'],
        title: { en: 'FAPI 2.0 Message Signing', ja: 'FAPI 2.0 Message Signing' },
        summary: {
          en: 'Adds signed requests, signed authorization responses and signed introspection responses to the FAPI 2.0 Security Profile.',
          ja: 'FAPI 2.0 Security Profile に、署名付きのリクエスト、署名付きの認可レスポンス、署名付きのイントロスペクションのレスポンスを加えます。',
        },
        plain: {
          en: [
            'The FAPI 2.0 Security Profile alone cannot show, after the fact, who sent a message. Message Signing signs the messages to close that gap. The client sends its authorization request as a signed JWT (JAR), the server returns its authorization response as a signed JWT (JARM), and the server signs its introspection response (RFC 9701). A signed message shows who sent it and that nobody changed it, so the sender can hardly deny it later, and a change to an authorization response that passes through the browser is detected.',
            'komainu has a checklist of the requirements that concern an authorization server, and the requirements for a resource server that asks for signed introspection responses and verifies them, with the status of each. Signed requests and signed responses are met by registering the client: --require-signed-request-object makes the client send a signed Request Object, and --response-mode jwt makes it take only signed responses. security_profile = "fapi2" does not turn them on by itself. An introspection response in JWT format is always signed, and the IntrospectionVerifier of komainu-resource-server can ask for it and verify it when you set signed_response. komainu does not store the signed messages, and it signs with ES256 for a FAPI client.',
          ],
          ja: [
            'FAPI 2.0 Security Profile だけでは、誰がそのメッセージを送ったかを後から示せません。Message Signing は、メッセージに署名することでこの隙間を埋めます。クライアントは認可リクエストを署名付き JWT（JAR）で送り、サーバーは認可レスポンスを署名付き JWT（JARM）で返し、イントロスペクションのレスポンスにも署名します（RFC 9701）。署名があれば、送信者と改ざんの有無を確かめられ、送った側は後から否認しにくくなります。ブラウザーを通る認可レスポンスの書き換えも検出できます。',
            'komainu には、認可サーバーに関わる要件と、リソースサーバーが署名付きのイントロスペクションのレスポンスを要求して検証する要件を 1 つずつ挙げ、それぞれの状態を示したチェックリストがあります。署名付きのリクエストとレスポンスは、クライアントの登録で満たします。--require-signed-request-object を付けると署名付き Request Object を送らせ、--response-mode jwt を付けると署名付きのレスポンスだけを受け取らせます。security_profile = "fapi2" だけでは有効になりません。JWT 形式のイントロスペクションのレスポンスは、常に署名されます。komainu-resource-server の IntrospectionVerifier は、signed_response を設定すると、それを求めて検証できます。komainu は署名付きのメッセージを保存せず、FAPI クライアントには ES256 で署名します。',
          ],
        },
        fapi: true,
        related: ['fapi2-security-profile', 'rfc9101', 'jarm', 'rfc9701'],
        guides: ['fapi2-message-signing', 'fapi2-resource-server'],
      },
    ],
  },
  {
    title: { en: 'Tokens', ja: 'トークン' },
    specs: [
      {
        id: 'rfc6750',
        numbers: ['RFC 6750'],
        urls: [rfc(6750)],
        title: { en: 'Bearer Token Usage', ja: 'Bearer Token Usage' },
        summary: {
          en: 'How a client sends a token to an API, and how the API says no.',
          ja: 'クライアントが API にトークンを送る方法と、API が拒否するときのエラーレスポンスを定義しています。',
        },
        plain: {
          en: [
            'A bearer token works like a key card: whoever holds it can use it. This spec says how a client sends the token to an API (in the Authorization header, as "Bearer" followed by the token), and how the API answers when it refuses: a 401 or 403 status and a WWW-Authenticate header that says what went wrong.',
            'komainu issues bearer tokens, and the komainu-resource-server crate does the API side: an axum layer and a few functions that read the token, validate it and build the error response. The checklist covers a resource server that uses that crate.',
          ],
          ja: [
            'Bearer トークンは社員証のようなもので、持っていれば誰でも使えます。この仕様は、クライアントが API にトークンを送る方法（Authorization ヘッダーに「Bearer」とトークンを指定する）と、API がリクエストを拒否するときのレスポンス（401 または 403 のステータスコードと、エラーの内容を示す WWW-Authenticate ヘッダー）を定義しています。',
            'komainu は Bearer トークンを発行します。API 側の処理は komainu-resource-server クレートが担い、トークンの抽出、検証、エラーレスポンスの生成を行う axum レイヤーと関数を提供します。チェックリストは、このクレートを使うリソースサーバーを対象にしています。',
          ],
        },
        mcp: true,
        related: ['rfc9068', 'rfc7662', 'rfc8707', 'rfc9728'],
        guides: ['protect-an-mcp-server'],
      },
      {
        id: 'rfc7009',
        numbers: ['RFC 7009'],
        urls: [rfc(7009)],
        title: { en: 'Token Revocation', ja: 'Token Revocation' },
        summary: {
          en: 'Lets a client hand back a token it no longer needs.',
          ja: 'クライアントが、不要になったトークンを失効させられるようにします。',
        },
        plain: {
          en: [
            'Sometimes a client no longer needs a token, for example when the user signs out. Instead of leaving the token to expire on its own, the client can tell the authorization server to cancel it. That way a token that leaks later is already useless.',
            'komainu has a POST /revoke endpoint. It keeps no revocation state for a single token: a token is valid only while its grant is active, so revoking an access token or a refresh token cancels the whole grant, and every token of that grant stops working at once.',
          ],
          ja: [
            'ユーザーがサインアウトしたときなど、クライアントにとってトークンが不要になることがあります。この仕様は、有効期限が切れるのを待たずに、クライアントが認可サーバーにトークンの失効をリクエストできるようにします。失効させておけば、あとでトークンが漏えいしても悪用されません。',
            'komainu は POST /revoke エンドポイントを提供します。トークン単位の失効状態は保持せず、トークンはグラントが有効な間だけ使えます。そのため、アクセストークンとリフレッシュトークンのどちらを失効させてもグラント全体が失効し、同じグラントのトークンはすべて同時に無効になります。',
          ],
        },
        related: ['rfc6749', 'rfc7662', 'rfc8414', 'rfc10017'],
        guides: [],
      },
      {
        id: 'rfc7662',
        numbers: ['RFC 7662'],
        urls: [rfc(7662)],
        title: { en: 'Token Introspection', ja: 'Token Introspection' },
        summary: {
          en: 'Lets an API ask the server whether a token is still good.',
          ja: 'API が、トークンが現在も有効かどうかを認可サーバーに問い合わせられるようにします。',
        },
        plain: {
          en: [
            'An API that receives a token has to decide whether to trust it. If the token is just a random string, the API cannot tell by looking. Token introspection lets the API send the token to the authorization server and ask: is it still active, and who and what is it for? The server answers with a small JSON document.',
            'komainu answers at POST /introspect. A resource server that wants to use it needs a client that is registered with introspection allowed. Because komainu looks the token up each time, a revoked token is reported as not active right away.',
          ],
          ja: [
            'トークンを受け取った API は、そのトークンを信頼してよいかを判断する必要があります。トークンがランダムな文字列の場合、中身からは判断できません。トークンイントロスペクションでは、API がトークンを認可サーバーに送り、現在も有効か、誰に対して何を許可したものかを問い合わせます。認可サーバーは JSON で応答します。',
            'komainu は POST /introspect で応答します。利用するリソースサーバーは、イントロスペクションを許可したクライアントとして登録しておく必要があります。komainu はリクエストのたびにトークンの状態を参照するため、失効したトークンは即座に非アクティブとして返されます。',
          ],
        },
        related: ['rfc9068', 'rfc9701', 'rfc8707', 'rfc6750'],
        guides: ['token-introspection', 'protect-an-mcp-server'],
      },
      {
        id: 'rfc9449',
        numbers: ['RFC 9449'],
        urls: [rfc(9449)],
        title: {
          en: 'OAuth 2.0 Demonstrating Proof of Possession (DPoP)',
          ja: 'OAuth 2.0 Demonstrating Proof of Possession (DPoP)',
        },
        summary: {
          en: 'Binds a token to a key that the client holds, and has the client prove it on every request, so a stolen token is of no use.',
          ja: 'トークンをクライアントの持つ鍵に結び付け、リクエストのたびにその鍵を持っていることを証明させる仕組みです。盗まれたトークンは使えなくなります。',
        },
        plain: {
          en: [
            'A bearer token works for anyone who holds it. DPoP ties the token to a key pair instead. With every request, the client sends a short signed JWT, the proof, in the DPoP header. The proof names the HTTP method and the URL, and when it goes to an API it also carries a hash of the access token. The authorization server issues a token that is bound to the key of the proof, and an API refuses the token unless the request has a proof signed with that key. A stolen token is of no use without the private key.',
            'komainu supports DPoP at the token endpoint, at /par and in komainu-resource-server (the dpop feature). A client that sends a proof gets a token whose token_type is DPoP and that has cnf.jkt. A client registered with dpop_bound_access_tokens must always send one, while a client without the setting still gets a Bearer token if it sends no proof, so you can roll DPoP out one client at a time. A public client\'s refresh token is bound to the key as well. Only ES256 and RS256 proofs are accepted, and a proof that was used before is refused. Setting [dpop] nonce_secret turns on nonces from the server. komainu also supports tokens bound to a TLS client certificate, a separate method (RFC 8705).',
          ],
          ja: [
            'Bearer トークンは、持っていれば誰でも使えます。DPoP は、代わりにトークンを鍵ペアに結び付けます。クライアントは、リクエストのたびに、署名付きの短い JWT である Proof を DPoP ヘッダーに載せて送ります。Proof には HTTP メソッドと URL が入り、API に送るときはアクセストークンのハッシュ値も入ります。認可サーバーは、Proof の鍵に結び付けたトークンを発行し、API は、その鍵で署名した Proof がないリクエストのトークンを拒否します。トークンを盗まれても、秘密鍵がなければ使えません。',
            'komainu は、トークンエンドポイント、/par、komainu-resource-server（feature dpop）で DPoP に対応しています。Proof を送ったクライアントには、token_type が DPoP で cnf.jkt を持つトークンを発行します。dpop_bound_access_tokens を登録したクライアントは常に Proof を送る必要があり、登録していないクライアントは Proof を送らなければ Bearer トークンを受け取るので、DPoP はクライアントを 1 つずつ有効にして展開できます。パブリッククライアントのリフレッシュトークンも、鍵に結び付けます。対応する Proof は ES256 と RS256 だけで、使用済みの Proof は拒否します。[dpop] の nonce_secret を設定すると、サーバーからの nonce が有効になります。TLS クライアント証明書に結び付けたトークンは別の方式で、RFC 8705 のとおりに対応しています。',
          ],
        },
        vc: true,
        fapi: true,
        related: ['rfc7800', 'rfc9278', 'haip', 'rfc9126'],
        guides: ['dpop', 'issue-a-credential'],
      },
      {
        id: 'rfc9421',
        numbers: ['RFC 9421', 'RFC 9530'],
        urls: [rfc(9421), rfc(9530)],
        title: {
          en: 'HTTP Message Signatures (with Digest Fields)',
          ja: 'HTTP Message Signatures（Digest Fields を含む）',
        },
        summary: {
          en: 'Signs parts of an HTTP request or response, so the receiver knows who sent it and that it was not changed.',
          ja: 'HTTP リクエストやレスポンスの一部に署名し、受け取った側が送り手と、改ざんされていないことを確かめられるようにします。',
        },
        plain: {
          en: [
            'TLS protects a message on the way, but it leaves no proof that the other side can show later. HTTP Message Signatures let a sender sign chosen parts of a request or a response, such as the method, the URL, the Authorization header and a digest of the body. The signature goes in the Signature and Signature-Input headers. The receiver rebuilds the same text from the message and checks the signature with the sender\'s public key. RFC 9530 defines the Content-Digest header, which is how a signature covers the body.',
            'komainu supports this in komainu-resource-server (the http-signatures feature), for a resource server. A layer inside BearerLayer verifies the signature of each request, with a key set that the operator configures, or the client\'s jwks_uri, and signs the response. Only ecdsa-p256-sha256 is supported. A profile for FAPI 2.0 Http Signatures, which is still a draft, is included, and the key that signs responses can be published as the jwks_uri of the protected resource metadata. The authorization server does not use HTTP message signatures.',
          ],
          ja: [
            'TLS は通信の途中を守りますが、あとから相手に見せられる証拠は残りません。HTTP Message Signatures では、送り手がリクエストやレスポンスのうち、メソッド、URL、Authorization ヘッダー、本文のダイジェストなど、選んだ部分に署名します。署名は Signature と Signature-Input のヘッダーに入ります。受け取った側は、メッセージから同じテキストを作り直し、送り手の公開鍵で署名を検証します。RFC 9530 は Content-Digest ヘッダーを定義しており、署名が本文を対象にするには、このヘッダーを使います。',
            'komainu は、リソースサーバー向けに komainu-resource-server（feature http-signatures）で対応しています。BearerLayer の内側に置く層が、運用者が設定した鍵セット、またはクライアントの jwks_uri から取得した鍵で各リクエストの署名を検証し、レスポンスに署名します。対応するアルゴリズムは ecdsa-p256-sha256 だけです。まだドラフトの FAPI 2.0 Http Signatures のプロファイルも含み、レスポンスの署名に使う鍵は、保護リソースメタデータの jwks_uri として公開できます。認可サーバーは HTTP メッセージ署名を使いません。',
          ],
        },
        related: ['rfc9449', 'rfc9728', 'fapi2-security-profile'],
        guides: ['fapi2-resource-server'],
      },
      {
        id: 'rfc7800',
        numbers: ['RFC 7800'],
        urls: [rfc(7800)],
        title: {
          en: 'Proof-of-Possession Key Semantics for JSON Web Tokens (JWTs)',
          ja: 'Proof-of-Possession Key Semantics for JSON Web Tokens (JWTs)',
        },
        summary: {
          en: 'The cnf claim, which ties a token to a key that only its holder has.',
          ja: 'トークンを、保持者だけが持つ鍵に結び付ける cnf クレームを定義しています。',
        },
        plain: {
          en: [
            'A bearer token works for anyone who holds it, so a stolen token is as good as the real one. A sender-constrained token is tied to a key instead: the token carries a "cnf" (confirmation) claim that names the key, and the holder has to prove that it owns the key each time it uses the token. This spec defines the claim. It can hold the key itself, or a thumbprint of it.',
            'In komainu, the komainu-jose crate has types for the cnf claim, and the komainu-resource-server crate reads cnf from JWT access tokens and introspection responses. The authorization server puts cnf with jkt (the thumbprint of the key) into a DPoP-bound access token, and cnf with x5t#S256 (the SHA-256 of a TLS client certificate, RFC 8705) into a certificate-bound one, and into the introspection response of either. It issues no other cnf member. A resource server that uses BearerLayer with the DPoP mode checks the proof against cnf.jkt. With the mtls feature (BearerConfig::with_mtls), BearerLayer accepts a token with x5t#S256 as a Bearer token when the Client-Cert header of a trusted proxy holds the same certificate. Without it, a token that has cnf is not a Bearer token, so BearerLayer answers 401 when it is sent as one. A token with another cnf, such as jkt, is refused as a Bearer token whether or not with_mtls is set.',
          ],
          ja: [
            'Bearer トークンは、持っていれば誰でも使えるため、盗まれたトークンは本物と同じように使われてしまいます。送信者制約付きトークンは、代わりに鍵に結び付けられます。トークンに鍵を示す cnf（confirmation）クレームを含め、保持者はトークンを使うたびに、その鍵を持っていることを証明します。この仕様は、そのクレームを定義しています。クレームには、鍵そのものか、鍵のサムプリントを入れられます。',
            'komainu では、komainu-jose クレートが cnf クレームの型を提供し、komainu-resource-server クレートが JWT アクセストークンとイントロスペクションのレスポンスから cnf を読み取ります。認可サーバーは、DPoP に結び付けたアクセストークンには jkt（鍵のサムプリント）を持つ cnf を、証明書に結び付けたアクセストークン（RFC 8705）には x5t#S256（TLS クライアント証明書の SHA-256）を持つ cnf を入れ、イントロスペクションのレスポンスにも同じものを入れます。ほかの cnf のメンバーは発行しません。BearerLayer の DPoP モードを使うリソースサーバーは、Proof を cnf.jkt と照らして検証します。feature mtls（BearerConfig::with_mtls）を使うと、信頼するプロキシの Client-Cert ヘッダーが同じ証明書を持っているとき、BearerLayer は x5t#S256 のトークンを Bearer として受け付けます。使わないときは、cnf を持つトークンは Bearer トークンではないため、Bearer として送られると BearerLayer は 401 を返します。jkt など、ほかの cnf を持つトークンは、with_mtls の有無によらず Bearer としては 401 になります。',
          ],
        },
        vc: true,
        related: ['rfc9278', 'rfc9068', 'rfc7662', 'rfc6750'],
        guides: ['dpop'],
      },
      {
        id: 'rfc9068',
        numbers: ['RFC 9068'],
        urls: [rfc(9068)],
        title: { en: 'JWT Profile for OAuth 2.0 Access Tokens', ja: 'JWT Profile for OAuth 2.0 Access Tokens' },
        summary: {
          en: 'A standard format for access tokens that an API can verify on its own.',
          ja: 'API が単独で検証できる、アクセストークンの標準フォーマットです。',
        },
        plain: {
          en: [
            'An access token can be an opaque string that only the authorization server understands, or a JWT: a signed document that carries who the token is for, what it allows and when it expires. A JWT can be checked with the server\'s public key, so the API does not have to call the server each time. This spec fixes which fields the JWT holds and what the API must check.',
            'In komainu, opaque or JWT is chosen per client. A JWT needs signing keys to be set up. One thing to know: an API that only checks the signature does not learn about a revocation, and accepts the token until it expires, so keep the lifetime short or use introspection.',
          ],
          ja: [
            'アクセストークンは、認可サーバーだけが内容を解釈できる不透明な文字列にも、JWT にもできます。JWT は、対象者、許可する操作、有効期限などを含む署名付きのデータで、認可サーバーの公開鍵で検証できます。そのため、API はリクエストのたびに認可サーバーへ問い合わせる必要がありません。この仕様は、JWT に含めるクレームと、API が検証すべき項目を定義しています。',
            'komainu では、不透明トークンか JWT かをクライアントごとに選択します。JWT を使うには署名鍵の設定が必要です。注意点として、署名だけを検証する API はトークンの失効を検知できず、有効期限まではトークンを受け入れます。有効期間を短くするか、イントロスペクションを併用してください。',
          ],
        },
        related: ['rfc7662', 'rfc8707', 'rfc6750', 'rfc10017'],
        guides: ['jwt-access-tokens', 'protect-an-mcp-server'],
      },
      {
        id: 'rfc9278',
        numbers: ['RFC 9278'],
        urls: [rfc(9278)],
        title: { en: 'JWK Thumbprint URI', ja: 'JWK Thumbprint URI' },
        summary: {
          en: 'A URI that names a public key by its thumbprint.',
          ja: '公開鍵を、そのサムプリントで指し示す URI を定義しています。',
        },
        plain: {
          en: [
            'A JWK thumbprint is a short fingerprint of a public key: a hash of the key that is the same wherever it is computed. This spec turns it into a URI of the form urn:ietf:params:oauth:jwk-thumbprint:sha-256:<thumbprint>, so that a key can be named in a place that needs a URI, such as the subject of a token or the key that a token is bound to.',
            'In komainu, the komainu-jose crate can compute a thumbprint, build the URI of a key and read a URI back. Only SHA-256 is supported.',
          ],
          ja: [
            'JWK サムプリントは、公開鍵の短い指紋です。鍵をハッシュにしたもので、どこで計算しても同じ値になります。この仕様は、それを urn:ietf:params:oauth:jwk-thumbprint:sha-256:<サムプリント> という形の URI にします。トークンの subject や、トークンを結び付ける鍵のように、URI が必要な場所で鍵を指し示せるようになります。',
            'komainu では、komainu-jose クレートがサムプリントの計算、鍵の URI の生成、URI の読み取りを行えます。対応するハッシュは SHA-256 だけです。',
          ],
        },
        related: ['rfc7800', 'rfc9068'],
        guides: [],
      },
      {
        id: 'rfc9701',
        numbers: ['RFC 9701'],
        urls: [rfc(9701)],
        title: { en: 'JWT Response for OAuth Token Introspection', ja: 'JWT Response for OAuth Token Introspection' },
        summary: {
          en: 'The introspection response as a signed JWT, so it can be kept as proof.',
          ja: 'イントロスペクションのレスポンスを署名付き JWT で返し、証跡として保存できるようにします。',
        },
        plain: {
          en: [
            'A normal introspection response is plain JSON, so the API has to trust the connection it came through. With this spec the authorization server can sign the response as a JWT. The API can then check who issued it and who it is for, and can keep it as proof of what the server said at that moment.',
            'komainu can answer introspection in JSON or as a signed JWT, as the resource server asks. The signed response needs signing keys to be set up, like JWT access tokens do.',
          ],
          ja: [
            '通常のイントロスペクションのレスポンスは単なる JSON なので、API は通信経路を信頼するしかありません。この仕様を使うと、認可サーバーがレスポンスを JWT として署名できます。API は発行者と宛先を検証でき、その時点で認可サーバーが何と応答したかの証跡として保存できます。',
            'komainu は、リソースサーバーのリクエストに応じて、イントロスペクションのレスポンスを JSON または署名付き JWT で返します。署名付きのレスポンスには、JWT アクセストークンと同様に署名鍵の設定が必要です。',
          ],
        },
        fapi: true,
        related: ['rfc7662', 'rfc8707', 'rfc9068', 'rfc6750'],
        guides: ['token-introspection', 'fapi2-message-signing'],
      },
    ],
  },
  {
    title: { en: 'Clients', ja: 'クライアント' },
    specs: [
      {
        id: 'rfc7523',
        numbers: ['RFC 7523', 'RFC 7521'],
        urls: [rfc(7523), rfc(7521)],
        title: { en: 'Assertion Framework and JWT Profile', ja: 'Assertion Framework and JWT Profile' },
        summary: {
          en: 'A client proves who it is with a signed JWT instead of a shared secret. RS256 and ES256.',
          ja: 'クライアントが、共有シークレットの代わりに署名付き JWT で認証します。署名アルゴリズムは RS256 と ES256 です。',
        },
        plain: {
          en: [
            'A client normally proves who it is with a secret that it shares with the server. A shared secret has to be stored in two places and can leak from either. With this spec the client signs a short JWT (an assertion) with its own private key, and the server checks it with the public key, so the secret never travels. The same idea also lets a trusted outside issuer vouch for a user.',
            'komainu supports both uses, and they go through the same check: private_key_jwt client authentication, and the jwt-bearer grant. It accepts RS256 and ES256 only, an assertion lives at most 300 seconds, and every jti can be used once. SAML assertions are not supported.',
          ],
          ja: [
            'クライアント認証には通常、認可サーバーと共有するシークレットを使います。共有シークレットは両者で保管する必要があり、どちらからも漏えいする可能性があります。この仕様では、クライアントが自身の秘密鍵で有効期間の短い JWT（アサーション）に署名し、認可サーバーが公開鍵で検証します。秘密鍵がネットワークを流れることはありません。同じ仕組みで、信頼できる外部の発行者がユーザーの身元を保証することもできます。',
            'komainu は両方の用途に対応し、どちらも同じ検証処理を通ります。private_key_jwt によるクライアント認証と、jwt-bearer グラントです。署名アルゴリズムは RS256 と ES256 のみ、アサーションの有効期間は最長 300 秒で、同じ jti は 1 回しか使えません。SAML アサーションには対応していません。',
          ],
        },
        fapi: true,
        related: ['rfc6749', 'rfc8414', 'rfc9068', 'client-id-metadata-document'],
        guides: [],
      },
      {
        id: 'rfc8705',
        numbers: ['RFC 8705'],
        urls: [rfc(8705)],
        title: { en: 'Mutual-TLS Client Authentication', ja: 'Mutual-TLS Client Authentication' },
        summary: {
          en: 'A client proves who it is with a TLS client certificate, and access tokens can be bound to that certificate.',
          ja: 'クライアントが、TLS クライアント証明書で認証します。アクセストークンをその証明書に結び付けることもできます。',
        },
        plain: {
          en: [
            'In mutual TLS, the client shows a certificate during the TLS handshake, and the server tells from that certificate which client it is. The spec has two ways. In the PKI way, the certificate is issued by a CA that the server trusts, and its subject name is the one registered for the client. In the self-signed way, the client registers its own certificates and the server checks that the one it shows is among them.',
            'komainu supports both ways for client authentication (tls_client_auth and self_signed_tls_client_auth). It does not terminate TLS: a reverse proxy that you trust asks for the certificate and passes it on in the Client-Cert header (RFC 9440), and you list the CAs of the PKI way in the configuration. komainu does not check whether a certificate is revoked. It also supports access tokens bound to a certificate (section 3 of the spec): the token carries the SHA-256 of the certificate, and a resource server that checks it (komainu-resource-server does, with its mtls feature) accepts the token only from a client that shows the same certificate. A stolen token is of no use without the private key of that certificate.',
          ],
          ja: [
            'mTLS では、クライアントが TLS のハンドシェイクで証明書を示し、サーバーはその証明書から正しいクライアントであることを確かめます。仕様には 2 つの方式があります。PKI 方式では、サーバーが信頼する CA が証明書を発行し、その証明書のサブジェクト名がクライアントに登録した名前と一致することを確かめます。自己署名方式では、クライアントが自分の証明書を登録しておき、示された証明書がその中にあることを確かめます。',
            'komainu はクライアント認証について両方の方式（tls_client_auth と self_signed_tls_client_auth）に対応しています。TLS は終端せず、信頼するリバースプロキシが証明書を求め、Client-Cert ヘッダー（RFC 9440）で渡します。PKI 方式の CA は設定に書きます。証明書の失効は確認しません。証明書に結び付けたアクセストークン（仕様の第 3 節）にも対応しています。トークンには証明書の SHA-256 が入り、それを確かめるリソースサーバー（komainu-resource-server は mtls フィーチャーで確かめます）は、同じ証明書を示すクライアントからのトークンだけを受け付けます。盗まれたトークンは、その証明書の秘密鍵がなければ使えません。',
          ],
        },
        fapi: true,
        related: ['rfc7523', 'fapi2-security-profile', 'rfc9449'],
        guides: ['fapi2-mtls'],
      },
      {
        id: 'wallet-attestation',
        numbers: ['Attestation-Based Client Auth draft-12', 'HAIP 1.0 §4.4.1'],
        urls: [
          'https://datatracker.ietf.org/doc/html/draft-ietf-oauth-attestation-based-client-auth-12',
          'https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html',
        ],
        title: { en: 'Attestation-Based Client Authentication', ja: 'Attestation-Based Client Authentication' },
        summary: {
          en: 'A wallet proves who it is with a Client Attestation signed by its wallet provider, plus a proof that it holds the key in the attestation.',
          ja: 'ウォレットが、Wallet Provider の署名した Client Attestation と、その中の鍵を持っている証明で、クライアント認証します。',
        },
        plain: {
          en: [
            'A wallet app is installed on millions of phones, so it cannot keep one shared secret. Instead the wallet provider vouches for each installed copy: it signs a short document (the Client Attestation) that holds the public key of that copy. When the wallet calls the authorization server, it sends the attestation and a second JWT signed with the private key of that copy, so the server knows the call comes from a copy that the provider vouches for.',
            'komainu checks both JWTs for the clients you register, with the wallet provider\'s CA as the trust anchor of each one (attest_jwt_client_auth, and attest_jwt_client_auth_dpop to reuse the DPoP proof). It can hand out challenges, checks the status claim against a Token Status List, and binds refresh tokens to the key of the copy. Key attestation and the checks of a resource server are not part of it, and the other HAIP items are in the HAIP checklist.',
          ],
          ja: [
            'ウォレットアプリは何百万台もの端末にインストールされるため、共有シークレットを 1 つ持たせることはできません。代わりに Wallet Provider がインストールされたコピーごとに保証します。そのコピーの公開鍵を含む短い文書（Client Attestation）に署名します。ウォレットが認可サーバーを呼ぶときは、この attestation と、そのコピーの秘密鍵で署名した 2 つめの JWT を送り、認可サーバーは、Provider が保証したコピーからの呼び出しだと確かめられます。',
            'komainu は、登録されたクライアントについて 2 つの JWT を検証します。クライアントごとに Wallet Provider の CA をトラストアンカーとして設定します（attest_jwt_client_auth と、DPoP の Proof をそのまま使う attest_jwt_client_auth_dpop）。challenge の発行、status クレームの Token Status List での確認、Refresh Token のコピーの鍵への結び付けもします。Key Attestation とリソースサーバー側の確認は対象外で、HAIP のほかの項目は HAIP のチェックリストにあります。',
          ],
        },
        vc: true,
        related: ['rfc7523', 'oid4vci', 'status-list', 'haip'],
        guides: ['wallet-attestation', 'haip'],
      },
      {
        id: 'rfc7591',
        numbers: ['RFC 7591'],
        urls: [rfc(7591)],
        title: { en: 'Dynamic Client Registration', ja: 'Dynamic Client Registration' },
        summary: {
          en: 'Lets a client register itself. Off unless you turn it on.',
          ja: 'クライアントが自分自身を登録できるようにします。デフォルトでは無効です。',
        },
        plain: {
          en: [
            'Normally an administrator registers each client by hand. That does not work when a client cannot be known in advance, such as an MCP client that connects to many servers. With dynamic client registration, a client sends its details (name, redirect URIs and so on) to a registration endpoint and gets a client ID back.',
            'In komainu this is off by default. You can allow it with an initial access token that an administrator issues, or open it to anyone, and registration then happens at POST /register. Opening it to anyone is a choice to make carefully.',
          ],
          ja: [
            '通常は、管理者がクライアントを 1 つずつ手動で登録します。しかし、多数のサーバーに接続する MCP クライアントのように、事前に把握できないクライアントには対応できません。動的クライアント登録では、クライアントが名前やリダイレクト URI などのメタデータを登録エンドポイントに送り、クライアント ID を受け取ります。',
            'komainu ではデフォルトで無効です。管理者が発行する初期アクセストークンを持つクライアントだけに許可するか、誰でも登録できるようにするかを選択でき、登録は POST /register で行います。誰でも登録できる設定は、慎重に判断してください。',
          ],
        },
        mcp: true,
        related: ['rfc7592', 'client-id-metadata-document', 'rfc9700', 'rfc6750'],
        guides: ['dynamic-client-registration'],
      },
      {
        id: 'rfc7592',
        numbers: ['RFC 7592'],
        urls: [rfc(7592)],
        title: { en: 'Dynamic Client Registration Management', ja: 'Dynamic Client Registration Management' },
        summary: {
          en: 'Lets a registered client read, change or delete its own registration.',
          ja: '動的に登録したクライアントが、自身の登録内容を取得、更新、削除できるようにします。',
        },
        plain: {
          en: [
            'After a client registers itself, its details may change: a new redirect URI, a new name, or the client is simply not needed any more. This spec gives the client a way to read, update and delete its own registration, using a special registration access token that it received when it registered.',
            'komainu offers GET, PUT and DELETE on /register/{client_id}. The endpoint exists only when dynamic registration is turned on; otherwise it answers 404. It manages dynamic clients only, not the ones an administrator registered.',
          ],
          ja: [
            'クライアントを登録したあとも、リダイレクト URI や名前が変わったり、クライアント自体が不要になったりします。この仕様は、登録時に発行される登録アクセストークンを使って、クライアントが自身の登録内容を取得、更新、削除する方法を定義しています。',
            'komainu は /register/{client_id} に対する GET、PUT、DELETE を提供します。このエンドポイントは動的登録が有効な場合にのみ存在し、無効な場合は 404 を返します。対象は動的に登録されたクライアントのみで、管理者が登録したクライアントは対象外です。',
          ],
        },
        related: ['rfc7591', 'rfc6750'],
        guides: ['dynamic-client-registration'],
      },
      {
        id: 'rfc8252',
        numbers: ['RFC 8252'],
        urls: [rfc(8252)],
        title: { en: 'OAuth 2.0 for Native Apps', ja: 'OAuth 2.0 for Native Apps' },
        summary: {
          en: 'Best practices for apps on phones and desktops.',
          ja: 'モバイルアプリやデスクトップアプリ向けのベストプラクティスです。',
        },
        plain: {
          en: [
            'A command-line tool or a phone app cannot keep a secret, because anyone can take the app apart. This spec says how such apps should sign users in: open the system browser rather than an embedded view, use PKCE, and receive the response through a redirect to the app itself, such as a loopback address on the local machine or a link the operating system hands to the app.',
            'komainu treats a native app as a public client, with no secret. It accepts loopback redirect URIs with any port and claimed https redirect URIs, and accepts private-use URI schemes only when the operator turns them on. Public clients are off by default, and work only when the operator sets clients.allow_public = true.',
          ],
          ja: [
            'コマンドラインツールやモバイルアプリは、シークレットを安全に保持できません。アプリは誰でも解析できるためです。この仕様は、こうしたアプリでのサインインの方法を定めています。埋め込みの WebView ではなくシステムブラウザーを使う、PKCE を使う、ローカルマシンのループバックアドレスや OS がアプリに引き渡すリンクなど、アプリ自身へのリダイレクトでレスポンスを受け取る、といった内容です。',
            'komainu は、ネイティブアプリを、シークレットを持たないパブリッククライアントとして扱います。任意のポートのループバックリダイレクト URI と、アプリに関連付けられた https のリダイレクト URI（claimed https スキーム）を受け付け、プライベート URI スキームは運用者が有効にした場合のみ受け付けます。パブリッククライアントはデフォルトで無効で、運用者が clients.allow_public = true を設定した場合のみ利用できます。',
          ],
        },
        related: ['rfc7636', 'rfc6749', 'rfc9700'],
        guides: ['native-apps'],
      },
      {
        id: 'rfc10017',
        numbers: ['RFC 10017'],
        urls: [rfc(10017)],
        title: { en: 'OAuth 2.0 for Browser-Based Applications', ja: 'OAuth 2.0 for Browser-Based Applications' },
        summary: {
          en: 'Best practices for apps that run in the browser.',
          ja: 'ブラウザー上で動作するアプリ向けのベストプラクティスです。',
        },
        plain: {
          en: [
            'A single-page app runs in the user\'s browser, where its code and its tokens can be reached by any script on the page. This spec lists what such an app, its backend and the authorization server should do to limit the damage: use PKCE, keep refresh tokens from living forever, and answer cross-origin requests (CORS) only for the pages that should be allowed.',
            'In komainu, CORS for the token and revocation endpoints is decided per client on the actual request, with no wildcard. A public client lists the origins of its pages. Refresh tokens can be given a maximum lifetime with refresh_token_max_lifetime; the default is unlimited, so a deployment that serves browser-based clients should set it.',
          ],
          ja: [
            'シングルページアプリケーション（SPA）はユーザーのブラウザー上で動作するため、コードもトークンも、同じページで動くあらゆるスクリプトからアクセスできます。この仕様は、被害を抑えるためにアプリ、そのバックエンド、認可サーバーが行うべきことをまとめています。PKCE を使う、リフレッシュトークンに有効期限を設ける、クロスオリジンリクエスト（CORS）は許可したオリジンにだけ応答する、などです。',
            'komainu では、トークンエンドポイントと失効エンドポイントの CORS を、ワイルドカードを使わず、リクエストごとにクライアント単位で判定します。パブリッククライアントには、ページのオリジンを登録します。リフレッシュトークンの最大有効期間は refresh_token_max_lifetime で設定できますが、デフォルトは無制限です。ブラウザーベースのクライアントを扱う場合は設定してください。',
          ],
        },
        related: ['rfc9700', 'rfc7009', 'rfc9068'],
        guides: ['browser-based-apps'],
      },
      {
        id: 'client-id-metadata-document',
        numbers: ['CIMD draft-03'],
        urls: ['https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03'],
        title: { en: 'OAuth Client ID Metadata Document', ja: 'OAuth Client ID Metadata Document' },
        summary: {
          en: 'A client uses an https URL as its ID, and the server reads its details from there. No registration. An Internet-Draft.',
          ja: 'クライアントが https の URL をクライアント ID として使い、認可サーバーがその URL からメタデータを取得します。事前登録は不要です。現時点では Internet-Draft です。',
        },
        plain: {
          en: [
            'Registering every client in advance does not scale, and registering them on the fly fills the server with records. This draft takes a different route: a client uses an https URL as its client ID, and the authorization server fetches the JSON document at that URL to learn the client\'s redirect URIs, how it authenticates, and its keys. The client needs no registration at all.',
            'komainu supports this as an opt-in feature that is off by default. The operator can limit which hosts the server will fetch from with allowed_hosts. The draft is not an RFC yet and may change, so the checklist is for draft-03 only.',
          ],
          ja: [
            'すべてのクライアントを事前に登録する方法はスケールせず、動的に登録させると認可サーバーに登録データが蓄積し続けます。このドラフトは別のアプローチを取ります。クライアントは https の URL をクライアント ID として使い、認可サーバーはその URL から JSON ドキュメントを取得して、リダイレクト URI、認証方式、鍵を確認します。クライアントの登録は一切不要です。',
            'komainu は、これをオプトインの機能としてサポートしており、デフォルトでは無効です。運用者は allowed_hosts で、取得先として許可するホストを制限できます。このドラフトはまだ RFC になっておらず、内容が変わる可能性があるため、チェックリストは draft-03 のみを対象にしています。',
          ],
        },
        mcp: true,
        related: ['rfc7591', 'rfc9700', 'rfc7523', 'mcp-authorization'],
        guides: ['dynamic-client-registration'],
      },
    ],
  },
  {
    title: { en: 'Discovery and resources', ja: 'ディスカバリーとリソース' },
    specs: [
      {
        id: 'rfc8414',
        numbers: ['RFC 8414'],
        urls: [rfc(8414)],
        title: { en: 'Authorization Server Metadata', ja: 'Authorization Server Metadata' },
        summary: {
          en: "A JSON document where a client finds the server's endpoints.",
          ja: 'クライアントが認可サーバーのエンドポイントを取得するための JSON ドキュメントです。',
        },
        plain: {
          en: [
            'A client that wants to use an authorization server needs to know where its endpoints are and what it supports. Instead of copying URLs by hand, the client reads a JSON document that the server publishes at a well-known address built from its issuer. The document lists the endpoints, the grants, the signing methods and more.',
            'komainu serves this document at GET /.well-known/oauth-authorization-server. It is plain JSON by default; with signing keys set up, the operator can also publish it as signed metadata. The operator can add members to it, and the checklist says which ones komainu fills in itself.',
          ],
          ja: [
            '認可サーバーを利用するクライアントは、エンドポイントの場所と、サーバーが何に対応しているかを知る必要があります。URL を手作業で設定する代わりに、クライアントは、認可サーバーが issuer から決まる well-known URI で公開する JSON ドキュメントを読み取ります。このドキュメントには、エンドポイント、対応するグラントタイプ、署名アルゴリズムなどが記載されています。',
            'komainu はこのドキュメントを GET /.well-known/oauth-authorization-server で提供します。デフォルトでは通常の JSON ですが、署名鍵を設定すれば、署名付きメタデータとしても公開できます。運用者が項目を追加することもでき、komainu が自動で設定する項目はチェックリストに記載しています。',
          ],
        },
        mcp: true,
        vc: true,
        fapi: true,
        related: ['rfc9728', 'rfc7662', 'rfc9207', 'mcp-authorization'],
        guides: ['protect-an-mcp-server', 'operations'],
      },
      {
        id: 'rfc8707',
        numbers: ['RFC 8707'],
        urls: [rfc(8707)],
        title: { en: 'Resource Indicators', ja: 'Resource Indicators' },
        summary: {
          en: 'The client names the API a token is for, so the token cannot be used anywhere else.',
          ja: 'クライアントがトークンの対象となる API を指定し、ほかの API では使えないようにします。',
        },
        plain: {
          en: [
            'A token that works at every API is dangerous: if one API is careless or hostile, it can replay the token at the others. This spec adds a resource parameter to the authorization and token requests. The client says which API it wants the token for, and the authorization server ties the token to that API through its audience (aud).',
            'komainu reads the resource parameter and limits the token to it, so an API that checks the audience refuses a token that was meant for another API. The checklist also notes what a client and a resource server need to do on their side.',
          ],
          ja: [
            'どの API でも使えるトークンは危険です。API の 1 つに不備や悪意があると、そのトークンをほかの API に対して再利用（リプレイ）できてしまいます。この仕様は、認可リクエストとトークンリクエストに resource パラメーターを追加します。クライアントはどの API 向けのトークンかを指定し、認可サーバーは audience（aud）によってトークンをその API にバインドします。',
            'komainu は resource パラメーターを読み取り、トークンの audience をその API に限定します。audience を検証する API は、別の API 向けのトークンを拒否します。クライアントとリソースサーバーの側で必要な対応も、チェックリストに記載しています。',
          ],
        },
        mcp: true,
        related: ['rfc9068', 'rfc9700', 'rfc7662', 'rfc6750'],
        guides: ['protect-an-mcp-server', 'token-introspection'],
      },
      {
        id: 'rfc9728',
        numbers: ['RFC 9728'],
        urls: [rfc(9728)],
        title: { en: 'Protected Resource Metadata', ja: 'Protected Resource Metadata' },
        summary: {
          en: 'An API tells a client which authorization server to get a token from.',
          ja: 'API が、どの認可サーバーからトークンを取得すればよいかをクライアントに伝えます。',
        },
        plain: {
          en: [
            'A client that has never seen your API does not know where to get a token for it. With this spec, the API answers that question itself. It puts a small JSON document at a fixed address, and every time it turns a request away, it tells the client where that document is.',
            'The document names the API, lists the authorization servers that issue tokens for it, and says which scopes it knows. The client reads it, goes to the right authorization server, and comes back with a token.',
          ],
          ja: [
            'API に初めてアクセスするクライアントは、トークンをどこで取得すればよいかを知りません。この仕様では、API 自身がその情報を提供します。API は JSON ドキュメントを所定の URL で公開し、リクエストを拒否するたびに、そのドキュメントの URL をクライアントに伝えます。',
            'このドキュメントには、API の識別子、その API 向けのトークンを発行する認可サーバー、対応するスコープが記載されています。クライアントはこれを読み取り、該当する認可サーバーでトークンを取得して、再度リクエストします。',
          ],
        },
        mcp: true,
        related: ['rfc6750', 'rfc8707', 'rfc8414', 'mcp-authorization'],
        guides: ['protect-an-mcp-server'],
      },
      {
        id: 'mcp-authorization',
        numbers: ['MCP 2026-07-28'],
        urls: ['https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization'],
        title: { en: 'MCP Authorization', ja: 'MCP Authorization' },
        summary: {
          en: 'How an MCP client gets a token for an MCP server, which is a resource server. Version 2026-07-28.',
          ja: 'MCP クライアントが、リソースサーバーである MCP サーバー向けのトークンを取得する方法です。バージョンは 2026-07-28 です。',
        },
        plain: {
          en: [
            'The Model Context Protocol (MCP) lets AI apps talk to tools and data. When an MCP server is open to the internet, it has to know who is calling. The MCP authorization spec does not invent a new scheme. It picks OAuth pieces and says how they fit together: the MCP server is a resource server, an authorization server issues the tokens, and the client finds the one from the other through metadata.',
            'komainu plays two roles here. komainu-http is the authorization server, and komainu-resource-server is the library for the MCP server. The client side is not komainu\'s work, and the checklist lists it in a single row. A few known gaps are tracked in issues.',
          ],
          ja: [
            'Model Context Protocol（MCP）は、AI アプリがツールやデータと連携するためのプロトコルです。MCP サーバーをインターネットに公開する場合は、呼び出し元を識別する必要があります。MCP の認可仕様は新しい仕組みを作らず、OAuth の既存の仕様を選び、その組み合わせ方を定めています。MCP サーバーはリソースサーバーとして動作し、トークンは認可サーバーが発行し、クライアントはメタデータを使って MCP サーバーから認可サーバーを発見します。',
            'komainu はここで 2 つの役割を担います。komainu-http が認可サーバー、komainu-resource-server が MCP サーバー向けのライブラリです。クライアント側は komainu の対象範囲外で、チェックリストでは 1 行にまとめています。既知の未対応項目は Issue で管理しています。',
          ],
        },
        mcp: true,
        related: ['rfc8414', 'rfc9728', 'rfc8707', 'rfc6750'],
        guides: ['protect-an-mcp-server'],
      },
    ],
  },
  {
    title: { en: 'Verifiable credentials', ja: 'Verifiable Credentials' },
    specs: [
      {
        id: 'oid4vci',
        numbers: ['OpenID4VCI 1.0'],
        urls: ['https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html'],
        title: { en: 'OpenID for Verifiable Credential Issuance', ja: 'OpenID for Verifiable Credential Issuance' },
        summary: {
          en: 'How a wallet finds out what a credential issuer can issue, and gets a credential from it.',
          ja: 'ウォレットが、Credential Issuer が何を発行できるかを知り、Credential を受け取る方法です。',
        },
        plain: {
          en: [
            'A verifiable credential is a digital document, such as a driver\'s license or a diploma, that a person keeps in a wallet app. A credential issuer is the service that hands it out. Before the wallet asks for anything, it has to know which credentials the issuer offers, in which formats, and where to ask. This spec has the issuer publish a JSON document for that, then lets the wallet request the credential with an access token from an authorization server.',
            'komainu has the first part, and most of the second for SD-JWT VC and mdoc. The komainu-vci crate builds that metadata document, checks it against the spec, and serves it at the well-known URL that follows from the issuer identifier (a path in the identifier comes after /.well-known/openid-credential-issuer). It also serves the Nonce endpoint, where a wallet gets a fresh c_nonce, and verifies the jwt key proof that a wallet signs with that nonce, which gives you the key to bind the credential to. It also has the Credential endpoint, which checks the access token, verifies the key proofs and issues SD-JWT VC and mdoc (mso_mdoc) credentials, one or a batch, with the claims coming from your own code, immediately or later: when your code says the claims are not ready, the endpoint answers with a transaction id and the wallet collects the credential at the Deferred Credential endpoint. A Notification endpoint tells your code whether the wallet accepted, failed to store or deleted a credential. For the start of the flow it builds the credential offer (the JSON a wallet scans as a QR code or a link), serves it by reference and draws the QR code, and the authorization server accepts the pre-authorized code grant (with a transaction code the user types) and the issuer_state of an authorization request. Anonymous wallets (a token request without a client_id) are not accepted. The Credential Request and the Credential Response can be encrypted (JWE). These parts are libraries you can embed, and komainu-server serves them as a Credential Issuer when the configuration has a [credential_issuer] section. The checklist lists each missing piece.',
          ],
          ja: [
            'Verifiable Credential は、運転免許証や卒業証書のようなデジタル文書で、利用者がウォレットアプリに保管します。Credential Issuer は、それを発行するサービスです。ウォレットは何かをリクエストする前に、Credential Issuerがどの Credential をどの形式で提供し、どこに依頼すればよいかを知る必要があります。この仕様では、Credential Issuerがそのための JSON ドキュメントを公開し、そのあとウォレットが認可サーバーのアクセストークンで Credential をリクエストします。',
            'komainu が対応しているのは前半と、SD-JWT VC と mdoc に限った後半の大部分です。komainu-vci クレートがメタデータのドキュメントを組み立てて仕様に沿っているかを検査し、Credential Issuer の識別子から決まる well-known の URL（識別子にパスがあれば、/.well-known/openid-credential-issuer のあとにパスが続きます）で配信します。あわせて、ウォレットが新しい c_nonce を受け取る Nonce エンドポイントを配信し、ウォレットがその nonce を入れて署名した jwt 形式の鍵の証明（key proof）を検証して、Credential を結びつける鍵を取り出します。さらに Credential エンドポイントがあり、アクセストークンを確認し、鍵の証明を検証して、SD-JWT VC と mdoc（mso_mdoc）の Credential を（1 つまたはまとめて）発行します。クレームは利用者側のコードが渡し、その場で発行することも、後で発行することもできます。クレームがまだ用意できないときは、エンドポイントがトランザクション ID を返し、ウォレットは Deferred Credential エンドポイントで Credential を受け取ります。Notification エンドポイントは、ウォレットが Credential を受け取れたか、保存に失敗したか、削除したかを利用者側のコードに知らせます。開始の部分では、Credential Offer（ウォレットが QR コードやリンクで読み取る JSON）を組み立て、参照渡しで配信し、QR コードも描きます。認可サーバーは、Pre-Authorized Code グラント（利用者が入力するトランザクションコードつき）と、認可リクエストの issuer_state を受け付けます。クライアント ID のない匿名のウォレット（トークン要求に client_id がないもの）は受け付けません。Credential Request と Response は暗号化（JWE）できます。これらは組み込めるライブラリーで、komainu-server も、設定に [credential_issuer] があれば Credential Issuer として配信します。足りない部分はチェックリストに 1 つずつ載せています。',
          ],
        },
        vc: true,
        related: ['rfc9728', 'rfc8414', 'iso18013-5', 'wallet-attestation'],
        guides: ['issue-a-credential', 'encrypted-credentials', 'credential-issuer-library'],
      },
      {
        id: 'haip',
        numbers: ['HAIP 1.0'],
        urls: ['https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html'],
        title: { en: 'OpenID4VC High Assurance Interoperability Profile', ja: 'OpenID4VC High Assurance Interoperability Profile' },
        summary: {
          en: 'A profile that narrows OpenID4VCI and OpenID4VP to the choices that wallets, issuers and verifiers need for credentials with a high level of security.',
          ja: '高い安全性が求められる Credential のために、ウォレット、Credential Issuer、Verifier が選ぶ方法を OpenID4VCI と OpenID4VP から絞り込んだプロファイルです。',
        },
        plain: {
          en: [
            'OpenID4VCI (issuing) and OpenID4VP (presenting) leave many choices open, so two products that both follow them may still not work together. HAIP closes most of them for SD-JWT VC and mdoc credentials: which key proofs, which signature algorithms, how the wallet authenticates, which sender constraint to use. Wallets, issuers and verifiers that follow HAIP can be expected to work together.',
            'komainu has a checklist of the HAIP requirements that concern a credential issuer and its authorization server, with the status of each. SD-JWT VC and mdoc can both be issued from one authorization. komainu covers the issuing side only: the requirements of wallets, verifiers and OpenID4VP are out of the checklist. Signed Credential Issuer Metadata is a gap. The FAPI 2.0 Security Profile provisions that HAIP takes are met; the FAPI 2.0 Security Profile page has the status.',
          ],
          ja: [
            'OpenID4VCI（発行）と OpenID4VP（提示）は選択の余地が多く残っているため、どちらも仕様に従う製品同士でも、そのままでは連携できないことがあります。HAIP は SD-JWT VC と mdoc の Credential について、その多くを決めます。使える鍵の証明（key proof）、署名アルゴリズム、ウォレットの認証方法、使う送信者制約などです。HAIP に従うウォレット、Credential Issuer、Verifier は、連携できることが期待できます。',
            'komainu には、Credential Issuer とその認可サーバーに関わる HAIP の要件を 1 つずつ挙げ、それぞれの状態を示したチェックリストがあります。SD-JWT VC と mdoc は、1 回の認可でどちらも発行できます。komainu が扱うのは発行側だけで、ウォレット、Verifier、OpenID4VP の要件はチェックリストの対象外です。署名付き Credential Issuer Metadata は未対応です。HAIP が採る FAPI 2.0 Security Profile の規定は満たしています。状態は FAPI 2.0 Security Profile のページにあります。',
          ],
        },
        vc: true,
        related: ['oid4vci', 'wallet-attestation', 'sd-jwt-vc', 'fapi2-security-profile'],
        guides: ['haip', 'wallet-attestation'],
      },
      {
        id: 'rfc8949',
        numbers: ['RFC 8949'],
        urls: [rfc(8949)],
        title: { en: 'Concise Binary Object Representation (CBOR)', ja: 'Concise Binary Object Representation (CBOR)' },
        summary: {
          en: 'A compact binary data format, like JSON but in bytes. komainu reads and writes a subset of it as a library.',
          ja: 'JSON に似たデータをバイト列で表す、コンパクトな形式です。komainu は、そのサブセットの読み書きをライブラリーとして提供しています。',
        },
        plain: {
          en: [
            'CBOR stores numbers, text, byte strings, lists and key-value maps as bytes instead of text, so the data is small and quick to read. Because several byte sequences can mean the same value, a format that is signed has to say which one is used. CBOR has a deterministic encoding for this: the shortest form of every number, and map keys in a fixed order.',
            'komainu has this in the komainu-cose crate, as the building block for mdoc credentials (komainu-mdoc builds on it). It writes the deterministic encoding and reads strictly: it refuses trailing bytes, invalid text, repeated map keys and nesting that is too deep, and it does not trust a length before it has checked it against the input. It supports no floating-point numbers and no indefinite-length items.',
          ],
          ja: [
            'CBOR は、数値、テキスト、バイト列、リスト、キーと値のマップを、文字ではなくバイトで表します。データが小さく、読み取りも速くなります。同じ値を表すバイト列が複数あり得るので、署名する形式では、どれを使うかを決めておく必要があります。CBOR には、そのための決定的エンコーディングがあります。数値は最も短い形で書き、マップのキーは決まった順に並べます。',
            'komainu は、この機能を komainu-cose crate に持っています。mdoc クレデンシャルの土台で、komainu-mdoc がこれを使っています。決定的エンコーディングで書き出し、読み取りは厳密です。末尾の余分なバイト、不正なテキスト、重複したマップのキー、深すぎる入れ子を拒み、長さの宣言も入力と照らし合わせてから信用します。浮動小数点数と不定長の項目には対応していません。',
          ],
        },
        vc: true,
        related: ['rfc9052'],
        guides: ['mdoc'],
      },
      {
        id: 'rfc9052',
        numbers: ['RFC 9052', 'RFC 9053'],
        urls: [rfc(9052), rfc(9053)],
        title: { en: 'CBOR Object Signing and Encryption (COSE)', ja: 'CBOR Object Signing and Encryption (COSE)' },
        summary: {
          en: 'How to sign data and describe keys in CBOR, the counterpart of JOSE. komainu supports COSE_Sign1 with ES256 and COSE_Key as a library.',
          ja: 'CBOR で署名や鍵を表す方法で、JOSE に当たるものです。komainu は、ES256 の COSE_Sign1 と COSE_Key をライブラリーとして提供しています。',
        },
        plain: {
          en: [
            'COSE does for CBOR what JOSE (JWS and JWK) does for JSON. RFC 9052 defines the structures: a signed message (COSE_Sign1 is the one with a single signature) with protected and unprotected headers, and a key (COSE_Key). RFC 9053 defines the algorithms and the key types that go in them. The mdoc format of ISO/IEC 18013-5, a mobile driving licence for example, uses a COSE_Sign1 for the issuer\'s signature and a COSE_Key for the holder\'s key.',
            'komainu has the part that mdoc needs, in the komainu-cose crate: signing and verifying a COSE_Sign1 with ES256 (with detached payloads, external data and an x5chain header), and reading and writing a P-256 public key as a COSE_Key. It does not support the other message types, algorithms and key types, and it does not validate certificate chains itself: the caller chooses the key to verify with. Keys come from komainu-jose, and komainu-jose validates the certificate chain that komainu-mdoc puts in the x5chain header.',
          ],
          ja: [
            'COSE は、JOSE（JWS と JWK）が JSON に対して行うことを、CBOR に対して行うものです。RFC 9052 が構造を定め、保護ヘッダーと非保護ヘッダーを持つ署名付きメッセージ（署名が 1 つのものが COSE_Sign1）と、鍵（COSE_Key）を表します。RFC 9053 が、そこで使うアルゴリズムと鍵の種類を定めます。モバイル運転免許証などに使う ISO/IEC 18013-5 の mdoc は、発行者の署名に COSE_Sign1 を、ホルダーの鍵に COSE_Key を使います。',
            'komainu は、mdoc に必要な部分を komainu-cose crate に持っています。ES256 での COSE_Sign1 の署名と検証（detached payload、外部データ、x5chain ヘッダーに対応）と、P-256 の公開鍵の COSE_Key としての読み書きです。そのほかのメッセージの種類、アルゴリズム、鍵の種類には対応しておらず、証明書チェーン自体の検証もしません。検証に使う鍵は呼び出し側が選びます。鍵は komainu-jose のものを使い、x5chain の証明書チェーンの検証は komainu-jose が行います。',
          ],
        },
        vc: true,
        related: ['rfc8949', 'rfc9901', 'iso18013-5'],
        guides: ['mdoc'],
      },
      {
        id: 'rfc9901',
        numbers: ['RFC 9901'],
        urls: [rfc(9901)],
        title: {
          en: 'Selective Disclosure for JSON Web Tokens (SD-JWT)',
          ja: 'Selective Disclosure for JSON Web Tokens (SD-JWT)',
        },
        summary: {
          en: 'A JWT whose claims the holder can reveal one by one. komainu issues them (Issuer side) as a library and from komainu-server.',
          ja: 'ホルダーがクレームを 1 つずつ選んで開示できる JWT です。komainu は発行側（Issuer）をライブラリーと komainu-server で提供しています。',
        },
        plain: {
          en: [
            'A normal signed JWT is all or nothing: whoever holds it can read every claim, so showing your age means showing your name and address too. SD-JWT fixes this. The issuer replaces each claim you may want to hide with a salted hash and gives you the hidden claims separately. You pick which ones to show when you present the credential, and the verifier can still check the issuer\'s signature.',
            'komainu covers the issuer side only, as the komainu-sd-jwt crate. You give it the claims and say which ones are selectively disclosable, and it makes the disclosures, adds decoy hashes and signs the result with komainu-jose or with a signature made elsewhere. Choosing disclosures and verifying are the holder\'s and the verifier\'s work, so komainu does not do them. komainu-vci uses it to issue SD-JWT VCs, and komainu-server does so when the configuration has a [credential_issuer] section.',
          ],
          ja: [
            '通常の署名付き JWT では、受け取った人がすべてのクレームを読めてしまいます。年齢を示したいだけでも、氏名や住所まで見せることになります。SD-JWT はこれを解決します。発行者は、隠したい可能性のあるクレームをソルト付きのハッシュ値に置き換え、隠したクレーム自体はホルダーに別に渡します。ホルダーは提示するときに見せるクレームを選び、検証者は発行者の署名を確認できます。',
            'komainu が対応するのは発行者の側だけで、komainu-sd-jwt crate として提供しています。クレームと、選択的に開示できるようにする箇所を渡すと、Disclosure を作り、デコイのハッシュ値を足し、komainu-jose または外部で作った署名で署名します。Disclosure の選択と検証はホルダーと検証者の仕事なので、komainu は行いません。komainu-vci が SD-JWT VC の発行にこの crate を使い、komainu-server も、設定に [credential_issuer] があれば SD-JWT VC を発行します。',
          ],
        },
        vc: true,
        related: ['rfc9068', 'rfc7523', 'sd-jwt-vc'],
        guides: ['issue-a-credential'],
      },
      {
        id: 'sd-jwt-vc',
        numbers: ['SD-JWT VC draft-28'],
        urls: ['https://datatracker.ietf.org/doc/html/draft-ietf-oauth-sd-jwt-vc-28'],
        title: { en: 'SD-JWT-based Verifiable Credentials (SD-JWT VC)', ja: 'SD-JWT-based Verifiable Credentials (SD-JWT VC)' },
        summary: {
          en: 'A credential format built on SD-JWT, with a type (vct) and a way to find the issuer\'s key. komainu issues it, as a library, through the Credential endpoint of komainu-vci and from komainu-server. An Internet-Draft.',
          ja: 'SD-JWT を土台にしたクレデンシャルの形式で、種類（vct）と、発行者の鍵を見つける方法を定めています。komainu は発行側をライブラリー、komainu-vci の Credential エンドポイント、komainu-server で提供しています。現時点では Internet-Draft です。',
        },
        plain: {
          en: [
            'SD-JWT says how to hide claims one by one, but not what a credential looks like. SD-JWT VC adds that: a type name (vct) that tells a verifier what kind of credential it holds, a fixed JOSE type (dc+sd-jwt), a list of claims that must never be hidden, and two ways for a verifier to find the issuer\'s key: an x5c certificate chain in the header, or a JWT VC Issuer Metadata document at /.well-known/jwt-vc-issuer.',
            'komainu covers the issuer side as libraries: komainu-sd-jwt builds and signs the credential and refuses to hide the claims that must stay visible, komainu-jose writes the x5c header, and komainu-vci publishes the issuer metadata and its Credential endpoint issues the credential, immediately or later. You can wire these libraries into your own app, and komainu-server issues SD-JWT VCs with them when the configuration has a [credential_issuer] section. Type Metadata is not made (status lists are made by komainu-status-list, see the Token Status List checklist). The draft is with the RFC Editor and may still change, so the checklist is for draft-28 only.',
          ],
          ja: [
            'SD-JWT はクレームを 1 つずつ隠す方法を定めていますが、クレデンシャルがどんな形かは定めていません。SD-JWT VC がそれを補います。検証者がクレデンシャルの種類を知るための型名（vct）、固定の JOSE の型（dc+sd-jwt）、隠してはいけないクレームの一覧、そして検証者が発行者の鍵を見つける 2 つの方法（ヘッダーの x5c 証明書チェーン、または /.well-known/jwt-vc-issuer の JWT VC Issuer Metadata）です。',
            'komainu は発行側をライブラリーとして提供しています。komainu-sd-jwt がクレデンシャルを作って署名し、隠してはいけないクレームを隠そうとすると拒否します。komainu-jose が x5c ヘッダーを書き、komainu-vci が発行者のメタデータを公開し、その Credential エンドポイントがクレデンシャルを発行します。これらのライブラリーは自分のアプリに組み込めるほか、komainu-server も、設定に [credential_issuer] があれば、これらを使って SD-JWT VC を発行します。Type Metadata は作りません（ステータスリストは komainu-status-list が作ります。Token Status List のチェックリストを見てください）。このドラフトは RFC Editor 待ちの段階で、内容が変わる可能性があるため、チェックリストは draft-28 のみを対象にしています。',
          ],
        },
        vc: true,
        related: ['rfc9901', 'oid4vci', 'rfc7800', 'status-list'],
        guides: ['issue-a-credential'],
      },
      {
        id: 'iso18013-5',
        numbers: ['ISO/IEC 18013-5'],
        urls: ['https://www.iso.org/standard/69084.html'],
        title: { en: 'Mobile driving licence (mDL) application: mdoc', ja: 'Mobile driving licence (mDL) application: mdoc' },
        summary: {
          en: 'The mdoc credential format of a mobile driving licence, signed by the issuer with a certificate. komainu issues it (Issuer side) as a library, through the Credential endpoint of komainu-vci and from komainu-server. A paid ISO standard.',
          ja: 'モバイル運転免許証の mdoc というクレデンシャルの形式で、発行者が証明書つきの鍵で署名します。komainu は発行側をライブラリー、komainu-vci の Credential エンドポイント、komainu-server で提供しています。ISO の有償の規格です。',
        },
        plain: {
          en: [
            'An mdoc is the credential of ISO/IEC 18013-5, used for mobile driving licences. Each data element is wrapped as an IssuerSignedItem with a random salt, and the issuer signs a Mobile Security Object (MSO) that holds a hash of every item, the holder\'s device key and the validity period. A verifier recomputes the hashes of the items the holder shows and checks the signature, so the holder can reveal elements one by one. The signing key (the Document Signer) has an X.509 certificate issued by the issuing authority\'s CA (the IACA), and a verifier trusts the IACA, not the key.',
            'komainu covers the issuer side. The komainu-mdoc crate builds the items, the MSO and the signed IssuerSigned, and the Credential endpoint of komainu-vci issues them for the mso_mdoc format, with a Token Status List reference in the MSO. komainu-jose checks the Document Signer certificate against the Annex B.1.4 profile when you attach it, and the signing key store makes the key, gives you a certificate signing request and attaches the certificate your CA issued (komainu credential-key). Device authentication, presenting an mdoc, and revocation checking of certificates are not done. The standard is sold by ISO, so the checklist cites the sections it uses and the points that matter to an issuer.',
          ],
          ja: [
            'mdoc は、モバイル運転免許証などに使う ISO/IEC 18013-5 のクレデンシャルです。データ要素は、ランダムなソルトを加えた IssuerSignedItem として包まれ、発行者は、すべての要素のハッシュ値、ホルダーのデバイス鍵、有効期間を持つ Mobile Security Object（MSO）に署名します。検証者は、ホルダーが見せた要素のハッシュ値を計算し直して署名を確かめるので、ホルダーは要素を 1 つずつ選んで開示できます。署名の鍵（Document Signer）には、発行機関の CA（IACA）が発行した X.509 証明書があり、検証者は鍵ではなく IACA を信頼します。',
            'komainu が対応するのは発行者の側です。komainu-mdoc crate が要素、MSO、署名つきの IssuerSigned を組み立て、komainu-vci の Credential エンドポイントが mso_mdoc の形式でそれを発行します。MSO には Token Status List の参照も入ります。komainu-jose は、Document Signer の証明書を取り付けるときに Annex B.1.4 のプロファイルを検査し、署名鍵のストアは、鍵を作り、証明書署名要求（CSR）を出し、CA が発行した証明書を取り付けます（komainu credential-key）。デバイス認証、mdoc の提示、証明書の失効の確認は行いません。規格は ISO の有償なので、チェックリストには、使う節と発行者にとって大事な点だけを挙げています。',
          ],
        },
        vc: true,
        related: ['oid4vci', 'rfc9052', 'status-list', 'sd-jwt-vc'],
        guides: ['mdoc'],
      },
      {
        id: 'status-list',
        numbers: ['Token Status List draft-21'],
        urls: ['https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21'],
        title: { en: 'Token Status List', ja: 'Token Status List' },
        summary: {
          en: 'A compact, compressed list that holds the status (valid, revoked, suspended) of many tokens, and how to publish it as a signed JWT or CWT. komainu is the issuing side: it allocates the entries, changes the statuses and serves the tokens. An Internet-Draft.',
          ja: '大量のトークンの状態（有効、失効、一時停止）を圧縮した 1 つのリストに持たせ、署名付きの JWT か CWT として公開する方法を定めています。komainu は発行側で、エントリーの割り当て、状態の変更、トークンの配信を提供しています。現時点では Internet-Draft です。',
        },
        plain: {
          en: [
            'Revoking a credential means telling every verifier. A Status List does it with one small file: each credential gets a position (an index) in a long list of bits, and the list says whether that position is valid, revoked or suspended. The list is compressed, signed as a Status List Token (a JWT or a CWT), and fetched from a URL that the credential carries in its status claim. Because many credentials share the list, a verifier that asks for it does not tell the issuer which credential it is checking.',
            'komainu-status-list covers the issuing side as a library: it encodes the list, signs the token, hands out random indexes without reusing them, keeps the statuses in memory or Postgres, and komainu-vc-http serves the tokens and the aggregation with an axum Router. With the status-list feature, the Credential endpoint of komainu-vci puts a status reference into every credential it issues, in the status claim of an SD-JWT VC and in the status of the MSO of an mdoc. There is no HTTP API to change a status, and komainu does not check the status of a credential (the verifier side). The draft is still in progress, so the checklist is for draft-21 only.',
          ],
          ja: [
            'クレデンシャルを失効させるには、すべての検証者にそれを伝えなければなりません。Status List は小さな 1 つのファイルでそれを行います。クレデンシャルごとに長いビット列の中の位置（インデックス）を割り当て、その位置が有効か、失効か、一時停止かをリストが示します。リストは圧縮され、Status List Token（JWT か CWT）として署名され、クレデンシャルの status クレームにある URL から取得されます。多くのクレデンシャルが 1 つのリストを共有するため、リストを取りに来た検証者がどのクレデンシャルを確かめているかは発行者に伝わりません。',
            'komainu-status-list は発行側をライブラリーとして提供しています。リストを符号化し、トークンに署名し、再利用しないランダムなインデックスを割り当て、状態をメモリか Postgres に保存します。トークンと Aggregation は komainu-vc-http が axum の Router で配信します。feature status-list を使うと、komainu-vci の Credential エンドポイントが発行するすべてのクレデンシャルに status の参照が入ります（SD-JWT VC は status クレーム、mdoc は MSO の status）。状態を変える HTTP の API はなく、komainu はクレデンシャルの状態の確認（検証者側）をしません。このドラフトはまだ作業中で変わる可能性があるため、チェックリストは draft-21 のみを対象にしています。',
          ],
        },
        vc: true,
        related: ['sd-jwt-vc', 'iso18013-5', 'oid4vci'],
        guides: ['credential-features'],
      },
    ],
  },
];

export const allSpecs: Spec[] = specGroups.flatMap((group) => group.specs);

// id と slug の取り違えは、読み込み時にビルドを止める。
{
  const ids = new Set(allSpecs.map((spec) => spec.id));
  const slugs = new Set(['', ...guidePages.map((page) => page.slug)]);
  for (const spec of allSpecs) {
    for (const id of spec.related) {
      if (!ids.has(id)) throw new Error(`src/data/specs.ts: ${spec.id} の related に知らない仕様 ${id} があります`);
    }
    for (const slug of spec.guides) {
      if (!slugs.has(slug)) throw new Error(`src/data/specs.ts: ${spec.id} の guides に知らないガイド ${slug} があります`);
    }
    if (spec.numbers.length !== spec.urls.length) {
      throw new Error(`src/data/specs.ts: ${spec.id} の numbers と urls の数が違います`);
    }
  }
}

export function specById(id: string): Spec {
  const spec = allSpecs.find((s) => s.id === id);
  if (!spec) throw new Error(`src/data/specs.ts に ${id} がありません`);
  return spec;
}

/** 仕様ごとのページへのリンク（言語の接頭辞なし）。 */
export const specHref = (id: string): string => `/specs/${id}/`;
