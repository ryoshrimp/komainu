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
  /** やさしい説明。各言語 2 段落。 */
  plain: Localized<[string, string]>;
  mcp?: boolean;
  /** いっしょに使う仕様の id（1〜4 個）。T4 で表示する。 */
  related: string[];
  /** 「In komainu」に出すガイドの slug（0〜3 個）。'' は Run the server。T4 で表示する。 */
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
          ja: '土台となる仕様です。アプリが、ユーザーに代わって動くためのトークンを受け取る流れを決めています。implicit と password の方式はありません。',
        },
        plain: {
          en: [
            'OAuth 2.0 answers one question: how can an app act for a user without ever seeing the user\'s password? The user signs in at the authorization server, the server hands the app a token, and the app shows that token to an API. This spec defines the endpoints, the way a client proves who it is, and the grants, which are the different ways of asking for a token.',
            'komainu supports the authorization code grant (always with PKCE), the client credentials grant and the refresh token grant, plus the JWT bearer grant of RFC 7523. It has no implicit grant and no password grant, because both are known to be unsafe.',
          ],
          ja: [
            'OAuth 2.0 は「アプリがユーザーのパスワードを知らないまま、ユーザーに代わって動くにはどうするか」に答える仕組みです。ユーザーは認可サーバーでサインインし、サーバーがアプリにトークンを渡し、アプリはそのトークンを API に見せます。この仕様は、そのためのエンドポイント、クライアントが自分を証明する方法、トークンの頼み方（グラント）を決めています。',
            'komainu は、認可コードグラント（必ず PKCE つき）、クライアントクレデンシャルグラント、リフレッシュトークングラントに対応し、RFC 7523 の JWT ベアラーグラントも使えます。implicit グラントとパスワードグラントは、危険と分かっているので入れていません。',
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
          ja: '盗まれた認可コードを使わせないための仕組みです。S256 だけで、すべてのクライアントに必須です。',
        },
        plain: {
          en: [
            'During sign-in the authorization server gives the app a one-time code, and the app trades it for a token. If someone intercepts the code on the way, they could trade it too. PKCE closes that hole: the app makes up a secret, sends only a fingerprint of it at the start, and has to show the secret itself when it trades the code. Only the app that started the sign-in knows it.',
            'komainu requires PKCE for every client, public or confidential, and accepts only the S256 method. There is no setting to turn PKCE off and no plain method.',
          ],
          ja: [
            'サインインの途中で、認可サーバーはアプリに 1 回だけ使えるコードを渡し、アプリはそれをトークンに交換します。そのコードが途中で盗まれると、盗んだ人も交換できてしまいます。PKCE はこれを防ぎます。アプリは秘密の値を自分で作り、最初にはその指紋だけを送り、コードを交換するときに秘密そのものを見せます。サインインを始めたアプリだけが、その秘密を知っています。',
            'komainu は、公開クライアントも機密クライアントも、すべてに PKCE を求め、方式は S256 だけを受け付けます。PKCE を切る設定も plain 方式もありません。',
          ],
        },
        mcp: true,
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
          ja: 'どのサーバーが答えたのかをクライアントに伝え、2 つのサーバーを取り違えないようにします。',
        },
        plain: {
          en: [
            'An app that works with several authorization servers can be tricked. An attacker runs one of the servers and makes the app send a code meant for an honest server to the attacker, or the other way around. This is called a mix-up attack. The fix is small: every answer carries an iss value that names the server it came from, and the app checks it.',
            'komainu always supports it. Every authorization response that goes back to a client by redirect carries iss, and the server metadata says so. There is no option to turn it off.',
          ],
          ja: [
            '複数の認可サーバーを相手にするアプリは、だまされることがあります。攻撃者が自分でサーバーの 1 つを動かし、本物のサーバー宛てのコードを攻撃者に送らせたり、その逆をさせたりします。これを取り違え攻撃（mix-up attack）と呼びます。対策は小さく、すべての応答に、どのサーバーから来たかを示す iss の値を付け、アプリがそれを確かめます。',
            'komainu はこれに常に対応しています。クライアントへリダイレクトで返す認可応答にはすべて iss が付き、サーバーのメタデータにもそのことが書かれます。切る設定はありません。',
          ],
        },
        related: ['rfc9700', 'rfc8414'],
        guides: [],
      },
      {
        id: 'rfc9700',
        numbers: ['RFC 9700'],
        urls: [rfc(9700)],
        title: { en: 'Best Current Practice for OAuth 2.0 Security', ja: 'Best Current Practice for OAuth 2.0 Security' },
        summary: {
          en: 'The current security advice for OAuth 2.0. komainu follows it by default.',
          ja: 'OAuth 2.0 を安全に使うための、今の標準的な助言です。komainu は初期設定でこれに従います。',
        },
        plain: {
          en: [
            'OAuth 2.0 has been around for a long time, and people have learned which ways of using it get attacked. This document collects that experience as advice for authorization servers, clients and resource servers: match redirect URIs exactly, use PKCE, drop the implicit grant, keep tokens short-lived, and so on. It is a list of good habits, and each one answers a real attack.',
            'komainu follows this advice by default, so most of the safe choices need no setting. The checklist goes through the advice that concerns an authorization server, and any item komainu does not yet meet is tracked in an issue.',
          ],
          ja: [
            'OAuth 2.0 は長く使われてきて、どんな使い方が攻撃されるのかが分かってきました。この文書は、その経験を、認可サーバー、クライアント、リソースサーバーへの助言としてまとめたものです。リダイレクト URI を完全一致で照合する、PKCE を使う、implicit グラントをやめる、トークンの寿命を短くする、などです。どれも実際にあった攻撃への答えになっています。',
            'komainu は初期設定でこの助言に従っているので、安全な選択の多くは設定なしで効いています。チェックリストでは、認可サーバーに関わる助言を 1 つずつたどり、まだ満たしていないものは Issue で追っています。',
          ],
        },
        related: ['rfc6749', 'rfc7636', 'rfc8707', 'rfc6750'],
        guides: [],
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
          ja: 'クライアントが API にトークンを送る方法と、API が断るときの返事の仕方です。',
        },
        plain: {
          en: [
            'A bearer token works like a key card: whoever holds it can use it. This spec says how a client sends the token to an API (in the Authorization header, as "Bearer" followed by the token), and how the API answers when it refuses: a 401 or 403 status and a WWW-Authenticate header that says what went wrong.',
            'komainu issues bearer tokens, and the komainu-resource-server crate does the API side: an axum layer and a few functions that read the token, check it and build the refusal. The checklist covers a resource server that uses that crate.',
          ],
          ja: [
            'ベアラートークンは、社員証のようなものです。持っている人なら誰でも使えます。この仕様は、クライアントが API にトークンを送る方法（Authorization ヘッダーに「Bearer」とトークンを並べる）と、API が断るときの返事（401 か 403 の状態と、何が悪かったかを伝える WWW-Authenticate ヘッダー）を決めています。',
            'komainu はベアラートークンを発行し、API 側は komainu-resource-server クレートが受け持ちます。トークンを読み、確かめ、断りの返事を作る axum のレイヤーと関数です。チェックリストは、このクレートを使うリソースサーバーについて書いています。',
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
          ja: 'クライアントが、もう要らなくなったトークンを返せるようにします。',
        },
        plain: {
          en: [
            'Sometimes a client no longer needs a token, for example when the user signs out. Instead of leaving the token to expire on its own, the client can tell the authorization server to cancel it. That way a token that leaks later is already useless.',
            'komainu has a POST /revoke endpoint. It keeps no revocation state for a single token: a token is valid only while its grant is active, so revoking an access token or a refresh token cancels the whole grant, and every token of that grant stops working at once.',
          ],
          ja: [
            'ユーザーがサインアウトしたときなど、クライアントがトークンを要らなくなることがあります。トークンが期限で切れるのを待たずに、クライアントが認可サーバーへ取り消しを頼めるようにするのがこの仕様です。あとでトークンが漏れても、もう使えない状態になっています。',
            'komainu には POST /revoke のエンドポイントがあります。トークン 1 つごとの取り消しの記録は持たず、トークンはグラントが有効な間だけ使えます。そのため、アクセストークンでもリフレッシュトークンでも、取り消すとグラントごと取り消され、同じグラントのトークンは全部いっぺんに使えなくなります。',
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
          ja: 'API が、トークンがまだ有効かどうかを認可サーバーに問い合わせられるようにします。',
        },
        plain: {
          en: [
            'An API that receives a token has to decide whether to trust it. If the token is just a random string, the API cannot tell by looking. Token introspection lets the API send the token to the authorization server and ask: is it still active, and who and what is it for? The server answers with a small JSON document.',
            'komainu answers at POST /introspect. A resource server that wants to use it needs a client that is registered with introspection allowed. Because komainu looks the token up each time, a revoked token is reported as not active right away.',
          ],
          ja: [
            'トークンを受け取った API は、それを信じてよいかを決めなければなりません。トークンがただのランダムな文字列だと、見ただけでは分かりません。トークンのイントロスペクションでは、API がトークンを認可サーバーに送り、「まだ有効か、誰の何のためのものか」を尋ねます。サーバーは小さな JSON で答えます。',
            'komainu は POST /introspect で答えます。使いたいリソースサーバーは、イントロスペクションを許可したクライアントとして登録しておく必要があります。komainu は毎回トークンを引いて調べるので、取り消されたトークンはすぐに「有効でない」と返ります。',
          ],
        },
        related: ['rfc9068', 'rfc9701', 'rfc8707', 'rfc6750'],
        guides: ['token-introspection', 'protect-an-mcp-server'],
      },
      {
        id: 'rfc9068',
        numbers: ['RFC 9068'],
        urls: [rfc(9068)],
        title: { en: 'JWT Profile for OAuth 2.0 Access Tokens', ja: 'JWT Profile for OAuth 2.0 Access Tokens' },
        summary: {
          en: 'A standard shape for access tokens that an API can check by itself.',
          ja: 'API が自分だけで確かめられる、アクセストークンの標準的な形です。',
        },
        plain: {
          en: [
            'An access token can be an opaque string that only the authorization server understands, or a JWT: a signed document that carries who the token is for, what it allows and when it expires. A JWT can be checked with the server\'s public key, so the API does not have to call the server each time. This spec fixes which fields the JWT holds and what the API must check.',
            'In komainu, opaque or JWT is chosen per client. A JWT needs signing keys to be set up. One thing to know: an API that only checks the signature does not learn about a revocation, and accepts the token until it expires, so keep the lifetime short or use introspection.',
          ],
          ja: [
            'アクセストークンは、認可サーバーだけが意味を知っている不透明な文字列にも、JWT にもできます。JWT は、誰のためのものか、何を許すか、いつまで有効かを書き込んだ署名つきの文書で、サーバーの公開鍵で確かめられます。そのため、API は毎回サーバーに問い合わせなくて済みます。この仕様は、JWT にどの項目を入れるか、API が何を確かめるかを決めています。',
            'komainu では、不透明か JWT かをクライアントごとに選びます。JWT を使うには署名鍵の設定が要ります。気をつけたいのは、署名だけを確かめる API は取り消しに気づかず、期限まではトークンを受け入れる点です。寿命を短くするか、イントロスペクションを使ってください。',
          ],
        },
        related: ['rfc7662', 'rfc8707', 'rfc6750', 'rfc10017'],
        guides: ['jwt-access-tokens', 'protect-an-mcp-server'],
      },
      {
        id: 'rfc9701',
        numbers: ['RFC 9701'],
        urls: [rfc(9701)],
        title: { en: 'JWT Response for OAuth Token Introspection', ja: 'JWT Response for OAuth Token Introspection' },
        summary: {
          en: 'The introspection answer as a signed JWT, so it can be kept as proof.',
          ja: 'イントロスペクションの答えを署名つきの JWT で返し、証拠として残せるようにします。',
        },
        plain: {
          en: [
            'A normal introspection answer is plain JSON, so the API has to trust the connection it came through. With this spec the authorization server can sign the answer as a JWT. The API can then check who issued it and who it is for, and can keep it as proof of what the server said at that moment.',
            'komainu can answer introspection in JSON or as a signed JWT, as the resource server asks. The signed answer needs signing keys to be set up, like JWT access tokens do.',
          ],
          ja: [
            '普通のイントロスペクションの答えはただの JSON なので、API は、それが届いた通信路を信じるしかありません。この仕様を使うと、認可サーバーが答えを JWT として署名できます。API は誰が出したものか、誰宛てのものかを確かめられ、サーバーがその時点で何と答えたかの証拠として残せます。',
            'komainu は、リソースサーバーの求めに応じて、イントロスペクションの答えを JSON か署名つきの JWT で返せます。署名つきの答えには、JWT のアクセストークンと同じく署名鍵の設定が要ります。',
          ],
        },
        related: ['rfc7662', 'rfc8707', 'rfc9068', 'rfc6750'],
        guides: ['token-introspection'],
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
          ja: 'クライアントが、共有の秘密の代わりに署名つきの JWT で自分を証明します。署名は RS256 と ES256 です。',
        },
        plain: {
          en: [
            'A client normally proves who it is with a secret that it shares with the server. A shared secret has to be stored in two places and can leak from either. With this spec the client signs a short JWT (an assertion) with its own private key, and the server checks it with the public key, so the secret never travels. The same idea also lets a trusted outside issuer vouch for a user.',
            'komainu supports both uses, and they go through the same check: private_key_jwt client authentication, and the jwt-bearer grant. It accepts RS256 and ES256 only, an assertion lives at most 300 seconds, and every jti can be used once. SAML assertions are not supported.',
          ],
          ja: [
            'クライアントは普通、サーバーと共有している秘密で自分を証明します。共有の秘密は 2 か所に置くことになり、どちらからも漏れ得ます。この仕様では、クライアントが自分の秘密鍵で短い JWT（アサーション）に署名し、サーバーが公開鍵で確かめます。秘密そのものは通信路を通りません。同じ考え方で、信頼できる外部の発行者がユーザーを保証することもできます。',
            'komainu は両方の使い方に対応し、どちらも同じ検査を通ります。private_key_jwt によるクライアント認証と、jwt-bearer グラントです。署名は RS256 と ES256 だけ、アサーションの寿命は最長 300 秒、jti は 1 回しか使えません。SAML のアサーションには対応していません。',
          ],
        },
        related: ['rfc6749', 'rfc8414', 'rfc9068', 'client-id-metadata-document'],
        guides: [],
      },
      {
        id: 'rfc7591',
        numbers: ['RFC 7591'],
        urls: [rfc(7591)],
        title: { en: 'Dynamic Client Registration', ja: 'Dynamic Client Registration' },
        summary: {
          en: 'Lets a client register itself. Off unless you turn it on.',
          ja: 'クライアントが自分で登録できるようにします。有効にしない限り無効です。',
        },
        plain: {
          en: [
            'Normally an administrator registers each client by hand. That does not work when a client cannot be known in advance, such as an MCP client that connects to many servers. With dynamic client registration, a client sends its details (name, redirect URIs and so on) to a registration endpoint and gets a client ID back.',
            'In komainu this is off by default. You can allow it with an initial access token that an administrator issues, or open it to anyone, and registration then happens at POST /register. Opening it to anyone is a choice to make carefully.',
          ],
          ja: [
            '普通は、管理者がクライアントを 1 つずつ手で登録します。多くのサーバーにつなぐ MCP クライアントのように、前もって分からないクライアントでは、これでは間に合いません。動的クライアント登録では、クライアントが名前やリダイレクト URI などを登録用のエンドポイントに送り、クライアント ID を受け取ります。',
            'komainu では、初期状態では無効です。管理者が発行する初期アクセストークンを持つ人だけに許すか、誰にでも開くかを選べて、登録は POST /register で行います。誰にでも開くのは、慎重に決めてください。',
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
          ja: '登録したクライアントが、自分の登録内容を読み、変え、削除できるようにします。',
        },
        plain: {
          en: [
            'After a client registers itself, its details may change: a new redirect URI, a new name, or the client is simply not needed any more. This spec gives the client a way to read, update and delete its own registration, using a special registration access token that it received when it registered.',
            'komainu offers GET, PUT and DELETE on /register/{client_id}. The endpoint exists only when dynamic registration is turned on; otherwise it answers 404. It manages dynamic clients only, not the ones an administrator registered.',
          ],
          ja: [
            'クライアントが自分で登録したあとも、リダイレクト URI や名前が変わったり、そもそも要らなくなったりします。この仕様は、登録のときに受け取る専用の登録アクセストークンを使って、クライアントが自分の登録内容を読み、更新し、削除する方法を決めています。',
            'komainu には /register/{client_id} への GET、PUT、DELETE があります。このエンドポイントは動的登録が有効なときだけあり、無効なときは 404 を返します。扱うのは動的登録されたクライアントだけで、管理者が登録したものは対象外です。',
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
          en: 'Rules for apps on phones and desktops.',
          ja: 'スマートフォンやデスクトップのアプリのための決まりです。',
        },
        plain: {
          en: [
            'A command-line tool or a phone app cannot keep a secret, because anyone can take the app apart. This spec says how such apps should sign users in: open the system browser rather than an embedded view, use PKCE, and receive the answer through a redirect to the app itself, such as a loopback address on the local machine or a link the operating system hands to the app.',
            'komainu treats a native app as a public client, with no secret. It accepts loopback redirect URIs with any port and claimed https redirect URIs, and accepts private-use URI schemes only when the operator turns them on. Public clients are off by default, and work only when the operator sets clients.allow_public = true.',
          ],
          ja: [
            'コマンドラインのツールやスマートフォンのアプリは、秘密を隠しておけません。誰でもアプリを分解できるからです。この仕様は、そうしたアプリのサインインの仕方を決めています。埋め込みの画面ではなくシステムのブラウザーを開く、PKCE を使う、自分のマシンのループバックアドレスや、OS がアプリに渡してくれるリンクなど、アプリ自身へのリダイレクトで答えを受け取る、というものです。',
            'komainu は、ネイティブアプリを、秘密を持たない公開クライアントとして扱います。ポート番号が何でもよいループバックのリダイレクト URI と、アプリが所有を示した https のリダイレクト URI を受け付け、プライベート URI スキームは運用者が有効にしたときだけ受け付けます。公開クライアントは初期状態では無効で、運用者が clients.allow_public = true にしたときだけ使えます。',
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
          en: 'Rules for apps that run in the browser.',
          ja: 'ブラウザーの中で動くアプリのための決まりです。',
        },
        plain: {
          en: [
            'A single-page app runs in the user\'s browser, where its code and its tokens can be reached by any script on the page. This spec lists what such an app, its backend and the authorization server should do to limit the damage: use PKCE, keep refresh tokens from living forever, and answer cross-origin requests (CORS) only for the pages that should be allowed.',
            'In komainu, CORS for the token and revocation endpoints is decided per client on the actual request, with no wildcard. A public client lists the origins of its pages. Refresh tokens can be given a maximum lifetime with refresh_token_max_lifetime; the default is unlimited, so a deployment that serves browser-based clients should set it.',
          ],
          ja: [
            'シングルページアプリはユーザーのブラウザーの中で動き、コードもトークンも、同じページで動くどのスクリプトからも読み取れます。この仕様は、被害を小さくするために、アプリ、そのバックエンド、認可サーバーがすることを並べています。PKCE を使う、リフレッシュトークンを永遠に生かさない、許すべきページにだけ別のオリジンからのリクエスト（CORS）に答える、などです。',
            'komainu では、トークンと取り消しのエンドポイントの CORS を、ワイルドカードを使わず、実際のリクエストごとにクライアント単位で決めます。公開クライアントは、自分のページのオリジンを登録します。リフレッシュトークンの最長の寿命は refresh_token_max_lifetime で決められますが、初期値は無制限です。ブラウザーベースのクライアントを扱うなら、設定してください。',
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
          ja: 'クライアントが https の URL を自分の ID にし、サーバーがその URL から詳細を読みます。登録は要りません。まだインターネットドラフトです。',
        },
        plain: {
          en: [
            'Registering every client in advance does not scale, and registering them on the fly fills the server with records. This draft takes a different route: a client uses an https URL as its client ID, and the authorization server fetches the JSON document at that URL to learn the client\'s redirect URIs, how it signs in, and its keys. The client needs no registration at all.',
            'komainu supports this as an opt-in feature that is off by default. The operator can limit which hosts the server will fetch from with allowed_hosts. The draft is not an RFC yet and may change, so the checklist is for draft-03 only.',
          ],
          ja: [
            'クライアントを前もって全部登録するのは大変で、その場で登録させるとサーバーが記録でいっぱいになります。このドラフトは別の道を取ります。クライアントが https の URL を自分のクライアント ID にし、認可サーバーがその URL の JSON を取りに行って、リダイレクト URI、サインインの方法、鍵を知ります。クライアントの登録はまったく要りません。',
            'komainu は、これを、初期状態では無効のオプトインの機能として持っています。運用者は allowed_hosts で、サーバーが取りに行ってよいホストを絞れます。このドラフトはまだ RFC ではなく、変わるかもしれないので、チェックリストは draft-03 だけが対象です。',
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
          ja: 'クライアントがサーバーのエンドポイントを見つけるための JSON 文書です。',
        },
        plain: {
          en: [
            'A client that wants to use an authorization server needs to know where its endpoints are and what it supports. Instead of copying URLs by hand, the client reads a JSON document that the server publishes at a well-known address built from its issuer. The document lists the endpoints, the grants, the signing methods and more.',
            'komainu serves this document at GET /.well-known/oauth-authorization-server. It is plain JSON by default; with signing keys set up, the operator can also publish it as signed metadata. The operator can add members to it, and the checklist says which ones komainu fills in itself.',
          ],
          ja: [
            '認可サーバーを使いたいクライアントは、エンドポイントがどこにあり、何に対応しているかを知る必要があります。URL を手で写す代わりに、サーバーが、発行者の URL から決まる場所（well-known）に置く JSON 文書を読みます。この文書には、エンドポイント、対応するグラント、署名方式などが並びます。',
            'komainu はこの文書を GET /.well-known/oauth-authorization-server で返します。初期状態ではただの JSON ですが、署名鍵を設定すれば、署名つきのメタデータも載せられます。運用者がメンバーを足すこともでき、komainu 自身が埋めるものはチェックリストに書いてあります。',
          ],
        },
        mcp: true,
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
          ja: 'クライアントがトークンの使い先の API を名指しし、ほかの場所では使えないようにします。',
        },
        plain: {
          en: [
            'A token that works at every API is dangerous: if one API is careless or hostile, it can replay the token at the others. This spec adds a resource parameter to the authorization and token requests. The client says which API it wants the token for, and the authorization server ties the token to that API through its audience (aud).',
            'komainu reads the resource parameter and limits the token to it, so an API that checks the audience refuses a token that was meant for another API. The checklist also notes what a client and a resource server need to do on their side.',
          ],
          ja: [
            'どの API でも通るトークンは危険です。1 つの API が不注意だったり悪意があったりすると、そのトークンをほかの API で使い回せてしまいます。この仕様は、認可リクエストとトークンリクエストに resource パラメーターを足します。クライアントはどの API 向けのトークンかを伝え、認可サーバーは、トークンの audience（aud）でそれを API に結びつけます。',
            'komainu は resource パラメーターを読み、トークンをそれに限ります。audience を確かめる API は、別の API 向けのトークンを断ります。クライアントとリソースサーバーの側ですることも、チェックリストに書いてあります。',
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
          ja: 'API が、どの認可サーバーからトークンをもらえばよいかをクライアントに伝えます。',
        },
        plain: {
          en: [
            'A client that has never seen your API does not know where to get a token for it. With this spec, the API answers that question itself. It puts a small JSON document at a fixed address, and every time it turns a request away, it tells the client where that document is.',
            'The document names the API, lists the authorization servers that issue tokens for it, and says which scopes it knows. The client reads it, goes to the right authorization server, and comes back with a token.',
          ],
          ja: [
            'あなたの API を初めて見るクライアントは、トークンをどこでもらえばよいか知りません。この仕様では、API 自身がその問いに答えます。API は小さな JSON 文書を決まった場所に置き、リクエストを断るたびに、その文書の場所をクライアントに伝えます。',
            '文書には、API の名前、その API のトークンを発行する認可サーバー、API が知っているスコープが書かれています。クライアントはこれを読み、正しい認可サーバーへ行き、トークンを持って戻ってきます。',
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
          ja: 'MCP クライアントが、リソースサーバーである MCP サーバーのトークンを受け取る方法です。版は 2026-07-28 です。',
        },
        plain: {
          en: [
            'The Model Context Protocol (MCP) lets AI apps talk to tools and data. When an MCP server is open to the internet, it has to know who is calling. The MCP authorization spec does not invent a new scheme. It picks OAuth pieces and says how they fit together: the MCP server is a resource server, an authorization server issues the tokens, and the client finds the one from the other through metadata.',
            'komainu plays two roles here. komainu-http is the authorization server, and komainu-resource-server is the library for the MCP server. The client side is not komainu\'s work, and the checklist lists it in a single row. A few known gaps are tracked in issues.',
          ],
          ja: [
            'Model Context Protocol（MCP）は、AI アプリがツールやデータとやり取りするための決まりです。MCP サーバーをインターネットに出すなら、誰が呼んでいるのかを知る必要があります。MCP の認可の仕様は、新しい仕組みを作らず、OAuth の部品を選んで、どう組み合わせるかを決めています。MCP サーバーはリソースサーバーで、トークンは認可サーバーが発行し、クライアントはメタデータをたどって一方から他方を見つけます。',
            'komainu はここで 2 つの役を担います。komainu-http が認可サーバー、komainu-resource-server が MCP サーバーのためのライブラリです。クライアントの側は komainu の仕事ではなく、チェックリストでは 1 行にまとめています。いくつかの既知の未対応は、Issue で追っています。',
          ],
        },
        mcp: true,
        related: ['rfc8414', 'rfc9728', 'rfc8707', 'rfc6750'],
        guides: ['protect-an-mcp-server'],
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
