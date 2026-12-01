// サイトに載せる仕様の一覧。対応状況の正本は README.md と docs/security/*.md。
// checklist が true の仕様は docs/security/<id>.md から仕様ごとのページを作る。
import type { Localized } from '../i18n';

export interface Spec {
  /** ページの URL と行の id に使う。例: rfc9728 */
  id: string;
  /** 表示する番号。2 つの RFC を 1 行にまとめることがある。 */
  numbers: string[];
  title: string;
  /** 予備知識のない人に向けた 1 行の説明。 */
  summary: string;
  mcp?: boolean;
  checklist?: boolean;
  /** 仕様ごとのページの「In plain words」。なければチェックリストの前書きを使う。 */
  plain?: string[];
}

export interface SpecGroup {
  title: Localized;
  specs: Spec[];
}

export const specGroups: SpecGroup[] = [
  {
    title: { en: 'Core', ja: '基本' },
    specs: [
      {
        id: 'rfc6749',
        numbers: ['RFC 6749'],
        title: 'The OAuth 2.0 Authorization Framework',
        summary: 'The base: how an app gets a token to act for a user. No implicit or password grant.',
      },
      {
        id: 'rfc7636',
        numbers: ['RFC 7636'],
        title: 'Proof Key for Code Exchange (PKCE)',
        summary: 'Stops a stolen authorization code from being used. S256 only, required for every client.',
        mcp: true,
      },
      {
        id: 'rfc9207',
        numbers: ['RFC 9207'],
        title: 'Authorization Server Issuer Identification',
        summary: 'Tells the client which server answered, so two servers cannot be mixed up.',
      },
      {
        id: 'rfc9700',
        numbers: ['RFC 9700'],
        title: 'Best Current Practice for OAuth 2.0 Security',
        summary: 'The current security advice for OAuth 2.0. komainu follows it by default.',
        checklist: true,
      },
    ],
  },
  {
    title: { en: 'Tokens', ja: 'トークン' },
    specs: [
      {
        id: 'rfc6750',
        numbers: ['RFC 6750'],
        title: 'Bearer Token Usage',
        summary: 'How a client sends a token to an API, and how the API says no.',
        mcp: true,
        checklist: true,
      },
      {
        id: 'rfc7009',
        numbers: ['RFC 7009'],
        title: 'Token Revocation',
        summary: 'Lets a client hand back a token it no longer needs.',
      },
      {
        id: 'rfc7662',
        numbers: ['RFC 7662'],
        title: 'Token Introspection',
        summary: 'Lets an API ask the server whether a token is still good.',
        checklist: true,
      },
      {
        id: 'rfc9068',
        numbers: ['RFC 9068'],
        title: 'JWT Profile for OAuth 2.0 Access Tokens',
        summary: 'A standard shape for access tokens that an API can check by itself.',
        checklist: true,
      },
      {
        id: 'rfc9701',
        numbers: ['RFC 9701'],
        title: 'JWT Response for OAuth Token Introspection',
        summary: 'The introspection answer as a signed JWT, so it can be kept as proof.',
        checklist: true,
      },
    ],
  },
  {
    title: { en: 'Clients', ja: 'クライアント' },
    specs: [
      {
        id: 'rfc7523',
        numbers: ['RFC 7521', 'RFC 7523'],
        title: 'Assertion Framework and JWT Profile',
        summary: 'A client proves who it is with a signed JWT instead of a shared secret. RS256 and ES256.',
      },
      {
        id: 'rfc7591',
        numbers: ['RFC 7591'],
        title: 'Dynamic Client Registration',
        summary: 'Lets a client register itself. Off unless you turn it on.',
        mcp: true,
        checklist: true,
      },
      {
        id: 'rfc7592',
        numbers: ['RFC 7592'],
        title: 'Dynamic Client Registration Management',
        summary: 'Lets a registered client read, change or delete its own registration.',
        checklist: true,
      },
      {
        id: 'rfc8252',
        numbers: ['RFC 8252'],
        title: 'OAuth 2.0 for Native Apps',
        summary: 'Rules for apps on phones and desktops.',
      },
      {
        id: 'rfc10017',
        numbers: ['RFC 10017'],
        title: 'OAuth 2.0 for Browser-Based Applications',
        summary: 'Rules for apps that run in the browser.',
        checklist: true,
      },
    ],
  },
  {
    title: { en: 'Discovery and resources', ja: 'ディスカバリーとリソース' },
    specs: [
      {
        id: 'rfc8414',
        numbers: ['RFC 8414'],
        title: 'Authorization Server Metadata',
        summary: "A JSON document where a client finds the server's endpoints. Not signed.",
        mcp: true,
      },
      {
        id: 'rfc8707',
        numbers: ['RFC 8707'],
        title: 'Resource Indicators',
        summary: 'The client names the API a token is for, so the token cannot be used anywhere else.',
        mcp: true,
        checklist: true,
      },
      {
        id: 'rfc9728',
        numbers: ['RFC 9728'],
        title: 'Protected Resource Metadata',
        summary: 'An API tells a client which authorization server to get a token from.',
        mcp: true,
        checklist: true,
        plain: [
          'A client that has never seen your API does not know where to get a token for it. With this spec, the API answers that question itself. It puts a small JSON document at a fixed address, and every time it turns a request away, it tells the client where that document is.',
          'The document names the API, lists the authorization servers that issue tokens for it, and says which scopes it knows. The client reads it, goes to the right authorization server, and comes back with a token.',
        ],
      },
    ],
  },
];

export const allSpecs: Spec[] = specGroups.flatMap((group) => group.specs);

/** 仕様の行、または仕様ごとのページへのリンク。 */
export function specHref(id: string): string {
  const spec = allSpecs.find((s) => s.id === id);
  if (!spec) throw new Error(`src/data/specs.ts に ${id} がありません`);
  return spec.checklist ? `/specs/${id}/` : `/specs/#${id}`;
}
