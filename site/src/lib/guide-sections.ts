// 元文書（docs/getting-started.md、docs/credential-issuance.md、docs/fapi2.md、docs/mcp.md、README.md）の節を、どのガイドのページに出すかを決める。
import type { Localized } from '../i18n';
import { readRepoFile } from './repo';

export type GuideGroup = 'first' | 'guides' | 'fapi' | 'credentials' | 'reference';

export interface GuidePage {
  slug: string;
  title: Localized;
  group: GuideGroup;
  /** リポジトリの根からのパス。 */
  source: string;
  /** 取り込む「## 」見出し（順に並べる）。変わったらビルドを止める。'*' は題名（「# 」）のあとの全部。 */
  headings: string[] | '*';
  /**
   * ページの上に「This guide continues from <ページ>.」を出すときの、前のページの slug。
   * '' は Run the server（/get-started/）。undefined なら出さない。
   */
  continuesFrom?: string;
}

const GS = 'docs/getting-started.md';
const CI = 'docs/credential-issuance.md';
const FAPI = 'docs/fapi2.md';

export const guidePages: GuidePage[] = [
  { slug: 'authorization-code', title: { en: 'Authorization code flow', ja: '認可コードフロー' }, group: 'first', source: GS, headings: ['6. Authorization code'], continuesFrom: '' },
  { slug: 'embed-in-axum', title: { en: 'Embed in an axum app', ja: 'axum アプリに組み込む' }, group: 'first', source: 'README.md', headings: ['Embedding as a library'] },
  { slug: 'protect-an-mcp-server', title: { en: 'Protect an MCP server', ja: 'MCP サーバーを保護する' }, group: 'guides', source: 'docs/mcp.md', headings: '*' },
  { slug: 'signing-keys', title: { en: 'Signing keys', ja: '署名鍵' }, group: 'guides', source: GS, headings: ['7. Enable signing keys (optional)'], continuesFrom: '' },
  { slug: 'jwt-access-tokens', title: { en: 'JWT access tokens', ja: 'JWT アクセストークン' }, group: 'guides', source: GS, headings: ['JWT access tokens'], continuesFrom: '' },
  { slug: 'token-introspection', title: { en: 'Token introspection', ja: 'トークンイントロスペクション' }, group: 'guides', source: GS, headings: ['Token introspection'], continuesFrom: '' },
  { slug: 'dynamic-client-registration', title: { en: 'Dynamic client registration', ja: '動的クライアント登録' }, group: 'guides', source: 'README.md', headings: ['Dynamic client registration', 'Client ID metadata documents'] },
  { slug: 'native-apps', title: { en: 'Native apps', ja: 'ネイティブアプリ' }, group: 'guides', source: GS, headings: ['Native apps'], continuesFrom: '' },
  { slug: 'browser-based-apps', title: { en: 'Browser-based apps', ja: 'ブラウザーベースのアプリ' }, group: 'guides', source: GS, headings: ['Browser-based apps (SPA)'], continuesFrom: '' },
  { slug: 'rich-authorization-requests', title: { en: 'Rich authorization requests', ja: 'Rich Authorization Requests' }, group: 'guides', source: GS, headings: ['Rich authorization requests (optional)'], continuesFrom: '' },
  { slug: 'device-authorization', title: { en: 'Device authorization', ja: 'デバイス認可' }, group: 'guides', source: GS, headings: ['Device Authorization Grant (optional)'], continuesFrom: '' },
  { slug: 'dpop', title: { en: 'DPoP', ja: 'DPoP' }, group: 'guides', source: GS, headings: ['DPoP (optional)'], continuesFrom: '' },
  { slug: 'fapi2', title: { en: 'Set up a FAPI 2.0 client', ja: 'FAPI 2.0 クライアントを用意する' }, group: 'fapi', source: FAPI, headings: ['1. Overview', '2. Before you start', '3. Register a FAPI client', '4. Get a token'], continuesFrom: '' },
  { slug: 'fapi2-mtls', title: { en: 'Mutual TLS', ja: 'mTLS（相互 TLS）' }, group: 'fapi', source: FAPI, headings: ['5. Set up the proxy for mutual TLS', '6. Authenticate with a certificate', '7. Certificate-bound access tokens'], continuesFrom: 'fapi2' },
  { slug: 'fapi2-message-signing', title: { en: 'Message Signing', ja: 'Message Signing' }, group: 'fapi', source: FAPI, headings: ['8. Sign the authorization request', '9. Sign the authorization response', '10. Sign the introspection response'], continuesFrom: 'fapi2' },
  { slug: 'fapi2-resource-server', title: { en: 'FAPI 2.0 resource server', ja: 'FAPI 2.0 のリソースサーバー' }, group: 'fapi', source: FAPI, headings: ['11. Protect an API', '12. Sign HTTP messages', '13. Conformance tests'], continuesFrom: 'fapi2' },
  { slug: 'operations', title: { en: 'Operations', ja: '運用' }, group: 'guides', source: GS, headings: ['Operations notes'], continuesFrom: '' },
  { slug: 'issue-a-credential', title: { en: 'Issue a Credential', ja: 'Credential を発行する' }, group: 'credentials', source: CI, headings: ['1. Overview', '2. Before you start', '3. Issuer keys and certificates', '4. Configure the Credential Issuer', '5. Store the claims', '6. Register the wallet', '7. Issue a Credential', '8. Start from a Credential Offer'], continuesFrom: '' },
  { slug: 'mdoc', title: { en: 'Add an mDL (mdoc)', ja: 'mDL（mdoc）を発行する' }, group: 'credentials', source: CI, headings: ['9. Add an mDL (mdoc)'], continuesFrom: 'issue-a-credential' },
  { slug: 'encrypted-credentials', title: { en: 'Encrypted Credential Requests and Responses', ja: 'Credential Request と Response の暗号化' }, group: 'credentials', source: CI, headings: ['10. Encrypt Credential Requests and Responses'], continuesFrom: 'issue-a-credential' },
  { slug: 'wallet-attestation', title: { en: 'Wallet Attestation', ja: 'Wallet Attestation' }, group: 'credentials', source: GS, headings: ['Wallet Attestation (optional)'], continuesFrom: '' },
  { slug: 'credential-features', title: { en: 'Optional Credential features', ja: 'Credential の任意の機能' }, group: 'credentials', source: CI, headings: ['11. Other optional features'], continuesFrom: 'issue-a-credential' },
  { slug: 'haip', title: { en: 'HAIP', ja: 'HAIP' }, group: 'credentials', source: CI, headings: ['12. HAIP'], continuesFrom: 'issue-a-credential' },
  { slug: 'credential-issuer-library', title: { en: 'Embed a Credential Issuer', ja: 'Credential Issuer を組み込む' }, group: 'credentials', source: CI, headings: ['13. Embedding as a library'], continuesFrom: 'issue-a-credential' },
  { slug: 'configuration', title: { en: 'Configuration', ja: '設定' }, group: 'reference', source: 'README.md', headings: ['Configuration'] },
  { slug: 'command-line', title: { en: 'Command line', ja: 'コマンドライン' }, group: 'reference', source: 'README.md', headings: ['Command line'] },
];

{
  const slugs = new Set(guidePages.map((p) => p.slug));
  for (const p of guidePages) {
    if (p.continuesFrom !== undefined && p.continuesFrom !== '' && !slugs.has(p.continuesFrom)) {
      throw new Error(`src/lib/guide-sections.ts: ${p.slug} の continuesFrom に知らないガイド ${p.continuesFrom} があります`);
    }
  }
}

/** GitHub が見出しに付ける id と同じ作り方。 */
export function slugify(text: string): string {
  return text
    .toLowerCase()
    .replace(/[^\p{L}\p{N} _-]/gu, '')
    .replaceAll(' ', '-');
}

interface Doc {
  /** 題名（「# 」）のあとの全部。 */
  rest: string;
  /** 題名（「# 」）の行があったか。 */
  hasTitle: boolean;
  /** 「## 」ごとの節。body は次の「## 」の手前まで。 */
  sections: { heading: string; body: string }[];
}

const docs = new Map<string, Doc>();

function readDoc(source: string): Doc {
  const cached = docs.get(source);
  if (cached) return cached;
  const doc: Doc = { rest: '', hasTitle: false, sections: [] };
  let inFence = false;
  let seenTitle = false;
  for (const line of readRepoFile(source).split('\n')) {
    if (line.startsWith('```')) inFence = !inFence;
    if (!inFence && !seenTitle && /^# /.test(line)) {
      seenTitle = true;
      continue;
    }
    if (!seenTitle) continue;
    doc.rest += `${line}\n`;
    const heading = inFence ? undefined : line.match(/^## (.+)$/)?.[1];
    if (heading) doc.sections.push({ heading: heading.trim(), body: '' });
    else if (doc.sections.length > 0) doc.sections.at(-1)!.body += `${line}\n`;
  }
  doc.hasTitle = seenTitle;
  docs.set(source, doc);
  return doc;
}

function sectionOf(page: GuidePage, heading: string) {
  const section = readDoc(page.source).sections.find((s) => s.heading === heading);
  if (!section) {
    throw new Error(`${page.source}: 見出し「## ${heading}」が見つかりません（src/lib/guide-sections.ts を直してください）`);
  }
  return section;
}

/** ページの本文の Markdown。見出しが元文書にないときは throw する。 */
export function guideMarkdown(page: GuidePage): string {
  if (page.headings === '*') {
    const doc = readDoc(page.source);
    if (!doc.hasTitle) {
      throw new Error(`${page.source}: 題名「# 」が見つかりません（src/lib/guide-sections.ts を直してください）`);
    }
    return doc.rest;
  }
  if (page.headings.length === 1) return sectionOf(page, page.headings[0]!).body;
  return page.headings.map((h) => `## ${h}\n${sectionOf(page, h).body}`).join('\n');
}

/** 本文の中の（コードブロックの外の）「##」〜「####」見出しの slugify。 */
function anchorsIn(markdown: string): string[] {
  const out: string[] = [];
  let inFence = false;
  for (const line of markdown.split('\n')) {
    if (line.startsWith('```')) inFence = !inFence;
    const h = inFence ? undefined : line.match(/^#{2,4} (.+)$/)?.[1];
    if (h) out.push(slugify(h.trim()));
  }
  return out;
}

/** 元文書の見出しのアンカーから、それを載せているページのパス（言語の接頭辞なし）を返す。なければ undefined。 */
export function guideHref(source: string, anchor: string): string | undefined {
  for (const page of guidePages.filter((p) => p.source === source)) {
    const base = `/get-started/${page.slug}/`;
    if (Array.isArray(page.headings) && page.headings.length === 1 && slugify(page.headings[0]!) === anchor) return base;
    if (anchorsIn(guideMarkdown(page)).includes(anchor)) return `${base}#${anchor}`;
  }
  // ページにしていない節（Requirements、1.〜5.）は Run the server のページ。
  if (source === GS) return '/get-started/';
  return undefined;
}
