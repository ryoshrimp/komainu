// 元文書（docs/getting-started.md、docs/credential-issuance.md、docs/mcp.md、README.md）の節を、どのガイドのページに出すかを決める。
import type { Localized } from '../i18n';
import { readRepoFile } from './repo';

export type GuideGroup = 'first' | 'guides' | 'reference';

export interface GuidePage {
  slug: string;
  title: Localized;
  group: GuideGroup;
  /** リポジトリの根からのパス。 */
  source: string;
  /** 取り込む「## 」見出し（順に並べる）。変わったらビルドを止める。'*' は題名（「# 」）のあとの全部。 */
  headings: string[] | '*';
}

const GS = 'docs/getting-started.md';

export const guidePages: GuidePage[] = [
  { slug: 'authorization-code', title: { en: 'Authorization code flow', ja: '認可コードフロー' }, group: 'first', source: GS, headings: ['6. Authorization code'] },
  { slug: 'embed-in-axum', title: { en: 'Embed in an axum app', ja: 'axum アプリに組み込む' }, group: 'first', source: 'README.md', headings: ['Embedding as a library'] },
  { slug: 'protect-an-mcp-server', title: { en: 'Protect an MCP server', ja: 'MCP サーバーを保護する' }, group: 'guides', source: 'docs/mcp.md', headings: '*' },
  { slug: 'signing-keys', title: { en: 'Signing keys', ja: '署名鍵' }, group: 'guides', source: GS, headings: ['7. Enable signing keys (optional)'] },
  { slug: 'jwt-access-tokens', title: { en: 'JWT access tokens', ja: 'JWT アクセストークン' }, group: 'guides', source: GS, headings: ['JWT access tokens'] },
  { slug: 'encrypted-credentials', title: { en: 'Encrypted Credential Requests and Responses', ja: 'Credential Request と Response の暗号化' }, group: 'guides', source: 'docs/credential-issuance.md', headings: ['10. Encrypt Credential Requests and Responses'] },
  { slug: 'token-introspection', title: { en: 'Token introspection', ja: 'トークンイントロスペクション' }, group: 'guides', source: GS, headings: ['Token introspection'] },
  { slug: 'dynamic-client-registration', title: { en: 'Dynamic client registration', ja: '動的クライアント登録' }, group: 'guides', source: 'README.md', headings: ['Dynamic client registration', 'Client ID metadata documents'] },
  { slug: 'native-apps', title: { en: 'Native apps', ja: 'ネイティブアプリ' }, group: 'guides', source: GS, headings: ['Native apps'] },
  { slug: 'browser-based-apps', title: { en: 'Browser-based apps', ja: 'ブラウザーベースのアプリ' }, group: 'guides', source: GS, headings: ['Browser-based apps (SPA)'] },
  { slug: 'operations', title: { en: 'Operations', ja: '運用' }, group: 'guides', source: GS, headings: ['Operations notes'] },
  { slug: 'configuration', title: { en: 'Configuration', ja: '設定' }, group: 'reference', source: 'README.md', headings: ['Configuration'] },
  { slug: 'command-line', title: { en: 'Command line', ja: 'コマンドライン' }, group: 'reference', source: 'README.md', headings: ['Command line'] },
];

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
