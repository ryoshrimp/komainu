// リポジトリの Markdown を HTML にする。リンクはサイトか GitHub に向け直す。
import path from 'node:path';
import { localePath, type Lang } from '../i18n';
import { docHeading } from '../i18n/doc-headings';
import { Marked, type Token } from 'marked';
import { allSpecs } from '../data/specs';
import { guideHref, guidePages, slugify } from './guide-sections';
import { phraseHtml } from './phrase';
import { repoUrl } from './repo';

/** `source`（リポジトリの根からのパス）の中に書かれたリンクを向け直す。 */
export function rewriteLink(href: string, source: string, lang: Lang): string {
  if (/^[a-z][a-z0-9+.-]*:/i.test(href)) return href;
  const [file = '', anchor] = href.split('#');
  const target = file === '' ? source : path.posix.normalize(path.posix.join(path.posix.dirname(source), file));
  const hash = anchor ? `#${anchor}` : '';
  const spec = target.match(/^docs\/security\/([^/]+)\.md$/)?.[1];
  if (spec && allSpecs.some((s) => s.id === spec)) return localePath(lang, `/specs/${spec}/${hash}`);
  if (guidePages.some((p) => p.source === target)) {
    if (anchor) {
      const found = guideHref(target, anchor);
      if (found) return localePath(lang, found);
      if (target === source) return hash;
    } else if (target === 'docs/getting-started.md') {
      return localePath(lang, '/get-started/');
    } else if (target === 'docs/fapi2.md') {
      return localePath(lang, '/get-started/fapi2/');
    } else if (target === 'docs/credential-issuance.md') {
      return localePath(lang, '/get-started/issue-a-credential/');
    } else if (target === 'docs/mcp.md') {
      return localePath(lang, '/get-started/protect-an-mcp-server/');
    }
  }
  return `${repoUrl}/blob/main/${target}${hash}`;
}

function parser(source: string, lang: Lang): Marked {
  return new Marked({
    gfm: true,
    walkTokens(token: Token) {
      if (token.type === 'link') token.href = rewriteLink(token.href, source, lang);
    },
  });
}

function plainText(html: string): string {
  return html
    .replace(/<[^>]+>/g, '')
    .replaceAll('&amp;', '&')
    .replaceAll('&lt;', '<')
    .replaceAll('&gt;', '>')
    .replaceAll('&quot;', '"')
    .replaceAll('&#39;', "'");
}

/**
 * ブロックの Markdown。見出しに id を付け、表は横に流せる箱で包む。
 * 日本語ページでは見出しだけを対訳表の文言に置き換える。id は英語の見出しから作るので変わらない。
 */
export function renderMarkdown(markdown: string, source: string, lang: Lang): string {
  const html = parser(source, lang).parse(markdown, { async: false });
  return html
    .replace(/<h([2-4])>([\s\S]*?)<\/h\1>/g, (_, level: string, inner: string) => {
      const text = plainText(inner);
      const id = slugify(text);
      if (lang === 'en') return `<h${level} id="${id}">${inner}</h${level}>`;
      return `<h${level} id="${id}" lang="ja"><span class="phrase">${phraseHtml(docHeading(text, lang, source))}</span></h${level}>`;
    })
    .replaceAll('<table>', '<div class="table-scroll"><table>')
    .replaceAll('</table>', '</table></div>');
}

/** 表のセルなど、1 行の Markdown。 */
export function renderInline(markdown: string, source: string, lang: Lang): string {
  return parser(source, lang).parseInline(markdown, { async: false });
}
