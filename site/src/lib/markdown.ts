// リポジトリの Markdown を HTML にする。リンクはサイトか GitHub に向け直す。
import path from 'node:path';
import { localePath, type Lang } from '../i18n';
import { Marked, type Token } from 'marked';
import { allSpecs } from '../data/specs';
import { GUIDE_SOURCE, guideHref, slugify } from './guide-sections';
import { repoUrl } from './repo';

/** `source`（リポジトリの根からのパス）の中に書かれたリンクを向け直す。 */
export function rewriteLink(href: string, source: string, lang: Lang): string {
  if (/^[a-z][a-z0-9+.-]*:/i.test(href)) return href;
  const [file = '', anchor] = href.split('#');
  if (file === '') {
    if (source === GUIDE_SOURCE && anchor) return localePath(lang, guideHref(anchor));
    return href;
  }
  const target = path.posix.normalize(path.posix.join(path.posix.dirname(source), file));
  const spec = target.match(/^docs\/security\/([^/]+)\.md$/)?.[1];
  if (spec && allSpecs.some((s) => s.id === spec)) return localePath(lang, `/specs/${spec}/${anchor ? `#${anchor}` : ''}`);
  if (target === GUIDE_SOURCE) return localePath(lang, anchor ? guideHref(anchor) : '/get-started/');
  return `${repoUrl}/blob/main/${target}${anchor ? `#${anchor}` : ''}`;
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

/** ブロックの Markdown。見出しに id を付け、表は横に流せる箱で包む。 */
export function renderMarkdown(markdown: string, source: string, lang: Lang): string {
  const html = parser(source, lang).parse(markdown, { async: false });
  return html
    .replace(/<h([2-4])>([\s\S]*?)<\/h\1>/g, (_, level: string, inner: string) => {
      return `<h${level} id="${slugify(plainText(inner))}">${inner}</h${level}>`;
    })
    .replaceAll('<table>', '<div class="table-scroll"><table>')
    .replaceAll('</table>', '</table></div>');
}

/** 表のセルなど、1 行の Markdown。 */
export function renderInline(markdown: string, source: string, lang: Lang): string {
  return parser(source, lang).parseInline(markdown, { async: false });
}
