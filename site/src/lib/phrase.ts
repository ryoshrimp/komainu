// 日本語の見出しを文節で区切る。区切りに <wbr> を入れ、CSS の .phrase（global.css）で文節の途中の折り返しを止める。
import { loadDefaultJapaneseParser } from 'budoux';

const parser = loadDefaultJapaneseParser();

// BudouX が 1 つの文節にする長いカタカナ語に、追加で入れる区切り。'|' が折り返してよい位置。
const hints = ['トークン|イントロスペクション', 'セキュア・|バイ・|デフォルト'];

/** 文節に分ける。矢印や閉じ括弧だけの文節は、前の文節につなげる。 */
export function phrases(text: string): string[] {
  const breaks = new Set<number>();
  let offset = 0;
  for (const chunk of parser.parse(text)) {
    offset += chunk.length;
    breaks.add(offset);
  }
  for (const hint of hints) {
    const plain = hint.replaceAll('|', '');
    for (let at = text.indexOf(plain); at !== -1; at = text.indexOf(plain, at + plain.length)) {
      let inner = 0;
      for (const part of hint.split('|').slice(0, -1)) {
        inner += part.length;
        breaks.add(at + inner);
      }
    }
  }
  // 短い括弧書き（「（任意の要件）」など）は途中で折り返さない。
  for (const paren of text.matchAll(/（[^（）]{1,10}）/g)) {
    for (let i = paren.index + 1; i < paren.index + paren[0].length; i++) breaks.delete(i);
  }
  const out: string[] = [];
  let start = 0;
  for (const end of [...breaks].sort((a, b) => a - b)) {
    if (end <= start || end > text.length) continue;
    const chunk = text.slice(start, end);
    start = end;
    if (out.length > 0 && /^[\s→←、。）」]+$/.test(chunk)) out[out.length - 1] += chunk;
    else out.push(chunk);
  }
  if (start < text.length) out.push(text.slice(start));
  return out;
}

const NBSP = '\u00A0';

function escapeHtml(text: string): string {
  return text.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
}

/** 文節のあいだに <wbr> を入れた HTML。末尾の矢印の前と、短い括弧書きの中の空白では折り返さない。 */
export function phraseHtml(text: string): string {
  const joined = text
    .replace(/ ([→←])$/, `${NBSP}$1`)
    .replace(/（[^（）]{1,10}）/g, (paren) => paren.replaceAll(' ', NBSP));
  return phrases(joined)
    .map(escapeHtml)
    .join('<wbr>');
}
