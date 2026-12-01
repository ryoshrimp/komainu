// docs/security/<id>.md（要件ごとのチェックリスト）を読んで、ページの材料にする。
import { ui, type Lang, type StatusKind } from '../i18n';
import { renderInline, renderMarkdown } from './markdown';
import { readRepoFile, repoUrl } from './repo';

export type { StatusKind };

export interface Requirement {
  section: string;
  requirementHtml: string;
  notesHtml: string;
  kind: StatusKind;
  statusHtml: string;
}

export interface Checklist {
  source: string;
  /** 表の前の説明（HTML）。 */
  introHtml: string;
  checkedOn?: string;
  rows: Requirement[];
  counts: Array<{ kind: StatusKind; count: number }>;
  /** 表のあとの節（Using it、Notes など）。 */
  bodyHtml: string;
}

function statusKind(status: string, where: string): StatusKind {
  if (status === 'Met') return 'met';
  if (status === 'Met when configured') return 'configured';
  if (status === 'Partially met') return 'partial';
  if (/^Gap \(#\d+\)$/.test(status)) return 'gap';
  if (status === 'Not implemented') return 'not-implemented';
  if (status === 'Not applicable') return 'not-applicable';
  throw new Error(`${where}: 知らない Status「${status}」です（src/lib/checklist.ts を直してください）`);
}

/** 表の 1 行をセルに分ける。`\|` とコードの中の `|` は区切りにしない。 */
function splitRow(line: string): string[] {
  const cells: string[] = [];
  let cell = '';
  let inCode = false;
  const inner = line.trim().replace(/^\|/, '').replace(/\|$/, '');
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i]!;
    if (ch === '\\' && inner[i + 1] === '|') {
      cell += '|';
      i++;
    } else if (ch === '`') {
      inCode = !inCode;
      cell += ch;
    } else if (ch === '|' && !inCode) {
      cells.push(cell.trim());
      cell = '';
    } else {
      cell += ch;
    }
  }
  cells.push(cell.trim());
  return cells;
}

export function loadChecklist(id: string, lang: Lang): Checklist {
  const source = `docs/security/${id}.md`;
  const lines = readRepoFile(source).split('\n');

  const tableStart = lines.findIndex((line) => /^\|\s*Section\s*\|/.test(line));
  if (tableStart < 0) throw new Error(`${source}: 「| Section |」で始まる表が見つかりません`);
  let tableEnd = tableStart + 2;
  while (tableEnd < lines.length && lines[tableEnd]!.startsWith('|')) tableEnd++;

  const rows = lines.slice(tableStart + 2, tableEnd).map((line, index) => {
    const where = `${source}:${tableStart + 3 + index}`;
    const cells = splitRow(line);
    if (cells.length !== 4) throw new Error(`${where}: 列が 4 つではありません（${cells.length} 列）`);
    const [section, requirement, status, notes] = cells as [string, string, string, string];
    const kind = statusKind(status, where);
    const issue = status.match(/#(\d+)/)?.[1];
    return {
      section,
      requirementHtml: renderInline(requirement, source, lang),
      notesHtml: renderInline(notes, source, lang),
      kind,
      // 英語ページは元の Status の文字のまま。日本語ページは辞書の文言にする。
      statusHtml:
        lang === 'en'
          ? renderInline(status.replace(/#(\d+)/, `[#$1](${repoUrl}/issues/$1)`), source, lang)
          : issue
            ? `${ui(lang).status[kind].replace(/（.*）$/, '')}（<a href="${repoUrl}/issues/${issue}">#${issue}</a>）`
            : ui(lang).status[kind],
    };
  });

  // 表の前: 題名、前書き、メタ情報の箇条書き、Status の凡例。前書きだけを使う。
  const head = lines.slice(1, tableStart);
  const firstBullet = head.findIndex((line) => line.startsWith('- '));
  const intro = head.slice(0, firstBullet < 0 ? head.length : firstBullet).join('\n').trim();
  const checkedOn = head.join('\n').match(/Checked on: (\d{4}-\d{2}-\d{2})/)?.[1];

  const order: StatusKind[] = ['met', 'configured', 'partial', 'gap', 'not-implemented', 'not-applicable'];
  const counts = order
    .map((kind) => ({ kind, count: rows.filter((row) => row.kind === kind).length }))
    .filter((entry) => entry.count > 0);

  return {
    source,
    introHtml: renderMarkdown(intro, source, lang),
    checkedOn,
    rows,
    counts,
    bodyHtml: renderMarkdown(lines.slice(tableEnd).join('\n'), source, lang),
  };
}
