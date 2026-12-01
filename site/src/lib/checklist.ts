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
  /** Gap の Issue 番号。 */
  issue?: number;
  /** Status 列に出す HTML（辞書の文言。issue があれば `(#n)` を Issue へのリンクで続ける）。 */
  statusHtml: string;
}

export interface ChecklistTable {
  /** 表の直前の `## ` 見出し。表が 1 つだけで見出しがないときは undefined。 */
  title?: string;
  /** 見出しと表のあいだの文（HTML）。なければ ''。 */
  leadHtml: string;
  rows: Requirement[];
}

export interface Checklist {
  source: string;
  checkedOn?: string;
  tables: ChecklistTable[];
  /** 全部の表を合わせた件数。 */
  counts: Array<{ kind: StatusKind; count: number }>;
  /** 最後の表のあとの節（Using it、Notes など）。 */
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

/** 表の前の部分を、`## ` 見出しと、その後ろの文に分ける。見出しがなければ title は undefined。 */
function splitHeading(
  segment: string[],
  where: string,
  first: boolean,
): { title?: string; lead: string } {
  const headings = segment.flatMap((line, index) => (/^## /.test(line) ? [index] : []));
  // 見出しがなければ、最初の表の前は前書きなので lead なし、2 つめ以降はあいだの文の全部が lead。
  if (headings.length === 0) return { lead: first ? '' : segment.join('\n').trim() };
  // 最初の表は直前の見出しを、2 つめ以降の表は見出しが 1 つだけであることを求める。
  const index = first ? headings[headings.length - 1]! : headings[0]!;
  if (!first && headings.length > 1) throw new Error(`${where}: 表のあいだに「## 」見出しが 2 つ以上あります`);
  if (!first && segment.slice(0, index).some((line) => line.trim() !== '')) {
    throw new Error(`${where}: 表のあいだの「## 」見出しの前に文があります`);
  }
  return { title: segment[index]!.replace(/^## /, '').trim(), lead: segment.slice(index + 1).join('\n').trim() };
}

function statusHtml(kind: StatusKind, issue: number | undefined, lang: Lang): string {
  const label = ui(lang).status[kind];
  if (issue === undefined) return label;
  const link = `<a href="${repoUrl}/issues/${issue}">#${issue}</a>`;
  // 日本語の「未対応（Issue あり）」は括弧の中を Issue 番号に置き換える。
  return lang === 'ja' ? `${label.replace(/（.*）$/, '')}（${link}）` : `${label} (${link})`;
}

export function loadChecklist(id: string, lang: Lang): Checklist {
  const source = `docs/security/${id}.md`;
  const lines = readRepoFile(source).split('\n');

  const starts = lines.flatMap((line, index) => (/^\|\s*Section\s*\|/.test(line) ? [index] : []));
  if (starts.length === 0) throw new Error(`${source}: 「| Section |」で始まる表が見つかりません`);

  const tables: ChecklistTable[] = [];
  let previousEnd = 1; // 先頭の題名（# ）は飛ばす
  let checkedOn: string | undefined;
  starts.forEach((tableStart, tableIndex) => {
    let tableEnd = tableStart + 2;
    while (tableEnd < lines.length && lines[tableEnd]!.startsWith('|')) tableEnd++;

    const segment = lines.slice(previousEnd, tableStart);
    // 最初の表の前には、前書き、メタ情報、Status の凡例がある。ここでは Checked on だけを拾う。
    if (tableIndex === 0) checkedOn = segment.join('\n').match(/Checked on: (\d{4}-\d{2}-\d{2})/)?.[1];
    const { title, lead } = splitHeading(segment, `${source}:${previousEnd + 1}`, tableIndex === 0);

    const rows = lines.slice(tableStart + 2, tableEnd).map((line, index) => {
      const where = `${source}:${tableStart + 3 + index}`;
      const cells = splitRow(line);
      if (cells.length !== 4) throw new Error(`${where}: 列が 4 つではありません（${cells.length} 列）`);
      const [section, requirement, status, notes] = cells as [string, string, string, string];
      const kind = statusKind(status, where);
      const issueText = status.match(/#(\d+)/)?.[1];
      const issue = issueText ? Number(issueText) : undefined;
      return {
        section,
        requirementHtml: renderInline(requirement, source, lang),
        notesHtml: renderInline(notes, source, lang),
        kind,
        issue,
        statusHtml: statusHtml(kind, issue, lang),
      };
    });
    tables.push({ title, leadHtml: lead ? renderMarkdown(lead, source, lang) : '', rows });
    previousEnd = tableEnd;
  });

  const order: StatusKind[] = ['met', 'configured', 'partial', 'gap', 'not-implemented', 'not-applicable'];
  const allRows = tables.flatMap((table) => table.rows);
  const counts = order
    .map((kind) => ({ kind, count: allRows.filter((row) => row.kind === kind).length }))
    .filter((entry) => entry.count > 0);

  return {
    source,
    checkedOn,
    tables,
    counts,
    bodyHtml: renderMarkdown(lines.slice(previousEnd).join('\n'), source, lang),
  };
}
