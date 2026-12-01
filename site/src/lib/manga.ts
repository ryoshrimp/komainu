// 仕様ページの 4 コママンガの絵を探す。絵は site/public/manga/<lang>/<id>/<n>.<ext> に置く（site/MANGA.md）。
import fs from 'node:fs';
import path from 'node:path';
import type { Lang } from '../i18n';

const extensions = ['svg', 'webp', 'png'];

/** 4 コマぶん。絵があるコマはサイト内のパス（'/manga/en/rfc9728/1.svg'）、ないコマは undefined。 */
export function mangaPanels(id: string, lang: Lang): [string?, string?, string?, string?] {
  const panels = [1, 2, 3, 4].map((n) => {
    const ext = extensions.find((e) => fs.existsSync(path.join(process.cwd(), 'public', 'manga', lang, id, `${n}.${e}`)));
    return ext ? `/manga/${lang}/${id}/${n}.${ext}` : undefined;
  });
  return panels as [string?, string?, string?, string?];
}
