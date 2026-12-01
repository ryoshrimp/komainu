// ビルド結果（dist/）の内部リンクと、英日のページの対応を確かめる。`npm run build` のあとに動かす。
import fs from 'node:fs';
import path from 'node:path';

const dist = path.resolve('dist');
if (!fs.existsSync(dist)) {
  console.error('dist/ がありません。先に npm run build を動かしてください');
  process.exit(1);
}

const htmlFiles = fs.readdirSync(dist, { recursive: true, encoding: 'utf8' }).filter((f) => f.endsWith('.html'));
const ids = new Map(); // ファイル → id の集合（必要になったときに読む）
const problems = [];
let linkCount = 0;

function idsOf(file) {
  if (!ids.has(file)) {
    const html = fs.readFileSync(path.join(dist, file), 'utf8');
    ids.set(file, new Set([...html.matchAll(/\sid="([^"]*)"/g)].map((m) => m[1])));
  }
  return ids.get(file);
}

/** `/a/b/` なら a/b/index.html、拡張子つきならそのファイル。 */
function targetFile(pathname) {
  const decoded = decodeURIComponent(pathname).replace(/^\//, '');
  if (decoded === '' || decoded.endsWith('/')) return `${decoded}index.html`;
  return decoded;
}

for (const file of htmlFiles) {
  const html = fs.readFileSync(path.join(dist, file), 'utf8');
  for (const [, , value] of html.matchAll(/\s(href|src)="([^"]*)"/g)) {
    if (value.startsWith('//') || !(value.startsWith('/') || value.startsWith('#'))) continue;
    linkCount++;
    const [rest, fragment] = value.split('#');
    const pathname = rest.split('?')[0];
    const target = pathname === '' ? file : targetFile(pathname);
    const isFile = fs.existsSync(path.join(dist, target)) && fs.statSync(path.join(dist, target)).isFile();
    if (!isFile) {
      problems.push(`${file}: ${value}`);
    } else if (fragment && target.endsWith('.html') && !idsOf(target).has(decodeURIComponent(fragment))) {
      problems.push(`${file}: ${value}`);
    }
  }
}

// F-1: 404 以外の各ページに、相手の言語のページがあること。
for (const file of htmlFiles) {
  if (file === '404.html') continue;
  const other = file.startsWith('ja/') ? file.slice(3) : `ja/${file}`;
  if (!fs.existsSync(path.join(dist, other))) problems.push(`${file}: 相手の言語のページ ${other} がありません`);
}

if (problems.length > 0) {
  for (const problem of problems) console.error(problem);
  process.exit(1);
}
console.log(`${htmlFiles.length} ページ、${linkCount} リンクを確認しました`);
