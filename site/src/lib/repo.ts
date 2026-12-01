// リポジトリのファイルをビルド時に読むための道具。
import fs from 'node:fs';
import path from 'node:path';

// ビルドは site/ で動かすので、その親がリポジトリの根。
export const repoRoot = path.resolve(process.cwd(), '..');
export const repoUrl = 'https://github.com/ryoshrimp/komainu';

export function readRepoFile(relative: string): string {
  return fs.readFileSync(path.join(repoRoot, relative), 'utf8');
}

/** ワークスペースのバージョン（Cargo.toml の [workspace.package]）。 */
export function workspaceVersion(): string {
  const cargo = readRepoFile('Cargo.toml');
  const section = cargo.split(/^\[workspace\.package\]$/m)[1];
  const found = section?.split(/^\[/m)[0]?.match(/^version\s*=\s*"([^"]+)"/m);
  if (!found?.[1]) {
    throw new Error('Cargo.toml: [workspace.package] の version が見つかりません');
  }
  return found[1];
}
