import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'astro/config';

// Astro が 404.html にするのは pages/404.astro だけで、pages/ja/404.astro は ja/404/index.html になる。
// Cloudflare は見つからないパスにいちばん近い 404.html を返すので、ja/404.html に置き直す。
const localized404 = {
  name: 'localized-404',
  hooks: {
    'astro:build:done': ({ dir }) => {
      const dist = fileURLToPath(dir);
      fs.renameSync(`${dist}ja/404/index.html`, `${dist}ja/404.html`);
      fs.rmdirSync(`${dist}ja/404`);
    },
  },
};

// komainu.id の静的サイト。出力は site/dist で、Cloudflare Workers が配信する。
export default defineConfig({
  site: 'https://komainu.id',
  trailingSlash: 'always',
  integrations: [localized404],
});
