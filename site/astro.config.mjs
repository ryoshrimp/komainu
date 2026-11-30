import { defineConfig } from 'astro/config';

// komainu.id の静的サイト。出力は site/dist で、Cloudflare Workers が配信する。
export default defineConfig({
  site: 'https://komainu.id',
  trailingSlash: 'always',
});
