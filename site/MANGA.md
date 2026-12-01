# 仕様ページのマンガ

仕様ページ（`/specs/<id>/`、`/ja/specs/<id>/`）の「The story in four panels」に出す絵の置き方。このファイルは `public/` の外にあるので、サイトには出ない。

## 置き場所

```
site/public/manga/<lang>/<id>/<n>.<ext>
```

- `<lang>`: `en` か `ja`。言語のあいだの代用はしない。`ja` に絵がなければ、日本語のページは空の枠のまま。
- `<id>`: 仕様の id（`site/src/data/specs.ts` の `id`。例: `rfc9728`、`mcp-authorization`）。
- `<n>`: 1〜4（コマの順）。
- `<ext>`: `svg`、`webp`、`png`。同じコマに複数あれば、この順で最初に見つかったものを使う。

例: `site/public/manga/en/rfc9728/1.svg`

## 大きさの目安

- 1 コマは横 4 : 縦 3。
- 絵のあるコマは横 4 : 縦 3 の枠に収まる。240px の最小の高さは、絵がないコマの破線の枠だけにかかる。
- 幅 720px 以上で 4 列、未満で 2 列に並ぶ。
- ダークモードでも読めるよう、背景は透明にするか、地色を絵に含める。

## 確かめ方

`site/` で `npm run build` し、`dist/specs/<id>/index.html` に絵のパスが出ていることを見る。絵があるコマだけ `<img>` になり、ないコマは破線の枠のまま。
