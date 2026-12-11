# 🌐 BunProxy — Free Web Proxy

**BunProxy is a free web proxy that unblocks websites blocked at school or
work — no sign-up, no install, works on Chromebooks and school PCs.**
It runs entirely on Cloudflare Workers at the edge, in a single file.

- 🚀 **Use it now:** https://bunproxy.s0u7a.f5.si/ (mirrors: https://bunproxy.s0u7a.f5.si/mirrors)
- 🪞 **Run your own mirror** on your domain in one deploy — [docs/MIRROR.md](docs/MIRROR.md)
- 🌍 Landing page in English, 日本語, Español, Português, Français, Deutsch
- 📣 Advertising design (never inside proxied pages): [docs/ADS.md](docs/ADS.md)

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/souta-lab/bunproxy)

More free browser tools by the same author: https://s0u7a.net/en/tools

---

# 🌐 BunProxy

Cloudflare Workers 上で動く Web プロキシ。本命は `bunproxy.s0u7a.f5.si`、ミラーは proxy / go / web.s0u7a.f5.si と bunproxy.s0u7a.net。

## ✨ 仕組み

- 🎯 **多段のターゲット解決** — `__proxy_target__` パラメータ → 旧 `targetUrl` パラメータ → `/proxy/<encoded>` パス → Referer からの復旧、の順に接続先を決定する
- 🍪 **Cookie 中継** — `X-Proxy-Cookie` / `X-Proxy-Set-Cookie` ヘッダで、プロキシ越しにターゲットサイトの Cookie を保持する
- 🧹 **ヘッダ整形** — CSP・HSTS・Clear-Site-Data 等の応答ヘッダと `integrity` / `crossorigin` 属性を取り除き、書き換え後のコンテンツが壊れないようにする。Cloudflare 由来のリクエストヘッダも転送前に除去
- 📜 **クライアント補助** — `/s_override.js` でブラウザ側の URL 書き換えを補助し、フォーム送信などでパラメータが衝突するケース（Bing 等）にも Referer 復旧で対応する

## 🚀 デプロイ

```sh
bunx wrangler deploy --config wrangler.jsonc

After deploying, notify IndexNow (Bing/Yandex/Seznam/Naver) about the official pages:

```sh
node scripts/indexnow-submit.mjs
```

Or do both in one step: `node scripts/deploy.mjs`. Only the official sitemap URLs are ever submitted — proxied paths and unpublished reserve mirrors are never included.
```

| 項目 | 値 |
| --- | --- |
| Worker 名 | `bunproxy` |
| カスタムドメイン | `bunproxy.s0u7a.f5.si`（本命）＋ミラー4件（wrangler.jsonc の routes 参照） |
| エントリ | `src/index.js`（ビルド済みバンドル） |

> ℹ️ アーカイブ済み Cloudflare Worker の renamed deployment です。オリジナルの Worker 版はローカルにバックアップがあります。

## 🪞 ミラーを立てる / Run a mirror

誰でも自分のドメインで BunProxy ミラーを立てられます。公式ミラー一覧
（https://bunproxy.s0u7a.f5.si/mirrors）に掲載され、ブロック時に流入が
来ます。手順は [docs/MIRROR.md](docs/MIRROR.md)、台帳は `mirrors.json`、
疎通確認は `node scripts/check-mirrors.mjs` です。

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/souta-lab/bunproxy)

## 📜 ライセンス / License

BunProxy License（[LICENSE](LICENSE)、自作ライセンス）。
使用・改変・商用利用は自由ですが、公開ミラーを立てる場合は
フッターの公式リンク（https://bunproxy.s0u7a.f5.si/）と著作権表示の
保持、canonical の本命向き、プロキシ経路の noindex、プロキシ先
ページへの広告注入禁止が必須条件で、破ると許諾が失効します。
公式を名乗ることも禁止です。ミラー規約の詳細は
[docs/MIRROR.md](docs/MIRROR.md)。

Free to use, modify, and sell — but public mirrors must keep the footer
link to the official site and the copyright attribution, point their
canonical at the official landing page, keep proxied pages noindex, and
never inject ads into proxied pages. Those are conditions of the
license, not requests, and breaking them ends your permission.
