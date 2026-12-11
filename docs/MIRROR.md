# Run your own BunProxy mirror

BunProxy is a free web proxy that runs on Cloudflare Workers. Anyone can
run a mirror on their own domain. More mirrors mean that when one address
is blocked on a school or work network, users can switch to another —
the same model as Invidious or SearXNG instance lists.

Registered mirrors are listed on the
[official mirror list](https://bunproxy.s0u7a.f5.si/mirrors) and receive
traffic from it, especially when other addresses are blocked.

## Deploy in a few minutes

### Option A: one click

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/souta-lab/bunproxy)

Then attach your domain in the Cloudflare dashboard
(Workers → your worker → Settings → Domains & Routes → Add custom domain).

### Option B: wrangler

```sh
git clone https://github.com/souta-lab/bunproxy
cd bunproxy
cp wrangler.example.jsonc wrangler.jsonc   # edit name, domain, vars
bunx wrangler deploy
```

`wrangler.example.jsonc` is the template. The only things to change are
the worker name, your custom domain, and the `vars` below.

## Configure your mirror (environment variables)

No code change is needed. Set these in `wrangler.jsonc` under `vars`,
or in the dashboard under Settings → Variables:

| Variable | Meaning | Example |
| --- | --- | --- |
| `MIRROR_NAME` | Display name of your mirror | `Alice's mirror` |
| `MIRROR_OWNER` | Who operates it | `alice` |
| `MIRROR_CONTACT` | Abuse contact shown in the footer | `abuse@example.com` |
| `MIRROR_TITLE` | Landing-page title override (fingerprint dispersion) | `Alice Proxy — free web proxy` |
| `MIRROR_TAGLINE` | Landing-page tagline override | your own one-liner |
| `MIRROR_ACCENT` | Accent colour `#rrggbb` (default: derived from your hostname) | `#2563eb` |
| `OFFICIAL_URL` | Official site the canonical points to. Leave the default unless you fork the whole project. | `https://bunproxy.s0u7a.f5.si` |

Your name, owner and abuse contact appear in the footer of your mirror's
landing page, so users and site owners know who runs it.

## Mirror rules (required by the license)

Running a public mirror is licensed under the BunProxy License (see
`LICENSE`). The rules below are license conditions, not requests —
breaching any of them terminates your permission to use the software:

- **Footer link to the official site and copyright attribution are
  mandatory.** Your landing page footer must visibly keep the link to
  https://bunproxy.s0u7a.f5.si/ and the © souta-lab attribution, as
  shipped. Do not remove, hide, or obscure them.
- **Canonical points to the official landing page** (per language).
- **Proxied paths stay `noindex`** (`X-Robots-Tag` + robots disallow).
- **No ad injection into proxied pages** (see `docs/ADS.md`). Ads may
  only live in the landing-page slot or the optional interstitial.
- **Do not claim to be official.** You may describe your deployment as a
  BunProxy mirror, and listed mirrors may say they are listed, but no
  mirror is the official site or endorsed by souta-lab.

## What is built in (keep it)

These defaults are what make the mirror network work as one service
instead of scattered copies. They cost you nothing:

- **Canonical to the official landing page.** Every mirror's landing
  page declares `<link rel="canonical">` to the official site, so search
  engines consolidate ranking on one page instead of splitting it across
  duplicates — and your mirror still gets listed and linked from there.
- **Proxied pages are `noindex`.** Responses through the proxy carry
  `X-Robots-Tag: noindex, nofollow`, and `robots.txt` disallows `/proxy`.
  Proxied copies of other sites should never enter a search index under
  your domain; this also protects your domain's reputation.
- **Footer links back.** The footer links to the official site, the
  mirror list, and related free tools at s0u7a.net. This is how users
  find the next mirror when yours is blocked, and how the project grows.
- **Rate limiting.** 600 requests / 60 s / IP by default (the
  `PROXY_RATE_LIMITER` binding in the template). Keep it: an open proxy
  without limits gets abused and then blocked everywhere.
- **No logging of visited URLs.** The worker does not store browsing
  history or target URLs. Keep it that way; it is stated in the FAQ your
  users read.
- **Health endpoint.** `/.well-known/bunproxy.json` (alias `/api/health`)
  reports version, owner and contact. The official list checks it to
  show your mirror as alive and up to date.

## Get listed

1. Deploy and attach your domain.
2. Check `https://your-domain/.well-known/bunproxy.json` answers and
   shows your owner/contact.
3. Open an issue or pull request on
   [souta-lab/bunproxy](https://github.com/souta-lab/bunproxy) adding
   your mirror to `mirrors.json` (host, owner, contact, date).

Listing criteria: health endpoint answering, canonical and footer
intact, rate limiting on, abuse contact shown, and the mirror actually
proxies pages. Mirrors that stop answering the health check, remove the
canonical/footer, or generate abuse reports without response are
delisted.

## Not getting blocklisted all at once

A public mirror list helps users and search engines — and it is also
exactly the list a filter vendor needs to category-register every
address in one pass. So distribution is split into tiers:

- **Official** — the main address. Always public; it is the SEO and
  canonical anchor.
- **Listed pool** — registered community/official mirrors in
  `mirrors.json`. Public surfaces (`/mirrors`, `/mirrors.json`, the
  landing-page mirror box) never show the whole pool: they show the
  official address plus a **rotating subset of 3**, reselected daily
  by date hash (the Tor-bridge idea: each look only reveals a few
  addresses). The `/mirrors` page itself stays indexable with stable
  copy, so it still works as the search landing page for "bunproxy
  mirror" queries; only the address list rotates.
- **Reserve** — deployed, health-checked mirrors that are **never
  published**: not in this repo, not in `mirrors.json`, not served by
  any endpoint. They live only in `mirrors.private.json` (gitignored;
  see `mirrors.private.example.json`). When a listed mirror dies,
  `node scripts/check-mirrors.mjs --promote --apply` swaps a healthy
  reserve into the listed pool (and out of the private registry);
  then commit and deploy. Keep at least as many reserves as listed
  mirrors you cannot afford to lose, and refill the reserve after
  every promotion. Note: an address that was ever published is
  burned as a reserve — reserves must be fresh, unlisted domains.

Honest limits: rotation slows down harvesting, it does not stop a
patient vendor who scrapes daily or follows the mandatory footer
link/canonical graph. The real defence is depth — many mirrors,
many owners, many domains — plus reserves that have never been
seen. Rotation and reserves buy time; they are not invisibility.

### Domain diversity

Do not concentrate mirrors under one registrable domain (including
shared suffixes like `*.f5.si` or `*.workers.dev`): one category
registration against the parent domain can take out every address
under it together. Prefer: one mirror per registrable domain, spread
across owners and TLDs, and keep reserve domains unrelated to listed
ones. `check-mirrors.mjs` warns when the listed pool concentrates.

### Fingerprint dispersion

Mirrors should not be byte-identical copies. By default each mirror
already differs: accent colour and favicon are derived from its own
hostname. Operators can further set `MIRROR_NAME`, `MIRROR_TITLE`,
`MIRROR_TAGLINE` and `MIRROR_ACCENT`. What must stay identical is
only the license/SEO anchor: the canonical to the official landing
page and the mandatory footer link + attribution. Everything
cosmetic — title, tagline, colours, favicon, name — should disperse.


## Badge

Show that you run a mirror (served by your own worker at `/badge.svg`):

```md
[![BunProxy mirror](https://your-domain/badge.svg)](https://bunproxy.s0u7a.f5.si/mirrors)
```

## Costs and limits

A mirror runs inside your own Cloudflare account. Light use fits the
Workers free tier; heavy use is billed to you, so watch your usage and
keep the rate limit on. You are responsible for your domain and for
responding to abuse reports sent to your contact. Some sites block
proxies outright (video streaming usually will not work), and that is
the same on every mirror.

## 日本語要約

自分のドメインで BunProxy ミラーを立てる手順です。上の Deploy ボタン
か `wrangler.example.jsonc` をコピーしてデプロイし、カスタムドメインを
付けるだけです。`MIRROR_NAME` / `MIRROR_OWNER` / `MIRROR_CONTACT` で
所有者と通報先を表示できます。フッターの公式リンクと著作権表示は
ライセンス条件で必須です（外すと許諾が失効します）。canonical（本命LP
向き）、プロキシ経路の noindex、レート制限もそのまま残してください。公式ミラー一覧への掲載は `mirrors.json` への追加を Issue / PR
で申請してください。
