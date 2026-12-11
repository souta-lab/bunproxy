# Advertising design

## Hard rule: no ads inside proxied pages

BunProxy never injects advertising into pages it proxies. Reasons:

- **Trust.** Users open blocked sites through a mirror; rewriting those
  pages to insert third-party ads breaks the promise that the proxy is
  a neutral pipe, and mirrors would rightly be treated as hostile.
- **It breaks pages.** Injected scripts fight the target site's CSP and
  the proxy's own URL rewriting; the result is broken layouts and
  direct (unproxied) requests leaking out.
- **Ad-network rules.** Major networks (e.g. AdSense) prohibit ads on
  pages whose content you do not own or control, and on proxy/frame
  views of third-party content. Injecting would get accounts banned.

## Where ads may live

1. **Landing page slot** — below the URL form.
2. **Optional pre-proxy interstitial** (`/go`) — shown only when the
   operator enables it, max 5 seconds, always skippable via
   "Continue now", `noindex`. Off by default.

Both are empty by default. Nothing shows until configured.

## Operator slot vs official slot

| Slot | Env var | Whose revenue | Set where |
| --- | --- | --- | --- |
| Operator | `MIRROR_AD_HTML` | The mirror operator | Any mirror |
| Official | `OFFICIAL_AD_HTML` | The BunProxy project | Official hosts only |

The operator slot is the mirror operator's return for running
infrastructure: their domain, their ad account, their revenue, under
their network's rules. The official slot exists so the project can
sustain the official hosts; community mirrors do not set it and are
never required to carry project ads. Listing on the official mirror
list does not depend on either slot.

Operators are responsible for their ad network's policies (including
whether proxy landing pages are eligible at all), consent/privacy
requirements in their jurisdiction, and keeping ads clearly separated
from the URL form so users are not tricked into clicking.

## Enabling

```jsonc
"vars": {
  "MIRROR_AD_HTML": "<!-- your ad unit HTML -->",
  "INTERSTITIAL_SECONDS": "3"   // 0 = off (default), max 5
}
```

Keep the interstitial short or off: every second of delay is a reason
for users to pick another mirror from the list.
