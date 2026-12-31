<p align="center">
  <img src="icons/128.png" width="84" alt="Peek logo">
</p>

<h1 align="center">Peek</h1>

<p align="center">
  A quick security glance at the page you are on.<br>
  Headers, cookies, third-party hosts and an offline decoder, in one small popup.
</p>

<p align="center">
  <img alt="Manifest V3" src="https://img.shields.io/badge/manifest-v3-0a0a0a?style=flat-square&labelColor=0a0a0a&color=ededed">
  <img alt="Chrome and Firefox" src="https://img.shields.io/badge/Chrome%20%7C%20Firefox-0a0a0a?style=flat-square&labelColor=0a0a0a&color=ededed">
  <img alt="No network requests" src="https://img.shields.io/badge/network%20requests-none-0a0a0a?style=flat-square&labelColor=0a0a0a&color=ededed">
  <img alt="MIT license" src="https://img.shields.io/badge/license-MIT-0a0a0a?style=flat-square&labelColor=0a0a0a&color=ededed">
</p>

<p align="center"><a href="README.fa.md">فارسی</a></p>

<table align="center">
  <tr>
    <td><img src="docs/page.png" width="380" alt="Page tab: header grade, cookies with explanations"></td>
    <td><img src="docs/decode.png" width="380" alt="Decode tab: a JWT with its expiry status"></td>
  </tr>
  <tr>
    <td align="center"><sub>Page tab</sub></td>
    <td align="center"><sub>Decode tab</sub></td>
  </tr>
</table>
<p align="center"><sub>Screenshots use sample data, not a real site.</sub></p>

## What it does

### Page tab
- **Header grade (A to F)** for CSP, HSTS, `nosniff`, clickjacking protection, Referrer-Policy and Permissions-Policy, with a one-line reason for each.
- **Cookies** with their flags (`Secure`, `HttpOnly`, `SameSite`) and warnings for session-looking cookies that JavaScript can read.
- **Explain** on every cookie: what it is probably for (analytics, ads, session, CSRF, consent, ...), how long it lives, its scope, `__Host-`/`__Secure-` prefix checks, and the *shape* of its value (JWT, UUID, hex, ...) without ever showing the value.
- **Third-party hosts** the page talks to, and plain-HTTP requests on HTTPS pages.
- **Copy report** for a plain-text summary, and **Copy AI prompt** for a redacted summary you can paste into any AI chat to get a deeper explanation. Cookie values are never included.

### Decode tab (offline)
Paste something, or let Peek fetch it from the page:

- **Grab selection** uses the text you selected on the page.
- **Scan page for tokens** finds JWT-looking strings in the page's cookies, `localStorage` and `sessionStorage`; tap one to decode it.

| Input | Result |
|---|---|
| JWT | header and payload, `exp`/`iat`/`nbf` as dates, expired or still valid, warnings for `alg: none` and tokens without `exp` |
| URL | scheme, host, path, decoded query parameters, redirect-style parameters flagged (`next`, `redirect_uri`, ...) |
| `192.168.10.77/27` | netmask, network, broadcast, usable range, host count |
| IPv4 address | private, public, loopback, link-local or CGNAT |
| base64, base64url, hex, `%` encoding, HTML entities, `\uXXXX` | decoded text, chained up to three layers (for example base64 → URL decode) |
| hash | a guess at the type (MD5/NTLM, SHA-1, SHA-256, bcrypt, ...) |
| Unix timestamp | UTC date and how long ago |

It also encodes to base64, URL and hex, and computes SHA-256 and SHA-1.

## Install (development)

**Chrome / Edge / Brave:** open `chrome://extensions`, turn on *Developer mode*, click *Load unpacked*, choose this folder.

**Firefox:** open `about:debugging#/runtime/this-firefox`, click *Load Temporary Add-on*, choose `manifest.json`. Temporary add-ons are removed when Firefox closes; a permanent install needs the add-on to be signed on addons.mozilla.org.

Pages that were already open when you installed Peek need one reload before they show headers.

## Privacy

Peek makes **no network requests** and loads no remote code. It reads responses and cookies only for the tab you open it on, keeps them in the browser's session storage, and deletes them when the tab closes. "Grab selection", "Scan page" and "Explain" only run when you click them. The cookie explainer is a built-in list of well-known cookie names, not an AI. "Copy AI prompt" only puts text on your clipboard; you decide where to paste it.

Permissions and why:

| Permission | Used for |
|---|---|
| `webRequest` + `<all_urls>` | observe (never modify or block) main-page response headers and which hosts a page contacts |
| `cookies` | read cookie flags, lifetime and scope for the current site |
| `storage` | keep per-tab data while the background worker sleeps |
| `activeTab` + `scripting` | read the selected text and the page's storage when you click the Decode buttons |

The privacy policy is in [PRIVACY.md](PRIVACY.md).

## Limits

- It is a quick look, not an audit. A good grade does not mean a site is secure.
- The cookie explainer only knows common names; for the rest it tells you so.
- "Third-party" is judged by the last two parts of the hostname, so suffixes like `co.uk` can be misjudged.
- It cannot see the server certificate or IP in Chrome.
- Browser-internal pages and some stores do not allow extensions to read them.

## Status

Version 0.3.1. Tested by hand in Firefox. The popup logic was also tested with a simulated browser API and the background logic with unit tests. Testing in Chrome is still pending, so expect rough edges. Issues and pull requests are welcome.

## Credits

Designed and built by [invincible](https://github.com/YASIN0ASADI) together with Claude, an AI assistant made by Anthropic.

## License

MIT
