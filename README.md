# Peek

[فارسی](README.fa.md)

A tiny security glance at the page you are on, for Chrome and Firefox (Manifest V3).

## Page tab
- Grades the response security headers (CSP, HSTS, nosniff, clickjacking, Referrer-Policy, Permissions-Policy) with a one-line reason for each.
- Lists the site's cookies with their flags (`Secure`, `HttpOnly`, `SameSite`) and warns about session-looking cookies that JavaScript can read.
- Shows which third-party hosts the page talks to, and counts plain-HTTP requests on HTTPS pages.
- "Copy report" puts a plain-text summary on the clipboard (handy for bug reports).

## Decode tab (offline)
Paste something, or let Peek fetch it from the page:

- **Grab selection**: uses the text you selected on the page.
- **Scan page for tokens**: finds JWT-looking strings in the page's cookies, `localStorage` and `sessionStorage`; tap one to decode it.

What it recognises:

| Input | Result |
|---|---|
| JWT | header and payload, `exp`/`iat`/`nbf` as dates, expired or still valid, warnings for `alg: none` and tokens without `exp` |
| URL | scheme, host, path, decoded query parameters, redirect-style parameters flagged (`next`, `redirect_uri`, ...) |
| `192.168.10.77/27` | netmask, network, broadcast, usable range, host count |
| IPv4 address | private, public, loopback, link-local or CGNAT |
| base64, base64url, hex, `%` encoding, HTML entities, `\uXXXX` escapes | decoded text, chained up to three layers (for example base64 → URL decode) |
| hash | a guess at the type (MD5/NTLM, SHA-1, SHA-256, bcrypt, ...) |
| Unix timestamp | UTC date and how long ago |

It can also encode to base64, URL and hex, and compute SHA-256 and SHA-1.

## Install (development)

**Chrome / Edge / Brave:** open `chrome://extensions`, turn on *Developer mode*, click *Load unpacked*, choose this folder.

**Firefox:** open `about:debugging#/runtime/this-firefox`, click *Load Temporary Add-on*, choose `manifest.json`. (Temporary add-ons are removed when Firefox closes. A permanent install needs the add-on to be signed on addons.mozilla.org.)

Pages that were already open when you installed Peek need one reload before they show headers.

## Privacy

Peek makes **no network requests** and loads no remote code. It reads responses and cookies only for the tab you open it on, keeps them in the browser's session storage, and deletes them when the tab closes. The page scan and "Grab selection" only run when you click them.

Permissions and why:
- `webRequest` + `<all_urls>`: observe (never modify or block) main-page response headers and which hosts a page contacts.
- `cookies`: read the cookie flags and values for the current site.
- `storage`: keep the per-tab data while the extension's background worker sleeps.
- `activeTab` + `scripting`: read the selected text and the page's storage when you click the Decode buttons.

## Limits

- It is a quick look, not an audit. A good grade does not mean a site is secure.
- "Third-party" is judged by the last two parts of the hostname, so sites on suffixes like `co.uk` can be misjudged.
- It cannot see the server certificate or IP in Chrome.
- Browser-internal pages and some stores do not allow extensions to read them.

## Status

Version 0.2.0. Tested by hand in Firefox. The decoder and popup logic were also tested with a simulated browser API and the background logic with unit tests. Testing in Chrome is still pending, so expect rough edges. Issues and pull requests are welcome.

## Credits

Designed and built by [invincible](https://github.com/YASIN0ASADI) together with Claude, an AI assistant made by Anthropic.

## Licence

MIT
