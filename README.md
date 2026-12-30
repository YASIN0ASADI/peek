# Peek

A tiny security glance at the page you are on, for Chrome and Firefox (Manifest V3).

**Page tab**
- Grades the response security headers (CSP, HSTS, nosniff, clickjacking, Referrer-Policy, Permissions-Policy) with a one-line reason for each.
- Lists the site's cookies with their flags (`Secure`, `HttpOnly`, `SameSite`) and warns about session-looking cookies that JavaScript can read.
- Shows which third-party hosts the page talks to, and counts plain-HTTP requests on HTTPS pages.
- "Copy report" puts a plain-text summary on the clipboard (handy for bug reports).

**Decode tab** (offline): paste base64, base64url, hex, `%`-encoded text, a JWT or a Unix timestamp and see what it is. Also encodes to base64, URL and hex.

## Install (development)

**Chrome / Edge / Brave:** open `chrome://extensions`, turn on *Developer mode*, click *Load unpacked*, choose this folder.

**Firefox:** open `about:debugging#/runtime/this-firefox`, click *Load Temporary Add-on*, choose `manifest.json`. (Temporary add-ons are removed when Firefox closes. A permanent install needs the add-on to be signed on addons.mozilla.org.)

Pages that were already open when you installed Peek need one reload before they show headers.

## Privacy

Peek makes **no network requests** and loads no remote code. It reads responses and cookies only for the tab you open it on, keeps them in the browser's session storage, and deletes them when the tab closes.

Permissions and why:
- `webRequest` + `<all_urls>`: observe (never modify or block) main-page response headers and which hosts a page contacts.
- `cookies`: read the cookie flags for the current site.
- `storage`: keep the per-tab data while the extension's background worker sleeps.
- `activeTab`: read the current tab when you click the icon.

## Limits

- It is a quick look, not an audit. A good grade does not mean a site is secure.
- "Third-party" is judged by the last two parts of the hostname, so sites on suffixes like `co.uk` can be misjudged.
- It cannot see the server certificate or IP in Chrome.

## Status

Version 0.1.0. The popup logic and the decoder were tested with a simulated browser API, and the background logic with unit tests. Testing in real Chrome and Firefox is still pending, so expect rough edges. Issues and pull requests are welcome.

## Credits

Designed and built by [invincible](https://github.com/YASIN0ASADI) together with Claude, an AI assistant made by Anthropic.

## Licence

MIT
