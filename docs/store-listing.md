# Store listing draft

Use this text when submitting to the Chrome Web Store or addons.mozilla.org.

## Name
Peek

## Short description (max 132 characters)
A quick security glance at any page: header grade, cookie explainer, third-party hosts and an offline decoder.

## Detailed description
Peek is a small popup that shows, for the page you are on:

- a grade (A to F) for its security headers (CSP, HSTS, nosniff, clickjacking protection, Referrer-Policy, Permissions-Policy), with a one-line reason for each;
- its cookies with the Secure, HttpOnly and SameSite flags, plus an Explain button that says what a cookie is probably for, how long it lives and how it is scoped (the value is never shown);
- the third-party hosts the page talks to;
- a Decode tab that works offline: JWT (with expiry status), URL breakdown, base64, hex, URL and HTML encoding, hash type guess, Unix time and an IPv4 subnet calculator. It can also grab the text you selected or find JWTs in the page's cookies and storage when you click the button.

Peek makes no network requests, loads no remote code and sends nothing anywhere. A "Copy AI prompt" button copies a redacted summary (no cookie values) so you can paste it into an AI chat if you want a deeper explanation.

It is a quick look, not a security audit.

## Single purpose
Show a quick security overview of the page the user is viewing and decode common encodings.

## Permission justifications
- **webRequest** and host access **<all_urls>**: read-only observation of the main page's response headers and of which hosts the page requests, for the tab the user opens Peek on. Peek never blocks or modifies requests.
- **cookies**: read the cookies of the current site to display their flags, lifetime and scope.
- **storage**: keep per-tab results in session storage while the background worker is suspended; cleared when the tab closes.
- **activeTab** and **scripting**: only when the user clicks "Grab selection" or "Scan page for tokens", read the selected text or the localStorage and sessionStorage of the active tab.

## Data usage
No data is collected or transmitted. Firefox: `data_collection_permissions` is set to `none`.

## Remote code
None.

## Privacy policy
https://github.com/YASIN0ASADI/peek/blob/main/PRIVACY.md
