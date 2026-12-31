const api = globalThis.browser ?? globalThis.chrome;
const $ = (s) => document.querySelector(s);
const el = (tag, cls, text) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
};

/* ---------- tabs ---------- */
document.querySelectorAll("nav button").forEach((b) => {
  b.onclick = () => {
    document.querySelectorAll("nav button").forEach((x) => x.classList.toggle("on", x === b));
    $("#page").hidden = b.dataset.t !== "page";
    $("#decode").hidden = b.dataset.t !== "decode";
  };
});

/* ---------- security headers ---------- */
function directives(csp) {
  const m = {};
  csp.split(";").forEach((p) => {
    const [name, ...v] = p.trim().split(/\s+/);
    if (name) m[name.toLowerCase()] = v;
  });
  return m;
}

function checkHeaders(h, https) {
  const out = [];
  const add = (title, level, msg) => out.push({ title, level, msg }); // level: ok | warn | bad
  const csp = h["content-security-policy"];
  if (!csp) add("Content-Security-Policy", "bad", "Missing. Injected scripts run without restriction.");
  else {
    const d = directives(csp);
    const src = d["script-src"] || d["default-src"] || [];
    const weak = src.filter((x) => ["'unsafe-inline'", "'unsafe-eval'", "*", "data:", "http:"].includes(x));
    if (!src.length) add("Content-Security-Policy", "warn", "Present, but no script-src or default-src.");
    else if (weak.length) add("Content-Security-Policy", "warn", "Weak script sources: " + weak.join(" "));
    else add("Content-Security-Policy", "ok", "Restricts where scripts can load from.");
  }
  const hsts = h["strict-transport-security"];
  if (!https) add("Strict-Transport-Security", "bad", "The page is not served over HTTPS.");
  else if (!hsts) add("Strict-Transport-Security", "bad", "Missing. Browsers may still try plain HTTP first.");
  else {
    const age = parseInt((/max-age=(\d+)/i.exec(hsts) || [])[1] || "0", 10);
    add("Strict-Transport-Security", age >= 15552000 ? "ok" : "warn", age >= 15552000 ? "HTTPS is enforced." : "max-age is short (" + age + "s).");
  }
  add("X-Content-Type-Options",
    (h["x-content-type-options"] || "").toLowerCase().includes("nosniff") ? "ok" : "bad",
    h["x-content-type-options"] ? "nosniff set." : "Missing nosniff. MIME sniffing stays on.");
  const fa = csp && directives(csp)["frame-ancestors"];
  add("Clickjacking protection", h["x-frame-options"] || fa ? "ok" : "bad",
    h["x-frame-options"] || fa ? "Framing is restricted." : "No X-Frame-Options or frame-ancestors.");
  const rp = h["referrer-policy"];
  add("Referrer-Policy", !rp ? "bad" : rp.toLowerCase() === "unsafe-url" ? "warn" : "ok",
    !rp ? "Missing. Full URLs may leak in the Referer header." : rp);
  add("Permissions-Policy", h["permissions-policy"] ? "ok" : "warn",
    h["permissions-policy"] ? "Browser features are limited." : "Missing (minor).");
  const score = out.reduce((a, c) => a + (c.level === "ok" ? 1 : c.level === "warn" ? 0.5 : 0), 0) / out.length;
  const grade = score >= 0.9 ? "A" : score >= 0.75 ? "B" : score >= 0.55 ? "C" : score >= 0.35 ? "D" : "F";
  return { out, grade, score };
}

/* ---------- cookies ---------- */
function cookieNotes(c, https) {
  const notes = [];
  const sess = /sess|token|auth|jwt|sid|login/i.test(c.name) && !/csrf|xsrf/i.test(c.name); // CSRF tokens are meant to be readable by JS
  if (!c.httpOnly && sess) notes.push(["w", "readable by JavaScript: an XSS bug could steal it"]);
  if (https && !c.secure) notes.push(["w", "also sent over plain HTTP"]);
  if (c.sameSite === "no_restriction") notes.push(["w", "SameSite=None: sent on cross-site requests"]);
  return notes;
}

/* ---------- cookie explainer (offline knowledge base, not AI) ---------- */
const KB = [
  [/^_ga$/, "analytics", "Google Analytics: a random visitor ID so the site can recognise returning visitors."],
  [/^_ga_[A-Z0-9]+$/i, "analytics", "Google Analytics 4: keeps the state of the current visit."],
  [/^_gid$|^_gat/, "analytics", "Google Analytics: short-lived visitor ID or request throttling."],
  [/^_gcl_(au|aw|dc)$/, "ads", "Google Ads: remembers which ad click brought you here, to measure conversions."],
  [/^(NID|AEC|SOCS|CONSENT|1P_JAR|__Secure-ENID|IDE|test_cookie|__gads|__gpi)$/, "ads", "Google: preferences, consent choices and ad personalisation."],
  [/^(SID|HSID|SSID|APISID|SAPISID|LSID)$|^__Secure-[13]P(SID|APISID)$/, "auth", "Google account sign-in cookie. Whoever holds it can act as you, so it is high value."],
  [/^_fbp$|^_fbc$|^fr$/, "ads", "Meta (Facebook) pixel: browser ID and ad-click ID used for ad measurement and targeting."],
  [/^__cf_bm$|^_cfuvid$/, "security", "Cloudflare bot management: tells humans from bots. Short-lived."],
  [/^cf_clearance$/, "security", "Cloudflare: proof that you already passed a browser challenge."],
  [/^PHPSESSID$|^JSESSIONID$|^ASP\.NET_SessionId$|^connect\.sid$|^laravel_session$|^_session_id$/, "session", "Server-side session ID of the web framework. The real session data lives on the server."],
  [/^sessionid$/, "session", "Django session ID. The session data lives on the server."],
  [/^csrftoken$|^XSRF-TOKEN$|^_csrf$|^csrf_token$|^__RequestVerificationToken/i, "csrf", "Anti-CSRF token: the site checks it on state-changing requests so other sites cannot act as you."],
  [/^AWSALB(CORS)?$|^ARRAffinity|^SERVERID$|^BIGipServer|^incap_ses_|^visid_incap_|^TS[0-9a-f]{8,}$/, "load-balancer", "Load balancer or WAF: keeps you on the same server or tracks protection state."],
  [/^OptanonConsent$|^OptanonAlertBoxClosed$|^CookieConsent$|^cookieconsent_status$|^euconsent-v2$/, "consent", "Stores your cookie-banner choices."],
  [/^_hj/, "analytics", "Hotjar: session recording and heatmap identifiers."],
  [/^_clck$|^_clsk$/, "analytics", "Microsoft Clarity: session recording identifiers."],
  [/^_uet|^MUID$|^ANONCHK$/, "ads", "Microsoft Advertising / Bing: visitor ID and conversion tracking."],
  [/^_pk_/, "analytics", "Matomo analytics: visitor and session identifiers."],
  [/^ajs_/, "analytics", "Segment: anonymous or user ID used to forward events to other tools."],
  [/^guest_id$|^personalization_id$/, "ads", "X (Twitter): visitor ID and personalisation."],
  [/^auth_token$/, "auth", "X (Twitter) login token. Treat it like a password."],
  [/^ct0$/, "csrf", "X (Twitter) CSRF token."],
];
const HEUR = [
  [/csrf|xsrf/i, "csrf", "Looks like an anti-CSRF token."],
  [/sess|(^|[_-])sid$|^sid/i, "session", "Looks like a session identifier."],
  [/token|auth|jwt|bearer|login|remember/i, "auth", "Looks like an authentication or \"remember me\" credential."],
  [/consent|gdpr/i, "consent", "Looks like a cookie-banner choice."],
  [/lang|locale|theme|currency|region|country|timezone|^tz$/i, "preference", "Looks like a display or locale preference."],
  [/^_?(ab|exp|experiment|variant|optimizely|split)/i, "experiment", "Looks like an A/B test assignment."],
];
function shape(v) {
  if (!v) return "empty";
  if (/^eyJ[\w-]+\.[\w-]+\.[\w-]*$/.test(v)) return "JWT";
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v)) return "UUID";
  if (/^[0-9a-f]{16,}$/i.test(v)) return "hex string";
  if (/^[A-Za-z0-9+/_=-]{20,}$/.test(v)) return "base64-like string";
  if (/^\d+$/.test(v)) return "number";
  return "text";
}
function explainCookie(c, https) {
  let cat = "unknown", what = "No built-in knowledge for this name. Use \"Copy AI prompt\" to get a deeper explanation.";
  const hit = KB.find(([re]) => re.test(c.name)) || HEUR.find(([re]) => re.test(c.name));
  if (hit) { cat = hit[1]; what = hit[2]; }
  const lines = [];
  const long = !c.session && c.expirationDate && c.expirationDate * 1000 - Date.now() > 365 * 86400000;
  lines.push(["Purpose", what]);
  lines.push(["Lifetime", c.session ? "session (deleted when the browser closes)" : (c.expirationDate ? "expires in " + span(c.expirationDate * 1000 - Date.now()) : "persistent") + (long && (cat === "ads" || cat === "analytics") ? ", long-lived tracking-style cookie" : "")]);
  lines.push(["Scope", (c.hostOnly ? "this host only" : "domain " + c.domain + " (all subdomains)") + ", path " + c.path]);
  if (c.name.startsWith("__Host-")) {
    const ok = c.secure && c.path === "/" && c.hostOnly;
    lines.push(["Prefix", ok ? "__Host- rules are met (Secure, path /, no Domain): the strongest cookie scoping." : "__Host- prefix but the rules are NOT met (needs Secure, path / and no Domain)."]);
  } else if (c.name.startsWith("__Secure-")) {
    lines.push(["Prefix", c.secure ? "__Secure- rule is met (Secure)." : "__Secure- prefix but the cookie is not Secure."]);
  }
  const n = (c.value || "").length;
  lines.push(["Value", shape(c.value) + ", " + n + (n === 1 ? " character" : " characters") + " (not shown)"]);
  return { cat, lines };
}

/* ---------- page tab ---------- */
async function getTab() {
  const p = new URLSearchParams(location.search);
  if (p.get("tabId")) return { id: +p.get("tabId") };
  const [t] = await api.tabs.query({ active: true, currentWindow: true });
  return t;
}

async function loadPage() {
  const root = $("#page");
  const tab = await getTab();
  const rec = tab && tab.id != null ? await api.runtime.sendMessage({ type: "get", tabId: tab.id }) : null;
  if (!rec || !/^https?:/.test(rec.url)) {
    root.replaceChildren(el("p", "mut", "Open a regular website (http or https), then click Peek. A page that was already open when you installed Peek needs a refresh."));
    return;
  }
  const https = rec.scheme === "https:";
  const nodes = [];
  let g = null;
  const lines = ["Peek report for " + rec.url];

  const top = el("div", "top");
  if (rec.headers) {
    g = checkHeaders(rec.headers, https);
    top.append(el("div", "grade", g.grade));
    const info = el("div");
    info.append(el("div", "host", rec.host), el("div", "mut", (https ? "HTTPS" : "HTTP, not encrypted") + " · status " + (rec.status ?? "?")));
    top.append(info);
    nodes.push(top);
    nodes.push(el("h2", null, "Security headers"));
    lines.push("Grade: " + g.grade);
    g.out.forEach((c) => {
      const r = el("div", "r");
      r.append(el("i", null, c.level === "ok" ? "✓" : c.level === "warn" ? "!" : "✗"));
      const b = el("div");
      b.append(el("div", "t", c.title), el("div", "d", c.msg));
      r.append(b);
      nodes.push(r);
      lines.push((c.level === "ok" ? "[ok]   " : c.level === "warn" ? "[warn] " : "[fail] ") + c.title + ": " + c.msg);
    });
    nodes.push(el("p", "mut", "A quick look at response headers, not a full audit."));
  } else {
    top.append(el("div", "host", rec.host));
    nodes.push(top, el("p", "mut", "No response headers were captured for this page. Reload it with Peek installed."));
  }

  let cookies = [];
  try { cookies = await api.cookies.getAll({ url: rec.url }); } catch (e) { /* ignore */ }
  nodes.push(el("h2", null, "Cookies (" + cookies.length + ")"));
  lines.push("", "Cookies: " + cookies.length);
  if (!cookies.length) nodes.push(el("p", "mut", "None for this site."));
  const cookieAi = [];
  cookies.forEach((c) => {
    const box = el("div", "ck");
    const head = el("div");
    head.append(el("code", null, c.name));
    const ex = explainCookie(c, https);
    head.append(el("span", "tag", ex.cat));
    const more = el("button", "cp sm", "Explain");
    head.append(more);
    box.append(head);
    const tags = el("div");
    const sameSite = c.sameSite === "no_restriction" ? "None" : c.sameSite || "?";
    [c.secure ? "Secure" : "no Secure", c.httpOnly ? "HttpOnly" : "no HttpOnly", "SameSite=" + sameSite,
      c.session ? "session" : "persistent"].forEach((t) => tags.append(el("span", "tag", t)));
    box.append(tags);
    const notes = cookieNotes(c, https);
    notes.forEach(([k, t]) => box.append(el("div", "tag w", t)));
    const detail = el("div", "ex");
    detail.hidden = true;
    ex.lines.forEach(([k, v]) => { const d = el("div"); d.append(el("b", null, k + ": "), document.createTextNode(v)); detail.append(d); });
    box.append(detail);
    more.onclick = () => { detail.hidden = !detail.hidden; more.textContent = detail.hidden ? "Explain" : "Hide"; };
    nodes.push(box);
    lines.push("- " + c.name + (notes.length ? "  (" + notes.map((n) => n[1]).join("; ") + ")" : ""));
    cookieAi.push("- " + c.name + " [" + ex.cat + "]: " + [c.secure ? "Secure" : "no Secure", c.httpOnly ? "HttpOnly" : "no HttpOnly", "SameSite=" + sameSite,
      c.session ? "session" : (c.expirationDate ? "expires in " + span(c.expirationDate * 1000 - Date.now()) : "persistent"),
      c.hostOnly ? "host-only" : "domain " + c.domain, "path " + c.path, "value: " + shape(c.value) + ", " + (c.value || "").length + ((c.value || "").length === 1 ? " char" : " chars") + " (redacted)"].join(", "));
  });

  const hosts = Object.entries(rec.hosts).sort((a, b) => b[1] - a[1]);
  nodes.push(el("h2", null, "Third-party hosts (" + hosts.length + ")"));
  lines.push("", "Third-party hosts: " + hosts.length);
  if (!hosts.length) nodes.push(el("p", "mut", "No requests to other sites were seen."));
  hosts.slice(0, 15).forEach(([h, n]) => {
    const row = el("div", "host-row");
    row.append(el("span", null, h), el("span", "mut", String(n)));
    nodes.push(row);
    lines.push("- " + h + " (" + n + ")");
  });
  if (hosts.length > 15) nodes.push(el("p", "mut", "+ " + (hosts.length - 15) + " more"));
  if (rec.insecure) {
    nodes.push(el("p", "mut", rec.insecure + " request(s) used plain HTTP on this HTTPS page."));
    lines.push("", "Plain HTTP requests on an HTTPS page: " + rec.insecure);
  }

  const cp = el("button", "cp", "Copy report");
  cp.onclick = async () => {
    try { await navigator.clipboard.writeText(lines.join("\n")); cp.textContent = "Copied"; setTimeout(() => (cp.textContent = "Copy report"), 1200); } catch (e) { /* ignore */ }
  };
  const ai = el("button", "cp", "Copy AI prompt");
  ai.title = "Copies a redacted summary (no cookie values) you can paste into any AI chat";
  ai.onclick = async () => {
    const hostsLine = hosts.length ? hosts.map(([h, n]) => h + " (" + n + ")").join(", ") : "none seen";
    const hdr = rec.headers && g ? g.out.map((c) => "- " + c.title + ": " + (c.level === "ok" ? "OK" : c.level === "warn" ? "WARN" : "FAIL") + ", " + c.msg).join("\n") : "- not captured";
    const prompt = [
      "I'm learning web security. Below is a quick scan of one web page. All cookie values are removed. Please explain in simple words:",
      "1. what each cookie is most likely for and who sets it;",
      "2. which flags or settings look risky, and why;",
      "3. what the header results mean and what I should check next.",
      "Only suggest checks that are safe on a site I own or am authorised to test.",
      "",
      "Site: " + rec.host + " (" + (https ? "HTTPS" : "HTTP") + ", status " + (rec.status ?? "?") + ")",
      "Header grade: " + (g ? g.grade : "n/a"),
      "Headers:", hdr,
      "",
      "Cookies (" + cookies.length + "):", cookieAi.join("\n") || "- none",
      "",
      "Third-party hosts: " + hostsLine,
    ].join("\n");
    try { await navigator.clipboard.writeText(prompt); ai.textContent = "Copied, paste it into an AI chat"; setTimeout(() => (ai.textContent = "Copy AI prompt"), 2200); } catch (e) { /* ignore */ }
  };
  const bar = el("div", "row");
  bar.append(cp, ai);
  nodes.push(bar);
  root.replaceChildren(...nodes);
}

/* ---------- decoder ---------- */
const dec = new TextDecoder("utf-8", { fatal: true });
const printable = (s) => s.length > 0 && !/[\u0000-\u0008\u000e-\u001f\ufffd]/.test(s);
const bytes = (s) => new TextEncoder().encode(s);

function fromBytes(b) {
  try { const s = dec.decode(b); return printable(s) ? s : null; } catch (e) { return null; }
}
function b64ToBytes(s) {
  let t = s.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(t) || t.length < 4) return null;
  while (t.length % 4) t += "=";
  try { return Uint8Array.from(atob(t), (c) => c.charCodeAt(0)); } catch (e) { return null; }
}
const span = (ms) => {
  const s = Math.abs(ms) / 1000;
  for (const [n, v] of [["day", 86400], ["hour", 3600], ["minute", 60], ["second", 1]]) {
    if (s >= v) { const k = Math.floor(s / v); return k + " " + n + (k > 1 ? "s" : ""); }
  }
  return "0 seconds";
};
const whenText = (sec) => {
  const d = sec * 1000 - Date.now();
  return new Date(sec * 1000).toISOString().replace(".000Z", "Z") + (d < 0 ? "  (" + span(d) + " ago)" : "  (in " + span(d) + ")");
};

function jwt(s) {
  const p = s.trim().split(".");
  if (p.length !== 3 || !p.every((x) => /^[\w-]*$/.test(x)) || !p[0] || !p[1]) return null;
  try {
    const h = JSON.parse(fromBytes(b64ToBytes(p[0])));
    const b = JSON.parse(fromBytes(b64ToBytes(p[1])));
    let t = "header:\n" + JSON.stringify(h, null, 2) + "\n\npayload:\n" + JSON.stringify(b, null, 2) + "\n";
    ["iat", "nbf", "exp"].forEach((k) => { if (typeof b[k] === "number") t += "\n" + k + " = " + whenText(b[k]); });
    if (typeof b.exp === "number") t += "\n\nstatus: " + (b.exp * 1000 < Date.now() ? "EXPIRED" : "valid for " + span(b.exp * 1000 - Date.now()));
    else t += "\n\nnote: no exp claim, this token never expires on its own.";
    if (String(h.alg).toLowerCase() === "none") t += "\nWARNING: alg is none (unsigned token).";
    if (!p[2]) t += "\nnote: the signature part is empty.";
    return t;
  } catch (e) { return null; }
}

/* networking helpers */
const ip2n = (s) => {
  const p = s.split(".").map(Number);
  if (p.length !== 4 || p.some((x) => !(x >= 0 && x <= 255))) return null;
  return p[0] * 16777216 + p[1] * 65536 + p[2] * 256 + p[3];
};
const n2ip = (n) => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
function ipKind(n) {
  const r = (a, b) => n >= ip2n(a) && n <= ip2n(b);
  if (r("10.0.0.0", "10.255.255.255") || r("172.16.0.0", "172.31.255.255") || r("192.168.0.0", "192.168.255.255")) return "private (RFC 1918)";
  if (r("100.64.0.0", "100.127.255.255")) return "shared / CGNAT (RFC 6598): your ISP shares one public IP between customers";
  if (r("127.0.0.0", "127.255.255.255")) return "loopback";
  if (r("169.254.0.0", "169.254.255.255")) return "link-local (APIPA)";
  if (r("224.0.0.0", "239.255.255.255")) return "multicast";
  return "public";
}
function ipinfo(s) {
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) return null;
  const n = ip2n(s);
  return n == null ? null : s + " is " + ipKind(n);
}
function subnet(s) {
  const m = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(s.trim());
  if (!m) return null;
  const ip = ip2n(m[1]), c = +m[2];
  if (ip == null || c > 32) return null;
  const mask = c === 0 ? 0 : (0xFFFFFFFF << (32 - c)) >>> 0;
  const net = (ip & mask) >>> 0, bc = (net | (~mask >>> 0)) >>> 0;
  const hosts = c === 32 ? 1 : c === 31 ? 2 : Math.pow(2, 32 - c) - 2;
  const first = c >= 31 ? net : net + 1, last = c >= 31 ? bc : bc - 1;
  return ["address    " + m[1] + "/" + c, "netmask    " + n2ip(mask), "network    " + n2ip(net), "broadcast  " + n2ip(bc),
    "usable     " + n2ip(first) + " - " + n2ip(last), "hosts      " + hosts, "type       " + ipKind(ip)].join("\n");
}

/* web helpers */
const REDIRECT = /^(url|u|next|redirect|redirect_uri|redirect_url|return|returnurl|return_to|continue|dest|destination|target|goto|callback|forward)$/i;
function urlparts(s) {
  if (!/^[a-z][a-z0-9+.-]*:\/\/\S+$/i.test(s)) return null;
  let u;
  try { u = new URL(s); } catch (e) { return null; }
  const l = ["scheme    " + u.protocol.replace(":", ""), "host      " + u.hostname + (u.port ? "  port " + u.port : ""), "path      " + (u.pathname || "/")];
  const ps = [...u.searchParams.entries()];
  if (ps.length) {
    l.push("query:");
    ps.forEach(([k, v]) => l.push("  " + k + " = " + v + (REDIRECT.test(k) ? "    <- redirect-style parameter" : "")));
  }
  if (u.hash) l.push("fragment  " + u.hash.slice(1));
  if (u.username) l.push("userinfo  " + u.username + " (credentials in a URL)");
  return l.join("\n");
}
function hashguess(s) {
  const H = { 32: "MD5 or NTLM", 40: "SHA-1", 56: "SHA-224", 64: "SHA-256", 96: "SHA-384", 128: "SHA-512" };
  let t = null;
  if (/^[0-9a-f]+$/i.test(s) && H[s.length]) t = H[s.length] + " (" + s.length * 4 + " bits)";
  else if (/^\$2[aby]\$\d\d\$[./A-Za-z0-9]{53}$/.test(s)) t = "bcrypt";
  else if (/^\$6\$/.test(s)) t = "sha512crypt";
  else if (/^\$5\$/.test(s)) t = "sha256crypt";
  else if (/^\$1\$/.test(s)) t = "md5crypt";
  else if (/^\$argon2/.test(s)) t = "Argon2";
  return t ? "Looks like " + t + ". A hash cannot be decoded, only guessed against a wordlist." : null;
}

/* text decoders, chained up to 3 layers */
const TEXT = [
  ["Base64", (s) => { const b = b64ToBytes(s); return b ? fromBytes(b) : null; }],
  ["URL decode", (s) => {
    if (!/%[0-9a-f]{2}|\+/i.test(s)) return null;
    try { const u = decodeURIComponent(s.replace(/\+/g, " ")); return u !== s ? u : null; } catch (e) { return null; }
  }],
  ["Hex", (s) => {
    const h = s.replace(/^0x/i, "").replace(/[\s:]/g, "");
    if (!/^[0-9a-f]+$/i.test(h) || h.length % 2 || h.length < 4) return null;
    return fromBytes(Uint8Array.from(h.match(/../g), (x) => parseInt(x, 16)));
  }],
  ["HTML entities", (s) => {
    if (!/&(#x?[0-9a-f]+|[a-z]+);/i.test(s)) return null;
    const t = document.createElement("textarea"); // RCDATA: entities decode, tags never become elements
    t.innerHTML = s;
    return t.value !== s ? t.value : null;
  }],
  ["Unicode escapes", (s) => {
    if (!/\\u[0-9a-f]{4}|\\x[0-9a-f]{2}/i.test(s)) return null;
    return s.replace(/\\u([0-9a-f]{4})|\\x([0-9a-f]{2})/gi, (_, a, b) => String.fromCharCode(parseInt(a || b, 16)));
  }],
];
function chain(s, depth, path, out, seen) {
  if (depth > 3 || out.length > 9) return;
  for (const [name, f] of TEXT) {
    const r = f(s.trim());
    if (!r || seen.has(r)) continue;
    seen.add(r);
    out.push([path.concat(name).join(" → "), r]);
    chain(r, depth + 1, path.concat(name), out, seen);
  }
}

function analyze(raw) {
  const s = raw.trim(), out = [];
  if (!s) return out;
  const j = jwt(s);
  if (j) out.push(["JWT", j]);
  const sn = subnet(s); if (sn) out.push(["Subnet", sn]);
  const ip = ipinfo(s); if (ip) out.push(["IP address", ip]);
  const u = urlparts(s); if (u) out.push(["URL", u]);
  if (/^\d{10}$|^\d{13}$/.test(s)) out.push(["Unix time (UTC)", whenText(s.length === 13 ? +s / 1000 : +s)]);
  const h = hashguess(s); if (h) out.push(["Hash?", h]);
  if (!j) chain(s, 1, [], out, new Set([s]));
  if (!out.length) out.push(["No match", "Nothing here looks like base64, hex, URL or HTML encoding, a JWT, a URL, an IP/CIDR, a hash or a timestamp."]);
  return out;
}

function renderOut() {
  const items = analyze($("#in").value);
  $("#out").replaceChildren(...items.map(([label, text]) => {
    const box = el("div", "res");
    const l = el("div", "l");
    l.append(el("span", null, label));
    if (label !== "No match") {
      const c = el("button", "cp", "Copy");
      c.onclick = async () => { try { await navigator.clipboard.writeText(text); c.textContent = "Copied"; setTimeout(() => (c.textContent = "Copy"), 1000); } catch (e) { /* ignore */ } };
      l.append(c);
    }
    box.append(l, el("pre", null, text));
    return box;
  }));
}
function setInput(v) { $("#in").value = v; renderOut(); }
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
async function digest(alg) {
  const v = $("#in").value;
  if (v) setInput(hex(await crypto.subtle.digest(alg, bytes(v))));
}
const note = (t) => { const f = $("#found"); f.replaceChildren(el("p", "mut", t)); };

async function grab() {
  try {
    const tab = await getTab();
    const [r] = await api.scripting.executeScript({ target: { tabId: tab.id }, func: () => String(getSelection()) });
    if (r && r.result && r.result.trim()) { setInput(r.result.trim()); $("#found").replaceChildren(); }
    else note("Nothing is selected on the page. Select some text there, then click again.");
  } catch (e) { note("Could not read this page (browser pages and some stores block extensions)."); }
}

const JWT_RE = /eyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]*/g;
async function scan() {
  note("Scanning…");
  const found = [];
  const add = (src, v) => { if (!found.some((f) => f.v === v)) found.push({ src, v }); };
  try {
    const tab = await getTab();
    if (tab && tab.url) {
      (await api.cookies.getAll({ url: tab.url })).forEach((c) => (c.value.match(JWT_RE) || []).forEach((m) => add("cookie " + c.name, m)));
    }
    const [r] = await api.scripting.executeScript({ target: { tabId: tab.id }, func: () => ({ ls: Object.entries(localStorage), ss: Object.entries(sessionStorage) }) });
    if (r && r.result) {
      r.result.ls.forEach(([k, v]) => (String(v).match(JWT_RE) || []).forEach((m) => add("localStorage " + k, m)));
      r.result.ss.forEach(([k, v]) => (String(v).match(JWT_RE) || []).forEach((m) => add("sessionStorage " + k, m)));
    }
  } catch (e) { /* page may block scripting; show what we have */ }
  if (!found.length) return note("No JWT-looking tokens in cookies or storage of this page.");
  $("#found").replaceChildren(el("p", "mut", found.length + " token(s) found. Tap one to decode it:"), ...found.map((f) => {
    const b = el("button", "tok", f.src + "  " + f.v.slice(0, 22) + "…");
    b.onclick = () => setInput(f.v);
    return b;
  }));
}

$("#in").addEventListener("input", renderOut);
$("#e64").onclick = () => setInput(btoa(String.fromCharCode(...bytes($("#in").value))));
$("#eurl").onclick = () => setInput(encodeURIComponent($("#in").value));
$("#ehex").onclick = () => setInput([...bytes($("#in").value)].map((x) => x.toString(16).padStart(2, "0")).join(""));
$("#h256").onclick = () => digest("SHA-256");
$("#h1").onclick = () => digest("SHA-1");
$("#clr").onclick = () => { setInput(""); $("#found").replaceChildren(); };
$("#grab").onclick = grab;
$("#scan").onclick = scan;

loadPage();
