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
  const sess = /sess|token|auth|jwt|sid|login/i.test(c.name);
  if (!c.httpOnly && sess) notes.push(["w", "readable by JavaScript: an XSS bug could steal it"]);
  if (https && !c.secure) notes.push(["w", "also sent over plain HTTP"]);
  if (c.sameSite === "no_restriction") notes.push(["w", "SameSite=None: sent on cross-site requests"]);
  return notes;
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
  const lines = ["Peek report for " + rec.url];

  const top = el("div", "top");
  if (rec.headers) {
    const g = checkHeaders(rec.headers, https);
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
  cookies.forEach((c) => {
    const box = el("div", "ck");
    box.append(el("code", null, c.name));
    const tags = el("div");
    [c.secure ? "Secure" : "no Secure", c.httpOnly ? "HttpOnly" : "no HttpOnly",
      "SameSite=" + (c.sameSite === "no_restriction" ? "None" : c.sameSite || "?"),
      c.session ? "session" : "persistent"].forEach((t) => tags.append(el("span", "tag", t)));
    box.append(tags);
    const notes = cookieNotes(c, https);
    notes.forEach(([k, t]) => box.append(el("div", "tag w", t)));
    nodes.push(box);
    lines.push("- " + c.name + (notes.length ? "  (" + notes.map((n) => n[1]).join("; ") + ")" : ""));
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
  nodes.push(el("div", "row"), cp);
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
