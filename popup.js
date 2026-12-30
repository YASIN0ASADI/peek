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

function fromBytes(bytes) {
  try { const s = dec.decode(bytes); return printable(s) ? s : null; } catch (e) { return null; }
}
function b64ToBytes(s) {
  let t = s.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(t) || t.length < 4) return null;
  while (t.length % 4) t += "=";
  try { return Uint8Array.from(atob(t), (c) => c.charCodeAt(0)); } catch (e) { return null; }
}
function jwt(s) {
  const p = s.trim().split(".");
  if (p.length !== 3 || !p.every((x) => /^[\w-]*$/.test(x)) || !p[0] || !p[1]) return null;
  try {
    const h = JSON.parse(fromBytes(b64ToBytes(p[0])));
    const b = JSON.parse(fromBytes(b64ToBytes(p[1])));
    const when = (v) => (typeof v === "number" ? new Date(v * 1000).toISOString().replace(".000Z", "Z") : null);
    let txt = "header:\n" + JSON.stringify(h, null, 2) + "\n\npayload:\n" + JSON.stringify(b, null, 2);
    const t = ["iat", "nbf", "exp"].filter((k) => when(b[k])).map((k) => k + " = " + when(b[k]));
    if (t.length) txt += "\n\n" + t.join("\n");
    if (String(h.alg).toLowerCase() === "none") txt += "\n\nWARNING: alg is none (unsigned token).";
    return txt;
  } catch (e) { return null; }
}

function decodeAll(raw) {
  const s = raw.trim();
  const res = [];
  if (!s) return res;
  const j = jwt(s);
  if (j) res.push(["JWT", j]);
  if (/^\d{10}$|^\d{13}$/.test(s)) {
    const ms = s.length === 13 ? +s : +s * 1000;
    res.push(["Unix time (UTC)", new Date(ms).toISOString()]);
  }
  if (/%[0-9a-f]{2}|\+/i.test(s)) {
    try { const u = decodeURIComponent(s.replace(/\+/g, " ")); if (u !== s) res.push(["URL decode", u]); } catch (e) { /* ignore */ }
  }
  const hexs = s.replace(/^0x/i, "").replace(/[\s:]/g, "");
  if (/^[0-9a-f]+$/i.test(hexs) && hexs.length % 2 === 0 && hexs.length >= 4) {
    const t = fromBytes(Uint8Array.from(hexs.match(/../g), (x) => parseInt(x, 16)));
    if (t) res.push(["Hex to text", t]);
  }
  const b = b64ToBytes(s);
  if (b && !j) {
    const t = fromBytes(b);
    if (t) res.push(["Base64 to text", t]);
  }
  if (!res.length) res.push(["No match", "Nothing here looks like base64, hex, URL encoding, a JWT or a timestamp."]);
  return res;
}

function renderOut() {
  const out = $("#out");
  const items = decodeAll($("#in").value);
  out.replaceChildren(...items.map(([label, text]) => {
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
const bytes = (s) => new TextEncoder().encode(s);
$("#in").addEventListener("input", renderOut);
$("#e64").onclick = () => setInput(btoa(String.fromCharCode(...bytes($("#in").value))));
$("#eurl").onclick = () => setInput(encodeURIComponent($("#in").value));
$("#ehex").onclick = () => setInput([...bytes($("#in").value)].map((x) => x.toString(16).padStart(2, "0")).join(""));
$("#clr").onclick = () => setInput("");

loadPage();
