// Peek: watches main-page responses and third-party requests per tab.
// Nothing leaves the browser. State lives in memory and in storage.session.
const api = globalThis.browser ?? globalThis.chrome;
const mem = new Map();
const timers = {};
const key = (id) => "tab:" + id;

async function load(tabId) {
  if (mem.has(tabId)) return mem.get(tabId);
  try {
    const r = await api.storage.session.get(key(tabId));
    if (r && r[key(tabId)]) {
      mem.set(tabId, r[key(tabId)]);
      return r[key(tabId)];
    }
  } catch (e) { /* storage.session unavailable */ }
  return null;
}

function persist(tabId) {
  clearTimeout(timers[tabId]);
  timers[tabId] = setTimeout(() => {
    const rec = mem.get(tabId);
    if (rec) api.storage.session.set({ [key(tabId)]: rec }).catch(() => {});
  }, 400);
}

// registrable-domain guess (no public suffix list; good enough for a quick look)
const base = (h) => (/^[\d.]+$/.test(h) || h.includes(":")) ? h : h.split(".").slice(-2).join(".");

api.webRequest.onBeforeRequest.addListener(async (d) => {
  if (d.tabId < 0) return;
  let u;
  try { u = new URL(d.url); } catch (e) { return; }
  if (d.type === "main_frame") {
    mem.set(d.tabId, { url: d.url, host: u.hostname, scheme: u.protocol, headers: null, status: null, hosts: {}, insecure: 0 });
    persist(d.tabId);
    return;
  }
  const rec = mem.get(d.tabId) || await load(d.tabId);
  if (!rec) return;
  if (base(u.hostname) !== base(rec.host)) rec.hosts[u.hostname] = (rec.hosts[u.hostname] || 0) + 1;
  if (rec.scheme === "https:" && u.protocol === "http:") rec.insecure++;
  persist(d.tabId);
}, { urls: ["<all_urls>"] });

api.webRequest.onHeadersReceived.addListener(async (d) => {
  if (d.type !== "main_frame" || d.tabId < 0) return;
  const rec = mem.get(d.tabId) || await load(d.tabId);
  if (!rec) return;
  const h = {};
  for (const x of d.responseHeaders || []) h[x.name.toLowerCase()] = x.value ?? "";
  rec.headers = h;
  rec.status = d.statusCode;
  persist(d.tabId);
}, { urls: ["<all_urls>"] }, ["responseHeaders"]);

api.tabs.onRemoved.addListener((id) => {
  mem.delete(id);
  api.storage.session.remove(key(id)).catch(() => {});
});

api.runtime.onMessage.addListener((m, _sender, send) => {
  if (m && m.type === "get") {
    load(m.tabId).then((r) => send(r || null));
    return true;
  }
});
