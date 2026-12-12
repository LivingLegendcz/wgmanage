'use strict';
// wgmanage admin UI. No inline scripts, styles or event handler attributes:
// the CSP is script-src 'self' / style-src 'self', so every interaction goes
// through the delegated listeners at the bottom of this file (data-action).

const API = '/api/v1';
const REFRESH_MS = 15000;
const EXPIRING_DAYS = 7;
const DAY = 86400000;

const $ = id => document.getElementById(id);
const store = (() => { try { localStorage.setItem('_', '1'); localStorage.removeItem('_'); return localStorage; } catch (e) { return null; } })();
const pref = (k, d) => (store && store.getItem('wgm.' + k)) || d;
const setPref = (k, v) => { if (store) store.setItem('wgm.' + k, v); };

const S = {
  view: 'peers',
  ifaces: {},          // name → interface (from GET /interfaces)
  iface: '',
  peers: [],
  byId: new Map(),
  filter: 'all',
  search: '',
  sort: { key: pref('sort', 'name'), dir: pref('sortDir', 'asc') },
  page: 0,
  pageSize: +pref('pageSize', 50),
  selected: new Set(),
  drawerId: '',
  lastOk: 0,
  loadError: '',
  audit: { entries: [], verify: null, limit: 200, page: 0 },
  loading: false,
};

// ── Formatting ────────────────────────────────────────────────────────────

const nf1 = new Intl.NumberFormat('cs', { maximumFractionDigits: 1 });
const dtf = new Intl.DateTimeFormat('cs', { day: 'numeric', month: 'numeric', year: 'numeric', hour: '2-digit', minute: '2-digit' });
const df = new Intl.DateTimeFormat('cs', { day: 'numeric', month: 'numeric', year: 'numeric' });

function escHtml(s) {
  return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
function bytes(b) {
  b = +b || 0;
  if (b < 1024) return b + ' B';
  const u = ['KB', 'MB', 'GB', 'TB'];
  let i = -1;
  do { b /= 1024; i++; } while (b >= 1024 && i < u.length - 1);
  return nf1.format(b) + ' ' + u[i];
}
function ago(iso) {
  if (!iso) return '';
  const s = Math.max(0, Math.round((Date.now() - new Date(iso)) / 1000));
  if (s < 60) return `před ${s} s`;
  if (s < 3600) return `před ${Math.floor(s / 60)} min`;
  if (s < 86400) return `před ${Math.floor(s / 3600)} h`;
  const d = Math.floor(s / 86400);
  return d < 60 ? `před ${d} d` : df.format(new Date(iso));
}
const fmtDate = iso => iso ? dtf.format(new Date(iso)) : '';
function toLocalInput(d) {
  return new Date(d - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}
function plural(n, one, few, many) { return n === 1 ? one : (n >= 2 && n <= 4 ? few : many); }

// ── Peer state ────────────────────────────────────────────────────────────

const isExpired = p => !!p.expires_at && new Date(p.expires_at) <= Date.now();
const daysLeft = p => p.expires_at ? Math.ceil((new Date(p.expires_at) - Date.now()) / DAY) : Infinity;
function state(p) {
  if (!p.enabled) return 'disabled';
  if (isExpired(p)) return 'expired';
  return p.online ? 'online' : 'offline';
}
const STATE_LABEL = { online: 'online', offline: 'offline', disabled: 'vypnutý', expired: 'prošlý' };
const STATE_ORDER = { online: 0, offline: 1, expired: 2, disabled: 3 };
const active = p => p.enabled && !isExpired(p);
const noKey = p => !p.has_private_key && p.key_origin !== 'client';
// Idle = active but not connected for wireguard.idle_days (decided by the
// server, which remembers handshakes across restarts).
const inactive = p => !!p.idle;
const conflict = p => !!p.ip_conflict;
const expiring = p => active(p) && daysLeft(p) <= EXPIRING_DAYS;

const FILTERS = [
  ['all', 'Vše', () => true],
  ['online', 'Online', p => state(p) === 'online'],
  ['offline', 'Offline', p => state(p) === 'offline'],
  ['off', 'Vypnuté a prošlé', p => !active(p)],
  ['expiring', `Vyprší do ${EXPIRING_DAYS} dní`, expiring],
  ['inactive', 'Nečinné', inactive],
  ['conflict', 'Konflikt IP', conflict],
  ['nokey', 'Bez klíče', noKey],
];
const filterFn = k => (FILTERS.find(f => f[0] === k) || FILTERS[0])[2];

// ── API ───────────────────────────────────────────────────────────────────

const getKey = () => sessionStorage.getItem('apiKey') || '';

class AuthError extends Error {}
async function api(path, opts = {}) {
  if (!getKey()) { showLogin(); throw new AuthError('no key'); }
  const r = await fetch(API + path, {
    ...opts,
    headers: { 'Authorization': 'Bearer ' + getKey(), 'Content-Type': 'application/json' },
    cache: 'no-store',
  });
  if (r.status === 401) {
    sessionStorage.removeItem('apiKey');
    showLogin('Klíč už neplatí. Přihlas se znovu.');
    throw new AuthError('unauthorized');
  }
  return r;
}
async function apiJSON(path, opts) {
  const r = await api(path, opts);
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || `Chyba ${r.status}`);
  return data;
}
const errText = e => e instanceof AuthError ? '' : (e instanceof TypeError ? 'Server neodpovídá (síťová chyba).' : e.message);
const peerPath = (id, rest = '') => `/interfaces/${encodeURIComponent(S.iface)}/peers/${encodeURIComponent(id)}${rest}`;

// ── Toasts / dialogs ──────────────────────────────────────────────────────

function toast(msg, err = false) {
  const t = document.createElement('div');
  t.className = 'toast' + (err ? ' err' : '');
  t.textContent = msg;
  $('toasts').appendChild(t);
  setTimeout(() => t.remove(), err ? 7000 : 4000);
}
function openDialog(id) { const d = $(id); if (!d.open) d.showModal(); return d; }
function closeDialog(id) { const d = $(id); if (d.open) d.close(); }

let confirmResolve = null;
function confirmBox({ title, body, ok = 'Potvrdit', danger = false }) {
  $('confirm-title').textContent = title;
  const b = $('confirm-body');
  if (body instanceof Node) b.replaceChildren(body); else b.textContent = body || '';
  const okBtn = $('confirm-ok');
  okBtn.textContent = ok;
  okBtn.className = 'btn ' + (danger ? 'btn-danger' : 'btn-primary');
  const d = openDialog('confirm-modal');
  d.returnValue = 'cancel';
  $('confirm-cancel').focus();
  return new Promise(res => { confirmResolve = res; });
}

function busy(btn, label) {
  const old = btn.textContent;
  btn.disabled = true; btn.textContent = label;
  return () => { btn.disabled = false; btn.textContent = old; };
}

function download(name, blob) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = name;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 30000);
}
function fileNameFrom(r, fallback) {
  const m = /filename="([^"]+)"/.exec(r.headers.get('Content-Disposition') || '');
  return m ? m[1] : fallback;
}

// ── Login / shell ─────────────────────────────────────────────────────────

function showLogin(msg) {
  $('app').classList.add('hidden');
  $('login').classList.remove('hidden');
  document.querySelectorAll('dialog[open]').forEach(d => d.close());
  $('login-error').textContent = msg || '';
  setTimeout(() => $('login-key-input').focus(), 30);
}
function showApp() {
  $('login').classList.add('hidden');
  $('app').classList.remove('hidden');
}

async function doLogin(e) {
  e.preventDefault();
  const key = $('login-key-input').value.trim();
  if (!key) { $('login-error').textContent = 'Zadej API klíč.'; return; }
  const done = busy($('login-btn'), 'Ověřuji…');
  let r;
  try {
    r = await fetch(API + '/interfaces', { headers: { 'Authorization': 'Bearer ' + key }, cache: 'no-store' });
  } catch (err) { $('login-error').textContent = 'Server neodpovídá.'; done(); return; }
  done();
  if (r.status === 401) { $('login-error').textContent = 'Neplatný klíč.'; return; }
  if (r.status === 403) { $('login-error').textContent = 'Z této IP adresy není správa povolená (admin_cidrs).'; return; }
  if (r.status === 429) { $('login-error').textContent = 'Příliš mnoho pokusů, zkus to za chvíli.'; return; }
  if (!r.ok) { $('login-error').textContent = `Chyba serveru ${r.status}.`; return; }
  sessionStorage.setItem('apiKey', key);
  $('login-key-input').value = '';
  start();
}

function logout() {
  sessionStorage.removeItem('apiKey');
  S.selected.clear();
  showLogin('Odhlášeno.');
}

function start() {
  showApp();
  readHash();
  showView(S.view, true);
  loadRouteModes().then(() => { renderIfaceHead(); });
  loadInterfaces();
}

// ── Routing (#peers/wg0, #audit) ──────────────────────────────────────────

function readHash() {
  const [v, i] = location.hash.slice(1).split('/');
  if (v === 'audit' || v === 'peers') S.view = v;
  if (i) S.iface = decodeURIComponent(i);
}
function writeHash() {
  const h = '#' + (S.view === 'audit' ? 'audit' : 'peers' + (S.iface ? '/' + encodeURIComponent(S.iface) : ''));
  if (location.hash !== h) history.replaceState(null, '', h);
}

function showView(view, quiet) {
  S.view = view;
  $('view-peers').classList.toggle('hidden', view !== 'peers');
  $('view-audit').classList.toggle('hidden', view !== 'audit');
  document.querySelectorAll('.navlink').forEach(b => {
    if (b.dataset.view === view) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current');
  });
  writeHash();
  if (quiet) return;
  refresh();
}

// ── Theme ─────────────────────────────────────────────────────────────────

function applyTheme() {
  const t = pref('theme', '');
  if (t) document.documentElement.dataset.theme = t; else delete document.documentElement.dataset.theme;
}
function toggleTheme() {
  const dark = document.documentElement.dataset.theme
    ? document.documentElement.dataset.theme === 'dark'
    : matchMedia('(prefers-color-scheme: dark)').matches;
  setPref('theme', dark ? 'light' : 'dark');
  applyTheme();
}

// ── Loading ───────────────────────────────────────────────────────────────

async function loadInterfaces() {
  try {
    S.ifaces = await apiJSON('/interfaces');
    setConnError('');
  } catch (e) { setConnError(errText(e)); return; }
  const names = Object.keys(S.ifaces).sort();
  if (!names.includes(S.iface)) S.iface = names.includes(pref('iface', '')) ? pref('iface', '') : (names[0] || '');
  setPref('iface', S.iface);
  renderIfaceTabs();
  writeHash();
  if (S.view === 'peers') loadPeers();
  else loadAudit();
}

async function loadPeers() {
  if (!S.iface) { renderPeers(); return; }
  const iface = S.iface;
  S.loading = true;
  try {
    const peers = await apiJSON(`/interfaces/${encodeURIComponent(iface)}/peers`);
    if (iface !== S.iface) return; // switched meanwhile
    S.peers = peers;
    S.byId = new Map(peers.map(p => [p.id, p]));
    for (const id of S.selected) if (!S.byId.has(id)) S.selected.delete(id);
    S.lastOk = Date.now();
    setConnError('');
  } catch (e) {
    if (e instanceof AuthError) return;
    setConnError(errText(e));
  } finally { S.loading = false; }
  renderIfaceHead();
  renderPeers();
  updateDrawerLive();
  renderRefreshState();
}

function refresh() {
  if (!getKey()) return;
  if (S.view === 'audit') loadAudit();
  else loadInterfaces();
}

function setConnError(msg) {
  S.loadError = msg;
  const b = $('conn-banner');
  b.classList.toggle('hidden', !msg);
  if (msg) {
    $('conn-banner-text').textContent = msg + (S.lastOk ? ` Zobrazená data jsou z ${new Date(S.lastOk).toLocaleTimeString('cs')}.` : '');
  }
  renderRefreshState();
}
function renderRefreshState() {
  const el = $('refresh-state');
  if (!S.lastOk) { el.textContent = ''; return; }
  const s = Math.round((Date.now() - S.lastOk) / 1000);
  el.textContent = s < 5 ? 'aktuální' : `aktualizováno před ${s < 60 ? s + ' s' : Math.floor(s / 60) + ' min'}`;
  el.classList.toggle('stale', !!S.loadError);
}

// ── Interfaces ────────────────────────────────────────────────────────────

function renderIfaceTabs() {
  const tabs = $('iface-tabs');
  const names = Object.keys(S.ifaces).sort();
  tabs.innerHTML = names.map(n => {
    const i = S.ifaces[n];
    return `<button class="iface-tab" role="tab" data-action="pick-iface" data-iface="${escHtml(n)}" aria-selected="${n === S.iface}">
      <b>${escHtml(n)}</b><span>${escHtml(i.subnet)} · ${(i.peers || []).length} ${plural((i.peers || []).length, 'peer', 'peery', 'peerů')}</span></button>`;
  }).join('') || '<span class="muted t-small">Žádný interface. Vytvoř první, nebo importuj běžící přes <code>wgmanage import</code>.</span>';
  renderIfaceHead();
}

function subnetCapacity(subnet) {
  const m = /^(\d+\.\d+\.\d+\.\d+)\/(\d+)$/.exec(subnet || '');
  if (!m) return 0;
  const bits = 32 - +m[2];
  return bits < 2 ? 0 : 2 ** bits - 3; // network, broadcast, server
}

function renderIfaceHead() {
  const i = S.ifaces[S.iface];
  $('iface-title').textContent = i ? i.name : '—';
  if (!i) { $('iface-meta').innerHTML = ''; $('stats').innerHTML = ''; return; }
  const meta = [
    ['Endpoint', escHtml(i.endpoint)],
    ['Port', escHtml(i.listen_port)],
    ['Podsíť', escHtml(i.subnet)],
    ['Adresa serveru', escHtml(i.address || '')],
    ['DNS', escHtml(i.dns || '')],
    ['Směrování', escHtml(routeLabel(i.route_mode)) + (i.routes ? ` <span class="t-mono t-small">+ ${escHtml(i.routes)}</span>` : '')],
    ['Klíč serveru', i.server_public_key
      ? `<button class="copyable" data-action="copy-text" data-text="${escHtml(i.server_public_key)}" title="Kopírovat celý klíč">${escHtml(i.server_public_key.slice(0, 10))}…</button>` : ''],
  ].filter(m => m[1] !== '');
  $('iface-meta').innerHTML = meta.map(([k, v]) => `<div><dt>${k}</dt><dd>${v}</dd></div>`).join('');
  renderStats();
}

function renderStats() {
  const i = S.ifaces[S.iface];
  const ps = S.peers;
  const online = ps.filter(p => state(p) === 'online').length;
  const exp = ps.filter(expiring).length;
  const inact = ps.filter(inactive).length;
  const rx = ps.reduce((a, p) => a + (+p.rx_bytes || 0), 0);
  const tx = ps.reduce((a, p) => a + (+p.tx_bytes || 0), 0);
  const cap = subnetCapacity(i && i.subnet);
  const stat = (filter, label, value, cls = '', extra = '') => {
    const inner = `<span class="k">${label}</span><span class="v">${value}</span>${extra}`;
    return `<div class="stat ${cls}">${filter
      ? `<button data-action="set-filter" data-filter="${filter}" title="Zobrazit v seznamu">${inner}</button>` : inner}</div>`;
  };
  $('stats').innerHTML =
    stat('all', 'Peerů', ps.length) +
    stat('online', 'Online teď', `${online}<small>/ ${ps.filter(active).length} aktivních</small>`, online ? 'is-ok' : '') +
    stat('expiring', `Vyprší do ${EXPIRING_DAYS} dní`, exp, exp ? 'is-warn' : '') +
    stat('inactive', 'Nečinné', inact, inact ? 'is-warn' : '') +
    stat('', 'Přenos celkem ↓ / ↑', `${bytes(rx)}<small>/ ${bytes(tx)}</small>`) +
    stat('', 'Obsazené adresy', cap ? `${ps.length}<small>/ ${cap}</small>` : ps.length,
      cap && ps.length / cap > .9 ? 'is-bad' : '',
      cap ? `<progress max="${cap}" value="${ps.length}" aria-label="Obsazenost podsítě"></progress>` : '');
}

// ── Peers table ───────────────────────────────────────────────────────────

function ipNum(p) {
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)/.exec(p.allowed_ips || '');
  return m ? ((+m[1] * 256 + +m[2]) * 256 + +m[3]) * 256 + +m[4] : Infinity;
}
const SORTS = {
  name: (a, b) => a.name.localeCompare(b.name, 'cs', { numeric: true }),
  ip: (a, b) => ipNum(a) - ipNum(b),
  status: (a, b) => STATE_ORDER[state(a)] - STATE_ORDER[state(b)],
  handshake: (a, b) => (b.last_handshake ? +new Date(b.last_handshake) : 0) - (a.last_handshake ? +new Date(a.last_handshake) : 0),
  traffic: (a, b) => ((+b.rx_bytes || 0) + (+b.tx_bytes || 0)) - ((+a.rx_bytes || 0) + (+a.tx_bytes || 0)),
  expires: (a, b) => (a.expires_at ? +new Date(a.expires_at) : Infinity) - (b.expires_at ? +new Date(b.expires_at) : Infinity),
};

function visiblePeers() {
  const q = S.search.trim().toLowerCase();
  const f = filterFn(S.filter);
  const list = S.peers.filter(p => f(p) && (!q ||
    [p.name, p.allowed_ips, p.notes, p.public_key, p.remote_endpoint].some(v => v && String(v).toLowerCase().includes(q))));
  const cmp = SORTS[S.sort.key] || SORTS.name;
  list.sort((a, b) => (S.sort.dir === 'desc' ? -1 : 1) * (cmp(a, b) || SORTS.name(a, b)));
  return list;
}

function keyTag(p) {
  if (p.has_private_key) return '<span class="tag tag-server" title="Privátní klíč je uložený (šifrovaně) na serveru. Konfiguraci lze poslat e-mailem nebo přes Threema.">na serveru</span>';
  if (p.key_origin === 'client') return '<span class="tag tag-client" title="Klíče si vygeneroval uživatel. Server jeho privátní klíč nezná.">u klienta</span>';
  return '<span class="tag tag-none" title="Privátní klíč není k dispozici (importovaný peer). Pošli odkaz, uživatel si vytvoří nové klíče.">chybí</span>';
}
function expiryHtml(p) {
  if (!p.expires_at) return '<span class="exp-none">bez omezení</span>';
  const d = daysLeft(p), date = escHtml(df.format(new Date(p.expires_at)));
  if (d <= 0) return `<span class="exp-expired" title="${escHtml(fmtDate(p.expires_at))}">prošlo ${date}</span>`;
  if (d <= EXPIRING_DAYS) return `<span class="exp-soon" title="${escHtml(fmtDate(p.expires_at))}">za ${d} ${plural(d, 'den', 'dny', 'dní')}</span>`;
  return `<span class="t-mono" title="${escHtml(fmtDate(p.expires_at))}">${date}</span>`;
}
const stHtml = p => `<span class="st st-${state(p)}">${STATE_LABEL[state(p)]}</span>`
  + (p.ip_conflict ? ` <span class="tag tag-bad" title="${escHtml(p.ip_conflict)}. Peer není ve WireGuardu nastavený, dokud se rozsah neopraví.">konflikt IP</span>` : '')
  + (p.idle ? ' <span class="tag tag-none" title="Dlouho se nepřipojil (wireguard.idle_days)">nečinný</span>' : '');
// lastSeen is the live handshake, or the last one the server remembers.
const lastSeen = p => p.last_handshake || p.last_seen;

function renderFilters() {
  $('filters').innerHTML = FILTERS.map(([k, label, fn]) => {
    const n = S.peers.filter(fn).length;
    if (n === 0 && k !== 'all' && k !== S.filter && ['expiring', 'inactive', 'conflict', 'nokey'].includes(k)) return '';
    return `<button class="filter" data-action="set-filter" data-filter="${k}" aria-pressed="${S.filter === k}">${label}<span class="n">${n}</span></button>`;
  }).join('');
}

function renderPeers() {
  renderFilters();
  document.querySelectorAll('#peers-grid th[data-sort]').forEach(th =>
    th.setAttribute('aria-sort', th.dataset.sort === S.sort.key ? (S.sort.dir === 'asc' ? 'ascending' : 'descending') : 'none'));

  const body = $('peers-body');
  if (S.loadError && !S.lastOk) {
    body.innerHTML = `<tr><td colspan="9" class="state-cell err"><strong>Seznam peerů se nepodařilo načíst</strong>${escHtml(S.loadError)}<br><button class="btn btn-ghost btn-sm" data-action="refresh">Zkusit znovu</button></td></tr>`;
    $('pager').innerHTML = ''; updateBulkbar([]); return;
  }
  if (!S.iface) {
    body.innerHTML = `<tr><td colspan="9" class="state-cell"><strong>Zatím žádný interface</strong>Vytvoř nový, nebo převezmi běžící WireGuard příkazem <code>wgmanage import</code>.<br><button class="btn btn-primary btn-sm" data-action="open-iface-add">Nový interface</button></td></tr>`;
    $('pager').innerHTML = ''; updateBulkbar([]); return;
  }
  const list = visiblePeers();
  const pages = Math.max(1, Math.ceil(list.length / S.pageSize));
  if (S.page >= pages) S.page = pages - 1;
  const from = S.page * S.pageSize;
  const pageList = list.slice(from, from + S.pageSize);

  if (!S.peers.length) {
    body.innerHTML = `<tr><td colspan="9" class="state-cell"><strong>Na ${escHtml(S.iface)} zatím nikdo není</strong>Přidej prvního peera a pošli mu odkaz. Klíče si vytvoří sám ve svém prohlížeči.<br><button class="btn btn-primary btn-sm" data-action="open-add">Přidat peera</button></td></tr>`;
  } else if (!list.length) {
    body.innerHTML = `<tr><td colspan="9" class="state-cell"><strong>Nic neodpovídá</strong>Žádný peer neodpovídá hledání nebo filtru.<br><button class="btn btn-ghost btn-sm" data-action="clear-filters">Zrušit filtr</button></td></tr>`;
  } else {
    body.innerHTML = pageList.map(p => {
      const sel = S.selected.has(p.id);
      const hs = lastSeen(p)
        ? `<span title="${escHtml(fmtDate(lastSeen(p)))}">${escHtml(ago(lastSeen(p)))}</span>`
        : '<span class="t-dim">nikdy</span>';
      const traffic = (p.rx_bytes || p.tx_bytes) ? `${bytes(p.rx_bytes)} <span class="t-dim">/</span> ${bytes(p.tx_bytes)}` : '<span class="t-dim">—</span>';
      return `<tr class="peer-row${sel ? ' is-selected' : ''}${active(p) ? '' : ' is-disabled'}" data-id="${escHtml(p.id)}">
        <td class="col-check"><input type="checkbox" data-select="${escHtml(p.id)}" aria-label="Vybrat ${escHtml(p.name)}"${sel ? ' checked' : ''}></td>
        <td class="c-name"><button class="peer-name-btn" data-action="open-detail" data-id="${escHtml(p.id)}">${escHtml(p.name)}</button>
          ${p.notes ? `<div class="peer-notes" title="${escHtml(p.notes)}">${escHtml(p.notes)}</div>` : ''}</td>
        <td class="c-ip ip" data-label="Adresa">${escHtml(p.allowed_ips)}</td>
        <td class="c-status">${stHtml(p)}</td>
        <td class="c-hs t-small" data-label="Handshake">${hs}</td>
        <td class="c-traffic num t-mono" data-label="Přenos ↓/↑">${traffic}</td>
        <td class="c-exp t-small" data-label="Platnost">${expiryHtml(p)}</td>
        <td class="c-key" data-label="Klíč">${keyTag(p)}</td>
        <td class="col-actions"><div class="row-actions">
          <button class="btn btn-ghost btn-sm" data-action="gen-token" data-id="${escHtml(p.id)}"${active(p) ? '' : ' disabled title="Peer je vypnutý nebo prošlý"'}>Odkaz</button>
          <button class="btn btn-ghost btn-sm" data-action="open-detail" data-id="${escHtml(p.id)}">Detail</button>
        </div></td>
      </tr>`;
    }).join('');
  }

  const sizes = [25, 50, 100, 250];
  $('pager').innerHTML = list.length <= sizes[0] ? '' : `
    <span class="range">${from + 1}–${Math.min(from + S.pageSize, list.length)} z ${list.length}</span>
    <button class="icon-btn" data-action="page" data-delta="-1" aria-label="Předchozí stránka"${S.page === 0 ? ' disabled' : ''}><svg><use href="#i-left"/></svg></button>
    <button class="icon-btn" data-action="page" data-delta="1" aria-label="Další stránka"${S.page >= pages - 1 ? ' disabled' : ''}><svg><use href="#i-right"/></svg></button>
    <label>Na stránku <select id="page-size">${sizes.map(n => `<option${n === S.pageSize ? ' selected' : ''}>${n}</option>`).join('')}</select></label>`;
  updateBulkbar(pageList);
}

function updateBulkbar(pageList) {
  const n = S.selected.size;
  $('bulkbar').classList.toggle('hidden', n === 0);
  $('bulk-count').textContent = `Vybráno ${n}`;
  const all = $('select-all');
  const onPage = pageList.filter(p => S.selected.has(p.id)).length;
  all.checked = pageList.length > 0 && onPage === pageList.length;
  all.indeterminate = onPage > 0 && onPage < pageList.length;
}

function setSort(key) {
  if (S.sort.key === key) S.sort.dir = S.sort.dir === 'asc' ? 'desc' : 'asc';
  else S.sort = { key, dir: 'asc' };
  setPref('sort', S.sort.key); setPref('sortDir', S.sort.dir);
  renderPeers();
}

// ── Peer detail sheet ─────────────────────────────────────────────────────

function openDetail(id) {
  const p = S.byId.get(id);
  if (!p) return;
  S.drawerId = id;
  openDialog('peer-drawer');
  renderDrawer();
  $('peer-drawer').querySelector('.sheet-head .icon-btn').focus();
  loadTokens(id);
}

function renderDrawer() {
  const p = S.byId.get(S.drawerId);
  if (!p) { closeDialog('peer-drawer'); return; }
  $('drawer-title').textContent = p.name;
  $('drawer-sub').innerHTML = `<span data-live="state">${stHtml(p)}</span><span class="ip">${escHtml(p.allowed_ips)}</span>`;
  const id = escHtml(p.id);
  const canSend = p.has_private_key && active(p);
  const sendTitle = !active(p) ? 'Peer je vypnutý nebo prošlý' : 'Server nezná privátní klíč. Pošli odkaz.';
  $('drawer-body').innerHTML = `
    ${p.ip_conflict ? `<p class="field-error" role="alert">${escHtml(p.ip_conflict)}. Peer není ve WireGuardu nastavený, dokud rozsah v peers.yaml neopravíš.</p>` : ''}
    <section class="sec">
      <h3>Spojení</h3>
      <dl class="kv">
        <dt>Poslední handshake</dt><dd data-live="hs"></dd>
        <dt>Odkud</dt><dd class="t-mono" data-live="ep"></dd>
      </dl>
      <dl class="traffic">
        <div><dt>Přijato od klienta</dt><dd data-live="rx"></dd></div>
        <div><dt>Odesláno klientovi</dt><dd data-live="tx"></dd></div>
      </dl>
    </section>
    <section class="sec">
      <h3>Předání konfigurace</h3>
      <p class="hint">Doporučený způsob je jednorázový odkaz: klíče vzniknou v prohlížeči uživatele.</p>
      <div class="btn-row">
        <button class="btn btn-primary btn-sm" data-action="gen-token" data-id="${id}"${active(p) ? '' : ` disabled title="${sendTitle}"`}>Vytvořit odkaz</button>
        <button class="btn btn-ghost btn-sm" data-action="open-email" data-id="${id}"${canSend ? '' : ` disabled title="${sendTitle}"`}>E-mail</button>
        <button class="btn btn-ghost btn-sm" data-action="open-threema" data-id="${id}"${canSend ? '' : ` disabled title="${sendTitle}"`}>Threema</button>
        <button class="btn btn-ghost btn-sm" data-action="download-config" data-id="${id}"${p.has_private_key ? '' : p.key_origin === 'client' ? ' title="Šablona bez privátního klíče: uživatel do ní doplní svůj vlastní"' : ' disabled title="Server nezná privátní klíč"'}><svg aria-hidden="true"><use href="#i-down"/></svg>${p.has_private_key ? '.conf' : p.key_origin === 'client' ? 'Šablona .conf' : '.conf'}</button>
      </div>
      <h3 class="tok-h">Vydané odkazy</h3>
      <ul class="tok-list" id="tok-list"><li class="muted">Načítám…</li></ul>
    </section>
    <section class="sec">
      <h3>Údaje</h3>
      <dl class="kv">
        <dt>Adresa v tunelu</dt><dd class="t-mono">${escHtml(p.allowed_ips)}</dd>
        <dt>Směrování</dt><dd>${escHtml(routeLabel(p.route_mode || S.ifaces[S.iface]?.route_mode))}${p.route_mode ? '' : ' <span class="muted">(podle interface)</span>'}${p.routes ? `<br><span class="t-mono t-small">${escHtml(p.routes)}</span>` : ''}</dd>
        <dt>Platnost</dt><dd>${p.expires_at ? escHtml(fmtDate(p.expires_at)) + ' · ' + expiryHtml(p) : '<span class="exp-none">bez omezení</span>'}</dd>
        <dt>Klíč</dt><dd>${keyTag(p)}</dd>
        <dt>Veřejný klíč</dt><dd class="key"><code>${escHtml(p.public_key)}</code><button class="icon-btn" data-action="copy-text" data-text="${escHtml(p.public_key)}" aria-label="Kopírovat veřejný klíč"><svg><use href="#i-copy"/></svg></button></dd>
        <dt>Vytvořen</dt><dd>${escHtml(fmtDate(p.created_at))}</dd>
        ${p.endpoint ? `<dt>Endpoint (site-to-site)</dt><dd class="t-mono">${escHtml(p.endpoint)}</dd>` : ''}
        ${p.persistent_keepalive ? `<dt>Keepalive</dt><dd class="t-mono">${escHtml(p.persistent_keepalive)} s</dd>` : ''}
        <dt>Poznámka</dt><dd class="notes-text">${p.notes ? escHtml(p.notes) : '<span class="muted">—</span>'}</dd>
        <dt>ID</dt><dd class="t-mono t-dim t-small">${id}</dd>
      </dl>
    </section>
    <section class="sec">
      <h3>Správa</h3>
      <div class="btn-row">
        <button class="btn btn-ghost btn-sm" data-action="open-edit" data-id="${id}">Upravit</button>
        <button class="btn btn-ghost btn-sm" data-action="toggle-peer" data-id="${id}">${p.enabled ? 'Vypnout' : 'Zapnout'}</button>
        <button class="btn btn-ghost btn-sm" data-action="rotate-keys" data-id="${id}">Nové klíče na serveru</button>
        <button class="btn btn-danger-ghost btn-sm" data-action="delete-peer" data-id="${id}">Smazat</button>
      </div>
    </section>`;
  updateDrawerLive();
}

function updateDrawerLive() {
  const d = $('peer-drawer');
  if (!d.open) return;
  const p = S.byId.get(S.drawerId);
  if (!p) { d.close(); toast('Peer byl mezitím smazán.'); return; }
  const set = (k, html) => { const el = d.querySelector(`[data-live="${k}"]`); if (el) el.innerHTML = html; };
  set('state', stHtml(p));
  set('hs', lastSeen(p) ? `${escHtml(ago(lastSeen(p)))} <span class="t-dim t-small">${escHtml(fmtDate(lastSeen(p)))}</span>` : '<span class="muted">zatím nikdy</span>');
  set('ep', p.remote_endpoint ? escHtml(p.remote_endpoint) : '<span class="muted">—</span>');
  set('rx', bytes(p.rx_bytes));
  set('tx', bytes(p.tx_bytes));
}

async function loadTokens(id) {
  let toks;
  try { toks = await apiJSON(peerPath(id, '/tokens')); } catch (e) {
    const l = $('tok-list'); if (l) l.innerHTML = `<li class="muted">${escHtml(errText(e) || 'Nepodařilo se načíst')}</li>`;
    return;
  }
  if (S.drawerId !== id) return;
  const l = $('tok-list');
  if (!l) return;
  const now = Date.now();
  const open = (toks || []).filter(t => !t.used && new Date(t.expires_at) > now);
  const used = (toks || []).filter(t => t.used).length;
  l.innerHTML = open.map(t => `<li><span class="tag tag-ok">platný</span><span class="grow">do ${escHtml(fmtDate(t.expires_at))}</span>
      <button class="btn btn-danger-ghost btn-sm" data-action="revoke-token" data-token="${escHtml(t.id)}">Zneplatnit</button></li>`).join('') +
    `<li class="muted">${open.length ? '' : 'Žádný platný odkaz. '}${used ? `Použité: ${used}.` : ''}</li>`;
}

async function revokeToken(tid) {
  if (!await confirmBox({ title: 'Zneplatnit odkaz?', body: 'Kdo odkaz dostal, už si s ním konfiguraci nevyzvedne.', ok: 'Zneplatnit', danger: true })) return;
  try {
    const r = await api(`/tokens/${encodeURIComponent(tid)}`, { method: 'DELETE' });
    if (!r.ok && r.status !== 204) throw new Error(`Chyba ${r.status}`);
    toast('Odkaz zneplatněn.');
  } catch (e) { if (errText(e)) toast(errText(e), true); }
  loadTokens(S.drawerId);
}

async function downloadConfig(id) {
  const p = S.byId.get(id);
  try {
    const r = await api(peerPath(id, '/config'));
    if (!r.ok) { const d = await r.json().catch(() => ({})); throw new Error(d.error || `Chyba ${r.status}`); }
    download(fileNameFrom(r, `${S.iface}-${p ? p.name : id}.conf`), await r.blob());
    toast(p && !p.has_private_key && p.key_origin === 'client'
      ? 'Šablona stažena. Uživatel do ní doplní svůj privátní klíč (řádek PrivateKey).'
      : 'Konfigurace stažena. Obsahuje privátní klíč, zacházej s ní opatrně.');
  } catch (e) { if (errText(e)) toast(errText(e), true); }
}

// ── Add / edit ────────────────────────────────────────────────────────────

function openAdd() {
  if (!S.iface) { toast('Nejdřív vytvoř interface.', true); return; }
  ['new-peer-name', 'new-peer-notes', 'new-peer-expires', 'new-peer-pubkey'].forEach(i => $(i).value = '');
  $('add-iface').textContent = 'na ' + S.iface;
  $('add-peer-error').textContent = '';
  renderRoutePicker('new-peer-route', { inherit: S.ifaces[S.iface]?.route_mode || S.routeModes?.default || 'full' });
  openDialog('add-peer-modal');
  $('new-peer-name').focus();
}

async function addPeer(e) {
  e.preventDefault();
  const name = $('new-peer-name').value.trim();
  if (!name) { $('add-peer-error').textContent = 'Jméno je povinné.'; $('new-peer-name').focus(); return; }
  const body = { name, notes: $('new-peer-notes').value.trim() };
  const exp = $('new-peer-expires').value;
  if (exp) body.expires_at = new Date(exp).toISOString();
  const pub = $('new-peer-pubkey').value.trim();
  if (pub) body.public_key = pub;
  Object.assign(body, readRoutePicker('new-peer-route'));
  const done = busy($('add-peer-btn'), 'Přidávám…');
  try {
    const p = await apiJSON(`/interfaces/${encodeURIComponent(S.iface)}/peers`, { method: 'POST', body: JSON.stringify(body) });
    closeDialog('add-peer-modal');
    toast(`Peer ${name} přidán (${p.allowed_ips || ''}).`);
    await loadPeers();
    if ($('new-peer-link').checked && p.id) genToken(p.id);
  } catch (err) {
    $('add-peer-error').textContent = errText(err);
  } finally { done(); }
}

function openEdit(id) {
  const p = S.byId.get(id);
  if (!p) return;
  $('edit-peer-id').value = id;
  $('edit-peer-name').value = p.name;
  $('edit-peer-notes').value = p.notes || '';
  $('edit-peer-expires').value = p.expires_at ? toLocalInput(new Date(p.expires_at)) : '';
  $('edit-peer-error').textContent = '';
  renderRoutePicker('edit-peer-route', { value: p.route_mode || '', routes: p.routes || '',
    inherit: S.ifaces[S.iface]?.route_mode || S.routeModes?.default || 'full' });
  openDialog('edit-peer-modal');
  $('edit-peer-name').focus();
}

async function savePeer(e) {
  e.preventDefault();
  const id = $('edit-peer-id').value;
  const name = $('edit-peer-name').value.trim();
  if (!name) { $('edit-peer-error').textContent = 'Jméno je povinné.'; return; }
  const exp = $('edit-peer-expires').value;
  const body = { name, notes: $('edit-peer-notes').value, expires_at: exp ? new Date(exp).toISOString() : null, ...readRoutePicker('edit-peer-route') };
  const done = busy($('edit-peer-btn'), 'Ukládám…');
  try {
    await apiJSON(peerPath(id), { method: 'PATCH', body: JSON.stringify(body) });
    closeDialog('edit-peer-modal');
    toast('Uloženo.');
    await loadPeers();
    if (S.drawerId === id && $('peer-drawer').open) renderDrawer();
  } catch (err) { $('edit-peer-error').textContent = errText(err); }
  finally { done(); }
}

function applyPreset(chip) {
  const target = $(chip.closest('[data-presets]').dataset.presets);
  const days = +chip.dataset.days;
  target.value = days ? toLocalInput(new Date(Date.now() + days * DAY)) : '';
}

// ── Enable / disable / delete / rotate ────────────────────────────────────

async function togglePeer(id) {
  const p = S.byId.get(id);
  if (!p) return;
  if (p.enabled && !await confirmBox({ title: `Vypnout ${p.name}?`, body: 'Peer se okamžitě odpojí. Klíče i nastavení zůstanou, můžeš ho později zase zapnout.', ok: 'Vypnout' })) return;
  try {
    await apiJSON(peerPath(id, p.enabled ? '/disable' : '/enable'), { method: 'POST' });
    toast(p.enabled ? `${p.name} vypnut.` : `${p.name} zapnut.`);
  } catch (e) { if (errText(e)) toast(errText(e), true); }
  await loadPeers();
  if (S.drawerId === id && $('peer-drawer').open) renderDrawer();
}

async function deletePeer(id) {
  const p = S.byId.get(id);
  if (!p) return;
  if (!await confirmBox({ title: `Smazat ${p.name}?`, body: 'Peer se odpojí a jeho klíče i vydané odkazy se zruší. Tuto operaci nelze vrátit.', ok: 'Smazat', danger: true })) return;
  try {
    const r = await api(peerPath(id), { method: 'DELETE' });
    if (!r.ok) { const d = await r.json().catch(() => ({})); throw new Error(d.error || `Chyba ${r.status}`); }
    toast(`${p.name} smazán.`);
    closeDialog('peer-drawer');
    S.selected.delete(id);
  } catch (e) { if (errText(e)) toast(errText(e), true); }
  loadPeers();
}

async function rotateKeys(id) {
  const p = S.byId.get(id);
  if (!p) return;
  const body = document.createElement('div');
  body.innerHTML = `<p>Server vygeneruje pro <b>${escHtml(p.name)}</b> nový klíčový pár. Stávající konfigurace uživatele <b>okamžitě přestane fungovat</b>.</p>
    <p class="hint">Bezpečnější varianta je poslat uživateli nový odkaz: klíče si vytvoří sám a server je nezná.</p>`;
  if (!await confirmBox({ title: 'Vygenerovat nové klíče?', body, ok: 'Vygenerovat', danger: true })) return;
  try {
    await apiJSON(peerPath(id, '/rotate-keys'), { method: 'POST' });
    toast('Klíče obnoveny. Pošli uživateli novou konfiguraci.');
  } catch (e) { if (errText(e)) toast(errText(e), true); }
  await loadPeers();
  if (S.drawerId === id && $('peer-drawer').open) renderDrawer();
}

// ── Claim links ───────────────────────────────────────────────────────────

let tokenPeer = '';
async function genToken(id, ttl) {
  const p = S.byId.get(id);
  tokenPeer = id;
  ttl = ttl || +$('token-ttl').value || 24;
  try {
    const data = await apiJSON(peerPath(id, '/tokens'), { method: 'POST', body: JSON.stringify({ ttl_hours: ttl }) });
    $('token-peer').textContent = p ? p.name : '';
    $('token-url').textContent = data.claim_url;
    $('token-expiry').textContent = `Platí do ${fmtDate(data.expires_at)}, lze použít jen jednou.`;
    $('copy-token-btn').textContent = 'Kopírovat';
    const img = $('token-qr');
    if (typeof qrcode === 'function') {
      const qr = qrcode(0, 'M'); qr.addData(data.claim_url); qr.make();
      img.src = qr.createDataURL(4, 2);
      img.closest('figure').classList.remove('hidden');
    } else img.closest('figure').classList.add('hidden');
    openDialog('token-modal');
    if (S.drawerId === id) loadTokens(id);
  } catch (e) { if (errText(e)) toast(errText(e), true); }
}

async function copyFrom(btn) {
  const src = $(btn.dataset.copyFrom);
  const text = src.value !== undefined && src.tagName === 'TEXTAREA' ? src.value : src.textContent;
  await copyText(text, btn);
}
async function copyText(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
    if (btn && btn.classList.contains('btn')) {
      const old = btn.textContent; btn.textContent = 'Zkopírováno';
      setTimeout(() => { btn.textContent = old; }, 1600);
    } else toast('Zkopírováno do schránky.');
  } catch (e) { toast('Schránka není dostupná, označ text a zkopíruj ručně.', true); }
}

// ── E-mail / Threema ──────────────────────────────────────────────────────

function openSend(kind, id) {
  const p = S.byId.get(id);
  const pre = kind === 'email' ? 'email' : 'threema';
  $(pre + '-peer-id').value = id;
  const input = kind === 'email' ? $('email-to') : $('threema-id-input');
  input.value = '';
  $(pre + '-error').textContent = '';
  $(pre + '-title').textContent = (kind === 'email' ? 'Poslat e-mailem: ' : 'Poslat přes Threema: ') + (p ? p.name : '');
  openDialog(pre + '-modal');
  input.focus();
}

async function send(kind, e) {
  e.preventDefault();
  const pre = kind === 'email' ? 'email' : 'threema';
  const id = $(pre + '-peer-id').value;
  let body;
  if (kind === 'email') {
    const to = $('email-to').value.trim();
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(to)) { $('email-error').textContent = 'Zadej platnou e-mailovou adresu.'; return; }
    body = { to };
  } else {
    const tid = $('threema-id-input').value.trim().toUpperCase();
    if (!/^[A-Z0-9*][A-Z0-9]{7}$/.test(tid)) { $('threema-error').textContent = 'Threema ID má přesně 8 znaků (písmena a číslice).'; return; }
    body = { threema_id: tid };
  }
  const btn = $(kind === 'email' ? 'email-send-btn' : 'threema-send-btn');
  const done = busy(btn, 'Odesílám…');
  try {
    await apiJSON(peerPath(id, '/send/' + kind), { method: 'POST', body: JSON.stringify(body) });
    closeDialog(pre + '-modal');
    toast(kind === 'email' ? `Odesláno na ${body.to}.` : `Odesláno na Threema ${body.threema_id}.`);
  } catch (err) { $(pre + '-error').textContent = errText(err); }
  finally { done(); }
}

// ── Bulk actions ──────────────────────────────────────────────────────────

async function runBulk(ids, label, fn) {
  let ok = 0; const fails = [];
  for (const id of ids) {
    const p = S.byId.get(id);
    try { await fn(id, p); ok++; } catch (e) {
      if (e instanceof AuthError) return { ok, fails };
      fails.push(`${p ? p.name : id}: ${errText(e)}`);
    }
  }
  if (fails.length) toast(`${label}: ${ok} v pořádku, ${fails.length} selhalo. ${fails.slice(0, 3).join('; ')}`, true);
  else toast(`${label}: hotovo (${ok}).`);
  return { ok, fails };
}

async function bulk(op) {
  const ids = [...S.selected].filter(id => S.byId.has(id));
  if (!ids.length) return;
  const names = ids.map(id => S.byId.get(id).name);
  const list = () => {
    const d = document.createElement('div');
    d.innerHTML = `<ul>${names.slice(0, 12).map(n => `<li>${escHtml(n)}</li>`).join('')}${names.length > 12 ? `<li>a dalších ${names.length - 12}</li>` : ''}</ul>`;
    return d;
  };
  if (op === 'enable' || op === 'disable') {
    const targets = ids.filter(id => S.byId.get(id).enabled !== (op === 'enable'));
    if (!targets.length) { toast(op === 'enable' ? 'Všichni vybraní už jsou zapnutí.' : 'Všichni vybraní už jsou vypnutí.'); return; }
    if (op === 'disable' && !await confirmBox({ title: `Vypnout ${targets.length} ${plural(targets.length, 'peera', 'peery', 'peerů')}?`, body: list(), ok: 'Vypnout' })) return;
    await runBulk(targets, op === 'enable' ? 'Zapnutí' : 'Vypnutí', id => apiJSON(peerPath(id, '/' + op), { method: 'POST' }));
  } else if (op === 'delete') {
    const b = list();
    b.insertAdjacentHTML('afterbegin', '<p>Peeři se odpojí a jejich klíče i odkazy se zruší. Nelze vrátit.</p>');
    if (!await confirmBox({ title: `Smazat ${ids.length} ${plural(ids.length, 'peera', 'peery', 'peerů')}?`, body: b, ok: 'Smazat vše', danger: true })) return;
    await runBulk(ids, 'Mazání', async id => {
      const r = await api(peerPath(id), { method: 'DELETE' });
      if (!r.ok) { const d = await r.json().catch(() => ({})); throw new Error(d.error || `Chyba ${r.status}`); }
      S.selected.delete(id);
    });
  } else if (op === 'extend') {
    $('extend-lead').textContent = `Nastaví platnost pro ${ids.length} ${plural(ids.length, 'peera', 'peery', 'peerů')}: ${names.slice(0, 5).join(', ')}${names.length > 5 ? '…' : ''}`;
    $('extend-expires').value = toLocalInput(new Date(Date.now() + 90 * DAY));
    $('extend-error').textContent = '';
    openDialog('extend-modal');
    return;
  } else if (op === 'links') {
    const targets = ids.filter(id => active(S.byId.get(id)));
    if (!targets.length) { toast('Odkaz lze vytvořit jen pro zapnuté peery s platností.', true); return; }
    const lines = [];
    await runBulk(targets, 'Odkazy', async (id, p) => {
      const d = await apiJSON(peerPath(id, '/tokens'), { method: 'POST', body: JSON.stringify({ ttl_hours: 24 }) });
      lines.push(`${p.name}\t${d.claim_url}`);
    });
    if (lines.length) {
      $('links-text').value = lines.join('\n');
      openDialog('links-modal');
    }
    return;
  }
  loadPeers();
}

async function applyExtend(e) {
  e.preventDefault();
  const ids = [...S.selected].filter(id => S.byId.has(id));
  const v = $('extend-expires').value;
  const expires_at = v ? new Date(v).toISOString() : null;
  if (expires_at && new Date(expires_at) <= Date.now()) { $('extend-error').textContent = 'Datum musí být v budoucnosti.'; return; }
  const enable = $('extend-enable').checked;
  const done = busy($('extend-btn'), 'Nastavuji…');
  await runBulk(ids, 'Platnost', async (id, p) => {
    await apiJSON(peerPath(id), { method: 'PATCH', body: JSON.stringify({ expires_at }) });
    if (enable && !p.enabled) await apiJSON(peerPath(id, '/enable'), { method: 'POST' });
  });
  done();
  closeDialog('extend-modal');
  loadPeers();
}

// ── Export / backup ───────────────────────────────────────────────────────

function exportCSV() {
  const cols = ['name', 'allowed_ips', 'state', 'enabled', 'last_handshake', 'remote_endpoint', 'rx_bytes', 'tx_bytes', 'expires_at', 'created_at', 'key', 'public_key', 'notes'];
  const cell = v => {
    let s = String(v ?? '');
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; // no formula injection in spreadsheets
    return /[",\n;]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  };
  const rows = visiblePeers().map(p => [p.name, p.allowed_ips, state(p), p.enabled, p.last_handshake || '', p.remote_endpoint || '',
    p.rx_bytes || 0, p.tx_bytes || 0, p.expires_at || '', p.created_at || '',
    p.has_private_key ? 'server' : (p.key_origin === 'client' ? 'client' : 'none'), p.public_key, p.notes || ''].map(cell).join(','));
  const csv = '﻿' + [cols.join(','), ...rows].join('\r\n');
  download(`${S.iface}-peers-${new Date().toISOString().slice(0, 10)}.csv`, new Blob([csv], { type: 'text/csv;charset=utf-8' }));
}

async function downloadBackup() {
  if (!await confirmBox({ title: 'Stáhnout zálohu?', body: 'ZIP obsahuje peers.yaml, tokeny a šifrované tajné klíče. Bez master_secret je nelze dešifrovat, přesto ho ulož na bezpečné místo.', ok: 'Stáhnout' })) return;
  try {
    const r = await api('/backup');
    if (!r.ok) throw new Error(`Záloha selhala (${r.status})`);
    download(fileNameFrom(r, 'wgmanage-backup.zip'), await r.blob());
  } catch (e) { if (errText(e)) toast(errText(e), true); }
}

// ── Route modes (what the client sends into the tunnel) ───────────────────

async function loadRouteModes() {
  if (S.routeModes) return S.routeModes;
  try { S.routeModes = await apiJSON('/route-modes'); } catch { S.routeModes = null; }
  return S.routeModes;
}
const routeInfo = m => (S.routeModes?.modes || []).find(x => x.mode === m);
const ROUTES_USED = { split: 'Sítě navíc, které jdou přes VPN', full_lan: 'Soukromé sítě, které přesto jdou přes VPN', custom: 'Sítě, které jdou přes VPN (povinné)' };

// renderRoutePicker fills a .route-picker container. inherit: the mode the
// "" option stands for (null = no inherit option, e.g. on the interface).
async function renderRoutePicker(id, { value = '', inherit = null, allowCustom = true, routes = '', routesNote = '' } = {}) {
  const el = $(id);
  await loadRouteModes();
  if (!S.routeModes) { el.innerHTML = '<p class="hint">Režimy směrování se nepodařilo načíst.</p>'; return; }
  const modes = S.routeModes.modes.filter(m => allowCustom || m.mode !== 'custom');
  if (inherit === null && !value) value = S.routeModes.default;
  el.dataset.inherit = inherit || '';
  el.dataset.routesNote = routesNote;
  const opt = (v, label, summary) => `<label class="route-opt"><input type="radio" name="${id}-mode" value="${escHtml(v)}"${v === value ? ' checked' : ''}><span><strong>${escHtml(label)}</strong><small>${escHtml(summary)}</small></span></label>`;
  el.innerHTML = `
    <div class="route-opts">
      ${inherit !== null ? opt('', 'Podle nastavení interface', 'Teď: ' + (routeInfo(inherit)?.label || inherit) + '. Změní se, když změníš výchozí režim interface.') : ''}
      ${modes.map(m => opt(m.mode, m.label, m.summary)).join('')}
    </div>
    <div class="route-details" aria-live="polite"></div>
    <div class="route-routes-wrap">
      <label for="${id}-routes" class="route-routes-label"></label>
      <input type="text" id="${id}-routes" class="mono route-routes" placeholder="192.168.1.0/24, 10.20.0.0/16" autocomplete="off" spellcheck="false" value="${escHtml(routes)}">
      <p class="hint route-routes-hint"></p>
    </div>`;
  updateRoutePicker(el);
}

function updateRoutePicker(el) {
  const sel = el.querySelector('input[type=radio]:checked');
  const chosen = sel ? sel.value : '';
  const eff = chosen || el.dataset.inherit || S.routeModes?.default;
  const info = routeInfo(eff);
  el.querySelector('.route-details').innerHTML = info
    ? `<p class="route-details-h">Jak se to bude chovat${chosen ? '' : ' (režim interface)'}:</p><ul>${info.details.map(d => `<li>${escHtml(d)}</li>`).join('')}</ul>` : '';
  const wrap = el.querySelector('.route-routes-wrap');
  wrap.classList.toggle('hidden', !ROUTES_USED[eff]);
  el.querySelector('.route-routes-label').textContent = ROUTES_USED[eff] || '';
  el.querySelector('.route-routes-hint').textContent = (eff === 'custom'
    ? 'Přesný výčet sítí v CIDR oddělených čárkou. Nic dalšího se nepřidá.'
    : eff === 'full_lan'
      ? 'Např. firemní síť 192.168.50.0/24 za serverem. Podsíť VPN a sítě za ostatními peery se přidají samy.'
      : 'CIDR oddělené čárkou. Podsíť VPN a sítě za ostatními peery (site-to-site) se přidají samy.') + (el.dataset.routesNote ? ' ' + el.dataset.routesNote : '');
}

function readRoutePicker(id) {
  const el = $(id);
  const sel = el.querySelector('input[type=radio]:checked');
  const routesEl = el.querySelector('.route-routes');
  return { route_mode: sel ? sel.value : '', routes: routesEl ? routesEl.value.trim() : '' };
}

function routeLabel(mode) {
  const i = routeInfo(mode || S.routeModes?.default);
  return i ? i.label : (mode || '');
}

function openIfaceEdit() {
  const i = S.ifaces[S.iface];
  if (!i) return;
  $('iface-edit-name').textContent = i.name;
  $('iface-edit-dns').value = i.dns || '';
  $('iface-edit-error').textContent = '';
  renderRoutePicker('iface-edit-route', { value: i.route_mode || '', allowCustom: false, routes: i.routes || '',
    routesNote: 'Platí pro všechny peery tohoto interface v daném režimu.' });
  openDialog('iface-edit-modal');
}
async function saveIfaceEdit(e) {
  e.preventDefault();
  const r = readRoutePicker('iface-edit-route');
  const body = { dns: $('iface-edit-dns').value.trim(), route_mode: r.route_mode, routes: r.routes };
  const done = busy($('iface-edit-btn-save'), 'Ukládám…');
  try {
    await apiJSON(`/interfaces/${encodeURIComponent(S.iface)}`, { method: 'PATCH', body: JSON.stringify(body) });
    closeDialog('iface-edit-modal');
    toast('Uloženo. Klienti si musí stáhnout novou konfiguraci.');
    loadInterfaces();
  } catch (err) { $('iface-edit-error').textContent = errText(err); }
  finally { done(); }
}

// ── New interface ─────────────────────────────────────────────────────────

function openIfaceAdd() {
  ['iface-name', 'iface-port', 'iface-subnet', 'iface-endpoint', 'iface-dns'].forEach(i => $(i).value = '');
  $('iface-error').textContent = '';
  renderRoutePicker('iface-route', { allowCustom: false, routesNote: 'Platí pro všechny peery tohoto interface v daném režimu.' });
  openDialog('iface-modal');
  $('iface-name').focus();
}
async function addIface(e) {
  e.preventDefault();
  const body = {
    name: $('iface-name').value.trim(), subnet: $('iface-subnet').value.trim(),
    endpoint: $('iface-endpoint').value.trim(), dns: $('iface-dns').value.trim(),
    ...readRoutePicker('iface-route'),
  };
  if ($('iface-port').value) body.listen_port = +$('iface-port').value;
  if (!body.name || !body.subnet || !body.endpoint) { $('iface-error').textContent = 'Název, podsíť a endpoint jsou povinné.'; return; }
  const done = busy($('iface-btn'), 'Vytvářím…');
  try {
    await apiJSON('/interfaces', { method: 'POST', body: JSON.stringify(body) });
    closeDialog('iface-modal');
    S.iface = body.name;
    toast(`Interface ${body.name} vytvořen.`);
    loadInterfaces();
  } catch (err) { $('iface-error').textContent = errText(err); }
  finally { done(); }
}

// ── Audit log ─────────────────────────────────────────────────────────────

const AUDIT_LABEL = {
  'peer.create': 'peer přidán', 'peer.update': 'peer upraven', 'peer.delete': 'peer smazán',
  'peer.enable': 'peer zapnut', 'peer.disable': 'peer vypnut', 'peer.rotate_keys': 'nové klíče',
  'peer.config_export': 'stažena konfigurace', 'peer.send_email': 'odesláno e-mailem', 'peer.send_threema': 'odesláno přes Threema',
  'token.create': 'vytvořen odkaz', 'token.revoke': 'zneplatněn odkaz',
  'claim.client_keys': 'vyzvednuto (klíče u klienta)', 'claim.server_keys': 'vyzvednuto (klíče ze serveru)', 'claim.download': 'vyzvednuto (stažení)',
  'auth.failed': 'neúspěšné přihlášení', 'interface.create': 'vytvořen interface', 'backup.export': 'stažena záloha',
};

async function loadAudit() {
  let data;
  try { data = await apiJSON('/audit?limit=' + S.audit.limit); setConnError(''); S.lastOk = Date.now(); }
  catch (e) {
    if (e instanceof AuthError) return;
    setConnError(errText(e));
    if (!S.audit.entries.length) $('audit-body').innerHTML = `<tr><td colspan="6" class="state-cell err"><strong>Audit log se nepodařilo načíst</strong>${escHtml(errText(e))}</td></tr>`;
    return;
  }
  S.audit.entries = data.entries || [];
  S.audit.verify = data.verify || null;
  renderAudit();
  renderRefreshState();
}

function renderAudit() {
  const v = S.audit.verify || {};
  const st = $('audit-status');
  st.className = 'chain ' + (v.ok ? 'ok' : 'err');
  st.textContent = !S.audit.verify ? '' : v.ok
    ? `Hash řetězec neporušen · ${v.entries} ${plural(v.entries, 'záznam', 'záznamy', 'záznamů')}`
    : `Řetězec porušen u záznamu #${v.bad_seq}: ${v.error}`;

  const q = $('audit-search').value.trim().toLowerCase();
  const outcome = $('audit-outcome').value;
  const kind = $('audit-kind').value;
  const list = S.audit.entries.filter(e =>
    (!kind || (e.action || '').startsWith(kind)) &&
    (!outcome || (outcome === 'ok' ? (!e.outcome || e.outcome === 'ok') : (e.outcome && e.outcome !== 'ok'))) &&
    (!q || JSON.stringify(e).toLowerCase().includes(q)));
  const size = 100;
  const pages = Math.max(1, Math.ceil(list.length / size));
  if (S.audit.page >= pages) S.audit.page = pages - 1;
  const from = S.audit.page * size;
  $('audit-body').innerHTML = list.slice(from, from + size).map(e => {
    const target = [e.iface, e.peer_name || e.peer_id].filter(Boolean).join(' / ');
    const d = e.details ? Object.entries(e.details).map(([k, v]) => `${k}=${typeof v === 'object' ? JSON.stringify(v) : v}`).join('  ') : '';
    const bad = e.outcome && e.outcome !== 'ok';
    return `<tr>
      <td class="num t-mono t-dim">${escHtml(e.seq)}</td>
      <td class="t-mono t-small" title="${escHtml(e.time)}">${escHtml(fmtDate(e.time))}</td>
      <td>${escHtml(e.actor)}${e.ip ? `<div class="t-mono t-dim t-small">${escHtml(e.ip)}</div>` : ''}</td>
      <td><span class="act">${escHtml(e.action)}</span>${bad ? ` <span class="tag tag-bad">${escHtml(e.outcome)}</span>` : ''}
        ${AUDIT_LABEL[e.action] ? `<div class="t-dim t-small">${AUDIT_LABEL[e.action]}</div>` : ''}</td>
      <td>${escHtml(target)}</td>
      <td class="detail">${escHtml(d)}</td>
    </tr>`;
  }).join('') || `<tr><td colspan="6" class="state-cell"><strong>${S.audit.entries.length ? 'Nic neodpovídá filtru' : 'Zatím žádné záznamy'}</strong></td></tr>`;

  const more = S.audit.entries.length >= S.audit.limit && S.audit.limit < 10000;
  $('audit-pager').innerHTML = `<span class="range">${list.length ? `${from + 1}–${Math.min(from + size, list.length)} z ${list.length}` : ''} · načteno ${S.audit.entries.length} nejnovějších</span>
    ${pages > 1 ? `<button class="icon-btn" data-action="audit-page" data-delta="-1" aria-label="Novější"${S.audit.page === 0 ? ' disabled' : ''}><svg><use href="#i-left"/></svg></button>
    <button class="icon-btn" data-action="audit-page" data-delta="1" aria-label="Starší"${S.audit.page >= pages - 1 ? ' disabled' : ''}><svg><use href="#i-right"/></svg></button>` : ''}
    ${more ? '<button class="btn btn-ghost btn-sm" data-action="audit-more">Načíst starší</button>' : ''}`;
}

// ── Event wiring ──────────────────────────────────────────────────────────

const actions = {
  'show-view': el => showView(el.dataset.view),
  'pick-iface': el => { S.iface = el.dataset.iface; setPref('iface', S.iface); S.selected.clear(); S.page = 0; S.peers = []; S.byId = new Map(); renderIfaceTabs(); renderPeers(); writeHash(); loadPeers(); },
  'refresh': () => refresh(),
  'toggle-theme': () => toggleTheme(),
  'logout': () => logout(),
  'download-backup': () => downloadBackup(),
  'set-filter': el => { S.filter = el.dataset.filter; S.page = 0; renderPeers(); },
  'clear-filters': () => { S.filter = 'all'; S.search = ''; $('peer-search').value = ''; renderPeers(); },
  'clear-selection': () => { S.selected.clear(); renderPeers(); },
  'page': el => { S.page += +el.dataset.delta; renderPeers(); },
  'audit-page': el => { S.audit.page += +el.dataset.delta; renderAudit(); },
  'audit-more': () => { S.audit.limit = Math.min(10000, S.audit.limit + 1000); loadAudit(); },
  'open-add': () => openAdd(),
  'open-iface-add': () => openIfaceAdd(),
  'open-iface-edit': () => openIfaceEdit(),
  'open-detail': el => openDetail(el.dataset.id),
  'open-edit': el => openEdit(el.dataset.id),
  'open-email': el => openSend('email', el.dataset.id),
  'open-threema': el => openSend('threema', el.dataset.id),
  'gen-token': el => genToken(el.dataset.id),
  'regen-token': () => genToken(tokenPeer, +$('token-ttl').value),
  'revoke-token': el => revokeToken(el.dataset.token),
  'download-config': el => downloadConfig(el.dataset.id),
  'toggle-peer': el => togglePeer(el.dataset.id),
  'delete-peer': el => deletePeer(el.dataset.id),
  'rotate-keys': el => rotateKeys(el.dataset.id),
  'bulk': el => bulk(el.dataset.op),
  'export-csv': () => exportCSV(),
  'copy': el => copyFrom(el),
  'copy-text': el => copyText(el.dataset.text, el),
  'close-dialog': el => el.closest('dialog').close(),
};

const typing = t => t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName));

document.addEventListener('DOMContentLoaded', () => {
  applyTheme();

  document.addEventListener('click', e => {
    const chip = e.target.closest('.chip[data-days]');
    if (chip) { applyPreset(chip); return; }
    const el = e.target.closest('[data-action]');
    if (el && !el.disabled && actions[el.dataset.action]) { actions[el.dataset.action](el); return; }
    // Row click opens the detail (but not on checkboxes or buttons).
    const row = e.target.closest('tr.peer-row');
    if (row && !e.target.closest('input, button, a')) { openDetail(row.dataset.id); return; }
    // Click on the backdrop closes a dialog.
    if (e.target.tagName === 'DIALOG') {
      const r = e.target.getBoundingClientRect();
      if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom) e.target.close();
    }
  });

  document.addEventListener('change', e => {
    const t = e.target;
    const picker = t.closest && t.closest('.route-picker');
    if (picker && t.type === 'radio') { updateRoutePicker(picker); return; }
    if (t.dataset.select) {
      if (t.checked) S.selected.add(t.dataset.select); else S.selected.delete(t.dataset.select);
      t.closest('tr').classList.toggle('is-selected', t.checked);
      renderPeers();
    } else if (t.id === 'select-all') {
      const list = visiblePeers().slice(S.page * S.pageSize, (S.page + 1) * S.pageSize);
      list.forEach(p => t.checked ? S.selected.add(p.id) : S.selected.delete(p.id));
      renderPeers();
    } else if (t.id === 'page-size') {
      S.pageSize = +t.value; S.page = 0; setPref('pageSize', S.pageSize); renderPeers();
    } else if (t.id === 'audit-outcome' || t.id === 'audit-kind') {
      S.audit.page = 0; renderAudit();
    }
  });

  document.querySelectorAll('#peers-grid th[data-sort] .sort').forEach(b =>
    b.addEventListener('click', () => setSort(b.closest('th').dataset.sort)));

  let searchT;
  $('peer-search').addEventListener('input', e => {
    clearTimeout(searchT);
    searchT = setTimeout(() => { S.search = e.target.value; S.page = 0; renderPeers(); }, 120);
  });
  $('audit-search').addEventListener('input', () => { clearTimeout(searchT); searchT = setTimeout(() => { S.audit.page = 0; renderAudit(); }, 150); });

  $('login-form').addEventListener('submit', doLogin);
  $('add-peer-form').addEventListener('submit', addPeer);
  $('edit-peer-form').addEventListener('submit', savePeer);
  $('extend-form').addEventListener('submit', applyExtend);
  $('email-form').addEventListener('submit', e => send('email', e));
  $('threema-form').addEventListener('submit', e => send('threema', e));
  $('iface-form').addEventListener('submit', addIface);
  $('iface-edit-form').addEventListener('submit', saveIfaceEdit);
  $('confirm-modal').addEventListener('close', () => {
    if (confirmResolve) { confirmResolve($('confirm-modal').returnValue === 'ok'); confirmResolve = null; }
  });
  $('peer-drawer').addEventListener('close', () => { S.drawerId = ''; });

  document.addEventListener('keydown', e => {
    if (e.ctrlKey || e.metaKey || e.altKey || typing(e.target) || document.querySelector('dialog[open]')) return;
    if ($('app').classList.contains('hidden')) return;
    if (e.key === '/' && S.view === 'peers') { e.preventDefault(); $('peer-search').focus(); }
    else if (e.key === '/' && S.view === 'audit') { e.preventDefault(); $('audit-search').focus(); }
    else if ((e.key === 'n' || e.key === 'N') && S.view === 'peers') { e.preventDefault(); openAdd(); }
    else if (e.key === 'r' || e.key === 'R') { e.preventDefault(); refresh(); }
  });
  $('peer-search').addEventListener('keydown', e => { if (e.key === 'Escape' && e.target.value) { e.preventDefault(); e.target.value = ''; S.search = ''; renderPeers(); } });

  window.addEventListener('hashchange', () => { const v = S.view, i = S.iface; readHash(); if (S.view !== v) showView(S.view); else if (S.iface !== i) { renderIfaceTabs(); loadPeers(); } });

  if (getKey()) start(); else showLogin();

  // Live refresh; paused while the tab is hidden or a form is open.
  setInterval(() => {
    if (!getKey() || document.hidden || $('app').classList.contains('hidden')) return;
    if (document.querySelector('dialog.modal[open]')) return;
    refresh();
  }, REFRESH_MS);
  setInterval(renderRefreshState, 5000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden && getKey() && Date.now() - S.lastOk > REFRESH_MS) refresh(); });
});
