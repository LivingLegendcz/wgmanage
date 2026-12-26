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
  net: null,           // GET …/network
  fw: null,            // GET …/firewall
  audit: { entries: [], verify: null, limit: 200, page: 0 },
  loading: false,
};

// ── Formatting ────────────────────────────────────────────────────────────

// Number and date formats follow the UI language (see i18n.js).
let nf1, dtf, df;
function initFormats() {
  nf1 = new Intl.NumberFormat(LANG, { maximumFractionDigits: 1 });
  dtf = new Intl.DateTimeFormat(LANG, { day: 'numeric', month: 'numeric', year: 'numeric', hour: '2-digit', minute: '2-digit' });
  df = new Intl.DateTimeFormat(LANG, { day: 'numeric', month: 'numeric', year: 'numeric' });
}
initFormats();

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
  if (s < 60) return t('ago.s', { n: s });
  if (s < 3600) return t('ago.min', { n: Math.floor(s / 60) });
  if (s < 86400) return t('ago.h', { n: Math.floor(s / 3600) });
  const d = Math.floor(s / 86400);
  return d < 60 ? t('ago.d', { n: d }) : df.format(new Date(iso));
}
const fmtDate = iso => iso ? dtf.format(new Date(iso)) : '';
function toLocalInput(d) {
  return new Date(d - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}

// ── Peer state ────────────────────────────────────────────────────────────

const isExpired = p => !!p.expires_at && new Date(p.expires_at) <= Date.now();
const daysLeft = p => p.expires_at ? Math.ceil((new Date(p.expires_at) - Date.now()) / DAY) : Infinity;
function state(p) {
  if (!p.enabled) return 'disabled';
  if (isExpired(p)) return 'expired';
  return p.online ? 'online' : 'offline';
}
const stateLabel = s => t('state.' + s);
const STATE_ORDER = { online: 0, offline: 1, expired: 2, disabled: 3 };
const active = p => p.enabled && !isExpired(p);
const noKey = p => !p.has_private_key && p.key_origin !== 'client';
// Idle = active but not connected for wireguard.idle_days (decided by the
// server, which remembers handshakes across restarts).
const inactive = p => !!p.idle;
const conflict = p => !!p.ip_conflict;
const expiring = p => active(p) && daysLeft(p) <= EXPIRING_DAYS;

// [key, label (a function: the language can change), predicate]
const FILTERS = [
  ['all', () => t('filter.all'), () => true],
  ['online', () => t('filter.online'), p => state(p) === 'online'],
  ['offline', () => t('filter.offline'), p => state(p) === 'offline'],
  ['off', () => t('filter.off'), p => !active(p)],
  ['expiring', () => t('filter.expiring', { n: EXPIRING_DAYS }), expiring],
  ['inactive', () => t('filter.inactive'), inactive],
  ['conflict', () => t('filter.conflict'), conflict],
  ['nokey', () => t('filter.nokey'), noKey],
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
    showLogin(t('login.expired'));
    throw new AuthError('unauthorized');
  }
  return r;
}
async function apiJSON(path, opts) {
  const r = await api(path, opts);
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || t('err.status', { n: r.status }));
  return data;
}
const errText = e => e instanceof AuthError ? '' : (e instanceof TypeError ? t('err.network') : e.message);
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
function confirmBox({ title, body, ok = t('confirm.ok'), cancel = t('common.cancel'), danger = false }) {
  $('confirm-title').textContent = title;
  const b = $('confirm-body');
  if (body instanceof Node) b.replaceChildren(body); else b.textContent = body || '';
  const okBtn = $('confirm-ok');
  okBtn.textContent = ok;
  $('confirm-cancel').textContent = cancel;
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
  hideWhy();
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
  if (!key) { $('login-error').textContent = t('login.empty'); return; }
  const done = busy($('login-btn'), t('login.checking'));
  let r;
  try {
    r = await fetch(API + '/interfaces', { headers: { 'Authorization': 'Bearer ' + key }, cache: 'no-store' });
  } catch (err) { $('login-error').textContent = t('login.no_server'); done(); return; }
  done();
  if (r.status === 401) { $('login-error').textContent = t('login.invalid'); return; }
  if (r.status === 403) { $('login-error').textContent = t('login.forbidden'); return; }
  if (r.status === 429) { $('login-error').textContent = t('login.too_many'); return; }
  if (!r.ok) { $('login-error').textContent = t('login.server_error', { n: r.status }); return; }
  sessionStorage.setItem('apiKey', key);
  $('login-key-input').value = '';
  start();
}

function logout() {
  sessionStorage.removeItem('apiKey');
  S.selected.clear();
  showLogin(t('login.logged_out'));
}

function start() {
  showApp();
  readHash();
  showView(S.view, true);
  loadRouteModes().then(() => { renderIfaceHead(); });
  loadInterfaces();
}

// ── Routing (#peers/wg0, #network/wg0, #audit) ──────────────────────────────────────────

const VIEWS = ['peers', 'network', 'audit'];
function readHash() {
  const [v, i] = location.hash.slice(1).split('/');
  if (VIEWS.includes(v)) S.view = v;
  if (i) S.iface = decodeURIComponent(i);
}
function writeHash() {
  const h = '#' + (S.view === 'audit' ? 'audit' : S.view + (S.iface ? '/' + encodeURIComponent(S.iface) : ''));
  if (location.hash !== h) history.replaceState(null, '', h);
}

function showView(view, quiet) {
  hideWhy();
  S.view = view;
  VIEWS.forEach(v => $('view-' + v).classList.toggle('hidden', view !== v));
  $('iface-bar').classList.toggle('hidden', view === 'audit');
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
  loadView();
}

function loadView() {
  if (S.view === 'audit') loadAudit();
  else if (S.view === 'network') loadNetwork();
  else loadPeers();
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
    $('conn-banner-text').textContent = msg + (S.lastOk ? ' ' + t('conn.stale', { time: new Date(S.lastOk).toLocaleTimeString(LANG) }) : '');
  }
  renderRefreshState();
}
function renderRefreshState() {
  const el = $('refresh-state');
  if (!S.lastOk) { el.textContent = ''; return; }
  const s = Math.round((Date.now() - S.lastOk) / 1000);
  el.textContent = s < 5 ? t('refresh.current') : (s < 60 ? t('refresh.s', { n: s }) : t('refresh.min', { n: Math.floor(s / 60) }));
  el.classList.toggle('stale', !!S.loadError);
}

// ── Interfaces ────────────────────────────────────────────────────────────

function renderIfaceTabs() {
  const tabs = $('iface-tabs');
  const names = Object.keys(S.ifaces).sort();
  tabs.innerHTML = names.map(n => {
    const i = S.ifaces[n];
    return `<button class="iface-tab" role="tab" data-action="pick-iface" data-iface="${escHtml(n)}" aria-selected="${n === S.iface}">
      <b>${escHtml(n)}</b><span>${escHtml(i.subnet)} · ${escHtml(tp('n_peers', (i.peers || []).length))}</span></button>`;
  }).join('') || `<span class="muted t-small">${t('iface.none')}</span>`;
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
    [t('meta.endpoint'), escHtml(i.endpoint)],
    [t('meta.port'), escHtml(i.listen_port)],
    [t('meta.subnet'), escHtml(i.subnet)],
    [t('meta.address'), escHtml(i.address || '')],
    [t('meta.dns'), escHtml(i.dns || '')],
    [t('meta.routing'), escHtml(routeLabel(i.route_mode)) + (i.routes ? ` <span class="t-small">+ ${escHtml(i.routes)}</span>` : ''), 'wide'],
    [t('meta.server_key'), i.server_public_key
      ? `<button class="copyable" data-action="copy-text" data-text="${escHtml(i.server_public_key)}" title="${escHtml(t('meta.copy_key'))}">${escHtml(i.server_public_key)}</button>` : '', 'wide'],
  ].filter(m => m[1] !== '');
  $('iface-meta').innerHTML = meta.map(([k, v, cls = '']) => `<div class="${cls}"><dt>${k}</dt><dd>${v}</dd></div>`).join('');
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
      ? `<button data-action="set-filter" data-filter="${filter}" title="${escHtml(t('stat.show'))}">${inner}</button>` : inner}</div>`;
  };
  $('stats').innerHTML =
    stat('all', t('stat.peers'), ps.length) +
    stat('online', t('stat.online'), `${online}<small>/ ${escHtml(t('stat.active', { n: ps.filter(active).length }))}</small>`, online ? 'is-ok' : '') +
    stat('expiring', t('filter.expiring', { n: EXPIRING_DAYS }), exp, exp ? 'is-warn' : '') +
    stat('inactive', t('filter.inactive'), inact, inact ? 'is-warn' : '') +
    stat('', t('stat.traffic'), `${bytes(rx)}<small>/ ${bytes(tx)}</small>`) +
    stat('', t('stat.addresses'), cap ? `${ps.length}<small>/ ${cap}</small>` : ps.length,
      cap && ps.length / cap > .9 ? 'is-bad' : '',
      cap ? `<progress max="${cap}" value="${ps.length}" aria-label="${escHtml(t('stat.subnet_usage'))}"></progress>` : '');
}

// ── Peers table ───────────────────────────────────────────────────────────

function ipNum(p) {
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)/.exec(p.allowed_ips || '');
  return m ? ((+m[1] * 256 + +m[2]) * 256 + +m[3]) * 256 + +m[4] : Infinity;
}
const SORTS = {
  name: (a, b) => a.name.localeCompare(b.name, LANG, { numeric: true }),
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
  if (p.has_private_key) return `<span class="tag tag-server" title="${escHtml(t('key.server_title'))}">${t('key.server')}</span>`;
  if (p.key_origin === 'client') return `<span class="tag tag-client" title="${escHtml(t('key.client_title'))}">${t('key.client')}</span>`;
  return `<span class="tag tag-none" title="${escHtml(t('key.none_title'))}">${t('key.none')}</span>`;
}
function expiryHtml(p) {
  if (!p.expires_at) return `<span class="exp-none">${t('exp.none')}</span>`;
  const d = daysLeft(p), date = escHtml(df.format(new Date(p.expires_at)));
  if (d <= 0) return `<span class="exp-expired" title="${escHtml(fmtDate(p.expires_at))}">${t('exp.expired', { date })}</span>`;
  if (d <= EXPIRING_DAYS) return `<span class="exp-soon" title="${escHtml(fmtDate(p.expires_at))}">${escHtml(tp('exp.in_days', d))}</span>`;
  return `<span class="t-mono" title="${escHtml(fmtDate(p.expires_at))}">${date}</span>`;
}
// ── States ────────────────────────────────────────────────────────────────
// One look for every state in the panel: ok ✓, bad ✕ (does not work),
// warn ! (worth a check), none – (inactive, off or unknown).
const stTag = (cls, text, title = '') => `<span class="st st-${cls}"${title ? ` title="${escHtml(title)}"` : ''}>${escHtml(text)}</span>`;
const PEER_CLASS = { online: 'ok', offline: 'none', disabled: 'none', expired: 'bad' };
const portChip = (cls, port, label) => `<li class="st st-${cls} port">${escHtml(port)}<span class="sr-only"> ${escHtml(label)}</span></li>`;

// The explanation behind the (i): shown while the mouse is over it, or kept
// open by a click, a tap or Enter until the next click or Escape.
const tip = { key: '', pinned: false, timer: 0, html: new Map() };
const tipButton = key => [...document.querySelectorAll('.info-btn')].find(b => b.dataset.tip === key);

// infoBtn returns the (i) for key; items are { cls, label, text, extra, ports },
// where text and ports are HTML.
function infoBtn(key, name, items) {
  if (!items.length) return '';
  tip.html.set(key, items.map(x => `<div>${stTag(x.cls, x.label)}${x.extra ? ` <span class="t-mono">${escHtml(x.extra)}</span>` : ''}${x.ports ? `<div class="ports"><ul>${x.ports}</ul></div>` : ''}${x.text ? `<p>${x.text}</p>` : ''}</div>`).join(''));
  return `<button class="info-btn" data-action="why" data-tip="${escHtml(key)}" aria-expanded="false" aria-describedby="why-tip" aria-label="${escHtml(t('common.why', { name }))}"><svg aria-hidden="true"><use href="#i-info"/></svg></button>`;
}

function showWhy(key, pinned) {
  clearTimeout(tip.timer);
  if (tip.key && tip.key !== key) hideWhy();
  const btn = tipButton(key);
  if (!btn) { hideWhy(); return; }
  Object.assign(tip, { key, pinned });
  $('why-tip').innerHTML = tip.html.get(key);
  $('why-tip').classList.remove('hidden');
  btn.setAttribute('aria-expanded', 'true');
  placeWhy();
}

function placeWhy() {
  const btn = tip.key && tipButton(tip.key);
  if (!btn) return;
  const el = $('why-tip'), r = btn.getBoundingClientRect(), gap = 6, edge = 8;
  el.style.left = '0'; // measure at full width, not squeezed by the old place
  const below = r.bottom + gap + el.offsetHeight <= innerHeight - edge;
  el.style.left = Math.max(edge, Math.min(r.left - 12, document.documentElement.clientWidth - el.offsetWidth - edge)) + 'px';
  el.style.top = Math.max(edge, below ? r.bottom + gap : r.top - gap - el.offsetHeight) + 'px';
}

function hideWhy() {
  clearTimeout(tip.timer);
  const btn = tipButton(tip.key);
  if (btn) btn.setAttribute('aria-expanded', 'false');
  Object.assign(tip, { key: '', pinned: false });
  $('why-tip').classList.add('hidden');
}

// keepWhy redraws a table without losing the open explanation or the focus on its (i).
function keepWhy(draw) {
  const focused = document.activeElement.dataset.tip;
  draw();
  const btn = focused && tipButton(focused);
  if (btn && btn !== document.activeElement) btn.focus({ preventScroll: true });
  if (tip.key) showWhy(tip.key, tip.pinned);
}

const peerProblems = p => [
  p.ip_conflict ? { cls: 'bad', label: t('conflict.tag'), text: escHtml(p.ip_conflict + '. ' + t('conflict.title')) } : null,
  p.idle ? { cls: 'warn', label: t('idle.tag'), text: escHtml(t('idle.title')) } : null,
].filter(Boolean);
const stHtml = p => `<span class="sts">${stTag(PEER_CLASS[state(p)], stateLabel(state(p)))}${peerProblems(p).map(x => stTag(x.cls, x.label)).join('')}</span>`;
// lastSeen is the live handshake, or the last one the server remembers.
const lastSeen = p => p.last_handshake || p.last_seen;

function renderFilters() {
  $('filters').innerHTML = FILTERS.map(([k, label, fn]) => {
    const n = S.peers.filter(fn).length;
    if (n === 0 && k !== 'all' && k !== S.filter && ['expiring', 'inactive', 'conflict', 'nokey'].includes(k)) return '';
    return `<button class="filter" data-action="set-filter" data-filter="${k}" aria-pressed="${S.filter === k}">${escHtml(label())}<span class="n">${n}</span></button>`;
  }).join('');
}

function renderPeers() { keepWhy(drawPeers); }
function drawPeers() {
  renderFilters();
  document.querySelectorAll('#peers-grid th[data-sort]').forEach(th =>
    th.setAttribute('aria-sort', th.dataset.sort === S.sort.key ? (S.sort.dir === 'asc' ? 'ascending' : 'descending') : 'none'));

  const body = $('peers-body');
  if (S.loadError && !S.lastOk) {
    body.innerHTML = `<tr><td colspan="9" class="state-cell err"><strong>${t('peers.load_failed')}</strong>${escHtml(S.loadError)}<br><button class="btn btn-ghost btn-sm" data-action="refresh">${t('common.retry')}</button></td></tr>`;
    $('pager').innerHTML = ''; updateBulkbar([]); return;
  }
  if (!S.iface) {
    body.innerHTML = `<tr><td colspan="9" class="state-cell"><strong>${t('peers.no_iface')}</strong>${t('peers.no_iface_text')}<br><button class="btn btn-primary btn-sm" data-action="open-iface-add">${t('iface.new')}</button></td></tr>`;
    $('pager').innerHTML = ''; updateBulkbar([]); return;
  }
  const list = visiblePeers();
  const pages = Math.max(1, Math.ceil(list.length / S.pageSize));
  if (S.page >= pages) S.page = pages - 1;
  const from = S.page * S.pageSize;
  const pageList = list.slice(from, from + S.pageSize);

  if (!S.peers.length) {
    body.innerHTML = `<tr><td colspan="9" class="state-cell"><strong>${t('peers.empty', { iface: escHtml(S.iface) })}</strong>${t('peers.empty_text')}<br><button class="btn btn-primary btn-sm" data-action="open-add">${t('peer.add')}</button></td></tr>`;
  } else if (!list.length) {
    body.innerHTML = `<tr><td colspan="9" class="state-cell"><strong>${t('peers.no_match')}</strong>${t('peers.no_match_text')}<br><button class="btn btn-ghost btn-sm" data-action="clear-filters">${t('peers.clear_filter')}</button></td></tr>`;
  } else {
    body.innerHTML = pageList.map(p => {
      const sel = S.selected.has(p.id);
      const hs = lastSeen(p)
        ? `<span title="${escHtml(fmtDate(lastSeen(p)))}">${escHtml(ago(lastSeen(p)))}</span>`
        : `<span class="t-dim">${t('hs.never')}</span>`;
      const traffic = (p.rx_bytes || p.tx_bytes) ? `${bytes(p.rx_bytes)} <span class="t-dim">/</span> ${bytes(p.tx_bytes)}` : '<span class="t-dim">—</span>';
      return `<tr class="peer-row${sel ? ' is-selected' : ''}${active(p) ? '' : ' is-disabled'}" data-id="${escHtml(p.id)}">
        <td class="col-check"><input type="checkbox" data-select="${escHtml(p.id)}" aria-label="${escHtml(t('peer.select', { name: p.name }))}"${sel ? ' checked' : ''}></td>
        <td class="c-name"><button class="peer-name-btn" data-action="open-detail" data-id="${escHtml(p.id)}">${escHtml(p.name)}</button>
          ${p.notes ? `<div class="peer-notes" title="${escHtml(p.notes)}">${escHtml(p.notes)}</div>` : ''}</td>
        <td class="c-ip ip" data-label="${escHtml(t('col.address'))}">${escHtml(p.allowed_ips)}</td>
        <td class="c-hs t-small" data-label="${escHtml(t('col.handshake'))}">${hs}</td>
        <td class="c-traffic num t-mono" data-label="${escHtml(t('col.traffic'))}">${traffic}</td>
        <td class="c-exp t-small" data-label="${escHtml(t('col.expires'))}">${expiryHtml(p)}</td>
        <td class="c-key" data-label="${escHtml(t('col.key'))}">${keyTag(p)}</td>
        <td class="c-status c-state"><span class="sts"><span class="sts">${peerProblems(p).map(x => stTag(x.cls, x.label)).join('')}${stTag(PEER_CLASS[state(p)], stateLabel(state(p)))}</span>${infoBtn('peer:' + p.id, p.name, peerProblems(p))}</span></td>
        <td class="col-actions"><div class="row-actions">
          <button class="btn btn-ghost btn-sm" data-action="gen-token" data-id="${escHtml(p.id)}"${active(p) ? '' : ` disabled title="${escHtml(t('peer.inactive'))}"`}>${t('peer.link')}</button>
          <button class="btn btn-ghost btn-sm" data-action="open-detail" data-id="${escHtml(p.id)}">${t('peer.detail')}</button>
        </div></td>
      </tr>`;
    }).join('');
  }

  const sizes = [25, 50, 100, 250];
  $('pager').innerHTML = list.length <= sizes[0] ? '' : `
    <span class="range">${escHtml(t('pager.range', { from: from + 1, to: Math.min(from + S.pageSize, list.length), total: list.length }))}</span>
    <button class="icon-btn" data-action="page" data-delta="-1" aria-label="${escHtml(t('pager.prev'))}"${S.page === 0 ? ' disabled' : ''}><svg><use href="#i-left"/></svg></button>
    <button class="icon-btn" data-action="page" data-delta="1" aria-label="${escHtml(t('pager.next'))}"${S.page >= pages - 1 ? ' disabled' : ''}><svg><use href="#i-right"/></svg></button>
    <label>${t('pager.per_page')} <select id="page-size">${sizes.map(n => `<option${n === S.pageSize ? ' selected' : ''}>${n}</option>`).join('')}</select></label>`;
  updateBulkbar(pageList);
}

function updateBulkbar(pageList) {
  const n = S.selected.size;
  $('bulkbar').classList.toggle('hidden', n === 0);
  $('bulk-count').textContent = t('bulk.selected', { n });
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
  const sendTitle = escHtml(!active(p) ? t('peer.inactive') : t('send.no_key'));
  $('drawer-body').innerHTML = `
    ${p.ip_conflict ? `<p class="field-error" role="alert">${escHtml(p.ip_conflict + '. ' + t('conflict.text'))}</p>` : ''}
    ${p.idle ? `<p class="hint">${escHtml(t('idle.title'))}</p>` : ''}
    <section class="sec">
      <h3>${t('d.connection')}</h3>
      <dl class="kv">
        <dt>${t('d.last_hs')}</dt><dd data-live="hs"></dd>
        <dt>${t('d.from')}</dt><dd class="t-mono" data-live="ep"></dd>
      </dl>
      <dl class="traffic">
        <div><dt>${t('d.rx')}</dt><dd data-live="rx"></dd></div>
        <div><dt>${t('d.tx')}</dt><dd data-live="tx"></dd></div>
      </dl>
    </section>
    <section class="sec">
      <h3>${t('d.handover')}</h3>
      <p class="hint">${t('d.handover_hint')}</p>
      <div class="btn-row">
        <button class="btn btn-primary btn-sm" data-action="gen-token" data-id="${id}"${active(p) ? '' : ` disabled title="${sendTitle}"`}>${t('d.create_link')}</button>
        <button class="btn btn-ghost btn-sm" data-action="open-email" data-id="${id}"${canSend ? '' : ` disabled title="${sendTitle}"`}>E-mail</button>
        <button class="btn btn-ghost btn-sm" data-action="open-threema" data-id="${id}"${canSend ? '' : ` disabled title="${sendTitle}"`}>Threema</button>
        <button class="btn btn-ghost btn-sm" data-action="download-config" data-id="${id}"${p.has_private_key ? '' : p.key_origin === 'client' ? ` title="${escHtml(t('d.template_title'))}"` : ` disabled title="${escHtml(t('d.no_server_key'))}"`}><svg aria-hidden="true"><use href="#i-down"/></svg>${p.has_private_key ? '.conf' : p.key_origin === 'client' ? t('d.template') : '.conf'}</button>
      </div>
      ${p.key_origin === 'client' && !p.has_private_key ? `<p class="hint manual-hint">${t('man.hint')}</p>
      <div class="btn-row"><button class="btn btn-ghost btn-sm" data-action="open-manual" data-id="${id}">${t('man.open')}</button></div>` : ''}
      <h3 class="tok-h">${t('d.links')}</h3>
      <ul class="tok-list" id="tok-list"><li class="muted">${t('common.loading')}</li></ul>
    </section>
    <section class="sec">
      <h3>${t('d.details')}</h3>
      <dl class="kv">
        <dt>${t('d.tunnel_address')}</dt><dd class="t-mono">${escHtml(p.allowed_ips)}</dd>
        <dt>${t('meta.routing')}</dt><dd>${escHtml(routeLabel(p.route_mode || S.ifaces[S.iface]?.route_mode))}${p.route_mode ? '' : ` <span class="muted">${t('d.by_iface')}</span>`}${p.routes ? `<br><span class="t-mono t-small">${escHtml(p.routes)}</span>` : ''}</dd>
        <dt>${t('meta.dns')}</dt><dd>${peerDns(p) ? `<span class="t-mono">${escHtml(peerDns(p))}</span>${p.dns === undefined ? ` <span class="muted">${t('d.by_iface')}</span>` : ''}` : '<span class="muted">—</span>'}</dd>
        <dt>${t('col.expires')}</dt><dd>${p.expires_at ? escHtml(fmtDate(p.expires_at)) + ' · ' + expiryHtml(p) : `<span class="exp-none">${t('exp.none')}</span>`}</dd>
        <dt>${t('col.key')}</dt><dd>${keyTag(p)}</dd>
        <dt>${t('d.public_key')}</dt><dd class="key"><code>${escHtml(p.public_key)}</code><button class="icon-btn" data-action="copy-text" data-text="${escHtml(p.public_key)}" aria-label="${escHtml(t('d.copy_public_key'))}"><svg><use href="#i-copy"/></svg></button></dd>
        <dt>${t('d.created')}</dt><dd>${escHtml(fmtDate(p.created_at))}</dd>
        ${p.endpoint ? `<dt>Endpoint (site-to-site)</dt><dd class="t-mono">${escHtml(p.endpoint)}</dd>` : ''}
        ${p.persistent_keepalive ? `<dt>Keepalive</dt><dd class="t-mono">${escHtml(p.persistent_keepalive)} s</dd>` : ''}
        <dt>${t('d.notes')}</dt><dd class="notes-text">${p.notes ? escHtml(p.notes) : '<span class="muted">—</span>'}</dd>
        <dt>ID</dt><dd class="t-mono t-dim t-small">${id}</dd>
      </dl>
    </section>
    <section class="sec">
      <h3>${t('d.manage')}</h3>
      <div class="btn-row">
        <button class="btn btn-ghost btn-sm" data-action="open-edit" data-id="${id}">${t('d.edit')}</button>
        <button class="btn btn-ghost btn-sm" data-action="toggle-peer" data-id="${id}">${p.enabled ? t('common.disable') : t('common.enable')}</button>
        <button class="btn btn-ghost btn-sm" data-action="rotate-keys" data-id="${id}">${t('d.rotate')}</button>
        <button class="btn btn-danger-ghost btn-sm" data-action="delete-peer" data-id="${id}">${t('common.delete')}</button>
      </div>
    </section>`;
  updateDrawerLive();
}

function updateDrawerLive() {
  const d = $('peer-drawer');
  if (!d.open) return;
  const p = S.byId.get(S.drawerId);
  if (!p) { d.close(); toast(t('d.deleted_meanwhile')); return; }
  const set = (k, html) => { const el = d.querySelector(`[data-live="${k}"]`); if (el) el.innerHTML = html; };
  set('state', stHtml(p));
  set('hs', lastSeen(p) ? `${escHtml(ago(lastSeen(p)))} <span class="t-dim t-small">${escHtml(fmtDate(lastSeen(p)))}</span>` : `<span class="muted">${t('d.never_yet')}</span>`);
  set('ep', p.remote_endpoint ? escHtml(p.remote_endpoint) : '<span class="muted">—</span>');
  set('rx', bytes(p.rx_bytes));
  set('tx', bytes(p.tx_bytes));
}

async function loadTokens(id) {
  let toks;
  try { toks = await apiJSON(peerPath(id, '/tokens')); } catch (e) {
    const l = $('tok-list'); if (l) l.innerHTML = `<li class="muted">${escHtml(errText(e) || t('common.load_failed'))}</li>`;
    return;
  }
  if (S.drawerId !== id) return;
  const l = $('tok-list');
  if (!l) return;
  const now = Date.now();
  const open = (toks || []).filter(t => !t.used && new Date(t.expires_at) > now);
  const used = (toks || []).filter(t => t.used).length;
  l.innerHTML = open.map(k => `<li>${stTag('ok', t('tok.valid'))}<span class="grow">${escHtml(t('tok.until', { date: fmtDate(k.expires_at) }))}</span>
      <button class="btn btn-danger-ghost btn-sm" data-action="revoke-token" data-token="${escHtml(k.id)}">${t('tok.revoke')}</button></li>`).join('') +
    `<li class="muted">${open.length ? '' : t('tok.none') + ' '}${used ? t('tok.used', { n: used }) : ''}</li>`;
}

async function revokeToken(tid) {
  if (!await confirmBox({ title: t('tok.revoke_q'), body: t('tok.revoke_body'), ok: t('tok.revoke'), danger: true })) return;
  try {
    const r = await api(`/tokens/${encodeURIComponent(tid)}`, { method: 'DELETE' });
    if (!r.ok && r.status !== 204) throw new Error(t('err.status', { n: r.status }));
    toast(t('tok.revoked'));
  } catch (e) { if (errText(e)) toast(errText(e), true); }
  loadTokens(S.drawerId);
}

async function downloadConfig(id) {
  const p = S.byId.get(id);
  try {
    const r = await api(peerPath(id, '/config'));
    if (!r.ok) { const d = await r.json().catch(() => ({})); throw new Error(d.error || t('err.status', { n: r.status })); }
    download(fileNameFrom(r, `${S.iface}-${p ? p.name : id}.conf`), await r.blob());
    toast(p && !p.has_private_key && p.key_origin === 'client'
      ? t('conf.template_downloaded')
      : t('conf.downloaded'));
  } catch (e) { if (errText(e)) toast(errText(e), true); }
}

// ── Add / edit ────────────────────────────────────────────────────────────

function openAdd() {
  if (!S.iface) { toast(t('iface.create_first'), true); return; }
  ['new-peer-name', 'new-peer-notes', 'new-peer-expires', 'new-peer-pubkey'].forEach(i => $(i).value = '');
  $('add-iface').textContent = t('add.on_iface', { iface: S.iface });
  $('add-peer-error').textContent = '';
  delete $('new-peer-dns').dataset.edited;
  suggestDns(S.ifaces[S.iface]?.route_mode || S.routeModes?.default || 'full');
  renderRoutePicker('new-peer-route', { inherit: S.ifaces[S.iface]?.route_mode || S.routeModes?.default || 'full' });
  toggleAddLink();
  openDialog('add-peer-sheet').querySelector('.sheet-body').scrollTop = 0;
  $('new-peer-name').focus();
}

const toggleAddLink = () => $('new-peer-link').closest('label').classList.toggle('hidden', !!$('new-peer-pubkey').value.trim());

async function addPeer(e) {
  e.preventDefault();
  const name = $('new-peer-name').value.trim();
  if (!name) { $('add-peer-error').textContent = t('form.name_required'); $('new-peer-name').focus(); return; }
  const body = { name, notes: $('new-peer-notes').value.trim(), dns: dnsList($('new-peer-dns')).join(', ') };
  const exp = $('new-peer-expires').value;
  if (exp) body.expires_at = new Date(exp).toISOString();
  const pub = $('new-peer-pubkey').value.trim();
  if (pub) body.public_key = pub;
  Object.assign(body, readRoutePicker('new-peer-route'));
  const done = busy($('add-peer-btn'), t('add.adding'));
  try {
    const p = await apiJSON(`/interfaces/${encodeURIComponent(S.iface)}/peers`, { method: 'POST', body: JSON.stringify(body) });
    closeDialog('add-peer-sheet');
    toast(t('add.added', { name, ip: p.allowed_ips || '' }));
    await loadPeers();
    // A device with its own key gets the values to type in; a link would replace its key.
    if (pub && p.id) openManual(p.id);
    else if ($('new-peer-link').checked && p.id) genToken(p.id);
  } catch (err) {
    $('add-peer-error').textContent = errText(err);
  } finally { done(); }
}

// ── Manual setup ──────────────────────────────────────────────────────────

let manual = []; // values on screen; secrets live only here until revealed

// parseConf reads a config template; every key in it occurs once.
function parseConf(text) {
  const out = {};
  for (const line of text.split('\n')) {
    const m = /^(\w+) = (.*)$/.exec(line);
    if (m) out[m[1]] = m[2].trim();
  }
  return out;
}

async function openManual(id) {
  const p = S.byId.get(id);
  let c;
  try {
    const r = await api(peerPath(id, '/config'));
    if (!r.ok) { const d = await r.json().catch(() => ({})); throw new Error(d.error || t('err.status', { n: r.status })); }
    c = parseConf(await r.text());
  } catch (e) { if (errText(e)) toast(errText(e), true); return; }
  const ep = /^\[?(.*?)\]?:(\d+)$/.exec(c.Endpoint || '') || [];
  manual = [
    { label: t('d.tunnel_address'), value: c.Address },
    { label: t('man.server'), value: ep[1] || c.Endpoint },
    { label: t('meta.port'), value: ep[2] },
    { label: t('meta.server_key'), value: c.PublicKey },
    { label: t('man.psk'), value: c.PresharedKey, secret: true },
    { label: t('meta.dns'), value: c.DNS },
    { label: t('man.networks'), value: c.AllowedIPs },
    { label: 'Keepalive (s)', value: c.PersistentKeepalive },
  ].filter(v => v.value);
  $('manual-peer').textContent = p ? p.name : '';
  $('manual-values').innerHTML = manual.map((v, i) => `<div><div class="grow"><dt>${escHtml(v.label)}</dt><dd>${v.secret ? MASK : escHtml(v.value)}</dd></div>
    ${v.secret ? `<button type="button" class="btn btn-ghost btn-sm" data-action="manual-reveal" data-i="${i}">${t('man.show')}</button>` : ''}
    <button type="button" class="btn btn-ghost btn-sm" data-action="manual-copy" data-i="${i}" aria-label="${escHtml(t('common.copy') + ': ' + v.label)}">${t('common.copy')}</button></div>`).join('');
  openDialog('manual-sheet').querySelector('.sheet-body').scrollTop = 0;
}

const MASK = '•'.repeat(12);
function revealManual(btn) {
  const dd = btn.parentElement.querySelector('dd');
  const show = dd.textContent === MASK;
  dd.textContent = show ? manual[+btn.dataset.i].value : MASK;
  btn.textContent = t(show ? 'man.hide' : 'man.show');
}

const peerDns = p => p.dns ?? S.ifaces[S.iface]?.dns ?? '';

function openEdit(id) {
  const p = S.byId.get(id);
  if (!p) return;
  $('edit-peer-id').value = id;
  $('edit-peer-name').value = p.name;
  $('edit-peer-notes').value = p.notes || '';
  $('edit-peer-expires').value = p.expires_at ? toLocalInput(new Date(p.expires_at)) : '';
  $('edit-peer-error').textContent = '';
  delete $('edit-peer-dns').dataset.edited;
  setDns($('edit-peer-dns'), peerDns(p));
  renderRoutePicker('edit-peer-route', { value: p.route_mode || '', routes: p.routes || '',
    inherit: S.ifaces[S.iface]?.route_mode || S.routeModes?.default || 'full' });
  openDialog('edit-peer-modal');
  $('edit-peer-name').focus();
}

async function savePeer(e) {
  e.preventDefault();
  const id = $('edit-peer-id').value;
  const name = $('edit-peer-name').value.trim();
  if (!name) { $('edit-peer-error').textContent = t('form.name_required'); return; }
  const exp = $('edit-peer-expires').value;
  const body = { name, notes: $('edit-peer-notes').value, expires_at: exp ? new Date(exp).toISOString() : null, ...readRoutePicker('edit-peer-route') };
  // Untouched = the peer keeps following the interface.
  if ($('edit-peer-dns').dataset.edited) body.dns = dnsList($('edit-peer-dns')).join(', ');
  const done = busy($('edit-peer-btn'), t('common.saving'));
  try {
    const old = S.byId.get(id);
    const now = await apiJSON(peerPath(id), { method: 'PATCH', body: JSON.stringify(body) });
    closeDialog('edit-peer-modal');
    toast(t('common.saved'));
    await loadPeers();
    if (S.drawerId === id && $('peer-drawer').open) renderDrawer();
    // These live only in the device's configuration, saving here is not enough.
    const conf = p => [p.route_mode || '', p.routes || '', peerDns(p)].join('|');
    if (old && conf(old) !== conf(now)) needsConfig(id, name);
  } catch (err) { $('edit-peer-error').textContent = errText(err); }
  finally { done(); }
}

async function needsConfig(id, name) {
  if (await confirmBox({ title: t('newconf.title', { name }), body: t('newconf.body'), ok: t('newconf.ok'), cancel: t('newconf.later') })) openDetail(id);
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
  if (p.enabled && !await confirmBox({ title: t('disable.q', { name: p.name }), body: t('disable.body'), ok: t('common.disable') })) return;
  try {
    await apiJSON(peerPath(id, p.enabled ? '/disable' : '/enable'), { method: 'POST' });
    toast(t(p.enabled ? 'disable.done' : 'enable.done', { name: p.name }));
  } catch (e) { if (errText(e)) toast(errText(e), true); }
  await loadPeers();
  if (S.drawerId === id && $('peer-drawer').open) renderDrawer();
}

async function deletePeer(id) {
  const p = S.byId.get(id);
  if (!p) return;
  if (!await confirmBox({ title: t('delete.q', { name: p.name }), body: t('delete.body'), ok: t('common.delete'), danger: true })) return;
  try {
    const r = await api(peerPath(id), { method: 'DELETE' });
    if (!r.ok) { const d = await r.json().catch(() => ({})); throw new Error(d.error || t('err.status', { n: r.status })); }
    toast(t('delete.done', { name: p.name }));
    closeDialog('peer-drawer');
    S.selected.delete(id);
  } catch (e) { if (errText(e)) toast(errText(e), true); }
  loadPeers();
}

async function rotateKeys(id) {
  const p = S.byId.get(id);
  if (!p) return;
  const body = document.createElement('div');
  body.innerHTML = `<p>${t('rotate.body', { name: escHtml(p.name) })}</p>
    <p class="hint">${t('rotate.hint')}</p>`;
  if (!await confirmBox({ title: t('rotate.q'), body, ok: t('rotate.ok'), danger: true })) return;
  try {
    await apiJSON(peerPath(id, '/rotate-keys'), { method: 'POST' });
    toast(t('rotate.done'));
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
    $('token-expiry').textContent = t('token.expiry', { date: fmtDate(data.expires_at) });
    $('copy-token-btn').textContent = t('common.copy');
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
      const old = btn.textContent; btn.textContent = t('copy.done');
      setTimeout(() => { btn.textContent = old; }, 1600);
    } else toast(t('copy.toast'));
  } catch (e) { toast(t('copy.failed'), true); }
}

// ── E-mail / Threema ──────────────────────────────────────────────────────

function openSend(kind, id) {
  const p = S.byId.get(id);
  const pre = kind === 'email' ? 'email' : 'threema';
  $(pre + '-peer-id').value = id;
  const input = kind === 'email' ? $('email-to') : $('threema-id-input');
  input.value = '';
  $(pre + '-error').textContent = '';
  $(pre + '-title').textContent = t(kind === 'email' ? 'send.email_title' : 'send.threema_title', { name: p ? p.name : '' });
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
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(to)) { $('email-error').textContent = t('send.email_invalid'); return; }
    body = { to };
  } else {
    const tid = $('threema-id-input').value.trim().toUpperCase();
    if (!/^[A-Z0-9*][A-Z0-9]{7}$/.test(tid)) { $('threema-error').textContent = t('send.threema_invalid'); return; }
    body = { threema_id: tid };
  }
  const btn = $(kind === 'email' ? 'email-send-btn' : 'threema-send-btn');
  const done = busy(btn, t('send.sending'));
  try {
    await apiJSON(peerPath(id, '/send/' + kind), { method: 'POST', body: JSON.stringify(body) });
    closeDialog(pre + '-modal');
    toast(kind === 'email' ? t('send.email_done', { to: body.to }) : t('send.threema_done', { to: body.threema_id }));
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
  if (fails.length) toast(t('bulk.partial', { label, ok, failed: fails.length }) + ' ' + fails.slice(0, 3).join('; '), true);
  else toast(t('bulk.done', { label, ok }));
  return { ok, fails };
}

async function bulk(op) {
  const ids = [...S.selected].filter(id => S.byId.has(id));
  if (!ids.length) return;
  const names = ids.map(id => S.byId.get(id).name);
  const list = () => {
    const d = document.createElement('div');
    d.innerHTML = `<ul>${names.slice(0, 12).map(n => `<li>${escHtml(n)}</li>`).join('')}${names.length > 12 ? `<li>${escHtml(t('bulk.and_more', { n: names.length - 12 }))}</li>` : ''}</ul>`;
    return d;
  };
  if (op === 'enable' || op === 'disable') {
    const targets = ids.filter(id => S.byId.get(id).enabled !== (op === 'enable'));
    if (!targets.length) { toast(t(op === 'enable' ? 'bulk.all_enabled' : 'bulk.all_disabled')); return; }
    if (op === 'disable' && !await confirmBox({ title: tp('bulk.disable_q', targets.length), body: list(), ok: t('common.disable') })) return;
    await runBulk(targets, t(op === 'enable' ? 'bulk.enabling' : 'bulk.disabling'), id => apiJSON(peerPath(id, '/' + op), { method: 'POST' }));
  } else if (op === 'delete') {
    const b = list();
    b.insertAdjacentHTML('afterbegin', `<p>${t('bulk.delete_body')}</p>`);
    if (!await confirmBox({ title: tp('bulk.delete_q', ids.length), body: b, ok: t('bulk.delete_all'), danger: true })) return;
    await runBulk(ids, t('bulk.deleting'), async id => {
      const r = await api(peerPath(id), { method: 'DELETE' });
      if (!r.ok) { const d = await r.json().catch(() => ({})); throw new Error(d.error || t('err.status', { n: r.status })); }
      S.selected.delete(id);
    });
  } else if (op === 'extend') {
    $('extend-lead').textContent = `${tp('bulk.extend_lead', ids.length)}: ${names.slice(0, 5).join(', ')}${names.length > 5 ? '…' : ''}`;
    $('extend-expires').value = toLocalInput(new Date(Date.now() + 90 * DAY));
    $('extend-error').textContent = '';
    openDialog('extend-modal');
    return;
  } else if (op === 'links') {
    const targets = ids.filter(id => active(S.byId.get(id)));
    if (!targets.length) { toast(t('bulk.links_none'), true); return; }
    const lines = [];
    await runBulk(targets, t('bulk.links'), async (id, p) => {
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
  if (expires_at && new Date(expires_at) <= Date.now()) { $('extend-error').textContent = t('extend.future'); return; }
  const enable = $('extend-enable').checked;
  const done = busy($('extend-btn'), t('extend.setting'));
  await runBulk(ids, t('col.expires'), async (id, p) => {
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
  if (!await confirmBox({ title: t('backup.q'), body: t('backup.body'), ok: t('backup.ok') })) return;
  try {
    const r = await api('/backup');
    if (!r.ok) throw new Error(t('backup.failed', { n: r.status }));
    download(fileNameFrom(r, 'wgmanage-backup.zip'), await r.blob());
  } catch (e) { if (errText(e)) toast(errText(e), true); }
}

// ── Route modes (what the client sends into the tunnel) ───────────────────

async function loadRouteModes() {
  if (S.routeModes && S.routeModesLang === LANG) return S.routeModes;
  const lang = LANG;
  try { S.routeModes = await apiJSON('/route-modes?lang=' + encodeURIComponent(lang)); S.routeModesLang = lang; } catch { S.routeModes = null; }
  return S.routeModes;
}
const routeInfo = m => (S.routeModes?.modes || []).find(x => x.mode === m);
// Modes that take a list of networks, with the label of that field.
const ROUTES_USED = { split: 'routes.split', full_lan: 'routes.full_lan', custom: 'routes.custom' };

// renderRoutePicker fills a .route-picker container. inherit: the mode the
// "" option stands for (null = no inherit option, e.g. on the interface).
async function renderRoutePicker(id, { value = '', inherit = null, allowCustom = true, routes = '', routesNote = '' } = {}) {
  const el = $(id);
  await loadRouteModes();
  if (!S.routeModes) { el.innerHTML = `<p class="hint">${t('routes.load_failed')}</p>`; return; }
  const modes = S.routeModes.modes.filter(m => allowCustom || m.mode !== 'custom');
  if (inherit === null && !value) value = S.routeModes.default;
  el.dataset.inherit = inherit || '';
  el.dataset.routesNote = routesNote;
  const opt = (v, label, summary) => `<label class="route-opt"><input type="radio" name="${id}-mode" value="${escHtml(v)}"${v === value ? ' checked' : ''}><span><strong>${escHtml(label)}</strong><small>${escHtml(summary)}</small></span></label>`;
  el.innerHTML = `
    <div class="route-opts">
      ${inherit !== null ? opt('', t('routes.inherit'), t('routes.inherit_now', { mode: routeInfo(inherit)?.label || inherit })) : ''}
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
    ? `<p class="route-details-h">${t(chosen ? 'routes.behaviour' : 'routes.behaviour_iface')}</p><ul>${info.details.map(d => `<li>${escHtml(d)}</li>`).join('')}</ul>` : '';
  const wrap = el.querySelector('.route-routes-wrap');
  wrap.classList.toggle('hidden', !ROUTES_USED[eff]);
  el.querySelector('.route-routes-label').textContent = ROUTES_USED[eff] ? t(ROUTES_USED[eff]) : '';
  el.querySelector('.route-routes-hint').textContent = t(eff === 'custom' ? 'routes.hint_custom' : eff === 'full_lan' ? 'routes.hint_full_lan' : 'routes.hint_split')
    + (el.dataset.routesNote ? ' ' + t(el.dataset.routesNote) : '');
  if (el.id === 'new-peer-route') suggestDns(eff);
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

// ── DNS of a peer ─────────────────────────────────────────────────────────

const PUBLIC_DNS = '9.9.9.9, 1.1.1.1';
const dnsList = el => el.value.split(/[\s,;]+/).filter(Boolean);

function setDns(el, value) {
  el.value = value;
  document.querySelectorAll(`[data-dns-for="${el.id}"] .chip`).forEach(c => c.setAttribute('aria-pressed', dnsList(el).includes(c.dataset.dns)));
}

// suggestDns fills in the DNS of a new peer until somebody edits the field:
// the interface's, or public servers when all traffic goes into the VPN. With
// only some networks in the VPN it stays empty, so that the device keeps
// using the DNS of the network it is in.
function suggestDns(mode) {
  const el = $('new-peer-dns');
  if (el.dataset.edited) return;
  setDns(el, S.ifaces[S.iface]?.dns || (['full', 'full_nokill', 'full_lan'].includes(mode) ? PUBLIC_DNS : ''));
}

function toggleDns(chip) {
  const el = $(chip.closest('[data-dns-for]').dataset.dnsFor);
  const list = dnsList(el), ip = chip.dataset.dns;
  el.dataset.edited = '1';
  setDns(el, (list.includes(ip) ? list.filter(x => x !== ip) : [...list, ip]).join(', '));
}

// ── New interface ─────────────────────────────────────────────────────────

function openIfaceAdd() {
  ['iface-name', 'iface-port', 'iface-subnet', 'iface-endpoint', 'iface-dns'].forEach(i => $(i).value = '');
  $('iface-error').textContent = '';
  renderRoutePicker('iface-route', { allowCustom: false, routesNote: 'routes.note_iface' });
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
  if (!body.name || !body.subnet || !body.endpoint) { $('iface-error').textContent = t('iface.required'); return; }
  const done = busy($('iface-btn'), t('iface.creating'));
  try {
    await apiJSON('/interfaces', { method: 'POST', body: JSON.stringify(body) });
    closeDialog('iface-modal');
    S.iface = body.name;
    toast(t('iface.created', { name: body.name }));
    loadInterfaces();
  } catch (err) { $('iface-error').textContent = errText(err); }
  finally { done(); }
}

// ── Network: devices, services, firewall ──────────────────────────────────

const DEVICES = ['phone', 'computer', 'server', 'router', 'printer', 'storage', 'camera', 'tv', 'home', 'web', 'other'];
const DEVICE_PORT = { printer: 9100, storage: 445, camera: 554, web: 443 };
const ifacePath = rest => `/interfaces/${encodeURIComponent(S.iface)}${rest}`;
const deviceIcon = d => `<svg aria-hidden="true"><use href="#d-${DEVICES.includes(d) ? d : 'other'}"/></svg>`;
const deviceOptions = cur => ['', ...DEVICES].map(d => `<option value="${d}"${d === (cur || '') ? ' selected' : ''}>${escHtml(t('dev.' + (d || 'none')))}</option>`).join('');

async function loadNetwork(check) {
  if (!S.iface) { renderNetwork(); return; }
  const iface = S.iface;
  try {
    const [net, fw] = await Promise.all([apiJSON(ifacePath('/network' + (check ? '?check=1' : ''))), apiJSON(ifacePath('/firewall'))]);
    if (iface !== S.iface) return; // switched meanwhile
    S.net = net; S.fw = fw;
    S.lastOk = Date.now();
    setConnError('');
  } catch (e) {
    if (e instanceof AuthError) return;
    setConnError(errText(e));
  }
  // Do not close a type list the user has just opened.
  if (!$('net-body').contains(document.activeElement) || document.activeElement.tagName !== 'SELECT') renderNetwork();
  renderRefreshState();
}

async function checkNow(btn) {
  const done = busy(btn, t('net.checking'));
  await loadNetwork(true);
  done();
}

const SVC_CLASS = { open: 'ok', closed: 'bad', no_reply: 'bad', invalid: 'bad', not_routed: 'bad', peer_offline: 'none', unchecked: 'none' };
// svcPorts lists every port with its state, failed ones first. Without a test
// (peer offline, wrong address) all ports have the state of the service.
const svcPorts = s => (s.checks || []).length
  ? [...s.checks].sort((a, b) => (a.state === 'open') - (b.state === 'open'))
  : (s.ports || []).map(port => ({ port, state: s.state }));
const svcAddress = s => s.address || (S.net.peers.find(p => p.id === s.peer_id) || {}).address || '';

function renderNetwork() { keepWhy(drawNetwork); }
function drawNetwork() {
  const body = $('net-body');
  if (!S.net) {
    body.innerHTML = `<tr><td colspan="5" class="state-cell">${S.iface ? (S.loadError ? escHtml(S.loadError) : t('common.loading')) : t('iface.none')}</td></tr>`;
    $('fw-body').innerHTML = '';
    return;
  }
  const { peers, services } = S.net;
  // Every port is visible; what is wrong and why is in words behind the (i).
  const svcState = s => {
    const ports = svcPorts(s);
    const states = [...new Set(ports.length ? ports.map(p => p.state) : [s.state])].filter(x => x !== 'open');
    const why = states.map(x => {
      const list = ports.filter(p => p.state === x).map(p => p.port);
      return { cls: SVC_CLASS[x] || 'none', label: t('svc.s_' + x), extra: list.length < ports.length ? list.join(', ') : '', text: hasT('svc.x_' + x) ? escHtml(t('svc.x_' + x)) : '' };
    });
    return `<div class="ports">${ports.length ? `<ul>${ports.map(p => portChip(SVC_CLASS[p.state] || 'none', p.port, t('svc.s_' + p.state))).join('')}</ul>`
      : stTag(SVC_CLASS[s.state] || 'none', t('svc.s_' + s.state))}${infoBtn('svc:' + s.id, s.name, why)}</div>`;
  };
  const svcRow = s => `<tr class="net-svc">
      <td class="n-name"><div class="net-name">${deviceIcon(s.type)}<div><b>${escHtml(s.name)}</b>${s.checked_at ? `<div class="net-sub">${escHtml(t('net.checked', { ago: ago(s.checked_at) }))}</div>` : ''}</div></div></td>
      <td class="n-type">${escHtml(t('dev.' + (s.type || 'none')))}</td>
      <td class="n-addr ip">${escHtml(svcAddress(s))}</td>
      <td class="n-state c-state">${svcState(s)}</td>
      <td class="col-actions"><div class="row-actions">
        <button class="btn btn-ghost btn-sm" data-action="open-service" data-id="${escHtml(s.id)}">${t('d.edit')}</button>
        <button class="btn btn-danger-ghost btn-sm" data-action="delete-service" data-id="${escHtml(s.id)}">${t('common.delete')}</button>
      </div></td></tr>`;
  const rows = [...peers].sort((a, b) => (a.unmanaged ? 1 : 0) - (b.unmanaged ? 1 : 0) || (a.name || '').localeCompare(b.name || '', LANG, { numeric: true })).map(p => {
    const st = !p.active ? 'disabled' : p.online ? 'online' : 'offline';
    const sub = [
      p.unmanaged ? t('net.unmanaged_text') : '',
      p.networks ? t('net.networks', { list: p.networks.join(', ') }) : '',
      !p.online && p.last_seen ? t('net.last_seen', { ago: ago(p.last_seen) }) : '',
    ].filter(Boolean).map(x => `<div class="net-sub">${escHtml(x)}</div>`).join('');
    const name = p.unmanaged ? t('net.unmanaged') : p.name;
    return `<tr>
      <td class="n-name"><div class="net-name">${deviceIcon(p.device)}<div><b>${escHtml(name)}</b>${sub}</div></div></td>
      <td class="n-type">${p.unmanaged ? '' : `<select data-device="${escHtml(p.id)}" aria-label="${escHtml(t('net.type_of', { name }))}">${deviceOptions(p.device)}</select>`}</td>
      <td class="n-addr ip">${escHtml(p.address)}</td>
      <td class="n-state c-state"><span class="sts">${stTag(PEER_CLASS[st], stateLabel(st))}</span></td>
      <td class="col-actions"></td></tr>`
      + (p.id ? services.filter(s => s.peer_id === p.id).map(svcRow).join('') : '');
  });
  const known = new Set(peers.map(p => p.id));
  body.innerHTML = rows.concat(services.filter(s => !known.has(s.peer_id)).map(svcRow)).join('')
    || `<tr><td colspan="5" class="state-cell"><strong>${t('peers.empty', { iface: escHtml(S.iface) })}</strong></td></tr>`;
  renderFirewall();
}

async function setDevice(sel) {
  const id = sel.dataset.device;
  sel.blur();
  try {
    await apiJSON(peerPath(id), { method: 'PATCH', body: JSON.stringify({ device: sel.value }) });
    toast(t('common.saved'));
  } catch (e) { if (errText(e)) toast(errText(e), true); }
  loadNetwork();
}

// fwClass: something that should pass and does not is bad; other warnings are
// worth a check (peers kept apart on purpose, access from outside).
const fwClass = (x, id) => x.level === 'ok' ? 'ok' : x.level !== 'warn' ? 'none' : (x.result || x.firewall) === 'blocked' && id !== 'peers' ? 'bad' : 'warn';
// fixHtml shows how to repair something: commands and / or a config entry.
function fixHtml(key, x, open) {
  const cmds = x.fix || [];
  if (!cmds.length && !x.fix_config) return '';
  return `<details class="fix" data-fix="${escHtml(key)}"${open.has(key) ? ' open' : ''}><summary>${t(x.fix_label || 'fw.fix')}</summary>
    ${cmds.length ? `<div class="copy-field"><pre>${escHtml(cmds.join('\n'))}</pre><button class="btn btn-ghost btn-sm" data-action="copy-fix">${t('common.copy')}</button></div>` : ''}
    ${x.fix_config ? `<p>${t('fw.fix_config', { cidr: escHtml(x.fix_config) })}</p>` : ''}</details>`;
}

const FW_GROUP = { allowed: 'allowed', open: 'allowed', blocked: 'blocked', closed: 'blocked' }; // the rest: 'other'
// fwTables renders one table per group; empty groups are left out. "Blocked"
// can be right and "allowed" wrong, so the level decides what comes first:
// tables with a warning go to the top, and so do the warnings in them.
function fwTables(rows, order, h) {
  const warn = r => r.level === 'warn';
  const first = (a, b) => b - a; // true before false; the sort is stable
  return order.map(g => ({ g, list: rows.filter(r => r.group === g).sort((a, b) => first(warn(a), warn(b))) }))
    .filter(x => x.list.length)
    .sort((a, b) => first(a.list.some(warn), b.list.some(warn)))
    .map(({ g, list }) => {
      const n = list.filter(warn).length;
      return `<section class="fw-table"><${h} class="fw-group">${t('fw.g_' + g)} <span class="muted">${list.length}</span>${n ? stTag(list.some(r => r.cls === 'bad') ? 'bad' : 'warn', t('fw.g_warn', { n })) : ''}</${h}>
        <ul class="fw-list">${list.map(r => `<li${warn(r) ? ` class="is-${r.cls}"` : ''}>${r.html}</li>`).join('')}</ul></section>`;
    }).join('');
}

function renderFirewall() {
  const el = $('fw-body'), fw = S.fw;
  if (!fw) { el.innerHTML = ''; return; }
  if (!fw.available) { el.innerHTML = `<ul class="fw-list"><li><div class="fw-name">${t('fw.unavailable')}</div><div class="c-state"><span class="sts">${stTag('none', t('fw.r_unknown'))}</span></div></li></ul>`; return; }
  const open = new Set([...el.querySelectorAll('details[open]')].map(d => d.dataset.fix));
  // What it is about, its address, the state with its (i) on the right, how to fix it below.
  const line = (key, group, x, cls, label, name, address, why) => ({ group, level: x.level, cls,
    html: `<strong class="fw-name">${escHtml(name)}</strong>${address ? `<span class="ip">${escHtml(address)}</span>` : ''}<div class="c-state"><span class="sts">${stTag(cls, label)}${infoBtn('fw:' + key, name, why)}</span></div>${fixHtml(key, x, open)}` });
  const row = (key, x, title, note) => {
    const cls = fwClass(x, key), label = t('fw.r_' + x.result);
    return line(key, FW_GROUP[x.result] || 'other', x, cls, label, title, '', note ? [{ cls, label, text: note }] : []);
  };
  const checks = fw.checks.map(c => {
    let x = c, note = c.result === 'allowed' ? '' : t(c.result === 'blocked' ? `fw.x_${c.id}` : 'fw.x_' + c.result);
    // Here "blocked" is the good answer: nothing from outside gets into the
    // VPN, and peers do not get into local networks behind the server.
    if (c.id === 'inbound' || c.id === 'local_nets') {
      x = { ...c, result: { allowed: 'open', blocked: 'closed' }[c.result] || c.result, fix_label: 'fw.fix_close' };
      note = c.result === 'blocked' ? '' : t(c.result === 'unknown' ? 'fw.x_unknown' : 'fw.x_' + c.id);
    }
    if (c.id === 'internet' && c.result === 'allowed' && c.nat !== 'allowed') { x = { ...c, result: c.nat === 'blocked' ? 'no_nat' : 'unknown' }; note = t('fw.x_nat'); }
    return row(c.id, x, t('fw.c_' + c.id, { port: c.port }), note);
  });
  // One line per service with one state for all its ports; the ports are behind the (i).
  const svcs = [...new Set(fw.services.map(c => c.id))].filter(id => S.net.services.some(s => s.id === id)).map(id => {
    const s = S.net.services.find(x => x.id === id);
    const list = fw.services.filter(c => c.id === id);
    const results = [...new Set(list.map(c => c.result))];
    const x = results.length === 1 ? { ...list[0] } : { result: 'partial', level: list.some(c => c.level === 'warn') ? 'warn' : 'info' };
    const cls = list.some(c => fwClass(c) === 'bad') ? 'bad' : fwClass(x);
    const why = results.sort((a, b) => (a === 'allowed') - (b === 'allowed')).map(r => {
      const of = list.filter(c => c.result === r);
      return { cls: fwClass(of[0]), label: t('fw.r_' + r), ports: of.map(c => portChip(fwClass(c), c.port, t('fw.r_' + r))).join(''),
        text: r === 'allowed' ? '' : t(r === 'blocked' ? 'fw.x_service' : 'fw.x_' + r) };
    });
    return line('s' + id, FW_GROUP[x.result] || 'other', x, cls, t('fw.r_' + x.result), s.name, svcAddress(s), why);
  });
  const name = id => (S.net.peers.find(p => p.id === id) || {}).name || id;
  const panel = fw.panel.peers.map(p => {
    const res = !p.config || p.firewall === 'blocked' ? 'no' : p.firewall === 'allowed' ? 'yes' : 'maybe';
    const why = p.config && p.firewall === 'allowed' ? '' : [
      p.firewall === 'blocked' ? t('fw.p_firewall') : p.firewall !== 'allowed' ? t('fw.x_' + p.firewall) : '',
      p.config ? '' : t('fw.p_config')].filter(Boolean).join(' ');
    const cls = fwClass(p), who = name(p.id);
    return line('p' + p.id, res, p, cls, t('fw.p_' + res), who, p.address,
      why ? [{ cls, label: t('fw.p_' + res), text: why }] : []);
  });
  const meta = [
    fw.backend === 'none' ? t('fw.none') : '',
    fw.zone ? t(fw.zone_default ? 'fw.zone_default' : 'fw.zone', { iface: escHtml(S.iface), zone: escHtml(fw.zone) }) : '',
    fw.legacy ? t('fw.legacy') : '',
  ].filter(Boolean);
  el.innerHTML = `${meta.map(m => `<p class="fw-meta">${m}</p>`).join('')}
    ${fwTables(checks.concat(svcs), ['allowed', 'blocked', 'other'], 'h3')}
    ${panel.length ? `<h3 class="fw-sub">${t('fw.panel', { address: escHtml(fw.panel.address) })}</h3>${fwTables(panel, ['yes', 'no', 'maybe'], 'h4')}` : ''}`;
}

function openService(id) {
  if (!S.net) return;
  const s = S.net.services.find(x => x.id === id) || {};
  const peers = S.net.peers.filter(p => p.id);
  if (!peers.length) { toast(t('svc.need_peer'), true); return; }
  $('service-id').value = s.id || '';
  $('service-title').textContent = t(s.id ? 'svc.edit' : 'net.add_service');
  $('service-name').value = s.name || '';
  $('service-type').innerHTML = deviceOptions(s.type);
  const router = peers.find(p => p.device === 'router');
  const cur = s.peer_id || (router || peers[0]).id;
  $('service-peer').innerHTML = peers.map(p => `<option value="${escHtml(p.id)}"${p.id === cur ? ' selected' : ''}>${escHtml(p.name)} (${escHtml(p.address)})</option>`).join('');
  $('service-address').value = s.address || '';
  $('service-port').value = (s.ports || []).join(', ');
  $('service-error').textContent = '';
  servicePeerChanged();
  openDialog('service-modal');
  $('service-name').focus();
}
function servicePeerChanged() {
  const p = S.net.peers.find(x => x.id === $('service-peer').value);
  $('service-address').placeholder = p ? p.address : '';
}
function suggestPort() {
  const port = $('service-port');
  if (!port.value.trim() || Object.values(DEVICE_PORT).includes(+port.value)) port.value = DEVICE_PORT[$('service-type').value] || '';
}

async function saveService(e) {
  e.preventDefault();
  const id = $('service-id').value;
  const name = $('service-name').value.trim();
  if (!name) { $('service-error').textContent = t('form.name_required'); $('service-name').focus(); return; }
  const ports = $('service-port').value.split(/[\s,;]+/).filter(Boolean);
  if (ports.some(p => !/^\d{1,5}$/.test(p) || +p < 1 || +p > 65535)) { $('service-error').textContent = t('svc.bad_ports'); $('service-port').focus(); return; }
  const body = { name, type: $('service-type').value, peer_id: $('service-peer').value,
    address: $('service-address').value.trim(), ports: ports.map(Number) };
  const done = busy($('service-btn'), t('common.saving'));
  try {
    await apiJSON(ifacePath('/services' + (id ? '/' + encodeURIComponent(id) : '')), { method: id ? 'PATCH' : 'POST', body: JSON.stringify(body) });
    closeDialog('service-modal');
    toast(t('common.saved'));
    loadNetwork();
  } catch (err) { $('service-error').textContent = errText(err); }
  finally { done(); }
}

async function deleteService(id) {
  const s = S.net && S.net.services.find(x => x.id === id);
  if (!s || !await confirmBox({ title: t('delete.q', { name: s.name }), body: t('svc.delete_body'), ok: t('common.delete'), danger: true })) return;
  try {
    await apiJSON(ifacePath('/services/' + encodeURIComponent(id)), { method: 'DELETE' });
    toast(t('delete.done', { name: s.name }));
  } catch (e) { if (errText(e)) toast(errText(e), true); }
  loadNetwork();
}

// ── Audit log ─────────────────────────────────────────────────────────────

// Human labels of audit actions: catalog keys "audit.<action>".
const auditLabel = a => hasT('audit.' + a) ? t('audit.' + a) : '';

async function loadAudit() {
  let data;
  try { data = await apiJSON('/audit?limit=' + S.audit.limit); setConnError(''); S.lastOk = Date.now(); }
  catch (e) {
    if (e instanceof AuthError) return;
    setConnError(errText(e));
    if (!S.audit.entries.length) $('audit-body').innerHTML = `<tr><td colspan="7" class="state-cell err"><strong>${t('audit.load_failed')}</strong>${escHtml(errText(e))}</td></tr>`;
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
  st.innerHTML = !S.audit.verify ? '' : v.ok
    ? stTag('ok', `${t('audit.chain_ok')} · ${tp('audit.n_entries', v.entries)}`)
    : stTag('bad', t('audit.chain_bad', { seq: v.bad_seq, error: v.error }));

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
      <td><span class="act">${escHtml(e.action)}</span>
        ${auditLabel(e.action) ? `<div class="t-dim t-small">${escHtml(auditLabel(e.action))}</div>` : ''}</td>
      <td>${escHtml(target)}</td>
      <td class="detail">${escHtml(d)}</td>
      <td class="c-state">${bad ? stTag('bad', hasT('audit.o_' + e.outcome) ? t('audit.o_' + e.outcome) : e.outcome) : stTag('ok', t('audit.o_ok'))}</td>
    </tr>`;
  }).join('') || `<tr><td colspan="7" class="state-cell"><strong>${t(S.audit.entries.length ? 'audit.no_match' : 'audit.empty')}</strong></td></tr>`;

  const more = S.audit.entries.length >= S.audit.limit && S.audit.limit < 10000;
  const range = list.length ? t('pager.range', { from: from + 1, to: Math.min(from + size, list.length), total: list.length }) : '';
  $('audit-pager').innerHTML = `<span class="range">${escHtml(range)} · ${escHtml(t('audit.loaded', { n: S.audit.entries.length }))}</span>
    ${pages > 1 ? `<button class="icon-btn" data-action="audit-page" data-delta="-1" aria-label="${escHtml(t('audit.newer'))}"${S.audit.page === 0 ? ' disabled' : ''}><svg><use href="#i-left"/></svg></button>
    <button class="icon-btn" data-action="audit-page" data-delta="1" aria-label="${escHtml(t('audit.older'))}"${S.audit.page >= pages - 1 ? ' disabled' : ''}><svg><use href="#i-right"/></svg></button>` : ''}
    ${more ? `<button class="btn btn-ghost btn-sm" data-action="audit-more">${t('audit.load_older')}</button>` : ''}`;
}

// ── Event wiring ──────────────────────────────────────────────────────────

const actions = {
  'show-view': el => showView(el.dataset.view),
  'pick-iface': el => { S.iface = el.dataset.iface; setPref('iface', S.iface); S.selected.clear(); S.page = 0; S.peers = []; S.byId = new Map(); S.net = S.fw = null; renderIfaceTabs(); renderPeers(); renderNetwork(); writeHash(); loadView(); },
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
  'open-service': el => openService(el.dataset.id),
  'delete-service': el => deleteService(el.dataset.id),
  'net-check': el => checkNow(el),
  why: el => (tip.key === el.dataset.tip && tip.pinned ? hideWhy() : showWhy(el.dataset.tip, true)),
  'copy-fix': el => copyText(el.parentElement.querySelector('pre').textContent, el),
  'open-iface-add': () => openIfaceAdd(),
  'open-detail': el => openDetail(el.dataset.id),
  'open-manual': el => openManual(el.dataset.id),
  'manual-copy': el => copyText(manual[+el.dataset.i].value, el),
  'manual-reveal': el => revealManual(el),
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

// setLanguage switches the UI language and redraws what is on screen.
function setLanguage(lang) {
  setLang(lang);
  initFormats();
  applyI18n(document);
  renderIfaceTabs();
  renderPeers();
  if ($('peer-drawer').open) renderDrawer();
  if (S.view === 'audit') renderAudit();
  renderNetwork();
  renderRefreshState();
  loadRouteModes().then(() => {
    renderIfaceHead();
    document.querySelectorAll('dialog[open] .route-picker').forEach(el => {
      const cur = readRoutePicker(el.id);
      renderRoutePicker(el.id, { value: cur.route_mode, routes: cur.routes,
        inherit: el.dataset.inherit || (el.id === 'iface-route' ? null : ''),
        allowCustom: !el.id.startsWith('iface'), routesNote: el.dataset.routesNote });
    });
  });
}

document.addEventListener('DOMContentLoaded', () => {
  applyTheme();
  initLanguageSelects();
  applyI18n(document);

  document.addEventListener('click', e => {
    // A tap on the explanation closes it too (it may cover the next row), selecting its text does not.
    if (tip.key && !e.target.closest('.info-btn') && !(e.target.closest('#why-tip') && String(getSelection()))) hideWhy();
    const chip = e.target.closest('.chip[data-days]');
    if (chip) { applyPreset(chip); return; }
    const dns = e.target.closest('.chip[data-dns]');
    if (dns) { toggleDns(dns); return; }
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
    } else if (t.classList.contains('lang-select')) {
      setLanguage(t.value);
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
  $('new-peer-pubkey').addEventListener('input', toggleAddLink);
  $('manual-sheet').addEventListener('close', () => { manual = []; $('manual-values').replaceChildren(); });
  $('edit-peer-form').addEventListener('submit', savePeer);
  $('extend-form').addEventListener('submit', applyExtend);
  $('email-form').addEventListener('submit', e => send('email', e));
  $('threema-form').addEventListener('submit', e => send('threema', e));
  for (const id of ['new-peer-dns', 'edit-peer-dns']) $(id).addEventListener('input', e => { e.target.dataset.edited = '1'; setDns(e.target, e.target.value); });
  $('service-form').addEventListener('submit', saveService);
  $('service-type').addEventListener('change', suggestPort);
  $('service-peer').addEventListener('change', servicePeerChanged);
  $('net-body').addEventListener('change', e => { if (e.target.dataset.device) setDevice(e.target); });
  document.addEventListener('pointerover', e => {
    if (e.pointerType !== 'mouse' || tip.pinned) return;
    const btn = e.target.closest('.info-btn');
    if (btn) showWhy(btn.dataset.tip, false);
    else if (e.target.closest('#why-tip')) clearTimeout(tip.timer);
    else if (tip.key) { clearTimeout(tip.timer); tip.timer = setTimeout(hideWhy, 200); }
  });
  document.addEventListener('keydown', e => { if (e.key === 'Escape' && tip.key) hideWhy(); });
  for (const ev of ['scroll', 'resize']) window.addEventListener(ev, placeWhy, { passive: true, capture: true });
  $('iface-form').addEventListener('submit', addIface);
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

  window.addEventListener('hashchange', () => { const v = S.view, i = S.iface; readHash(); if (S.view !== v) showView(S.view); else if (S.iface !== i) { S.net = S.fw = null; renderIfaceTabs(); renderNetwork(); loadView(); } });

  if (getKey()) start(); else showLogin();

  // Live refresh; paused while the tab is hidden or a form is open.
  setInterval(() => {
    if (!getKey() || document.hidden || $('app').classList.contains('hidden')) return;
    if (document.querySelector('dialog.modal[open], dialog.sheet-form[open]')) return;
    refresh();
  }, REFRESH_MS);
  setInterval(renderRefreshState, 5000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden && getKey() && Date.now() - S.lastOk > REFRESH_MS) refresh(); });
});
