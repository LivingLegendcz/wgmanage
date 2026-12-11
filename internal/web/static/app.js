'use strict';
// Admin web UI. No inline scripts or event handler attributes: the CSP is
// script-src 'self', so every interaction goes through the delegated
// listeners at the bottom of this file (data-action="…").

const API = '/api/v1';
let currentIface = '';
let currentView = 'peers';
const peersCache = new Map(); // id → peer object

const $ = id => document.getElementById(id);

function getKey() { return sessionStorage.getItem('apiKey') || ''; }

function showLogin(msg) {
  $('login-overlay').classList.add('open');
  if (msg) $('login-error').textContent = msg;
  setTimeout(() => $('login-key-input').focus(), 50);
}
function hideLogin() {
  $('login-overlay').classList.remove('open');
  $('login-error').textContent = '';
}

async function doLogin() {
  const key = $('login-key-input').value.trim();
  if (!key) return;
  let r;
  try {
    r = await fetch(API + '/interfaces', { headers: { 'Authorization': 'Bearer ' + key } });
  } catch (e) { $('login-error').textContent = 'Síťová chyba'; return; }
  if (r.status === 401) { $('login-error').textContent = 'Neplatný klíč'; return; }
  if (r.status === 429) { $('login-error').textContent = 'Příliš mnoho pokusů, zkus to za chvíli'; return; }
  sessionStorage.setItem('apiKey', key);
  $('login-key-input').value = '';
  hideLogin();
  loadInterfaces();
}

async function apiFetch(path, opts = {}) {
  if (!getKey()) { showLogin(); throw new Error('no key'); }
  const r = await fetch(API + path, {
    headers: { 'Authorization': 'Bearer ' + getKey(), 'Content-Type': 'application/json' },
    ...opts
  });
  if (r.status === 401) { sessionStorage.removeItem('apiKey'); showLogin('Klíč expiroval nebo byl změněn'); throw new Error('unauthorized'); }
  return r;
}

function isAuthErr(e) { return e && (e.message === 'no key' || e.message === 'unauthorized'); }

function openModal(id) { $(id).classList.add('open'); }
function closeModals() { document.querySelectorAll('.modal-overlay.open').forEach(el => el.classList.remove('open')); }

// ── Views ─────────────────────────────────────────────────────────────────

function showView(view) {
  currentView = view;
  $('view-peers').classList.toggle('hidden', view !== 'peers');
  $('view-audit').classList.toggle('hidden', view !== 'audit');
  document.querySelectorAll('[data-action="show-view"]').forEach(b =>
    b.classList.toggle('active', b.dataset.view === view));
  if (view === 'audit') loadAudit();
  else if (currentIface) loadPeers(currentIface);
}

// ── Interfaces / peers ────────────────────────────────────────────────────

async function loadInterfaces() {
  try {
    const r = await apiFetch('/interfaces');
    const data = await r.json();
    const sel = $('interface-select');
    sel.innerHTML = '';
    Object.keys(data).forEach(k => {
      const o = document.createElement('option');
      o.value = k; o.textContent = k;
      sel.appendChild(o);
    });
    if (sel.options.length > 0) { currentIface = sel.value; loadPeers(currentIface); }
  } catch (e) {}
}

function keyBadge(p) {
  if (p.has_private_key)
    return '<span class="badge badge-key" title="Privátní klíč je uložen (šifrovaně) na serveru">🔑 klíč na serveru</span>';
  if (p.key_origin === 'client')
    return '<span class="badge badge-client" title="Klíče si vygeneroval uživatel v prohlížeči – server privátní klíč nezná">🔐 klíč u klienta</span>';
  return '<span class="badge badge-nokey" title="Privátní klíč není dostupný (importovaný peer). Pošli odkaz – uživatel si vygeneruje nové klíče.">⚠ bez klíče</span>';
}

function expiryHtml(p) {
  if (!p.expires_at) return '<span class="exp-none">∞ neomezeno</span>';
  const exp = new Date(p.expires_at);
  const daysLeft = Math.ceil((exp - new Date()) / 86400000);
  const expStr = escHtml(exp.toLocaleDateString('cs'));
  if (daysLeft < 0) return `<span class="exp-expired">Expirováno<br><small>${expStr}</small></span>`;
  if (daysLeft <= 7) return `<span class="exp-soon">Za ${daysLeft}d<br><small>${expStr}</small></span>`;
  return `<span class="exp-ok">${expStr}</span>`;
}

function actionBtn(action, id, cls, label, title, enabled = true) {
  return `<button class="btn btn-sm ${cls}" data-action="${action}" data-id="${escHtml(id)}"` +
    (title ? ` title="${escHtml(title)}"` : '') + (enabled ? '' : ' disabled') + `>${label}</button>`;
}

async function loadPeers(iface) {
  currentIface = iface;
  let r;
  try { r = await apiFetch(`/interfaces/${encodeURIComponent(iface)}/peers`); } catch (e) { return; }
  const peers = await r.json();
  peersCache.clear();
  peers.forEach(p => peersCache.set(p.id, p));

  const tbody = peers.map(p => {
    const statusBadge = !p.enabled
      ? '<span class="badge badge-disabled">vypnuto</span>'
      : p.online
        ? '<span class="badge badge-online">online</span>'
        : '<span class="badge badge-offline">offline</span>';

    const handshake = p.last_handshake ? new Date(p.last_handshake).toLocaleString('cs') : '—';
    const traffic = p.rx_bytes ? formatBytes(p.rx_bytes) + ' / ' + formatBytes(p.tx_bytes) : '—';
    const notesHtml = p.notes
      ? `<div class="peer-notes" title="${escHtml(p.notes)}">${escHtml(p.notes.split('—')[0].trim())}</div>`
      : '';
    const noKey = 'Server nezná privátní klíč – použij odkaz';

    return `<tr>
      <td>
        <div class="peer-name">${escHtml(p.name)}</div>
        ${notesHtml}
      </td>
      <td><code>${escHtml(p.allowed_ips)}</code></td>
      <td>${statusBadge} ${keyBadge(p)}</td>
      <td class="cell-small">${expiryHtml(p)}</td>
      <td class="cell-muted">${escHtml(handshake)}</td>
      <td class="cell-muted">${traffic}</td>
      <td>
        <div class="actions">
          ${actionBtn('gen-token', p.id, 'btn-primary', '🔗 Odkaz', 'Jednorázový odkaz – klíče se vytvoří v prohlížeči uživatele')}
          ${actionBtn('open-email', p.id, 'btn-secondary', '📧', p.has_private_key ? 'Odeslat emailem' : noKey, p.has_private_key)}
          ${actionBtn('open-threema', p.id, 'btn-secondary', '🔒', p.has_private_key ? 'Odeslat přes Threema' : noKey, p.has_private_key)}
          ${actionBtn('open-edit', p.id, 'btn-warning', '✏️', 'Upravit')}
          ${p.enabled
            ? actionBtn('toggle-peer', p.id, 'btn-ghost', '⏸', 'Vypnout')
            : actionBtn('toggle-peer', p.id, 'btn-ghost', '▶', 'Zapnout')}
          ${actionBtn('delete-peer', p.id, 'btn-danger', '🗑', 'Smazat')}
        </div>
      </td>
    </tr>`;
  }).join('');

  $('peers-table').innerHTML = `
    <table>
      <thead><tr><th>Jméno</th><th>IP adresa</th><th>Status</th><th>Platnost</th><th>Poslední spojení</th><th>RX / TX</th><th>Akce</th></tr></thead>
      <tbody>${tbody || '<tr><td colspan="7" class="empty-row">Žádní peeři. Přidej prvního!</td></tr>'}</tbody>
    </table>`;
}

// ── Add peer ──────────────────────────────────────────────────────────────

function openAddModal() {
  ['new-peer-name', 'new-peer-notes', 'new-peer-expires', 'new-peer-pubkey'].forEach(id => $(id).value = '');
  $('add-peer-error').textContent = '';
  openModal('add-peer-modal');
  setTimeout(() => $('new-peer-name').focus(), 50);
}

async function addPeer() {
  const name = $('new-peer-name').value.trim();
  if (!name) { $('add-peer-error').textContent = 'Jméno je povinné'; return; }
  const body = { name, notes: $('new-peer-notes').value };
  const exp = $('new-peer-expires').value;
  if (exp) body.expires_at = new Date(exp).toISOString();
  const pub = $('new-peer-pubkey').value.trim();
  if (pub) body.public_key = pub;
  const btn = $('add-peer-btn');
  btn.disabled = true; btn.textContent = 'Přidávám…';
  try {
    const r = await apiFetch(`/interfaces/${encodeURIComponent(currentIface)}/peers`, { method: 'POST', body: JSON.stringify(body) });
    if (!r.ok) {
      const err = await r.json().catch(() => ({}));
      $('add-peer-error').textContent = err.error || `Chyba ${r.status}`;
      return;
    }
    closeModals();
    loadPeers(currentIface);
  } catch (e) {
    if (!isAuthErr(e)) $('add-peer-error').textContent = 'Síťová chyba';
  } finally { btn.disabled = false; btn.textContent = 'Přidat'; }
}

// ── Edit peer ─────────────────────────────────────────────────────────────

function openEditModal(id) {
  const p = peersCache.get(id);
  if (!p) return;
  $('edit-peer-id').value = id;
  $('edit-peer-name').value = p.name;
  $('edit-peer-notes').value = p.notes || '';
  $('edit-peer-error').textContent = '';
  $('rotate-keys-result').textContent = '';

  const unlimited = !p.expires_at;
  $('edit-peer-unlimited').checked = unlimited;
  const expiresInput = $('edit-peer-expires');
  expiresInput.disabled = unlimited;
  if (p.expires_at) {
    const d = new Date(p.expires_at);
    expiresInput.value = new Date(d - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
  } else {
    expiresInput.value = '';
  }
  openModal('edit-peer-modal');
  setTimeout(() => $('edit-peer-name').focus(), 50);
}

function toggleExpiry(unlimited) {
  const input = $('edit-peer-expires');
  input.disabled = unlimited;
  if (unlimited) input.value = '';
}

async function rotateKeys() {
  const id = $('edit-peer-id').value;
  if (!confirm('Opravdu obnovit klíče? Stávající konfigurace uživatele přestane fungovat.')) return;
  const btn = $('rotate-keys-btn');
  const result = $('rotate-keys-result');
  btn.disabled = true; btn.textContent = 'Obnovuji…';
  result.className = 'msg-small';
  try {
    const r = await apiFetch(`/interfaces/${encodeURIComponent(currentIface)}/peers/${encodeURIComponent(id)}/rotate-keys`, { method: 'POST' });
    if (r.ok) {
      result.classList.add('ok');
      result.textContent = '✓ Klíče obnoveny. Vygeneruj nový odkaz pro uživatele.';
      loadPeers(currentIface);
    } else {
      const err = await r.json().catch(() => ({}));
      result.classList.add('err');
      result.textContent = err.error || `Chyba ${r.status}`;
    }
  } catch (e) { result.classList.add('err'); result.textContent = 'Síťová chyba'; }
  finally { btn.disabled = false; btn.textContent = '🔄 Obnovit klíče'; }
}

async function savePeer() {
  const id = $('edit-peer-id').value;
  const name = $('edit-peer-name').value.trim();
  if (!name) { $('edit-peer-error').textContent = 'Jméno je povinné'; return; }
  const body = { name, notes: $('edit-peer-notes').value };
  const unlimited = $('edit-peer-unlimited').checked;
  const exp = $('edit-peer-expires').value;
  body.expires_at = (!unlimited && exp) ? new Date(exp).toISOString() : null;
  const btn = $('edit-peer-btn');
  btn.disabled = true; btn.textContent = 'Ukládám…';
  try {
    const r = await apiFetch(`/interfaces/${encodeURIComponent(currentIface)}/peers/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify(body) });
    if (!r.ok) {
      const err = await r.json().catch(() => ({}));
      $('edit-peer-error').textContent = err.error || `Chyba ${r.status}`;
      return;
    }
    closeModals();
    loadPeers(currentIface);
  } catch (e) {
    if (!isAuthErr(e)) $('edit-peer-error').textContent = 'Síťová chyba';
  } finally { btn.disabled = false; btn.textContent = 'Uložit'; }
}

// ── Email ─────────────────────────────────────────────────────────────────

function openEmailModal(id) {
  $('email-peer-id').value = id;
  $('email-to').value = '';
  $('email-error').textContent = '';
  $('email-success').textContent = '';
  $('email-send-btn').disabled = false;
  $('email-send-btn').textContent = '📧 Odeslat';
  openModal('email-modal');
  setTimeout(() => $('email-to').focus(), 50);
}

async function sendEmail() {
  const id = $('email-peer-id').value;
  const to = $('email-to').value.trim();
  if (!to) { $('email-error').textContent = 'Zadej emailovou adresu'; return; }
  const btn = $('email-send-btn');
  btn.disabled = true; btn.textContent = 'Odesílám…';
  $('email-error').textContent = '';
  $('email-success').textContent = '';
  try {
    const r = await apiFetch(`/interfaces/${encodeURIComponent(currentIface)}/peers/${encodeURIComponent(id)}/send/email`, {
      method: 'POST', body: JSON.stringify({ to })
    });
    if (!r.ok) {
      const err = await r.json().catch(() => ({}));
      $('email-error').textContent = err.error || `Chyba ${r.status}`;
      btn.disabled = false; btn.textContent = '📧 Odeslat';
      return;
    }
    $('email-success').textContent = `✓ Email odeslán na ${to}`;
    btn.textContent = '✓ Odesláno';
  } catch (e) {
    if (!isAuthErr(e)) $('email-error').textContent = 'Síťová chyba';
    btn.disabled = false; btn.textContent = '📧 Odeslat';
  }
}

// ── Threema ───────────────────────────────────────────────────────────────

function openThreemaModal(id) {
  $('threema-peer-id').value = id;
  $('threema-id-input').value = '';
  $('threema-error').textContent = '';
  $('threema-success').textContent = '';
  $('threema-send-btn').disabled = false;
  $('threema-send-btn').textContent = '🔒 Odeslat';
  openModal('threema-modal');
  setTimeout(() => $('threema-id-input').focus(), 50);
}

async function sendThreema() {
  const id = $('threema-peer-id').value;
  const threemaId = $('threema-id-input').value.trim().toUpperCase();
  if (!threemaId || threemaId.length !== 8) {
    $('threema-error').textContent = 'Threema ID musí mít přesně 8 znaků'; return;
  }
  const btn = $('threema-send-btn');
  btn.disabled = true; btn.textContent = 'Odesílám…';
  $('threema-error').textContent = '';
  $('threema-success').textContent = '';
  try {
    const r = await apiFetch(`/interfaces/${encodeURIComponent(currentIface)}/peers/${encodeURIComponent(id)}/send/threema`, {
      method: 'POST', body: JSON.stringify({ threema_id: threemaId })
    });
    if (!r.ok) {
      const err = await r.json().catch(() => ({}));
      $('threema-error').textContent = err.error || `Chyba ${r.status}`;
      btn.disabled = false; btn.textContent = '🔒 Odeslat';
      return;
    }
    $('threema-success').textContent = `✓ Odesláno na ${threemaId}`;
    btn.textContent = '✓ Odesláno';
  } catch (e) {
    if (!isAuthErr(e)) $('threema-error').textContent = 'Síťová chyba';
    btn.disabled = false; btn.textContent = '🔒 Odeslat';
  }
}

// ── Token ─────────────────────────────────────────────────────────────────

async function genToken(id) {
  try {
    const r = await apiFetch(`/interfaces/${encodeURIComponent(currentIface)}/peers/${encodeURIComponent(id)}/tokens`, {
      method: 'POST', body: JSON.stringify({ ttl_hours: 24 })
    });
    const data = await r.json();
    if (!r.ok) { alert(data.error || `Chyba ${r.status}`); return; }
    $('token-url').textContent = data.claim_url;
    openModal('token-modal');
  } catch (e) {}
}

function copyToken() {
  const btn = $('copy-token-btn');
  navigator.clipboard.writeText($('token-url').textContent).then(() => {
    btn.textContent = '✓ Zkopírováno';
    setTimeout(() => btn.textContent = '📋 Kopírovat', 2000);
  });
}

// ── Toggle / Delete ───────────────────────────────────────────────────────

async function togglePeer(id) {
  const p = peersCache.get(id);
  if (!p) return;
  try {
    await apiFetch(`/interfaces/${encodeURIComponent(currentIface)}/peers/${encodeURIComponent(id)}/${p.enabled ? 'disable' : 'enable'}`, { method: 'POST' });
    loadPeers(currentIface);
  } catch (e) {}
}

async function deletePeer(id) {
  const name = (peersCache.get(id) || {}).name || id;
  if (!confirm(`Opravdu smazat "${name}"?\nTato operace je nevratná — klíče budou zrušeny.`)) return;
  try {
    await apiFetch(`/interfaces/${encodeURIComponent(currentIface)}/peers/${encodeURIComponent(id)}`, { method: 'DELETE' });
    loadPeers(currentIface);
  } catch (e) {}
}

// ── Audit log ─────────────────────────────────────────────────────────────

async function loadAudit() {
  let r;
  try { r = await apiFetch('/audit?limit=200'); } catch (e) { return; }
  const data = await r.json().catch(() => ({}));
  if (!r.ok) { $('audit-table').textContent = data.error || `Chyba ${r.status}`; return; }

  const st = $('audit-status');
  const v = data.verify || {};
  st.className = 'audit-status ' + (v.ok ? 'ok' : 'err');
  st.textContent = v.ok
    ? `✓ Řetězec neporušen (${v.entries} záznamů)`
    : `✗ Řetězec porušen u záznamu #${v.bad_seq}: ${v.error}`;

  const rows = (data.entries || []).map(e => {
    const target = [e.iface, e.peer_name || e.peer_id].filter(Boolean).join(' / ');
    const details = e.details ? JSON.stringify(e.details) : '';
    return `<tr>
      <td>${e.seq}</td>
      <td>${escHtml(new Date(e.time).toLocaleString('cs'))}</td>
      <td>${escHtml(e.actor)}${e.ip ? '<br><small class="muted">' + escHtml(e.ip) + '</small>' : ''}</td>
      <td><strong>${escHtml(e.action)}</strong>${e.outcome && e.outcome !== 'ok' ? ' <span class="badge badge-offline">' + escHtml(e.outcome) + '</span>' : ''}</td>
      <td>${escHtml(target)}</td>
      <td><code>${escHtml(details)}</code></td>
    </tr>`;
  }).join('');
  $('audit-table').innerHTML = `
    <table class="audit-table">
      <thead><tr><th>#</th><th>Čas</th><th>Kdo</th><th>Akce</th><th>Cíl</th><th>Detail</th></tr></thead>
      <tbody>${rows || '<tr><td colspan="6" class="empty-row">Zatím žádné záznamy.</td></tr>'}</tbody>
    </table>`;
}

// ── Utils ─────────────────────────────────────────────────────────────────

function formatBytes(b) {
  if (b < 1024) return b + ' B';
  if (b < 1048576) return (b / 1024).toFixed(1) + ' KB';
  if (b < 1073741824) return (b / 1048576).toFixed(1) + ' MB';
  return (b / 1073741824).toFixed(2) + ' GB';
}

function escHtml(s) {
  return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

// ── Event wiring ──────────────────────────────────────────────────────────

const actions = {
  'login': () => doLogin(),
  'show-view': el => showView(el.dataset.view),
  'open-add': () => openAddModal(),
  'add-peer': () => addPeer(),
  'close-modal': () => closeModals(),
  'save-peer': () => savePeer(),
  'rotate-keys': () => rotateKeys(),
  'send-email': () => sendEmail(),
  'send-threema': () => sendThreema(),
  'copy-token': () => copyToken(),
  'gen-token': el => genToken(el.dataset.id),
  'open-email': el => openEmailModal(el.dataset.id),
  'open-threema': el => openThreemaModal(el.dataset.id),
  'open-edit': el => openEditModal(el.dataset.id),
  'toggle-peer': el => togglePeer(el.dataset.id),
  'delete-peer': el => deletePeer(el.dataset.id),
};

document.addEventListener('DOMContentLoaded', () => {
  document.addEventListener('click', e => {
    const el = e.target.closest('[data-action]');
    if (el && !el.disabled && actions[el.dataset.action]) {
      actions[el.dataset.action](el);
      return;
    }
    // Close modals on overlay click.
    if (e.target.classList && e.target.classList.contains('modal-overlay')) e.target.classList.remove('open');
  });
  document.addEventListener('keydown', e => {
    if (e.key === 'Enter' && $('login-overlay').classList.contains('open')) doLogin();
    if (e.key === 'Escape') closeModals();
  });
  $('interface-select').addEventListener('change', e => loadPeers(e.target.value));
  $('edit-peer-unlimited').addEventListener('change', e => toggleExpiry(e.target.checked));

  if (getKey()) { loadInterfaces(); } else { showLogin(); }
  setInterval(() => {
    if (!getKey()) return;
    if (currentView === 'audit') loadAudit();
    else if (currentIface) loadPeers(currentIface);
  }, 30000);
});
