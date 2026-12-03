'use strict';
// Área administrativa da VulnPlatform. Sem dependências; o token fica só em sessionStorage.
const $ = (selector) => document.querySelector(selector);
const state = { token: sessionStorage.getItem('vp.token'), refresh: sessionStorage.getItem('vp.refresh'),
  asset: null, offset: 0, limit: 25 };

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key === 'class') node.className = value;
    else if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value);
  }
  for (const child of children) node.append(child instanceof Node ? child : document.createTextNode(child ?? ''));
  return node;
}

function message(text, error = false) {
  const target = $('#message');
  target.textContent = text;
  target.className = error ? 'error' : '';
}

function claims(token) {
  try { return JSON.parse(atob(token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/'))); } catch { return {}; }
}

async function api(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (state.token) headers.Authorization = `Bearer ${state.token}`;
  if (options.json !== undefined) { headers['Content-Type'] = 'application/json'; options.body = JSON.stringify(options.json); }
  let response = await fetch(path, { ...options, headers });
  if (response.status === 401 && state.refresh && !options.retried) {
    if (await refresh()) return api(path, { ...options, retried: true });
  }
  if (response.status === 401 && state.token) { logout(); throw new Error('Sessão expirada.'); }
  const text = await response.text();
  const body = text ? (() => { try { return JSON.parse(text); } catch { return text; } })() : null;
  if (!response.ok) {
    const detail = body?.errors ? (Array.isArray(body.errors) ? body.errors.join('\n') : JSON.stringify(body.errors))
      : body?.detail || body?.title || body || response.statusText;
    throw new Error(`${response.status}: ${detail}`);
  }
  return body;
}

async function refresh() {
  const response = await fetch('/auth/refresh', { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ refreshToken: state.refresh }) });
  if (!response.ok) return false;
  setSession(await response.json());
  return true;
}

function setSession(auth) {
  state.token = auth.accessToken; state.refresh = auth.refreshToken || null;
  sessionStorage.setItem('vp.token', state.token);
  if (state.refresh) sessionStorage.setItem('vp.refresh', state.refresh); else sessionStorage.removeItem('vp.refresh');
}

function logout() {
  state.token = state.refresh = null;
  sessionStorage.clear();
  render();
}

function scoreBadge(score) {
  const level = score >= 80 ? 'crit' : score >= 60 ? 'high' : score >= 40 ? 'med' : 'low';
  return el('span', { class: `score ${level}` }, String(score));
}

function show(view) {
  for (const id of ['login', 'dashboard', 'assets', 'findings']) $(`#${id}`).hidden = id !== view;
  document.querySelectorAll('#nav button').forEach((b) => b.classList.toggle('active', b.dataset.view === view));
  message('');
  ({ dashboard: loadDashboard, assets: loadAssets, findings: loadFindings })[view]?.().catch((e) => message(e.message, true));
}

function render() {
  const logged = Boolean(state.token);
  $('#nav').hidden = $('#logout').hidden = !logged;
  if (!logged) { $('#who').textContent = ''; show('login'); return; }
  const c = claims(state.token);
  const roles = [].concat(c.role || c.roles || []);
  document.body.classList.toggle('viewer', !roles.some((r) => r === 'Administrador' || r === 'Analista'));
  $('#who').textContent = c.sub === 'admin' ? 'Administrador' : `tenant ${c.tid || '?'} · ${roles.join(', ') || 'sem perfil'}`;
  show('dashboard');
}

async function loadDashboard() {
  const k = await api('/api/dashboard/kpis');
  const tiles = [['Ativos', k.totalAssets], ['Expostos à internet', k.internetExposedAssets],
    ['Achados abertos', k.openFindings], ['Críticos (≥80)', k.criticalFindings], ['Altos (60–79)', k.highFindings],
    ['Médios (40–59)', k.mediumFindings], ['Baixos (<40)', k.lowFindings], ['No KEV', k.kevFindings],
    ['Risco médio', k.averageRiskScore], ['Ativos afetados', k.assetsWithOpenFindings]];
  $('#kpis').replaceChildren(...tiles.map(([label, value]) => el('div', { class: 'tile' }, el('b', {}, String(value)), el('span', {}, label))));
  $('#top').replaceChildren(...(k.topCves.length ? k.topCves.map((c) => el('tr', {},
    el('td', {}, c.cveId), el('td', {}, String(c.affectedAssets)), el('td', {}, scoreBadge(c.maxRiskScore)), el('td', {}, c.inKev ? 'sim' : '')))
    : [el('tr', {}, el('td', { colspan: '4', class: 'muted' }, 'Nenhum achado aberto.'))]));
}

async function loadAssets() {
  const assets = await api('/api/assets');
  $('#asset-rows').replaceChildren(...(assets.length ? assets.map((a) => el('tr', { class: state.asset?.id === a.id ? 'selected' : '' },
    el('td', {}, a.name), el('td', {}, a.hostName || ''), el('td', {}, a.ipAddress || ''), el('td', {}, String(a.criticality)),
    el('td', {}, a.internetExposed ? 'sim' : ''), el('td', {}, a.dataSensitive ? 'sim' : ''),
    el('td', {}, el('button', { onclick: () => selectAsset(a) }, 'Software'), ' ',
      el('button', { class: 'danger writer-cell', onclick: () => deleteAsset(a) }, 'Excluir'))))
    : [el('tr', {}, el('td', { colspan: '7', class: 'muted' }, 'Nenhum ativo.'))]));
  if (state.asset && !assets.some((a) => a.id === state.asset.id)) { state.asset = null; $('#software').hidden = true; }
}

async function selectAsset(asset) {
  state.asset = asset;
  $('#software').hidden = false;
  $('#software-asset').textContent = asset.name;
  await loadAssets();
  const items = await api(`/api/assets/${asset.id}/software`);
  $('#software-rows').replaceChildren(...(items.length ? items.map((s) => el('tr', {},
    el('td', {}, s.vendor), el('td', {}, s.product), el('td', {}, s.version),
    el('td', {}, el('button', { class: 'danger writer-cell', onclick: async () => {
      await api(`/api/assets/${asset.id}/software/${s.id}`, { method: 'DELETE' }); await selectAsset(asset);
    } }, 'Remover'))))
    : [el('tr', {}, el('td', { colspan: '4', class: 'muted' }, 'Nenhum software.'))]));
}

async function deleteAsset(asset) {
  if (!confirm(`Excluir o ativo "${asset.name}" e seus achados?`)) return;
  await api(`/api/assets/${asset.id}`, { method: 'DELETE' });
  message('Ativo excluído.');
  await loadAssets();
}

async function loadFindings() {
  const form = new FormData($('#finding-filter'));
  const params = new URLSearchParams({ limit: state.limit, offset: state.offset });
  if (form.get('status')) params.set('status', form.get('status'));
  if (form.get('minScore')) params.set('minScore', form.get('minScore'));
  const page = await api(`/api/findings?${params}`);
  $('#finding-rows').replaceChildren(...(page.items.length ? page.items.map((f) => el('tr', {},
    el('td', {}, scoreBadge(f.riskScore)),
    el('td', { title: f.description || '' }, f.cveId),
    el('td', {}, f.assetName),
    el('td', {}, `${f.vendor} ${f.product} ${f.version}`),
    el('td', {}, f.cvssScore == null ? '' : `${f.cvssScore} ${f.severity || ''}`),
    el('td', {}, f.inKev ? (f.knownRansomware ? 'sim · ransomware' : 'sim') : ''),
    el('td', { title: f.statusNote || '' }, f.status),
    el('td', { class: 'writer-cell' }, triageSelect(f))))
    : [el('tr', {}, el('td', { colspan: '8', class: 'muted' }, 'Nenhum achado. O worker-risk recalcula a cada 15 min.'))]));
  const last = Math.min(page.offset + page.limit, page.total);
  $('#page').textContent = page.total ? `${page.offset + 1}–${last} de ${page.total}` : '';
  $('#prev').disabled = page.offset === 0;
  $('#next').disabled = last >= page.total;
}

function triageSelect(finding) {
  const select = el('select', { 'aria-label': 'Triagem' }, el('option', { value: '' }, 'Triagem…'),
    ...['Open', 'Accepted', 'FalsePositive'].filter((s) => s !== finding.status).map((s) => el('option', { value: s }, s)));
  select.addEventListener('change', async () => {
    const status = select.value;
    if (!status) return;
    let note = null;
    if (status !== 'Open') {
      note = prompt('Justificativa (obrigatória):');
      if (!note) { select.value = ''; return; }
    }
    try {
      await api(`/api/findings/${finding.id}/status`, { method: 'PATCH', json: { status, note } });
      message(`${finding.cveId}: ${status}`);
      await loadFindings();
    } catch (e) { message(e.message, true); }
  });
  return select;
}

function formObject(form) {
  const data = Object.fromEntries(new FormData(form));
  for (const box of form.querySelectorAll('input[type=checkbox]')) data[box.name] = box.checked;
  return data;
}

function bind() {
  document.querySelectorAll('#nav button').forEach((b) => b.addEventListener('click', () => show(b.dataset.view)));
  $('#logout').addEventListener('click', logout);

  $('#dev-login').addEventListener('submit', async (event) => {
    event.preventDefault();
    const form = new FormData(event.target);
    try {
      setSession(await api('/auth/dev/token', { method: 'POST', json: { tenantId: form.get('tenant'), role: form.get('role') } }));
      render();
    } catch (e) { message(e.message, true); }
  });

  $('#key-login').addEventListener('submit', async (event) => {
    event.preventDefault();
    const key = new FormData(event.target).get('key');
    try {
      setSession(await api('/auth/admin', { method: 'POST', json: { key } }));
      event.target.reset();
      render();
    } catch (e) { message(e.message.startsWith('429') ? 'Muitas tentativas. Aguarde alguns minutos.' : 'Chave inválida.', true); }
  });

  $('#asset-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const data = formObject(event.target);
    data.criticality = Number(data.criticality);
    try {
      await api('/api/assets', { method: 'POST', json: data });
      event.target.reset();
      message('Ativo criado.');
      await loadAssets();
    } catch (e) { message(e.message, true); }
  });

  $('#import-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const file = new FormData(event.target).get('file');
    try {
      const result = await api('/api/assets/import', { method: 'POST', body: await file.text(), headers: { 'Content-Type': 'text/csv' } });
      message(`${result.imported} ativos importados.`);
      event.target.reset();
      await loadAssets();
    } catch (e) { message(e.message, true); }
  });

  $('#software-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    try {
      await api(`/api/assets/${state.asset.id}/software`, { method: 'POST', json: formObject(event.target) });
      event.target.reset();
      message('Software adicionado. Achados aparecem após a próxima execução do worker-risk.');
      await selectAsset(state.asset);
    } catch (e) { message(e.message, true); }
  });

  $('#finding-filter').addEventListener('submit', (event) => { event.preventDefault(); state.offset = 0; loadFindings().catch((e) => message(e.message, true)); });
  $('#prev').addEventListener('click', () => { state.offset = Math.max(0, state.offset - state.limit); loadFindings(); });
  $('#next').addEventListener('click', () => { state.offset += state.limit; loadFindings(); });
}

async function init() {
  bind();
  try {
    const info = await (await fetch('/api/info')).json();
    $('#dev-login').hidden = !info.devLogin;
    $('#key-login').hidden = !info.adminLogin;
    $('#no-admin').hidden = info.adminLogin || info.devLogin;
  } catch { /* API indisponível: mantém só o login por token */ }
  render();
}

init();
