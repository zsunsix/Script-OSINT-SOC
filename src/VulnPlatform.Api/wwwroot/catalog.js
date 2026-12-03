'use strict';
// Consulta pública do catálogo (sem login). Estado da busca fica na URL para links compartilháveis.
const $ = (selector) => document.querySelector(selector);
const LIMIT = 25;
let offset = 0;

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

async function getJson(path) {
  const response = await fetch(path);
  if (response.status === 429) throw new Error('Muitas consultas. Aguarde um minuto.');
  const body = await response.json().catch(() => null);
  if (!response.ok) throw new Error(body?.detail || body?.title || `Erro ${response.status}`);
  return body;
}

function message(text) { $('#message').textContent = text; $('#message').className = text ? 'error' : ''; }

const fmtDate = (value) => value ? new Date(value).toLocaleDateString('pt-BR', { timeZone: 'UTC' }) : '';
const fmtDateTime = (value) => value ? new Date(value).toLocaleString('pt-BR') : 'ainda não sincronizado';
const truncate = (text, size) => !text ? '' : text.length > size ? `${text.slice(0, size)}…` : text;

function cvssBadge(score, severity) {
  if (score == null) return el('span', { class: 'muted' }, '—');
  const level = { CRITICAL: 'crit', HIGH: 'high', MEDIUM: 'med' }[severity] || 'low';
  return el('span', { class: `score ${level}`, title: severity || '' }, Number(score).toFixed(1));
}

function kevBadge(inKev, ransomware) {
  if (!inKev) return '';
  return el('span', { class: 'tag', title: 'Explorada ativamente (CISA KEV)' }, ransomware ? 'KEV · ransomware' : 'KEV');
}

async function loadStats() {
  try {
    const s = await getJson('/api/catalog/stats');
    const tiles = [['CVEs no catálogo', s.totalCves.toLocaleString('pt-BR')], ['Críticas', s.criticalCves.toLocaleString('pt-BR')],
      ['Exploradas ativamente (KEV)', s.kevEntries.toLocaleString('pt-BR')]];
    $('#stats').replaceChildren(...tiles.map(([label, value]) => el('div', { class: 'tile' }, el('b', {}, value), el('span', {}, label))));
    $('#sync').textContent = `NVD: ${s.nvdFullLoadInProgress ? 'carga inicial em andamento' : fmtDateTime(s.nvdLastSync)} · KEV: ${fmtDateTime(s.kevLastSync)}`;
  } catch (e) { message(e.message); }
}

function readForm() {
  const form = new FormData($('#search'));
  const params = new URLSearchParams();
  for (const name of ['q', 'vendor', 'product', 'severity', 'sort']) {
    const value = (form.get(name) || '').trim();
    if (value && !(name === 'sort' && value === 'recent')) params.set(name, value);
  }
  if (form.get('kev')) params.set('kev', 'true');
  return params;
}

function writeForm(params) {
  const form = $('#search');
  for (const name of ['q', 'vendor', 'product', 'severity']) form.elements[name].value = params.get(name) || '';
  form.elements.sort.value = params.get('sort') || 'recent';
  form.elements.kev.checked = params.get('kev') === 'true';
  offset = Math.max(0, Number(params.get('offset')) || 0);
}

async function search(push = true) {
  const params = readForm();
  if (offset) params.set('offset', offset);
  if (push) history.pushState(null, '', params.toString() ? `?${params}` : location.pathname);
  params.set('limit', LIMIT);
  message('');
  try {
    const page = await getJson(`/api/catalog/cves?${params}`);
    $('#rows').replaceChildren(...(page.items.length ? page.items.map((c) => el('tr', {},
      el('td', { class: 'nowrap' }, el('a', { href: `?cve=${c.cveId}`, onclick: (e) => { e.preventDefault(); openCve(c.cveId); } }, c.cveId)),
      el('td', {}, cvssBadge(c.cvssScore, c.severity)),
      el('td', {}, kevBadge(c.inKev, c.knownRansomware)),
      el('td', { class: 'nowrap' }, fmtDate(c.publishedAt)),
      el('td', {}, truncate(c.description, 220))))
      : [el('tr', {}, el('td', { colspan: '5', class: 'muted' }, 'Nenhuma vulnerabilidade encontrada.'))]));
    const last = Math.min(page.offset + page.limit, page.total);
    $('#page').textContent = page.total ? `${(page.offset + 1).toLocaleString('pt-BR')}–${last.toLocaleString('pt-BR')} de ${page.total.toLocaleString('pt-BR')}` : '';
    $('#prev').disabled = page.offset === 0;
    $('#next').disabled = last >= page.total || page.offset + LIMIT > 10000;
  } catch (e) { message(e.message); }
}

function range(a) {
  if (a.version !== '*' && a.version !== '-') return a.version;
  const parts = [];
  if (a.versionStartIncluding) parts.push(`≥ ${a.versionStartIncluding}`);
  if (a.versionStartExcluding) parts.push(`> ${a.versionStartExcluding}`);
  if (a.versionEndIncluding) parts.push(`≤ ${a.versionEndIncluding}`);
  if (a.versionEndExcluding) parts.push(`< ${a.versionEndExcluding}`);
  return parts.length ? parts.join(' e ') : 'todas as versões';
}

async function openCve(id, push = true) {
  try {
    const c = await getJson(`/api/catalog/cves/${encodeURIComponent(id)}`);
    if (push) history.pushState({ cve: id }, '', `?cve=${id}`);
    const kev = c.kev ? el('div', { class: 'callout' },
      el('strong', {}, 'Explorada ativamente (CISA KEV). '),
      `Adicionada em ${fmtDate(c.kev.dateAdded)}; prazo federal de correção ${fmtDate(c.kev.dueDate)}.`,
      c.kev.knownRansomware ? ' Usada em campanhas de ransomware.' : '') : '';
    const kinds = { a: 'aplicação', o: 'sistema operacional', h: 'hardware' };
    $('#detail-body').replaceChildren(
      el('h2', {}, c.cveId, ' ', cvssBadge(c.cvssScore, c.severity)),
      el('p', { class: 'muted small' }, `Publicada ${fmtDate(c.publishedAt)} · atualizada ${fmtDate(c.lastModifiedAt)}`,
        c.exploitReference ? ' · há exploit público referenciado' : ''),
      kev,
      el('p', {}, c.description || 'Sem descrição.'),
      c.cvssVector ? el('p', { class: 'small' }, el('code', {}, c.cvssVector)) : '',
      el('h3', {}, 'Produtos afetados'),
      c.affected.length ? el('table', {}, el('thead', {}, el('tr', {}, el('th', {}, 'Fabricante'), el('th', {}, 'Produto'), el('th', {}, 'Tipo'), el('th', {}, 'Versões'))),
        el('tbody', {}, ...c.affected.map((a) => el('tr', {}, el('td', {}, a.vendor), el('td', {}, a.product), el('td', {}, kinds[a.part] || a.part), el('td', {}, range(a))))))
        : el('p', { class: 'muted' }, 'Ainda sem configuração de produtos no NVD.'),
      el('p', { class: 'small' }, el('a', { href: `https://nvd.nist.gov/vuln/detail/${c.cveId}`, target: '_blank', rel: 'noopener noreferrer' }, 'Ver no NVD ↗')));
    if (!$('#detail').open) $('#detail').showModal();
  } catch (e) { message(e.message); }
}

function route() {
  const params = new URLSearchParams(location.search);
  const cve = params.get('cve');
  if (cve) { openCve(cve, false); return; }
  if ($('#detail').open) $('#detail').close();
  writeForm(params);
  search(false);
}

$('#search').addEventListener('submit', (event) => { event.preventDefault(); offset = 0; search(); });
$('#prev').addEventListener('click', () => { offset = Math.max(0, offset - LIMIT); search(); });
$('#next').addEventListener('click', () => { offset += LIMIT; search(); });
$('#detail').addEventListener('close', () => { if (new URLSearchParams(location.search).has('cve')) history.back(); });
window.addEventListener('popstate', route);

loadStats();
const initial = new URLSearchParams(location.search);
if (initial.has('cve')) { writeForm(new URLSearchParams()); search(false); }
route();
