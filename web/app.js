'use strict';

const ICONS = {
  website: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><rect x="3.5" y="4.5" width="17" height="15" rx="3"/><path d="M3.5 9h17"/><circle cx="6.6" cy="6.8" r=".6" fill="currentColor" stroke="none"/><circle cx="8.8" cy="6.8" r=".6" fill="currentColor" stroke="none"/></svg>',
  pdf: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M6.5 3.5h7l4 4v13h-11z"/><path d="M13.5 3.5v4h4"/><path d="M9.2 12.2h5.6M9.2 15.6h4"/></svg>',
  artifact: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M9 8.5L5 12l4 3.5M15 8.5l4 3.5-4 3.5M13.4 6.5l-2.8 11"/></svg>',
  close: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><path d="M6.5 6.5l11 11M17.5 6.5l-11 11"/></svg>'
};

const state = {
  items: [],
  sig: '',
  loaded: false,
  filter: 'all',
  pending: null,
  node: '',
  domain: ''
};

const tabsEl = document.getElementById('tabs');
const emptyEl = document.getElementById('empty');
const countEl = document.getElementById('count');
const nodeEl = document.getElementById('node');
const nodePill = document.getElementById('node-pill');
const backdrop = document.getElementById('backdrop');
const dialogTitle = document.getElementById('dialog-title');
const dialogBody = document.getElementById('dialog-body');
const confirmBtn = document.getElementById('confirm');
const cancelBtn = document.getElementById('cancel');
const toastEl = document.getElementById('toast');
const toastText = document.getElementById('toast-text');
let toastTimer = null;

function el(tag, className, text) {
  const e = document.createElement(tag);
  if (className) e.className = className;
  if (text !== undefined) e.textContent = text;
  return e;
}

function showToast(message) {
  toastText.textContent = message;
  toastEl.classList.add('is-shown');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toastEl.classList.remove('is-shown'), 2400);
}

function countKind(kind) {
  return state.items.filter(i => i.kind === kind).length;
}

function visibleItems() {
  return state.filter === 'all' ? state.items : state.items.filter(i => i.kind === state.filter);
}

function renderFilters() {
  document.querySelectorAll('.filter').forEach(btn => {
    const f = btn.dataset.filter;
    const active = f === state.filter;
    btn.classList.toggle('is-active', active);
    btn.setAttribute('aria-selected', active ? 'true' : 'false');
    const n = f === 'all' ? state.items.length : countKind(f);
    btn.querySelector('.n').textContent = n;
  });
}

function render() {
  countEl.textContent = state.items.length;
  emptyEl.classList.toggle('is-visible', state.loaded && state.items.length === 0);
  tabsEl.classList.toggle('is-empty', state.items.length === 0);
  renderFilters();

  tabsEl.replaceChildren();
  for (const item of visibleItems()) {
    const card = el('article', 'tab');

    const link = el('a', 'tab-link');
    link.href = item.url;
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    link.setAttribute('aria-label', 'Open ' + item.title);
    card.appendChild(link);

    const head = el('div', 'tab-head');
    const glyph = el('span', 'glyph');
    glyph.innerHTML = ICONS[item.kind] || ICONS.artifact;
    head.appendChild(glyph);
    head.appendChild(el('h2', 'tab-title', item.title));

    const close = el('button', 'close');
    close.type = 'button';
    close.setAttribute('aria-label', 'Stop ' + item.title);
    close.innerHTML = ICONS.close;
    close.addEventListener('click', ev => {
      ev.preventDefault();
      ev.stopPropagation();
      openDialog(item);
    });
    head.appendChild(close);
    card.appendChild(head);

    const foot = el('div', 'tab-foot');
    foot.appendChild(el('span', 'url', item.displayUrl || item.url));
    const tagClass = item.tag === 'Tailscale Serve' ? 'tag serve' : item.tag === 'Funnel' ? 'tag funnel' : 'tag';
    foot.appendChild(el('span', tagClass, item.tag));
    card.appendChild(foot);

    tabsEl.appendChild(card);
  }
}

function openDialog(item) {
  state.pending = item;
  const remove = item.stopLabel === 'Remove share';
  dialogTitle.textContent = remove ? 'Remove this share?' : 'Stop this service?';
  dialogBody.textContent = item.stopText || '';
  confirmBtn.textContent = item.stopLabel || 'Stop service';
  confirmBtn.disabled = false;
  backdrop.classList.add('is-open');
  cancelBtn.focus();
}

function closeDialog() {
  state.pending = null;
  confirmBtn.disabled = false;
  backdrop.classList.remove('is-open');
}

function removeLocally(id) {
  state.items = state.items.filter(i => i.id !== id);
  state.sig = JSON.stringify(state.items);
  render();
}

async function confirmStop() {
  const item = state.pending;
  if (!item) return;
  confirmBtn.disabled = true;
  try {
    const res = await fetch('/api/stop', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Tailpages': '1' },
      body: JSON.stringify({ id: item.id })
    });
    if (res.status === 409) {
      closeDialog();
      showToast('Something changed. Try again.');
      await refresh(true);
      return;
    }
    if (!res.ok) throw new Error('stop failed');
    const data = await res.json().catch(() => ({}));
    closeDialog();
    removeLocally(item.id);
    showToast(item.stopLabel === 'Remove share' ? 'Removed.' : data.status === 'gone' ? 'Already gone.' : 'Stopped.');
    setTimeout(() => refresh(true), 450);
  } catch (err) {
    showToast('Could not stop it.');
    confirmBtn.disabled = false;
  }
}

async function refresh(force) {
  try {
    const res = await fetch('/api/items', { headers: { Accept: 'application/json' } });
    if (!res.ok) return;
    const data = await res.json();
    state.node = data.node || '';
    state.domain = data.domain || '';
    if (state.node) nodeEl.textContent = state.node;
    if (state.domain) nodePill.title = state.domain;
    const items = Array.isArray(data.items) ? data.items : [];
    const sig = JSON.stringify(items);
    if (force || sig !== state.sig) {
      state.items = items;
      state.sig = sig;
      state.loaded = true;
      render();
    } else if (!state.loaded) {
      state.loaded = true;
      render();
    }
  } catch (err) {
    // Keep the last known list; the next poll will retry.
  }
}

document.querySelectorAll('.filter').forEach(btn => {
  btn.addEventListener('click', () => {
    state.filter = btn.dataset.filter;
    render();
  });
});
cancelBtn.addEventListener('click', closeDialog);
confirmBtn.addEventListener('click', confirmStop);
backdrop.addEventListener('click', ev => { if (ev.target === backdrop) closeDialog(); });
document.addEventListener('keydown', ev => {
  if (ev.key === 'Escape' && backdrop.classList.contains('is-open')) closeDialog();
});
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'visible') refresh();
});

refresh();
setInterval(() => {
  if (document.visibilityState === 'visible') refresh();
}, 3000);
