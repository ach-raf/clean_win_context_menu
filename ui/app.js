// Context Menu Manager — plain JS, no build step.
// All data reaches the DOM via textContent (registry strings are untrusted).
(() => {
  'use strict';

  const tauri = window.__TAURI__;
  if (!tauri || !tauri.core || !tauri.core.invoke) {
    document.getElementById('subtitle').textContent =
      'This page must run inside the desktop app.';
    return;
  }
  const { invoke } = tauri.core;

  const $ = (id) => document.getElementById(id);
  const listEl = $('list');
  const subtitleEl = $('subtitle');
  const statusLine = $('statusLine');
  const countLine = $('countLine');
  const searchEl = $('search');
  const loadingEl = $('loading');
  const errorBanner = $('errorBanner');
  const scopeChipsEl = $('scopeChips');
  const kindChipsEl = $('kindChips');
  const statusChipsEl = $('statusChips');

  const state = {
    entries: [],
    warnings: [],
    blockedUserCount: 0,
    blockedMachineCount: 0,
    filter: { q: '', scope: 'all', kind: 'all', status: 'all' },
    busy: false,
  };

  const STATUS = {
    on: { label: 'On menu', cls: 'on' },
    off_user: { label: 'Hidden — restorable', cls: 'off' },
    off_machine: { label: 'Hidden (machine)', cls: 'machine' },
    broken: { label: 'Broken entry', cls: 'broken' },
  };

  const KIND = { handler: 'Extension (DLL)', verb: 'Menu item' };

  const el = (tag, cls, text) => {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  };

  function setStatus(msg, kind) {
    statusLine.textContent = msg;
    statusLine.className = kind || '';
  }

  function showError(text) {
    errorBanner.textContent = String(text);
    errorBanner.classList.remove('hidden');
  }

  function clearError() {
    errorBanner.textContent = '';
    errorBanner.classList.add('hidden');
  }

  // ---------- data ----------

  async function refresh() {
    try {
      const result = await invoke('scan_entries');
      state.entries = result.entries || [];
      state.warnings = result.warnings || [];
      state.blockedUserCount = result.blockedUserCount || 0;
      state.blockedMachineCount = result.blockedMachineCount || 0;
      if (state.warnings.length) {
        setStatus(`${state.warnings.length} registry key(s) could not be read — see the log.`, 'err');
      }
      render();
    } catch (err) {
      showError(err);
      setStatus('Scan failed.', 'err');
    } finally {
      loadingEl.classList.add('hidden');
    }
  }

  function matches(e) {
    const f = state.filter;
    if (f.scope !== 'all' && !(e.scopes || []).includes(f.scope)) return false;
    if (f.kind !== 'all' && e.kind !== f.kind) return false;
    if (f.status === 'on' && e.state !== 'on') return false;
    if (f.status === 'off' && !(e.state === 'off_user' || e.state === 'off_machine')) return false;
    if (f.q) {
      const hay = [e.name, e.clsid, e.dll, e.command, (e.scopes || []).join(' '), e.note]
        .filter(Boolean).join(' ').toLowerCase();
      if (!hay.includes(f.q)) return false;
    }
    return true;
  }

  // ---------- rendering ----------

  function makeChip(label, active, onClick, count) {
    const chip = el('button', 'chip' + (active ? ' active' : ''));
    chip.append(document.createTextNode(label));
    if (count !== undefined) chip.append(el('span', 'n', String(count)));
    chip.addEventListener('click', onClick);
    return chip;
  }

  function renderChips() {
    // scopes present in the data, in backend (scope) order
    const seen = new Set();
    const scopes = [];
    for (const e of state.entries) {
      const label = (e.scopes && e.scopes[0]) || '';
      if (label && !seen.has(label)) { seen.add(label); scopes.push(label); }
    }
    const countFor = (label) =>
      state.entries.filter((e) => label === 'all' || (e.scopes || []).includes(label)).length;

    scopeChipsEl.replaceChildren();
    scopeChipsEl.append(
      makeChip('All targets', state.filter.scope === 'all', () => { state.filter.scope = 'all'; render(); }, state.entries.length),
    );
    for (const s of scopes) {
      scopeChipsEl.append(
        makeChip(s, state.filter.scope === s, () => { state.filter.scope = s; render(); }, countFor(s)),
      );
    }

    const kinds = [
      ['all', 'All kinds'],
      ['handler', 'Extensions'],
      ['verb', 'Menu items'],
    ];
    kindChipsEl.replaceChildren();
    for (const [value, label] of kinds) {
      const n = value === 'all'
        ? state.entries.length
        : state.entries.filter((e) => e.kind === value).length;
      kindChipsEl.append(
        makeChip(label, state.filter.kind === value, () => { state.filter.kind = value; render(); }, n),
      );
    }

    const statuses = [
      ['all', 'All'],
      ['on', 'On menu'],
      ['off', 'Hidden'],
    ];
    statusChipsEl.replaceChildren();
    for (const [value, label] of statuses) {
      const n = value === 'all'
        ? state.entries.length
        : state.entries.filter((e) => value === 'on'
          ? e.state === 'on'
          : e.state === 'off_user' || e.state === 'off_machine').length;
      statusChipsEl.append(
        makeChip(label, state.filter.status === value, () => { state.filter.status = value; render(); }, n),
      );
    }
  }

  function buildRow(e) {
    const st = STATUS[e.state] || STATUS.broken;
    const row = el('div', 'row ' + st.cls);

    const dot = el('span', 'dot');
    dot.title = st.label;

    const main = el('div', 'main');
    const line1 = el('div', 'line1');
    line1.append(el('span', 'name', e.name));
    const kindLabel = KIND[e.kind];
    if (kindLabel) line1.append(el('span', 'badge', kindLabel));
    line1.append(el('span', 'badge', e.source));
    main.append(line1);

    const metaText = e.kind === 'handler'
      ? (e.dll || e.clsid || '')
      : (e.command || '');
    const tooltip = [
      e.clsid && 'CLSID: ' + e.clsid,
      e.dll && 'DLL: ' + e.dll,
      e.command && 'Command: ' + e.command,
      e.note,
    ].filter(Boolean).join('\n');
    if (metaText || e.note) {
      const line2 = el('div', 'line2');
      if (metaText) {
        const code = el('code', 'meta', metaText);
        code.title = tooltip;
        line2.append(code);
      }
      if (e.note) line2.append(el('span', 'note', e.note));
      main.append(line2);
    }

    const line3 = el('div', 'line3');
    for (const s of e.scopes || []) line3.append(el('span', 'scope-tag', s));
    main.append(line3);

    const right = el('div', 'right');
    right.append(el('span', 'pill ' + st.cls, st.label));
    const action = e.state === 'on'
      ? { label: 'Hide', enable: false, cls: 'danger' }
      : e.state === 'off_user'
        ? { label: 'Restore', enable: true, cls: 'ok' }
        : null;
    if (action) {
      const btn = el('button', 'btn ' + action.cls, action.label);
      btn.disabled = state.busy;
      btn.title = action.enable
        ? 'Remove this entry from the hidden list (backup saved first)'
        : 'Hide this entry everywhere on this PC (full backup saved first)';
      btn.addEventListener('click', () => toggle(e, action.enable, btn));
      right.append(btn);
    }

    row.append(dot, main, right);
    return row;
  }

  function render() {
    renderChips();
    const visible = state.entries.filter(matches);

    listEl.replaceChildren();
    if (!state.entries.length) {
      listEl.append(el('div', 'empty', 'No context-menu entries found in the registry.'));
    } else if (!visible.length) {
      listEl.append(el('div', 'empty', 'Nothing matches the current filters.'));
    } else {
      const frag = document.createDocumentFragment();
      for (const e of visible) frag.append(buildRow(e));
      listEl.append(frag);
    }

    const hiddenByUser = state.entries.filter((e) => e.state === 'off_user').length;
    const hiddenByMachine = state.entries.filter((e) => e.state === 'off_machine').length;
    const parts = [`${state.entries.length} entries`];
    if (hiddenByUser) parts.push(`${hiddenByUser} hidden by you`);
    if (hiddenByMachine) parts.push(`${hiddenByMachine} blocked machine-wide`);
    subtitleEl.textContent = parts.join(' · ') + ' on this PC';

    countLine.textContent = `Showing ${visible.length} of ${state.entries.length}`;
  }

  function setButtonsDisabled(disabled) {
    for (const btn of listEl.querySelectorAll('button.btn')) btn.disabled = disabled;
  }

  // ---------- actions ----------

  async function toggle(entry, enable, btn) {
    if (state.busy) return;
    state.busy = true;
    clearError();
    setButtonsDisabled(true);
    const oldLabel = btn.textContent;
    btn.textContent = 'Working…';
    try {
      const result = await invoke('toggle_entry', { id: entry.id, enable });
      setStatus(`${result.message}  Backup: ${result.backupDir}`, 'ok');
    } catch (err) {
      setStatus(`Failed: ${err}`, 'err');
      showError(err);
    } finally {
      state.busy = false;
      await refresh();
      if (btn.isConnected) btn.textContent = oldLabel;
    }
  }

  async function restartExplorer() {
    const ok = window.confirm(
      'Restart Explorer now?\n\n' +
      'The taskbar will blink and open File Explorer windows will close.\n' +
      'This app stays open. This is how hidden entries disappear from every menu.',
    );
    if (!ok) return;
    clearError();
    setStatus('Restarting Explorer…');
    try {
      const msg = await invoke('restart_explorer');
      setStatus(msg, 'ok');
    } catch (err) {
      setStatus(`Failed to restart Explorer: ${err}`, 'err');
      showError(err);
    }
  }

  async function openBackups() {
    try {
      await invoke('open_backups_folder');
      setStatus('Opened the backups folder.', 'ok');
    } catch (err) {
      setStatus(`Failed to open backups folder: ${err}`, 'err');
    }
  }

  // ---------- wiring ----------

  let searchTimer = null;
  searchEl.addEventListener('input', () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      state.filter.q = searchEl.value.trim().toLowerCase();
      render();
    }, 120);
  });

  $('refreshBtn').addEventListener('click', () => {
    clearError();
    setStatus('Refreshing…');
    refresh();
  });
  $('restartBtn').addEventListener('click', restartExplorer);
  $('backupsBtn').addEventListener('click', openBackups);

  refresh();
})();
