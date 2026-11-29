// Context Menus — plain JS, no build step.
// All data reaches the DOM via textContent (registry strings are untrusted).
(() => {
  'use strict';

  const tauri = window.__TAURI__;
  if (!tauri || !tauri.core || !tauri.core.invoke) {
    document.getElementById('globalSub').textContent = 'Must run inside the desktop app';
    return;
  }
  const { invoke } = tauri.core;

  const $ = (id) => document.getElementById(id);

  const state = {
    entries: [],
    cat: 'all',          // sidebar id: 'all' | scope key | 'hidden'
    status: 'all',       // 'all' | 'on' | 'off'
    q: '',
    expanded: new Set(), // entry ids with open details
    busy: false,
    preview: { target: '.png', items: [], title: '' },
  };

  // Sidebar definition. `backend` = scope label coming from the Rust scan.
  const SIDEBAR = [
    { id: 'all', label: 'Everything' },
    { id: '*', label: 'Any file', backend: 'All file types' },
    { id: 'AllFilesystemObjects', label: 'Any filesystem item', backend: 'All filesystem objects' },
    { id: 'Folder', label: 'Folders (generic)', backend: 'Folders (any)' },
    { id: 'Directory', label: 'Folders on disk', backend: 'Folders on disk' },
    { id: 'Directory\\Background', label: 'Folder background', backend: 'Folder background' },
    { id: 'Drive', label: 'Drives', backend: 'Drives' },
  ];
  const HIDDEN = { id: 'hidden', label: 'Hidden' };

  const KIND = {
    handler: { short: 'App extension', detail: 'App extension — a program module (DLL) that loads into every right-click menu. This is the type that can slow menus down.' },
    verb: { short: 'Menu command', detail: 'Menu command — a plain shortcut that runs a program.' },
  };

  const el = (tag, cls, text) => {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  };

  // ---------- data ----------

  async function refresh() {
    try {
      const result = await invoke('scan_entries');
      state.entries = result.entries || [];
      render();
    } catch (err) {
      showError(`Couldn't read the registry: ${err}`);
    } finally {
      $('loading').classList.add('hidden');
    }
  }

  const isHidden = (e) => e.state === 'off_user' || e.state === 'off_machine';
  const canToggle = (e) => !state.busy && (e.state === 'on' || e.state === 'off_user');

  function inCategory(e, cat) {
    if (cat === 'all') return true;
    if (cat === 'hidden') return isHidden(e);
    const def = SIDEBAR.find((s) => s.id === cat);
    return def ? (e.scopes || []).includes(def.backend) : true;
  }

  function visibleEntries() {
    return state.entries.filter((e) =>
      inCategory(e, state.cat) &&
      (state.status === 'all' ||
        (state.status === 'on' && e.state === 'on') ||
        (state.status === 'off' && isHidden(e))) &&
      (!state.q ||
        [e.name, e.app, e.clsid, e.dll, e.command, (e.scopes || []).join(' ')]
          .filter(Boolean).join(' ').toLowerCase().includes(state.q))
    );
  }

  // ---------- sidebar ----------

  function renderNav() {
    const nav = $('nav');
    nav.replaceChildren();
    const countFor = (def) =>
      state.entries.filter((e) => inCategory(e, def.id)).length;

    for (const def of SIDEBAR) {
      nav.append(navItem(def, countFor(def)));
    }
    nav.append(el('div', 'nav-sep'));
    nav.append(navItem(HIDDEN, countFor(HIDDEN)));
  }

  function navItem(def, count) {
    const btn = el('button', 'nav-item' + (state.cat === def.id ? ' active' : ''));
    btn.append(el('span', null, def.label));
    btn.append(el('span', 'count', String(count)));
    btn.addEventListener('click', () => {
      state.cat = def.id;
      render();
    });
    return btn;
  }

  // ---------- segmented control ----------

  function renderSeg() {
    const seg = $('statusSeg');
    seg.replaceChildren();
    const options = [
      ['all', 'All'],
      ['on', 'On the menu'],
      ['off', 'Hidden'],
    ];
    for (const [value, label] of options) {
      const btn = el('button', state.status === value ? 'active' : '', label);
      btn.addEventListener('click', () => {
        state.status = value;
        render();
      });
      seg.append(btn);
    }
  }

  // ---------- banners ----------

  function showNote(text, opts = {}) {
    const bar = opts.error ? $('errorBanner') : $('banner');
    bar.replaceChildren();
    bar.append(el('span', 'msg', text));
    if (opts.action) {
      const btn = el('button', 'mini', opts.action.label);
      btn.addEventListener('click', opts.action.onClick);
      bar.append(btn);
    }
    const dismiss = el('button', 'dismiss', '✕');
    dismiss.addEventListener('click', () => bar.classList.add('hidden'));
    bar.append(dismiss);
    bar.classList.remove('hidden');
    (opts.error ? $('banner') : $('errorBanner')).classList.add('hidden');
  }

  const hideNotes = () => {
    $('banner').classList.add('hidden');
    $('errorBanner').classList.add('hidden');
  };

  function showError(text) {
    showNote(String(text), { error: true });
  }

  // ---------- list ----------

  function render() {
    renderNav();
    renderSeg();

    const def = state.cat === 'hidden' ? HIDDEN : SIDEBAR.find((s) => s.id === state.cat) || SIDEBAR[0];
    $('catTitle').textContent = def.label;

    const catSet = state.entries.filter((e) => inCategory(e, state.cat));
    const onCount = catSet.filter((e) => e.state === 'on').length;
    const hiddenCount = catSet.filter(isHidden).length;
    const visible = visibleEntries();
    $('catSub').textContent =
      `${catSet.length} item${catSet.length === 1 ? '' : 's'}` +
      ` · ${onCount} on the menu` +
      (hiddenCount ? ` · ${hiddenCount} hidden` : '') +
      (visible.length !== catSet.length ? ` · showing ${visible.length}` : '');

    const globalHidden = state.entries.filter(isHidden).length;
    $('globalSub').textContent =
      `${state.entries.length} items · ${globalHidden} hidden`;

    const list = $('list');
    list.replaceChildren();
    if (!visible.length) {
      list.append(el('div', 'empty',
        state.entries.length
          ? 'Nothing here — nothing matches this view.'
          : 'No context-menu entries found in the registry.'));
      return;
    }

    const extensions = visible.filter((e) => e.kind === 'handler');
    const commands = visible.filter((e) => e.kind !== 'handler');

    if (extensions.length) {
      list.append(sectionHead('App extensions',
        'Program modules that load into every right-click — the usual cause of slow menus.'));
      list.append(groupOf(extensions));
    }
    if (commands.length) {
      list.append(sectionHead('Menu commands',
        'Plain shortcuts that run a program.'));
      list.append(groupOf(commands));
    }
  }

  function sectionHead(title, sub) {
    const head = el('div', 'sechead');
    head.append(el('h3', null, title));
    head.append(el('p', null, sub));
    return head;
  }

  function groupOf(entries) {
    const group = el('div', 'group');
    for (const e of entries) group.append(rowWrap(e));
    return group;
  }

  function rowWrap(e) {
    const wrap = el('div', 'rowwrap');
    wrap.append(rowLine(e));
    if (state.expanded.has(e.id)) wrap.append(detailBlock(e));
    return wrap;
  }

  function rowLine(e) {
    const line = el('div', 'rowline');
    line.addEventListener('click', () => {
      if (state.expanded.has(e.id)) state.expanded.delete(e.id);
      else state.expanded.add(e.id);
      render();
    });

    const main = el('div', 'rowmain');
    main.append(el('div', 'rname', e.name || '(unnamed)'));

    const kindLabel = (KIND[e.kind] || KIND.verb).short;
    const subParts = [kindLabel];
    if (e.app) subParts.push(e.app);
    if (e.state === 'off_machine') subParts.push('needs administrator');
    const sub = el('div', 'rsub');
    if (e.state === 'off_machine') {
      const idx = subParts.indexOf('needs administrator');
      sub.append(document.createTextNode(subParts.slice(0, idx).join(' · ') + (idx > 0 ? ' · ' : '')));
      sub.append(el('span', 'admin', 'needs administrator'));
    } else {
      sub.textContent = subParts.join(' · ');
    }
    main.append(sub);
    line.append(main);

    const sw = el('button', 'switch');
    sw.setAttribute('role', 'switch');
    const on = e.state === 'on';
    sw.setAttribute('aria-checked', on ? 'true' : 'false');
    sw.setAttribute('aria-label', `${on ? 'Hide' : 'Restore'} ${e.name} ${on ? 'from' : 'on'} the menu`);
    const toggleable = canToggle(e);
    sw.disabled = !toggleable;
    if (!toggleable) {
      const why = e.state === 'off_machine'
        ? 'Hidden system-wide with admin rights — this app can’t change it.'
        : e.state === 'broken'
          ? 'This entry is malformed in the registry and can’t be changed safely.'
          : 'Working…';
      sw.title = why;
      line.title = why;
    }
    sw.addEventListener('click', (ev) => {
      ev.stopPropagation();
      doToggle(e, on ? false : true, sw);
    });
    line.append(sw);

    const chev = el('button', 'chev' + (state.expanded.has(e.id) ? ' open' : ''), '▸');
    chev.setAttribute('aria-label', 'Details');
    chev.addEventListener('click', (ev) => {
      ev.stopPropagation();
      line.click();
    });
    line.append(chev);

    return line;
  }

  function detailBlock(e) {
    const detail = el('div', 'detail');
    const row = (label, value, mono = true) => {
      const drow = el('div', 'drow');
      drow.append(el('span', 'dlabel', label));
      const val = el('span', 'dval' + (mono ? '' : ' plain'), value);
      drow.append(val);
      return drow;
    };

    detail.append(row('What it is', (KIND[e.kind] || KIND.verb).detail, false));
    if (e.command) detail.append(row('Runs', e.command));
    if (e.dll) detail.append(row('Library', e.dll));
    if (e.clsid) detail.append(row('CLSID', e.clsid));
    if (e.label) detail.append(row('Registry name', e.label));
    detail.append(row('Registered', e.source, false));
    detail.append(row('Appears on', (e.scopes || []).join(', '), false));
    if (e.state === 'off_machine') {
      detail.append(row('Note', 'Hidden machine-wide with admin rights. This app can show it but can’t change it.', false));
    }
    if (e.note) detail.append(row('Note', e.note, false));
    return detail;
  }

  // ---------- actions ----------

  /** Shared hide/restore core. Returns true on success. */
  async function runToggle(id, displayName, enable, swEl) {
    if (state.busy) return false;
    state.busy = true;
    hideNotes();
    if (swEl) swEl.setAttribute('aria-checked', enable ? 'true' : 'false');
    try {
      const result = await invoke('toggle_entry', { id, enable });
      showNote(result.message, {
        action: { label: 'Restart Explorer', onClick: restartExplorer },
      });
      return true;
    } catch (err) {
      if (swEl) swEl.setAttribute('aria-checked', enable ? 'false' : 'true');
      showError(`Couldn't ${enable ? 'restore' : 'hide'} “${displayName}”: ${err}`);
      return false;
    } finally {
      state.busy = false;
    }
  }

  async function doToggle(e, enable, swEl) {
    if (!canToggle(e)) return;
    await runToggle(e.id, e.name, enable, swEl);
    await refresh();
  }

  async function restartExplorer() {
    const ok = window.confirm(
      'Restart Explorer now?\n\n' +
      'The taskbar will blink and open File Explorer windows will close.\n' +
      'This app stays open.',
    );
    if (!ok) return;
    try {
      const msg = await invoke('restart_explorer');
      showNote(msg);
    } catch (err) {
      showError(`Couldn't restart Explorer: ${err}`);
    }
  }

  async function openBackups() {
    try {
      await invoke('open_backups_folder');
    } catch (err) {
      showError(`Couldn't open the backups folder: ${err}`);
    }
  }

  // ---------- menu preview ----------

  const PRESETS = [
    { label: 'A .png image', target: '.png' },
    { label: 'A folder', target: 'folder' },
    { label: 'The desktop / background', target: 'background' },
  ];

  async function loadPreview(target = state.preview.target) {
    state.preview.target = target;
    renderPresets();
    const list = $('previewList');
    list.replaceChildren();
    $('previewTitle').textContent = 'Reading the registry…';
    try {
      const result = await invoke('preview_menu', { target });
      state.preview.items = result.items || [];
      $('previewTitle').textContent = (result.title || '') + '.';
      renderPreviewItems();
    } catch (err) {
      $('previewTitle').textContent = `Couldn't build the preview: ${err}`;
    }
  }

  function renderPresets() {
    const wrap = $('previewPresets');
    wrap.replaceChildren();
    for (const p of PRESETS) {
      const btn = el('button', 'preset' + (state.preview.target === p.target ? ' active' : ''), p.label);
      btn.addEventListener('click', () => loadPreview(p.target));
      wrap.append(btn);
    }
    const input = el('input', 'preset preset-ext');
    input.type = 'search';
    input.placeholder = '.pdf, .jpg…';
    input.setAttribute('aria-label', 'Any file type — type an extension and press Enter');
    input.value = PRESETS.some((p) => p.target === state.preview.target) ? '' : state.preview.target;
    input.addEventListener('keydown', (ev) => {
      if (ev.key !== 'Enter') return;
      let v = input.value.trim().toLowerCase();
      if (v && !v.startsWith('.')) v = '.' + v;
      if (v && v.length > 1) loadPreview(v);
    });
    wrap.append(input);
  }

  function renderPreviewItems() {
    const list = $('previewList');
    list.replaceChildren();
    if (!state.preview.items.length) {
      list.append(el('div', 'empty', 'Nothing found for this choice.'));
      return;
    }
    for (const item of state.preview.items) {
      const row = el('div', 'mi' + (item.hidden ? ' dim' : ''));
      row.title = [item.origin && `From: ${item.origin}`, item.note]
        .filter(Boolean).join('\n');
      row.append(el('span', 'miname', item.name));
      if (item.note && /submenu|Shift/i.test(item.note)) {
        row.append(el('span', 'minote', item.note));
      }
      if (item.hidden) row.append(el('span', 'hiddentag', 'hidden'));
      if (item.entryId) {
        const sw = el('button', 'switch');
        sw.setAttribute('role', 'switch');
        sw.setAttribute('aria-checked', item.hidden ? 'false' : 'true');
        sw.setAttribute('aria-label', `${item.hidden ? 'Restore' : 'Hide'} ${item.name}`);
        sw.addEventListener('click', async (ev) => {
          ev.stopPropagation();
          sw.disabled = true;
          // Hidden item + click = restore (enable=true). Visible item + click = hide (enable=false).
          const ok = await runToggle(item.entryId, item.name, item.hidden, sw);
          if (ok) {
            await refresh();
            await loadPreview();
          } else {
            sw.disabled = false;
          }
        });
        row.append(sw);
      }
      list.append(row);
    }
  }

  // ---------- wiring ----------

  let searchTimer = null;
  $('search').addEventListener('input', () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      state.q = $('search').value.trim().toLowerCase();
      render();
    }, 120);
  });

  $('refreshBtn').addEventListener('click', () => {
    hideNotes();
    refresh();
  });
  $('restartBtn').addEventListener('click', restartExplorer);
  $('backupsBtn').addEventListener('click', openBackups);
  $('helpBtn').addEventListener('click', () => $('helpOverlay').classList.remove('hidden'));
  $('helpClose').addEventListener('click', () => $('helpOverlay').classList.add('hidden'));
  $('helpOverlay').addEventListener('click', (ev) => {
    if (ev.target === $('helpOverlay')) $('helpOverlay').classList.add('hidden');
  });

  $('previewBtn').addEventListener('click', () => {
    $('previewOverlay').classList.remove('hidden');
    loadPreview();
  });
  $('previewClose').addEventListener('click', () => $('previewOverlay').classList.add('hidden'));
  $('previewOverlay').addEventListener('click', (ev) => {
    if (ev.target === $('previewOverlay')) $('previewOverlay').classList.add('hidden');
  });

  refresh();
})();
