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
    packaged: { short: 'Menu command', detail: 'Menu command from a Windows app package (Store app). Explorer draws it from the package itself, so hiding it blocks the package’s menu module — reversible, and the app itself keeps working.' },
  };

  // What the backend's verdict means for a normal user. `tag` is the full
  // wording for the main list, `short` the compact one for the menu preview.
  const VERDICT = {
    keep: {
      tag: 'Windows · keep this',
      short: 'keep this',
      detail: 'Not recommended. This is a Windows feature you would miss right away. Hiding it breaks nothing and can be undone, but the feature is gone until you switch it back on.',
    },
    optional: {
      tag: 'Windows · safe to hide',
      short: 'safe to hide',
      detail: 'Yes. It’s an optional Windows feature — you only lose this command.',
    },
    app: {
      tag: 'App · safe to hide',
      short: 'app · safe to hide',
      detail: 'Yes. It’s only a shortcut added by a program — the program itself keeps working.',
    },
    internal: {
      tag: 'Windows internal · never in menus',
      short: 'never in menus',
      detail: 'Nothing to decide. Windows keeps this for its own use and never shows it in a menu.',
    },
    broken: {
      tag: 'Broken · does nothing',
      short: 'does nothing',
      detail: 'Nothing to decide. This entry can’t work as it is.',
    },
    unknown: {
      tag: 'Unidentified · hide at your own risk',
      short: 'unidentified',
      detail: 'We couldn’t tell what this is. Hiding it is reversible, but untested.',
    },
  };
  const verdictOf = (item) => VERDICT[item.verdict] || VERDICT.unknown;
  // Verdict classes are prefixed so they can never collide with layout classes.
  const tagFor = (item, short) => el('span', 'tag v-' + (VERDICT[item.verdict] ? item.verdict : 'unknown'), verdictOf(item)[short ? 'short' : 'tag']);

  const el = (tag, cls, text) => {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  };

  // Static, trusted icon markup (never registry data — those go through el()).
  const ICONS = {
    chevron: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" aria-hidden="true">' +
      '<path d="m9 18 6-6-6-6" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    close: '<svg width="10" height="10" viewBox="0 0 20 20" fill="none" aria-hidden="true">' +
      '<path d="M15 5 5 15M5 5l10 10" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>',
  };
  const icon = (cls, name) => {
    const node = el('button', cls);
    node.innerHTML = ICONS[name];
    return node;
  };

  // iOS-style switch. `on` = the item is currently on the menu.
  function makeSwitch(on, label) {
    const sw = el('button', 'switch');
    sw.setAttribute('role', 'switch');
    sw.setAttribute('aria-checked', on ? 'true' : 'false');
    sw.setAttribute('aria-label', label);
    return sw;
  }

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
  // Internal entries are not menu items, so a switch would change nothing —
  // except on one the user hid earlier, which must stay restorable.
  const hasSwitch = (e) => e.verdict !== 'internal' || e.state === 'off_user';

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
        [e.name, e.what, e.app, e.clsid, e.dll, e.command, (e.scopes || []).join(' ')]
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
    const dismiss = icon('dismiss', 'close');
    dismiss.setAttribute('aria-label', 'Dismiss');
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

    const sub = el('div', 'rsub');
    sub.append(tagFor(e));
    sub.append(el('span', 'what', e.what));
    // Windows switches its own plumbing off — that is not a permissions problem.
    if (e.state === 'off_machine' && e.verdict !== 'internal') {
      sub.append(el('span', 'admin', 'needs administrator'));
    }
    main.append(sub);
    line.append(main);

    if (hasSwitch(e)) {
      const on = e.state === 'on';
      const sw = makeSwitch(on, `${on ? 'Hide' : 'Restore'} ${e.name} ${on ? 'from' : 'on'} the menu`);
      const toggleable = canToggle(e);
      sw.disabled = !toggleable;
      if (!toggleable) {
        const why = e.state === 'off_machine'
          ? 'Hidden system-wide with admin rights — this app can’t change it.'
          : e.verdict === 'broken'
            ? 'This entry can’t work, so there is nothing to switch.'
            : 'Working…';
        sw.title = why;
        line.title = why;
      }
      sw.addEventListener('click', (ev) => {
        ev.stopPropagation();
        doToggle(e, on ? false : true, sw);
      });
      line.append(sw);
    }

    const chev = icon('chev' + (state.expanded.has(e.id) ? ' open' : ''), 'chevron');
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

    detail.append(row('What it does', e.what, false));
    detail.append(row('Safe to hide?', verdictOf(e).detail, false));
    detail.append(row('What it is', (KIND[e.kind] || KIND.verb).detail, false));
    if (e.command) detail.append(row('Runs', e.command));
    if (e.app) detail.append(row('From', e.app));
    if (e.dll) detail.append(row('Library', e.dll));
    if (e.clsid) detail.append(row('CLSID', e.clsid));
    const registeredAs = e.registryName || e.label;
    if (registeredAs && registeredAs !== e.name) detail.append(row('Registered as', registeredAs, false));
    detail.append(row('Registered', e.source, false));
    detail.append(row('Appears on', (e.scopes || []).join(', '), false));
    if (e.state === 'off_machine' && e.verdict !== 'internal') {
      detail.append(row('Note', 'Hidden machine-wide with admin rights. This app can show it but can’t change it.', false));
    }
    return detail;
  }

  // ---------- actions ----------

  /** Shared hide/restore core. Returns true on success. `on` = the item should
   *  end up on the menu (the main list and the preview pass it differently). */
  async function runToggle(id, displayName, on, swEl) {
    if (state.busy) return false;
    state.busy = true;
    hideNotes();
    if (swEl) swEl.setAttribute('aria-checked', on ? 'true' : 'false');
    try {
      const result = await invoke('toggle_entry', { id, enable: on });
      showNote(`${on ? 'Restored' : 'Hidden'} “${displayName}”. ${result.message}`, {
        action: { label: 'Restart Explorer', onClick: restartExplorer },
      });
      return true;
    } catch (err) {
      if (swEl) swEl.setAttribute('aria-checked', on ? 'false' : 'true');
      showError(`Couldn't ${on ? 'restore' : 'hide'} “${displayName}”: ${err}`);
      return false;
    } finally {
      state.busy = false;
    }
  }

  async function doToggle(e, on, swEl) {
    if (!canToggle(e)) return;
    await runToggle(e.id, e.name, on, swEl);
    await refresh();
  }

  // ---------- confirm dialog (replaces the native window.confirm box) ----------

  /** Ask a yes/no question in an in-app dialog. Resolves true on confirm. */
  function askConfirm({ title, body, okLabel }) {
    return new Promise((resolve) => {
      const overlay = $('confirmOverlay');
      const previouslyFocused = document.activeElement;
      $('confirmTitle').textContent = title;
      $('confirmBody').textContent = body;
      $('confirmOk').textContent = okLabel;

      const close = (answer) => {
        overlay.classList.add('hidden');
        overlay.removeEventListener('click', onBackdrop);
        overlay.removeEventListener('keydown', onKey);
        $('confirmCancel').removeEventListener('click', cancel);
        $('confirmOk').removeEventListener('click', confirm);
        if (previouslyFocused && previouslyFocused.focus) previouslyFocused.focus();
        resolve(answer);
      };
      const cancel = () => close(false);
      const confirm = () => close(true);
      const onBackdrop = (ev) => {
        if (ev.target === overlay) close(false);
      };
      const onKey = (ev) => {
        if (ev.key === 'Escape') {
          ev.stopPropagation();
          close(false);
        }
      };

      $('confirmCancel').addEventListener('click', cancel);
      $('confirmOk').addEventListener('click', confirm);
      overlay.addEventListener('click', onBackdrop);
      overlay.addEventListener('keydown', onKey);
      overlay.classList.remove('hidden');
      $('confirmOk').focus();
    });
  }

  async function restartExplorer() {
    const ok = await askConfirm({
      title: 'Restart Explorer?',
      body: 'File Explorer and the taskbar will close for a moment and come back. File Explorer windows ' +
        'you have open will close, and any copy or move running in them stops. This app stays open; ' +
        'other programs are not affected.',
      okLabel: 'Restart Explorer',
    });
    if (!ok) return;
    showNote('Restarting Explorer…');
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

  // Remember where the user is in a list, relative to one row, so a rebuild
  // can put that row back under the same spot instead of jumping to the top.
  function captureScrollAnchor(list, row) {
    const top = list.getBoundingClientRect().top;
    return {
      scrollTop: list.scrollTop,
      rowId: row ? row.dataset.entryId : null,
      rowOffset: row ? row.getBoundingClientRect().top - top : 0,
    };
  }

  /** Returns the restored row, or null when it could not be found. */
  function restoreScrollAnchor(list, saved) {
    const row = saved.rowId
      ? [...list.children].find((c) => c.dataset.entryId === saved.rowId)
      : null;
    if (!row) {
      list.scrollTop = saved.scrollTop;
      return null;
    }
    list.scrollTop += row.getBoundingClientRect().top - list.getBoundingClientRect().top - saved.rowOffset;
    return row;
  }

  async function loadPreview(target = state.preview.target, opts = {}) {
    state.preview.target = target;
    renderPresets();
    const list = $('previewList');
    // After a toggle the list is only re-read: keep what is on screen, and the
    // user's place in it, until the fresh data arrives.
    if (!opts.anchor) {
      list.replaceChildren();
      $('previewTitle').textContent = 'Reading the registry…';
    }
    try {
      const result = await invoke('preview_menu', { target });
      state.preview.items = result.items || [];
      $('previewTitle').textContent = (result.title || '') + '.';
      renderPreviewItems();
      if (opts.anchor) {
        const row = restoreScrollAnchor(list, opts.anchor);
        // The old switch was rebuilt — hand keyboard focus to its replacement.
        const sw = row && row.querySelector('.switch');
        if (sw) sw.focus({ preventScroll: true });
      }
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
      row.dataset.entryId = item.entryId || '';
      row.title = `From: ${item.origin}`;

      const main = el('div', 'mimain');
      const top = el('div', 'mitop');
      top.append(el('span', 'miname', item.name));
      top.append(tagFor(item, true));
      if (item.hidden && item.verdict !== 'internal') top.append(el('span', 'hiddentag', 'hidden'));
      main.append(top);
      main.append(el('div', 'miwhat', item.what));
      row.append(main);

      if (item.entryId) {
        const sw = makeSwitch(!item.hidden, `${item.hidden ? 'Restore' : 'Hide'} ${item.name}`);
        sw.addEventListener('click', async (ev) => {
          ev.stopPropagation();
          sw.disabled = true;
          const anchor = captureScrollAnchor(list, row);
          // Hidden item + click = restore (on=true). Visible item + click = hide (on=false).
          const ok = await runToggle(item.entryId, item.name, item.hidden, sw);
          if (ok) {
            await refresh();
            await loadPreview(undefined, { anchor });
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
