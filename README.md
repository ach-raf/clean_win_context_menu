# Context Menu Manager

Small, lean Tauri 2 desktop app to **see everything that puts itself into your
Windows right-click menus**, hide it system-wide, and restore it — **without
admin rights**, and nothing is ever uninstalled.

Built after diagnosing right-click freezes caused by shell-extension DLLs
(Adobe `ContextMenuShim64.dll`, OneDrive `FileSyncEx`) that load into *every*
process that opens a context menu — including network apps.

## What it shows

Every entry is one of two kinds, across six scopes:

| Kind | What it is | Example |
|---|---|---|
| **Extension (DLL)** | Shell-extension handler — a DLL loaded into every app that shows a menu. These are the ones that can freeze right-click and stall apps. | Adobe Acrobat, OneDrive, 7-Zip |
| **Menu item** | Classic (static) registry verb with a command line. | "Open in Terminal", custom editor verbs |

Scopes covered: all file types (`*`), all filesystem objects, folders (any),
folders on disk, folder background, drives.

Every entry gets a plain name (ideally the words Explorer shows, like "Send to"
or "Copy as path"), a one-line description of what it does, and a verdict:

| Tag | Meaning |
|---|---|
| **Windows · keep this** | A Windows feature you would miss right away (Open with, Send to, Copy as path, New…). Hiding it stays possible and reversible. |
| **Windows · safe to hide** / **App · safe to hide** | An optional Windows feature, or a program's shortcut — you only lose that command. |
| **Windows internal · never in menus** | Plumbing Windows keeps for its own use (`ProgrammaticAccessOnly` verbs, Explorer's own commands). Nothing to decide. |
| **Broken · does nothing** | A dead entry: it names no extension ID, or its module is missing from disk. |
| **Unidentified · hide at your own risk** | Nothing identifiable was found. |

Names and verdicts for Windows built-ins and common apps come from a curated
catalogue (`src-tauri/src/catalog.rs`). Anything it doesn't know is described
from the registry and from the file that implements it: the product named in
its version resource, whether it lives in the Windows directory, and whether
it still exists.

## How hiding works (both reversible, no admin)

* **Extensions:** the entry's CLSID is added to
  `HKCU\Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked`.
  Explorer then refuses to load that CLSID anywhere on the PC.
* **Menu items:** `HKCU\Software\Classes\<scope>\shell\<verb>` is created with
  an empty `LegacyDisable` value. `HKCU\Classes` merges over `HKCR`, so the
  verb disappears while the original (machine) registration stays untouched.

Restoring simply removes what the app added — it never deletes foreign
registry data.

## Safety model

* **100% backup before every change**: the full subtree (all values, all
  subkeys) of every key about to be touched is written to `snapshot.json`,
  plus a regedit-importable `undo.reg`, into a per-action backup folder.
* Backups live in `%LOCALAPPDATA%\com.contextmenumanager.app\backups\`.
* Log (every scan, every change, every backup) in
  `%LOCALAPPDATA%\com.contextmenumanager.app\logs\context-menu-manager.log`.
* Changes apply to newly started processes; **Restart Explorer** (button in
  the app) makes them visible everywhere immediately.

Entries already blocked at machine level (`HKLM`) are shown as
"Hidden (machine)" and need admin rights to change — the app tells you
instead of trying.

## Run / build

Prereqs: Rust (MSVC toolchain) + WebView2 runtime. No Node/npm needed.

```powershell
cd src-tauri
cargo run               # dev build + launch
cargo build --release   # optimized exe at target\release\clean-context-menu.exe
```

Optional installer bundle (needs the CLI):

```powershell
cargo install tauri-cli --locked
cargo tauri build
```

Regenerate the icon: `python scripts/make_icon.py`.

See exactly what the UI would show for every entry on this PC (read-only):

```powershell
cargo test dump_ -- --ignored --nocapture   # add $env:CMM_DUMP_DIR to also get JSON
```

## Limitations / ideas

* Per-extension classes (`.txt`, `.pdf`, …) are not scanned yet — only the six
  system-wide scopes above.
* A handler key that names no CLSID — neither in its default value nor as its
  own key name — can be seen but not hidden (blocking works per-CLSID); it is
  marked "Broken".
* Outside the catalogue, "safe to hide" is a judgment from where the entry's
  file lives, not from knowing what it does.
