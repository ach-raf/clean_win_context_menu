//! All Windows registry interaction for the Context Menu Manager.
//!
//! Everything works WITHOUT admin rights, and every change is reversible:
//!
//! * Shell-extension DLL handlers are hidden by adding their CLSID to
//!   `HKCU\Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked`.
//!   Explorer refuses to load a blocked CLSID, in every app, system-wide.
//!   (This is the same mechanism used to neutralise the Adobe/OneDrive
//!   menu DLLs that froze right-click and stalled network apps.)
//! * Classic (static) menu items are hidden by creating
//!   `HKCU\Software\Classes\<scope>\shell\<verb>` with an empty `LegacyDisable`
//!   value. HKCU\Classes is merged over HKCR, so the verb disappears.
//! * Store (MSIX) packages can add menu items straight from their manifest
//!   (`windows.fileExplorerContextMenus`). Windows projects a ghost classic
//!   verb key for the menu, but Explorer draws the item from the package's
//!   COM menu module — hide markers on the ghost key do nothing. These are
//!   recognised during the scan (package manifests are read per user) and
//!   hidden by blocking the module CLSID, exactly like DLL handlers.
//!
//! Safety: before ANY mutation, a 100% snapshot (every value, every subkey,
//! recursively) of each key about to be touched is written to
//! `snapshot.json`, plus a regedit-importable `undo.reg`, into a per-action
//! backup folder. Only after both files are on disk does the app touch the
//! registry. The reverse action (hide <-> restore) uses only values this app
//! created — it never deletes or overwrites foreign data without a snapshot.

use crate::catalog::{self, Verdict};
use log::{debug, error, info, warn};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::FreeLibrary;
use windows_sys::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
};
use windows_sys::Win32::System::LibraryLoader::{LoadLibraryExW, LOAD_LIBRARY_AS_DATAFILE};
use windows_sys::Win32::UI::WindowsAndMessaging::LoadStringW;
use winreg::enums::*;
use winreg::{RegKey, RegValue, HKEY};

// ---------------------------------------------------------------------------
// Registry constants
// ---------------------------------------------------------------------------

/// Per-user block list for shell extensions (no admin needed to write).
const BLOCKED_USER_PATH: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked";
/// Machine-wide block list (written by admin tools). Read-only for us.
const BLOCKED_MACHINE_PATH: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked";
/// Human descriptions of shell-extension CLSIDs.
const APPROVED_PATH: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved";
const USER_CLASSES: &str = r"Software\Classes";
const MACHINE_CLASSES: &str = r"SOFTWARE\Classes";
/// Where Windows records the MSIX packages registered for the current user,
/// each with its `PackageRootFolder` (install path) and `DisplayName`.
const PACKAGES_PATH: &str = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";

struct ScopeDef {
    key: &'static str,
    label: &'static str,
}

/// Registry scopes that together decide what shows in a right-click menu for
/// different types of files/folders/drives.
const SCOPES: &[ScopeDef] = &[
    ScopeDef {
        key: "*",
        label: "All file types",
    },
    ScopeDef {
        key: "AllFilesystemObjects",
        label: "All filesystem objects",
    },
    ScopeDef {
        key: "Folder",
        label: "Folders (any)",
    },
    ScopeDef {
        key: "Directory",
        label: "Folders on disk",
    },
    ScopeDef {
        key: "Directory\\Background",
        label: "Folder background",
    },
    ScopeDef {
        key: "Drive",
        label: "Drives",
    },
];

// ---------------------------------------------------------------------------
// Data types sent to the UI (serde camelCase so JS reads natural names)
// ---------------------------------------------------------------------------

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    /// Stable id used by toggle(): "h|{clsid}" (handler), "v|<scope>|<verb>"
    /// (menu item), "p|<scope>|<verb>|{clsid}" (packaged menu module) or
    /// "x|<scope>|<label>" (broken handler without a CLSID).
    pub id: String,
    /// "handler" (shell-extension DLL) | "verb" (classic menu item) |
    /// "packaged" (menu module declared by a Store app package)
    pub kind: String,
    /// Human-readable display name (indirect strings like `@shell32.dll,-8506`
    /// are resolved to their real text, e.g. "Open in Terminal").
    pub name: String,
    /// Raw registry label for shell-extension handlers (detail view only).
    pub label: Option<String>,
    /// Friendly one-line origin, e.g. "C:\Program Files\WizTree" or
    /// "Windows · shell32.dll". Shown as the secondary line in the UI.
    pub app: Option<String>,
    /// Human scope labels this entry appears under.
    pub scopes: Vec<String>,
    pub clsid: Option<String>,
    pub dll: Option<String>,
    pub command: Option<String>,
    /// "Machine" | "User" | "Machine+User" | "Unknown"
    pub source: String,
    /// "on" | "off_user" | "off_machine" | "broken"
    pub state: String,
    /// Whether a normal user should leave this entry alone.
    pub verdict: Verdict,
    /// One plain sentence on what the entry does.
    pub what: String,
    /// The name the registry gives it, when `name` is a friendlier one.
    pub registry_name: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanResult {
    pub entries: Vec<Entry>,
    pub warnings: Vec<String>,
    pub blocked_user_count: usize,
    pub blocked_machine_count: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToggleResult {
    pub message: String,
    pub backup_dir: String,
}

// ---------------------------------------------------------------------------
// Small read helpers
// ---------------------------------------------------------------------------

fn open_read(root: HKEY, path: &str) -> Option<RegKey> {
    RegKey::predef(root).open_subkey(path).ok()
}

fn default_value(key: &RegKey) -> Option<String> {
    key.get_value::<String, _>("")
        .ok()
        .filter(|s| !s.trim().is_empty())
}

fn value_string(key: &RegKey, name: &str) -> Option<String> {
    key.get_value::<String, _>(name)
        .ok()
        .filter(|s| !s.trim().is_empty())
}

/// Does a value exist under `key` (any type)?
fn has_value(key: &RegKey, name: &str) -> bool {
    key.get_raw_value(name).is_ok()
}

// ---------------------------------------------------------------------------
// Human-readable naming
// ---------------------------------------------------------------------------

/// Read one string-table entry (`-N` in an indirect name) from a DLL/EXE,
/// mapped as a data file so no code from it ever runs.
fn load_string_from(path: &str, id: u32) -> Option<String> {
    let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    let module = unsafe {
        LoadLibraryExW(
            wide.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_AS_DATAFILE,
        )
    };
    if module.is_null() {
        return None;
    }
    let mut buf = [0u16; 1024];
    let n = unsafe { LoadStringW(module, id, buf.as_mut_ptr(), buf.len() as i32) };
    let result = if n > 0 {
        Some(String::from_utf16_lossy(&buf[..n as usize]))
    } else {
        None
    };
    unsafe { FreeLibrary(module) };
    result
}

/// Expand %VAR% references with a small allowlist (no Windows API needed).
fn expand_env_vars(s: &str) -> String {
    let mut out = s.to_string();
    for var in [
        "SystemRoot",
        "SystemDrive",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "PUBLIC",
    ] {
        if let Ok(value) = std::env::var(var) {
            out = out.replace(&format!("%{var}%"), &value);
        }
    }
    out
}

/// Remove the keyboard-accelerator marker ("&WizTree" -> "WizTree").
fn strip_accelerator(s: &str) -> String {
    s.replace('&', "")
}

/// Expand a registered program path. Bare file names (`shell32.dll`,
/// `cmd.exe`) are the ones Windows keeps in System32.
fn system_path(raw: &str) -> String {
    let raw = raw.trim().trim_matches('"');
    if raw.contains('\\') {
        return expand_env_vars(raw);
    }
    let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    expand_env_vars(&format!("{sysroot}\\System32\\{raw}"))
}

/// Does this full path sit inside the Windows directory?
fn is_under_windows(full: &str) -> bool {
    let root = std::env::var("SystemRoot").unwrap_or_default();
    if root.is_empty() {
        return false;
    }
    let root = format!("{}\\", root.trim_end_matches('\\')).to_ascii_lowercase();
    full.to_ascii_lowercase().starts_with(&root)
}

/// Path of the DLL/EXE an indirect string (`@shell32.dll,-8506`) refers to.
fn indirect_dll_path(raw: &str) -> Option<String> {
    let (path_part, _) = raw.trim().strip_prefix('@')?.rsplit_once(',')?;
    Some(system_path(path_part))
}

/// Resolve a Windows indirect string like `@C:\Windows\System32\shell32.dll,-8506`
/// (or `@shell32.dll,-8506`) into its real text by reading the DLL's string
/// table (`-8506` is the string-table ID).
fn resolve_indirect_string(raw: &str) -> Option<String> {
    let rest = raw.trim().strip_prefix('@')?;
    let (_, index_part) = rest.rsplit_once(',')?;
    let id: u32 = index_part.trim().trim_start_matches('-').parse().ok()?;
    let path = indirect_dll_path(raw)?;
    let resolved = load_string_from(&path, id)?.trim().to_string();
    if resolved.is_empty() {
        None
    } else {
        Some(resolved)
    }
}

/// Best display name for a raw MUIVerb/default value:
/// indirect strings are resolved, accelerators stripped, and an unresolvable
/// `@dll,-n` reference maps to the fallback (usually the verb key name).
fn friendly_display_name(raw: Option<&String>, fallback: &str) -> String {
    if let Some(r) = raw {
        if let Some(resolved) = resolve_indirect_string(r) {
            return strip_accelerator(&resolved);
        }
        if !r.trim().starts_with('@') {
            return strip_accelerator(r);
        }
    }
    // A bare verb key ("open", "ZedPreview") — shown as a name, so capitalised.
    let mut chars = fallback.trim().chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => fallback.to_string(),
    }
}

/// Pull the program path out of a command line (quoted or bare first token).
fn program_from_command(command: &str) -> Option<String> {
    let c = command.trim();
    if c.is_empty() {
        return None;
    }
    if let Some(rest) = c.strip_prefix('"') {
        return rest.split('"').next().map(|s| s.to_string());
    }
    c.split_whitespace().next().map(|s| s.to_string())
}

/// Friendly origin line for the UI: the containing folder, or "Windows · file"
/// for system components. `None` when there is nothing readable.
fn friendly_location(path: Option<&str>) -> Option<String> {
    let raw = path?.trim();
    if raw.is_empty() {
        return None;
    }
    let full = expand_env_vars(raw);
    let p = Path::new(&full);
    let dir = p
        .parent()
        .map(|d| d.to_string_lossy().trim_end_matches('\\').to_string())
        .unwrap_or_default();
    let file = p
        .file_name()
        .map(|f| f.to_string_lossy().to_string())
        .unwrap_or_default();
    let sysroot = std::env::var("SystemRoot")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let dir_lower = dir.to_ascii_lowercase();
    if !sysroot.is_empty() && (dir_lower == sysroot || dir_lower == format!("{sysroot}\\system32"))
    {
        return Some(format!("Windows · {file}"));
    }
    if dir.is_empty() {
        if file.is_empty() {
            None
        } else {
            Some(file)
        }
    } else {
        Some(dir)
    }
}

// ---------------------------------------------------------------------------
// Snapshot / backup machinery (written BEFORE any mutation)
// ---------------------------------------------------------------------------

#[derive(Serialize, Clone)]
struct ValueSnapshot {
    name: String,
    reg_type: String,
    /// Decoded, human-readable data.
    data: String,
    /// Raw bytes as hex, so nothing is lost in decoding.
    raw_hex: String,
}

#[derive(Serialize)]
struct KeySnapshot {
    path: String,
    existed: bool,
    values: Vec<ValueSnapshot>,
    subkeys: Vec<KeySnapshot>,
}

#[derive(Serialize)]
struct BackupFile {
    created_utc: String,
    action: String,
    entry_id: String,
    keys: Vec<KeySnapshot>,
    how_to_restore: String,
}

fn decode_utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
        .trim_end_matches('\0')
        .to_string()
}

fn bytes4(b: &[u8]) -> [u8; 4] {
    let mut a = [0u8; 4];
    for (i, v) in b.iter().take(4).enumerate() {
        a[i] = *v;
    }
    a
}

fn bytes8(b: &[u8]) -> [u8; 8] {
    let mut a = [0u8; 8];
    for (i, v) in b.iter().take(8).enumerate() {
        a[i] = *v;
    }
    a
}

fn describe_value(name: &str, value: &RegValue) -> ValueSnapshot {
    let raw_hex: String = value.bytes.iter().map(|b| format!("{b:02x}")).collect();
    let (reg_type, data) = match value.vtype {
        REG_SZ => ("REG_SZ", decode_utf16(&value.bytes)),
        REG_EXPAND_SZ => ("REG_EXPAND_SZ", decode_utf16(&value.bytes)),
        REG_DWORD => (
            "REG_DWORD",
            format!("{}", u32::from_le_bytes(bytes4(&value.bytes))),
        ),
        REG_QWORD => (
            "REG_QWORD",
            format!("{}", u64::from_le_bytes(bytes8(&value.bytes))),
        ),
        REG_MULTI_SZ => (
            "REG_MULTI_SZ",
            decode_utf16(&value.bytes).replace('\0', " | "),
        ),
        _ => ("REG_BINARY", raw_hex.clone()),
    };
    ValueSnapshot {
        name: name.to_string(),
        reg_type: reg_type.to_string(),
        data,
        raw_hex,
    }
}

/// Recursively snapshot a full key subtree (all values, all subkeys).
fn snapshot_tree(root: HKEY, path: &str) -> KeySnapshot {
    match RegKey::predef(root).open_subkey(path) {
        Err(_) => KeySnapshot {
            path: path.to_string(),
            existed: false,
            values: Vec::new(),
            subkeys: Vec::new(),
        },
        Ok(key) => {
            let mut values = Vec::new();
            for item in key.enum_values() {
                match item {
                    Ok((name, val)) => values.push(describe_value(&name, &val)),
                    Err(e) => {
                        warn!(target: "backup", "snapshot {path}: skipping unreadable value: {e}")
                    }
                }
            }
            let mut subkeys = Vec::new();
            for item in key.enum_keys() {
                match item {
                    Ok(name) => subkeys.push(snapshot_tree(root, &format!("{path}\\{name}"))),
                    Err(e) => {
                        warn!(target: "backup", "snapshot {path}: skipping unreadable subkey: {e}")
                    }
                }
            }
            KeySnapshot {
                path: path.to_string(),
                existed: true,
                values,
                subkeys,
            }
        }
    }
}

fn utc_now_string() -> String {
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = d.as_secs();
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    let (h, mi, s) = (rem / 3_600, (rem % 3_600) / 60, rem % 60);
    // Howard Hinnant's civil-from-days algorithm (UTC).
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let dd = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{dd:02}T{h:02}:{mi:02}:{s:02}Z")
}

fn utc_now_compact() -> String {
    utc_now_string()
        .replace(['T', ':'], "-")
        .trim_end_matches('Z')
        .to_string()
}

fn new_backup_dir(root: &Path, action: &str) -> Result<PathBuf, String> {
    let ts = utc_now_compact();
    let mut dir = root.join(format!("{ts}-{action}"));
    let mut n = 1;
    while dir.exists() {
        n += 1;
        dir = root.join(format!("{ts}-{action}-{n}"));
    }
    fs::create_dir_all(&dir)
        .map_err(|e| format!("cannot create backup dir {}: {e}", dir.display()))?;
    Ok(dir)
}

// --- undo.reg writing (UTF-16LE, regedit format) ---

fn hkcu_reg_path(path: &str) -> String {
    format!("HKEY_CURRENT_USER\\{path}")
}

fn escape_reg_string(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn needs_hex_string(s: &str) -> bool {
    s.chars().any(|c| c.is_control())
}

fn utf16_bytes_with_nul(s: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    for unit in s.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes.extend_from_slice(&[0, 0]);
    bytes
}

fn hex_pairs(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn raw_hex_to_bytes(hex: &str) -> Vec<u8> {
    let h = hex.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < h.len() {
        let hi = (h[i] as char).to_digit(16).unwrap_or(0) as u8;
        let lo = (h[i + 1] as char).to_digit(16).unwrap_or(0) as u8;
        out.push((hi << 4) | lo);
        i += 2;
    }
    out
}

/// Build one `"name"=...` (or `@=...`) .reg line that restores value `v`.
fn reg_restore_line(v: &ValueSnapshot) -> String {
    let lhs = if v.name.is_empty() {
        "@".to_string()
    } else {
        format!("\"{}\"", escape_reg_string(&v.name))
    };
    match v.reg_type.as_str() {
        "REG_SZ" if !needs_hex_string(&v.data) => {
            format!("{lhs}=\"{}\"", escape_reg_string(&v.data))
        }
        "REG_EXPAND_SZ" | "REG_SZ" => {
            format!("{lhs}=hex(2):{}", hex_pairs(&utf16_bytes_with_nul(&v.data)))
        }
        "REG_DWORD" => {
            let n = v.data.parse::<u32>().unwrap_or(0);
            format!("{lhs}=dword:{n:08x}")
        }
        _ => format!("{lhs}=hex:{}", hex_pairs(&raw_hex_to_bytes(&v.raw_hex))),
    }
}

fn write_undo_reg(dir: &Path, sections: &[(String, Vec<String>)]) -> Result<(), String> {
    let mut text = String::from("Windows Registry Editor Version 5.00\r\n\r\n");
    for (section, lines) in sections {
        text.push_str(&format!("[{section}]\r\n"));
        for line in lines {
            text.push_str(line);
            text.push_str("\r\n");
        }
        text.push_str("\r\n");
    }
    let mut bytes = vec![0xFF_u8, 0xFE_u8]; // UTF-16LE BOM
    for unit in text.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    fs::write(dir.join("undo.reg"), bytes).map_err(|e| format!("cannot write undo.reg: {e}"))
}

/// Write snapshot.json + undo.reg to `dir`. Both must succeed BEFORE the
/// caller mutates the registry.
fn write_backup_files(
    dir: &Path,
    action: &str,
    entry_id: &str,
    keys: Vec<KeySnapshot>,
    how_to_restore: &str,
    undo_sections: &[(String, Vec<String>)],
) -> Result<(), String> {
    let file = BackupFile {
        created_utc: utc_now_string(),
        action: action.to_string(),
        entry_id: entry_id.to_string(),
        keys,
        how_to_restore: how_to_restore.to_string(),
    };
    let json =
        serde_json::to_string_pretty(&file).map_err(|e| format!("cannot serialize backup: {e}"))?;
    fs::write(dir.join("snapshot.json"), json)
        .map_err(|e| format!("cannot write snapshot.json: {e}"))?;
    write_undo_reg(dir, undo_sections)?;
    info!(target: "backup", "backup written to {} (action={action}, entry={entry_id}, {} top-level keys)", dir.display(), file.keys.len());
    Ok(())
}

// ---------------------------------------------------------------------------
// Packaged (MSIX) menu modules
// ---------------------------------------------------------------------------

/// One context-menu verb a Store (MSIX) package declares in its manifest.
#[derive(Clone, Debug)]
struct PackagedVerb {
    /// The COM class that implements the menu item, brace form ("{…}").
    clsid: String,
    /// Manifest `Verb Id` — the same name Windows projects as the ghost
    /// classic verb key under `HKCR\<scope>\shell`.
    verb_id: String,
    /// Registry scope the manifest asks for ("Directory", "*", …).
    scope_key: &'static str,
    /// Package display name ("ChatGPT"), for fallback naming.
    package: String,
}

/// Value of `name="…"` inside a single XML tag.
fn xml_attr(tag: &str, name: &str) -> Option<String> {
    let needle = format!(r#"{}=""#, name);
    let start = tag.find(&needle)? + needle.len();
    let end = tag[start..].find('"')? + start;
    Some(tag[start..end].to_string())
}

/// CLSID in brace form, as the Blocked list and toggle ids spell it.
fn braced_guid(guid: &str) -> String {
    let trimmed = guid.trim();
    if trimmed.starts_with('{') {
        trimmed.to_string()
    } else {
        format!("{{{trimmed}}}")
    }
}

/// Pull the `(item_type, verb_id, clsid)` triples out of an AppxManifest.xml:
/// every `windows.fileExplorerContextMenus` extension, e.g.
/// `<desktop5:ItemType Type="Directory"><desktop5:Verb Id="…" Clsid="…"/>`.
fn parse_manifest_context_menu_verbs(xml: &str) -> Vec<(String, String, String)> {
    const MARKER: &str = r#"Category="windows.fileExplorerContextMenus""#;
    let mut out = Vec::new();
    let mut search_from = 0;
    while let Some(at) = xml[search_from..].find(MARKER) {
        let start = search_from + at;
        // The extension ends at its own closing tag; nothing relevant nests
        // inside, and manifests put the next extension after it.
        let end = xml[start..]
            .find("</Extension>")
            .map(|e| start + e)
            .unwrap_or(xml.len());
        let block = &xml[start..end];
        let mut item_type: Option<String> = None;
        let mut tag_from = 0;
        while let Some(open) = block[tag_from..].find('<') {
            let open = tag_from + open;
            let Some(close_rel) = block[open..].find('>') else {
                break;
            };
            let close = open + close_rel;
            let tag = &block[open + 1..close];
            if tag.starts_with("desktop5:ItemType") || tag.starts_with("desktop4:ItemType") {
                item_type = xml_attr(tag, "Type");
            } else if tag.starts_with("desktop5:Verb") {
                if let (Some(id), Some(clsid)) = (xml_attr(tag, "Id"), xml_attr(tag, "Clsid")) {
                    out.push((
                        item_type.clone().unwrap_or_default(),
                        id,
                        braced_guid(&clsid),
                    ));
                }
            }
            tag_from = close + 1;
        }
        search_from = end + 1;
        if search_from >= xml.len() {
            break;
        }
    }
    out
}

/// Registry scope a manifest `ItemType` asks for.
fn scope_key_for_item_type(item_type: &str) -> Option<&'static str> {
    match item_type {
        "Directory" => Some("Directory"),
        "Directory.Background" => Some("Directory\\Background"),
        "Folder" => Some("Folder"),
        "*" => Some("*"),
        _ => None,
    }
}

/// Read every installed package's manifest once per process and collect the
/// context-menu verbs they declare. Windows records the per-user package list
/// (with install paths) in the registry, and the manifest files themselves
/// are readable without admin rights.
fn packaged_menu_verbs() -> &'static [PackagedVerb] {
    static CACHE: OnceLock<Vec<PackagedVerb>> = OnceLock::new();
    CACHE.get_or_init(|| {
        let started = Instant::now();
        let mut out: Vec<PackagedVerb> = Vec::new();
        let mut seen: BTreeSet<(String, String, &str)> = BTreeSet::new();
        let mut with_menus = 0usize;
        let mut scanned = 0usize;
        if let Some(packages) = open_read(HKEY_CURRENT_USER, PACKAGES_PATH) {
            for item in packages.enum_keys() {
                let Ok(full_name) = item else { continue };
                let Ok(key) = packages.open_subkey(&full_name) else { continue };
                let Some(root) = value_string(&key, "PackageRootFolder") else { continue };
                let Ok(xml) = fs::read_to_string(format!("{root}\\AppxManifest.xml")) else {
                    continue;
                };
                scanned += 1;
                // Cheap reject before any parsing: nearly every package
                // declares no context menus at all.
                if !xml.contains("fileExplorerContextMenus") {
                    continue;
                }
                with_menus += 1;
                let mut display =
                    value_string(&key, "DisplayName").unwrap_or_else(|| full_name.clone());
                if display.starts_with("@{") {
                    // Unresolved resource string — the package family name
                    // ("Microsoft.WindowsTerminal") reads better than "@{…}".
                    display = full_name.split('_').next().unwrap_or(&full_name).to_string();
                }
                for (item_type, verb_id, clsid) in parse_manifest_context_menu_verbs(&xml) {
                    let Some(scope_key) = scope_key_for_item_type(&item_type) else {
                        warn!(
                            target: "registry",
                            "packaged menus: {full_name} declares ItemType {item_type:?} for verb {verb_id:?} — not a known scope, skipping"
                        );
                        continue;
                    };
                    // Package updates leave older version registrations
                    // behind; the same verb can be declared twice.
                    if !seen.insert((clsid.to_lowercase(), verb_id.to_lowercase(), scope_key)) {
                        continue;
                    }
                    out.push(PackagedVerb {
                        clsid,
                        verb_id,
                        scope_key,
                        package: display.clone(),
                    });
                }
            }
        }
        info!(
            target: "registry",
            "packaged menus: {scanned} package manifest(s) read in {:?}, {with_menus} with menu modules, {} menu verb(s)",
            started.elapsed(),
            out.len()
        );
        out
    })
}

/// The packaged menu module behind a ghost classic verb key, if any: the
/// manifest must declare this verb, and the ghost must smell like a package
/// projection (its command runs from WindowsApps, or it names no command) so
/// ordinary verbs are never misclassified.
fn packaged_owner<'a>(
    packaged: &'a [PackagedVerb],
    verb: &str,
    command: Option<&str>,
) -> Option<&'a PackagedVerb> {
    let looks_packaged = match command {
        None => true,
        Some(c) => c.to_lowercase().contains("windowsapps"),
    };
    if !looks_packaged {
        return None;
    }
    packaged
        .iter()
        .find(|p| p.verb_id.eq_ignore_ascii_case(verb))
}

/// "on" / "off_user" / "off_machine" for a module CLSID against the Blocked
/// lists — the only thing that decides visibility for packaged menus.
fn blocked_state(
    clsid: &str,
    blocked_user: &BTreeSet<String>,
    blocked_machine: &BTreeSet<String>,
) -> &'static str {
    if blocked_machine
        .iter()
        .any(|b| b.eq_ignore_ascii_case(clsid))
    {
        "off_machine"
    } else if blocked_user.iter().any(|b| b.eq_ignore_ascii_case(clsid)) {
        "off_user"
    } else {
        "on"
    }
}

/// Best-effort title for a packaged verb with no ghost key to read a display
/// name from: "OpenProjectInCodex" → "Open Project In Codex".
fn prettify_verb_id(verb: &str) -> String {
    let chars: Vec<char> = verb.chars().collect();
    let mut out = String::new();
    for (i, &c) in chars.iter().enumerate() {
        if c == '_' || c == '-' {
            out.push(' ');
            continue;
        }
        if i > 0 && c.is_uppercase() && chars[i - 1].is_lowercase() {
            out.push(' ');
        }
        out.push(c);
    }
    out
}

// ---------------------------------------------------------------------------
// Scan
// ---------------------------------------------------------------------------

struct HandlerAcc {
    /// CLSID exactly as first seen — it is the entry id and the value name
    /// the Blocked list uses.
    clsid: String,
    /// Handler key names this CLSID is registered under, across scopes.
    labels: Vec<String>,
    scopes: BTreeSet<String>,
    user: bool,
    machine: bool,
}

fn handler_source(user: bool, machine: bool) -> &'static str {
    match (user, machine) {
        (true, true) => "Machine+User",
        (true, false) => "User",
        (false, true) => "Machine",
        _ => "Unknown",
    }
}

/// Describe the shell extension `clsid`, registered under `labels`.
fn describe_registered_handler(
    hkcr: &RegKey,
    clsid: &str,
    labels: &[String],
    approved: &BTreeMap<String, String>,
) -> (Description, Module) {
    let module = inspect_module(hkcr, clsid);
    let title = clsid_name(hkcr, clsid);
    let approved_text = approved
        .iter()
        .find(|(id, _)| id.eq_ignore_ascii_case(clsid))
        .map(|(_, text)| text.as_str());
    let desc = describe_handler(
        Some(clsid),
        &module,
        title.as_deref(),
        labels,
        approved_text,
    );
    (desc, module)
}

fn source_of_handler_key(scope: &str, label: &str) -> (bool, bool) {
    let user_path = format!("{USER_CLASSES}\\{scope}\\shellex\\ContextMenuHandlers\\{label}");
    let machine_path = format!("{MACHINE_CLASSES}\\{scope}\\shellex\\ContextMenuHandlers\\{label}");
    (
        open_read(HKEY_CURRENT_USER, &user_path).is_some(),
        open_read(HKEY_LOCAL_MACHINE, &machine_path).is_some(),
    )
}

/// Does this string carry no usable information (GUID, empty, cryptic)?
fn looks_like_junk(s: &str) -> bool {
    let t = s.trim();
    if t.len() < 4 {
        return true;
    }
    let hexish = t
        .chars()
        .all(|c| c.is_ascii_hexdigit() || c == '-' || c == '{' || c == '}' || c == ' ');
    hexish && t.matches('-').count() >= 4
}

/// "Adobe.Acrobat.ContextMenu" -> "Adobe Acrobat Context Menu",
/// "MEGASyncExt" -> "MEGA Sync Ext", "{90AA3A4E-...}" -> junk.
fn prettify_label(label: &str) -> String {
    let dotted = label.replace('.', " ");
    let chars: Vec<char> = dotted.chars().collect();
    let mut out = String::with_capacity(dotted.len() + 8);
    for (i, c) in chars.iter().enumerate() {
        if c.is_uppercase() && i > 0 {
            let prev = chars[i - 1];
            let next = chars.get(i + 1).copied();
            let boundary = prev.is_lowercase()
                || prev.is_ascii_digit()
                || (prev.is_uppercase() && next.is_some_and(|n| n.is_lowercase()));
            if boundary {
                out.push(' ');
            }
        }
        out.push(*c);
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Clean one candidate display name.
fn clean_candidate(s: &str) -> String {
    let mut out = strip_accelerator(s).trim().to_string();
    for suffix in [" Class", " class"] {
        if let Some(stripped) = out.strip_suffix(suffix) {
            out = stripped.trim().to_string();
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn clsid_name(hkcr: &RegKey, clsid: &str) -> Option<String> {
    hkcr.open_subkey(format!("CLSID\\{clsid}"))
        .ok()
        .and_then(|k| default_value(&k))
}

fn clsid_dll(hkcr: &RegKey, clsid: &str) -> Option<String> {
    hkcr.open_subkey(format!("CLSID\\{clsid}\\InprocServer32"))
        .ok()
        .and_then(|k| default_value(&k))
}

// ---------------------------------------------------------------------------
// What an entry is: ID resolution, implementing file, plain description
// ---------------------------------------------------------------------------

/// `{8-4-4-4-12 hex}` — the shape of every real CLSID.
fn is_guid(s: &str) -> bool {
    let b = s.trim().as_bytes();
    b.len() == 38
        && b[0] == b'{'
        && b[37] == b'}'
        && b[1..37].iter().enumerate().all(|(i, &c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

/// Which of a handler key's two name slots holds the CLSID. Windows records
/// it in the default value or — when that is empty or merely descriptive
/// ("Taskband Pin") — in the key's own name.
fn choose_clsid(default: Option<&str>, label: &str) -> Option<String> {
    default
        .filter(|v| is_guid(v))
        .map(str::to_string)
        .or_else(|| is_guid(label).then(|| label.to_string()))
}

fn handler_clsid(key: &RegKey, label: &str) -> Option<String> {
    choose_clsid(default_value(key).as_deref(), label)
}

// --- version resources -------------------------------------------------------

/// Publisher details from a file's version resource (the "Details" tab of its
/// Properties sheet). Read through version.dll — nothing from the file runs.
#[derive(Clone, Default)]
struct VersionInfo {
    description: String,
    product: String,
    company: String,
}

fn wide_z(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// One `\StringFileInfo\<lang><codepage>\<field>` string of a version resource.
fn version_string(data: &[u8], block: &str) -> Option<String> {
    let mut ptr: *mut core::ffi::c_void = std::ptr::null_mut();
    let mut len: u32 = 0;
    // SAFETY: every pointer comes from a live buffer sized by the API itself.
    let found = unsafe {
        VerQueryValueW(
            data.as_ptr().cast(),
            wide_z(block).as_ptr(),
            &mut ptr,
            &mut len,
        )
    };
    if found == 0 || ptr.is_null() {
        return None;
    }
    // `len` counts UTF-16 units, terminator included.
    let text = unsafe {
        let units = std::slice::from_raw_parts(ptr as *const u16, len as usize);
        String::from_utf16_lossy(units.split(|&u| u == 0).next().unwrap_or(&[]))
    };
    let text = text.trim().to_string();
    (!text.is_empty()).then_some(text)
}

fn read_version_info(path: &Path) -> Option<VersionInfo> {
    let wide = wide_z(&path.to_string_lossy());
    // SAFETY: as above; `data` holds the `size` bytes the first call asked for.
    let size = unsafe { GetFileVersionInfoSizeW(wide.as_ptr(), std::ptr::null_mut()) };
    if size == 0 {
        debug!(target: "registry", "{}: no version resource", path.display());
        return None;
    }
    let mut data = vec![0u8; size as usize];
    if unsafe { GetFileVersionInfoW(wide.as_ptr(), 0, size, data.as_mut_ptr().cast()) } == 0 {
        debug!(target: "registry", "{}: cannot read version resource", path.display());
        return None;
    }
    // Use the first language/codepage pair the file publishes its strings in.
    let mut pair: *mut core::ffi::c_void = std::ptr::null_mut();
    let mut pair_len: u32 = 0;
    let has_pairs = unsafe {
        VerQueryValueW(
            data.as_ptr().cast(),
            wide_z(r"\VarFileInfo\Translation").as_ptr(),
            &mut pair,
            &mut pair_len,
        )
    } != 0;
    let block = if has_pairs && !pair.is_null() && pair_len >= 4 {
        let lang = unsafe { std::slice::from_raw_parts(pair as *const u16, 2) };
        format!(r"\StringFileInfo\{:04x}{:04x}\", lang[0], lang[1])
    } else {
        // Without a translation table a file virtually always carries US-English Unicode strings.
        r"\StringFileInfo\040904b0\".to_string()
    };
    let field = |name: &str| version_string(&data, &format!("{block}{name}")).unwrap_or_default();
    let info = VersionInfo {
        description: field("FileDescription"),
        product: field("ProductName"),
        company: field("CompanyName"),
    };
    let empty = info.description.is_empty() && info.product.is_empty() && info.company.is_empty();
    (!empty).then_some(info)
}

// --- the implementing file ---------------------------------------------------

/// What could be established about the file implementing a shell extension.
struct Module {
    /// Full path of the implementing file, when the registry names one.
    path: Option<String>,
    /// The path is set but nothing is there — left over from an uninstalled app.
    missing: bool,
    /// The file ships with Windows: it lives under the Windows directory and
    /// is published by Microsoft.
    windows: bool,
    version: Option<VersionInfo>,
}

impl Module {
    fn unknown() -> Self {
        Module {
            path: None,
            missing: false,
            windows: false,
            version: None,
        }
    }

    /// Short name of what the file belongs to: the product it names in its
    /// version resource, else the folder it was installed in.
    fn brand(&self) -> Option<String> {
        if let Some(product) = self
            .version
            .as_ref()
            .map(|v| v.product.trim())
            .filter(|p| !p.is_empty())
        {
            return Some(product.to_string());
        }
        self.path.as_deref().and_then(|p| {
            Path::new(p)
                .parent()?
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
        })
    }

    /// File name only ("shell32.dll").
    fn file_name(&self) -> Option<String> {
        self.path.as_deref().and_then(|p| {
            Path::new(p)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
        })
    }
}

/// Minimal percent-decoding for a `file:///` URL (spaces arrive as `%20`).
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Some(b) = std::str::from_utf8(&bytes[i + 1..i + 3])
                .ok()
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
            {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

/// `.NET` extensions register the runtime (`mscoree.dll`) rather than their
/// own assembly; the assembly's real location is in `CodeBase`.
fn dotnet_code_base(hkcr: &RegKey, clsid: &str) -> Option<String> {
    let key = hkcr
        .open_subkey(format!("CLSID\\{clsid}\\InprocServer32"))
        .ok()?;
    let url = value_string(&key, "CodeBase")?;
    let decoded = percent_decode(url.strip_prefix("file:///")?);
    (!decoded.is_empty()).then(|| decoded.replace('/', "\\"))
}

fn inspect_module(hkcr: &RegKey, clsid: &str) -> Module {
    let registered = match clsid_dll(hkcr, clsid) {
        Some(dll) => dll,
        None => return Module::unknown(),
    };
    let full = if registered.trim().eq_ignore_ascii_case("mscoree.dll") {
        match dotnet_code_base(hkcr, clsid) {
            Some(path) => path,
            None => {
                debug!(target: "registry", "{clsid}: .NET extension without a CodeBase location");
                return Module::unknown();
            }
        }
    } else {
        system_path(&registered)
    };
    let missing = !Path::new(&full).is_file();
    if missing {
        info!(target: "registry", "{clsid}: implementing file not found on disk: {full}");
    }
    let version = if missing {
        None
    } else {
        read_version_info(Path::new(&full))
    };
    let by_microsoft = version
        .as_ref()
        .map(|v| v.company.to_ascii_lowercase().contains("microsoft"))
        .unwrap_or(true);
    Module {
        windows: is_under_windows(&full) && by_microsoft,
        path: Some(full),
        missing,
        version,
    }
}

// --- naming -------------------------------------------------------------------

/// Words that name no product. A title built only from these ("AccExt Class",
/// "SimpleShlExt", "DesktopContext Class") tells a user nothing.
const GENERIC_WORDS: &[&str] = &[
    "extension",
    "context",
    "handler",
    "library",
    "dynamic",
    "desktop",
    "explorer",
    "property",
    "service",
    "simple",
    "windows",
    "microsoft",
    "module",
    "class",
    "shell",
    "folder",
    "drive",
    "file",
    "image",
    "link",
    "page",
    "verb",
    "sync",
    "shl",
    "ext",
    "img",
    "dll",
    "lib",
    "ui",
    "menu",
];

/// Does a name carry a product or feature a user could recognise?
fn is_meaningful(s: &str) -> bool {
    let mut left = s.to_ascii_lowercase();
    for word in GENERIC_WORDS {
        left = left.replace(word, "");
    }
    left.chars().filter(|c| c.is_ascii_alphanumeric()).count() >= 4 && !looks_like_junk(s)
}

/// The CLSID's own title, when it says something a user could recognise.
fn registry_handler_title(clsid_title: Option<&str>) -> Option<String> {
    clsid_title
        .map(clean_candidate)
        .filter(|c| is_meaningful(c))
}

/// Best display name the registry alone gives a handler whose CLSID title is
/// unusable: the most informative of its handler key names and its Approved
/// description.
fn registry_handler_fallback(labels: &[String], approved: Option<&str>) -> Option<String> {
    // Key names are identifiers ("Adobe.Acrobat.ContextMenu"); Approved text already reads.
    let from_labels = labels
        .iter()
        .map(|l| prettify_label(l))
        .filter(|c| is_meaningful(c));
    let from_approved = approved
        .map(clean_candidate)
        .into_iter()
        .filter(|c| is_meaningful(c));
    from_labels.chain(from_approved).max_by_key(|c| c.len())
}

// --- descriptions -------------------------------------------------------------

/// Everything the UI says about one entry.
struct Description {
    /// Name shown in the list.
    name: String,
    /// The registry's own name, when `name` is a friendlier one.
    registry_name: Option<String>,
    /// One plain sentence on what the entry does.
    what: String,
    verdict: Verdict,
}

/// Name, sentence and verdict for an extension the catalogue doesn't know,
/// going by the file that implements it.
fn module_facts(module: &Module) -> (String, String, Verdict) {
    let Some(path) = module.path.as_deref() else {
        return (
            "Unidentified extension".into(),
            "No module is registered for this entry, so there is nothing to describe.".into(),
            Verdict::Unknown,
        );
    };
    let file = module.file_name().unwrap_or_default();
    let brand = module.brand().unwrap_or_else(|| path.to_string());
    if module.missing {
        return (
            brand.clone(),
            format!("Left over from {brand}: its module ({file}) is missing, so this entry does nothing."),
            Verdict::Broken,
        );
    }
    let description = module
        .version
        .as_ref()
        .map(|v| v.description.trim())
        .unwrap_or("");
    if module.windows {
        return (
            format!("Windows · {file}"),
            format!("Part of Windows ({file})."),
            Verdict::Optional,
        );
    }
    let what = if is_meaningful(description) && !description.eq_ignore_ascii_case(&brand) {
        format!("Added by {brand}: {description}.")
    } else {
        format!("Added by {brand}.")
    };
    let name = if is_meaningful(description) {
        description.to_string()
    } else {
        brand
    };
    (name, what, Verdict::App)
}

/// Name, meaning and verdict for a shell extension. `module` is what
/// implements it; the other arguments are the names the registry offers.
fn describe_handler(
    clsid: Option<&str>,
    module: &Module,
    clsid_title: Option<&str>,
    labels: &[String],
    approved: Option<&str>,
) -> Description {
    let Some(clsid) = clsid else {
        return Description {
            name: "Unidentified extension".into(),
            registry_name: None,
            what: "This entry has no extension ID, so it cannot work — or be hidden from here."
                .into(),
            verdict: Verdict::Broken,
        };
    };
    let known = catalog::handler(clsid);
    let registry_name = registry_handler_title(clsid_title);
    let (fallback_name, fallback_what, fallback_verdict) = module_facts(module);
    let name = known
        .map(|k| k.title.to_string())
        .or_else(|| registry_name.clone())
        .or_else(|| registry_handler_fallback(labels, approved))
        .unwrap_or(fallback_name);
    let (mut what, mut verdict) = known
        .map(|k| (k.what.to_string(), k.verdict))
        .unwrap_or((fallback_what, fallback_verdict));
    if module.missing && known.is_some() {
        // The catalogue knows the name, but with no module on disk the entry is dead all the same.
        verdict = Verdict::Broken;
        what.push_str(" Its module is missing from this PC, so this entry does nothing.");
    }
    Description {
        registry_name: registry_name.filter(|r| *r != name),
        what,
        verdict,
        name,
    }
}

/// How a menu command is carried out. This decides whether Explorer can show
/// it, whether it is healthy, and what hiding it means.
struct VerbFacts {
    command: Option<String>,
    /// A submenu: its items live under another key.
    submenu: bool,
    /// File Explorer performs it itself; there is no program to launch.
    explorer_handled: bool,
    /// `ProgrammaticAccessOnly`: hidden from menus by design.
    programmatic_only: bool,
    /// Only appears while Shift is held.
    extended: bool,
    /// `Some(true)` for a Windows command, `Some(false)` for an installed
    /// program's, `None` when it can't be told.
    windows: Option<bool>,
    /// Product behind an Explorer command implemented by an installed program.
    brand: Option<String>,
}

impl VerbFacts {
    /// Nothing says how to run it, so Explorer has nothing to show.
    fn broken(&self) -> bool {
        self.command.is_none() && !self.submenu && !self.explorer_handled && !self.programmatic_only
    }

    /// File name of the program it starts ("Code.exe").
    fn exe_name(&self) -> Option<String> {
        let program = program_from_command(self.command.as_deref()?)?;
        Path::new(&program)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
    }
}

/// Program behind an `Icon` value: a path, optionally followed by `,index`.
fn icon_path(icon: &str) -> String {
    match icon.rsplit_once(',') {
        Some((path, index)) if index.trim().chars().all(|c| c.is_ascii_digit()) => {
            path.trim().to_string()
        }
        _ => icon.trim().to_string(),
    }
}

/// Where a menu command comes from, judged by what it launches: `Some(true)`
/// for a Windows command, `Some(false)` for an installed program's, `None`
/// when it can't be told.
fn verb_origin(
    raw_name: Option<&str>,
    command: Option<&str>,
    vk: &RegKey,
    handler_module: Option<&Module>,
) -> Option<bool> {
    if let Some(module) = handler_module {
        return Some(module.windows);
    }
    // An indirect name ("@shell32.dll,-8506") points at the module owning the verb.
    if let Some(dll) = raw_name.and_then(indirect_dll_path) {
        return Some(is_under_windows(&dll));
    }
    // Else the program it launches, or the one whose icon it borrows.
    let program = command.and_then(program_from_command).or_else(|| {
        value_string(vk, "Icon").and_then(|icon| program_from_command(&icon_path(&icon)))
    })?;
    let full = system_path(&program);
    // A bare name only belongs to Windows if Windows actually ships it.
    if !program.contains('\\') && !Path::new(&full).is_file() {
        return Some(false);
    }
    Some(is_under_windows(&full))
}

fn verb_facts(
    hkcr: &RegKey,
    vk: &RegKey,
    raw_name: Option<&str>,
    command: Option<String>,
) -> VerbFacts {
    let has = |value: &str| has_value(vk, value);
    let command_handler = value_string(vk, "ExplorerCommandHandler").filter(|h| is_guid(h));
    // An Explorer command runs code from its handler's module.
    let handler_module = command_handler.as_deref().map(|h| inspect_module(hkcr, h));
    VerbFacts {
        windows: verb_origin(raw_name, command.as_deref(), vk, handler_module.as_ref()),
        brand: handler_module.as_ref().and_then(|m| m.brand()),
        command,
        submenu: has("SubCommands") || has("ExtendedSubCommandsKey"),
        explorer_handled: command_handler.is_some()
            || [
                "ExplorerHost",
                "LaunchExplorerFlags",
                "DelegateExecute",
                "CommandStateHandler",
            ]
            .iter()
            .any(|value| has(value)),
        programmatic_only: has("ProgrammaticAccessOnly"),
        extended: has("Extended"),
    }
}

const INTERNAL_VERB: &str = "Used by Windows itself — it never appears in a right-click menu.";

/// Name, meaning and verdict for a classic menu item. `registry_name` is the
/// best name derived from the verb key alone.
fn describe_verb(verb: &str, registry_name: &str, facts: &VerbFacts) -> Description {
    // Unless the command is known to come from an installed program, a verb
    // key named like a Windows one is the Windows one.
    let known = if facts.windows == Some(false) {
        None
    } else {
        catalog::verb(verb)
    };
    let name = known
        .map(|k| k.title.to_string())
        .unwrap_or_else(|| registry_name.to_string());
    let (what, verdict) = if facts.programmatic_only {
        (
            known.map(|k| k.what).unwrap_or(INTERNAL_VERB).to_string(),
            Verdict::Internal,
        )
    } else if verb.eq_ignore_ascii_case("open") {
        (
            "The double-click action for this item. Hiding it can stop double-click from opening it.".to_string(),
            Verdict::Keep,
        )
    } else if let Some(k) = known {
        (k.what.to_string(), k.verdict)
    } else if facts.broken() {
        (
            "Incomplete entry: it names no command to run, so nothing happens when it is clicked."
                .to_string(),
            Verdict::Broken,
        )
    } else {
        generic_verb_facts(facts)
    };
    Description {
        registry_name: (registry_name != name).then(|| registry_name.to_string()),
        what,
        verdict,
        name,
    }
}

/// Sentence and verdict for a menu command the catalogue doesn't know.
fn generic_verb_facts(facts: &VerbFacts) -> (String, Verdict) {
    let (mut what, verdict) = match facts.windows {
        Some(true) => {
            let what = if facts.submenu {
                "A submenu built into Windows.".to_string()
            } else if facts.command.is_none() {
                "A command File Explorer carries out itself — there is no program to launch."
                    .to_string()
            } else {
                format!(
                    "A command built into Windows: runs {}.",
                    facts.exe_name().unwrap_or_default()
                )
            };
            (what, Verdict::Optional)
        }
        Some(false) => {
            let what = if let Some(exe) = facts.exe_name() {
                format!("Shortcut that starts {exe}.")
            } else if let Some(brand) = facts.brand.as_deref() {
                format!("Menu added by {brand}.")
            } else if facts.submenu {
                "A submenu added by an installed program.".to_string()
            } else {
                "A command added by an installed program.".to_string()
            };
            (what, Verdict::App)
        }
        None => (
            "Couldn't tell what runs this command.".to_string(),
            Verdict::Unknown,
        ),
    };
    if facts.extended {
        what.push_str(" Hold Shift while right-clicking to see it.");
    }
    (what, verdict)
}

fn scope_rank(entry: &Entry) -> usize {
    entry
        .scopes
        .iter()
        .map(|s| SCOPES.iter().position(|d| d.label == *s).unwrap_or(99))
        .min()
        .unwrap_or(99)
}

fn kind_rank(entry: &Entry) -> u8 {
    match entry.state.as_str() {
        "broken" => 2,
        _ if entry.kind == "handler" => 0,
        _ => 1,
    }
}

/// Read-only scan of everything that injects itself into right-click menus.
pub fn scan() -> Result<ScanResult, String> {
    let hkcr = RegKey::predef(HKEY_CLASSES_ROOT);
    let approved: BTreeMap<String, String> = open_read(HKEY_LOCAL_MACHINE, APPROVED_PATH)
        .map(|k| {
            k.enum_values()
                .flatten()
                .map(|(n, v)| {
                    let description = describe_value(&n, &v).data;
                    (n, description)
                })
                .collect()
        })
        .unwrap_or_default();
    let blocked_user: BTreeSet<String> = open_read(HKEY_CURRENT_USER, BLOCKED_USER_PATH)
        .map(|k| k.enum_values().flatten().map(|(n, _)| n).collect())
        .unwrap_or_default();
    let blocked_machine: BTreeSet<String> = open_read(HKEY_LOCAL_MACHINE, BLOCKED_MACHINE_PATH)
        .map(|k| k.enum_values().flatten().map(|(n, _)| n).collect())
        .unwrap_or_default();
    let packaged = packaged_menu_verbs();

    let mut warnings: Vec<String> = Vec::new();
    let mut entries: Vec<Entry> = Vec::new();
    let mut handlers: BTreeMap<String, HandlerAcc> = BTreeMap::new();
    let mut unresolved_names = 0usize;
    // Ghost verb keys already represented as a packaged entry, by
    // (clsid, verb id) — used to skip the manifest-only extras pass.
    let mut packaged_emitted: BTreeSet<(String, String)> = BTreeSet::new();
    // Commands of the classic verbs kept as plain verbs: a packaged module
    // whose CLSID a classic command names (DelegateExecute) is the SAME menu
    // row, not a second entry.
    let mut classic_commands: Vec<String> = Vec::new();

    for scope in SCOPES {
        // --- shell-extension DLL handlers -------------------------------
        let handlers_path = format!("{}\\shellex\\ContextMenuHandlers", scope.key);
        if let Ok(key) = hkcr.open_subkey(&handlers_path) {
            for item in key.enum_keys() {
                let label = match item {
                    Ok(l) => l,
                    Err(e) => {
                        warnings.push(format!("{handlers_path}: {e}"));
                        continue;
                    }
                };
                let sub = match key.open_subkey(&label) {
                    Ok(s) => s,
                    Err(e) => {
                        warnings.push(format!("{handlers_path}\\{label}: {e}"));
                        continue;
                    }
                };
                let Some(clsid) = handler_clsid(&sub, &label) else {
                    // A key that names no CLSID points at nothing: it cannot
                    // work, and the Blocked list cannot hide it.
                    let (user, machine) = source_of_handler_key(scope.key, &label);
                    let desc = describe_handler(
                        None,
                        &Module::unknown(),
                        None,
                        std::slice::from_ref(&label),
                        None,
                    );
                    entries.push(Entry {
                        id: format!("x|{}|{}", scope.key, label),
                        kind: "handler".into(),
                        name: desc.name,
                        label: Some(label.clone()),
                        app: None,
                        scopes: vec![scope.label.to_string()],
                        clsid: None,
                        dll: None,
                        command: None,
                        source: handler_source(user, machine).into(),
                        state: "broken".into(),
                        verdict: desc.verdict,
                        what: desc.what,
                        registry_name: desc.registry_name,
                    });
                    continue;
                };
                let acc = handlers
                    .entry(clsid.to_ascii_lowercase())
                    .or_insert_with(|| HandlerAcc {
                        clsid: clsid.clone(),
                        labels: Vec::new(),
                        scopes: BTreeSet::new(),
                        user: false,
                        machine: false,
                    });
                if !acc.labels.contains(&label) {
                    acc.labels.push(label.clone());
                }
                acc.scopes.insert(scope.label.to_string());
                let (user, machine) = source_of_handler_key(scope.key, &label);
                acc.user |= user;
                acc.machine |= machine;
            }
        }

        // --- classic (static) menu items ---------------------------------
        let verbs_path = format!("{}\\shell", scope.key);
        if let Ok(key) = hkcr.open_subkey(&verbs_path) {
            for item in key.enum_keys() {
                let verb = match item {
                    Ok(v) => v,
                    Err(e) => {
                        warnings.push(format!("{verbs_path}: {e}"));
                        continue;
                    }
                };
                let vk = match key.open_subkey(&verb) {
                    Ok(v) => v,
                    Err(e) => {
                        warnings.push(format!("{verbs_path}\\{verb}: {e}"));
                        continue;
                    }
                };
                let raw_name = value_string(&vk, "MUIVerb").or_else(|| default_value(&vk));
                let looks_indirect = raw_name
                    .as_deref()
                    .map(|r| r.trim().starts_with('@'))
                    .unwrap_or(false);
                let resolved_indirect = raw_name.as_deref().and_then(resolve_indirect_string);
                let registry_name = match resolved_indirect.as_deref() {
                    Some(resolved) => strip_accelerator(resolved),
                    None => friendly_display_name(raw_name.as_ref(), &verb),
                };
                if looks_indirect && resolved_indirect.is_none() {
                    unresolved_names += 1;
                }
                let command = vk
                    .open_subkey("command")
                    .ok()
                    .and_then(|c| default_value(&c));
                let facts = verb_facts(&hkcr, &vk, raw_name.as_deref(), command.clone());
                let app = facts.brand.clone().or_else(|| {
                    friendly_location(command.as_deref().and_then(program_from_command).as_deref())
                });
                let desc = describe_verb(&verb, &registry_name, &facts);

                // A package menu module wearing a classic verb key: Explorer
                // renders the item from the package, so hide markers on this
                // key do nothing — manage it via the Blocked list instead.
                if let Some(pv) = packaged_owner(packaged, &verb, command.as_deref()) {
                    debug!(
                        target: "registry",
                        "scan: {}\\shell\\{verb} is driven by package menu module {} — managing it via Blocked",
                        scope.key, pv.clsid
                    );
                    packaged_emitted.insert((pv.clsid.to_lowercase(), pv.verb_id.to_lowercase()));
                    let state = blocked_state(&pv.clsid, &blocked_user, &blocked_machine);
                    entries.push(Entry {
                        id: format!("p|{}|{}|{}", scope.key, verb, pv.clsid),
                        kind: "packaged".into(),
                        name: desc.name,
                        label: None,
                        app: app.or_else(|| Some(pv.package.clone())),
                        scopes: vec![scope.label.to_string()],
                        clsid: Some(pv.clsid.clone()),
                        dll: None,
                        command,
                        source: if state == "off_machine" {
                            "Machine"
                        } else {
                            "User"
                        }
                        .into(),
                        state: state.into(),
                        verdict: desc.verdict,
                        what: desc.what,
                        registry_name: desc.registry_name,
                    });
                    continue;
                }

                let machine_key = open_read(
                    HKEY_LOCAL_MACHINE,
                    &format!("{MACHINE_CLASSES}\\{}\\shell\\{}", scope.key, verb),
                );
                let overlay_key = open_read(
                    HKEY_CURRENT_USER,
                    &format!("{USER_CLASSES}\\{}\\shell\\{}", scope.key, verb),
                );
                let machine_disabled = machine_key
                    .as_ref()
                    .map(|k| has_value(k, "LegacyDisable") || has_value(k, "Hidden"))
                    .unwrap_or(false);
                let overlay_disabled = overlay_key
                    .as_ref()
                    .map(|k| has_value(k, "LegacyDisable"))
                    .unwrap_or(false);

                let state = if machine_disabled {
                    "off_machine"
                } else if overlay_disabled {
                    "off_user"
                } else if desc.verdict == Verdict::Broken {
                    "broken"
                } else {
                    "on"
                };
                let source = if machine_key.is_some() {
                    "Machine"
                } else {
                    "User"
                };
                if let Some(c) = &command {
                    classic_commands.push(c.clone());
                }
                entries.push(Entry {
                    id: format!("v|{}|{}", scope.key, verb),
                    kind: "verb".into(),
                    name: desc.name,
                    label: None,
                    app,
                    scopes: vec![scope.label.to_string()],
                    clsid: None,
                    dll: None,
                    command,
                    source: source.into(),
                    state: state.into(),
                    verdict: desc.verdict,
                    what: desc.what,
                    registry_name: desc.registry_name,
                });
            }
        }
    }

    // Fold per-scope handler occurrences into one entry per CLSID.
    for (_, acc) in handlers {
        let is_blocked =
            |blocked: &BTreeSet<String>| blocked.iter().any(|b| b.eq_ignore_ascii_case(&acc.clsid));
        let state = if is_blocked(&blocked_machine) {
            "off_machine"
        } else if is_blocked(&blocked_user) {
            "off_user"
        } else {
            "on"
        };
        let (desc, module) = describe_registered_handler(&hkcr, &acc.clsid, &acc.labels, &approved);
        entries.push(Entry {
            id: format!("h|{}", acc.clsid),
            kind: "handler".into(),
            name: desc.name,
            label: acc.labels.first().cloned(),
            app: friendly_location(module.path.as_deref()),
            scopes: acc.scopes.into_iter().collect(),
            clsid: Some(acc.clsid.clone()),
            dll: clsid_dll(&hkcr, &acc.clsid),
            command: None,
            source: handler_source(acc.user, acc.machine).into(),
            state: state.into(),
            verdict: desc.verdict,
            what: desc.what,
            registry_name: desc.registry_name,
        });
    }

    // Package verbs with no ghost key in any scanned scope: still real menu
    // items (Explorer draws them from the package), just without a classic
    // key to read a display name from.
    for pv in packaged {
        if packaged_emitted.contains(&(pv.clsid.to_lowercase(), pv.verb_id.to_lowercase())) {
            continue;
        }
        // A classic verb that names this module's CLSID (DelegateExecute) is
        // the same single menu row — keep the classic entry, skip this one.
        let clsid_lc = pv.clsid.to_lowercase();
        if classic_commands
            .iter()
            .any(|c| c.to_lowercase().contains(&clsid_lc))
        {
            continue;
        }
        let Some(def) = SCOPES.iter().find(|d| d.key == pv.scope_key) else {
            continue;
        };
        let state = blocked_state(&pv.clsid, &blocked_user, &blocked_machine);
        let known = catalog::verb(&pv.verb_id);
        entries.push(Entry {
            id: format!("p|{}|{}|{}", def.key, pv.verb_id, pv.clsid),
            kind: "packaged".into(),
            name: known.map(|k| k.title.to_string()).unwrap_or_else(|| prettify_verb_id(&pv.verb_id)),
            label: None,
            app: Some(pv.package.clone()),
            scopes: vec![def.label.to_string()],
            clsid: Some(pv.clsid.clone()),
            dll: None,
            command: None,
            source: if state == "off_machine" { "Machine" } else { "User" }.into(),
            state: state.into(),
            verdict: known.map(|k| k.verdict).unwrap_or(Verdict::App),
            what: known
                .map(|k| k.what.to_string())
                .unwrap_or_else(|| format!(
                    "Menu command declared by the {} app package (Store app). Windows draws it from the package itself.",
                    pv.package
                )),
            registry_name: Some(pv.verb_id.clone()),
        });
    }

    entries.sort_by(|a, b| {
        scope_rank(a)
            .cmp(&scope_rank(b))
            .then_with(|| kind_rank(a).cmp(&kind_rank(b)))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    if unresolved_names > 0 {
        info!(target: "registry", "scan: {unresolved_names} indirect name(s) could not be resolved — showing the registry key name instead");
    }
    if !warnings.is_empty() {
        warn!(target: "registry", "scan produced {} warnings: {}", warnings.len(), warnings.join(" | "));
    }
    Ok(ScanResult {
        entries,
        warnings,
        blocked_user_count: blocked_user.len(),
        blocked_machine_count: blocked_machine.len(),
    })
}

// ---------------------------------------------------------------------------
// Toggle (hide / restore)
// ---------------------------------------------------------------------------

/// Hide or restore one entry. `id` shapes:
/// * `h|{clsid}` — shell-extension handler
/// * `v|<scope>|<verb>` — classic menu item
/// * `p|<scope>|<verb>|{clsid}` — packaged (MSIX) menu module
pub fn toggle(id: &str, enable: bool, backups_root: &Path) -> Result<ToggleResult, String> {
    let mut parts = id.splitn(3, '|');
    let kind = parts.next().unwrap_or("");
    match kind {
        "h" => {
            let clsid = parts.next().ok_or("malformed handler id")?;
            toggle_handler(clsid, enable, backups_root)
        }
        "v" => {
            let scope = parts.next().ok_or("malformed menu-item id")?;
            let verb = parts.next().ok_or("malformed menu-item id")?;
            toggle_verb(scope, verb, enable, backups_root)
        }
        "p" => {
            let scope = parts.next().ok_or("malformed packaged-menu id")?;
            let rest = parts.next().ok_or("malformed packaged-menu id")?;
            let (verb, clsid) = rest.rsplit_once('|').ok_or("malformed packaged-menu id")?;
            toggle_packaged(scope, verb, clsid, enable, backups_root)
        }
        _ => Err("This entry has no CLSID and cannot be hidden safely.".into()),
    }
}

fn is_machine_blocked(clsid: &str) -> bool {
    open_read(HKEY_LOCAL_MACHINE, BLOCKED_MACHINE_PATH)
        .map(|k| k.get_raw_value(clsid).is_ok())
        .unwrap_or(false)
}

fn toggle_handler(clsid: &str, enable: bool, backups_root: &Path) -> Result<ToggleResult, String> {
    // Validate input — the Blocked list only works for a real CLSID, and the
    // id arrives from the UI.
    let clsid = clsid.trim();
    if !is_guid(clsid) {
        let msg = "This entry has no valid extension ID, so it cannot be hidden from here.";
        error!(target: "registry", "toggle handler {clsid:?}: {msg}");
        return Err(msg.into());
    }
    let machine_blocked = is_machine_blocked(clsid);
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let blocked_key = match hkcu.open_subkey_with_flags(BLOCKED_USER_PATH, KEY_READ | KEY_SET_VALUE)
    {
        Ok(k) => Some(k),
        Err(e) => {
            warn!(target: "registry", "user Blocked key not openable (may not exist yet): {e}");
            None
        }
    };
    let user_blocked = blocked_key
        .as_ref()
        .map(|k| k.get_raw_value(clsid).is_ok())
        .unwrap_or(false);

    if enable {
        if machine_blocked {
            let msg = "This entry is blocked machine-wide; removing that block needs admin rights.";
            error!(target: "registry", "restore {clsid}: {msg}");
            return Err(msg.into());
        }
        if !user_blocked {
            let msg = "This entry is not hidden — nothing to restore.";
            error!(target: "registry", "restore {clsid}: {msg}");
            return Err(msg.into());
        }
        let key = blocked_key.expect("checked user_blocked above");
        let dir = new_backup_dir(backups_root, "restore-handler")?;
        let snap = snapshot_tree(HKEY_CURRENT_USER, BLOCKED_USER_PATH);
        let original = key
            .get_raw_value(clsid)
            .map_err(|e| format!("cannot read existing block for {clsid}: {e}"))?;
        let undo_line = reg_restore_line(&describe_value(clsid, &original));
        write_backup_files(
            &dir,
            "restore-handler",
            &format!("h|{clsid}"),
            vec![snap],
            "Import undo.reg into regedit to put this block back.",
            &[(hkcu_reg_path(BLOCKED_USER_PATH), vec![undo_line])],
        )?;
        key.delete_value(clsid)
            .map_err(|e| format!("failed to unblock {clsid}: {e}"))?;
        info!(target: "registry", "restored handler {clsid} (removed from HKCU Blocked)");
        Ok(ToggleResult {
            message: "It’s back on the right-click menu. Restart Explorer to apply everywhere."
                .into(),
            backup_dir: dir.display().to_string(),
        })
    } else {
        if user_blocked || machine_blocked {
            let msg = "This entry is already hidden.";
            error!(target: "registry", "hide {clsid}: {msg}");
            return Err(msg.into());
        }
        let dir = new_backup_dir(backups_root, "hide-handler")?;
        let snap = snapshot_tree(HKEY_CURRENT_USER, BLOCKED_USER_PATH);
        let undo = if snap.existed {
            (
                hkcu_reg_path(BLOCKED_USER_PATH),
                vec![format!("\"{}\"=-", escape_reg_string(clsid))],
            )
        } else {
            // The whole Blocked key is about to be created by us — undo by
            // deleting it entirely.
            (format!("[-{}]", hkcu_reg_path(BLOCKED_USER_PATH)), vec![])
        };
        write_backup_files(
            &dir,
            "hide-handler",
            &format!("h|{clsid}"),
            vec![snap],
            "Import undo.reg into regedit to undo this change.",
            &[undo],
        )?;
        let key = match blocked_key {
            Some(k) => k,
            None => {
                hkcu.create_subkey(BLOCKED_USER_PATH)
                    .map_err(|e| format!("cannot create Blocked key: {e}"))?
                    .0
            }
        };
        key.set_value(clsid, &"")
            .map_err(|e| format!("failed to write block for {clsid}: {e}"))?;
        info!(target: "registry", "hid handler {clsid} (added to HKCU Blocked)");
        Ok(ToggleResult {
            message: "It’s off every right-click menu. Restart Explorer to apply everywhere."
                .into(),
            backup_dir: dir.display().to_string(),
        })
    }
}

/// Validate a classes key path used to build a registry write path.
/// Allowed: the six scan scopes, a single progid key ("pngfile"), or
/// "SystemFileAssociations\<ext>". Everything else is rejected.
fn validate_classes_key(scope: &str) -> Result<(), String> {
    if SCOPES.iter().any(|s| s.key == scope) {
        return Ok(());
    }
    let parts: Vec<&str> = scope.split('\\').collect();
    if parts.is_empty() || parts.len() > 2 {
        return Err(format!("unsupported registry key: {scope}"));
    }
    if parts.len() == 2 && parts[0] != "SystemFileAssociations" {
        return Err(format!("unsupported registry key: {scope}"));
    }
    for part in parts {
        if part.is_empty() || part.len() > 80 || part.contains("..") || part.contains('\0') {
            return Err(format!("unsupported registry key: {scope}"));
        }
        if !part
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_.+- ()".contains(c))
        {
            return Err(format!("unsupported registry key: {scope}"));
        }
    }
    Ok(())
}

fn toggle_verb(
    scope: &str,
    verb: &str,
    enable: bool,
    backups_root: &Path,
) -> Result<ToggleResult, String> {
    // Validate inputs — we are about to build a registry path out of them.
    validate_classes_key(scope)?;
    if verb.is_empty()
        || verb.len() > 200
        || verb.contains('\\')
        || verb.contains('\0')
        || verb.starts_with('.')
    {
        return Err("invalid menu-item name".into());
    }
    let overlay_path = format!("{USER_CLASSES}\\{scope}\\shell\\{verb}");
    let machine_path = format!("{MACHINE_CLASSES}\\{scope}\\shell\\{verb}");
    let machine_disabled = open_read(HKEY_LOCAL_MACHINE, &machine_path)
        .map(|k| has_value(&k, "LegacyDisable") || has_value(&k, "Hidden"))
        .unwrap_or(false);
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let existing = hkcu.open_subkey(&overlay_path).ok();
    let overlay_disabled = existing
        .as_ref()
        .map(|k| has_value(k, "LegacyDisable"))
        .unwrap_or(false);

    if enable {
        if machine_disabled {
            let msg = "This item is hidden at machine level; unhiding it needs admin rights.";
            error!(target: "registry", "restore {overlay_path}: {msg}");
            return Err(msg.into());
        }
        if !overlay_disabled {
            let msg = "This item is not hidden — nothing to restore.";
            error!(target: "registry", "restore {overlay_path}: {msg}");
            return Err(msg.into());
        }
        let key = hkcu
            .open_subkey_with_flags(&overlay_path, KEY_READ | KEY_SET_VALUE)
            .map_err(|e| format!("cannot open {overlay_path}: {e}"))?;
        let dir = new_backup_dir(backups_root, "restore-menuitem")?;
        let snap = snapshot_tree(HKEY_CURRENT_USER, &overlay_path);
        let original = key.get_raw_value("LegacyDisable").ok();
        let undo_line = original
            .as_ref()
            .map(|v| reg_restore_line(&describe_value("LegacyDisable", v)))
            .unwrap_or_else(|| "\"LegacyDisable\"=\"\"".to_string());
        write_backup_files(
            &dir,
            "restore-menuitem",
            &format!("v|{scope}|{verb}"),
            vec![snap],
            "Import undo.reg into regedit to hide this item again.",
            &[(hkcu_reg_path(&overlay_path), vec![undo_line])],
        )?;
        key.delete_value("LegacyDisable")
            .map_err(|e| format!("failed to remove LegacyDisable from {overlay_path}: {e}"))?;
        info!(target: "registry", "restored menu item {overlay_path}");
        Ok(ToggleResult {
            message: "It’s back on the right-click menu. Restart Explorer to apply everywhere."
                .into(),
            backup_dir: dir.display().to_string(),
        })
    } else {
        if machine_disabled {
            let msg = "Already hidden (machine-level).";
            error!(target: "registry", "hide {overlay_path}: {msg}");
            return Err(msg.into());
        }
        if overlay_disabled {
            let msg = "Already hidden.";
            error!(target: "registry", "hide {overlay_path}: {msg}");
            return Err(msg.into());
        }
        let dir = new_backup_dir(backups_root, "hide-menuitem")?;
        let snap = snapshot_tree(HKEY_CURRENT_USER, &overlay_path);
        let undo = if snap.existed {
            // Key already exists with user data — we only ADD one value, so
            // undoing means deleting exactly that value.
            (
                hkcu_reg_path(&overlay_path),
                vec!["\"LegacyDisable\"=-".to_string()],
            )
        } else {
            // We are creating the whole key — undo by deleting it.
            (format!("[-{}]", hkcu_reg_path(&overlay_path)), vec![])
        };
        write_backup_files(
            &dir,
            "hide-menuitem",
            &format!("v|{scope}|{verb}"),
            vec![snap],
            "Import undo.reg into regedit to undo this change.",
            &[undo],
        )?;
        let (key, _) = hkcu
            .create_subkey(&overlay_path)
            .map_err(|e| format!("cannot create {overlay_path}: {e}"))?;
        key.set_value("LegacyDisable", &"")
            .map_err(|e| format!("cannot write LegacyDisable under {overlay_path}: {e}"))?;
        info!(target: "registry", "hid menu item {overlay_path}");
        Ok(ToggleResult {
            message: "It’s off the right-click menu. Restart Explorer to apply everywhere.".into(),
            backup_dir: dir.display().to_string(),
        })
    }
}

/// Hide/restore a packaged (MSIX) menu module. The working switch is the same
/// Blocked-CLSID list used for DLL handlers (`toggle_handler` — a single
/// mutation path): Explorer ignores `LegacyDisable` on package menus, so any
/// such marker a previous hide left on the ghost verb key is inert junk that
/// gets removed here too, fully backed up.
fn toggle_packaged(
    scope: &str,
    verb: &str,
    clsid: &str,
    enable: bool,
    backups_root: &Path,
) -> Result<ToggleResult, String> {
    validate_classes_key(scope)?;
    if !is_guid(clsid) {
        let msg = "This entry has no valid extension ID, so it cannot be hidden from here.";
        error!(target: "registry", "toggle packaged {scope}\\shell\\{verb} ({clsid}): {msg}");
        return Err(msg.into());
    }
    if verb.is_empty()
        || verb.len() > 200
        || verb.contains('\\')
        || verb.contains('\0')
        || verb.starts_with('.')
    {
        return Err("invalid menu-item name".into());
    }
    let cleaned = strip_ghost_legacy_disable(scope, verb, backups_root)?;
    let mut result = toggle_handler(clsid, enable, backups_root)?;
    if cleaned.is_some() {
        result
            .message
            .push_str(" Also removed a leftover hide marker that package menus ignore.");
    }
    Ok(result)
}

/// Remove the inert `LegacyDisable` marker from a package's ghost verb key,
/// snapshot first. Returns the backup dir when a marker was removed, None
/// when there was nothing to clean.
fn strip_ghost_legacy_disable(
    scope: &str,
    verb: &str,
    backups_root: &Path,
) -> Result<Option<PathBuf>, String> {
    let overlay_path = format!("{USER_CLASSES}\\{scope}\\shell\\{verb}");
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let Ok(key) = hkcu.open_subkey_with_flags(&overlay_path, KEY_READ | KEY_SET_VALUE) else {
        return Ok(None);
    };
    if !has_value(&key, "LegacyDisable") {
        return Ok(None);
    }
    let dir = new_backup_dir(backups_root, "clean-package-menuitem")?;
    let snap = snapshot_tree(HKEY_CURRENT_USER, &overlay_path);
    let original = key.get_raw_value("LegacyDisable").ok();
    let undo_line = original
        .as_ref()
        .map(|v| reg_restore_line(&describe_value("LegacyDisable", v)))
        .unwrap_or_else(|| "\"LegacyDisable\"=\"\"".to_string());
    write_backup_files(
        &dir,
        "clean-package-menuitem",
        &format!("p|{scope}|{verb}"),
        vec![snap],
        "Import undo.reg into regedit to put the marker back (Windows ignores it for package menus anyway).",
        &[(hkcu_reg_path(&overlay_path), vec![undo_line])],
    )?;
    key.delete_value("LegacyDisable")
        .map_err(|e| format!("failed to remove LegacyDisable from {overlay_path}: {e}"))?;
    info!(target: "registry", "removed inert LegacyDisable from package ghost key {overlay_path}");
    Ok(Some(dir))
}

// ---------------------------------------------------------------------------
// "What does a real menu look like?" — compose an actual right-click menu
// for a file type / folder / the desktop, straight from the registry.
// ---------------------------------------------------------------------------

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct PreviewItem {
    /// What the user actually reads in the menu.
    pub name: String,
    /// "handler" | "verb"
    pub kind: String,
    /// True when the item is absent from the real menu — hidden by the user,
    /// switched off by Windows, or internal plumbing. Dimmed in the preview.
    pub hidden: bool,
    /// Toggle id compatible with toggle() — None when there is nothing to switch.
    pub entry_id: Option<String>,
    /// Which registry layer contributed it (tooltip).
    pub origin: String,
    /// One plain sentence on what the item does.
    pub what: String,
    pub verdict: Verdict,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MenuPreview {
    pub title: String,
    pub items: Vec<PreviewItem>,
}

/// Load the Approved CLSID descriptions once per call (small table).
fn load_approved() -> BTreeMap<String, String> {
    open_read(HKEY_LOCAL_MACHINE, APPROVED_PATH)
        .map(|k| {
            k.enum_values()
                .flatten()
                .map(|(n, v)| {
                    let description = describe_value(&n, &v).data;
                    (n, description)
                })
                .collect()
        })
        .unwrap_or_default()
}

fn load_blocked(root: HKEY, path: &str) -> BTreeSet<String> {
    open_read(root, path)
        .map(|k| k.enum_values().flatten().map(|(n, _)| n).collect())
        .unwrap_or_default()
}

/// The progid Windows uses for `ext`, honoring the user's "Open with" choice.
fn progid_for_extension(hkcr: &RegKey, ext: &str) -> Option<String> {
    if let Ok(k) = hkcr.open_subkey(ext) {
        if let Some(p) = default_value(&k) {
            return Some(p);
        }
    }
    let user_choice =
        format!(r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\{ext}\UserChoice");
    open_read(HKEY_CURRENT_USER, &user_choice)
        .and_then(|k| default_value(&k))
        .filter(|p| hkcr.open_subkey(p).is_ok())
}

/// Compose what Explorer shows when right-clicking `target`:
/// ".png" (a file of this type), "folder", or "background".
pub fn preview_menu(target: &str) -> Result<MenuPreview, String> {
    let hkcr = RegKey::predef(HKEY_CLASSES_ROOT);
    let approved = load_approved();
    let blocked_user = load_blocked(HKEY_CURRENT_USER, BLOCKED_USER_PATH);
    let blocked_machine = load_blocked(HKEY_LOCAL_MACHINE, BLOCKED_MACHINE_PATH);
    let packaged = packaged_menu_verbs();
    // Ghost verb keys already shown as packaged rows, by (clsid, verb id).
    let mut packaged_emitted: BTreeSet<(String, String)> = BTreeSet::new();
    // Commands of the classic verbs shown as plain rows (see scan(): a
    // packaged module a classic command names is the same one menu row).
    let mut classic_commands: Vec<String> = Vec::new();

    let mut base_keys: Vec<(String, String)> = Vec::new();
    let title = match target {
        "folder" => {
            base_keys.push(("Directory".into(), "folders on disk".into()));
            base_keys.push(("Folder".into(), "folders (generic)".into()));
            base_keys.push(("AllFilesystemObjects".into(), "all objects".into()));
            base_keys.push(("*".into(), "all files".into()));
            "When you right-click a folder".to_string()
        }
        "background" => {
            base_keys.push(("Directory\\Background".into(), "folder background".into()));
            "When you right-click empty space in a folder or the desktop".to_string()
        }
        ext if ext.starts_with('.') => {
            let ext = ext.to_ascii_lowercase();
            if ext.len() > 16
                || !ext[1..]
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                return Err(format!("unsupported file extension: {ext}"));
            }
            if let Some(progid) = progid_for_extension(&hkcr, &ext) {
                base_keys.push((progid.clone(), format!("{ext} file type")));
            }
            base_keys.push((
                format!("SystemFileAssociations\\{ext}"),
                format!("{ext}-specific"),
            ));
            base_keys.push(("*".into(), "all files".into()));
            base_keys.push(("AllFilesystemObjects".into(), "all objects".into()));
            format!("When you right-click a {ext} file")
        }
        other => return Err(format!("unknown preview target: {other}")),
    };

    let mut items: Vec<PreviewItem> = Vec::new();
    let mut seen_verbs: BTreeSet<String> = BTreeSet::new();
    let mut seen_clsids: BTreeSet<String> = BTreeSet::new();

    for (key_path, origin) in &base_keys {
        // --- static menu items (verbs) -----------------------------------
        let verbs_path = format!("{key_path}\\shell");
        if let Ok(key) = hkcr.open_subkey(&verbs_path) {
            for item in key.enum_keys() {
                let verb = match item {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                let Ok(vk) = key.open_subkey(&verb) else {
                    continue;
                };
                let raw_name = value_string(&vk, "MUIVerb").or_else(|| default_value(&vk));
                let command = vk
                    .open_subkey("command")
                    .ok()
                    .and_then(|c| default_value(&c));
                let facts = verb_facts(&hkcr, &vk, raw_name.as_deref(), command.clone());
                // Skip nameless plumbing and dead keys: nothing would ever render in Explorer.
                if raw_name.is_none() && (facts.programmatic_only || facts.broken()) {
                    continue;
                }
                let resolved_indirect = raw_name.as_deref().and_then(resolve_indirect_string);
                let registry_name = match resolved_indirect {
                    Some(resolved) => strip_accelerator(&resolved),
                    None => friendly_display_name(raw_name.as_ref(), &verb),
                };
                let desc = describe_verb(&verb, &registry_name, &facts);

                // A package menu module wearing a classic verb key: shown
                // from the package, hidden only by blocking its module
                // CLSID — hide markers on the key do nothing.
                if let Some(pv) = packaged_owner(packaged, &verb, command.as_deref()) {
                    seen_verbs.insert(desc.name.to_lowercase());
                    seen_clsids.insert(pv.clsid.to_lowercase());
                    packaged_emitted.insert((pv.clsid.to_lowercase(), pv.verb_id.to_lowercase()));
                    let state = blocked_state(&pv.clsid, &blocked_user, &blocked_machine);
                    items.push(PreviewItem {
                        name: desc.name,
                        kind: "packaged".into(),
                        hidden: state != "on",
                        entry_id: Some(format!("p|{key_path}|{verb}|{}", pv.clsid)),
                        origin: origin.clone(),
                        what: desc.what,
                        verdict: desc.verdict,
                    });
                    continue;
                }

                // Same visible text = one row in the real menu; keep first.
                if !seen_verbs.insert(desc.name.to_lowercase()) {
                    continue;
                }

                let machine_disabled = open_read(
                    HKEY_LOCAL_MACHINE,
                    &format!("{MACHINE_CLASSES}\\{key_path}\\shell\\{verb}"),
                )
                .map(|k| has_value(&k, "LegacyDisable") || has_value(&k, "Hidden"))
                .unwrap_or(false);
                let overlay_disabled = open_read(
                    HKEY_CURRENT_USER,
                    &format!("{USER_CLASSES}\\{key_path}\\shell\\{verb}"),
                )
                .map(|k| has_value(&k, "LegacyDisable"))
                .unwrap_or(false);
                // Internal verbs are listed so the user knows they exist, but
                // they are not menu items — only one the user hid is switchable.
                let user_hidden = overlay_disabled && !machine_disabled;
                let entry_id = if desc.verdict == Verdict::Internal && !user_hidden {
                    None
                } else {
                    Some(format!("v|{key_path}|{verb}"))
                };
                if let Some(c) = &command {
                    classic_commands.push(c.clone());
                }
                items.push(PreviewItem {
                    name: desc.name,
                    kind: "verb".into(),
                    hidden: machine_disabled
                        || overlay_disabled
                        || desc.verdict == Verdict::Internal,
                    entry_id,
                    origin: origin.clone(),
                    what: desc.what,
                    verdict: desc.verdict,
                });
            }
        }

        // --- shell-extension handlers ------------------------------------
        let handlers_path = format!("{key_path}\\shellex\\ContextMenuHandlers");
        if let Ok(key) = hkcr.open_subkey(&handlers_path) {
            for item in key.enum_keys() {
                let label = match item {
                    Ok(l) => l,
                    Err(_) => continue,
                };
                let Ok(sub) = key.open_subkey(&label) else {
                    continue;
                };
                let Some(clsid) = handler_clsid(&sub, &label) else {
                    let desc = describe_handler(
                        None,
                        &Module::unknown(),
                        None,
                        std::slice::from_ref(&label),
                        None,
                    );
                    items.push(PreviewItem {
                        name: desc.name,
                        kind: "handler".into(),
                        hidden: true,
                        entry_id: None,
                        origin: origin.clone(),
                        what: desc.what,
                        verdict: desc.verdict,
                    });
                    continue;
                };
                if !seen_clsids.insert(clsid.to_lowercase()) {
                    continue;
                }
                let hidden = [&blocked_user, &blocked_machine]
                    .iter()
                    .any(|blocked| blocked.iter().any(|b| b.eq_ignore_ascii_case(&clsid)));
                let (desc, _) = describe_registered_handler(&hkcr, &clsid, &[label], &approved);
                items.push(PreviewItem {
                    name: desc.name,
                    kind: "handler".into(),
                    hidden,
                    entry_id: Some(format!("h|{clsid}")),
                    origin: origin.clone(),
                    what: desc.what,
                    verdict: desc.verdict,
                });
            }
        }
    }

    // Package verbs with no ghost key under this menu's scopes: still real
    // menu items, shown from the package's own declaration.
    for pv in packaged {
        if packaged_emitted.contains(&(pv.clsid.to_lowercase(), pv.verb_id.to_lowercase())) {
            continue;
        }
        // A classic verb that names this module's CLSID (DelegateExecute) is
        // the same single menu row — keep the classic row, skip this one.
        let clsid_lc = pv.clsid.to_lowercase();
        if classic_commands
            .iter()
            .any(|c| c.to_lowercase().contains(&clsid_lc))
        {
            continue;
        }
        let Some((key_path, origin_label)) = base_keys.iter().find(|(k, _)| k == pv.scope_key)
        else {
            continue;
        };
        let state = blocked_state(&pv.clsid, &blocked_user, &blocked_machine);
        let known = catalog::verb(&pv.verb_id);
        items.push(PreviewItem {
            name: known.map(|k| k.title.to_string()).unwrap_or_else(|| prettify_verb_id(&pv.verb_id)),
            kind: "packaged".into(),
            hidden: state != "on",
            entry_id: Some(format!("p|{key_path}|{}|{}", pv.verb_id, pv.clsid)),
            origin: origin_label.clone(),
            what: known
                .map(|k| k.what.to_string())
                .unwrap_or_else(|| format!(
                    "Menu command declared by the {} app package (Store app). Windows draws it from the package itself.",
                    pv.package
                )),
            verdict: known.map(|k| k.verdict).unwrap_or(Verdict::App),
        });
    }

    Ok(MenuPreview { title, items })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_png_lists_items_with_clean_names() {
        let preview = preview_menu(".png").expect("preview .png");
        assert!(
            preview.items.len() >= 5,
            "expected a real menu, got {:?}",
            preview.items.len()
        );
        for item in &preview.items {
            assert!(!item.name.is_empty());
            assert!(!item.name.contains('@'), "unresolved name: {}", item.name);
            assert!(
                !looks_like_junk(&item.name) || item.kind == "verb",
                "junk name leaked: {}",
                item.name
            );
            assert!(
                !item.what.trim().is_empty(),
                "no description for {}",
                item.name
            );
        }
    }

    #[test]
    fn preview_background_and_folder_work() {
        assert!(!preview_menu("background")
            .expect("background")
            .items
            .is_empty());
        assert!(!preview_menu("folder").expect("folder").items.is_empty());
    }

    #[test]
    fn junk_detection_works() {
        assert!(looks_like_junk("{90AA3A4E-1CBA-4233-B8BB-535773D48449}"));
        assert!(looks_like_junk(""));
        assert!(!looks_like_junk("7-Zip"));
        assert!(!looks_like_junk("Adobe Acrobat Context Menu"));
        assert_eq!(
            prettify_label("Adobe.Acrobat.ContextMenu"),
            "Adobe Acrobat Context Menu"
        );
    }

    #[test]
    fn clsid_can_live_in_the_key_name() {
        // Default value is the CLSID.
        let encryption = "{A470F8CF-A1E8-4f65-8335-227475AA5C46}";
        assert_eq!(
            choose_clsid(Some(encryption), "EncryptionMenu").as_deref(),
            Some(encryption)
        );
        // Default value is only a description: the key name is the CLSID.
        let taskbar_pin = "{90AA3A4E-1CBA-4233-B8BB-535773D48449}";
        assert_eq!(
            choose_clsid(Some("Taskband Pin"), taskbar_pin).as_deref(),
            Some(taskbar_pin)
        );
        // No default value at all.
        let previous_versions = "{596AB062-B4D2-4215-9F74-E9109B0A8153}";
        assert_eq!(
            choose_clsid(None, previous_versions).as_deref(),
            Some(previous_versions)
        );
        // Neither slot holds a CLSID.
        assert_eq!(choose_clsid(Some("Taskband Pin"), "Open With"), None);
        assert_eq!(choose_clsid(None, "Open With"), None);
    }

    #[test]
    fn guid_shape_is_checked() {
        assert!(is_guid("{09799AFB-AD67-11d1-ABCD-00C04FC30936}"));
        assert!(!is_guid("Taskband Pin"));
        assert!(!is_guid("{90AA3A4E-1CBA-4233-B8BB-535773D4844}"));
        assert!(!is_guid("{90AA3A4E-1CBA-4233-B8BB-535773D48449X}"));
    }

    #[test]
    fn generic_names_are_not_shown_as_titles() {
        for name in [
            "AccExt",
            "SimpleShlExt",
            "DesktopContext",
            "VCDImgContextMenu",
            "EPP",
            "",
        ] {
            assert!(!is_meaningful(name), "{name:?} should not pass as a title");
        }
        for name in [
            "7-Zip Shell Extension",
            "File Locksmith",
            "Previous Versions Property Page",
        ] {
            assert!(is_meaningful(name), "{name:?} is a real title");
        }
    }

    #[test]
    fn catalogue_lookups_ignore_case() {
        assert_eq!(
            catalog::handler("{A470F8CF-A1E8-4F65-8335-227475AA5C46}").map(|k| k.title),
            Some("Encrypt / Decrypt")
        );
        assert!(catalog::handler("Taskband Pin").is_none());
        assert_eq!(
            catalog::verb("3D Edit").map(|k| k.title),
            Some("Edit with Paint 3D")
        );
        assert!(catalog::verb("open").is_none());
    }

    #[test]
    fn percent_decoding_handles_spaces() {
        assert_eq!(
            percent_decode("C:/Program%20Files/File%20Converter/X.DLL"),
            "C:/Program Files/File Converter/X.DLL"
        );
        assert_eq!(percent_decode("plain"), "plain");
        assert_eq!(percent_decode("100%"), "100%");
    }

    /// Windows' own "Pin to taskbar" handler keeps a description, not a
    /// CLSID, in its default value. It must come out identified, healthy and
    /// recommended — not "unknown" and not "broken".
    #[test]
    fn taskbar_pin_handler_is_recognised() {
        let entries = scan().expect("scan").entries;
        let pin = entries
            .iter()
            .find(|e| e.clsid.as_deref() == Some("{90AA3A4E-1CBA-4233-B8BB-535773D48449}"))
            .expect("Windows registers the taskbar-pin handler for all file types");
        assert_eq!(pin.name, "Pin to taskbar");
        assert_eq!(pin.verdict, Verdict::Keep);
        assert_ne!(pin.state, "broken");
        assert!(
            pin.dll.as_deref().is_some_and(|d| !d.is_empty()),
            "its module should resolve"
        );
    }

    #[test]
    fn every_entry_is_described() {
        for e in scan().expect("scan").entries {
            assert!(!e.what.trim().is_empty(), "{} has no description", e.id);
            if e.state == "broken" {
                assert_eq!(
                    e.verdict,
                    Verdict::Broken,
                    "{} is broken but rated {:?}",
                    e.id,
                    e.verdict
                );
            }
        }
    }

    const CODEX_MANIFEST_SNIPPET: &str = r#"
        <com:SurrogateServer DisplayName="ChatGPT">
          <com:Class Id="d28d30e7-17f3-41d9-93f0-9bae6dc4884b" Path="app/resources/native/windows-account.node" ThreadingModel="STA" />
        </com:SurrogateServer>
        <desktop4:Extension Category="windows.fileExplorerContextMenus">
          <desktop4:FileExplorerContextMenus>
            <desktop5:ItemType Type="Directory">
              <desktop5:Verb Id="OpenProjectInCodex" Clsid="d28d30e7-17f3-41d9-93f0-9bae6dc4884b" />
            </desktop5:ItemType>
          </desktop4:FileExplorerContextMenus>
        </desktop4:Extension>
        <uap:Extension Category="windows.protocol">
          <uap:Protocol Name="codex" />
        </uap:Extension>"#;

    #[test]
    fn manifest_parse_extracts_packaged_verbs() {
        let verbs = parse_manifest_context_menu_verbs(CODEX_MANIFEST_SNIPPET);
        assert_eq!(verbs.len(), 1, "exactly one packaged verb: {verbs:?}");
        assert_eq!(verbs[0].0, "Directory");
        assert_eq!(verbs[0].1, "OpenProjectInCodex");
        assert_eq!(verbs[0].2, "{d28d30e7-17f3-41d9-93f0-9bae6dc4884b}");
        // Menus declared elsewhere (protocol handlers etc.) stay out.
        assert!(parse_manifest_context_menu_verbs(
            "<uap:Extension Category=\"windows.protocol\" />"
        )
        .is_empty());
    }

    #[test]
    fn only_package_shaped_ghosts_pair_with_manifests() {
        let packaged = [PackagedVerb {
            clsid: "{d28d30e7-17f3-41d9-93f0-9bae6dc4884b}".into(),
            verb_id: "OpenProjectInCodex".into(),
            scope_key: "Directory",
            package: "ChatGPT".into(),
        }];
        // A command that runs from WindowsApps = package projection.
        assert!(packaged_owner(
            &packaged,
            "OpenProjectInCodex",
            Some(r#""C:\Program Files\WindowsApps\OpenAI.Codex_26.707.12708.0_x64__2p2nqsd0c76g0\app\ChatGPT.exe" --open-project "%1""#)
        )
        .is_some());
        // No command at all (submenu shells) still pairs.
        assert!(packaged_owner(&packaged, "OpenProjectInCodex", None).is_some());
        // The same verb name from a normal install location is a classic verb.
        assert!(packaged_owner(
            &packaged,
            "OpenProjectInCodex",
            Some(r#""C:\Program Files\SomeApp\app.exe" /x"#)
        )
        .is_none());
        // Unrelated verbs never pair, even from WindowsApps.
        assert!(packaged_owner(
            &packaged,
            "SomeOtherVerb",
            Some(r#""C:\Program Files\WindowsApps\X\x.exe""#)
        )
        .is_none());
    }

    /// On a machine with the ChatGPT (Codex) package installed: the ghost
    /// verb must be reported as a packaged module whose state comes from the
    /// Blocked list — never as a plain verb (whose hide marker Explorer
    /// ignores) — and the folder preview must show the same entry.
    #[test]
    fn packaged_chatgpt_entry_is_not_a_plain_verb() {
        let packaged = packaged_menu_verbs();
        let Some(pv) = packaged.iter().find(|p| p.verb_id == "OpenProjectInCodex") else {
            return; // not installed on this machine — nothing to check
        };
        let entries = scan().expect("scan").entries;
        assert!(
            entries
                .iter()
                .all(|e| e.id != "v|Directory|OpenProjectInCodex"),
            "ghost verb leaked into the scan as a plain verb"
        );
        let entry = entries
            .iter()
            .find(|e| e.kind == "packaged" && e.clsid.as_deref() == Some(pv.clsid.as_str()))
            .expect("packaged ChatGPT entry in the scan");
        let blocked_user = load_blocked(HKEY_CURRENT_USER, BLOCKED_USER_PATH);
        let blocked_machine = load_blocked(HKEY_LOCAL_MACHINE, BLOCKED_MACHINE_PATH);
        let expected_state = blocked_state(&pv.clsid, &blocked_user, &blocked_machine);
        assert_eq!(entry.name, "Open project in ChatGPT");
        assert_eq!(entry.scopes, vec!["Folders on disk"]);
        assert_eq!(
            entry.state, expected_state,
            "state must reflect the Blocked list"
        );

        let preview = preview_menu("folder").expect("folder preview");
        let expected_id = format!("p|Directory|OpenProjectInCodex|{}", pv.clsid);
        let row = preview
            .items
            .iter()
            .find(|i| i.kind == "packaged" && i.name == "Open project in ChatGPT")
            .expect("packaged row in the folder preview");
        assert_eq!(row.entry_id.as_deref(), Some(expected_id.as_str()));
        assert_eq!(
            row.hidden,
            expected_state != "on",
            "preview hidden flag must match the Blocked list"
        );
    }

    #[test]
    fn packaged_verb_ids_prettify_readably() {
        assert_eq!(
            prettify_verb_id("OpenProjectInCodex"),
            "Open Project In Codex"
        );
        assert_eq!(prettify_verb_id("snake_case_verb"), "snake case verb");
        assert_eq!(prettify_verb_id("open"), "open");
    }

    /// Diagnostic: `cargo test dump_ -- --ignored --nocapture` prints what the
    /// UI shows for every entry. Read-only; needs a real registry. With
    /// `CMM_DUMP_DIR` set it also writes the same data as JSON (scan.json,
    /// preview-<target>.json) for mocking the UI outside the app.
    #[test]
    #[ignore]
    fn dump_scan_and_preview() {
        let scan = scan().expect("scan");
        for e in &scan.entries {
            eprintln!(
                "{:7} {:11} {:9} | {:40} | app={:?} | label={:?} | reg={:?} | {}",
                e.kind,
                e.state,
                format!("{:?}", e.verdict),
                e.name,
                e.app,
                e.label,
                e.registry_name,
                e.what
            );
        }
        for target in [".png", "folder", "background"] {
            let preview = preview_menu(target).expect("preview");
            eprintln!("--- preview {target}");
            for item in &preview.items {
                eprintln!(
                    "  {:3} {:6} {:9} | {:40} | {:?} | {}",
                    if item.hidden { "HID" } else { "" },
                    if item.entry_id.is_some() {
                        "toggle"
                    } else {
                        "-"
                    },
                    format!("{:?}", item.verdict),
                    item.name,
                    item.origin,
                    item.what
                );
            }
            if let Ok(dir) = std::env::var("CMM_DUMP_DIR") {
                let path = Path::new(&dir).join(format!("preview-{target}.json"));
                fs::write(
                    &path,
                    serde_json::to_string(&preview).expect("serialize preview"),
                )
                .unwrap_or_else(|e| panic!("cannot write {}: {e}", path.display()));
            }
        }
        if let Ok(dir) = std::env::var("CMM_DUMP_DIR") {
            let path = Path::new(&dir).join("scan.json");
            fs::write(&path, serde_json::to_string(&scan).expect("serialize scan"))
                .unwrap_or_else(|e| panic!("cannot write {}: {e}", path.display()));
        }
    }
}
