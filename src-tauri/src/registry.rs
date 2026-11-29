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
//!
//! Safety: before ANY mutation, a 100% snapshot (every value, every subkey,
//! recursively) of each key about to be touched is written to
//! `snapshot.json`, plus a regedit-importable `undo.reg`, into a per-action
//! backup folder. Only after both files are on disk does the app touch the
//! registry. The reverse action (hide <-> restore) uses only values this app
//! created — it never deletes or overwrites foreign data without a snapshot.

use log::{error, info, warn};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use winreg::enums::*;
use winreg::{RegKey, RegValue, HKEY};
use windows_sys::Win32::Foundation::FreeLibrary;
use windows_sys::Win32::System::LibraryLoader::{LoadLibraryExW, LOAD_LIBRARY_AS_DATAFILE};
use windows_sys::Win32::UI::WindowsAndMessaging::LoadStringW;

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
const APPROVED_PATH: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved";
const USER_CLASSES: &str = r"Software\Classes";
const MACHINE_CLASSES: &str = r"SOFTWARE\Classes";

struct ScopeDef {
    key: &'static str,
    label: &'static str,
}

/// Registry scopes that together decide what shows in a right-click menu for
/// different types of files/folders/drives.
const SCOPES: &[ScopeDef] = &[
    ScopeDef { key: "*", label: "All file types" },
    ScopeDef { key: "AllFilesystemObjects", label: "All filesystem objects" },
    ScopeDef { key: "Folder", label: "Folders (any)" },
    ScopeDef { key: "Directory", label: "Folders on disk" },
    ScopeDef { key: "Directory\\Background", label: "Folder background" },
    ScopeDef { key: "Drive", label: "Drives" },
];

// ---------------------------------------------------------------------------
// Data types sent to the UI (serde camelCase so JS reads natural names)
// ---------------------------------------------------------------------------

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    /// Stable id used by toggle(): "h|{clsid}" (handler), "v|<scope>|<verb>"
    /// (menu item) or "x|<scope>|<label>" (broken handler without a CLSID).
    pub id: String,
    /// "handler" (shell-extension DLL) | "verb" (classic menu item)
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
    pub note: Option<String>,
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
    key.get_value::<String, _>("").ok().filter(|s| !s.trim().is_empty())
}

fn value_string(key: &RegKey, name: &str) -> Option<String> {
    key.get_value::<String, _>(name).ok().filter(|s| !s.trim().is_empty())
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
    let module =
        unsafe { LoadLibraryExW(wide.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_AS_DATAFILE) };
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

/// Resolve a Windows indirect string like `@C:\Windows\System32\shell32.dll,-8506`
/// (or `@shell32.dll,-8506`) into its real text by reading the DLL's string
/// table (`-8506` is the string-table ID).
fn resolve_indirect_string(raw: &str) -> Option<String> {
    let rest = raw.trim().strip_prefix('@')?;
    let (path_part, index_part) = rest.rsplit_once(',')?;
    let id: u32 = index_part.trim().trim_start_matches('-').parse().ok()?;
    let mut path = path_part.trim().to_string();
    if !path.contains('\\') {
        // Bare DLL name — Windows keeps these in System32.
        let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        path = format!("{sysroot}\\System32\\{path}");
    }
    let path = expand_env_vars(&path);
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
    fallback.to_string()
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
    let sysroot = std::env::var("SystemRoot").unwrap_or_default().to_ascii_lowercase();
    let dir_lower = dir.to_ascii_lowercase();
    if !sysroot.is_empty()
        && (dir_lower == sysroot || dir_lower == format!("{sysroot}\\system32"))
    {
        return Some(format!("Windows · {file}"));
    }
    if dir.is_empty() {
        if file.is_empty() { None } else { Some(file) }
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
    String::from_utf16_lossy(&units).trim_end_matches('\0').to_string()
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
        REG_DWORD => ("REG_DWORD", format!("{}", u32::from_le_bytes(bytes4(&value.bytes)))),
        REG_QWORD => ("REG_QWORD", format!("{}", u64::from_le_bytes(bytes8(&value.bytes)))),
        REG_MULTI_SZ => ("REG_MULTI_SZ", decode_utf16(&value.bytes).replace('\0', " | ")),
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
                    Err(e) => warn!(target: "backup", "snapshot {path}: skipping unreadable value: {e}"),
                }
            }
            let mut subkeys = Vec::new();
            for item in key.enum_keys() {
                match item {
                    Ok(name) => subkeys.push(snapshot_tree(root, &format!("{path}\\{name}"))),
                    Err(e) => warn!(target: "backup", "snapshot {path}: skipping unreadable subkey: {e}"),
                }
            }
            KeySnapshot { path: path.to_string(), existed: true, values, subkeys }
        }
    }
}

fn utc_now_string() -> String {
    let d = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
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
    bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(",")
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
        "REG_SZ" if !needs_hex_string(&v.data) => format!("{lhs}=\"{}\"", escape_reg_string(&v.data)),
        "REG_EXPAND_SZ" | "REG_SZ" => format!("{lhs}=hex(2):{}", hex_pairs(&utf16_bytes_with_nul(&v.data))),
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
    let json = serde_json::to_string_pretty(&file)
        .map_err(|e| format!("cannot serialize backup: {e}"))?;
    fs::write(dir.join("snapshot.json"), json)
        .map_err(|e| format!("cannot write snapshot.json: {e}"))?;
    write_undo_reg(dir, undo_sections)?;
    info!(target: "backup", "backup written to {} (action={action}, entry={entry_id}, {} top-level keys)", dir.display(), file.keys.len());
    Ok(())
}

// ---------------------------------------------------------------------------
// Scan
// ---------------------------------------------------------------------------

struct HandlerAcc {
    label: String,
    scopes: BTreeSet<String>,
    user: bool,
    machine: bool,
}

fn source_of_handler_key(scope: &str, label: &str) -> (bool, bool) {
    let user_path = format!("{USER_CLASSES}\\{scope}\\shellex\\ContextMenuHandlers\\{label}");
    let machine_path = format!("{MACHINE_CLASSES}\\{scope}\\shellex\\ContextMenuHandlers\\{label}");
    (
        open_read(HKEY_CURRENT_USER, &user_path).is_some(),
        open_read(HKEY_LOCAL_MACHINE, &machine_path).is_some(),
    )
}

fn clsid_display_name(
    hkcr: &RegKey,
    clsid: &str,
    fallback_label: &str,
    approved: &BTreeMap<String, String>,
) -> String {
    handler_display_name(
        hkcr.open_subkey(format!("CLSID\\{clsid}"))
            .ok()
            .and_then(|k| default_value(&k))
            .as_deref(),
        fallback_label,
        approved.get(clsid).map(|s| s.as_str()),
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

/// Pick the most human name for a shell-extension handler from its
/// candidates: CLSID default name, prettified registry label, Approved
/// description. Honest fallback when everything is junk.
fn handler_display_name(
    clsid_default: Option<&str>,
    label: &str,
    approved: Option<&str>,
) -> String {
    let prettified = prettify_label(label);
    for candidate in [
        clsid_default.map(clean_candidate),
        Some(clean_candidate(&prettified)),
        approved.map(clean_candidate),
    ] {
        if let Some(c) = candidate {
            if !looks_like_junk(&c) {
                return c;
            }
        }
    }
    "Unknown app extension".to_string()
}

fn clsid_dll(hkcr: &RegKey, clsid: &str) -> Option<String> {
    hkcr.open_subkey(format!("CLSID\\{clsid}\\InprocServer32"))
        .ok()
        .and_then(|k| default_value(&k))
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

    let mut warnings: Vec<String> = Vec::new();
    let mut entries: Vec<Entry> = Vec::new();
    let mut handlers: BTreeMap<String, HandlerAcc> = BTreeMap::new();
    let mut unresolved_names = 0usize;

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
                let Some(clsid) = default_value(&sub) else {
                    // Key without a CLSID cannot be blocked via the Blocked
                    // list — report it so the user at least sees it.
                    let (user, machine) = source_of_handler_key(scope.key, &label);
                    entries.push(Entry {
                        id: format!("x|{}|{}", scope.key, label),
                        kind: "handler".into(),
                        name: handler_display_name(None, &label, None),
                        label: Some(label.clone()),
                        app: None,
                        scopes: vec![scope.label.to_string()],
                        clsid: None,
                        dll: None,
                        command: None,
                        source: match (user, machine) {
                            (true, true) => "Machine+User",
                            (true, false) => "User",
                            (false, true) => "Machine",
                            _ => "Unknown",
                        }
                        .into(),
                        state: "broken".into(),
                        note: Some("Registry key has no CLSID — it cannot be hidden from here.".into()),
                    });
                    continue;
                };
                let acc = handlers.entry(clsid.clone()).or_insert_with(|| HandlerAcc {
                    label: label.clone(),
                    scopes: BTreeSet::new(),
                    user: false,
                    machine: false,
                });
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
                let name = match resolved_indirect.as_deref() {
                    Some(resolved) => strip_accelerator(resolved),
                    None => friendly_display_name(raw_name.as_ref(), &verb),
                };
                if looks_indirect && resolved_indirect.is_none() {
                    unresolved_names += 1;
                }
                let command = vk.open_subkey("command").ok().and_then(|c| default_value(&c));
                let app = friendly_location(
                    command.as_deref().and_then(program_from_command).as_deref(),
                );
                let is_submenu = has_value(&vk, "SubCommands");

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
                } else if command.is_none() && !is_submenu {
                    "broken"
                } else {
                    "on"
                };
                let source = if machine_key.is_some() { "Machine" } else { "User" };
                let note = if is_submenu && command.is_none() {
                    Some("Cascading submenu (its sub-items live under SubCommands).".to_string())
                } else {
                    None
                };
                entries.push(Entry {
                    id: format!("v|{}|{}", scope.key, verb),
                    kind: "verb".into(),
                    name,
                    label: None,
                    app,
                    scopes: vec![scope.label.to_string()],
                    clsid: None,
                    dll: None,
                    command,
                    source: source.into(),
                    state: state.into(),
                    note,
                });
            }
        }
    }

    // Fold per-scope handler occurrences into one entry per CLSID.
    for (clsid, acc) in handlers {
        let state = if blocked_machine.contains(&clsid) {
            "off_machine"
        } else if blocked_user.contains(&clsid) {
            "off_user"
        } else {
            "on"
        };
        let source = match (acc.user, acc.machine) {
            (true, true) => "Machine+User",
            (true, false) => "User",
            (false, true) => "Machine",
            (false, false) => "Unknown",
        };
        let dll = clsid_dll(&hkcr, &clsid);
        let app = friendly_location(dll.as_deref());
        entries.push(Entry {
            id: format!("h|{clsid}"),
            kind: "handler".into(),
            name: clsid_display_name(&hkcr, &clsid, &acc.label, &approved),
            label: Some(acc.label.clone()),
            app,
            scopes: acc.scopes.into_iter().collect(),
            clsid: Some(clsid.clone()),
            dll,
            command: None,
            source: source.into(),
            state: state.into(),
            note: None,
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
        _ => Err("This entry has no CLSID and cannot be hidden safely.".into()),
    }
}

fn is_machine_blocked(clsid: &str) -> bool {
    open_read(HKEY_LOCAL_MACHINE, BLOCKED_MACHINE_PATH)
        .map(|k| k.get_raw_value(clsid).is_ok())
        .unwrap_or(false)
}

fn toggle_handler(clsid: &str, enable: bool, backups_root: &Path) -> Result<ToggleResult, String> {
    let clsid = clsid.trim();
    let machine_blocked = is_machine_blocked(clsid);
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let blocked_key = match hkcu.open_subkey_with_flags(BLOCKED_USER_PATH, KEY_READ | KEY_SET_VALUE) {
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
            message: format!("Restored “{}” to the right-click menu. Restart Explorer to apply everywhere.", clsid),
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
            None => hkcu
                .create_subkey(BLOCKED_USER_PATH)
                .map_err(|e| format!("cannot create Blocked key: {e}"))?
                .0,
        };
        key.set_value(clsid, &"")
            .map_err(|e| format!("failed to write block for {clsid}: {e}"))?;
        info!(target: "registry", "hid handler {clsid} (added to HKCU Blocked)");
        Ok(ToggleResult {
            message: format!("Hidden “{}” from every right-click menu. Restart Explorer to apply everywhere.", clsid),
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

fn toggle_verb(scope: &str, verb: &str, enable: bool, backups_root: &Path) -> Result<ToggleResult, String> {
    // Validate inputs — we are about to build a registry path out of them.
    validate_classes_key(scope)?;
    if verb.is_empty() || verb.len() > 200 || verb.contains('\\') || verb.contains('\0') || verb.starts_with('.') {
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
            message: format!("Restored “{verb}” to the right-click menu. Restart Explorer to apply everywhere."),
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
            message: format!("Hidden “{verb}” from the right-click menu. Restart Explorer to apply everywhere."),
            backup_dir: dir.display().to_string(),
        })
    }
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
    /// True when currently hidden — dimmed in the preview, absent in Explorer.
    pub hidden: bool,
    /// Toggle id compatible with toggle() — None when not hideable from here.
    pub entry_id: Option<String>,
    /// Which registry layer contributed it (tooltip).
    pub origin: String,
    pub note: Option<String>,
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
    let user_choice = format!(
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\{ext}\UserChoice"
    );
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
                let command = vk.open_subkey("command").ok().and_then(|c| default_value(&c));
                let is_submenu = has_value(&vk, "SubCommands");
                // Skip empty non-verbs: nothing would render in Explorer.
                if raw_name.is_none() && command.is_none() && !is_submenu {
                    continue;
                }
                let resolved_indirect = raw_name.as_deref().and_then(resolve_indirect_string);
                let name = match resolved_indirect {
                    Some(resolved) => strip_accelerator(&resolved),
                    None => friendly_display_name(raw_name.as_ref(), &verb),
                };
                // Same visible text = one row in the real menu; keep first.
                if !seen_verbs.insert(name.to_lowercase()) {
                    continue;
                }

                let machine_key = open_read(
                    HKEY_LOCAL_MACHINE,
                    &format!("{MACHINE_CLASSES}\\{key_path}\\shell\\{verb}"),
                );
                let overlay_key = open_read(
                    HKEY_CURRENT_USER,
                    &format!("{USER_CLASSES}\\{key_path}\\shell\\{verb}"),
                );
                let machine_disabled = machine_key
                    .as_ref()
                    .map(|k| has_value(k, "LegacyDisable") || has_value(k, "Hidden"))
                    .unwrap_or(false);
                let overlay_disabled = overlay_key
                    .as_ref()
                    .map(|k| has_value(k, "LegacyDisable"))
                    .unwrap_or(false);
                let hidden = machine_disabled || overlay_disabled;

                let mut note = if is_submenu {
                    Some("Opens a submenu".to_string())
                } else {
                    None
                };
                if has_value(&vk, "Extended") {
                    note = Some(match note {
                        Some(n) => format!("{n}; only shows with Shift held"),
                        None => "Only shows with Shift held".to_string(),
                    });
                }

                items.push(PreviewItem {
                    name,
                    kind: "verb".into(),
                    hidden,
                    entry_id: Some(format!("v|{key_path}|{verb}")),
                    origin: origin.clone(),
                    note,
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
                let Some(clsid) = default_value(&sub) else {
                    items.push(PreviewItem {
                        name: handler_display_name(None, &label, None),
                        kind: "handler".into(),
                        hidden: false,
                        entry_id: None,
                        origin: origin.clone(),
                        note: Some("No CLSID — cannot be hidden from here".into()),
                    });
                    continue;
                };
                if !seen_clsids.insert(clsid.to_lowercase()) {
                    continue;
                }
                let hidden = blocked_user.contains(&clsid) || blocked_machine.contains(&clsid);
                let dll = clsid_dll(&hkcr, &clsid);
                items.push(PreviewItem {
                    name: handler_display_name(
                        hkcr.open_subkey(format!("CLSID\\{clsid}"))
                            .ok()
                            .and_then(|k| default_value(&k))
                            .as_deref(),
                        &label,
                        approved.get(&clsid).map(|s| s.as_str()),
                    ),
                    kind: "handler".into(),
                    hidden,
                    entry_id: Some(format!("h|{clsid}")),
                    origin: origin.clone(),
                    note: dll.as_deref().map(|d| format!("Library: {d}")),
                });
            }
        }
    }

    Ok(MenuPreview { title, items })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_png_lists_items_with_clean_names() {
        let preview = preview_menu(".png").expect("preview .png");
        assert!(preview.items.len() >= 5, "expected a real menu, got {:?}", preview.items.len());
        for item in &preview.items {
            assert!(!item.name.is_empty());
            assert!(!item.name.contains('@'), "unresolved name: {}", item.name);
            assert!(!looks_like_junk(&item.name) || item.kind == "verb", "junk name leaked: {}", item.name);
        }
    }

    #[test]
    fn preview_background_and_folder_work() {
        assert!(!preview_menu("background").expect("background").items.is_empty());
        assert!(!preview_menu("folder").expect("folder").items.is_empty());
    }

    #[test]
    fn junk_detection_works() {
        assert!(looks_like_junk("{90AA3A4E-1CBA-4233-B8BB-535773D48449}"));
        assert!(looks_like_junk(""));
        assert!(!looks_like_junk("7-Zip"));
        assert!(!looks_like_junk("Adobe Acrobat Context Menu"));
        assert_eq!(prettify_label("Adobe.Acrobat.ContextMenu"), "Adobe Acrobat Context Menu");
    }
}
