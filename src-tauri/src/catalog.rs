//! What a context-menu entry actually is, in plain words.
//!
//! The registry records technical names only ("ModernSharing",
//! "{09799AFB-AD67-11d1-ABCD-00C04FC30936}") and never says what an entry
//! does or whether it is safe to remove. This catalogue answers both for
//! Windows built-ins and well-known apps. Entries it does not know are
//! described by the generic fallbacks in `registry` (where the module lives,
//! who published it, whether it still exists).

use serde::Serialize;

/// Whether a normal user should leave an entry alone.
#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// A Windows feature people miss the moment it is gone ("Open with", "New").
    Keep,
    /// An optional Windows feature: hiding it only removes that command.
    Optional,
    /// A shortcut from an installed program; the program itself keeps working.
    App,
    /// Windows plumbing that is never shown in a menu — nothing to decide.
    Internal,
    /// An entry that cannot work: no extension ID, or its module is missing.
    Broken,
    /// Nothing identifiable was found. Hiding stays reversible.
    Unknown,
}

pub struct Known {
    /// Plain title — ideally the words the user reads in Explorer's menu.
    pub title: &'static str,
    /// One sentence on what the entry does.
    pub what: &'static str,
    pub verdict: Verdict,
}

use Verdict::{App, Keep, Optional};

/// Shell extensions, keyed by lowercase CLSID.
const HANDLERS: &[(&str, Known)] = &[
    // --- Windows: features people rely on ---
    (
        "{09799afb-ad67-11d1-abcd-00c04fc30936}",
        Known { title: "Open with", what: "Shows “Open with”, for choosing which program opens a file.", verdict: Keep },
    ),
    (
        "{7ba4c740-9e81-11cf-99d3-00aa004ae837}",
        Known { title: "Send to", what: "Shows the “Send to” submenu (copy an item to the desktop, a drive, a document folder…).", verdict: Keep },
    ),
    (
        "{f3d06e7c-1e45-4a26-847e-f9fcdee59be0}",
        Known { title: "Copy as path", what: "Adds “Copy as path” when you Shift+right-click a file or folder.", verdict: Keep },
    ),
    (
        "{d969a300-e7ff-11d0-a93b-00a0c90f2719}",
        Known { title: "New", what: "Shows the “New” submenu on the desktop and in folders (New folder, New text document…).", verdict: Keep },
    ),
    (
        "{90aa3a4e-1cba-4233-b8bb-535773d48449}",
        Known { title: "Pin to taskbar", what: "Adds “Pin to taskbar” / “Unpin from taskbar” for files.", verdict: Keep },
    ),
    (
        "{a2a9545d-a0c2-42b4-9708-a0b2badd77c8}",
        Known { title: "Pin to Start", what: "Adds “Pin to Start” / “Unpin from Start”.", verdict: Keep },
    ),
    (
        "{470c0ebd-5d73-4d58-9ced-e91e22e23282}",
        Known { title: "Pin to Start", what: "Adds “Pin to Start” / “Unpin from Start” for folders.", verdict: Keep },
    ),
    // --- Windows: optional features ---
    (
        "{e2bf9676-5f8f-435c-97eb-11607a5bedf7}",
        Known { title: "Share", what: "Shows the “Share” command for sending a file to an app or a nearby device.", verdict: Optional },
    ),
    (
        "{f81e9010-6ea4-11ce-a7ff-00aa003ca9f6}",
        Known { title: "Give access to", what: "Shows “Give access to” for sharing a folder with other people or devices.", verdict: Optional },
    ),
    (
        "{a470f8cf-a1e8-4f65-8335-227475aa5c46}",
        Known { title: "Encrypt / Decrypt", what: "Windows file-encryption (EFS) commands such as “Encrypt” and “Decrypt”, where they apply.", verdict: Optional },
    ),
    (
        "{e61bf828-5e63-4287-bef1-60b1a4fde0e3}",
        Known { title: "Work Folders", what: "Commands for Work Folders, a Windows feature that syncs work files from a company server.", verdict: Optional },
    ),
    (
        "{09a47860-11b0-4da5-afa5-26d86198a780}",
        Known { title: "Microsoft Defender scan", what: "Adds “Scan with Microsoft Defender…” to files and folders.", verdict: Optional },
    ),
    (
        "{3dad6c5d-2167-4cae-9914-f99e41c12cfa}",
        Known { title: "Include in library", what: "Adds “Include in library” for folders.", verdict: Optional },
    ),
    (
        "{474c98ee-cf3d-41f5-80e3-4aab0ab04301}",
        Known { title: "Offline Files", what: "Offline Files commands for network folders, a feature mostly used on work networks.", verdict: Optional },
    ),
    (
        "{596ab062-b4d2-4215-9f74-e9109b0a8153}",
        Known { title: "Restore previous versions", what: "Adds “Restore previous versions” for folders and drives.", verdict: Optional },
    ),
    (
        "{2854f705-3548-414c-a113-93e27c808c85}",
        Known { title: "BitLocker", what: "Drive-encryption (BitLocker) commands, shown on drives.", verdict: Optional },
    ),
    (
        "{d6791a63-e7e2-4fee-bf52-5ded8e86e9b8}",
        Known { title: "Portable devices", what: "Commands for phones, cameras and other portable devices connected to this PC.", verdict: Optional },
    ),
    (
        "{fbeb8a05-beee-4442-804e-409d6c4515e9}",
        Known { title: "Disc burning", what: "Windows helper for burning files to a CD or DVD, registered on drives.", verdict: Optional },
    ),
    (
        "{ffe2a43c-56b9-4bf5-9a79-cc6d4285608a}",
        Known { title: "Windows Photo Viewer", what: "Photo commands from Windows Photo Viewer: rotate, set as desktop background, slideshow.", verdict: Optional },
    ),
    // --- Installed programs ---
    (
        "{23170f69-40c1-278a-1000-000100020000}",
        Known { title: "7-Zip", what: "The 7-Zip submenu: add to archive, extract, test archives and more.", verdict: App },
    ),
    (
        "{b298d29a-a6ed-11de-ba8c-a68e55d89593}",
        Known { title: "Notepad++", what: "Adds “Edit with Notepad++”.", verdict: App },
    ),
    (
        "{a6595cd1-bf77-430a-a452-18696685f7c7}",
        Known { title: "Adobe Acrobat", what: "Acrobat's file commands, such as “Convert to Adobe PDF”.", verdict: App },
    ),
    (
        "{2a118eb5-5797-4f5e-8b3d-f4ecba3c98e4}",
        Known { title: "Adobe CoreSync", what: "Menu from Adobe CoreSync, the Creative Cloud file-sync component.", verdict: App },
    ),
    (
        "{d0e37fd2-f675-426f-b09a-2cf37ba46fd5}",
        Known { title: "WinCDEmu", what: "WinCDEmu, a virtual drive tool: mount a disc image (ISO…) as a drive.", verdict: App },
    ),
    (
        "{a9901fcd-b4df-43a1-bd5d-6c9f88679497}",
        Known { title: "WinCDEmu", what: "WinCDEmu's menu for folders and drives (mount a disc image as a drive).", verdict: App },
    ),
    (
        "{af9b72b5-f4e4-44b0-a3d9-b55b748efe90}",
        Known { title: "File Converter", what: "File Converter: convert a file to another format straight from the menu.", verdict: App },
    ),
    (
        "{84d68575-e186-46ad-b0cb-baeb45ee29c0}",
        Known { title: "File Locksmith", what: "PowerToys tool that shows which programs are using (locking) a file.", verdict: App },
    ),
    (
        "{0440049f-d1dc-4e46-b27b-98393d79486b}",
        Known { title: "PowerRename", what: "PowerToys tool for renaming many files at once with search-and-replace rules.", verdict: App },
    ),
    (
        "{51b4d7e5-7568-4234-b4bb-47fb3c016a69}",
        Known { title: "Image Resizer", what: "PowerToys tool that resizes one or many pictures in one go.", verdict: App },
    ),
    (
        "{5d924130-4cb1-11db-b0de-0800200c9a66}",
        Known { title: "Bulk Rename Utility", what: "Bulk Rename Utility: rename many files at once.", verdict: App },
    ),
    (
        "{5e2121ee-0300-11d4-8d3b-444553540000}",
        Known { title: "AMD Software", what: "Opens AMD Software, the AMD graphics driver settings, from the desktop.", verdict: App },
    ),
    (
        "{3d1975af-48c6-4f8e-a182-be0e08fa86a9}",
        Known { title: "NVIDIA Control Panel", what: "Opens the NVIDIA Control Panel (graphics driver settings) from the desktop.", verdict: App },
    ),
    (
        "{f2e8b4a1-9c7d-4f6e-b3a5-8d2c1f4e9b7a}",
        Known { title: "NVIDIA App", what: "Opens the NVIDIA App (graphics driver settings) from the desktop.", verdict: App },
    ),
    (
        "{0229e5e7-09e9-45cf-9228-0228ec7d5f17}",
        Known { title: "MEGA", what: "MEGA cloud storage: upload files or get MEGA links from the menu.", verdict: App },
    ),
    (
        "{cb3d0f55-bc2c-4c1a-85ed-23ed75b5106b}",
        Known { title: "OneDrive", what: "OneDrive: “Share” and other OneDrive commands for files and folders.", verdict: App },
    ),
];

/// Menu commands, keyed by lowercase verb key name. Only consulted for
/// Windows-origin verbs, so a program that registers a verb called "cmd"
/// is not mistaken for the Windows one.
const VERBS: &[(&str, Known)] = &[
    (
        "cmd",
        Known { title: "Open command window here", what: "Opens a Command Prompt in this folder (hold Shift while right-clicking).", verdict: Optional },
    ),
    (
        "powershell",
        Known { title: "Open PowerShell window here", what: "Opens a Windows PowerShell window in this folder (hold Shift while right-clicking).", verdict: Optional },
    ),
    (
        "wsl",
        Known { title: "Open Linux shell here", what: "Opens a Linux (WSL) terminal in this folder (hold Shift while right-clicking).", verdict: Optional },
    ),
    (
        "pintohome",
        Known { title: "Pin to Quick access", what: "Pins the folder to Quick access in File Explorer.", verdict: Keep },
    ),
    (
        "setdesktopwallpaper",
        Known { title: "Set as desktop background", what: "Sets the picture as your desktop background.", verdict: Keep },
    ),
    (
        "3d edit",
        Known { title: "Edit with Paint 3D", what: "Opens the picture in Paint 3D.", verdict: Optional },
    ),
    (
        "encrypt-bde",
        Known { title: "Turn BitLocker on", what: "Turns on BitLocker encryption for a drive (only where BitLocker applies).", verdict: Optional },
    ),
    (
        "encrypt-bde-elev",
        Known { title: "Turn BitLocker on", what: "Turns on BitLocker encryption for a drive (only where BitLocker applies).", verdict: Optional },
    ),
    (
        "manage-bde",
        Known { title: "Manage BitLocker", what: "Opens BitLocker settings for a drive (only where BitLocker applies).", verdict: Optional },
    ),
    (
        "unlock-bde",
        Known { title: "Unlock Drive...", what: "Unlocks a BitLocker-encrypted drive.", verdict: Optional },
    ),
    (
        "change-pin",
        Known { title: "Change BitLocker PIN", what: "Changes the startup PIN of a BitLocker-encrypted drive.", verdict: Optional },
    ),
    (
        "change-passphrase",
        Known { title: "Change BitLocker password", what: "Changes the password of a BitLocker-encrypted drive.", verdict: Optional },
    ),
    (
        "resume-bde",
        Known { title: "Resume BitLocker protection", what: "Resumes BitLocker protection on a drive where it is paused.", verdict: Optional },
    ),
    (
        "resume-bde-elev",
        Known { title: "Resume BitLocker protection", what: "Resumes BitLocker protection on a drive where it is paused.", verdict: Optional },
    ),
    (
        "updateencryptionsettings",
        Known { title: "File ownership", what: "A Windows submenu for encrypted files and folders.", verdict: Optional },
    ),
    (
        "updateencryptionsettingswork",
        Known { title: "File ownership", what: "A Windows submenu for encrypted files and folders.", verdict: Optional },
    ),
    (
        "opennewwindow",
        Known { title: "Open in new window", what: "File Explorer's own command for opening a new window. Not shown when you right-click.", verdict: Verdict::Internal },
    ),
    (
        "opennewtab",
        Known { title: "Open in new tab", what: "File Explorer's own command for opening a new tab. Not shown when you right-click.", verdict: Verdict::Internal },
    ),
    (
        "opennewprocess",
        Known { title: "Open in new process", what: "Opens the folder in a separate File Explorer process (hold Shift while right-clicking). Rarely needed.", verdict: Optional },
    ),
    (
        "explore",
        Known { title: "Explore", what: "Used by Windows to open a folder in File Explorer; not a menu item.", verdict: Verdict::Internal },
    ),
    (
        "launchworkfolderscontrol",
        Known { title: "Work Folders", what: "Used by Windows to open Work Folders settings; not a menu item.", verdict: Verdict::Internal },
    ),
    (
        "offlinefileslaunchsynccenter",
        Known { title: "Sync Center", what: "Used by Windows to open Sync Center (the Offline Files status page); not a menu item.", verdict: Verdict::Internal },
    ),
    (
        "find",
        Known { title: "Search", what: "The old Windows “Search” command. Windows keeps it registered but switched off.", verdict: Verdict::Internal },
    ),
    (
        "removeproperties",
        Known { title: "Remove properties", what: "Used by Windows to strip personal details from a file; not a menu item.", verdict: Verdict::Internal },
    ),
    // --- Store-package menu modules (windows.fileExplorerContextMenus) ---
    // Windows draws these straight from the app package; hiding them blocks
    // the package's menu CLSID, not the app itself.
    (
        "openterminalhere",
        Known { title: "Open in Terminal", what: "Opens Windows Terminal in this folder — the Store app's own menu command.", verdict: App },
    ),
    (
        "openprojectincodex",
        Known { title: "Open project in ChatGPT", what: "Opens the current folder as a project in the ChatGPT (Codex) app.", verdict: App },
    ),
];

/// Catalogue entry for the shell extension with this CLSID, if known.
pub fn handler(clsid: &str) -> Option<&'static Known> {
    HANDLERS
        .iter()
        .find(|(id, _)| id.eq_ignore_ascii_case(clsid.trim()))
        .map(|(_, known)| known)
}

/// Catalogue entry for the Windows menu command with this verb key, if known.
pub fn verb(key: &str) -> Option<&'static Known> {
    VERBS
        .iter()
        .find(|(id, _)| id.eq_ignore_ascii_case(key.trim()))
        .map(|(_, known)| known)
}
