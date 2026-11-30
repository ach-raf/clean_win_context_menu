#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
//! Context Menu Manager — see the project README.

mod catalog;
mod logging;
mod registry;

use log::info;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;
use tauri::{Manager, State};

/// App-owned directories, resolved once at startup.
struct AppDirs {
    backups: PathBuf,
}

fn main() {
    tauri::Builder::default()
        .setup(|app| {
            let local = app
                .path()
                .app_local_data_dir()
                .map_err(|e| format!("cannot resolve app data dir: {e}"))?;
            let log_dir = local.join("logs");
            let backups = local.join("backups");
            std::fs::create_dir_all(&log_dir)
                .map_err(|e| format!("cannot create log dir {}: {e}", log_dir.display()))?;
            std::fs::create_dir_all(&backups)
                .map_err(|e| format!("cannot create backup dir {}: {e}", backups.display()))?;
            let log_path = logging::init(&log_dir)?;
            info!(
                "Context Menu Manager starting; logging to {}",
                log_path.display()
            );
            info!("backups will be written to {}", backups.display());
            app.manage(AppDirs { backups });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            scan_entries,
            toggle_entry,
            restart_explorer,
            open_backups_folder,
            preview_menu,
        ])
        .run(tauri::generate_context!())
        .expect("fatal: Tauri application failed to run");
}

#[tauri::command]
fn scan_entries() -> Result<registry::ScanResult, String> {
    info!("scan_entries: reading context-menu registry");
    let result = registry::scan()?;
    info!(
        "scan_entries: {} entries, {} warnings, {} user-hidden, {} machine-blocked",
        result.entries.len(),
        result.warnings.len(),
        result.blocked_user_count,
        result.blocked_machine_count
    );
    Ok(result)
}

#[tauri::command]
fn toggle_entry(
    id: String,
    enable: bool,
    dirs: State<AppDirs>,
) -> Result<registry::ToggleResult, String> {
    info!("toggle_entry: id={id} enable={enable}");
    let result = registry::toggle(&id, enable, &dirs.backups)?;
    info!(
        "toggle_entry ok: id={id} enable={enable}: {} (backup: {})",
        result.message, result.backup_dir
    );
    Ok(result)
}

/// Sync commands run inline on the main thread (the event loop), so anything
/// slow there freezes the whole window. This one waits on taskkill + sleeps,
/// so its blocking body is moved to a dedicated blocking thread.
#[tauri::command]
async fn restart_explorer() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(|| {
        info!("restart_explorer: killing explorer.exe");
        let status = Command::new("taskkill")
            .args(["/F", "/IM", "explorer.exe"])
            .status()
            .map_err(|e| format!("failed to run taskkill: {e}"))?;
        info!("restart_explorer: taskkill exit status: {status}");
        std::thread::sleep(Duration::from_millis(800));
        Command::new("cmd")
            .args(["/C", "start", "", "explorer.exe"])
            .spawn()
            .map_err(|e| format!("failed to relaunch explorer: {e}"))?;
        info!("restart_explorer: explorer relaunch issued");
        Ok("Explorer restarted — right-click menus now reflect your changes.".into())
    })
    .await
    .map_err(|e| {
        let msg = format!("restart worker failed: {e}");
        log::error!("{msg}");
        msg
    })?
}

#[tauri::command]
fn preview_menu(target: String) -> Result<registry::MenuPreview, String> {
    info!("preview_menu: target={target}");
    let result = registry::preview_menu(&target)?;
    info!("preview_menu: {} items for {target}", result.items.len());
    Ok(result)
}

#[tauri::command]
fn open_backups_folder(dirs: State<AppDirs>) -> Result<(), String> {
    let path = dirs.backups.clone();
    std::fs::create_dir_all(&path)
        .map_err(|e| format!("cannot create backups dir {}: {e}", path.display()))?;
    info!("open_backups_folder: {}", path.display());
    Command::new("explorer")
        .arg(&path)
        .spawn()
        .map_err(|e| format!("failed to open explorer at {}: {e}", path.display()))?;
    Ok(())
}
