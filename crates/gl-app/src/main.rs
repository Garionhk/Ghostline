//! Ghostline desktop app. Phase 0: an app shell that proves the Tauri bridge
//! works; phase 5 builds the full UI on top of `gl-core`'s command/event API.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::Serialize;

/// Basic facts the UI shows in the shell.
#[derive(Serialize)]
struct AppInfo {
    name: &'static str,
    version: &'static str,
    data_dir: String,
}

#[tauri::command]
fn app_info() -> Result<AppInfo, String> {
    let data_dir = gl_core::paths::resolve_data_dir().map_err(|e| e.to_string())?;
    Ok(AppInfo {
        name: gl_core::APP_NAME,
        version: gl_core::VERSION,
        data_dir: data_dir.display().to_string(),
    })
}

fn main() {
    let result = tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![app_info])
        .run(tauri::generate_context!());
    if let Err(err) = result {
        eprintln!("ghostline failed to start: {err}");
        std::process::exit(1);
    }
}
