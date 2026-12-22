//! The Ghostline desktop app: a window around `gl-core`.
//!
//! The interface in `ui/` runs in a web view without access to files or the
//! network. It can only call the commands in [`commands`].
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;
mod prefs;
mod qr;
mod view;

use std::path::{Path, PathBuf};

use gl_core::{Core, CoreError, Event, NetConfig, TorProgram, paths};
use tauri::{
    AppHandle, DragDropEvent, Emitter, Manager, RunEvent, UserAttentionType, WebviewUrl,
    WebviewWindowBuilder, WindowEvent,
};
use tokio::sync::mpsc;
use tracing_subscriber::EnvFilter;

use crate::commands::Backend;

const WINDOW: &str = "main";

fn main() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
    require_webview();
    let result = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            commands::boot,
            commands::create_identity,
            commands::unlock,
            commands::lock,
            commands::change_passphrase,
            commands::wipe,
            commands::chats,
            commands::messages,
            commands::message,
            commands::mark_read,
            commands::send_text,
            commands::choose_files,
            commands::check_files,
            commands::send_files,
            commands::accept_file,
            commands::attachment,
            commands::save_attachment,
            commands::delete_message,
            commands::identity,
            commands::export_card,
            commands::add_contact,
            commands::add_contact_from_file,
            commands::contact,
            commands::set_verified,
            commands::rename_contact,
            commands::delete_contact,
            commands::set_disappear,
            commands::create_group,
            commands::group,
            commands::invite,
            commands::remove_member,
            commands::answer_invite,
            commands::leave_group,
            commands::delete_group,
            commands::settings,
            commands::set_keep,
            commands::set_network,
            commands::set_restrictions,
            commands::renew_onion,
            commands::set_prefs,
        ])
        .setup(|app| {
            let backend = start(app.handle());
            open_window(app.handle(), &backend)?;
            app.manage(backend);
            Ok(())
        })
        .build(tauri::generate_context!());
    match result {
        Ok(app) => app.run(|app, event| {
            // The USB stick may be unplugged as soon as we are gone.
            if let RunEvent::Exit = event
                && let Some(backend) = app.try_state::<Backend>()
            {
                tauri::async_runtime::block_on(backend.shutdown());
            }
        }),
        Err(err) => {
            complain(&format!("Ghostline could not start: {err}"));
            std::process::exit(1);
        }
    }
}

/// Show a message without needing the web view.
fn complain(text: &str) {
    eprintln!("{text}");
    rfd::MessageDialog::new()
        .set_level(rfd::MessageLevel::Error)
        .set_title(gl_core::APP_NAME)
        .set_description(text)
        .show();
}

/// Windows shows our interface with a component that old or trimmed-down
/// systems lack. Without this check the program would seem to do nothing.
fn require_webview() {
    if cfg!(windows) && tauri::webview_version().is_err() {
        complain(
            "Ghostline needs the Microsoft Edge WebView2 Runtime, which is missing on this \
             computer.\n\nYou can get it from Microsoft for free:\n\
             https://developer.microsoft.com/microsoft-edge/webview2\n\n\
             ghostline-cli works without it.",
        );
        std::process::exit(1);
    }
}

/// Start the core. If that fails, the window opens anyway and says why.
fn start(app: &AppHandle) -> Backend {
    let dir = match paths::data_dir() {
        Ok(dir) => dir,
        Err(paths::PathError::NotWritable { path, .. }) => {
            return Backend::failed(path, "not writable".into());
        }
        Err(err) => return Backend::failed(PathBuf::new(), err.to_string()),
    };
    let config = NetConfig {
        port: 0,
        loopback: false,
        discovery: true,
        tor: paths::program_dir()
            .ok()
            .and_then(|program| TorProgram::find(&program, dir.join("tor"))),
    };
    match tauri::async_runtime::block_on(Core::start(&dir, config)) {
        Ok((core, events)) => {
            tauri::async_runtime::spawn(forward(app.clone(), events));
            Backend::new(dir, core)
        }
        Err(CoreError::Store(gl_core::StoreError::InUse)) => {
            Backend::failed(dir, "already running".into())
        }
        Err(err) => Backend::failed(dir, err.to_string()),
    }
}

/// Pass events to the interface, which asks for the details it needs.
async fn forward(app: AppHandle, mut events: mpsc::UnboundedReceiver<Event>) {
    while let Some(event) = events.recv().await {
        let _ = app.emit("core", view::event(&event));
    }
}

fn open_window(app: &AppHandle, backend: &Backend) -> tauri::Result<()> {
    let mut builder = WebviewWindowBuilder::new(app, WINDOW, WebviewUrl::App("index.html".into()))
        .title(gl_core::APP_NAME)
        .inner_size(1020.0, 660.0)
        .min_inner_size(720.0, 480.0)
        .decorations(false)
        .background_color(tauri::webview::Color(0x0A, 0x0A, 0x0B, 0xFF))
        // Keep nothing shown here in the web view's own storage.
        .incognito(true)
        // The interface is self-contained; nothing may lead out of it.
        .on_navigation(|url| url.scheme() == "tauri" || url.host_str() == Some("tauri.localhost"));
    if let Some(dir) = webview_dir(backend.dir(), backend.is_running()) {
        builder = builder.data_directory(dir);
    }
    let window = builder.build()?;
    let handle = window.clone();
    window.on_window_event(move |event| {
        if let WindowEvent::DragDrop(event) = event {
            let (kind, names) = match event {
                DragDropEvent::Enter { .. } => ("enter", vec![]),
                DragDropEvent::Drop { paths, .. } => {
                    let names = paths
                        .iter()
                        .filter_map(|p| Some(p.file_name()?.to_string_lossy()));
                    let names = names.map(|n| n.into_owned()).collect();
                    // Only files the user dropped can be sent, and only once.
                    handle.state::<Backend>().set_dropped(paths.clone());
                    ("drop", names)
                }
                DragDropEvent::Leave => ("leave", vec![]),
                _ => return,
            };
            let _ = handle.emit("files", (kind, names));
        }
    });
    Ok(())
}

/// The web view insists on a folder. Start with an empty one every time.
///
/// If the data folder cannot be used there is only a message to show, and the
/// temporary folder is good enough.
fn webview_dir(data_dir: &Path, usable: bool) -> Option<PathBuf> {
    if !usable {
        return Some(std::env::temp_dir().join("ghostline-message"));
    }
    let dir = data_dir.join("webview");
    // Another running copy may be using it; then we could not open the data
    // either and only show a message.
    let _ = std::fs::remove_dir_all(&dir);
    Some(dir)
}

/// Make the taskbar button blink if the window is in the background.
pub(crate) fn draw_attention(app: &AppHandle) {
    if let Some(window) = app.get_webview_window(WINDOW)
        && !window.is_focused().unwrap_or(true)
    {
        let _ = window.request_user_attention(Some(UserAttentionType::Informational));
    }
}
