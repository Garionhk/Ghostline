//! Everything the interface can ask for.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard, PoisonError},
};

use gl_core::{
    Body, ContactId, Core, CoreError, Engine, GroupKey, KdfParams, MIN_PASSPHRASE, MessageKey,
    Proxy, StoreError, Thread, passphrase_is_strong,
};
use serde_json::{Value, json};
use tauri::{AppHandle, State, Window, ipc::Response};
use tauri_plugin_dialog::{DialogExt, FileDialogBuilder, FilePath};
use tokio::sync::oneshot;

use crate::{
    draw_attention,
    prefs::Prefs,
    qr,
    view::{self, Error},
};

type Result<T> = std::result::Result<T, Error>;

/// Largest attachment shown inside the app.
const MAX_PREVIEW: u64 = 25 * 1024 * 1024;

/// State shared by all commands.
pub struct Backend {
    dir: PathBuf,
    core: std::result::Result<Core, String>,
    prefs: Mutex<Prefs>,
    dropped: Mutex<Vec<PathBuf>>,
}

fn guard<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Backend {
    pub fn new(dir: PathBuf, core: Core) -> Self {
        Self {
            prefs: Mutex::new(Prefs::load(&dir)),
            dir,
            core: Ok(core),
            dropped: Mutex::default(),
        }
    }

    pub fn failed(dir: PathBuf, why: String) -> Self {
        Self {
            prefs: Mutex::new(Prefs::load(&dir)),
            dir,
            core: Err(why),
            dropped: Mutex::default(),
        }
    }

    /// Write everything and stop. Nothing can be called afterwards.
    pub async fn shutdown(&self) {
        if let Ok(core) = &self.core {
            core.shutdown().await;
        }
    }

    pub fn is_running(&self) -> bool {
        self.core.is_ok()
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn set_dropped(&self, paths: Vec<PathBuf>) {
        *guard(&self.dropped) = paths;
    }

    async fn call<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Engine) -> std::result::Result<T, CoreError> + Send + 'static,
    ) -> Result<T> {
        let core = self.core.as_ref().map_err(|why| Error::new("other", why))?;
        Ok(core.call(f).await?)
    }
}

type App<'a> = State<'a, Backend>;

// ---- start, lock, unlock ----

#[tauri::command]
pub async fn boot(app: App<'_>) -> Result<Value> {
    let (has_identity, unlocked, tor) = match &app.core {
        Ok(_) => {
            app.call(|e| {
                Ok((
                    e.has_identity()?,
                    e.is_unlocked(),
                    view::tor(e.tor_status()),
                ))
            })
            .await?
        }
        Err(_) => (false, false, Value::Null),
    };
    let prefs = guard(&app.prefs).clone();
    Ok(json!({
        "error": app.core.as_ref().err(),
        "hasIdentity": has_identity,
        "unlocked": unlocked,
        "tor": tor,
        "prefs": prefs,
        "version": gl_core::VERSION,
        "dataDir": app.dir.display().to_string(),
        "minPassphrase": MIN_PASSPHRASE,
    }))
}

fn check_passphrase(passphrase: &str, name: &str) -> Result<()> {
    if passphrase.chars().count() < MIN_PASSPHRASE {
        return Err(Error::new(
            "short_passphrase",
            "the passphrase is too short",
        ));
    }
    if !passphrase_is_strong(passphrase, name) {
        return Err(Error::new(
            "weak_passphrase",
            "the passphrase is easy to guess",
        ));
    }
    Ok(())
}

#[tauri::command]
pub async fn create_identity(app: App<'_>, name: String, passphrase: String) -> Result<()> {
    check_passphrase(&passphrase, &name)?;
    app.call(move |e| e.create_identity(&name, &passphrase, KdfParams::default()))
        .await
}

#[tauri::command]
pub async fn unlock(app: App<'_>, passphrase: String) -> Result<()> {
    app.call(move |e| e.unlock(&passphrase)).await
}

#[tauri::command]
pub async fn lock(app: App<'_>) -> Result<()> {
    app.call(|e| {
        e.lock();
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn change_passphrase(app: App<'_>, old: String, new: String) -> Result<()> {
    let name = app.call(|e| Ok(e.my_name()?.to_owned())).await?;
    check_passphrase(&new, &name)?;
    app.call(move |e| e.change_passphrase(&old, &new, KdfParams::default()))
        .await
}

#[tauri::command]
pub async fn wipe(app: App<'_>) -> Result<()> {
    app.call(|e| e.wipe()).await?;
    let prefs = {
        let mut prefs = guard(&app.prefs);
        // The language is all that may survive.
        prefs.auto_lock_minutes = Prefs::default().auto_lock_minutes;
        prefs.clone()
    };
    prefs.save(&app.dir).map_err(|err| Error::new("other", err))
}

// ---- conversations ----

#[tauri::command]
pub async fn chats(app: App<'_>) -> Result<Value> {
    app.call(|e| {
        Ok(json!({
            "me": e.my_name()?,
            "onion": e.my_onion()?,
            "chats": view::chats(e)?,
        }))
    })
    .await
}

#[tauri::command]
pub async fn messages(
    app: App<'_>,
    thread: Thread,
    before: Option<MessageKey>,
    limit: u32,
) -> Result<Vec<view::MessageView>> {
    app.call(move |e| {
        let before = before.map(|key| e.message(key)).transpose()?;
        let messages = e.messages(thread, before.as_ref(), limit.min(200))?;
        messages.into_iter().map(|m| view::message(e, m)).collect()
    })
    .await
}

#[tauri::command]
pub async fn message(app: App<'_>, handle: AppHandle, key: MessageKey) -> Result<Value> {
    let (message, incoming) = app
        .call(move |e| {
            let message = e.message(key)?;
            let incoming = message.author.is_some() && !message.read;
            Ok((view::message(e, message)?, incoming))
        })
        .await?;
    if incoming {
        draw_attention(&handle);
    }
    Ok(json!(message))
}

#[tauri::command]
pub async fn mark_read(app: App<'_>, thread: Thread) -> Result<()> {
    app.call(move |e| e.mark_read(thread)).await
}

#[tauri::command]
pub async fn send_text(app: App<'_>, thread: Thread, text: String) -> Result<()> {
    app.call(move |e| e.send_text(thread, &text).map(drop))
        .await
}

// ---- files ----

fn dialog(window: &Window) -> FileDialogBuilder<tauri::Wry> {
    window.dialog().file().set_parent(window)
}

fn into_path(path: FilePath) -> Result<PathBuf> {
    path.into_path().map_err(|err| Error::new("other", err))
}

async fn ask_open(dialog: FileDialogBuilder<tauri::Wry>) -> Result<Option<PathBuf>> {
    let (tx, rx) = oneshot::channel();
    dialog.pick_file(move |path| {
        let _ = tx.send(path);
    });
    rx.await.ok().flatten().map(into_path).transpose()
}

async fn ask_save(dialog: FileDialogBuilder<tauri::Wry>) -> Result<Option<PathBuf>> {
    let (tx, rx) = oneshot::channel();
    dialog.save_file(move |path| {
        let _ = tx.send(path);
    });
    rx.await.ok().flatten().map(into_path).transpose()
}

/// Files about to be sent.
#[derive(serde::Serialize)]
pub struct Picked {
    count: usize,
    /// Names of those that may contain hidden details we cannot remove.
    telling: Vec<String>,
}

/// Look at the files that were dropped or chosen, before sending them.
#[tauri::command]
pub async fn check_files(app: App<'_>) -> Result<Picked> {
    let paths = guard(&app.dropped).clone();
    let look = move || Picked {
        count: paths.len(),
        telling: paths
            .iter()
            // Sending reports what is wrong with a file.
            .filter(|path| Engine::may_reveal(path).unwrap_or(false))
            .filter_map(|path| Some(path.file_name()?.to_string_lossy().into_owned()))
            .collect(),
    };
    tauri::async_runtime::spawn_blocking(look)
        .await
        .map_err(|err| Error::new("other", err))
}

/// Let the user choose files, which `send_files` then sends.
#[tauri::command]
pub async fn choose_files(app: App<'_>, window: Window) -> Result<()> {
    let (tx, rx) = oneshot::channel();
    dialog(&window).pick_files(move |paths| {
        let _ = tx.send(paths);
    });
    let paths = rx.await.ok().flatten().unwrap_or_default();
    let paths = paths
        .into_iter()
        .map(into_path)
        .collect::<Result<Vec<_>>>()?;
    app.set_dropped(paths);
    Ok(())
}

/// Send the files last chosen or dropped onto the window.
#[tauri::command]
pub async fn send_files(app: App<'_>, thread: Thread) -> Result<()> {
    let paths = std::mem::take(&mut *guard(&app.dropped));
    for path in paths {
        app.call(move |e| e.send_file(thread, &path).map(drop))
            .await?;
    }
    Ok(())
}

/// Receive a large file that waits for the user's consent.
#[tauri::command]
pub async fn accept_file(app: App<'_>, key: MessageKey) -> Result<()> {
    app.call(move |e| e.accept_file(key)).await
}

/// The content of an attachment, to show it inside the app.
#[tauri::command]
pub async fn attachment(app: App<'_>, key: MessageKey) -> Result<Response> {
    let data = app
        .call(move |e| {
            if let Body::Media(info) = e.message(key)?.body
                && info.size > MAX_PREVIEW
            {
                return Err(CoreError::Store(StoreError::TooLarge));
            }
            e.read_attachment(key)
        })
        .await?;
    Ok(Response::new(data))
}

/// Let the user choose where to save an attachment. Returns whether they did.
#[tauri::command]
pub async fn save_attachment(app: App<'_>, window: Window, key: MessageKey) -> Result<bool> {
    let name = app
        .call(move |e| match e.message(key)?.body {
            Body::Media(info) => Ok(info.filename),
            Body::Text(_) => Err(CoreError::Store(StoreError::NotFound)),
        })
        .await?;
    let Some(path) = ask_save(dialog(&window).set_file_name(name)).await? else {
        return Ok(false);
    };
    let data = app.call(move |e| e.read_attachment(key)).await?;
    write(&path, &data)?;
    Ok(true)
}

fn write(path: &Path, data: &[u8]) -> Result<()> {
    fs::write(path, data).map_err(|err| Error::new("other", err))
}

#[tauri::command]
pub async fn delete_message(app: App<'_>, key: MessageKey) -> Result<()> {
    app.call(move |e| e.delete_messages(&[key])).await
}

// ---- identity and contacts ----

#[tauri::command]
pub async fn identity(app: App<'_>) -> Result<Value> {
    let (name, card, number) = app
        .call(|e| Ok((e.my_name()?.to_owned(), e.my_card()?, e.my_safety_number()?)))
        .await?;
    let qr = qr::encode(&card).map_err(|err| Error::new("other", err))?;
    Ok(json!({ "name": name, "card": card, "number": number, "qr": qr }))
}

#[tauri::command]
pub async fn export_card(app: App<'_>, window: Window) -> Result<bool> {
    let card = app.call(|e| e.my_card()).await?;
    let dialog = dialog(&window)
        .set_file_name("ghostline-card.txt")
        .add_filter("txt", &["txt"]);
    let Some(path) = ask_save(dialog).await? else {
        return Ok(false);
    };
    write(&path, card.as_bytes())?;
    Ok(true)
}

#[tauri::command]
pub async fn add_contact(app: App<'_>, card: String) -> Result<ContactId> {
    app.call(move |e| e.add_contact(&card)).await
}

/// Add a contact from a card file or a picture of a QR code. Returns nothing if
/// the user chose no file.
#[tauri::command]
pub async fn add_contact_from_file(app: App<'_>, window: Window) -> Result<Option<ContactId>> {
    let Some(path) = ask_open(dialog(&window)).await? else {
        return Ok(None);
    };
    let read = move || qr::read_card(&path);
    let card = tauri::async_runtime::spawn_blocking(read)
        .await
        .map_err(|err| Error::new("other", err))?
        .ok_or(Error::new(
            "no_card_found",
            "there is no contact card in this file",
        ))?;
    let id = app.call(move |e| e.add_contact(&card)).await?;
    Ok(Some(id))
}

#[tauri::command]
pub async fn contact(app: App<'_>, id: ContactId) -> Result<Value> {
    app.call(move |e| {
        let contact = e.contact(id)?;
        Ok(json!({
            "contact": view::contact(e, &contact),
            "number": contact.keys.safety_number(),
            "mine": e.my_safety_number()?,
        }))
    })
    .await
}

#[tauri::command]
pub async fn set_verified(app: App<'_>, id: ContactId, verified: bool) -> Result<()> {
    app.call(move |e| e.set_verified(id, verified)).await
}

#[tauri::command]
pub async fn rename_contact(app: App<'_>, id: ContactId, name: String) -> Result<()> {
    app.call(move |e| e.rename_contact(id, &name)).await
}

#[tauri::command]
pub async fn delete_contact(app: App<'_>, id: ContactId) -> Result<()> {
    app.call(move |e| e.delete_contact(id)).await
}

#[tauri::command]
pub async fn set_disappear(app: App<'_>, id: ContactId, secs: Option<u32>) -> Result<()> {
    app.call(move |e| e.set_disappear(id, secs)).await
}

// ---- groups ----

#[tauri::command]
pub async fn create_group(app: App<'_>, name: String, invite: Vec<ContactId>) -> Result<GroupKey> {
    app.call(move |e| {
        let key = e.create_group(&name)?;
        for id in invite {
            e.invite(key, id)?;
        }
        Ok(key)
    })
    .await
}

#[tauri::command]
pub async fn group(app: App<'_>, id: GroupKey) -> Result<view::GroupView> {
    app.call(move |e| {
        let group = e.group(id)?;
        view::group(e, id, &group)
    })
    .await
}

#[tauri::command]
pub async fn invite(app: App<'_>, group: GroupKey, contact: ContactId) -> Result<()> {
    app.call(move |e| e.invite(group, contact)).await
}

#[tauri::command]
pub async fn remove_member(app: App<'_>, group: GroupKey, contact: ContactId) -> Result<()> {
    app.call(move |e| e.remove_member(group, contact)).await
}

#[tauri::command]
pub async fn answer_invite(app: App<'_>, group: GroupKey, accept: bool) -> Result<()> {
    app.call(move |e| e.answer_invite(group, accept)).await
}

#[tauri::command]
pub async fn leave_group(app: App<'_>, group: GroupKey) -> Result<()> {
    app.call(move |e| e.leave_group(group)).await
}

#[tauri::command]
pub async fn delete_group(app: App<'_>, group: GroupKey) -> Result<()> {
    app.call(move |e| e.delete_group(group)).await
}

// ---- settings ----

#[tauri::command]
pub async fn settings(app: App<'_>) -> Result<Value> {
    let prefs = guard(&app.prefs).clone();
    app.call(move |e| {
        let settings = e.settings()?;
        Ok(json!({
            "keepSecs": settings.keep_secs,
            "tor": settings.tor,
            "lan": settings.lan,
            "bridges": settings.bridges,
            "proxy": settings.proxy,
            "webPorts": settings.web_ports_only,
            "prefs": prefs,
        }))
    })
    .await
}

#[tauri::command]
pub async fn set_keep(app: App<'_>, secs: Option<u64>) -> Result<()> {
    app.call(move |e| e.set_keep_secs(secs)).await
}

#[tauri::command]
pub async fn set_network(app: App<'_>, lan: bool, tor: bool, bridges: Vec<String>) -> Result<()> {
    app.call(move |e| {
        e.set_tor(tor, bridges)?;
        e.set_lan(lan)
    })
    .await
}

#[tauri::command]
pub async fn set_restrictions(app: App<'_>, proxy: Option<Proxy>, web_ports: bool) -> Result<()> {
    app.call(move |e| e.set_restrictions(proxy, web_ports))
        .await
}

#[tauri::command]
pub async fn renew_onion(app: App<'_>) -> Result<()> {
    app.call(|e| e.renew_onion()).await
}

#[tauri::command]
pub async fn set_prefs(app: App<'_>, prefs: Prefs) -> Result<()> {
    prefs
        .save(&app.dir)
        .map_err(|err| Error::new("other", err))?;
    *guard(&app.prefs) = prefs;
    Ok(())
}
