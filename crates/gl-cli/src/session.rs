//! The interactive session.

use std::{net::SocketAddr, path::PathBuf};

use gl_core::{
    Body, Contact, ContactId, ContactSource, Core, CoreError, Engine, Event, Group, GroupKey,
    GroupStatus, Hold, KdfParams, MIN_PASSPHRASE, Message, MessageKey, Proxy, ProxyKind, Status,
    Thread, TorStatus, passphrase_is_strong,
};
use tokio::sync::mpsc;

use crate::terminal::{Input, clean};

const HELP: &str = "\
Type a message and press Enter to send it to the open conversation.

  /card                      show your contact card, to give to others
  /add <card>                add someone from their card
  /contacts                  list contacts
  /number <contact>          show the safety numbers to compare
  /verify <contact>          the safety numbers match
  /open <contact>            open a conversation
  /history                   show the open conversation
  /send <file>               send a file
  /take <message>            receive a large file that waits for your consent
  /save <message> <file>     save a received file
  /delete <message>          delete a message here
  /timer <seconds|off>       make your messages disappear
  /rename <contact> <name>   rename a contact
  /remove <contact>          remove a contact and the conversation
  /connect <contact> <ip:port>  connect directly, without discovery

  /group <name>              create a group
  /groups                    list groups
  /invite <group> <contact>  invite a verified contact
  /accept <group>            accept an invitation
  /decline <group>           decline an invitation
  /join <group>              open a group's conversation
  /kick <group> <contact>    remove a member
  /leave <group>             leave a group

  /lan [on|off]              show or change whether the local network is used
  /address new               move to a new Tor address
  /tor [on|off]              show or change whether Tor is used
  /bridge <line>             reach Tor through this bridge as well
  /bridge off                use no bridges
  /proxy <socks5|http> <host> <port> [<user> <password>]
                             reach Tor only through this proxy
  /proxy off                 use no proxy
  /webports [on|off]         use only Tor relays on ports 80 and 443

  /lock, /unlock             forget the keys, enter the passphrase again
  /passphrase                change the passphrase
  /wipe                      destroy all data
  /help, /quit

Contacts, groups and messages are given by the number shown in the lists.";

struct Session {
    core: Core,
    input: Input,
    open: Option<Thread>,
    /// Message numbers shown to the user.
    shown: Vec<MessageKey>,
}

pub async fn run(core: Core, mut events: mpsc::UnboundedReceiver<Event>) -> Result<(), CoreError> {
    let mut session = Session {
        core,
        input: Input::start(),
        open: None,
        shown: Vec::new(),
    };
    if session.sign_in().await? {
        println!("Type /help for the commands.");
        session.input.request("", false);
        loop {
            tokio::select! {
                line = session.input.line() => {
                    let Some(line) = line else { break };
                    match session.command(line.trim()).await {
                        Ok(true) => {}
                        Ok(false) => break,
                        Err(CoreError::Stopped) => return Err(CoreError::Stopped),
                        Err(err) => println!("! {err}"),
                    }
                    session.input.request("", false);
                }
                Some(event) = events.recv() => session.show(event).await?,
            }
        }
    }
    session.core.shutdown().await;
    Ok(())
}

impl Session {
    /// Returns false if the user gave up.
    async fn sign_in(&mut self) -> Result<bool, CoreError> {
        if self.core.call(|e| e.has_identity()).await? {
            loop {
                let Some(pass) = self.input.ask("Passphrase: ", true).await else {
                    return Ok(false);
                };
                match self.core.call(move |e| e.unlock(&pass)).await {
                    Ok(()) => return Ok(true),
                    Err(err) => println!("! {err}"),
                }
            }
        }
        println!("Welcome. Let's create your identity.");
        loop {
            let Some(name) = self.input.ask("Your name: ", false).await else {
                return Ok(false);
            };
            let Some(pass) = self.new_passphrase(&name).await else {
                return Ok(false);
            };
            let create = move |e: &mut gl_core::Engine| {
                e.create_identity(&name, &pass, KdfParams::default())
            };
            match self.core.call(create).await {
                Ok(()) => return Ok(true),
                Err(err) => println!("! {err}"),
            }
        }
    }

    async fn new_passphrase(&mut self, name: &str) -> Option<String> {
        loop {
            let prompt = format!("New passphrase (at least {MIN_PASSPHRASE} characters): ");
            let first = self.input.ask(&prompt, true).await?;
            if first.chars().count() < MIN_PASSPHRASE {
                println!("! too short");
                continue;
            }
            if !passphrase_is_strong(&first, name) {
                println!("! easy to guess; four or more unrelated words work well");
                continue;
            }
            if self.input.ask("Again: ", true).await? == first {
                return Some(first);
            }
            println!("! they differ");
        }
    }

    // ---- commands ----

    /// Returns false to quit.
    async fn command(&mut self, line: &str) -> Result<bool, CoreError> {
        let Some(command) = line.strip_prefix('/') else {
            if !line.is_empty() {
                self.say(line).await?;
            }
            return Ok(true);
        };
        let (command, rest) = split(command);
        let (first, second) = split(rest);
        match command {
            "help" => println!("{HELP}"),
            "quit" | "exit" => return Ok(false),
            "card" => println!("{}", self.core.call(|e| e.my_card()).await?),
            "add" => {
                let card = rest.to_owned();
                let id = self.core.call(move |e| e.add_contact(&card)).await?;
                let name = self.name(id).await?;
                println!("Added {name}. They need your card too.");
            }
            "contacts" => self.list_contacts().await?,
            "number" => self.numbers(first).await?,
            "verify" => {
                let id = self.contact(first).await?.id;
                self.core.call(move |e| e.set_verified(id, true)).await?;
            }
            "open" => {
                let id = self.contact(first).await?.id;
                self.enter(Thread::Contact(id)).await?;
            }
            "history" => {
                let thread = self.thread()?;
                self.enter(thread).await?;
            }
            "send" => {
                let (thread, path) = (self.thread()?, PathBuf::from(rest));
                if Engine::may_reveal(&path)? {
                    println!(
                        "This file may contain hidden details, such as its author or a place."
                    );
                    let sure = self.input.ask("Send it anyway? (y/n) ", false).await;
                    if sure.as_deref().map(str::trim) != Some("y") {
                        println!("Not sent.");
                        return Ok(true);
                    }
                }
                self.core.call(move |e| e.send_file(thread, &path)).await?;
            }
            "take" => {
                let key = self.message(first)?;
                self.core.call(move |e| e.accept_file(key)).await?;
            }
            "save" => {
                let key = self.message(first)?;
                let data = self.core.call(move |e| e.read_attachment(key)).await?;
                save(second, &data)?;
                println!("Saved {} bytes to {second}", data.len());
            }
            "delete" => {
                let key = self.message(first)?;
                self.core.call(move |e| e.delete_messages(&[key])).await?;
            }
            "timer" => {
                let Thread::Contact(id) = self.thread()? else {
                    return Err(CoreError::NotAllowed("groups have no timer"));
                };
                let secs = match first {
                    "off" => None,
                    secs => Some(secs.parse().map_err(|_| CoreError::Invalid("number"))?),
                };
                self.core.call(move |e| e.set_disappear(id, secs)).await?;
            }
            "rename" => {
                let (id, name) = (self.contact(first).await?.id, second.to_owned());
                self.core.call(move |e| e.rename_contact(id, &name)).await?;
            }
            "remove" => {
                let id = self.contact(first).await?.id;
                self.core.call(move |e| e.delete_contact(id)).await?;
                self.open = self.open.filter(|open| *open != Thread::Contact(id));
            }
            "connect" => {
                let id = self.contact(first).await?.id;
                let address: SocketAddr =
                    second.parse().map_err(|_| CoreError::Invalid("address"))?;
                self.core.add_address(id, address).await?;
            }
            "group" => {
                let name = rest.to_owned();
                self.core.call(move |e| e.create_group(&name)).await?;
            }
            "groups" => self.list_groups().await?,
            "invite" | "kick" => {
                let group = self.group(first).await?.0;
                let id = self.contact(second).await?.id;
                let invite = command == "invite";
                self.core
                    .call(move |e| {
                        if invite {
                            e.invite(group, id)
                        } else {
                            e.remove_member(group, id)
                        }
                    })
                    .await?;
            }
            "accept" | "decline" => {
                let group = self.group(first).await?.0;
                let accept = command == "accept";
                self.core
                    .call(move |e| e.answer_invite(group, accept))
                    .await?;
            }
            "join" => {
                let group = self.group(first).await?.0;
                self.enter(Thread::Group(group)).await?;
            }
            "leave" => {
                let group = self.group(first).await?.0;
                self.core.call(move |e| e.leave_group(group)).await?;
            }
            "lan" => {
                let on = match first {
                    "on" | "off" => {
                        let on = first == "on";
                        self.core.call(move |e| e.set_lan(on)).await?;
                        on
                    }
                    _ => self.core.call(|e| e.settings()).await?.lan,
                };
                let port = self.core.lan_port().filter(|_| on);
                let port = port.map_or(String::new(), |port| format!(", port {port}"));
                println!("Local network: {}{port}", if on { "on" } else { "off" });
            }
            "address" => {
                if first != "new" {
                    return Err(CoreError::Invalid("command, see /help"));
                }
                self.core.call(|e| e.renew_onion()).await?;
                println!("Your address has changed. Contacts learn it when you next connect.");
            }
            "tor" => {
                let settings = self.core.call(|e| e.settings()).await?;
                match first {
                    "on" | "off" => {
                        let on = first == "on";
                        self.core
                            .call(move |e| e.set_tor(on, settings.bridges))
                            .await?;
                    }
                    _ => {
                        let status = self.core.call(|e| Ok(e.tor_status().clone())).await?;
                        println!("{}", tor_text(&status));
                        println!("{} bridges", settings.bridges.len());
                        if let Some(proxy) = settings.proxy {
                            println!("{proxy:?}");
                        }
                        if settings.web_ports_only {
                            println!("ports 80 and 443 only");
                        }
                    }
                }
            }
            "bridge" => {
                let mut settings = self.core.call(|e| e.settings()).await?;
                match rest {
                    "" => return Err(CoreError::Invalid("bridge")),
                    "off" => settings.bridges.clear(),
                    line => settings.bridges.push(line.to_owned()),
                }
                self.core
                    .call(move |e| e.set_tor(settings.tor, settings.bridges))
                    .await?;
            }
            "proxy" => {
                let settings = self.core.call(|e| e.settings()).await?;
                let proxy = match rest {
                    "off" => None,
                    text => Some(parse_proxy(text).ok_or(CoreError::Invalid("proxy"))?),
                };
                self.core
                    .call(move |e| e.set_restrictions(proxy, settings.web_ports_only))
                    .await?;
            }
            "webports" => {
                let settings = self.core.call(|e| e.settings()).await?;
                let on = match first {
                    "on" => true,
                    "off" => false,
                    _ => {
                        let state = if settings.web_ports_only { "on" } else { "off" };
                        println!("Web ports only: {state}");
                        return Ok(true);
                    }
                };
                self.core
                    .call(move |e| e.set_restrictions(settings.proxy, on))
                    .await?;
            }
            "lock" => {
                self.open = None;
                self.shown.clear();
                self.core
                    .call(|e| {
                        e.lock();
                        Ok(())
                    })
                    .await?;
            }
            "unlock" => {
                if let Some(pass) = self.input.ask("Passphrase: ", true).await {
                    self.core.call(move |e| e.unlock(&pass)).await?;
                }
            }
            "passphrase" => {
                let Some(old) = self.input.ask("Current passphrase: ", true).await else {
                    return Ok(false);
                };
                let name = self.core.call(|e| Ok(e.my_name()?.to_owned())).await?;
                let Some(new) = self.new_passphrase(&name).await else {
                    return Ok(false);
                };
                let params = KdfParams::default();
                self.core
                    .call(move |e| e.change_passphrase(&old, &new, params))
                    .await?;
                println!("Changed.");
            }
            "wipe" => {
                let sure = "This destroys your identity and all messages. Type WIPE to confirm: ";
                if self.input.ask(sure, false).await.as_deref() == Some("WIPE") {
                    self.core.call(|e| e.wipe()).await?;
                    return Ok(false);
                }
                println!("Nothing was changed.");
            }
            _ => println!("! unknown command, see /help"),
        }
        Ok(true)
    }

    async fn say(&mut self, text: &str) -> Result<(), CoreError> {
        let (thread, text) = (self.thread()?, text.to_owned());
        self.core.call(move |e| e.send_text(thread, &text)).await?;
        Ok(())
    }

    // ---- looking things up ----

    fn thread(&self) -> Result<Thread, CoreError> {
        self.open
            .ok_or(CoreError::NotAllowed("open a conversation first (/open)"))
    }

    async fn contacts(&self) -> Result<Vec<Contact>, CoreError> {
        self.core.call(|e| e.contacts()).await
    }

    async fn contact(&self, number: &str) -> Result<Contact, CoreError> {
        pick(self.contacts().await?, number, "contact number")
    }

    async fn group(&self, number: &str) -> Result<(GroupKey, Group), CoreError> {
        let groups = self.core.call(|e| e.groups()).await?;
        pick(groups, number, "group number")
    }

    fn message(&self, number: &str) -> Result<MessageKey, CoreError> {
        pick(self.shown.clone(), number, "message number")
    }

    async fn name(&self, id: ContactId) -> Result<String, CoreError> {
        let contact = self.core.call(move |e| e.contact(id)).await?;
        Ok(clean(&contact.info.name))
    }

    async fn thread_name(&self, thread: Thread) -> Result<String, CoreError> {
        match thread {
            Thread::Contact(id) => self.name(id).await,
            Thread::Group(key) => {
                let groups = self.core.call(|e| e.groups()).await?;
                let group = groups.iter().find(|(k, _)| *k == key);
                Ok(group.map_or_else(|| "?".into(), |(_, g)| group_name(g)))
            }
        }
    }

    // ---- showing things ----

    async fn list_contacts(&self) -> Result<(), CoreError> {
        let contacts = self.contacts().await?;
        if contacts.is_empty() {
            println!("No contacts yet. Swap cards with someone: /card and /add");
        }
        for (i, contact) in contacts.iter().enumerate() {
            let id = contact.id;
            let (online, unread) = self
                .core
                .call(move |e| Ok((e.is_online(id), e.unread(Thread::Contact(id))?)))
                .await?;
            let mut notes = vec![if online { "online" } else { "offline" }.to_owned()];
            if !contact.info.verified {
                notes.push("not verified".into());
            }
            if contact.info.source == ContactSource::Group {
                notes = vec!["known from a group".into()];
            }
            if unread > 0 {
                notes.push(format!("{unread} unread"));
            }
            let name = clean(&contact.info.name);
            println!("{:3}. {name} ({})", i + 1, notes.join(", "));
        }
        Ok(())
    }

    async fn list_groups(&self) -> Result<(), CoreError> {
        let groups = self.core.call(|e| e.groups()).await?;
        if groups.is_empty() {
            println!("No groups yet.");
        }
        for (i, (_, group)) in groups.iter().enumerate() {
            let body = group.roster.peek()?;
            let members: Vec<_> = body.members.iter().map(|m| clean(&m.name)).collect();
            let status = match group.status {
                GroupStatus::Invited => "invitation, /accept or /decline",
                GroupStatus::Active => "member",
                GroupStatus::Left => "left",
                GroupStatus::Removed => "removed",
            };
            let name = group_name(group);
            println!("{:3}. {name} ({status}): {}", i + 1, members.join(", "));
        }
        Ok(())
    }

    async fn numbers(&self, number: &str) -> Result<(), CoreError> {
        let contact = self.contact(number).await?;
        let mine = self.core.call(|e| e.my_safety_number()).await?;
        println!("Yours:   {mine}");
        println!("Theirs:  {}", contact.keys.safety_number());
        println!("Compare both in person or on a call, then /verify {number}");
        Ok(())
    }

    /// Open a conversation and show its latest messages.
    async fn enter(&mut self, thread: Thread) -> Result<(), CoreError> {
        let messages = self
            .core
            .call(move |e| {
                e.mark_read(thread)?;
                e.messages(thread, None, 30)
            })
            .await?;
        self.open = Some(thread);
        println!("--- {} ---", self.thread_name(thread).await?);
        for message in messages {
            self.print(&message).await?;
        }
        Ok(())
    }

    async fn print(&mut self, message: &Message) -> Result<(), CoreError> {
        let position = self.shown.iter().position(|key| *key == message.key);
        let number = position.unwrap_or_else(|| {
            self.shown.push(message.key);
            self.shown.len() - 1
        }) + 1;
        let author = match message.author {
            Some(id) => self.name(id).await?,
            None => "me".into(),
        };
        let content = match &message.body {
            Body::Text(text) => clean(text),
            Body::Media(info) => {
                let done = message.status != Status::Receiving;
                let hint = if message.hold != Hold::None {
                    format!(", /take {number} to receive it or /delete {number}")
                } else if done && message.author.is_some() {
                    format!(", /save {number} <file>")
                } else {
                    String::new()
                };
                let name = clean(&info.filename);
                format!("[file {name}, {} bytes{hint}]", info.size)
            }
        };
        let status = match (message.status, message.thread) {
            (Status::Sending, _) => " (waiting)",
            (Status::Delivered, _) => " ✓",
            (Status::Failed, _) => " (declined)",
            (Status::Receiving, _) if message.hold != Hold::None => "",
            (Status::Receiving, _) => " (receiving)",
            _ => "",
        };
        println!("[{number}] {author}: {content}{status}");
        Ok(())
    }

    async fn show(&mut self, event: Event) -> Result<(), CoreError> {
        match self.describe(event).await {
            // Locked or deleted in the meantime.
            Err(CoreError::Stopped) => Err(CoreError::Stopped),
            _ => Ok(()),
        }
    }

    async fn describe(&mut self, event: Event) -> Result<(), CoreError> {
        match event {
            Event::Message(thread, key) => {
                let message = self.core.call(move |e| e.message(key)).await?;
                if self.open == Some(thread) {
                    self.core.call(move |e| e.mark_read(thread)).await?;
                    self.print(&message).await?;
                } else if message.author.is_some() {
                    println!("* new message in {}", self.thread_name(thread).await?);
                }
            }
            Event::MessageChanged(key) => {
                let message = self.core.call(move |e| e.message(key)).await?;
                let number = self.shown.iter().position(|k| *k == key);
                if let Some(number) = number.filter(|_| message.status == Status::Failed) {
                    println!("* [{}] was declined", number + 1);
                } else if let Some(number) = number.filter(|_| message.delivered_to > 0) {
                    println!("* [{}] delivered to {}", number + 1, message.delivered_to);
                }
            }
            Event::Presence(id, online) => {
                let state = if online { "online" } else { "offline" };
                println!("* {} is {state}", self.name(id).await?);
            }
            Event::GroupChanged(key) => {
                let name = self.thread_name(Thread::Group(key)).await?;
                println!("* group {name} changed, see /groups");
            }
            Event::Tor(status) => println!("* {}", tor_text(&status)),
            Event::Locked => println!("* locked, /unlock to continue"),
            Event::Unlocked => println!("* unlocked"),
            Event::Wiped => println!("* all data is gone"),
            Event::MessagesDeleted | Event::ContactChanged(_) | Event::Receiving(..) => {}
        }
        Ok(())
    }
}

fn tor_text(status: &TorStatus) -> String {
    match status {
        TorStatus::Off => "Tor is off".into(),
        TorStatus::Missing => "Tor is not installed; only the local network works, see /lan".into(),
        TorStatus::Starting(percent) => format!("Tor is connecting, {percent}%"),
        TorStatus::Ready => "Tor is connected".into(),
        TorStatus::Failed(err) => format!("Tor failed and will be tried again: {}", clean(err)),
    }
}

/// `<socks5|http> <host> <port> [<user> <password>]`
fn parse_proxy(text: &str) -> Option<Proxy> {
    let (kind, rest) = split(text);
    let (host, rest) = split(rest);
    let (port, rest) = split(rest);
    let (user, password) = split(rest);
    Some(Proxy {
        kind: match kind {
            "socks5" => ProxyKind::Socks5,
            "http" => ProxyKind::Http,
            _ => return None,
        },
        host: host.to_owned(),
        port: port.parse().ok()?,
        user: user.to_owned(),
        password: password.to_owned(),
    })
}

fn split(text: &str) -> (&str, &str) {
    let (first, rest) = text.split_once(' ').unwrap_or((text, ""));
    (first, rest.trim())
}

fn pick<T>(items: Vec<T>, number: &str, what: &'static str) -> Result<T, CoreError> {
    let index = number.parse::<usize>().ok().and_then(|n| n.checked_sub(1));
    let item = index.and_then(|i| items.into_iter().nth(i));
    item.ok_or(CoreError::Invalid(what))
}

fn group_name(group: &Group) -> String {
    let body = group.roster.peek();
    body.map_or_else(|_| "?".into(), |body| clean(&body.name))
}

/// Never overwrites anything.
fn save(path: &str, data: &[u8]) -> Result<(), CoreError> {
    use std::io::Write;
    if path.is_empty() {
        return Err(CoreError::Invalid("file name"));
    }
    std::fs::File::create_new(path)
        .and_then(|mut file| file.write_all(data))
        .map_err(|err| CoreError::Store(err.into()))
}
