//! Runs the `tor` program and publishes our onion service.
//!
//! Tor is told everything over its standard input and a control connection, so
//! nothing about us is written to its configuration or command line. It exits
//! by itself if Ghostline crashes.

use std::{
    collections::{BTreeMap, VecDeque},
    env, fs, io,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};

use gl_crypto::{OnionAuth, OnionKey};
use gl_proto::ONION_PORT;
use gl_proto::{Proxy, ProxyKind};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{
        TcpStream,
        tcp::{OwnedReadHalf, OwnedWriteHalf},
    },
    process::{Child, Command},
    sync::watch,
    time::{MissedTickBehavior, interval, sleep, timeout},
};
use tracing::{debug, info, warn};

const START_TIMEOUT: Duration = Duration::from_secs(60);
/// Long, because tor can be busy for a while on a slow computer or USB stick.
const REPLY_TIMEOUT: Duration = Duration::from_secs(60);
const STOP_TIMEOUT: Duration = Duration::from_secs(5);
const RESTART_MIN: Duration = Duration::from_secs(5);
const RESTART_MAX: Duration = Duration::from_secs(300);
/// More would not fit into what tor publishes about a service.
const MAX_VISITORS: usize = 300;
const CONTROL_FILE: &str = "control";
const COOKIE_FILE: &str = "control_auth_cookie";
/// Name of this system in a folder made for several, see `tools/combine.mjs`.
const SYSTEM: &str = if cfg!(windows) {
    "windows"
} else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
    "macos-apple-silicon"
} else if cfg!(target_os = "macos") {
    "macos-intel"
} else {
    "linux"
};

/// The programs needed for Tor and where they keep their state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorProgram {
    /// The `tor` program.
    pub tor: PathBuf,
    /// `lyrebird` or `obfs4proxy`, for disguised bridges.
    pub transports: Option<PathBuf>,
    /// Folder for tor's own data.
    pub data_dir: PathBuf,
}

impl TorProgram {
    /// Look for tor in a folder `tor` in `program_dir`, on the `PATH` and in Tor
    /// Browser.
    ///
    /// A folder made for several systems has one in `tor` for each of them.
    pub fn find(program_dir: &Path, data_dir: PathBuf) -> Option<Self> {
        let bundled = program_dir.join("tor");
        let mut places = vec![bundled.join(SYSTEM), bundled];
        places.extend(env::split_paths(&env::var_os("PATH").unwrap_or_default()));
        if cfg!(windows) {
            for base in ["USERPROFILE", "LOCALAPPDATA"] {
                let base = PathBuf::from(env::var_os(base).unwrap_or_default());
                let browser = "Tor Browser/Browser/TorBrowser/Tor";
                places.push(base.join("Desktop").join(browser));
                places.push(base.join(browser));
            }
        } else {
            places.push("/opt/homebrew/bin".into());
            places.push("/usr/local/bin".into());
            places.push("/Applications/Tor Browser.app/Contents/MacOS/Tor".into());
        }
        let name = program("tor");
        let tor = places.iter().map(|p| p.join(&name)).find(|p| p.is_file())?;
        Some(Self::at(tor, data_dir))
    }

    /// Use this `tor`.
    pub fn at(tor: PathBuf, data_dir: PathBuf) -> Self {
        let dir = tor.parent().unwrap_or(Path::new(""));
        let mut places = vec![
            dir.join("pluggable_transports"),
            dir.join("PluggableTransports"),
            dir.to_owned(),
        ];
        places.extend(env::split_paths(&env::var_os("PATH").unwrap_or_default()));
        let find = |name| {
            let mut found = places.iter().map(|p| p.join(program(name)));
            found.find(|p| p.is_file())
        };
        Self {
            transports: find("lyrebird").or_else(|| find("obfs4proxy")),
            tor,
            data_dir,
        }
    }
}

fn program(name: &str) -> String {
    format!("{name}{}", env::consts::EXE_SUFFIX)
}

/// How Tor is doing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TorStatus {
    /// Turned off or not needed.
    Off,
    /// The `tor` program was not found.
    Missing,
    /// Connecting to the Tor network, in percent.
    Starting(u8),
    /// Contacts can be reached and can reach us.
    Ready,
    /// Something went wrong; it will be tried again.
    Failed(String),
}

/// How to reach the Tor network where a plain connection does not work.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Access {
    /// Bridges, if it is blocked.
    pub bridges: Vec<String>,
    /// Proxy that everything has to go through. There is no way around it: if
    /// it does not work, neither does Tor.
    pub proxy: Option<Proxy>,
    /// Use only relays on the ports of websites. Bridges are always used as
    /// they were given.
    pub web_ports_only: bool,
}

/// What the rest of the network wants from Tor.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Wish {
    /// Run, reaching the network this way.
    pub(crate) access: Option<Access>,
    /// Publish this onion service, if there is someone who may find it.
    pub(crate) onion: Option<OnionKey>,
    /// Public keys of those who may. Nobody else learns whether it is running.
    pub(crate) visitors: Vec<String>,
    /// Our keys for the onion services of others.
    pub(crate) keys: BTreeMap<String, OnionAuth>,
    /// Destroy tor's data once it has stopped.
    pub(crate) erase: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct State {
    pub(crate) status: TorStatus,
    /// Where to reach the SOCKS proxy, once ready.
    pub(crate) socks: Option<SocketAddr>,
}

impl State {
    pub(crate) fn new(status: TorStatus) -> Self {
        Self {
            status,
            socks: None,
        }
    }
}

/// Whether a bridge line is safe to put into tor's configuration.
pub fn valid_bridge(line: &str) -> bool {
    !line.trim().is_empty() && line.len() <= 2000 && !line.chars().any(char::is_control)
}

type Failure = String;

/// Keep tor in the wished-for state until the sender of `wish` is gone.
pub(crate) async fn supervise(
    program: TorProgram,
    listener: u16,
    mut wish: watch::Receiver<Wish>,
    state: watch::Sender<State>,
) {
    let mut delay = RESTART_MIN;
    loop {
        let wanted = wish.borrow_and_update().clone();
        let Some(access) = wanted.access else {
            if wanted.erase && program.data_dir.exists() {
                // Tor may need a moment to let go of its files.
                for _ in 0..20 {
                    if fs::remove_dir_all(&program.data_dir).is_ok() {
                        break;
                    }
                    sleep(Duration::from_millis(100)).await;
                }
            }
            state.send_replace(State::new(TorStatus::Off));
            if wish.changed().await.is_err() {
                return;
            }
            continue;
        };
        state.send_replace(State::new(TorStatus::Starting(0)));
        match run(&program, &access, listener, &mut wish, &state).await {
            Ok(()) if wish.has_changed().is_err() => return,
            Ok(()) => delay = RESTART_MIN,
            Err(err) => {
                warn!("tor: {err}");
                if state.borrow().socks.is_some() {
                    delay = RESTART_MIN; // it had worked
                }
                state.send_replace(State::new(TorStatus::Failed(err)));
                tokio::select! {
                    () = sleep(delay) => {}
                    changed = wish.changed() => if changed.is_err() { return },
                }
                delay = (delay * 2).min(RESTART_MAX);
            }
        }
    }
}

/// Run tor once. Returns `Ok` when it was stopped because the wish changed.
async fn run(
    program: &TorProgram,
    access: &Access,
    listener: u16,
    wish: &mut watch::Receiver<Wish>,
    state: &watch::Sender<State>,
) -> Result<(), Failure> {
    let config = configuration(program, access)?;
    let dir = usable_dir(&program.data_dir);
    let program = &TorProgram {
        data_dir: dir.path.clone(),
        ..program.clone()
    };
    prepare_dir(&dir.path).map_err(|err| format!("cannot use its folder: {err}"))?;
    let (mut child, log) = launch(program, &config)
        .await
        .map_err(|err| format!("cannot start {}: {err}", program.tor.display()))?;

    let result = tokio::select! {
        status = child.wait() => Err(match status {
            Ok(status) => format!("stopped unexpectedly ({status}): {}", last_words(&log)),
            Err(err) => err.to_string(),
        }),
        result = operate(program, access, listener, wish, state) => {
            result.map_err(|err| format!("{err}: {}", last_words(&log)))
        }
    };
    // The control connection is closed now, which makes tor exit.
    if timeout(STOP_TIMEOUT, child.wait()).await.is_err() {
        let _ = child.kill().await;
    }
    result
}

fn last_words(log: &Mutex<VecDeque<String>>) -> String {
    let log = log.lock().expect("no panics while locked");
    log.iter().cloned().collect::<Vec<_>>().join(" | ")
}

struct UsableDir {
    path: PathBuf,
    temporary: bool,
}

impl Drop for UsableDir {
    fn drop(&mut self) {
        if self.temporary {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

/// On macOS and Linux tor insists on a folder only we can read. The formats
/// usual on USB sticks cannot provide that, so use a temporary folder then. It
/// holds nothing about us or our contacts.
fn usable_dir(dir: &Path) -> UsableDir {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::create_dir_all(dir);
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        let mode = fs::metadata(dir).map(|m| m.permissions().mode());
        if mode.is_ok_and(|mode| mode & 0o077 != 0) {
            let name: String = gl_crypto::random::<8>()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            return UsableDir {
                path: env::temp_dir().join(format!("ghostline-tor-{name}")),
                temporary: true,
            };
        }
    }
    UsableDir {
        path: dir.to_owned(),
        temporary: false,
    }
}

fn prepare_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    for stale in [CONTROL_FILE, COOKIE_FILE] {
        match fs::remove_file(dir.join(stale)) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
            _ => {}
        }
    }
    Ok(())
}

/// Tor runs inside its data folder and gets only relative paths: on Windows it
/// cannot handle absolute ones with, for example, Chinese characters.
fn configuration(program: &TorProgram, access: &Access) -> Result<String, Failure> {
    let bridges = &access.bridges;
    let mut lines = vec![
        "DataDirectory .".to_owned(),
        "SocksPort auto".into(),
        "ControlPort auto".into(),
        format!("ControlPortWriteToFile {CONTROL_FILE}"),
        "CookieAuthentication 1".into(),
        format!("__OwningControllerProcess {}", std::process::id()),
        "Log notice stdout".into(),
        "AvoidDiskWrites 1".into(),
    ];
    if let Some(proxy) = &access.proxy {
        lines.extend(proxy_lines(proxy)?);
    }
    if !bridges.is_empty() {
        lines.push("UseBridges 1".into());
    } else if access.web_ports_only {
        lines.push("ReachableAddresses *:80,*:443".into());
    }
    let mut transports = Vec::new();
    for bridge in bridges {
        if !valid_bridge(bridge) {
            return Err("a bridge line is not usable".into());
        }
        lines.push(format!("Bridge {}", bridge.trim()));
        let first = bridge.split_whitespace().next().unwrap_or_default();
        // Plain bridges start with their address.
        if !first.contains([':', '.']) && !transports.contains(&first) {
            transports.push(first);
        }
    }
    if !transports.is_empty() {
        let Some(path) = &program.transports else {
            // Connecting without the disguise could endanger the user.
            return Err("these bridges need the program lyrebird, which was not found".into());
        };
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let prefix = if cfg!(windows) { "" } else { "./" };
        let transports = transports.join(",");
        if !transports
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ','))
        {
            return Err("a bridge line is not usable".into());
        }
        lines.push(format!(
            "ClientTransportPlugin {transports} exec {prefix}{name}"
        ));
    }
    Ok(lines.join("\n") + "\n")
}

fn proxy_lines(proxy: &Proxy) -> Result<Vec<String>, Failure> {
    if !proxy.is_valid() {
        // Connecting without it could endanger the user.
        return Err("the proxy is not usable".into());
    }
    let Proxy { host, port, .. } = proxy;
    let address = match host.contains(':') {
        true => format!("[{host}]:{port}"),
        false => format!("{host}:{port}"),
    };
    let named = !proxy.user.is_empty();
    let mut lines = Vec::new();
    match proxy.kind {
        ProxyKind::Socks5 => {
            lines.push(format!("Socks5Proxy {address}"));
            if named {
                lines.push(format!("Socks5ProxyUsername {}", quoted(&proxy.user)));
                lines.push(format!("Socks5ProxyPassword {}", quoted(&proxy.password)));
            }
        }
        ProxyKind::Http => {
            lines.push(format!("HTTPSProxy {address}"));
            if named {
                let both = format!("{}:{}", proxy.user, proxy.password);
                lines.push(format!("HTTPSProxyAuthenticator {}", quoted(&both)));
            }
        }
    }
    Ok(lines)
}

/// A value in tor's configuration that may contain anything but line breaks.
fn quoted(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

type Log = Arc<Mutex<VecDeque<String>>>;

async fn launch(program: &TorProgram, config: &str) -> io::Result<(Child, Log)> {
    // The working directory changes, so relative paths would break.
    let tor = std::path::absolute(&program.tor)?;
    let mut command = Command::new(tor);
    command
        .args(["-f", "-"])
        .current_dir(&program.data_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    if let Some(transports) = &program.transports {
        let transports = std::path::absolute(transports)?;
        expose_transports(&mut command, &transports, &program.data_dir)?;
    }
    #[cfg(target_os = "linux")]
    if let Some(dir) = std::path::absolute(&program.tor)?.parent() {
        // The official package brings its own libraries.
        let old = env::var_os("LD_LIBRARY_PATH").unwrap_or_default();
        let all = std::iter::once(dir.to_owned()).chain(env::split_paths(&old));
        let all = env::join_paths(all).map_err(io::Error::other)?;
        command.env("LD_LIBRARY_PATH", all);
    }
    #[cfg(windows)]
    command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    let mut child = command.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(config.as_bytes()).await?;
    }
    let log = Log::default();
    if let Some(stdout) = child.stdout.take() {
        let log = log.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                debug!("tor: {line}");
                let mut log = log.lock().expect("no panics while locked");
                if log.len() == 3 {
                    log.pop_front();
                }
                log.push_back(line);
            }
        });
    }
    Ok((child, log))
}

/// Tor cannot start a helper whose path contains spaces, so it is given only
/// the name and finds the program through the `PATH`.
#[cfg(windows)]
fn expose_transports(command: &mut Command, path: &Path, _: &Path) -> io::Result<()> {
    let dir = path.parent().unwrap_or(path).to_owned();
    let old = env::var_os("PATH").unwrap_or_default();
    let all = std::iter::once(dir).chain(env::split_paths(&old));
    command.env("PATH", env::join_paths(all).map_err(io::Error::other)?);
    Ok(())
}

/// Tor cannot start a helper whose path contains spaces, so it is given a link
/// inside its own folder.
#[cfg(not(windows))]
fn expose_transports(_: &mut Command, path: &Path, data_dir: &Path) -> io::Result<()> {
    let link = data_dir.join(path.file_name().unwrap_or_default());
    match fs::remove_file(&link) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
        _ => {}
    }
    std::os::unix::fs::symlink(path, link)
}

/// Drive a running tor until the wish changes in a way that needs a restart.
async fn operate(
    program: &TorProgram,
    access: &Access,
    listener: u16,
    wish: &mut watch::Receiver<Wish>,
    state: &watch::Sender<State>,
) -> Result<(), Failure> {
    let mut control = timeout(START_TIMEOUT, Control::connect(&program.data_dir))
        .await
        .map_err(|_| "does not respond".to_owned())??;
    control.send("TAKEOWNERSHIP").await?;
    let mut published: Option<(OnionKey, Vec<String>)> = None;
    let mut keys = BTreeMap::new();
    let mut tick = interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut seconds = 0u32;
    loop {
        let wanted = wish.borrow_and_update().clone();
        if wanted.access.as_ref() != Some(access) {
            return Ok(());
        }
        if wanted.keys != keys {
            control.use_keys(&keys, &wanted.keys).await?;
            keys = wanted.keys;
        }
        // A service without visitors would be open to everyone.
        let onion = wanted.onion.filter(|_| !wanted.visitors.is_empty());
        let onion = onion.map(|onion| (onion, wanted.visitors));
        if onion != published {
            // Open connections are not affected.
            if let Some((old, _)) = published.take() {
                control
                    .send(&format!("DEL_ONION {}", service_id(old.address())))
                    .await?;
            }
            if let Some((onion, visitors)) = &onion {
                control.publish(onion, visitors, listener).await?;
            }
            published = onion;
        }
        tokio::select! {
            changed = wish.changed() => if changed.is_err() { return Ok(()) },
            _ = tick.tick() => {
                seconds = seconds.wrapping_add(1);
                let ready = state.borrow().socks.is_some();
                if !ready {
                    let percent = control.progress().await?;
                    if percent == 100 {
                        let socks = Some(control.socks().await?);
                        info!("connected to the Tor network");
                        state.send_replace(State { status: TorStatus::Ready, socks });
                    } else {
                        let status = TorStatus::Starting(percent);
                        state.send_if_modified(|state| {
                            let changed = state.status != status;
                            state.status = status;
                            changed
                        });
                    }
                } else if seconds.is_multiple_of(30) {
                    // Notice a tor that hangs.
                    control.progress().await?;
                }
            }
        }
    }
}

const REFUSED: &str = "refused";

fn service_id(address: &str) -> &str {
    address.trim_end_matches(".onion")
}

/// Tor's control connection.
struct Control {
    lines: tokio::io::Lines<BufReader<OwnedReadHalf>>,
    writer: OwnedWriteHalf,
}

impl Control {
    async fn connect(dir: &Path) -> Result<Self, Failure> {
        let address = loop {
            // Tor writes a temporary file and renames it, so this is complete.
            let text = fs::read_to_string(dir.join(CONTROL_FILE)).unwrap_or_default();
            if let Some(address) = text.trim().strip_prefix("PORT=") {
                break address.parse::<SocketAddr>().map_err(text_of)?;
            }
            sleep(Duration::from_millis(100)).await;
        };
        let stream = TcpStream::connect(address).await.map_err(text_of)?;
        let (reader, writer) = stream.into_split();
        let mut control = Self {
            lines: BufReader::new(reader).lines(),
            writer,
        };
        let cookie = loop {
            // Tor may write it a moment later than the address.
            match fs::read(dir.join(COOKIE_FILE)) {
                Ok(cookie) if cookie.len() == 32 => break cookie,
                _ => sleep(Duration::from_millis(100)).await,
            }
        };
        let cookie: String = cookie.iter().map(|b| format!("{b:02x}")).collect();
        control.send(&format!("AUTHENTICATE {cookie}")).await?;
        Ok(control)
    }

    /// Send a command and return the lines of the reply without their codes.
    async fn send(&mut self, command: &str) -> Result<Vec<String>, Failure> {
        let name = command.split(' ').next().unwrap_or_default().to_owned();
        let exchange = async {
            let line = zeroize::Zeroizing::new(format!("{command}\r\n"));
            self.writer
                .write_all(line.as_bytes())
                .await
                .map_err(text_of)?;
            let mut reply = Vec::new();
            loop {
                let line = self.lines.next_line().await.map_err(text_of)?;
                let line = line.ok_or("closed the control connection")?;
                let (Some(code), Some(kind), Some(text)) =
                    (line.get(..3), line.get(3..4), line.get(4..))
                else {
                    return Err(format!("unexpected reply to {name}"));
                };
                // 251 and 252 are successes with a remark.
                if !code.starts_with("25") {
                    return Err(format!("{REFUSED} {name}: {text}"));
                }
                reply.push(text.to_owned());
                if kind == " " {
                    return Ok(reply);
                }
            }
        };
        timeout(REPLY_TIMEOUT, exchange)
            .await
            .map_err(|_| format!("did not answer {name}"))?
    }

    /// Publish a service that only `visitors` can find.
    async fn publish(
        &mut self,
        onion: &OnionKey,
        visitors: &[String],
        listener: u16,
    ) -> Result<(), Failure> {
        let mut command = zeroize::Zeroizing::new(format!(
            "ADD_ONION ED25519-V3:{} Flags=DiscardPK,V3Auth Port={ONION_PORT},127.0.0.1:{listener}",
            onion.secret()
        ));
        if visitors.len() > MAX_VISITORS {
            warn!("too many contacts: some can only be called, not call us");
        }
        for visitor in visitors.iter().take(MAX_VISITORS) {
            command.push_str(" ClientAuthV3=");
            command.push_str(visitor);
        }
        let reply = self.send(&command).await?;
        let id = reply
            .iter()
            .find_map(|line| line.strip_prefix("ServiceID="));
        if id != onion.address().strip_suffix(".onion") {
            return Err("published a different address than expected".into());
        }
        info!("onion service published");
        Ok(())
    }

    /// Tell tor which keys open which onion services.
    async fn use_keys(
        &mut self,
        old: &BTreeMap<String, OnionAuth>,
        new: &BTreeMap<String, OnionAuth>,
    ) -> Result<(), Failure> {
        let gone = old.keys().filter(|address| !new.contains_key(*address));
        let mut commands: Vec<_> = gone
            .map(|address| format!("ONION_CLIENT_AUTH_REMOVE {}", service_id(address)))
            .map(zeroize::Zeroizing::new)
            .collect();
        for (address, key) in new.iter().filter(|(a, key)| old.get(*a) != Some(key)) {
            commands.push(zeroize::Zeroizing::new(format!(
                "ONION_CLIENT_AUTH_ADD {} x25519:{}",
                service_id(address),
                *key.secret()
            )));
        }
        for command in commands {
            match self.send(&command).await {
                // An unusable address concerns only that contact.
                Err(err) if err.starts_with(REFUSED) => warn!("tor: {err}"),
                result => drop(result?),
            }
        }
        Ok(())
    }

    async fn info(&mut self, key: &str) -> Result<String, Failure> {
        let reply = self.send(&format!("GETINFO {key}")).await?;
        let value = reply.first().and_then(|line| line.strip_prefix(key));
        let value = value.and_then(|v| v.strip_prefix('='));
        Ok(value.ok_or("unexpected reply to GETINFO")?.to_owned())
    }

    async fn progress(&mut self) -> Result<u8, Failure> {
        let phase = self.info("status/bootstrap-phase").await?;
        let percent = phase
            .split(' ')
            .find_map(|word| word.strip_prefix("PROGRESS="));
        Ok(percent.and_then(|p| p.parse().ok()).unwrap_or(0))
    }

    async fn socks(&mut self) -> Result<SocketAddr, Failure> {
        let listeners = self.info("net/listeners/socks").await?;
        let first = listeners.split(' ').next().unwrap_or_default();
        first.trim_matches('"').parse().map_err(text_of)
    }
}

fn text_of(err: impl std::fmt::Display) -> Failure {
    err.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn program(transports: Option<&str>) -> TorProgram {
        TorProgram {
            tor: "tor".into(),
            transports: transports.map(Into::into),
            data_dir: "data".into(),
        }
    }

    fn config(transports: Option<&str>, bridges: &[&str]) -> Result<String, Failure> {
        let access = Access {
            bridges: bridges.iter().map(|b| (*b).to_owned()).collect(),
            ..Access::default()
        };
        configuration(&program(transports), &access)
    }

    #[test]
    fn proxies_and_ports_are_configured() {
        let mut access = Access {
            proxy: Some(Proxy {
                kind: ProxyKind::Socks5,
                host: "127.0.0.1".into(),
                port: 1080,
                user: String::new(),
                password: String::new(),
            }),
            ..Access::default()
        };
        let config = |access: &Access| configuration(&program(None), access);
        let text = config(&access).unwrap();
        assert!(text.contains("\nSocks5Proxy 127.0.0.1:1080\n"));
        assert!(!text.contains("Username") && !text.contains("Reachable"));

        access.web_ports_only = true;
        let proxy = access.proxy.as_mut().unwrap();
        proxy.host = "::1".into();
        proxy.user = "ann".into();
        proxy.password = r#"a"b\c #d"#.into();
        let text = config(&access).unwrap();
        assert!(text.contains("\nSocks5Proxy [::1]:1080\nSocks5ProxyUsername \"ann\"\n"));
        assert!(text.contains("\nSocks5ProxyPassword \"a\\\"b\\\\c #d\"\n"));
        assert!(text.contains("\nReachableAddresses *:80,*:443\n"));

        access.proxy.as_mut().unwrap().kind = ProxyKind::Http;
        access.bridges = vec!["1.2.3.4:9001 ABCD".into()];
        let text = config(&access).unwrap();
        assert!(text.contains("\nHTTPSProxy [::1]:1080\nHTTPSProxyAuthenticator \"ann:a"));
        assert!(!text.contains("Reachable"));

        // Never connect without the proxy instead.
        access.proxy.as_mut().unwrap().port = 0;
        assert!(config(&access).is_err());
    }

    #[test]
    fn the_tor_of_this_system_comes_first() {
        let dir = tempfile::tempdir().unwrap();
        let place = |folder: &str| {
            let folder = dir.path().join("tor").join(folder);
            fs::create_dir_all(folder.join("pluggable_transports")).unwrap();
            fs::write(folder.join(super::program("tor")), "").unwrap();
            let helper = folder
                .join("pluggable_transports")
                .join(super::program("lyrebird"));
            fs::write(&helper, "").unwrap();
            (folder.join(super::program("tor")), Some(helper))
        };
        let find = || {
            let found = TorProgram::find(dir.path(), "data".into()).unwrap();
            (found.tor, found.transports)
        };
        let only = place("");
        assert_eq!(find(), only);
        place("another-system");
        assert_eq!(find(), only);
        let ours = place(SYSTEM);
        assert_eq!(find(), ours);
    }

    #[test]
    fn bridges_are_configured() {
        let plain = config(None, &["1.2.3.4:443 ABCD"]).unwrap();
        assert!(plain.contains("\nUseBridges 1\nBridge 1.2.3.4:443 ABCD\n"));
        assert!(!plain.contains("Plugin"));
        let lines = ["obfs4 1.2.3.4:5 A", "webtunnel x B", "obfs4 1.2.3.4:6 C"];
        let disguised = config(Some("a folder/lyrebird"), &lines).unwrap();
        let expected = if cfg!(windows) { "" } else { "./" };
        let plugin = format!("ClientTransportPlugin obfs4,webtunnel exec {expected}lyrebird\n");
        assert!(disguised.ends_with(&plugin), "{disguised}");
        assert!(!config(None, &[]).unwrap().contains("Bridge"));
    }

    #[test]
    fn unsafe_or_impossible_bridges_are_refused() {
        // Never fall back to a connection without the disguise.
        assert!(config(None, &["obfs4 1.2.3.4:5 A"]).is_err());
        for bad in ["a:1\nSocksPort 0.0.0.0:1", "", "ob$fs 1.2.3.4:5"] {
            assert!(config(Some("lyrebird"), &[bad]).is_err(), "{bad:?}");
        }
    }
}
