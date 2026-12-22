//! Real processes talking over real connections.

#![allow(clippy::unwrap_used)]

use std::{
    env, fs,
    io::{BufRead, BufReader, Write},
    path::PathBuf,
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};

use tempfile::TempDir;

const PASSPHRASE: &str = "maple tractor violin kettle";

struct Peer {
    name: &'static str,
    /// The tor program, if this peer uses Tor.
    tor: Option<PathBuf>,
    dir: TempDir,
    child: Child,
    stdin: ChildStdin,
    lines: mpsc::Receiver<String>,
    /// Output not matched yet.
    seen: Vec<String>,
    port: String,
}

impl Peer {
    fn new(name: &'static str) -> Self {
        Self::with_tor(name, None)
    }

    fn with_tor(name: &'static str, tor: Option<PathBuf>) -> Self {
        let mut peer = Self::launch(name, TempDir::new().unwrap(), tor);
        for line in [name, PASSPHRASE, PASSPHRASE] {
            peer.say(line);
        }
        peer.expect("unlocked");
        peer
    }

    fn launch(name: &'static str, dir: TempDir, tor: Option<PathBuf>) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ghostline-cli"));
        match &tor {
            Some(tor) => command.arg("--tor").arg(tor),
            None => command.arg("--no-tor"),
        };
        let mut child = command
            .args(["--no-discovery", "--loopback", "--data-dir"])
            // Tor on Windows mishandles such names if given an absolute path.
            .arg(dir.path().join("資料 data"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let (tx, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in stdout.lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    return;
                }
            }
        });
        let mut peer = Self {
            name,
            tor,
            dir,
            stdin: child.stdin.take().unwrap(),
            child,
            lines,
            seen: Vec::new(),
            port: String::new(),
        };
        let first = peer.expect("port ");
        peer.port = first.rsplit(' ').next().unwrap().to_owned();
        peer
    }

    /// End the process without warning and start it again.
    fn crash(mut self) -> Self {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
        let dir = std::mem::replace(&mut self.dir, TempDir::new().unwrap());
        let mut peer = Self::launch(self.name, dir, self.tor.clone());
        peer.say(PASSPHRASE);
        peer.expect("unlocked");
        peer
    }

    fn say(&mut self, line: &str) {
        writeln!(self.stdin, "{line}").unwrap();
    }

    /// Wait for a line containing `text` and return it.
    fn expect(&mut self, text: &str) -> String {
        self.expect_within(60, text)
    }

    fn expect_within(&mut self, secs: u64, text: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(secs);
        loop {
            if let Some(i) = self.seen.iter().position(|line| line.contains(text)) {
                return self.seen.drain(..=i).next_back().unwrap();
            }
            let left = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(line) => self.seen.push(line),
                Err(_) => panic!("{}: no {text:?} in {:#?}", self.name, self.seen),
            }
        }
    }

    fn card(&mut self) -> String {
        self.say("/card");
        let line = self.expect("GL1:");
        line[line.find("GL1:").unwrap()..].to_owned()
    }

    fn call(&mut self, contact: usize, port: &str) {
        self.say(&format!("/connect {contact} 127.0.0.1:{port}"));
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn introduce(a: &mut Peer, b: &mut Peer) {
    let (card_a, card_b) = (a.card(), b.card());
    a.say(&format!("/add {card_b}"));
    b.say(&format!("/add {card_a}"));
    a.expect("Added");
    b.expect("Added");
}

#[test]
fn chat_file_lock_and_crash() {
    let (mut ann, mut bob) = (Peer::new("Ann"), Peer::new("Bob"));
    introduce(&mut ann, &mut bob);
    ann.call(1, &bob.port);
    ann.expect("Bob is online");
    bob.expect("Ann is online");

    ann.say("/open 1");
    ann.say("你好 Bob");
    ann.expect("delivered to 1");
    bob.expect("new message in Ann");
    bob.say("/open 1");
    bob.expect("Ann: 你好 Bob");
    bob.say("hi");
    ann.expect("Bob: hi");

    bob.say("/lock");
    bob.expect("locked");
    ann.say("are you there?");
    ann.expect("are you there?");
    bob.say("/unlock");
    bob.say(PASSPHRASE);
    bob.expect("new message in Ann");
    ann.expect("delivered to 1");

    // Bob's process dies while receiving a file, and so does Ann's.
    let data: Vec<u8> = (0..20_000_000u32).map(|i| (i % 253) as u8).collect();
    let source = ann.dir.path().join("big.bin");
    fs::write(&source, &data).unwrap();
    ann.say(&format!("/send {}", source.display()));
    ann.expect("[file big.bin");
    bob.say("/open 1"); // locking closed it
    let line = bob.expect("/take");
    let number = &line[line.find('[').unwrap() + 1..line.find(']').unwrap()];
    bob.say(&format!("/take {number}"));
    std::thread::sleep(Duration::from_millis(400));
    let mut bob = bob.crash();
    let mut ann = ann.crash();
    bob.say("/open 1");
    bob.expect("--- Ann ---");
    ann.call(1, &bob.port);
    let line = bob.expect("/save");
    let number = &line[line.find('[').unwrap() + 1..line.find(']').unwrap()];
    let target = bob.dir.path().join("saved.bin");
    bob.say(&format!("/save {number} {}", target.display()));
    bob.expect("Saved 20000000 bytes");
    assert!(fs::read(target).unwrap() == data);

    bob.say("/wipe");
    bob.say("WIPE");
    assert!(bob.child.wait().unwrap().success());
}

#[test]
fn group_of_three() {
    let (mut ann, mut bob) = (Peer::new("Ann"), Peer::new("Bob"));
    let mut eve = Peer::new("Eve");
    introduce(&mut ann, &mut bob);
    introduce(&mut ann, &mut eve);
    // Bob and Eve do not know each other.
    ann.call(1, &bob.port);
    ann.call(2, &eve.port);
    ann.expect("is online");
    ann.expect("is online");
    ann.say("/group Friends");
    for (i, member) in [&mut bob, &mut eve].into_iter().enumerate() {
        ann.say(&format!("/verify {}", i + 1));
        ann.say(&format!("/invite 1 {}", i + 1));
        member.expect("group Friends changed");
        member.say("/accept 1");
        member.expect("group Friends changed"); // our own answer
        member.expect("group Friends changed"); // the admin's confirmation
        member.say("/join 1");
        member.expect("--- Friends ---");
    }
    ann.say("/join 1");
    bob.expect("group Friends changed"); // Eve joined
    bob.say("hello everyone");
    eve.expect("Bob: hello everyone");
    ann.expect("Bob: hello everyone");
    bob.expect("delivered to 2");
    eve.say("hello Bob");
    bob.expect("Eve: hello Bob");
    ann.say("/kick 1 1");
    bob.expect("group Friends changed");
    bob.say("still here?");
    bob.expect("not a member");
}

/// Uses the real Tor network. Run with
/// `GHOSTLINE_TOR=<path of tor> cargo test -p gl-cli -- --ignored --nocapture`
#[test]
#[ignore = "needs tor and the internet"]
fn over_the_tor_network() {
    let tor = PathBuf::from(env::var_os("GHOSTLINE_TOR").expect("GHOSTLINE_TOR is not set"));
    let start = Instant::now();
    let note = |what: &str| eprintln!("{:4}s {what}", start.elapsed().as_secs());
    let mut ann = Peer::with_tor("Ann", Some(tor.clone()));
    let mut bob = Peer::with_tor("Bob", Some(tor));
    ann.expect_within(180, "Tor is connected");
    bob.expect_within(180, "Tor is connected");
    note("both connected to the Tor network");
    introduce(&mut ann, &mut bob);
    // No address is exchanged besides the onion address in the card.
    ann.expect_within(300, "Bob is online");
    bob.expect_within(300, "Ann is online");
    note("found each other");
    ann.say("/open 1");
    bob.say("/open 1");
    ann.say("over Tor");
    bob.expect("Ann: over Tor");
    ann.expect("delivered");
    note("message delivered");

    let data: Vec<u8> = (0..3_000_000u32).map(|i| (i % 253) as u8).collect();
    let source = ann.dir.path().join("file.bin");
    fs::write(&source, &data).unwrap();
    ann.say(&format!("/send {}", source.display()));
    bob.expect_within(300, "/save");
    note("3 MB file received");

    // The address survives a restart, and Bob is called without a new card.
    let mut bob = bob.crash();
    bob.expect_within(180, "Tor is connected");
    bob.expect_within(400, "Ann is online");
    note("online again after a crash");
    bob.say("/open 1");
    bob.say("back");
    ann.expect("Bob: back");

    bob.say("/lock");
    bob.expect("locked");
    ann.say("while locked");
    ann.expect("while locked");
    bob.say("/unlock");
    bob.say(PASSPHRASE);
    bob.expect("new message in Ann");
    note("lock and unlock");

    let tor_data = ann.dir.path().join("資料 data").join("tor");
    assert!(tor_data.join("state").exists());
    ann.say("/wipe");
    ann.say("WIPE");
    assert!(ann.child.wait().unwrap().success());
    assert!(!tor_data.exists());
    note("wiped, including tor's data");
}
