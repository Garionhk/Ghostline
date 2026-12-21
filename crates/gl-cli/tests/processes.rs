//! Real processes talking over real connections.

#![allow(clippy::unwrap_used)]

use std::{
    fs,
    io::{BufRead, BufReader, Write},
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};

use tempfile::TempDir;

struct Peer {
    name: &'static str,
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
        let mut peer = Self::launch(name, TempDir::new().unwrap());
        for line in [name, "passphrase", "passphrase"] {
            peer.say(line);
        }
        peer.expect("unlocked");
        peer
    }

    fn launch(name: &'static str, dir: TempDir) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ghostline-cli"))
            .args(["--no-discovery", "--loopback", "--data-dir"])
            .arg(dir.path().join("data"))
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
        let mut peer = Self::launch(self.name, dir);
        peer.say("passphrase");
        peer.expect("unlocked");
        peer
    }

    fn say(&mut self, line: &str) {
        writeln!(self.stdin, "{line}").unwrap();
    }

    /// Wait for a line containing `text` and return it.
    fn expect(&mut self, text: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(60);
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
    bob.say("passphrase");
    bob.expect("new message in Ann");
    ann.expect("delivered to 1");

    // Bob's process dies while receiving a file, and so does Ann's.
    let data: Vec<u8> = (0..20_000_000u32).map(|i| (i % 253) as u8).collect();
    let source = ann.dir.path().join("big.bin");
    fs::write(&source, &data).unwrap();
    ann.say(&format!("/send {}", source.display()));
    ann.expect("[file big.bin");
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
