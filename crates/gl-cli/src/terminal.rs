//! Reading input without blocking everything else, and safe output.

use std::io::{self, BufRead, IsTerminal, Write};

use tokio::sync::mpsc;

/// Reads from the keyboard on a thread of its own, one line per request.
pub struct Input {
    requests: std::sync::mpsc::Sender<bool>,
    lines: mpsc::UnboundedReceiver<String>,
}

impl Input {
    pub fn start() -> Self {
        let (requests, wanted) = std::sync::mpsc::channel();
        let (tx, lines) = mpsc::unbounded_channel();
        std::thread::spawn(move || {
            for secret in wanted {
                let line = if secret && io::stdin().is_terminal() {
                    rpassword::read_password().ok()
                } else {
                    read_line()
                };
                // Dropping `tx` reports the end of the input.
                let Some(line) = line else { return };
                if tx.send(line).is_err() {
                    return;
                }
            }
        });
        Self { requests, lines }
    }

    /// Ask for a line. `secret` input is not shown.
    pub fn request(&self, prompt: &str, secret: bool) {
        print!("{prompt}");
        let _ = io::stdout().flush();
        let _ = self.requests.send(secret);
    }

    /// The requested line, or `None` at the end of the input.
    pub async fn line(&mut self) -> Option<String> {
        self.lines.recv().await
    }

    pub async fn ask(&mut self, prompt: &str, secret: bool) -> Option<String> {
        self.request(prompt, secret);
        self.line().await
    }
}

fn read_line() -> Option<String> {
    let mut line = String::new();
    match io::stdin().lock().read_line(&mut line) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(line.trim_end_matches(['\r', '\n']).to_owned()),
    }
}

/// Text from others may contain control sequences that would take over the
/// terminal.
pub fn clean(text: &str) -> String {
    let replace = |c: char| {
        if c.is_control() && c != '\n' {
            '\u{FFFD}'
        } else {
            c
        }
    };
    text.chars().map(replace).collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn control_sequences_are_defused() {
        assert_eq!(super::clean("a\x1b[2J\nb 小"), "a\u{FFFD}[2J\nb 小");
    }
}
