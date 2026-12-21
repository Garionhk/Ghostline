//! `ghostline-cli`: a headless Ghostline peer. Phase 3 adds identity, contact
//! and messaging subcommands; for now it reports version and data location.

use std::process::ExitCode;

fn main() -> ExitCode {
    let arg = std::env::args().nth(1);
    match arg.as_deref() {
        None | Some("info") => info(),
        Some("--version" | "-V") => {
            println!("ghostline-cli {}", gl_core::VERSION);
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("unknown command: {other}\nusage: ghostline-cli [info | --version]");
            ExitCode::from(2)
        }
    }
}

fn info() -> ExitCode {
    println!("{} {}", gl_core::APP_NAME, gl_core::VERSION);
    match gl_core::paths::resolve_data_dir() {
        Ok(dir) => {
            println!("data dir: {}", dir.display());
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
