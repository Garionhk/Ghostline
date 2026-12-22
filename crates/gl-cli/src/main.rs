//! `ghostline-cli`: Ghostline in a terminal, for testing and scripting.

mod session;
mod terminal;

use std::{path::PathBuf, process::ExitCode};

use gl_core::{Core, NetConfig, TorProgram, paths};
use tracing_subscriber::EnvFilter;

const USAGE: &str = "\
usage: ghostline-cli [options]
       ghostline-cli info

options:
  --data-dir <folder>  keep data here instead of next to the program
  --port <number>      listen on this TCP port with /lan on (default: any free one)
  --tor <program>      use this tor program (default: look for one)
  --no-tor             run without Tor
  --no-discovery       do not look for contacts on the local network
  --loopback           accept connections from this computer only (for tests)
  -V, --version        show the version
  -h, --help           show this help

Set RUST_LOG=debug to see what goes on underneath.";

struct Options {
    data_dir: PathBuf,
    net: NetConfig,
}

enum Action {
    Run(Options),
    Info,
    Print(String),
}

fn parse(mut args: impl Iterator<Item = String>) -> Result<Action, String> {
    let mut data_dir = None;
    let mut net = NetConfig {
        port: 0,
        loopback: false,
        discovery: true,
        tor: None,
    };
    let (mut tor, mut use_tor) = (None, true);
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or(format!("{arg} needs a value"));
        match arg.as_str() {
            "info" => return Ok(Action::Info),
            "-h" | "--help" => return Ok(Action::Print(USAGE.into())),
            "-V" | "--version" => {
                return Ok(Action::Print(format!("ghostline-cli {}", gl_core::VERSION)));
            }
            "--data-dir" => data_dir = Some(PathBuf::from(value()?)),
            "--port" => net.port = value()?.parse().map_err(|_| "invalid port")?,
            "--tor" => tor = Some(PathBuf::from(value()?)),
            "--no-tor" => use_tor = false,
            "--no-discovery" => net.discovery = false,
            "--loopback" => net.loopback = true,
            _ => return Err(format!("unknown option: {arg}\n\n{USAGE}")),
        }
    }
    let data_dir = match data_dir {
        Some(dir) => dir,
        None => paths::data_dir().map_err(|err| err.to_string())?,
    };
    if use_tor {
        let tor_dir = data_dir.join("tor");
        net.tor = match tor {
            Some(tor) if tor.is_file() => Some(TorProgram::at(tor, tor_dir)),
            Some(tor) => return Err(format!("there is no program at {}", tor.display())),
            None => {
                let program_dir = paths::program_dir().map_err(|err| err.to_string())?;
                TorProgram::find(&program_dir, tor_dir)
            }
        };
    }
    Ok(Action::Run(Options { data_dir, net }))
}

fn main() -> ExitCode {
    let action = match parse(std::env::args().skip(1)) {
        Ok(action) => action,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(2);
        }
    };
    let result = match action {
        Action::Print(text) => {
            println!("{text}");
            Ok(())
        }
        Action::Info => info(),
        Action::Run(options) => run(options),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn info() -> Result<(), String> {
    println!("{} {}", gl_core::APP_NAME, gl_core::VERSION);
    let dir = paths::resolve_data_dir().map_err(|err| err.to_string())?;
    println!("data dir: {}", dir.display());
    Ok(())
}

fn run(options: Options) -> Result<(), String> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("error"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
    let runtime = tokio::runtime::Runtime::new().map_err(|err| err.to_string())?;
    let result = runtime.block_on(async {
        let (core, events) = Core::start(&options.data_dir, options.net).await?;
        println!(
            "Ghostline {} · data in {} · port {}",
            gl_core::VERSION,
            options.data_dir.display(),
            core.port()
        );
        session::run(core, events).await
    });
    // The thread waiting for keyboard input cannot be interrupted.
    runtime.shutdown_background();
    result.map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(text: &str) -> Result<Action, String> {
        parse(text.split_whitespace().map(str::to_owned))
    }

    #[test]
    fn options() {
        let Ok(Action::Run(options)) = args("--data-dir x --port 5000 --no-discovery --no-tor")
        else {
            panic!("not understood");
        };
        assert_eq!(options.data_dir, PathBuf::from("x"));
        assert_eq!((options.net.port, options.net.discovery), (5000, false));
        assert!(options.net.tor.is_none());
        assert!(args("--tor no/such/file").is_err());
        assert!(args("--port").is_err());
        assert!(args("--port 99999").is_err());
        assert!(args("--nonsense").is_err());
        assert!(matches!(args("info"), Ok(Action::Info)));
    }
}
