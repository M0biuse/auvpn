#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
//! The elevated helper service of the AUVPN anti-DPI module.
//!
//! The app never asks for Administrator rights: WinDivert needs them, so this
//! service runs as LocalSystem, owns `winws2.exe` and answers the app over
//! the named pipe `\\.\pipe\auvpn-antidpi`.
//!
//! Commands:
//!
//! | request                    | answer                                       |
//! |----------------------------|----------------------------------------------|
//! | `ping`                     | `ok`                                         |
//! | `status`                   | `ok strategy=… verdict=… running=… enabled=… dns=…` |
//! | `enable` / `disable`       | `ok`                                         |
//! | `apply strategy=<id>`      | `ok`                                         |
//! | `rescan`                   | `strategy=<id> verdict=… latency=…`         |
//! | `stop`                     | `ok`                                         |
//! | `set-bundle path=<dir>`    | `ok`                                         |
//! | `dns on` / `dns off`       | `ok`                                         |
//!
//! A failed command answers `error=<code>`; the codes are listed in the
//! shared protocol module.

mod acl;
mod client;
mod conflict;
mod dnsd;
mod dnsnet;
mod doh;
mod engine;
mod identity;
mod pipe;
mod probe;
mod runner;
mod scanner;
mod scm;
mod state;
mod timestamps;

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let action = args.first().map(String::as_str).unwrap_or("");
    let result = match action {
        "" => scm::dispatch(),
        "install" => scm::install(),
        "uninstall" => scm::uninstall(),
        "start" => scm::start(),
        "stop" => scm::stop(),
        "status" => scm::status(),
        "console" => scm::run_console(),
        "acl" => {
            println!("{}", acl::describe());
            Ok(())
        }
        "client" => client_call(&args[1..]),
        other => Err(anyhow::anyhow!("unknown command: {other}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("AUVPN Anti-DPI: {e:#}");
            ExitCode::FAILURE
        }
    }
}

/// Ask the running service something and print the answer.
fn client_call(args: &[String]) -> anyhow::Result<()> {
    let command = if args.is_empty() { "status" } else { args[0].as_str() };
    let answer = client::send(command)?;
    println!("{answer}");
    Ok(())
}
