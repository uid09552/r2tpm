mod cli;
mod commands;
mod docs;
mod error;
mod json;
mod jsonval;
mod output;
mod pem;
mod tpm;
mod x509;

use clap::Parser;
use std::process::ExitCode;

fn main() -> ExitCode {
    // clap exits with code 2 on usage errors and prints help/version itself.
    let cli = cli::Cli::parse();
    let g = &cli.global;
    let ctx = commands::Ctx {
        out: output::Output::new(g.json, g.plain, g.quiet, g.debug),
        device: g.device.clone(),
        no_input: g.no_input,
    };
    match commands::run(&ctx, &cli.command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            if let Some(h) = e.hint() {
                eprintln!("{h}");
            }
            ExitCode::from(e.exit_code())
        }
    }
}
