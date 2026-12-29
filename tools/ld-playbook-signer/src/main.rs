//! Offline maintainer CLI entrypoint for `ld-playbook-signer`.

use std::process::ExitCode;

fn main() -> ExitCode {
    ld_playbook_signer::cli::run(
        std::env::args().skip(1),
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    )
}
