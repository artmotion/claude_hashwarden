//! `hashwarden` binary.

fn main() {
    let code = hashwarden::cli::main_with_args(
        std::env::args_os(),
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    );
    std::process::exit(code);
}
