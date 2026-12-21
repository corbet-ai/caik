use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("--version") | Some("-V") if args.next().is_none() => {
            println!("caik {}", caik::version());
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("usage: caik --version");
            ExitCode::from(2)
        }
    }
}
