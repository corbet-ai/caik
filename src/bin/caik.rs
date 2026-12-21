use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("--version") | Some("-V") if args.next().is_none() => {
            println!("caik {}", caik::version());
            ExitCode::SUCCESS
        }
        Some("check") => run_check(args),
        _ => {
            eprintln!("usage: caik --version | caik check <file.toml> [--json]");
            ExitCode::from(2)
        }
    }
}

fn run_check(args: impl Iterator<Item = String>) -> ExitCode {
    let mut path: Option<PathBuf> = None;
    let mut json = false;
    for arg in args {
        match arg.as_str() {
            "--json" => json = true,
            "-h" | "--help" => {
                eprintln!("usage: caik check <file.toml> [--json]");
                return ExitCode::from(2);
            }
            _ if arg.starts_with('-') => {
                eprintln!("error: unknown-option: registry");
                return ExitCode::from(2);
            }
            _ => {
                if path.is_some() {
                    eprintln!("error: unexpected-argument: registry");
                    return ExitCode::from(2);
                }
                path = Some(PathBuf::from(arg));
            }
        }
    }
    let Some(path) = path else {
        eprintln!("usage: caik check <file.toml> [--json]");
        return ExitCode::from(2);
    };
    match caik::Registry::load(&path) {
        Ok(registry) => {
            let count = registry.keys.len();
            if json {
                println!("{{\"ok\":true,\"count\":{count}}}");
            } else {
                println!("ok: {count} key reference(s)");
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {}: {}", err.kind, err.subject);
            ExitCode::from(1)
        }
    }
}
