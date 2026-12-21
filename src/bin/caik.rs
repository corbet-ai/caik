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
        Some("due") => run_due(args),
        _ => {
            eprintln!(
                "usage: caik --version | caik check <file.toml> [--json] | caik due <file.toml> [--today YYYY-MM-DD] [--json]"
            );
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

fn run_due(mut args: impl Iterator<Item = String>) -> ExitCode {
    let mut path: Option<PathBuf> = None;
    let mut json = false;
    let mut today_raw: Option<String> = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" => json = true,
            "--today" => {
                let Some(val) = args.next() else {
                    eprintln!("error: missing-value: today");
                    return ExitCode::from(2);
                };
                today_raw = Some(val);
            }
            _ if arg.starts_with("--today=") => {
                let val = &arg["--today=".len()..];
                today_raw = Some(val.to_owned());
            }
            "-h" | "--help" => {
                eprintln!("usage: caik due <file.toml> [--today YYYY-MM-DD] [--json]");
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
        eprintln!("usage: caik due <file.toml> [--today YYYY-MM-DD] [--json]");
        return ExitCode::from(2);
    };
    let today = match today_raw {
        Some(raw) => match caik::parse_date(&raw) {
            Ok(date) => date,
            Err(_) => {
                eprintln!("error: invalid-date: today");
                return ExitCode::from(2);
            }
        },
        None => caik::today_utc(),
    };
    let registry = match caik::Registry::load(&path) {
        Ok(registry) => registry,
        Err(err) => {
            eprintln!("error: {}: {}", err.kind, err.subject);
            return ExitCode::from(1);
        }
    };
    let report = registry.rotation_report(today);
    let exit = if report.has_attention() {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    };
    if json {
        match serde_json::to_string(&report) {
            Ok(rendered) => {
                println!("{rendered}");
                exit
            }
            Err(_) => {
                eprintln!("error: serialize-report: registry");
                ExitCode::from(1)
            }
        }
    } else {
        println!("{}", report.format_text());
        exit
    }
}
