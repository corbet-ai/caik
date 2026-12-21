use std::fs;
use std::process::Command;

use caik::{Rotation, RotationStatus, civil_from_days, days_from_civil, format_date, parse_date};

fn caik_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_caik"))
}

fn write_temp_registry(contents: &str) -> tempfile::NamedTempFile {
    let file = tempfile::NamedTempFile::new().expect("temp file");
    fs::write(file.path(), contents).expect("write temp registry");
    file
}

#[test]
fn civil_date_round_trip_and_leap_boundaries() {
    assert_eq!(days_from_civil(1970, 1, 1), 0);
    assert_eq!(civil_from_days(0), (1970, 1, 1));
    assert_eq!(format_date((1970, 1, 1)), "1970-01-01");

    // 2026 is not a leap year: 2026-01-31 + 90 == 2026-05-01.
    let d_2026 = days_from_civil(2026, 1, 31) + 90;
    assert_eq!(civil_from_days(d_2026), (2026, 5, 1));
    assert_eq!(format_date(civil_from_days(d_2026)), "2026-05-01");

    // 2024 is a leap year: 2024-01-31 + 90 == 2024-04-30.
    let d_2024 = days_from_civil(2024, 1, 31) + 90;
    assert_eq!(civil_from_days(d_2024), (2024, 4, 30));

    // Feb 28/29/Mar 1 transitions across leap and non-leap years.
    assert_eq!(
        civil_from_days(days_from_civil(2024, 2, 28) + 1),
        (2024, 2, 29)
    );
    assert_eq!(
        civil_from_days(days_from_civil(2024, 2, 29) + 1),
        (2024, 3, 1)
    );
    assert_eq!(
        civil_from_days(days_from_civil(2026, 2, 28) + 1),
        (2026, 3, 1)
    );
    assert_eq!(
        civil_from_days(days_from_civil(2000, 2, 28) + 1),
        (2000, 2, 29)
    );
    assert_eq!(
        civil_from_days(days_from_civil(2000, 2, 29) + 1),
        (2000, 3, 1)
    );
    assert_eq!(
        civil_from_days(days_from_civil(2100, 2, 28) + 1),
        (2100, 3, 1)
    );

    // Round-trip sample dates including boundaries.
    let samples = [
        (1969, 12, 31),
        (1970, 1, 1),
        (2000, 2, 29),
        (2024, 2, 29),
        (2026, 1, 31),
        (2026, 5, 1),
        (2099, 12, 31),
        (2100, 3, 1),
    ];
    for date in samples {
        let days = days_from_civil(date.0, date.1, date.2);
        assert_eq!(civil_from_days(days), date);
        let formatted = format_date(date);
        assert_eq!(parse_date(&formatted).expect("round-trip parse"), date);
    }
}

#[test]
fn window_edges_and_overdue() {
    let rotation = Rotation {
        interval_days: 90,
        last_rotated: Some("2026-01-31".to_owned()),
        warn_before_days: 14,
    };
    // Deadline is 2026-05-01.
    // 15 days left -> Fresh.
    assert_eq!(rotation.status_on((2026, 4, 16)), RotationStatus::Fresh);
    // Exactly warn_before_days (14) left -> DueSoon.
    assert_eq!(
        rotation.status_on((2026, 4, 17)),
        RotationStatus::DueSoon { days_left: 14 }
    );
    // On deadline (0 days left) -> DueSoon.
    assert_eq!(
        rotation.status_on((2026, 5, 1)),
        RotationStatus::DueSoon { days_left: 0 }
    );
    // One day past deadline -> Overdue.
    assert_eq!(
        rotation.status_on((2026, 5, 2)),
        RotationStatus::Overdue { days_over: 1 }
    );
}

#[test]
fn never_rotated_status() {
    let rotation = Rotation {
        interval_days: 90,
        last_rotated: None,
        warn_before_days: 14,
    };
    assert_eq!(
        rotation.status_on((2026, 5, 1)),
        RotationStatus::NeverRotated
    );
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "unvalidated Rotation")]
fn unvalidated_bad_date_panics_in_debug() {
    let rotation = Rotation {
        interval_days: 90,
        last_rotated: Some("2026-02-29".to_owned()),
        warn_before_days: 14,
    };
    let _ = rotation.status_on((2026, 5, 1));
}

#[test]
fn report_text_and_json_derive_from_same_report() {
    let input = r#"
[[keys]]
id = "alpha-never"
kind = "api-key"
[keys.holder]
env = { name = "ALPHA_REF" }

[[keys]]
id = "beta-due"
kind = "api-key"
[keys.holder]
sops_path = { path = "secrets/beta.yaml" }
[keys.rotation]
last_rotated = "2026-01-31"

[[keys]]
id = "gamma-overdue"
kind = "certificate"
[keys.holder]
file = { path = "certs/gamma.pem" }
[keys.rotation]
last_rotated = "2026-01-30"

[[keys]]
id = "delta-fresh"
kind = "api-key"
[keys.holder]
env = { name = "DELTA_REF" }
[keys.rotation]
last_rotated = "2026-04-01"
"#;
    let registry = caik::Registry::from_toml_str(input).expect("valid registry");
    let report = registry.rotation_report((2026, 5, 1));
    assert!(report.has_attention());
    assert_eq!(
        report.format_text(),
        "alpha-never never rotated\nbeta-due due in 0d\ngamma-overdue overdue by 1d\nok: 1 fresh"
    );
    let val = serde_json::to_value(&report).expect("serialize report");
    assert_eq!(
        val,
        serde_json::json!({
            "today": "2026-05-01",
            "due": [{ "id": "beta-due", "days_left": 0 }],
            "overdue": [{ "id": "gamma-overdue", "days_over": 1 }],
            "never_rotated": ["alpha-never"],
            "fresh": 1
        })
    );
}

#[test]
fn cli_due_all_fresh_exits_zero() {
    let file = write_temp_registry(
        r#"
[[keys]]
id = "alpha-ref"
kind = "api-key"
[keys.holder]
env = { name = "ALPHA_ENV_NAME" }
[keys.rotation]
last_rotated = "2026-04-01"

[[keys]]
id = "beta-ref"
kind = "ssh-key"
[keys.holder]
file = { path = "keys/beta_id" }
[keys.rotation]
last_rotated = "2026-04-10"
"#,
    );
    let path = file.path().to_str().expect("utf8 path");
    let out = caik_bin()
        .args(["due", path, "--today", "2026-04-15"])
        .output()
        .expect("run caik due");
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "ok: 2 fresh");
    assert!(out.stderr.is_empty());

    let out_json = caik_bin()
        .args(["due", path, "--today", "2026-04-15", "--json"])
        .output()
        .expect("run caik due --json");
    assert_eq!(out_json.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out_json.stdout).trim(),
        r#"{"today":"2026-04-15","due":[],"overdue":[],"never_rotated":[],"fresh":2}"#
    );
    assert!(out_json.stderr.is_empty());
}

#[test]
fn cli_due_mixed_sorted_and_ids_only() {
    let file = write_temp_registry(
        r#"
[[keys]]
id = "zeta-never"
kind = "api-key"
[keys.holder]
env = { name = "ZETA_ENV_NAME" }

[[keys]]
id = "gamma-due"
kind = "api-key"
[keys.holder]
sops_path = { path = "secrets/gamma.yaml" }
[keys.rotation]
last_rotated = "2026-01-31"

[[keys]]
id = "alpha-overdue"
kind = "certificate"
[keys.holder]
file = { path = "certs/alpha.pem" }
[keys.rotation]
last_rotated = "2026-01-30"

[[keys]]
id = "beta-fresh"
kind = "api-key"
[keys.holder]
env = { name = "BETA_ENV_NAME" }
[keys.rotation]
last_rotated = "2026-04-01"
"#,
    );
    let path = file.path().to_str().expect("utf8 path");
    let out = caik_bin()
        .args(["due", path, "--today", "2026-05-01"])
        .output()
        .expect("run caik due");
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        stdout,
        "alpha-overdue overdue by 1d\ngamma-due due in 0d\nzeta-never never rotated\nok: 1 fresh\n"
    );
    // Output must only include ids and day counts, never holder names or paths.
    for forbidden in [
        "ZETA_ENV_NAME",
        "BETA_ENV_NAME",
        "secrets/gamma.yaml",
        "certs/alpha.pem",
    ] {
        assert!(!stdout.contains(forbidden), "stdout leaked {forbidden}");
    }
    assert!(out.stderr.is_empty());

    let out_eq = caik_bin()
        .args(["due", path, "--today=2026-05-01", "--json"])
        .output()
        .expect("run caik due --today= --json");
    assert_eq!(out_eq.status.code(), Some(1));
    let json_stdout = String::from_utf8_lossy(&out_eq.stdout);
    for forbidden in [
        "ZETA_ENV_NAME",
        "BETA_ENV_NAME",
        "secrets/gamma.yaml",
        "certs/alpha.pem",
    ] {
        assert!(!json_stdout.contains(forbidden), "json leaked {forbidden}");
    }
    let val: serde_json::Value = serde_json::from_slice(&out_eq.stdout).expect("valid json report");
    assert_eq!(
        val,
        serde_json::json!({
            "today": "2026-05-01",
            "due": [{ "id": "gamma-due", "days_left": 0 }],
            "overdue": [{ "id": "alpha-overdue", "days_over": 1 }],
            "never_rotated": ["zeta-never"],
            "fresh": 1
        })
    );
}

#[test]
fn cli_due_default_today_emits_valid_date() {
    let file = write_temp_registry("");
    let out = caik_bin()
        .args(["due", file.path().to_str().expect("utf8 path"), "--json"])
        .output()
        .expect("run caik due default today");
    assert_eq!(out.status.code(), Some(0));
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid json");
    let today = val["today"].as_str().expect("today string");
    parse_date(today).expect("today must be valid YYYY-MM-DD");
    assert_eq!(val["fresh"], serde_json::json!(0));
}

#[test]
fn cli_due_rejects_invalid_stored_date_at_load_exit_one() {
    let file = write_temp_registry(
        r#"
[[keys]]
id = "bad-date-key"
kind = "api-key"
[keys.holder]
env = { name = "EXAMPLE_API_KEY" }
[keys.rotation]
last_rotated = "2026-02-29"
"#,
    );
    let out = caik_bin()
        .args([
            "due",
            file.path().to_str().expect("utf8 path"),
            "--today",
            "2026-05-01",
        ])
        .output()
        .expect("run caik due with invalid stored date");
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("error: invalid-date: bad-date-key"),
        "stderr: {stderr}"
    );
    assert!(
        !stderr.contains("2026-02-29"),
        "stderr echoed offending date: {stderr}"
    );
    assert!(
        !stderr.contains("never rotated"),
        "stderr misreported invalid date as never rotated: {stderr}"
    );
}

#[test]
fn cli_due_exit_code_contract_all_rows() {
    // Data error: invalid TOML -> exit 1.
    let bad_toml = write_temp_registry("not valid toml = [");
    let out = caik_bin()
        .args(["due", bad_toml.path().to_str().expect("utf8 path")])
        .output()
        .expect("run caik due invalid toml");
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("error: "),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Data error: unreadable/missing registry file -> exit 1.
    let missing = caik_bin()
        .args(["due", "/no/such/caik-rotation-registry.toml"])
        .output()
        .expect("run caik due missing file");
    assert_eq!(missing.status.code(), Some(1));
    assert!(missing.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&missing.stderr).contains("error: unreadable-registry: registry"),
        "stderr: {}",
        String::from_utf8_lossy(&missing.stderr)
    );

    // Usage error: missing file arg -> exit 2.
    let no_file = caik_bin().args(["due"]).output().expect("run caik due");
    assert_eq!(no_file.status.code(), Some(2));
    assert!(no_file.stdout.is_empty());
    assert!(String::from_utf8_lossy(&no_file.stderr).contains("usage: caik due"));

    // Usage error: unknown option -> exit 2.
    let unknown_opt = caik_bin()
        .args(["due", "--bogus"])
        .output()
        .expect("run caik due --bogus");
    assert_eq!(unknown_opt.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&unknown_opt.stderr).contains("error: unknown-option: registry")
    );

    let empty = write_temp_registry("");
    let path = empty.path().to_str().expect("utf8 path");

    // Usage error: missing --today value -> exit 2.
    let missing_today = caik_bin()
        .args(["due", path, "--today"])
        .output()
        .expect("run caik due --today");
    assert_eq!(missing_today.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing_today.stderr).contains("error: missing-value: today"));

    // Usage error: invalid --today values -> exit 2, never echo offending value.
    for bad in ["2026-02-29", "bad-date"] {
        let out = caik_bin()
            .args(["due", path, "--today", bad])
            .output()
            .expect("run caik due bad today");
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("error: invalid-date: today"),
            "stderr: {stderr}"
        );
        assert!(!stderr.contains(bad), "stderr echoed bad date: {stderr}");
    }
    let empty_today = caik_bin()
        .args(["due", path, "--today="])
        .output()
        .expect("run caik due --today=");
    assert_eq!(empty_today.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&empty_today.stderr).contains("error: invalid-date: today"));

    // Usage error: extra positional argument -> exit 2.
    let extra_arg = caik_bin()
        .args(["due", path, "extra.toml"])
        .output()
        .expect("run caik due extra arg");
    assert_eq!(extra_arg.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&extra_arg.stderr).contains("error: unexpected-argument: registry")
    );
}
