use std::fs;
use std::process::Command;

fn caik() -> Command {
    Command::new(env!("CARGO_BIN_EXE_caik"))
}

fn write_temp_registry(contents: &str) -> tempfile::NamedTempFile {
    let file = tempfile::NamedTempFile::new().expect("temp file");
    fs::write(file.path(), contents).expect("write temp registry");
    file
}

#[test]
fn env_reference_round_trip() {
    let input = r#"
[[keys]]
id = "openai-main"
kind = "api-key"

[keys.holder]
env = { name = "OPENAI_API_KEY" }

[keys.rotation]
interval_days = 30
last_rotated = "2026-01-15"
warn_before_days = 7
"#;
    let registry = caik::Registry::from_toml_str(input).expect("valid registry");
    assert_eq!(registry.keys.len(), 1);
    let key = &registry.keys[0];
    assert_eq!(key.id, "openai-main");
    assert_eq!(key.kind, caik::KeyKind::ApiKey);
    assert_eq!(
        key.holder,
        caik::Holder::EnvVar {
            name: "OPENAI_API_KEY".to_owned()
        }
    );
    assert_eq!(key.rotation.interval_days, 30);
    assert_eq!(key.rotation.last_rotated.as_deref(), Some("2026-01-15"));
    assert_eq!(key.rotation.warn_before_days, 7);

    let toml = toml::to_string(&registry).expect("serialize");
    let back = caik::Registry::from_toml_str(&toml).expect("round trip parse");
    assert_eq!(back, registry);
}

#[test]
fn sops_and_file_references_round_trip() {
    let input = r#"
[[keys]]
id = "deploy-cert"
kind = "certificate"

[keys.holder]
sops_path = { path = "secrets/deploy-cert.yaml" }

[[keys]]
id = "builder-ssh"
kind = "ssh-key"

[keys.holder]
file = { path = "keys/builder/id_ed25519" }
"#;
    let registry = caik::Registry::from_toml_str(input).expect("valid registry");
    assert_eq!(registry.keys.len(), 2);
    // Registry is sorted by id on load.
    let ids: Vec<&str> = registry.keys.iter().map(|k| k.id.as_str()).collect();
    assert_eq!(ids, vec!["builder-ssh", "deploy-cert"]);

    assert_eq!(
        registry.keys[0].holder,
        caik::Holder::File {
            path: "keys/builder/id_ed25519".to_owned()
        }
    );
    assert_eq!(
        registry.keys[1].holder,
        caik::Holder::SopsPath {
            path: "secrets/deploy-cert.yaml".to_owned()
        }
    );
    // defaults applied
    assert_eq!(registry.keys[1].rotation.interval_days, 90);
    assert_eq!(registry.keys[1].rotation.warn_before_days, 14);
    assert_eq!(registry.keys[1].rotation.last_rotated, None);

    let sorted = registry.sorted_by_id();
    let sorted_ids: Vec<&str> = sorted.keys.iter().map(|k| k.id.as_str()).collect();
    assert_eq!(sorted_ids, vec!["builder-ssh", "deploy-cert"]);
}

#[test]
fn duplicate_ids_rejected() {
    let input = r#"
[[keys]]
id = "dup-key"
kind = "api-key"
[keys.holder]
env = { name = "A_ONE" }

[[keys]]
id = "dup-key"
kind = "api-key"
[keys.holder]
env = { name = "A_TWO" }
"#;
    let err = caik::Registry::from_toml_str(input).expect_err("duplicate must fail");
    assert_eq!(err.kind, "duplicate-id");
    assert_eq!(err.subject, "dup-key");
}

#[test]
fn absolute_path_rejected() {
    let input = r#"
[[keys]]
id = "bad-abs"
kind = "certificate"
[keys.holder]
file = { path = "/etc/ssl/private.pem" }
"#;
    let err = caik::Registry::from_toml_str(input).expect_err("absolute path must fail");
    assert_eq!(err.kind, "absolute-path");
    assert_eq!(err.subject, "bad-abs");
}

#[test]
fn parent_traversal_rejected() {
    let input = r#"
[[keys]]
id = "bad-traversal"
kind = "certificate"
[keys.holder]
sops_path = { path = "../secrets/cert.yaml" }
"#;
    let err = caik::Registry::from_toml_str(input).expect_err("traversal must fail");
    assert_eq!(err.kind, "path-traversal");
    assert_eq!(err.subject, "bad-traversal");
}

#[test]
fn secret_shaped_id_rejected() {
    // Assembled at run time from pieces on separate lines so the full
    // fake key never appears as one literal (see RULES.md).
    for fake in [
        ["sk", "-", "test", "0123456789abcdef0123456789"].concat(),
        ["sk", "-", "test1234"].concat(),
    ] {
        let input = format!(
            r#"
[[keys]]
id = "{fake}"
kind = "api-key"
[keys.holder]
env = {{ name = "SOME_API_KEY" }}
"#
        );
        let err = caik::Registry::from_toml_str(&input).expect_err("secret-shaped id must fail");
        assert_eq!(err.kind, "secret-shaped-id");
        // The error must not echo the offending value.
        let msg = err.to_string();
        assert!(!msg.contains(&fake));
    }
}

#[test]
fn ordinary_ids_with_embedded_prefix_are_accepted() {
    // Word-boundary matching: these contain secret-ish fragments but not
    // as a delimited token, so they must be accepted.
    // Assembled at run time so no key-shaped literal sits on a source line.
    let id_a = ["ta", "sk", "-", "key"].concat();
    let id_b = ["di", "sk", "-", "key"].concat();
    let input = format!(
        r#"
[[keys]]
id = "{id_a}"
kind = "api-key"
[keys.holder]
env = {{ name = "TASK_KEY_REF" }}

[[keys]]
id = "{id_b}"
kind = "api-key"
[keys.holder]
env = {{ name = "DISK_KEY_REF" }}
"#
    );
    let registry = caik::Registry::from_toml_str(&input).expect("ordinary ids accepted");
    assert_eq!(registry.keys.len(), 2);
}

#[test]
fn secret_shaped_env_name_rejected_without_echo() {
    // Assembled at run time from pieces so the full fake key never
    // appears as one literal on a source line (see RULES.md).
    let fake = ["AKI", "A", "IOSFODNN7", "EXAMPLE"].concat();
    let input = format!(
        r#"
[[keys]]
id = "cloud-key"
kind = "api-key"
[keys.holder]
env = {{ name = "{fake}" }}
"#
    );
    let err = caik::Registry::from_toml_str(&input).expect_err("secret-shaped env name must fail");
    assert_eq!(err.kind, "secret-shaped-env-name");
    assert_eq!(err.subject, "cloud-key");
    let msg = err.to_string();
    assert!(!msg.contains(&fake));
}

#[test]
fn invalid_env_name_rejected() {
    let input = r#"
[[keys]]
id = "bad-env"
kind = "api-key"
[keys.holder]
env = { name = "lowercase-not-allowed" }
"#;
    let err = caik::Registry::from_toml_str(input).expect_err("bad env name must fail");
    assert_eq!(err.kind, "invalid-env-name");
    assert_eq!(err.subject, "bad-env");
}

#[test]
fn unknown_field_rejected() {
    let input = r#"
[[keys]]
id = "extra-field"
kind = "api-key"
secret = "should-not-be-here"
[keys.holder]
env = { name = "EXAMPLE_API_KEY" }
"#;
    let err = caik::Registry::from_toml_str(input).expect_err("unknown field must fail");
    assert_eq!(err.kind, "unknown-field");
}

#[test]
fn invalid_last_rotated_rejected() {
    let bad = [
        "2026-13-01",
        "2026-00-01",
        "2026-02-29",
        "2026/01/01",
        "2026-1-1",
    ];
    for date in bad {
        let input = format!(
            r#"
[[keys]]
id = "dated"
kind = "api-key"
[keys.holder]
env = {{ name = "EXAMPLE_API_KEY" }}
[keys.rotation]
last_rotated = "{date}"
"#
        );
        let err = caik::Registry::from_toml_str(&input)
            .expect_err(&format!("bad date must fail: {date}"));
        assert_eq!(err.kind, "invalid-date", "date {date}");
        assert_eq!(err.subject, "dated");
    }
}

#[test]
fn warn_before_days_cannot_exceed_interval() {
    let input = r#"
[[keys]]
id = "warn-too-large"
kind = "api-key"
[keys.holder]
env = { name = "EXAMPLE_API_KEY" }
[keys.rotation]
interval_days = 30
warn_before_days = 31
"#;
    let err = caik::Registry::from_toml_str(input).expect_err("warn>interval must fail");
    assert_eq!(err.kind, "invalid-rotation");
    assert_eq!(err.subject, "warn-too-large");
}

#[test]
fn caik_check_ok_on_valid_registry() {
    let file = write_temp_registry(
        r#"
[[keys]]
id = "example-env"
kind = "api-key"
[keys.holder]
env = { name = "EXAMPLE_API_KEY" }
"#,
    );
    let out = caik()
        .args(["check", file.path().to_str().expect("utf8 path")])
        .output()
        .expect("run caik check");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(stdout.trim(), "ok: 1 key reference(s)");
    assert!(out.stderr.is_empty());
}

#[test]
fn caik_check_accepts_task_key_id() {
    // Assembled at run time so no key-shaped literal sits on a source line.
    let id = ["ta", "sk", "-", "key"].concat();
    let contents = format!(
        r#"
[[keys]]
id = "{id}"
kind = "api-key"
[keys.holder]
env = {{ name = "TASK_KEY_REF" }}
"#
    );
    let file = write_temp_registry(&contents);
    let out = caik()
        .args(["check", file.path().to_str().expect("utf8 path")])
        .output()
        .expect("run caik check");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(stdout.trim(), "ok: 1 key reference(s)");
}

#[test]
fn caik_check_json_output() {
    let file = write_temp_registry(
        r#"
[[keys]]
id = "example-env"
kind = "api-key"
[keys.holder]
env = { name = "EXAMPLE_API_KEY" }
"#,
    );
    let out = caik()
        .args(["check", file.path().to_str().expect("utf8 path"), "--json"])
        .output()
        .expect("run caik check --json");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(stdout.trim(), r#"{"ok":true,"count":1}"#);
}

#[test]
fn caik_check_fails_on_bad_file() {
    let file = write_temp_registry(
        r#"
[[keys]]
id = "Bad-Id"
kind = "api-key"
[keys.holder]
env = { name = "EXAMPLE_API_KEY" }
"#,
    );
    let out = caik()
        .args(["check", file.path().to_str().expect("utf8 path")])
        .output()
        .expect("run caik check");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("error: invalid-id:"), "stderr: {stderr}");
    // Must not echo the offending id value.
    assert!(
        !stderr.contains("Bad-Id"),
        "stderr echoed offending value: {stderr}"
    );
    assert!(out.stdout.is_empty());
}

#[test]
fn caik_check_rejects_secret_shaped_id_without_echoing_value() {
    // Assembled at run time from pieces so the full fake key never
    // appears as one literal on a source line (see RULES.md).
    for fake in [
        ["sk", "-", "test", "0123456789abcdef0123456789"].concat(),
        ["sk", "-", "test1234"].concat(),
    ] {
        let contents = format!(
            r#"
[[keys]]
id = "{fake}"
kind = "api-key"
[keys.holder]
env = {{ name = "SOME_API_KEY" }}
"#
        );
        let file = write_temp_registry(&contents);
        let out = caik()
            .args(["check", file.path().to_str().expect("utf8 path")])
            .output()
            .expect("run caik check");
        assert_eq!(out.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("error: secret-shaped-id: registry"),
            "stderr: {stderr}"
        );
        assert!(!stderr.contains(&fake), "stderr echoed fake key: {stderr}");
        assert!(!String::from_utf8_lossy(&out.stdout).contains(&fake));
    }
}

#[test]
fn caik_check_fails_on_missing_file() {
    let out = caik()
        .args(["check", "/no/such/caik-registry-file.toml"])
        .output()
        .expect("run caik check");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("error: unreadable-registry: registry"),
        "stderr: {stderr}"
    );
}

#[test]
fn caik_check_usage_errors_exit_two() {
    // missing file arg -> usage (exit 2)
    let out = caik().args(["check"]).output().expect("run caik check");
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("usage: caik check"), "stderr: {stderr}");

    // unknown option shape -> usage (exit 2)
    let out = caik()
        .args(["check", "--bogus"])
        .output()
        .expect("run caik check --bogus");
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("error: unknown-option: registry"),
        "stderr: {stderr}"
    );
}

#[test]
fn valid_long_paths_and_ids_are_accepted() {
    let valid = r#"
[[keys]]
id = "openai-production-west-2026-main"
kind = "api-key"
[keys.holder]
env = { name = "OPENAI_PROD_KEY" }

[[keys]]
id = "builder-key"
kind = "ssh-key"
[keys.holder]
file = { path = "keys/production-builder/id_ed25519" }

[[keys]]
id = "cert-key"
kind = "certificate"
[keys.holder]
sops_path = { path = "secrets/production/eu-central/cert.yaml" }
"#;
    let registry = caik::Registry::from_toml_str(valid).expect("valid long paths and id accepted");
    assert_eq!(registry.keys.len(), 3);

    // An actual 32-char mixed secret token must still be rejected in each field.
    let part_a = "01234567";
    let part_b = "89abcdef";
    let part_c = "01234567";
    let part_d = "89abcdef";
    let token = [part_a, part_b, part_c, part_d].concat();
    let cases = [
        (
            "secret-shaped-id",
            format!(
                "[[keys]]\nid = \"{token}\"\nkind = \"api-key\"\n[keys.holder]\nenv = {{ name = \"SOME_KEY\" }}\n"
            ),
        ),
        (
            "secret-shaped-file-path",
            format!(
                "[[keys]]\nid = \"file-key\"\nkind = \"ssh-key\"\n[keys.holder]\nfile = {{ path = \"keys/{token}\" }}\n"
            ),
        ),
        (
            "secret-shaped-sops-path",
            format!(
                "[[keys]]\nid = \"sops-key\"\nkind = \"certificate\"\n[keys.holder]\nsops_path = {{ path = \"secrets/{token}\" }}\n"
            ),
        ),
    ];
    // A random token in base64url: its hyphens and underscores must not hide it.
    let dashed = ["Zk3-", "qP9x_", "Lm27RtVw", "-aB4", "cD8eF1gH", "_j5K"].concat();
    let id = format!(
        "[[keys]]\nid = \"{dashed}\"\nkind = \"api-key\"\n[keys.holder]\nenv = {{ name = \"SOME_KEY\" }}\n"
    );
    let err = caik::Registry::from_toml_str(&id).expect_err("dashed token must be rejected");
    assert_eq!(err.kind, "secret-shaped-id");

    for (expected_kind, input) in cases {
        let err = caik::Registry::from_toml_str(&input).expect_err("token must be rejected");
        assert_eq!(err.kind, expected_kind);
        assert!(!err.to_string().contains(&token));
    }
}

#[test]
fn curdir_only_paths_are_rejected() {
    for (expected_kind, holder) in [
        ("file-path", r#"file = { path = "." }"#),
        ("sops-path", r#"sops_path = { path = "./" }"#),
        ("file-path", r#"file = { path = "./." }"#),
    ] {
        let input = format!(
            "[[keys]]\nid = \"bad-curdir\"\nkind = \"certificate\"\n[keys.holder]\n{holder}\n"
        );
        let err = caik::Registry::from_toml_str(&input).expect_err("curdir-only path must fail");
        assert_eq!(err.kind, expected_kind, "{holder}");
        assert_eq!(err.subject, "bad-curdir", "{holder}");
    }

    let ok = r#"
[[keys]]
id = "ok-curdir-prefix"
kind = "certificate"
[keys.holder]
sops_path = { path = "./secrets/cert.yaml" }
"#;
    caik::Registry::from_toml_str(ok).expect("./ prefixed file path remains accepted");
}
