use std::process::Command;

#[test]
fn version_output_shape() {
    let out = Command::new(env!("CARGO_BIN_EXE_caik"))
        .arg("--version")
        .output()
        .expect("run caik --version");
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(text.trim(), "caik 0.1.0");
}

#[test]
fn doc_contract_string_present() {
    assert!(caik::CONTRACT.contains("never key material"));
    assert_eq!(caik::version(), "0.1.0");
    let doc = include_str!("../src/lib.rs");
    assert!(doc.contains("never key material"));
}

#[test]
fn no_args_exits_two_with_usage() {
    let out = Command::new(env!("CARGO_BIN_EXE_caik"))
        .output()
        .expect("run caik with no args");
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("usage: caik"));
}
