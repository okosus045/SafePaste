use std::{
    io::Write,
    process::{Command, Stdio},
};
fn check(input: &[u8]) -> std::process::Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_safepaste"))
        .args(["--stdin", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(input).unwrap();
    c.wait_with_output().unwrap()
}
#[test]
fn cli() {
    let o = check(b"password=FIXTURE_ONLY");
    assert_eq!(o.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&o.stdout).contains("FIXTURE_ONLY"));
    let r: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(r["warning_count"], 1);
}
#[test]
fn benign() {
    assert_eq!(check(b"hello").status.code(), Some(0));
}
#[test]
fn bad_input() {
    assert_eq!(check(b"\xff").status.code(), Some(2));
}
