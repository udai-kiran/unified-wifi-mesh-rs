// SPDX-License-Identifier: Apache-2.0

//! The `em-ctrl` binary loads its reset file and reports whether admission is enabled
//! (0013 D2, 0014 D14).

use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

const GATED_RESET: &str = r#"{
  "em-rs:Config": {
    "version": 1,
    "device_profiles": {"home": {"bands": {"5": ["front"]}}}
  },
  "wfa-dataelements:Reset": {
    "NetworkSSIDList": [
      {"SSID": "front", "PassPhrase": "front-pass", "Band": ["5"], "Enable": true,
       "HaulType": ["Fronthaul"], "AuthType": "WPA2 Personal"}
    ]
  }
}"#;

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("em-ctrl-binary-test-{}-{name}", std::process::id()))
}

fn with_reset_file(path: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_em-ctrl"));
    command
        .arg("--control")
        .arg(temp_path("control"))
        .arg("--data")
        .arg(temp_path("data"))
        .arg("--reset-file")
        .arg(path);
    command
}

fn run_with_reset_file(path: &Path) -> (Option<i32>, String) {
    let output = with_reset_file(path).output().unwrap();
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
    )
}

// intentional-difference:reset-file-required
// Upstream logs a missing file and continues with no SSIDs
// (`dm_easy_mesh_ctrl.cpp:10855-10858`).
#[test]
fn a_missing_reset_file_is_fatal() {
    let (code, stdout) = run_with_reset_file(&temp_path("missing.json"));
    assert_eq!(code, Some(1));
    assert!(stdout.contains("the reset file is required"), "{stdout}");
}

#[test]
fn an_invalid_reset_file_is_fatal() {
    let path = temp_path("invalid.json");
    std::fs::write(&path, "{ not json").unwrap();
    let (code, stdout) = run_with_reset_file(&path);
    std::fs::remove_file(&path).unwrap();
    assert_eq!(code, Some(1));
    assert!(stdout.contains("the reset file is required"), "{stdout}");
}

#[test]
fn a_sectioned_reset_file_enables_admission_on_startup() {
    let path = temp_path("gated.json");
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap()
        .write_all(GATED_RESET.as_bytes())
        .unwrap();

    let mut child = with_reset_file(&path)
        .env("RUST_LOG", "info")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let pipe = child.stdout.take().unwrap();
    let (found, observed) = mpsc::channel();
    let reader = thread::spawn(move || {
        let mut stdout = String::new();
        for line in BufReader::new(pipe).lines() {
            let line = line.unwrap();
            if line.contains("admission_gate=true") {
                let _ = found.send(());
            }
            stdout.push_str(&line);
            stdout.push('\n');
        }
        stdout
    });

    // Missing sockets are retried indefinitely. Stop after the startup log or the timeout.
    let logged = observed.recv_timeout(Duration::from_secs(5)).is_ok();
    if child.try_wait().unwrap().is_none() {
        child.kill().unwrap();
    }
    child.wait().unwrap();
    let stdout = reader.join().unwrap();
    std::fs::remove_file(&path).unwrap();
    assert!(logged, "{stdout}");
}
