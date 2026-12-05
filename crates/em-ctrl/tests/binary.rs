// SPDX-License-Identifier: Apache-2.0

//! The `em-ctrl` binary loads its reset file and reports whether admission is enabled
//! (0013 D2, 0014 D14).
//! With admission enabled, it serves admin requests and saves approvals (0014 D16, erratum E7).

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, symlink};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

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

struct TestDir(PathBuf);

impl TestDir {
    fn new(name: &str) -> Self {
        let path = temp_path(name);
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ControllerChild(Child);

impl Drop for ControllerChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn with_admin_controller(reset: &Path, socket: &Path, check: impl FnOnce()) -> String {
    thread::scope(|scope| {
        let mut child = ControllerChild(
            with_reset_file(reset)
                .env("RUST_LOG", "info")
                .arg("--admin-socket")
                .arg(socket)
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let pipe = child.0.stdout.take().unwrap();
        let (found, observed) = mpsc::channel();
        let reader = scope.spawn(move || {
            let mut stdout = String::new();
            for line in BufReader::new(pipe).lines() {
                let line = line.unwrap();
                if line.contains("admin interface listening") {
                    let _ = found.send(());
                }
                stdout.push_str(&line);
                stdout.push('\n');
            }
            stdout
        });

        let listening = observed.recv_timeout(Duration::from_secs(10)).is_ok();
        if listening {
            check();
        }
        drop(child);
        let stdout = reader.join().unwrap();
        assert!(listening, "admin interface did not start; stdout: {stdout}");
        stdout
    })
}

#[test]
fn a_sectioned_reset_file_enables_admission_on_startup() {
    let dir = TestDir::new("gated");
    let path = dir.0.join("gated.json");
    let socket = dir.0.join("admin.sock");
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap()
        .write_all(GATED_RESET.as_bytes())
        .unwrap();

    let stdout = with_admin_controller(&path, &socket, || assert!(socket.exists()));
    assert!(stdout.contains("admission_gate=true"), "{stdout}");
}

#[test]
fn a_symlinked_reset_file_is_saved_through_the_link() {
    let dir = TestDir::new("symlink");
    let target = dir.0.join("target.json");
    let link = dir.0.join("reset.json");
    let socket = dir.0.join("admin.sock");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&target)
        .unwrap();
    let uid = file.metadata().unwrap().uid();
    let reset = GATED_RESET.replacen(
        "\"version\": 1,",
        &format!("\"version\": 1, \"admission\": {{\"admin_uid\": {uid}}},"),
        1,
    );
    file.write_all(reset.as_bytes()).unwrap();
    drop(file);
    symlink("target.json", &link).unwrap();

    with_admin_controller(&link, &socket, || {
        let mut client = UnixStream::connect(&socket).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        client
            .write_all(b"em-admin/1 approve 02:00:00:00:00:01 home\n")
            .unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut reply = String::new();
        client.read_to_string(&mut reply).unwrap();
        assert!(reply.starts_with("em-admin/1 ok changed"), "{reply}");
        assert!(
            fs::symlink_metadata(&link).unwrap().is_symlink(),
            "the reset file symlink was replaced"
        );
        assert!(
            fs::read_to_string(&target)
                .unwrap()
                .contains("02:00:00:00:00:01"),
            "the reset file target was not updated"
        );
    });
}

#[test]
#[allow(
    clippy::disallowed_methods,
    reason = "a test deadline for a child process"
)]
fn an_admin_socket_bind_failure_is_fatal() {
    let path = temp_path("gated-bad-admin-socket.json");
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
        .arg("--admin-socket")
        .arg(temp_path("missing-admin-dir").join("admin.sock"))
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            let mut stdout = String::new();
            BufReader::new(child.stdout.take().unwrap())
                .read_to_string(&mut stdout)
                .unwrap();
            std::fs::remove_file(&path).unwrap();
            panic!(
                "em-ctrl did not exit within 10 s after an admin socket bind failure; stdout: {stdout}"
            );
        }
        thread::sleep(Duration::from_millis(50));
    };
    let mut stdout = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_to_string(&mut stdout)
        .unwrap();
    std::fs::remove_file(&path).unwrap();
    assert_eq!(status.code(), Some(1), "{stdout}");
    assert!(stdout.contains("admin socket"), "{stdout}");
}
