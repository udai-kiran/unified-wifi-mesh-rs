// SPDX-License-Identifier: Apache-2.0

//! Local admin socket tests (0014 D16, erratum E7).

use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "em-cli-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("create temporary directory: {error}"),
            }
        }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn lists_devices_over_a_unix_socket() {
    let dir = TempDir::new();
    let socket = dir.0.join("admin.sock");
    let listener = UnixListener::bind(&socket).unwrap_or_else(|error| panic!("bind: {error}"));
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(&mut stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line, "em-admin/1 list\n");
        let mut byte = [0_u8; 1];
        let read = reader.read(&mut byte);
        assert!(matches!(read, Ok(0)), "expected EOF before reply: {read:?}");
        stream
            .write_all(
                b"em-admin/1 ok devices\ndevice 00:11:22:33:44:55 approved guest Hall%20AP\n",
            )
            .unwrap();
    });

    let mut out = Vec::new();
    let mut err = Vec::new();
    let args = ["--socket", socket.to_str().unwrap(), "devices", "list"];
    let code = em_cli::run(args.map(str::to_owned), &mut out, &mut err);
    assert_eq!(code, 0, "{}", String::from_utf8_lossy(&err));
    server.join().unwrap();
    assert_eq!(
        out,
        b"AL MAC             STATE          PROFILE   NAME\n00:11:22:33:44:55  approved       guest     Hall AP\n"
    );
    assert_eq!(err.as_slice(), b"");
}

#[test]
fn explains_when_the_controller_socket_is_missing() {
    let dir = TempDir::new();
    let socket = dir.0.join("absent.sock");
    let mut out = Vec::new();
    let mut err = Vec::new();
    let args = ["--socket", socket.to_str().unwrap(), "devices", "list"];
    assert_eq!(em_cli::run(args.map(str::to_owned), &mut out, &mut err), 3);
    assert_eq!(out.as_slice(), b"");
    assert_eq!(
        String::from_utf8(err).unwrap(),
        format!(
            "em-cli: cannot reach the controller at {}: em-ctrl is not running, or its Reset.json has no em-rs:Config section (the admin interface is off without it)\n",
            socket.display()
        )
    );
}
