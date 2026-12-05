// SPDX-License-Identifier: Apache-2.0

//! The controller's local admin interface and reset-file saves (0014 D16, erratum E7).

#![allow(
    clippy::disallowed_methods,
    reason = "0016 U27: integration tests bound waits in real time"
)]

#[allow(
    dead_code,
    reason = "this test target only needs registration from the shared fake"
)]
mod support;

use std::fs::{self, OpenOptions};
use std::future::pending;
use std::io::{ErrorKind, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;
use std::time::Duration;

use em_ctrl::{ActorError, AdminConfig, CtrlConfig, run};
use em_db::{DeviceState, ResetConfig, load_config_file};
use em_types::MacAddr;
use support::{FakeService, SUCCESS, TempDir, bounded};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;
use tokio::sync::oneshot;

const CONTROLLER: MacAddr = MacAddr::new([2, 0, 0, 0, 0, 2]);
const DEVICE: MacAddr = MacAddr::new([2, 0, 0, 0, 0, 5]);
const NETWORKS: &str = r#""wfa-dataelements:Reset": {"NetworkSSIDList": [
    {"SSID": "front", "PassPhrase": "front-pass", "Band": ["5"], "Enable": true,
     "HaulType": ["Fronthaul"], "AuthType": "WPA2 Personal"}]}"#;

fn config(dir: &TempDir, sectioned: bool) -> CtrlConfig {
    let reset_file = dir.join("Reset.json");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&reset_file)
        .unwrap();
    let section = if sectioned {
        let uid = file.metadata().unwrap().uid();
        format!(
            r#""em-rs:Config": {{
                "version": 1,
                "device_profiles": {{"home": {{"bands": {{"5": ["front"]}}}}}},
                "admission": {{"shared_with_upstream": false, "admin_uid": {uid}}}
            }},"#
        )
    } else {
        String::new()
    };
    let source = format!("{{{section}{NETWORKS}}}").into_bytes();
    file.write_all(&source).unwrap();
    let ResetConfig {
        networks, policy, ..
    } = load_config_file(&reset_file).unwrap();
    CtrlConfig {
        control_path: dir.join("control"),
        data_path: dir.join("data"),
        networks,
        policy,
        admin: Some(AdminConfig {
            socket: dir.join("admin.sock"),
            reset_file,
            source,
        }),
        drop_first_m2: false,
    }
}

async fn request(socket: &Path, request: &[u8]) -> Vec<u8> {
    bounded("admin reply", async {
        let mut client = UnixStream::connect(socket).await.unwrap();
        client.write_all(request).await.unwrap();
        client.shutdown().await.unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        reply
    })
    .await
}

#[tokio::test]
async fn approve_saves_the_device_before_replying() {
    let dir = TempDir::new();
    let service = FakeService::new();
    let config = CtrlConfig {
        control_path: service.control_path(),
        data_path: service.data_path(),
        ..config(&dir, true)
    };
    let (stop, stopped) = oneshot::channel();
    let actor = tokio::spawn(run(config, async {
        let _ = stopped.await;
    }));
    let socket = dir.join("admin.sock");
    bounded("admin socket to appear", async {
        while !socket.exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    let _session = service.accept_and_respond(CONTROLLER, SUCCESS).await;
    assert_eq!(
        request(&socket, b"em-admin/1 approve 02:00:00:00:00:05 home lab\n").await,
        b"em-admin/1 ok changed\n"
    );

    let reset_file = dir.join("Reset.json");
    let policy = load_config_file(&reset_file).unwrap().policy.unwrap();
    let device = policy
        .devices
        .iter()
        .find(|row| row.al_mac == DEVICE)
        .unwrap();
    assert_eq!(device.state, DeviceState::Approved);
    assert_eq!(policy.profiles[device.profile.unwrap()].0, "home");
    assert_eq!(device.name.as_deref(), Some("lab"));
    assert_eq!(
        fs::metadata(reset_file).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let list = String::from_utf8(request(&socket, b"em-admin/1 list\n").await).unwrap();
    assert!(
        list.contains("device 02:00:00:00:00:05 approved home lab"),
        "{list}"
    );
    stop.send(()).unwrap();
    bounded("controller to stop", actor).await.unwrap().unwrap();
    assert!(socket.exists());
}

#[tokio::test]
async fn missing_admin_socket_directory_is_fatal() {
    let dir = TempDir::new();
    let mut config = config(&dir, true);
    config.admin.as_mut().unwrap().socket = dir.join("missing").join("admin.sock");
    let error = bounded("admin socket bind failure", run(config, pending()))
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        ActorError::AdminSocket { path, .. } if path == dir.join("missing").join("admin.sock")
    ));
}

#[tokio::test]
async fn without_the_section_no_admin_socket_is_created() {
    let dir = TempDir::new();
    let service = FakeService::new();
    let config = CtrlConfig {
        control_path: service.control_path(),
        data_path: service.data_path(),
        ..config(&dir, false)
    };
    assert!(config.policy.is_none());
    let (stop, stopped) = oneshot::channel();
    let actor = tokio::spawn(run(config, async {
        let _ = stopped.await;
    }));
    let _session = service.accept_and_respond(CONTROLLER, SUCCESS).await;
    assert!(!dir.join("admin.sock").exists());
    stop.send(()).unwrap();
    bounded("controller to stop", actor).await.unwrap().unwrap();
}

#[tokio::test]
async fn a_regular_file_at_the_admin_path_is_preserved() {
    let dir = TempDir::new();
    let socket = dir.join("admin.sock");
    fs::write(&socket, b"keep me").unwrap();
    let error = bounded(
        "admin socket bind failure",
        run(config(&dir, true), pending()),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        error,
        ActorError::AdminSocket { path, source }
            if path == socket && source.kind() == ErrorKind::AlreadyExists
    ));
    assert_eq!(fs::read(socket).unwrap(), b"keep me");
}
