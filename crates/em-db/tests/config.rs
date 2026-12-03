// SPDX-License-Identifier: Apache-2.0

//! Integration tests for reset-file framing (0014 D2 and D4).

use std::error::Error;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use em_db::{
    Band, DeviceState, FieldProblem, MAX_RESET_FILE_LEN, MAX_SHARED_RESET_FILE_LEN, ResetError,
    load_config_file, load_config_str, load_reset_file, load_reset_str,
};
use em_dm::MacAddr;

const RESET_MEMBER: &str = r#""wfa-dataelements:Reset":{"NetworkSSIDList":[{}]}"#;
const PSK_RESET_MEMBER: &str = r#""wfa-dataelements:Reset":{"NetworkSSIDList":[
    {"SSID":"Home","PassPhrase":"fixture-secret","Band":["5"],"Enable":true,
     "HaulType":["Fronthaul"],"AuthType":"WPA2 Personal"}]}"#;
const PROFILE_MEMBER: &str = r#""device_profiles":{"default":{"bands":{"5":["Home"]}}}"#;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::temp_dir();
        loop {
            let unique = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!("em-db-config-{}-{unique}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("cannot create {}: {error}", path.display()),
            }
        }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// intentional-difference:reset-file-size: upstream reads through EOF (em_cmd_exec.cpp:54-76).
#[test]
fn both_loader_modes_bound_the_whole_input_including_the_bom() {
    let dir = TempDir::new();
    let path = dir.0.join("Reset.json");
    assert_eq!(MAX_RESET_FILE_LEN, 65_536);

    for prefix in ["", "\u{feff}"] {
        let mut input = format!("{prefix}{{{RESET_MEMBER}}}");
        input.push_str(&" ".repeat(MAX_RESET_FILE_LEN - input.len()));
        fs::write(&path, &input).unwrap();
        assert_eq!(load_config_str(&input).unwrap().source(), input.as_bytes());
        assert_eq!(load_config_file(&path).unwrap().source(), input.as_bytes());
        assert_eq!(load_reset_str(&input).unwrap().len(), 1);
        assert_eq!(load_reset_file(&path).unwrap().len(), 1);

        input.push(' ');
        fs::write(&path, &input).unwrap();
        for error in [
            load_config_str(&input).unwrap_err(),
            load_config_file(&path).unwrap_err(),
            load_reset_str(&input).unwrap_err(),
            load_reset_file(&path).unwrap_err(),
        ] {
            assert!(matches!(error, ResetError::TooLarge { limit: 65_536 }));
        }
    }
}

#[test]
fn file_loaders_report_non_utf8_as_invalid_data() {
    let dir = TempDir::new();
    let path = dir.0.join("Reset.json");
    fs::write(&path, [0xff]).unwrap();
    for error in [
        load_config_file(&path).unwrap_err(),
        load_reset_file(&path).unwrap_err(),
    ] {
        assert!(matches!(
            error,
            ResetError::ReadFile { path: failed_path, source }
                if failed_path == path && source.kind() == io::ErrorKind::InvalidData
        ));
    }
}

#[test]
fn section_span_preserves_only_the_value_bytes_with_or_without_bom() {
    let value = format!("{{\n  \"version\":1, {PROFILE_MEMBER}, \"base_mac\" : [\"β\", false]\n}}");
    let input = format!(
        " \n{{\"before\":\"é\", \"em-rs:Config\" :\t {value} \n, {PSK_RESET_MEMBER}, \"after\":true}}"
    );
    let expected_start = input.find(&value).unwrap();
    for prefix in ["", "\u{feff}"] {
        let with_prefix = format!("{prefix}{input}");
        let loaded = load_config_str(&with_prefix).unwrap();
        let span = loaded.section_span().unwrap();
        assert_eq!(span.start, expected_start + prefix.len());
        assert_eq!(loaded.source(), with_prefix.as_bytes());
        assert_eq!(&loaded.source()[span], value.as_bytes());
    }
}

#[test]
fn escaped_key_matches_and_the_complete_key_is_required() {
    let value = format!(r#"{{"version":1,{PROFILE_MEMBER}}}"#);
    let input = format!(r#"{{"em-rs:\u0043onfig": {value}, {PSK_RESET_MEMBER}}}"#);
    let loaded = load_config_str(&input).unwrap();
    assert_eq!(
        &loaded.source()[loaded.section_span().unwrap()],
        value.as_bytes()
    );

    let input =
        format!(r#"{{{RESET_MEMBER}, "em-rs:Config\u0000": 1, "nested": {{"em-rs:Config": 2}}}}"#);
    assert_eq!(load_config_str(&input).unwrap().section_span(), None);
    assert_eq!(
        load_config_str(&format!("{{{RESET_MEMBER}}}"))
            .unwrap()
            .section_span(),
        None
    );
}

// intentional-difference:reset-config-key: upstream ignores em-rs:Config entirely, but looks
// up its own members with cJSON's case-insensitive first match (dm_easy_mesh.cpp:862-864,894-958),
// so 0014 D2 rejects a duplicate or case-variant section key rather than picking one.
#[test]
fn duplicate_and_case_variant_config_keys_are_rejected_in_both_modes() {
    for ambiguous in [
        r#""em-rs:Config": {}, "em-rs:Config": {}"#,
        r#""EM-RS:config": {}"#,
        r#""em-rs:Config": {}, "EM-RS:config": {}"#,
    ] {
        let input = format!("{{{RESET_MEMBER}, {ambiguous}}}");
        for error in [
            load_config_str(&input).unwrap_err(),
            load_reset_str(&input).unwrap_err(),
        ] {
            assert!(matches!(
                error,
                ResetError::Field {
                    row: None,
                    field: "em-rs:Config",
                    problem: FieldProblem::Ambiguous,
                }
            ));
            assert_eq!(
                error.to_string(),
                "em-rs:Config: duplicate or case-variant member"
            );
        }
    }
}

#[test]
fn debug_redacts_every_fixture_passphrase() {
    let input = include_str!("data/Reset.json");
    let loaded = load_config_str(input).unwrap();
    let debug = format!("{loaded:?}");
    assert!(debug.contains("networks:"));
    assert!(debug.contains("section_span: None"));
    assert!(debug.contains(&format!("source_len: {}", input.len())));

    let fixture: serde_json::Value = serde_json::from_str(input).unwrap();
    for row in fixture["wfa-dataelements:Reset"]["NetworkSSIDList"]
        .as_array()
        .unwrap()
    {
        let passphrase = row["PassPhrase"]
            .as_str()
            .or_else(|| row["Passphrase"].as_str())
            .unwrap();
        assert!(!debug.contains(passphrase));
    }
}

// intentional-difference:reset-file-port-section: Upstream reads only wfa-dataelements:Reset
// and ignores other top-level members (dm_easy_mesh.cpp:862-864,894-958).
// A file without em-rs:Config behaves as before.
#[test]
fn d3_fixture_loads_policy_and_networks() {
    let loaded = load_config_str(include_str!("data/Reset-em-rs.json")).unwrap();
    let policy = loaded.policy.unwrap();
    assert_eq!(policy.profiles.len(), 2);
    let (default_name, default) = &policy.profiles[0];
    let (garage_name, garage) = &policy.profiles[1];
    assert_eq!(default_name, "default");
    assert_eq!(garage_name, "garage");
    assert_eq!(default.rows(Band::Ghz2_4), [0, 2]);
    assert_eq!(default.rows(Band::Ghz5), [0, 1, 2]);
    assert_eq!(default.rows(Band::Ghz6), [0_usize; 0]);
    assert_eq!(garage.rows(Band::Ghz2_4), [1]);

    let devices: Vec<_> = policy
        .devices
        .iter()
        .map(|device| (device.al_mac, device.state))
        .collect();
    assert_eq!(
        devices,
        [
            (
                MacAddr::new([0x02, 0x42, 0xc0, 0xa8, 0x65, 0x02]),
                DeviceState::Approved
            ),
            (
                MacAddr::new([0x02, 0x42, 0xc0, 0xa8, 0x65, 0x09]),
                DeviceState::Rejected
            ),
            (
                MacAddr::new([0x02, 0x42, 0xc0, 0xa8, 0x65, 0x0a]),
                DeviceState::AutoRejected
            ),
        ],
    );
    assert_eq!(policy.devices[0].profile, Some(1));
    let ssids: Vec<_> = loaded
        .networks
        .iter()
        .map(|row| row.ssid.as_bytes())
        .collect();
    assert_eq!(ssids, [b"Home".as_slice(), b"Guest", b"Backhaul"]);
}

#[test]
fn debug_redacts_d3_fixture_passphrases() {
    let loaded = load_config_str(include_str!("data/Reset-em-rs.json")).unwrap();
    let debug = format!("{loaded:?}");
    assert!(debug.contains("policy: Some"));
    for passphrase in ["change-me-home", "change-me-guest", "change-me-backhaul"] {
        assert!(!debug.contains(passphrase));
    }
}

#[test]
fn invalid_section_is_fatal_in_both_string_loaders() {
    let input =
        format!(r#"{{{PSK_RESET_MEMBER},"em-rs:Config":{{"version":2,{PROFILE_MEMBER}}}}}"#);
    for error in [
        load_config_str(&input).unwrap_err(),
        load_reset_str(&input).unwrap_err(),
    ] {
        let ResetError::Policy(policy_error) = &error else {
            panic!("expected a policy error, got {error}");
        };
        assert_eq!(policy_error.path, "em-rs:Config.version");
        let message = error.to_string();
        assert_eq!(message, "em-rs:Config.version: unsupported version");
        assert_eq!(error.source().unwrap().to_string(), message);
        assert!(!message.contains("fixture-secret"));
    }
}

fn sectioned_input(extra_fields: &str) -> String {
    format!(
        r#"{{{PSK_RESET_MEMBER},"em-rs:Config":{{"version":1,{PROFILE_MEMBER}{extra_fields}}}}}"#
    )
}

fn pad_root(input: &mut String, len: usize) {
    assert_eq!(input.pop(), Some('}'));
    input.push_str(&" ".repeat(len - input.len() - 1));
    input.push('}');
    assert_eq!(input.len(), len);
}

// intentional-difference:reset-file-size: upstream reads through EOF (em_cmd_exec.cpp:54-76).
#[test]
fn shared_section_bounds_the_whole_input_including_the_bom() {
    assert_eq!(MAX_SHARED_RESET_FILE_LEN, 4031);
    for prefix in ["", "\u{feff}"] {
        let mut input = format!("{prefix}{}", sectioned_input(""));
        pad_root(&mut input, 4031);
        assert!(load_config_str(&input).is_ok());

        pad_root(&mut input, 4032);
        assert!(matches!(
            load_config_str(&input),
            Err(ResetError::TooLarge { limit: 4031 })
        ));
    }

    let mut input = sectioned_input(r#","admission":{"shared_with_upstream":false}"#);
    pad_root(&mut input, 4032);
    assert!(
        !load_config_str(&input)
            .unwrap()
            .policy
            .unwrap()
            .admission
            .shared_with_upstream
    );

    let mut input = format!("{{{PSK_RESET_MEMBER}}}");
    pad_root(&mut input, 5000);
    assert!(load_config_str(&input).unwrap().policy.is_none());
}

// intentional-difference:reset-file-mode: upstream opens the file with fopen and never checks
// its mode (em_cmd_exec.cpp:54-76); 0014 D4 requires mode & 0o077 == 0 when the section is present.
#[test]
fn only_sectioned_files_require_owner_only_permissions() {
    let dir = TempDir::new();
    let path = dir.0.join("Reset.json");
    fs::write(&path, sectioned_input("")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(load_config_file(&path).unwrap().policy.is_some());

    for mode in [0o640, 0o604] {
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        let actual_mode = fs::metadata(&path).unwrap().permissions().mode();
        let error = load_config_file(&path).unwrap_err();
        assert!(matches!(
            &error,
            ResetError::InsecureMode { path: failed_path, mode: failed_mode }
                if *failed_path == path && *failed_mode == actual_mode
        ));
        let message = error.to_string();
        assert!(message.contains(&format!("{mode:04o}")));
        assert!(message.contains("chmod 600"));
    }

    fs::write(&path, format!("{{{PSK_RESET_MEMBER}}}")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(load_config_file(&path).unwrap().policy.is_none());
}

#[test]
fn sectioned_fifo_is_rejected_as_nonregular() {
    let dir = TempDir::new();
    let path = dir.0.join("Reset.fifo");
    let status = Command::new("mkfifo")
        .arg(&path)
        .status()
        .expect("run mkfifo");
    assert!(status.success(), "mkfifo exited with {status}");

    let result = thread::scope(|scope| {
        scope.spawn(|| fs::write(&path, sectioned_input("")).unwrap());
        load_config_file(&path)
    });
    assert!(matches!(
        result,
        Err(ResetError::NotRegularFile { path: failed_path }) if failed_path == path
    ));
}
