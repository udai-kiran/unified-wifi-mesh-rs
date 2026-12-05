// SPDX-License-Identifier: Apache-2.0

//! Integration tests for the reset-file save path (0014 D16, erratum E7).

use std::error::Error;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use em_db::{
    DeviceRecord, DeviceState, LARGE_RESET_FILE_LEN, MAX_RESET_FILE_LEN, MAX_SHARED_RESET_FILE_LEN,
    PolicyProblem, ResetError, SpliceError, WriteError, WriteOutcome, load_config_str,
    splice_devices, write_reset_file,
};
use em_dm::MacAddr;

const PASSPHRASE: &str = "distinctive-save-passphrase";
const RESET: &str = r#""wfa-dataelements:Reset":{"NetworkSSIDList":[
    {"SSID":"Home","PassPhrase":"distinctive-save-passphrase","Band":["5"],"Enable":true,
     "HaulType":["Fronthaul"],"AuthType":"WPA2 Personal"}]}"#;
const PROFILES: &str =
    r#""device_profiles":{"default":{"bands":{"5":["Home"]}},"garage":{"bands":{"5":["Home"]}}}"#;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::temp_dir();
        loop {
            let unique = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!("em-db-save-{}-{unique}", std::process::id()));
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

fn sectioned(shared: bool) -> String {
    format!(
        "{{{RESET},\"em-rs:Config\":{{\"version\":1,{PROFILES},\
         \"admission\":{{\"shared_with_upstream\":{shared}}}\t\n}}}}\n"
    )
}

fn record(id: u8, state: DeviceState) -> DeviceRecord<'static> {
    DeviceRecord {
        al_mac: MacAddr::new([2, 0, 0, 0, 0, id]),
        name: None,
        state,
        profile: (state == DeviceState::Approved).then_some("garage"),
    }
}

#[test]
fn replace_only_devices_and_round_trip_all_states() {
    let prefix = format!(
        "\u{feff}{{\"odd\" \t : [\"é\", \"\\u0061\"], {RESET},\
         \"em-rs:\\u0043onfig\" : {{\"version\":1,{PROFILES}, \"devi\\u0063es\" :\t"
    );
    let suffix = " \n , \"base_mac\" : [ \"\\u00df\",  false ]\t} , \"tail\":null}\n";
    let old = r#"{"02:00:00:00:00:ff":{"state":"rejected"}}"#;
    let source = format!("{prefix}{old}{suffix}");
    let records = [
        DeviceRecord {
            name: Some("quote\"slash\\é"),
            ..record(0xab, DeviceState::Approved)
        },
        DeviceRecord {
            name: Some("old AP"),
            ..record(1, DeviceState::Rejected)
        },
        record(2, DeviceState::AutoRejected),
    ];

    let saved = splice_devices(source.as_bytes(), &records).unwrap();
    let expected_value = concat!(
        "{\n",
        r#"      "02:00:00:00:00:ab": {"name": "quote\"slash\\é", "state": "approved", "device_profile": "garage"}"#,
        ",\n",
        r#"      "02:00:00:00:00:01": {"name": "old AP", "state": "rejected"}"#,
        ",\n",
        r#"      "02:00:00:00:00:02": {"state": "auto_rejected"}"#,
        "\n    }",
    );
    assert_eq!(&saved.bytes[..prefix.len()], prefix.as_bytes());
    assert_eq!(
        &saved.bytes[prefix.len()..prefix.len() + expected_value.len()],
        expected_value.as_bytes()
    );
    assert_eq!(
        &saved.bytes[prefix.len() + expected_value.len()..],
        suffix.as_bytes()
    );
    assert_eq!(saved.config.source(), saved.bytes);
    assert_eq!(saved.dropped, []);

    let policy = saved.config.policy.unwrap();
    assert_eq!(policy.devices.len(), records.len());
    for (decoded, record) in policy.devices.iter().zip(records) {
        assert_eq!(decoded.al_mac, record.al_mac);
        assert_eq!(decoded.name.as_deref(), record.name);
        assert_eq!(decoded.state, record.state);
        assert_eq!(
            decoded
                .profile
                .map(|index| policy.profiles[index].0.as_str()),
            record.profile
        );
    }
    let cleared = splice_devices(&saved.bytes, &[]).unwrap();
    assert_eq!(cleared.bytes, format!("{prefix}{{}}{suffix}").as_bytes());
}

#[test]
fn insert_after_last_raw_value_or_preserve_absence() {
    let input = sectioned(true);
    let unchanged = splice_devices(input.as_bytes(), &[]).unwrap();
    assert_eq!(unchanged.bytes, input.as_bytes());
    assert!(unchanged.config.policy.unwrap().devices.is_empty());

    let reject = DeviceRecord {
        profile: Some("ignored"),
        ..record(1, DeviceState::Rejected)
    };
    let saved = splice_devices(input.as_bytes(), &[reject]).unwrap();
    let (prefix, suffix) = input.split_once("\t\n").unwrap();
    let expected = format!(
        "{prefix},\n    \"devices\": {{\n      \"02:00:00:00:00:01\": {{\"state\": \"rejected\"}}\n    }}\t\n{suffix}"
    );
    assert_eq!(saved.bytes, expected.as_bytes());
    assert_eq!(saved.config.policy.unwrap().devices[0].profile, None);
}

#[test]
fn compact_revoke_fits_shared_budget_without_dropping_records() {
    let reset: String = RESET.lines().map(str::trim).collect();
    let devices = concat!(
        r#"{"02:00:00:00:00:01":{"state":"approved","device_profile":"garage"},"#,
        r#""02:00:00:00:00:02":{"name":"Patio","state":"approved","device_profile":"garage"},"#,
        r#""02:00:00:00:00:03":{"state":"rejected"},"#,
        r#""02:00:00:00:00:04":{"state":"rejected"}}"#,
    );
    let padding_prefix = r#"},"padding":""#;
    let mut input = format!(
        r#"{{{reset},"em-rs:Config":{{"version":1,{PROFILES},"admission":{{"shared_with_upstream":true}},"devices":{devices}{padding_prefix}"#
    );
    input.push_str(&"x".repeat(MAX_SHARED_RESET_FILE_LEN - input.len() - 2));
    input.push_str("\"}");
    assert_eq!(input.len(), 4031);

    let records = [
        record(1, DeviceState::Rejected),
        DeviceRecord {
            name: Some("Patio"),
            ..record(2, DeviceState::Approved)
        },
        record(3, DeviceState::Rejected),
        record(4, DeviceState::Rejected),
    ];
    let saved = splice_devices(input.as_bytes(), &records).unwrap();
    let expected = input.replacen(
        r#""state":"approved","device_profile":"garage""#,
        r#""state":"rejected""#,
        1,
    );
    assert_eq!(saved.bytes, expected.as_bytes());
    assert!(saved.bytes.len() <= 4031);
    assert_eq!(saved.dropped, []);
    let policy = load_config_str(std::str::from_utf8(&saved.bytes).unwrap())
        .unwrap()
        .policy
        .unwrap();
    assert!(policy.admission.shared_with_upstream);
    assert_eq!(policy.devices.len(), records.len());
    assert_eq!(policy.devices[0].state, DeviceState::Rejected);
}

#[test]
fn shared_budget_drops_oldest_auto_rejections_and_keeps_durable_records() {
    let records = [
        record(0xaa, DeviceState::AutoRejected),
        record(2, DeviceState::Approved),
        record(0xbb, DeviceState::AutoRejected),
        record(1, DeviceState::Rejected),
        record(0xcc, DeviceState::AutoRejected),
    ];
    let retained = [records[1], records[3], records[4]];
    let mut input = sectioned(true);
    let target = splice_devices(input.as_bytes(), &retained).unwrap();
    input.push_str(&" ".repeat(MAX_SHARED_RESET_FILE_LEN - target.bytes.len()));

    let saved = splice_devices(input.as_bytes(), &records).unwrap();
    assert_eq!(saved.bytes.len(), 4031);
    assert_eq!(saved.dropped, [records[0].al_mac, records[2].al_mac]);
    let policy = saved.config.policy.unwrap();
    assert_eq!(
        policy
            .devices
            .iter()
            .map(|entry| entry.al_mac)
            .collect::<Vec<_>>(),
        retained.map(|entry| entry.al_mac)
    );
}

#[test]
fn hard_limits_reject_durable_overflow() {
    for (shared, limit) in [(true, 4031), (false, 65_536)] {
        let mut input = sectioned(shared);
        let approved = record(1, DeviceState::Approved);
        let compact_member =
            r#","devices":{"02:00:00:00:00:01":{"state":"approved","device_profile":"garage"}}"#;
        input.push_str(&" ".repeat(limit - input.len() - compact_member.len()));
        let (prefix, suffix) = input.split_once("\t\n").unwrap();
        let expected = format!("{prefix}{compact_member}\t\n{suffix}");
        let saved = splice_devices(input.as_bytes(), &[approved]).unwrap();
        assert_eq!(saved.bytes.len(), limit);
        assert_eq!(saved.bytes, expected.as_bytes());
        input.push(' ');
        let error = splice_devices(
            input.as_bytes(),
            &[approved, record(2, DeviceState::AutoRejected)],
        )
        .unwrap_err();
        assert!(matches!(error, SpliceError::TooLarge { limit: actual } if actual == limit));
        assert_redacted(&error);
    }
}

#[test]
fn spliced_debug_redacts_source_bytes_and_passphrase() {
    let source = sectioned(true).replace(PASSPHRASE, "front-pass");
    let spliced = splice_devices(source.as_bytes(), &[record(1, DeviceState::Approved)]).unwrap();
    let debug = format!("{spliced:?}");
    assert!(!debug.contains("front-pass"));
    assert!(
        !debug.contains("bytes: ["),
        "Debug included the raw file bytes"
    );
    assert!(debug.contains(&format!("bytes_len: {}", spliced.bytes.len())));
}

#[test]
fn large_flag_is_strictly_above_3072() {
    assert_eq!(LARGE_RESET_FILE_LEN, 3072);
    for len in [3071, 3072, 3073] {
        let mut input = sectioned(true);
        input.push_str(&" ".repeat(len - input.len()));
        let saved = splice_devices(input.as_bytes(), &[]).unwrap();
        assert_eq!(saved.bytes.len(), len);
        assert_eq!(saved.large, len > 3072);
    }
}

fn assert_redacted(error: &impl Error) {
    assert!(!error.to_string().contains(PASSPHRASE));
    assert!(!format!("{error:?}").contains(PASSPHRASE));
}

#[test]
fn splice_errors_report_validation_without_file_contents() {
    let mut input = sectioned(true);
    let unknown_profile = DeviceRecord {
        profile: Some(PASSPHRASE),
        ..record(1, DeviceState::Approved)
    };
    let error = splice_devices(input.as_bytes(), &[unknown_profile]).unwrap_err();
    assert!(
        matches!(&error, SpliceError::Load(ResetError::Policy(error))
        if error.problem == PolicyProblem::UnknownProfile)
    );
    assert!(error.source().unwrap().is::<ResetError>());
    assert_redacted(&error);

    input.push('"');
    let error = splice_devices(input.as_bytes(), &[]).unwrap_err();
    assert!(matches!(error, SpliceError::Load(ResetError::Json(_))));
    assert_redacted(&error);

    let mut without_section = format!("{{{RESET}}}").into_bytes();
    let error = splice_devices(&without_section, &[]).unwrap_err();
    assert!(matches!(error, SpliceError::NoSection));
    assert_redacted(&error);

    without_section.push(0xff);
    let error = splice_devices(&without_section, &[]).unwrap_err();
    assert!(matches!(error, SpliceError::NotUtf8));
    assert_redacted(&error);
}

#[test]
fn real_save_replaces_file_with_owner_only_mode_and_cleans_temp() {
    for stale in [false, true] {
        let dir = TempDir::new();
        let path = dir.0.join("Reset.json");
        let temp = dir.0.join(".Reset.json.em-rs-save");
        let input = sectioned(true);
        fs::write(&path, &input).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        if stale {
            fs::write(&temp, b"stale").unwrap();
            fs::set_permissions(&temp, fs::Permissions::from_mode(0o644)).unwrap();
        }
        let saved = splice_devices(input.as_bytes(), &[record(1, DeviceState::Approved)]).unwrap();
        assert!(matches!(
            write_reset_file(&path, &saved.bytes, input.as_bytes()).unwrap(),
            WriteOutcome::Durable
        ));
        assert_eq!(fs::read(&path).unwrap(), saved.bytes);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
            0o600
        );
        assert!(!temp.exists());
    }
}

#[test]
fn changed_on_disk_preserves_file_and_leaves_stale_temp_alone() {
    let dir = TempDir::new();
    let path = dir.0.join("Reset.json");
    let temp = dir.0.join(".Reset.json.em-rs-save");
    fs::write(&temp, b"stale").unwrap();
    let edited = sectioned(false);
    fs::write(&path, &edited).unwrap();

    let error = write_reset_file(&path, b"replacement", sectioned(true).as_bytes()).unwrap_err();
    assert!(matches!(error, WriteError::ChangedOnDisk));
    assert_redacted(&error);
    assert_eq!(fs::read(&path).unwrap(), edited.as_bytes());
    assert_eq!(fs::read(&temp).unwrap(), b"stale");
}

#[test]
fn directory_at_reset_path_returns_read_error_without_creating_temp() {
    let dir = TempDir::new();
    let path = dir.0.join("Reset.json");
    let temp = dir.0.join(".Reset.json.em-rs-save");
    fs::create_dir(&path).unwrap();

    let error = write_reset_file(&path, b"replacement", b"expected").unwrap_err();
    let WriteError::Read(error) = error else {
        panic!("expected a read error, got {error:?}");
    };
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(error.to_string(), "reset file is not a regular file");
    assert!(path.is_dir());
    assert!(!temp.exists());
}

#[test]
fn bounded_comparison_rejects_a_matching_prefix_of_an_oversized_file() {
    let dir = TempDir::new();
    let path = dir.0.join("Reset.json");
    let bytes = vec![b' '; MAX_RESET_FILE_LEN + 2];
    fs::write(&path, &bytes).unwrap();
    let error = write_reset_file(&path, b"replacement", &bytes[..bytes.len() - 1]).unwrap_err();
    assert!(matches!(error, WriteError::ChangedOnDisk));
    assert_eq!(fs::read(&path).unwrap(), bytes);
}
