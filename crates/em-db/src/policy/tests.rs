// SPDX-License-Identifier: Apache-2.0

use std::fmt::Write as _;

use super::*;
use crate::{ResetConfig, frame_config_str, load_config_str};

const PROFILES: &str = r#""device_profiles":{"home":{"bands":{"2.4":["Home"]}}}"#;

fn reset(section: &str, rows: &[String]) -> ResetConfig {
    frame_config_str(&format!(
        r#"{{"em-rs:Config":{section},"wfa-dataelements:Reset":{{"NetworkSSIDList":[{}]}}}}"#,
        rows.join(",")
    ))
    .unwrap()
}

fn row(ssid: &str, band: &str, haul: &str, auth: &str, passphrase: &str, enabled: bool) -> String {
    let passphrase = serde_json::to_string(passphrase).unwrap();
    format!(
        r#"{{"SSID":"{ssid}","Band":{band},"HaulType":{haul},"AuthType":"{auth}","PassPhrase":{passphrase},"Enable":{enabled}}}"#
    )
}

fn home() -> String {
    row(
        "Home",
        r#"["2.4","5"]"#,
        r#"["Fronthaul"]"#,
        "WPA2 Personal",
        "pp-secret-home",
        true,
    )
}

fn policy(config: &ResetConfig) -> Result<Policy, PolicyError> {
    let section = std::str::from_utf8(&config.source()[config.section_span().unwrap()]).unwrap();
    decode_policy(section, &config.networks, config.exact_hauls())
}

fn failure(section: &str, rows: &[String], suffix: &str, problem: PolicyProblem) {
    let config = reset(section, rows);
    let err = policy(&config).unwrap_err();
    let display = format!("{err}");
    let debug = format!("{err:?}");
    for row in &config.networks {
        let phrase = std::str::from_utf8(row.pass_phrase.expose().as_bytes()).unwrap();
        if !phrase.is_empty() {
            assert!(!display.contains(phrase));
            assert!(!debug.contains(phrase));
        }
    }
    assert_eq!(err.path, format!("em-rs:Config{suffix}"));
    assert_eq!(err.problem, problem);
    assert_eq!(display, format!("{}: {problem}", err.path));
}

fn section_with(field: &str, value: &str) -> String {
    format!(r#"{{"version":1,{PROFILES},"{field}":{value}}}"#)
}

fn with_bands(bands: &str) -> String {
    format!(r#"{{"version":1,"device_profiles":{{"home":{{"bands":{bands}}}}}}}"#)
}

fn profile_failure(bands: &str, rows: &[String], suffix: &str, problem: PolicyProblem) {
    failure(
        &with_bands(bands),
        rows,
        &format!(r#".device_profiles["home"].bands{suffix}"#),
        problem,
    );
}

#[test]
fn d3_example() {
    // 0014 D3 example.
    let config = load_config_str(include_str!("../../tests/data/Reset-em-rs.json")).unwrap();
    let policy = policy(&config).unwrap();

    let names: Vec<_> = policy
        .profiles
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(names, ["default", "garage"]);
    let rows = policy.profiles[0].1.rows(Band::Ghz5);
    assert_eq!(rows, [0, 1, 2]);
    let ssids: Vec<_> = rows
        .iter()
        .map(|&index| config.networks[index].ssid.as_bytes())
        .collect();
    assert_eq!(ssids, [b"Home".as_slice(), b"Guest", b"Backhaul"]);
    let (garage, profile) = policy.profile("garage").unwrap();
    assert_eq!(garage, 1);
    assert_eq!(profile.rows(Band::Ghz2_4), [1]);
    assert_eq!(profile.rows(Band::Ghz5), &[] as &[usize]);
    assert!(policy.profile("Garage").is_none());

    let devices: Vec<_> = policy
        .devices
        .iter()
        .map(|entry| {
            (
                entry.al_mac,
                entry.name.as_deref(),
                entry.state,
                entry.profile,
            )
        })
        .collect();
    assert_eq!(
        devices,
        [
            (
                "02:42:c0:a8:65:02".parse().unwrap(),
                Some("garage-ap"),
                DeviceState::Approved,
                Some(1)
            ),
            (
                "02:42:c0:a8:65:09".parse().unwrap(),
                Some("old-ap"),
                DeviceState::Rejected,
                None
            ),
            (
                "02:42:c0:a8:65:0a".parse().unwrap(),
                None,
                DeviceState::AutoRejected,
                None
            ),
        ]
    );
    assert_eq!(
        policy.admission,
        Admission {
            discovery_timeout_secs: 86_400,
            auto_rejected_capacity: 64,
            shared_with_upstream: true,
            admin_uid: Some(1000),
            admin_group: None,
        }
    );
    assert_eq!(
        policy.base_mac.unwrap().get(),
        r#"{ "strategy": "json_file", "mac": "d8:3a:dd:a2:05:5c" }"#
    );
}

#[test]
fn minimal_policy_and_admission_defaults() {
    let section = format!(r#"{{"version":1,{PROFILES}}}"#);
    let policy = policy(&reset(&section, &[home()])).unwrap();
    assert_eq!(
        policy.admission,
        Admission {
            discovery_timeout_secs: 86_400,
            auto_rejected_capacity: 64,
            shared_with_upstream: true,
            admin_uid: None,
            admin_group: None,
        }
    );
    assert!(policy.devices.is_empty());
    assert!(policy.base_mac.is_none());
    assert_eq!(policy.profiles[0].1.rows(Band::Ghz2_4), [0]);
    assert_eq!(policy.profiles[0].1.rows(Band::Ghz6), &[] as &[usize]);
}

#[test]
fn opaque_base_mac_preserves_all_json_shapes() {
    for raw in [
        "null",
        "false",
        "-42",
        r#""pp-secret-home""#,
        "[]",
        r#"{"key":1,"key":2}"#,
    ] {
        let config = reset(&section_with("base_mac", raw), &[home()]);
        let policy = policy(&config).unwrap();
        assert!(!format!("{policy:?}").contains("pp-secret-home"));
        assert_eq!(policy.base_mac.unwrap().get(), raw);
    }
}

#[test]
fn section_and_profile_errors() {
    let rows = [home()];
    for (section, suffix, problem) in [
        (
            r#"["pp-secret-home"]"#,
            "",
            WrongType {
                expected: "an object",
            },
        ),
        (r#"{"device_profiles":{}}"#, ".version", Missing),
        (r#"{"version":1}"#, ".device_profiles", Missing),
        (r#"{"Version":1}"#, "[#0]", UnknownField),
        (r#"{"version":1,"version":1}"#, ".version", DuplicateKey),
        (
            r#"{"pp-secret-home":0,"pp-secret-home":1}"#,
            "[#1]",
            DuplicateKey,
        ),
        (r#"{"version":0}"#, ".version", UnsupportedVersion),
        (r#"{"version":-1}"#, ".version", UnsupportedVersion),
        (
            r#"{"version":18446744073709551616}"#,
            ".version",
            UnsupportedVersion,
        ),
        (
            r#"{"version":1.0}"#,
            ".version",
            WrongType {
                expected: "an integer",
            },
        ),
        (
            r#"{"version":1,"device_profiles":[]}"#,
            ".device_profiles",
            WrongType {
                expected: "an object",
            },
        ),
        (
            r#"{"version":1,"device_profiles":{"home":{},"\u0068ome":{}}}"#,
            r#".device_profiles["home"]"#,
            DuplicateKey,
        ),
        (
            r#"{"version":1,"device_profiles":{"bad/key-pp-secret-home":{}}}"#,
            ".device_profiles[#0]",
            InvalidName,
        ),
        (
            r#"{"version":1,"device_profiles":{"home":{}}}"#,
            r#".device_profiles["home"].bands"#,
            Missing,
        ),
        (
            r#"{"version":1,"device_profiles":{"home":{"bands":{},"Bands":{}}}}"#,
            r#".device_profiles["home"][#1]"#,
            UnknownField,
        ),
        (
            r#"{"version":1,"device_profiles":{"home":{"bands":{},"bands":{}}}}"#,
            r#".device_profiles["home"].bands"#,
            DuplicateKey,
        ),
    ] {
        failure(section, &rows, suffix, problem);
    }
    for (bands, suffix, problem) in [
        (
            r#"{"5":"pp-secret-home"}"#,
            r#"["5"]"#,
            WrongType {
                expected: "an array",
            },
        ),
        (
            r#"{"5":[1]}"#,
            r#"["5"][0]"#,
            WrongType {
                expected: "a string",
            },
        ),
        (r#"{"2.4":[],"5GHz":["Home"]}"#, "[#1]", UnknownBand),
        (r#"{"5":[],"5":[]}"#, r#"["5"]"#, DuplicateKey),
        (r#"{"2.4":["home"]}"#, r#"["2.4"][0]"#, UnknownSsid),
        (
            r#"{"2.4":["pp-secret-home"]}"#,
            r#"["2.4"][0]"#,
            UnknownSsid,
        ),
        (r#"{"2.4":["Home","Home"]}"#, r#"["2.4"][1]"#, RepeatedRow),
        (r#"{"6":["Home"]}"#, r#"["6"][0]"#, BandNotListed),
    ] {
        profile_failure(bands, &rows, suffix, problem);
    }
}

#[test]
fn profile_name_length_boundary() {
    let rows = [home()];
    let section = |name: &str| {
        format!(r#"{{"version":1,"device_profiles":{{"{name}":{{"bands":{{"2.4":["Home"]}}}}}}}}"#)
    };
    let name = "a".repeat(32);
    let config = reset(&section(&name), &rows);
    assert!(policy(&config).unwrap().profile(&name).is_some());
    failure(
        &section(&format!("{name}a")),
        &rows,
        ".device_profiles[#0]",
        InvalidName,
    );
}

// intentional-difference:reset-section-strict-rows: upstream matches HaulType by prefix
// (dm_network_ssid.cpp:253-269) and defaults unknown AuthType to WPA3 Personal
// (em_configuration.cpp:6018-6025). Rows a profile references must use exact names (0014 D4).
#[test]
fn row_validation() {
    let bands = r#"{"2.4":["Home","Guest"]}"#;
    let two_rows =
        |ssid, band, haul, auth| [home(), row(ssid, band, haul, auth, "pp-secret-guest", true)];
    for (bands, suffix, rows, problem) in [
        (
            r#"{"2.4":["Home"]}"#,
            r#"["2.4"][0]"#,
            two_rows("Home", r#"["2.4"]"#, r#"["Hotspot"]"#, "Open"),
            AmbiguousSsid,
        ),
        (
            bands,
            r#"["2.4"][1]"#,
            two_rows("Guest", r#"["2.4"]"#, r#"["Hot"]"#, "Open"),
            NotSingleHaul,
        ),
        (
            bands,
            r#"["2.4"][1]"#,
            two_rows("Guest", r#"["2.4GHz"]"#, r#"["Hotspot"]"#, "Open"),
            BandNotListed,
        ),
        (
            bands,
            r#"["2.4"][1]"#,
            two_rows("Guest", r#"["2.4"]"#, r#"["Hotspot"]"#, "open"),
            InvalidAuthType,
        ),
        (
            bands,
            r#"["2.4"][1]"#,
            two_rows("Guest", r#"["2.4"]"#, r#"["Fronthaul"]"#, "Open"),
            RepeatedHaul,
        ),
    ] {
        profile_failure(bands, &rows, suffix, problem);
    }
}

#[test]
fn authentication_and_passphrase_validation() {
    // Same effective authentication as the M2 builder (em-core wsc.rs:719-735).
    let rows = [
        home(),
        row(
            "Guest",
            r#"["2.4","6"]"#,
            r#"["Hotspot"]"#,
            "Open",
            "",
            true,
        ),
    ];
    profile_failure(
        r#"{"2.4":["Home"],"6":["Guest"]}"#,
        &rows,
        r#"["6"][0]"#,
        MissingPassphrase,
    );
    let profile = policy(&reset(&with_bands(r#"{"2.4":["Home","Guest"]}"#), &rows)).unwrap();
    assert_eq!(profile.profiles[0].1.rows(Band::Ghz2_4), [0, 1]);

    for (auth, passphrase) in [
        ("Enhanced Open", "p".repeat(65).as_str()),
        ("Open", "pp-s-07"),
    ] {
        let rows = [
            home(),
            row(
                "Guest",
                r#"["2.4"]"#,
                r#"["Hotspot"]"#,
                auth,
                passphrase,
                true,
            ),
        ];
        profile_failure(
            r#"{"2.4":["Home","Guest"]}"#,
            &rows,
            r#"["2.4"][1]"#,
            InvalidPassphrase,
        );
    }

    for passphrase in ["pp-s-07", &"g".repeat(64), "pp-secret-\x7f-guest"] {
        let rows = [
            home(),
            row(
                "Guest",
                r#"["5"]"#,
                r#"["Hotspot"]"#,
                "WPA3 Personal",
                passphrase,
                true,
            ),
        ];
        profile_failure(
            r#"{"2.4":["Home"],"5":["Guest"]}"#,
            &rows,
            r#"["5"][0]"#,
            InvalidPassphrase,
        );
    }
    for passphrase in [" abcdef~", &"p".repeat(63), &"aB79".repeat(16)] {
        let rows = [
            home(),
            row(
                "Guest",
                r#"["6"]"#,
                r#"["Hotspot"]"#,
                "Open",
                passphrase,
                true,
            ),
        ];
        let profile = policy(&reset(
            &with_bands(r#"{"2.4":["Home"],"6":["Guest"]}"#),
            &rows,
        ))
        .unwrap();
        assert_eq!(profile.profiles[0].1.rows(Band::Ghz6), [1]);
    }

    let rows = [
        home(),
        row(
            "Guest",
            r#"["6"]"#,
            r#"["Hotspot"]"#,
            "Enhanced Open",
            "",
            true,
        ),
    ];
    assert!(
        policy(&reset(
            &with_bands(r#"{"2.4":["Home"],"6":["Guest"]}"#),
            &rows
        ))
        .is_ok()
    );
}

#[test]
fn personal_passphrases_must_be_present_and_ascii_on_5_ghz() {
    for auth in ["WPA2 Personal", "WPA3 Personal", "WPA3 Transition"] {
        for (passphrase, problem) in [("", MissingPassphrase), ("pässwörd-ok", InvalidPassphrase)]
        {
            let rows = [
                home(),
                row(
                    "Guest",
                    r#"["5"]"#,
                    r#"["Hotspot"]"#,
                    auth,
                    passphrase,
                    true,
                ),
            ];
            profile_failure(
                r#"{"2.4":["Home"],"5":["Guest"]}"#,
                &rows,
                r#"["5"][0]"#,
                problem,
            );
        }
    }
}

// intentional-difference:psk-fronthaul-required: Upstream builds M2s by haul and band
// without requiring a PSK fronthaul (em_configuration.cpp:2896-3166,4205-4227).
#[test]
fn enabled_psk_fronthaul_rule() {
    for (band, haul, auth, enabled) in [
        ("2.4", "Fronthaul", "WPA2 Personal", false),
        ("2.4", "Backhaul", "WPA2 Personal", true),
        ("6", "Fronthaul", "WPA2 Personal", true),
        ("5", "Fronthaul", "WPA3 Personal", true),
    ] {
        let bands = format!(r#"{{"{band}":["Home"]}}"#);
        let rows = [row(
            "Home",
            &format!(r#"["{band}"]"#),
            &format!(r#"["{haul}"]"#),
            auth,
            "pp-secret-home",
            enabled,
        )];
        failure(
            &with_bands(&bands),
            &rows,
            ".device_profiles",
            NoPskFronthaul,
        );
    }
    // The M2 builder treats every non-backhaul BSS as fronthaul (em-core wsc.rs:743-745).
    for auth in ["WPA2 Personal", "WPA3 Transition"] {
        let rows = [row(
            "Home",
            r#"["5"]"#,
            r#"["Hotspot"]"#,
            auth,
            "pp-secret-home",
            true,
        )];
        let config = reset(&with_bands(r#"{"2.4":[],"5":["Home"]}"#), &rows);
        let policy = policy(&config).unwrap();
        assert_eq!(policy.profiles[0].1.rows(Band::Ghz2_4), &[] as &[usize]);
        assert_eq!(policy.profiles[0].1.rows(Band::Ghz5), [0]);
    }
}

#[test]
fn device_keys_and_entries() {
    let rows = [home()];
    for (devices, suffix, problem) in [
        (
            r#"{"AA:bb:cc:dd:ee:ff":{"state":"rejected"},"aa:bb:cc:dd:ee:ff":{"state":"rejected"}}"#,
            r#"["aa:bb:cc:dd:ee:ff"]"#,
            DuplicateAlMac,
        ),
        (
            r#"{"AABBCCDDEEFF":{"state":"rejected"},"aa:bb:cc:dd:ee:ff":{"state":"rejected"}}"#,
            r#"["aa:bb:cc:dd:ee:ff"]"#,
            DuplicateAlMac,
        ),
        (
            r#"{"aa:bb:cc:dd:ee:ff":{},"aa:bb:cc:dd:ee:ff":{}}"#,
            r#"["aa:bb:cc:dd:ee:ff"]"#,
            DuplicateKey,
        ),
        (
            r#"{"01:00:00:00:00:01":{"state":"rejected"}}"#,
            "[#0]",
            InvalidAlMac,
        ),
        (
            r#"{"00:00:00:00:00:00":{"state":"rejected"}}"#,
            "[#0]",
            InvalidAlMac,
        ),
        (
            r#"{"pp-secret-home":{"state":"rejected"}}"#,
            "[#0]",
            InvalidAlMac,
        ),
        (
            r#"{"AABBCCDDEEFF":{"State":"rejected"}}"#,
            r#"["aa:bb:cc:dd:ee:ff"][#0]"#,
            UnknownField,
        ),
        (
            r#"{"aabbccddeeff":{"state":"rejected","state":"approved"}}"#,
            r#"["aa:bb:cc:dd:ee:ff"].state"#,
            DuplicateKey,
        ),
        (
            r#"{"aabbccddeeff":{}}"#,
            r#"["aa:bb:cc:dd:ee:ff"].state"#,
            Missing,
        ),
        (
            r#"{"aabbccddeeff":{"state":"Approved"}}"#,
            r#"["aa:bb:cc:dd:ee:ff"].state"#,
            InvalidState,
        ),
        (
            r#"{"aabbccddeeff":{"state":"rejected","name":"bad\u0085"}}"#,
            r#"["aa:bb:cc:dd:ee:ff"].name"#,
            InvalidName,
        ),
        (
            r#"{"aabbccddeeff":{"state":"approved"}}"#,
            r#"["aa:bb:cc:dd:ee:ff"].device_profile"#,
            Missing,
        ),
        (
            r#"{"aabbccddeeff":{"state":"rejected","device_profile":"home"}}"#,
            r#"["aa:bb:cc:dd:ee:ff"].device_profile"#,
            ProfileNotAllowed,
        ),
        (
            r#"{"aabbccddeeff":{"state":"auto_rejected","device_profile":"home"}}"#,
            r#"["aa:bb:cc:dd:ee:ff"].device_profile"#,
            ProfileNotAllowed,
        ),
        (
            r#"{"aabbccddeeff":{"state":"approved","device_profile":"pp-secret-home"}}"#,
            r#"["aa:bb:cc:dd:ee:ff"].device_profile"#,
            UnknownProfile,
        ),
    ] {
        failure(
            &section_with("devices", devices),
            &rows,
            &format!(".devices{suffix}"),
            problem,
        );
    }

    let devices = r#"{"AABBCCDDEEFF":{"state":"approved","device_profile":"home","name":"Étage"}}"#;
    let policy = policy(&reset(&section_with("devices", devices), &rows)).unwrap();
    assert_eq!(
        policy.devices[0].al_mac,
        "aa:bb:cc:dd:ee:ff".parse().unwrap()
    );
    assert_eq!(policy.devices[0].profile, Some(0));
    assert_eq!(policy.devices[0].name.as_deref(), Some("Étage"));
}

#[test]
fn device_name_octet_boundary_and_control_character() {
    let rows = [home()];
    let section = |name: &str| {
        section_with(
            "devices",
            &format!(r#"{{"aa:bb:cc:dd:ee:ff":{{"state":"rejected","name":"{name}"}}}}"#),
        )
    };
    let name = "é".repeat(32);
    let config = reset(&section(&name), &rows);
    assert_eq!(
        policy(&config).unwrap().devices[0].name.as_deref(),
        Some(name.as_str())
    );
    for name in [&format!("{name}a"), r"bad\u0007"] {
        failure(
            &section(name),
            &rows,
            r#".devices["aa:bb:cc:dd:ee:ff"].name"#,
            InvalidName,
        );
    }
}

#[test]
fn device_capacities_are_independent() {
    let section = |durable: u16, auto: u16| {
        let mut devices = String::new();
        for (index, state) in (0..durable)
            .map(|index| {
                let state = if index % 2 == 0 {
                    r#""state":"approved","device_profile":"home""#
                } else {
                    r#""state":"rejected""#
                };
                (index, state)
            })
            .chain((durable..durable + auto).map(|index| (index, r#""state":"auto_rejected""#)))
        {
            if index > 0 {
                devices.push(',');
            }
            write!(
                devices,
                r#""02:00:00:00:{:02x}:{:02x}":{{{state}}}"#,
                index >> 8,
                index & 0xff
            )
            .unwrap();
        }
        format!(
            r#"{{"version":1,{PROFILES},"devices":{{{devices}}},"admission":{{"auto_rejected_capacity":2,"shared_with_upstream":false}}}}"#
        )
    };
    let rows = [home()];
    assert_eq!(
        policy(&reset(&section(256, 2), &rows))
            .unwrap()
            .devices
            .len(),
        258
    );
    failure(
        &section(257, 0),
        &rows,
        ".devices",
        TooManyDevices { capacity: 256 },
    );
    failure(
        &section(0, 3),
        &rows,
        ".devices",
        TooManyAutoRejected { capacity: 2 },
    );

    let config = reset(&section(256, 0), &rows);
    let input = std::str::from_utf8(config.source()).unwrap();
    let loaded = load_config_str(input).unwrap();
    assert_eq!(loaded.policy.unwrap().devices.len(), 256);

    let config = reset(&section(257, 0), &rows);
    let input = std::str::from_utf8(config.source()).unwrap();
    let crate::ResetError::Policy(error) = load_config_str(input).unwrap_err() else {
        panic!("expected a policy error");
    };
    assert_eq!(error.path, "em-rs:Config.devices");
    assert_eq!(error.problem, TooManyDevices { capacity: 256 });
}

#[test]
fn admission_validation() {
    let rows = [home()];
    for (admission, suffix, problem) in [
        (
            r#"{"discovery_timeout_secs":59}"#,
            ".discovery_timeout_secs",
            OutOfRange {
                min: 60,
                max: 2_592_000,
            },
        ),
        (
            r#"{"discovery_timeout_secs":2592001}"#,
            ".discovery_timeout_secs",
            OutOfRange {
                min: 60,
                max: 2_592_000,
            },
        ),
        (
            r#"{"discovery_timeout_secs":6e1}"#,
            ".discovery_timeout_secs",
            WrongType {
                expected: "an integer",
            },
        ),
        (
            r#"{"auto_rejected_capacity":0}"#,
            ".auto_rejected_capacity",
            OutOfRange { min: 1, max: 256 },
        ),
        (
            r#"{"auto_rejected_capacity":257}"#,
            ".auto_rejected_capacity",
            OutOfRange { min: 1, max: 256 },
        ),
        (
            r#"{"auto_rejected_capacity":null}"#,
            ".auto_rejected_capacity",
            WrongType {
                expected: "an integer",
            },
        ),
        (
            r#"{"admin_uid":4294967296}"#,
            ".admin_uid",
            OutOfRange {
                min: 0,
                max: u64::from(u32::MAX),
            },
        ),
        (
            r#"{"admin_uid":-1}"#,
            ".admin_uid",
            OutOfRange {
                min: 0,
                max: u64::from(u32::MAX),
            },
        ),
        (
            r#"{"admin_uid":18446744073709551616}"#,
            ".admin_uid",
            OutOfRange {
                min: 0,
                max: u64::from(u32::MAX),
            },
        ),
        (
            r#"{"shared_with_upstream":"pp-secret-home"}"#,
            ".shared_with_upstream",
            WrongType {
                expected: "a boolean",
            },
        ),
        (r#"{"admin_group":"Admin"}"#, ".admin_group", InvalidName),
        (r#"{"admin_group":"0admin"}"#, ".admin_group", InvalidName),
        (r#"{"admin_group":""}"#, ".admin_group", InvalidName),
        (
            r#"{"vendor_manifests":["pp-secret-home"]}"#,
            ".vendor_manifests",
            VendorManifestsNotEmpty,
        ),
        (
            r#"{"admin_uid":0,"admin_uid":0}"#,
            ".admin_uid",
            DuplicateKey,
        ),
        (r#"{"Vendor_Manifests":[]}"#, "[#0]", UnknownField),
    ] {
        failure(
            &section_with("admission", admission),
            &rows,
            &format!(".admission{suffix}"),
            problem,
        );
    }
}

#[test]
fn admission_accepts_upper_bounds_and_nondefault_settings() {
    let rows = [home()];
    let admission = r#"{"discovery_timeout_secs":2592000,"auto_rejected_capacity":256,"shared_with_upstream":false,"admin_uid":4294967295,"admin_group":"_mesh-admin9"}"#;
    let policy = policy(&reset(&section_with("admission", admission), &rows)).unwrap();
    assert_eq!(
        policy.admission,
        Admission {
            discovery_timeout_secs: 2_592_000,
            auto_rejected_capacity: 256,
            shared_with_upstream: false,
            admin_uid: Some(u32::MAX),
            admin_group: Some("_mesh-admin9".to_owned()),
        }
    );
}

#[test]
fn file_order_is_distinct_from_key_and_row_order() {
    let section = r#"{
        "version":1,
        "device_profiles":{
            "z": {"bands":{"5":["Guest","Home"]}},
            "A_b-1.2": {"bands":{}}
        },
        "devices":{
            "02:00:00:00:00:02":{"state":"auto_rejected"},
            "02:00:00:00:00:01":{"state":"approved","device_profile":"A_b-1.2"}
        }
    }"#;
    let rows = [
        home(),
        row("Guest", r#"["5"]"#, r#"["Hotspot"]"#, "Open", "", true),
    ];
    let policy = policy(&reset(section, &rows)).unwrap();
    assert_eq!(policy.profile("z").unwrap().0, 0);
    assert_eq!(policy.profile("A_b-1.2").unwrap().0, 1);
    assert_eq!(policy.profiles[0].1.rows(Band::Ghz5), [1, 0]);
    assert_eq!(
        policy.devices[0].al_mac,
        "02:00:00:00:00:02".parse().unwrap()
    );
    assert_eq!(
        policy.devices[1].al_mac,
        "02:00:00:00:00:01".parse().unwrap()
    );
    assert_eq!(policy.devices[1].profile, Some(1));
}
