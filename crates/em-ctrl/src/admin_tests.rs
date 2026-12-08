// SPDX-License-Identifier: Apache-2.0

//! Admin request and save behavior (0014 D15, D16, erratum E7).

#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "0016 U27: use a seeded source and read the real clock once to start virtual time"
)]

use std::io;
use std::sync::OnceLock;

use em_cmd::{NodeKey, NodeKind};
use em_core::{CtrlState, Node};
use em_crypto::rand::SeededRandom;
use em_db::{DeviceEntry, MAX_SHARED_RESET_FILE_LEN, load_config_str};
use em_msg::CmduHeader;
use em_types::{FreqBand, MsgType};

use super::*;
use crate::admission::Gate;
use crate::rules::RadioLink;

const CONTROLLER: MacAddr = MacAddr::new([2, 0, 0, 0, 0, 1]);
const PENDING: MacAddr = MacAddr::new([2, 0, 0, 0, 0, 2]);
const APPROVED: MacAddr = MacAddr::new([2, 0, 0, 0, 0, 7]);
const REJECTED: MacAddr = MacAddr::new([2, 0, 0, 0, 0, 3]);
const AUTO_REJECTED: MacAddr = MacAddr::new([2, 0, 0, 0, 0, 4]);
const OTHER: MacAddr = MacAddr::new([2, 0, 0, 0, 0, 5]);
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(60);

const RESET: &str = r#"{
  "em-rs:Config": {
    "version": 1,
    "device_profiles": {
      "front": {"bands": {"5": ["front"]}},
      "backup": {"bands": {"5": ["front"]}}
    },
    "devices": {
      "02:00:00:00:00:07": {"name": "Existing", "state": "approved", "device_profile": "front"},
      "02:00:00:00:00:03": {"state": "rejected"},
      "02:00:00:00:00:04": {"state": "auto_rejected"}
    },
    "admission": {"shared_with_upstream": false, "discovery_timeout_secs": 60}
  },
  "wfa-dataelements:Reset": {
    "NetworkSSIDList": [
      {"SSID": "front", "PassPhrase": "front-pass", "Band": ["5"], "Enable": true,
       "HaulType": ["Fronthaul"], "AuthType": "WPA2 Personal"}
    ]
  }
}"#;

type Core = CtrlCore<SeededRandom>;

fn now() -> Instant {
    static START: OnceLock<Instant> = OnceLock::new();
    *START.get_or_init(Instant::now)
}

fn core(reset: &str) -> Core {
    let config = load_config_str(reset).unwrap();
    Core::with_sources(config.networks, false, SeededRandom::new(7), now)
        .with_policy(config.policy.unwrap())
        .with_reset_source(reset.as_bytes().to_vec())
}

fn discover(core: &mut Core, al_mac: MacAddr) {
    assert!(core.admission.as_mut().unwrap().searched(al_mac, now()));
}

fn attach_radios(core: &mut Core, agent_al: MacAddr) {
    core.registered(CONTROLLER).unwrap();
    for radio in [1, 2] {
        let key = NodeKey {
            mac: MacAddr::new([2, 0, 0, 0, 1, radio]),
            kind: NodeKind::Radio,
        };
        core.nodes.table.insert(Node::new(
            key,
            CtrlState::TopoSynchronized,
            3,
            Some(FreqBand::BAND_5_GHZ),
        ));
        core.nodes.links.insert(
            key,
            RadioLink {
                agent_al,
                ssid_mismatch: false,
            },
        );
        assert_eq!(core.nodes.state(key), Some(CtrlState::TopoSynchronized));
    }
}

fn assert_renew(frames: &[Frame], remote: MacAddr) {
    let [frame] = frames else {
        panic!("expected one Renew, got {frames:?}");
    };
    assert_eq!(frame.remote, remote);
    assert_eq!(
        CmduHeader::parse(&frame.cmdu).unwrap().0.msg_type,
        MsgType::AP_AUTOCONFIGURATION_RENEW,
    );
}

fn approve(core: &mut Core, al_mac: MacAddr) -> AdminStep {
    core.admin_request(
        AdminRequest::Approve {
            al_mac,
            profile: "front".to_owned(),
            name: Some("Kitchen AP".to_owned()),
        },
        now(),
    )
}

fn reply(step: AdminStep) -> AdminReply {
    assert!(step.save.is_none());
    assert_eq!(step.frames, []);
    step.reply.unwrap()
}

fn job(step: AdminStep) -> SaveJob {
    assert!(step.reply.is_none());
    step.save.unwrap()
}

fn devices(bytes: &[u8]) -> Vec<DeviceEntry> {
    load_config_str(std::str::from_utf8(bytes).unwrap())
        .unwrap()
        .policy
        .unwrap()
        .devices
}

fn write_error() -> WriteError {
    WriteError::Write(io::ErrorKind::PermissionDenied.into())
}

fn changed(rotate: bool, durable: bool) -> AdminReply {
    AdminReply::Done(Outcome::Changed { rotate, durable })
}

#[test]
fn list_show_and_profiles() {
    let mut core = core(RESET);
    discover(&mut core, OTHER);
    discover(&mut core, PENDING);
    let AdminReply::Devices(rows) =
        reply(core.admin_request(AdminRequest::List { state: None }, now()))
    else {
        panic!("expected device list");
    };
    assert_eq!(
        rows.iter()
            .map(|row| (
                row.al_mac,
                row.state,
                row.profile.as_deref(),
                row.name.as_deref()
            ))
            .collect::<Vec<_>>(),
        [
            (
                APPROVED,
                AdminState::Approved,
                Some("front"),
                Some("Existing")
            ),
            (REJECTED, AdminState::Rejected, None, None),
            (AUTO_REJECTED, AdminState::AutoRejected, None, None),
            (OTHER, AdminState::Discovered, None, None),
            (PENDING, AdminState::Discovered, None, None),
        ],
    );
    let first = rows.into_iter().next().unwrap();
    for request in [
        AdminRequest::List {
            state: Some(AdminState::Approved),
        },
        AdminRequest::Show { al_mac: APPROVED },
    ] {
        assert_eq!(
            reply(core.admin_request(request, now())),
            AdminReply::Devices(vec![DeviceRow {
                al_mac: first.al_mac,
                state: first.state,
                profile: first.profile.as_deref().map(str::to_owned),
                name: first.name.as_deref().map(str::to_owned),
            }]),
        );
    }
    assert_eq!(
        reply(core.admin_request(AdminRequest::Show { al_mac: CONTROLLER }, now())),
        AdminReply::Error(ErrorCode::UnknownDevice),
    );
    assert_eq!(
        reply(core.admin_request(AdminRequest::Profiles, now())),
        AdminReply::Profiles(vec!["front".to_owned(), "backup".to_owned()]),
    );
}

#[test]
fn list_omits_empty_stored_label_but_save_preserves_it() {
    let reset = RESET.replace(r#""name": "Existing""#, r#""name": """#);
    let mut core = core(&reset);
    assert_eq!(
        reply(core.admin_request(
            AdminRequest::List {
                state: Some(AdminState::Approved),
            },
            now(),
        )),
        AdminReply::Devices(vec![DeviceRow {
            al_mac: APPROVED,
            state: AdminState::Approved,
            profile: Some("front".to_owned()),
            name: None,
        }]),
    );

    let save = job(core.admin_request(AdminRequest::Reject { al_mac: OTHER }, now()));
    let saved = devices(&save.bytes);
    let entry = saved.iter().find(|entry| entry.al_mac == APPROVED).unwrap();
    assert_eq!(entry.name.as_deref(), Some(""));
}

#[test]
fn admin_requests_refuse_zero_and_multicast_addresses() {
    let mut core = core(RESET);
    let before = reply(core.admin_request(AdminRequest::List { state: None }, now()));
    for al_mac in [MacAddr::new([0; 6]), MacAddr::new([1, 0, 0, 0, 0, 1])] {
        for request in [
            AdminRequest::Show { al_mac },
            AdminRequest::Approve {
                al_mac,
                profile: "front".to_owned(),
                name: None,
            },
            AdminRequest::Reject { al_mac },
            AdminRequest::Revoke { al_mac },
            AdminRequest::Forget { al_mac },
        ] {
            assert_eq!(
                reply(core.admin_request(request, now())),
                AdminReply::Error(ErrorCode::BadRequest),
            );
        }
    }
    assert_eq!(
        reply(core.admin_request(AdminRequest::List { state: None }, now())),
        before,
    );
    assert!(core.poll_save(now()).is_none());
    assert_eq!(job(approve(&mut core, PENDING)).expected, RESET.as_bytes());
}

#[test]
fn approve_waits_for_rename_then_wakes_and_sets_name() {
    let mut core = core(RESET);
    discover(&mut core, PENDING);
    attach_radios(&mut core, PENDING);
    let step = approve(&mut core, PENDING);
    assert_eq!(step.frames, []);
    let job = job(step);
    assert_eq!(job.expected, RESET.as_bytes());
    let saved = devices(&job.bytes);
    let entry = saved.iter().find(|entry| entry.al_mac == PENDING).unwrap();
    assert_eq!(entry.state, DeviceState::Approved);
    assert_eq!(entry.profile, Some(0));
    assert_eq!(entry.name.as_deref(), Some("Kitchen AP"));
    assert_eq!(
        core.admission.as_ref().unwrap().state(PENDING),
        Some(State::Discovered)
    );
    assert_eq!(
        core.admission.as_ref().unwrap().gate(PENDING),
        Gate::Pending
    );

    let (reply, frames) = core.save_finished(job, Ok(WriteOutcome::Durable), now());
    assert_eq!(reply, Some(changed(false, true)));
    assert_renew(&frames, PENDING);
    let admission = core.admission.as_ref().unwrap();
    assert_eq!(admission.gate(PENDING), Gate::Admitted { profile: 0 });
    assert!(
        admission
            .entries()
            .any(|(mac, name, _)| mac == PENDING && name == Some("Kitchen AP"))
    );
    assert!(core.poll_save(now()).is_none());
}

#[test]
fn failed_approve_leaves_gate_pending_and_restores_source() {
    let mut core = core(RESET);
    discover(&mut core, PENDING);
    let first_job = job(approve(&mut core, PENDING));
    assert_eq!(
        core.save_finished(first_job, Err(write_error()), now()),
        (Some(AdminReply::Error(ErrorCode::SaveFailed)), Vec::new()),
    );
    assert_eq!(
        core.admission.as_ref().unwrap().gate(PENDING),
        Gate::Pending
    );
    assert!(core.poll_save(now() + SAVE_RETRY).is_none());
    assert_eq!(job(approve(&mut core, PENDING)).expected, RESET.as_bytes());
}

#[test]
fn external_edit_latches_saves_but_revoke_takes_effect() {
    let mut core = core(RESET);
    let job = job(approve(&mut core, PENDING));
    assert_eq!(
        core.save_finished(job, Err(WriteError::ChangedOnDisk), now()),
        (
            Some(AdminReply::Error(ErrorCode::ChangedOnDisk)),
            Vec::new()
        ),
    );
    assert_eq!(
        reply(approve(&mut core, PENDING)),
        AdminReply::Error(ErrorCode::ChangedOnDisk)
    );
    assert_eq!(
        core.admission.as_ref().unwrap().gate(PENDING),
        Gate::Pending
    );
    assert_eq!(
        reply(core.admin_request(AdminRequest::Revoke { al_mac: APPROVED }, now())),
        AdminReply::Error(ErrorCode::SaveFailedInForce),
    );
    assert_eq!(
        core.admission.as_ref().unwrap().gate(APPROVED),
        Gate::Rejected
    );
    discover(&mut core, OTHER);
    let due = now() + DISCOVERY_TIMEOUT;
    core.tick(due);
    assert!(core.poll_save(due).is_none());
    assert!(!core.admission.as_mut().unwrap().take_save_request());
}

#[test]
fn rename_without_directory_flush_applies_approval() {
    let mut core = core(RESET);
    let job = job(approve(&mut core, PENDING));
    let (reply, frames) = core.save_finished(
        job,
        Ok(WriteOutcome::NotFlushed(
            io::ErrorKind::PermissionDenied.into(),
        )),
        now(),
    );
    assert_eq!(reply, Some(changed(false, false)));
    assert_eq!(frames, []);
    assert_eq!(
        core.admission.as_ref().unwrap().gate(PENDING),
        Gate::Admitted { profile: 0 }
    );
}

#[test]
fn saves_block_mutations_and_allow_reads() {
    let mut core = core(RESET);
    let _job = job(approve(&mut core, PENDING));
    assert_eq!(
        reply(approve(&mut core, OTHER)),
        AdminReply::Error(ErrorCode::Busy)
    );
    assert_eq!(
        reply(core.admin_request(AdminRequest::Revoke { al_mac: APPROVED }, now())),
        AdminReply::Error(ErrorCode::Busy),
    );
    assert_eq!(
        core.admission.as_ref().unwrap().gate(APPROVED),
        Gate::Admitted { profile: 0 }
    );
    assert!(matches!(
        reply(core.admin_request(AdminRequest::List { state: None }, now())),
        AdminReply::Devices(rows) if rows.len() == 3
    ));
    assert!(core.poll_save(now()).is_none());
}

#[test]
fn revoke_and_reject_take_effect_before_write() {
    let mut core = core(RESET);
    attach_radios(&mut core, APPROVED);
    discover(&mut core, PENDING);
    let step = core.admin_request(AdminRequest::Revoke { al_mac: APPROVED }, now());
    assert_renew(&step.frames, APPROVED);
    assert_eq!(
        core.admission.as_ref().unwrap().gate(APPROVED),
        Gate::Rejected
    );
    let revoke_job = job(step);
    assert_eq!(
        core.save_finished(revoke_job, Ok(WriteOutcome::Durable), now()),
        (Some(changed(true, true)), Vec::new()),
    );

    let step = core.admin_request(AdminRequest::Reject { al_mac: PENDING }, now());
    assert_eq!(step.frames, []);
    assert_eq!(
        core.admission.as_ref().unwrap().gate(PENDING),
        Gate::Rejected
    );
    let reject_job = job(step);
    assert!(
        devices(&reject_job.expected)
            .iter()
            .any(|entry| { entry.al_mac == APPROVED && entry.state == DeviceState::Rejected })
    );
    assert_eq!(
        core.save_finished(reject_job, Ok(WriteOutcome::Durable), now()),
        (Some(changed(false, true)), Vec::new()),
    );
}

#[test]
fn failed_reject_retries_after_ten_seconds() {
    let mut core = core(RESET);
    discover(&mut core, PENDING);
    let first_job = job(core.admin_request(AdminRequest::Reject { al_mac: PENDING }, now()));
    assert_eq!(
        core.save_finished(first_job, Err(write_error()), now()),
        (
            Some(AdminReply::Error(ErrorCode::SaveFailedInForce)),
            Vec::new()
        ),
    );
    assert_eq!(
        core.admission.as_ref().unwrap().gate(PENDING),
        Gate::Rejected
    );
    let retry_at = now() + SAVE_RETRY;
    assert_eq!(core.next_deadline(), Some(retry_at));
    assert!(
        core.poll_save(retry_at.checked_sub(Duration::from_millis(1)).unwrap())
            .is_none()
    );
    let retry = core.poll_save(retry_at).unwrap();
    assert_eq!(retry.expected, RESET.as_bytes());
    assert!(
        devices(&retry.bytes)
            .iter()
            .any(|entry| entry.al_mac == PENDING && entry.state == DeviceState::Rejected)
    );
    assert_eq!(
        core.save_finished(retry, Ok(WriteOutcome::Durable), retry_at),
        (None, Vec::new())
    );
    assert_eq!(core.next_deadline(), None);
}

#[test]
fn retry_deadline_is_ignored_while_a_save_is_in_flight() {
    let mut core = core(RESET);
    discover(&mut core, PENDING);
    let first_job = job(core.admin_request(AdminRequest::Reject { al_mac: PENDING }, now()));
    assert_eq!(
        core.save_finished(first_job, Err(write_error()), now()),
        (
            Some(AdminReply::Error(ErrorCode::SaveFailedInForce)),
            Vec::new()
        ),
    );
    let retry_at = now() + SAVE_RETRY;
    assert_eq!(core.next_deadline(), Some(retry_at));

    discover(&mut core, OTHER);
    let in_flight = job(core.admin_request(AdminRequest::Reject { al_mac: OTHER }, now()));
    let after_retry = retry_at + Duration::from_secs(1);
    // Discovery timers may still contribute a deadline; the stale retry must not be due.
    assert!(
        core.next_deadline()
            .is_none_or(|deadline| deadline > after_retry)
    );

    assert_eq!(
        core.save_finished(in_flight, Ok(WriteOutcome::Durable), after_retry),
        (Some(changed(false, true)), Vec::new()),
    );
    assert!(
        core.next_deadline()
            .is_none_or(|deadline| deadline > after_retry)
    );
}

#[test]
fn unchanged_and_invalid_requests_reply_without_saving() {
    let mut core = core(RESET);
    discover(&mut core, PENDING);
    assert_eq!(
        reply(approve(&mut core, APPROVED)),
        AdminReply::Done(Outcome::AlreadyApproved)
    );
    assert_eq!(
        reply(core.admin_request(AdminRequest::Reject { al_mac: REJECTED }, now())),
        AdminReply::Done(Outcome::AlreadyRejected),
    );
    assert_eq!(
        reply(core.admin_request(AdminRequest::Revoke { al_mac: PENDING }, now())),
        AdminReply::Error(ErrorCode::InvalidTransition),
    );
    assert_eq!(
        reply(core.admin_request(
            AdminRequest::Approve {
                al_mac: PENDING,
                profile: "unknown".to_owned(),
                name: None,
            },
            now()
        )),
        AdminReply::Error(ErrorCode::UnknownProfile),
    );
    let admission = core.admission.as_ref().unwrap();
    assert!(
        admission
            .entries()
            .any(|(mac, name, _)| mac == APPROVED && name == Some("Existing"))
    );
}

#[test]
fn discovery_timeout_starts_an_internal_save() {
    let mut core = core(RESET);
    discover(&mut core, PENDING);
    let due = now() + DISCOVERY_TIMEOUT;
    assert_eq!(core.next_deadline(), Some(due));
    assert!(core.poll_save(now()).is_none());
    core.tick(due);
    let job = core.poll_save(due).unwrap();
    assert!(
        devices(&job.bytes)
            .iter()
            .any(|entry| entry.al_mac == PENDING && entry.state == DeviceState::AutoRejected)
    );
    assert_eq!(
        core.save_finished(job, Ok(WriteOutcome::Durable), due),
        (None, Vec::new())
    );
    assert!(core.poll_save(due).is_none());
}

#[test]
fn byte_budget_drops_oldest_auto_rejection_only_after_rename() {
    let source = RESET.replace(
        "\"shared_with_upstream\": false",
        "\"shared_with_upstream\": true",
    );
    // Compact formatting saves less space with two records, so approval still forces eviction.
    let auto_rejected = (1..=2)
        .map(|octet| DeviceRecord {
            al_mac: MacAddr::new([2, 0, 0, 1, 0, octet]),
            name: None,
            state: DeviceState::AutoRejected,
            profile: None,
        })
        .collect::<Vec<_>>();
    let oldest = auto_rejected[0].al_mac;
    let second = auto_rejected[1].al_mac;
    let spliced = splice_devices(source.as_bytes(), &auto_rejected).unwrap();
    let mut source = String::from_utf8(spliced.bytes).unwrap();
    source.push_str(&" ".repeat(MAX_SHARED_RESET_FILE_LEN - 55 - source.len()));

    let mut core = core(&source);
    let first_job = job(approve(&mut core, PENDING));
    assert!(first_job.bytes.len() <= MAX_SHARED_RESET_FILE_LEN);
    let saved = devices(&first_job.bytes);
    assert!(!saved.iter().any(|entry| entry.al_mac == oldest));
    assert!(saved.iter().any(|entry| entry.al_mac == second));
    assert_eq!(
        core.admission.as_ref().unwrap().state(oldest),
        Some(State::AutoRejected)
    );
    assert_eq!(
        core.save_finished(first_job, Ok(WriteOutcome::Durable), now()),
        (Some(changed(false, true)), Vec::new()),
    );
    assert_eq!(core.admission.as_ref().unwrap().state(oldest), None);
    assert_eq!(
        core.admission.as_ref().unwrap().state(second),
        Some(State::AutoRejected)
    );
}

#[test]
fn timeout_during_approval_save_stays_queued() {
    let mut core = core(RESET);
    discover(&mut core, OTHER);
    let approval = job(approve(&mut core, PENDING));
    let due = now() + DISCOVERY_TIMEOUT;
    core.tick(due);
    assert!(core.poll_save(due).is_none());
    assert_eq!(
        core.save_finished(approval, Ok(WriteOutcome::Durable), due),
        (Some(changed(false, true)), Vec::new()),
    );
    let internal = core.poll_save(due).unwrap();
    let saved = devices(&internal.bytes);
    assert!(
        saved
            .iter()
            .any(|entry| entry.al_mac == OTHER && entry.state == DeviceState::AutoRejected)
    );
    assert!(
        saved
            .iter()
            .any(|entry| entry.al_mac == PENDING && entry.state == DeviceState::Approved)
    );
}

#[test]
fn approval_retains_label_after_timeout_evicts_target() {
    let reset = RESET
        .replace(
            r#""02:00:00:00:00:04": {"state": "auto_rejected"}"#,
            r#""02:00:00:00:00:04": {"name": "kitchen", "state": "auto_rejected"},
      "02:00:00:00:00:05": {"state": "auto_rejected"}"#,
        )
        .replace(
            r#""discovery_timeout_secs": 60"#,
            r#""discovery_timeout_secs": 60, "auto_rejected_capacity": 2"#,
        );
    let mut core = core(&reset);
    discover(&mut core, PENDING);
    let approval = job(core.admin_request(
        AdminRequest::Approve {
            al_mac: AUTO_REJECTED,
            profile: "front".to_owned(),
            name: None,
        },
        now(),
    ));
    let due = now() + DISCOVERY_TIMEOUT;
    core.tick(due);
    let admission = core.admission.as_ref().unwrap();
    assert_eq!(admission.state(AUTO_REJECTED), None);
    assert_eq!(admission.state(OTHER), Some(State::AutoRejected));
    assert_eq!(admission.state(PENDING), Some(State::AutoRejected));
    assert!(core.poll_save(due).is_none());
    assert_eq!(
        core.save_finished(approval, Ok(WriteOutcome::Durable), due),
        (Some(changed(false, true)), Vec::new()),
    );
    assert_eq!(
        reply(core.admin_request(
            AdminRequest::Show {
                al_mac: AUTO_REJECTED,
            },
            due,
        )),
        AdminReply::Devices(vec![DeviceRow {
            al_mac: AUTO_REJECTED,
            state: AdminState::Approved,
            profile: Some("front".to_owned()),
            name: Some("kitchen".to_owned()),
        }]),
    );
    let internal = core.poll_save(due).unwrap();
    let saved = devices(&internal.bytes);
    let entry = saved
        .iter()
        .find(|entry| entry.al_mac == AUTO_REJECTED)
        .unwrap();
    assert_eq!(entry.state, DeviceState::Approved);
    assert_eq!(entry.name.as_deref(), Some("kitchen"));
}
