// SPDX-License-Identifier: Apache-2.0

//! Controller admin requests and reset-file save coordination (0014 D15, D16, erratum E7).

use std::mem;
use std::time::{Duration, Instant};

use em_cmd::admin::{AdminReply, AdminRequest, AdminState, DeviceRow, ErrorCode, Outcome};
use em_crypto::rand::RandomSource;
use em_db::{
    DeviceRecord, DeviceState, SpliceError, Spliced, WriteError, WriteOutcome, splice_devices,
};
use em_types::MacAddr;

use crate::admission::{AdmissionError, Already, Event, Overlay, State, Step};
use crate::{CtrlCore, Frame};

/// Interval before retrying an unsaved decision (0014 D16, erratum E7 M10).
const SAVE_RETRY: Duration = Duration::from_secs(10);

/// Tracks the reset file and serializes its saves (0014 D16, erratum E7 M7, M11).
pub(super) struct AdminStore {
    source: Option<Vec<u8>>,
    in_flight: Option<InFlight>,
    changed_on_disk: bool,
    /// The next scheduled retry.
    pub(super) retry_at: Option<Instant>,
}

enum InFlight {
    Approve {
        al_mac: MacAddr,
        profile: usize,
        name: Option<String>,
        dropped: Vec<MacAddr>,
    },
    Decision {
        rotate: bool,
        dropped: Vec<MacAddr>,
    },
    Internal {
        dropped: Vec<MacAddr>,
    },
}

/// A reset-file write for the actor to run and hand back unchanged (0014 D16, erratum E7 M8).
pub(crate) struct SaveJob {
    /// Validated bytes to write.
    pub(crate) bytes: Vec<u8>,
    /// Exact bytes expected on disk before the write.
    pub(crate) expected: Vec<u8>,
}

/// The immediate effects of an admin request (0014 D15, D16, erratum E7 M7 to M9).
pub(crate) struct AdminStep {
    /// Immediate reply, present when there is no save.
    pub(crate) reply: Option<AdminReply>,
    /// Save to run before replying.
    pub(crate) save: Option<SaveJob>,
    /// CMDUs to send immediately.
    pub(crate) frames: Vec<Frame>,
}

impl AdminStep {
    const fn reply(reply: AdminReply) -> Self {
        Self {
            reply: Some(reply),
            save: None,
            frames: Vec::new(),
        }
    }

    const fn saving(save: SaveJob) -> Self {
        Self {
            reply: None,
            save: Some(save),
            frames: Vec::new(),
        }
    }
}

impl AdminStore {
    /// The retry deadline, or `None` while a save is in flight: the completion, not a timer,
    /// decides what happens next (0014 D16, erratum E7 M10).
    pub(super) fn retry_deadline(&self) -> Option<Instant> {
        if self.in_flight.is_some() {
            None
        } else {
            self.retry_at
        }
    }

    fn start(&mut self, bytes: Vec<u8>, in_flight: InFlight) -> SaveJob {
        let expected = self.source.take().expect("source available before save");
        self.in_flight = Some(in_flight);
        SaveJob { bytes, expected }
    }
}

impl<R: RandomSource> CtrlCore<R> {
    /// Supplies the exact loaded reset-file bytes so admin changes can be saved (0014 D16).
    #[must_use]
    pub fn with_reset_source(mut self, source: Vec<u8>) -> Self {
        self.admin_store = Some(AdminStore {
            source: Some(source),
            in_flight: None,
            changed_on_disk: false,
            retry_at: None,
        });
        self
    }

    /// Validates the device address and handles the request (0014 D16, erratum E7).
    pub(crate) fn admin_request(&mut self, request: AdminRequest, now: Instant) -> AdminStep {
        if matches!(
            &request,
            AdminRequest::Show { al_mac }
                | AdminRequest::Approve { al_mac, .. }
                | AdminRequest::Reject { al_mac }
                | AdminRequest::Revoke { al_mac }
                | AdminRequest::Forget { al_mac }
                if al_mac.is_zero() || al_mac.is_multicast()
        ) {
            return AdminStep::reply(AdminReply::Error(ErrorCode::BadRequest));
        }
        let (Some(admission), Some(store)) = (&self.admission, &self.admin_store) else {
            return AdminStep::reply(AdminReply::Error(ErrorCode::Internal));
        };
        match request {
            AdminRequest::List { state } => {
                let rows = admission
                    .entries()
                    .chain(
                        admission
                            .discovered()
                            .map(|mac| (mac, None, State::Discovered)),
                    )
                    .filter(|&(_, _, entry_state)| {
                        state.is_none_or(|filter| filter == admin_state(entry_state))
                    })
                    .map(|(mac, name, state)| self.device_row(mac, name, state))
                    .collect();
                AdminStep::reply(AdminReply::Devices(rows))
            }
            AdminRequest::Show { al_mac } => {
                let reply = admission.state(al_mac).map_or(
                    AdminReply::Error(ErrorCode::UnknownDevice),
                    |state| {
                        let name = admission
                            .entries()
                            .find(|&(mac, _, _)| mac == al_mac)
                            .and_then(|(_, name, _)| name);
                        AdminReply::Devices(vec![self.device_row(al_mac, name, state)])
                    },
                );
                AdminStep::reply(reply)
            }
            AdminRequest::Profiles => AdminStep::reply(AdminReply::Profiles(
                self.profiles
                    .iter()
                    .map(|(name, _)| name.as_str().to_owned())
                    .collect(),
            )),
            AdminRequest::Approve {
                al_mac,
                profile,
                name,
            } => self.approve(al_mac, &profile, name),
            _ if store.in_flight.is_some() => AdminStep::reply(AdminReply::Error(ErrorCode::Busy)),
            AdminRequest::Reject { al_mac } => self.decide(al_mac, Event::Reject, now),
            AdminRequest::Revoke { al_mac } => self.decide(al_mac, Event::Revoke, now),
            AdminRequest::Forget { al_mac } => self.decide(al_mac, Event::Forget, now),
        }
    }

    /// Omits empty stored labels from wire replies (0014 D16, erratum E7).
    fn device_row(&self, al_mac: MacAddr, name: Option<&str>, state: State) -> DeviceRow {
        let profile = match state {
            State::Approved { profile } => Some(self.profiles[profile].0.as_str().to_owned()),
            _ => None,
        };
        DeviceRow {
            al_mac,
            state: admin_state(state),
            profile,
            name: name.filter(|n| !n.is_empty()).map(str::to_owned),
        }
    }

    /// Previews approval, retaining the effective label until the rename (0014 D16, erratum E7).
    fn approve(&mut self, al_mac: MacAddr, profile: &str, name: Option<String>) -> AdminStep {
        let Some(profile) = self.profiles.iter().position(|(name, _)| name == profile) else {
            return AdminStep::reply(AdminReply::Error(ErrorCode::UnknownProfile));
        };
        let store = self.admin_store.as_ref().expect("admin store enabled");
        if store.in_flight.is_some() {
            return AdminStep::reply(AdminReply::Error(ErrorCode::Busy));
        }
        if store.changed_on_disk {
            return AdminStep::reply(AdminReply::Error(ErrorCode::ChangedOnDisk));
        }
        let admission = self.admission.as_ref().expect("admission enabled");
        if let Some(reply) = unchanged_reply(admission.preview(al_mac, Event::Approve { profile }))
        {
            return AdminStep::reply(reply);
        }
        let name = name.or_else(|| {
            admission
                .entries()
                .find(|&(mac, _, _)| mac == al_mac)
                .and_then(|(_, name, _)| name.map(str::to_owned))
        });
        let spliced = match self.splice(admission.entries_with(Some(Overlay {
            al_mac,
            state: State::Approved { profile },
            name: name.as_deref(),
        }))) {
            Ok(spliced) => spliced,
            Err(SpliceError::TooLarge { .. }) => {
                return AdminStep::reply(AdminReply::Error(ErrorCode::TooLarge));
            }
            Err(error) => {
                tracing::warn!(%error, "could not prepare approval save");
                return AdminStep::reply(AdminReply::Error(ErrorCode::Internal));
            }
        };
        let store = self.admin_store.as_mut().expect("admin store enabled");
        AdminStep::saving(store.start(
            spliced.bytes,
            InFlight::Approve {
                al_mac,
                profile,
                name,
                dropped: spliced.dropped,
            },
        ))
    }

    /// Applies a restrictive decision immediately (0014 D15, D16, erratum E7 M9 to M11).
    fn decide(&mut self, al_mac: MacAddr, event: Event, now: Instant) -> AdminStep {
        let result = self.apply_admin_decision(al_mac, event, now);
        let frames = mem::take(&mut self.outbox);
        let mut step = if let Ok(Step::Change { warn_rotate, .. }) = result {
            if warn_rotate {
                tracing::warn!(device = %al_mac, "rotate the device's passphrases after revoking approval");
            }
            self.save_decision(warn_rotate, now)
        } else {
            AdminStep::reply(unchanged_reply(result).expect("decision did not change"))
        };
        step.frames = frames;
        step
    }

    fn save_decision(&mut self, rotate: bool, now: Instant) -> AdminStep {
        if self
            .admin_store
            .as_ref()
            .expect("admin store enabled")
            .changed_on_disk
        {
            return AdminStep::reply(AdminReply::Error(ErrorCode::SaveFailedInForce));
        }
        let admission = self.admission.as_ref().expect("admission enabled");
        match self.splice(admission.entries()) {
            Ok(spliced) => {
                let store = self.admin_store.as_mut().expect("admin store enabled");
                AdminStep::saving(store.start(
                    spliced.bytes,
                    InFlight::Decision {
                        rotate,
                        dropped: spliced.dropped,
                    },
                ))
            }
            Err(error) => {
                tracing::warn!(%error, "could not prepare decision save");
                self.retry_save(now);
                AdminStep::reply(AdminReply::Error(ErrorCode::SaveFailedInForce))
            }
        }
    }

    /// Applies an admin transition whose save is handled separately and preserves queued timeouts.
    fn apply_admin_decision(
        &mut self,
        al_mac: MacAddr,
        event: Event,
        now: Instant,
    ) -> Result<Step, AdmissionError> {
        let earlier = self
            .admission
            .as_mut()
            .expect("admission enabled")
            .take_save_request();
        let result = self
            .apply_admission(al_mac, event, now)
            .expect("admission enabled");
        let admission = self.admission.as_mut().expect("admission enabled");
        admission.take_save_request();
        if earlier {
            admission.mark_save_needed();
        }
        result
    }

    /// Handles a completed write, committing any deferred approval (0014 D15, D16, erratum E7 M8 to M11).
    pub(crate) fn save_finished(
        &mut self,
        job: SaveJob,
        result: Result<WriteOutcome, WriteError>,
        now: Instant,
    ) -> (Option<AdminReply>, Vec<Frame>) {
        let Some(store) = &mut self.admin_store else {
            tracing::warn!("save completed without an admin store");
            return (None, Vec::new());
        };
        store.source = Some(if result.is_ok() {
            job.bytes
        } else {
            job.expected
        });
        let Some(in_flight) = store.in_flight.take() else {
            tracing::warn!("save completed without an in-flight save");
            return (None, Vec::new());
        };
        match result {
            Ok(outcome) => {
                store.retry_at = None;
                self.commit_save(in_flight, outcome, now)
            }
            Err(error) => (self.save_failed(&in_flight, &error, now), Vec::new()),
        }
    }

    fn commit_save(
        &mut self,
        in_flight: InFlight,
        outcome: WriteOutcome,
        now: Instant,
    ) -> (Option<AdminReply>, Vec<Frame>) {
        let durable = matches!(outcome, WriteOutcome::Durable);
        if let WriteOutcome::NotFlushed(error) = outcome {
            tracing::warn!(%error, "reset file change may not survive a power loss");
        }
        let dropped = match &in_flight {
            InFlight::Approve { dropped, .. }
            | InFlight::Decision { dropped, .. }
            | InFlight::Internal { dropped } => dropped,
        };
        let admission = self.admission.as_mut().expect("admission enabled");
        for &al_mac in dropped {
            admission.remove_auto_rejected(al_mac);
        }
        match in_flight {
            InFlight::Approve {
                al_mac,
                profile,
                name,
                ..
            } => {
                let result = self.apply_admin_decision(al_mac, Event::Approve { profile }, now);
                let admission = self.admission.as_mut().expect("admission enabled");
                let reply = if matches!(result, Ok(Step::Change { .. })) {
                    if let Some(name) = name {
                        admission.set_name(al_mac, name);
                    }
                    AdminReply::Done(Outcome::Changed {
                        rotate: false,
                        durable,
                    })
                } else {
                    tracing::warn!(device = %al_mac, ?result, "could not apply saved approval");
                    admission.mark_save_needed();
                    AdminReply::Error(ErrorCode::Internal)
                };
                (Some(reply), mem::take(&mut self.outbox))
            }
            InFlight::Decision { rotate, .. } => (
                Some(AdminReply::Done(Outcome::Changed { rotate, durable })),
                Vec::new(),
            ),
            InFlight::Internal { .. } => (None, Vec::new()),
        }
    }

    fn save_failed(
        &mut self,
        in_flight: &InFlight,
        error: &WriteError,
        now: Instant,
    ) -> Option<AdminReply> {
        let changed = matches!(error, WriteError::ChangedOnDisk);
        if changed {
            let store = self.admin_store.as_mut().expect("admin store enabled");
            store.changed_on_disk = true;
            store.retry_at = None;
            tracing::error!("reset file changed on disk; saves are refused until restart");
        } else {
            tracing::warn!(%error, "reset file save failed");
            if !matches!(in_flight, InFlight::Approve { .. }) {
                self.retry_save(now);
            }
        }
        match in_flight {
            InFlight::Approve { .. } if changed => {
                Some(AdminReply::Error(ErrorCode::ChangedOnDisk))
            }
            InFlight::Approve { .. } => Some(AdminReply::Error(ErrorCode::SaveFailed)),
            InFlight::Decision { .. } => Some(AdminReply::Error(ErrorCode::SaveFailedInForce)),
            InFlight::Internal { .. } => None,
        }
    }

    fn retry_save(&mut self, now: Instant) {
        self.admission
            .as_mut()
            .expect("admission enabled")
            .mark_save_needed();
        self.admin_store
            .as_mut()
            .expect("admin store enabled")
            .retry_at = Some(now + SAVE_RETRY);
    }

    /// Starts a queued timeout save or retry (0014 D15, D16, erratum E7 M7, M8, M10, M11).
    pub(crate) fn poll_save(&mut self, now: Instant) -> Option<SaveJob> {
        let admission = self.admission.as_mut()?;
        let store = self.admin_store.as_mut()?;
        if store.in_flight.is_some() {
            return None;
        }
        if store.changed_on_disk {
            if admission.take_save_request() {
                tracing::warn!("reset file changed on disk; the admission change stays in memory");
            }
            return None;
        }
        if store.retry_at.is_some_and(|retry_at| now < retry_at) || !admission.take_save_request() {
            return None;
        }
        let admission = self.admission.as_ref().expect("admission enabled");
        match self.splice(admission.entries()) {
            Ok(spliced) => {
                let store = self.admin_store.as_mut().expect("admin store enabled");
                store.retry_at = None;
                Some(store.start(
                    spliced.bytes,
                    InFlight::Internal {
                        dropped: spliced.dropped,
                    },
                ))
            }
            Err(error) => {
                tracing::warn!(%error, "could not prepare internal admission save");
                self.retry_save(now);
                None
            }
        }
    }

    fn splice<'a>(
        &self,
        entries: impl Iterator<Item = (MacAddr, Option<&'a str>, State)>,
    ) -> Result<Spliced, SpliceError> {
        let source = self
            .admin_store
            .as_ref()
            .and_then(|store| store.source.as_deref())
            .expect("source available before save");
        let records: Vec<_> = entries
            .filter_map(|(al_mac, name, state)| {
                let (state, profile) = match state {
                    State::Approved { profile } => (
                        DeviceState::Approved,
                        Some(self.profiles[profile].0.as_str()),
                    ),
                    State::Rejected => (DeviceState::Rejected, None),
                    State::AutoRejected => (DeviceState::AutoRejected, None),
                    State::Discovered => return None,
                };
                Some(DeviceRecord {
                    al_mac,
                    name,
                    state,
                    profile,
                })
            })
            .collect();
        let spliced = splice_devices(source, &records)?;
        if spliced.large {
            tracing::warn!("reset file is above 3 KiB");
        }
        Ok(spliced)
    }
}

const fn admin_state(state: State) -> AdminState {
    match state {
        State::Discovered => AdminState::Discovered,
        State::Approved { .. } => AdminState::Approved,
        State::Rejected => AdminState::Rejected,
        State::AutoRejected => AdminState::AutoRejected,
    }
}

const fn unchanged_reply(result: Result<Step, AdmissionError>) -> Option<AdminReply> {
    Some(match result {
        Err(AdmissionError::Invalid(_)) => AdminReply::Error(ErrorCode::InvalidTransition),
        Err(AdmissionError::Full) => AdminReply::Error(ErrorCode::Full),
        Ok(Step::Unchanged(Already::Approved)) => AdminReply::Done(Outcome::AlreadyApproved),
        Ok(Step::Unchanged(Already::Rejected)) => AdminReply::Done(Outcome::AlreadyRejected),
        Ok(Step::Change { .. }) => return None,
    })
}

#[cfg(test)]
#[path = "admin_tests.rs"]
mod tests;
