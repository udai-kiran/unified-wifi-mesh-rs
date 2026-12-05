// SPDX-License-Identifier: Apache-2.0

//! The controller's admission gate and approval state machine (0014 D14, D15).
//!
//! Device approval is separate from the per-radio `CtrlState`. The caller supplies
//! monotonic time through `Instant` arguments.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use em_db::{Admission, DeviceEntry, DeviceState};
use em_types::MacAddr;

/// A device's approval state (0014 D15). `Discovered` lives in memory only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    /// The device made contact and is awaiting a decision.
    Discovered,
    /// An administrator approved the device.
    Approved {
        /// Index into the policy's device profiles.
        profile: usize,
    },
    /// An administrator rejected the device.
    Rejected,
    /// The discovery timeout expired.
    AutoRejected,
}

/// An approval event (0014 D15).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Event {
    /// An unknown device sent a Search.
    FirstSearch,
    /// Approve the device or change its profile.
    Approve {
        /// Index into the policy's device profiles.
        profile: usize,
    },
    /// Reject the device.
    Reject,
    /// Revoke the device's approval.
    Revoke,
    /// Remove the device's rejection record.
    Forget,
    /// The device reached its discovery deadline.
    Timeout,
}

/// What an accepted event does (0014 D15).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    /// The state changes and the caller can act on the requested effects.
    Change {
        /// The new state, or `None` when the device is forgotten.
        to: Option<State>,
        /// Whether the durable table needs saving.
        save: bool,
        /// Whether to wake the device's radio nodes, if it has any.
        wake: bool,
        /// Whether to warn that passphrases must be rotated.
        warn_rotate: bool,
    },
    /// The device already has the requested approval or rejection.
    Unchanged(Already),
}

/// The existing decision reported for an unchanged request (0014 D15).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Already {
    /// The device is already approved with the requested profile.
    Approved,
    /// The device is already rejected by an administrator.
    Rejected,
}

/// An event is disallowed in the device's current state (0014 D15).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Invalid {
    /// The device's state before the request.
    pub(crate) from: Option<State>,
    /// The disallowed event.
    pub(crate) event: Event,
}

/// Evaluate the approval transition table without changing any state (0014 D15).
pub(crate) fn transition(from: Option<State>, event: Event) -> Result<Step, Invalid> {
    let change = |to, save, wake, warn_rotate| {
        Ok(Step::Change {
            to,
            save,
            wake,
            warn_rotate,
        })
    };
    match (from, event) {
        (None, Event::FirstSearch) => change(Some(State::Discovered), false, false, false),
        (Some(State::Approved { profile: current }), Event::Approve { profile })
            if current == profile =>
        {
            Ok(Step::Unchanged(Already::Approved))
        }
        (_, Event::Approve { profile }) => {
            change(Some(State::Approved { profile }), true, true, false)
        }
        (Some(State::Rejected), Event::Reject) => Ok(Step::Unchanged(Already::Rejected)),
        (None | Some(State::Discovered | State::AutoRejected), Event::Reject) => {
            change(Some(State::Rejected), true, false, false)
        }
        (Some(State::Discovered), Event::Timeout) => {
            change(Some(State::AutoRejected), true, false, false)
        }
        (Some(State::Approved { .. }), Event::Revoke) => {
            change(Some(State::Rejected), true, true, true)
        }
        (Some(State::Rejected | State::AutoRejected), Event::Forget) => {
            change(None, true, false, false)
        }
        _ => Err(Invalid { from, event }),
    }
}

/// The most Discovered devices kept in memory; the oldest first contact is evicted (0014 D15).
pub(crate) const MAX_DISCOVERED: usize = 256;
/// The most Approved plus Rejected devices; never evicted (0014 D15 and em-db's load limit).
pub(crate) const MAX_DECIDED: usize = 256;

/// What the M1 gate decides for a device (0014 D14).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Gate {
    /// The device may receive credentials.
    Admitted {
        /// Index into the policy's device profiles.
        profile: usize,
    },
    /// The device is waiting for an administrator's decision.
    Pending,
    /// An administrator rejected the device.
    Rejected,
}

/// An admin request that failed without changing the table (0014 D15).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdmissionError {
    /// The event is disallowed in the current state.
    Invalid(Invalid),
    /// The table is at its combined limit for Approved and Rejected devices.
    Full,
}

struct Durable {
    al_mac: MacAddr,
    name: Option<String>,
    state: State,
}

/// A pending durable change to include in a save before applying it (0014 D16).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Overlay<'a> {
    /// The device whose record is replaced or appended.
    pub(crate) al_mac: MacAddr,
    /// The device's state to save.
    pub(crate) state: State,
    /// The new label, or `None` to keep the existing label if present.
    pub(crate) name: Option<&'a str>,
}

/// The controller's device approval records, in file and first-contact order (0014 D14, D15).
pub(crate) struct Admissions {
    durable: Vec<Durable>,
    discovered: VecDeque<(MacAddr, Instant)>,
    timeout: Duration,
    auto_rejected_capacity: usize,
    save_pending: bool,
}

impl Admissions {
    /// Take ownership of the loaded device records in file order (0014 D15).
    pub(crate) fn new(devices: Vec<DeviceEntry>, admission: &Admission) -> Self {
        let durable = devices
            .into_iter()
            .filter_map(|DeviceEntry { al_mac, name, state, profile }| {
                let state = match (state, profile) {
                    (DeviceState::Approved, Some(profile)) => State::Approved { profile },
                    (DeviceState::Approved, None) => {
                        tracing::warn!(device = %al_mac, "skipping approved device without a profile");
                        return None;
                    }
                    (DeviceState::Rejected, _) => State::Rejected,
                    (DeviceState::AutoRejected, _) => State::AutoRejected,
                };
                Some(Durable { al_mac, name, state })
            })
            .collect();
        Self {
            durable,
            discovered: VecDeque::new(),
            timeout: Duration::from_secs(admission.discovery_timeout_secs),
            auto_rejected_capacity: usize::from(admission.auto_rejected_capacity),
            save_pending: false,
        }
    }

    /// Look up a device's durable or in-memory state (0014 D15).
    pub(crate) fn state(&self, al_mac: MacAddr) -> Option<State> {
        self.durable
            .iter()
            .find(|device| device.al_mac == al_mac)
            .map(|device| device.state)
            .or_else(|| {
                self.discovered
                    .iter()
                    .any(|&(mac, _)| mac == al_mac)
                    .then_some(State::Discovered)
            })
    }

    /// Decide whether a device may receive credentials on M1 (0014 D14).
    pub(crate) fn gate(&self, al_mac: MacAddr) -> Gate {
        match self.state(al_mac) {
            Some(State::Approved { profile }) => Gate::Admitted { profile },
            Some(State::Rejected) => Gate::Rejected,
            Some(State::Discovered | State::AutoRejected) | None => Gate::Pending,
        }
    }

    /// Check whether an admin decision protects the device's peer model from eviction (0014 D14).
    pub(crate) fn is_decided(&self, al_mac: MacAddr) -> bool {
        is_decided(self.state(al_mac))
    }

    /// Record a Search from an unknown device and report whether it was added (0014 D15).
    ///
    /// Ignore zero and multicast AL MACs because the reset file rejects them as device keys
    /// (0014 D16, erratum E7).
    pub(crate) fn searched(&mut self, al_mac: MacAddr, now: Instant) -> bool {
        if al_mac.is_zero() || al_mac.is_multicast() {
            tracing::warn!(device = %al_mac, "ignoring a Search with a zero or multicast AL MAC");
            return false;
        }
        self.apply(al_mac, Event::FirstSearch, now).is_ok()
    }

    /// Check an approval event and the decided cap without applying it (0014 D15, D16).
    pub(crate) fn preview(&self, al_mac: MacAddr, event: Event) -> Result<Step, AdmissionError> {
        let from = self.state(al_mac);
        let step = transition(from, event).map_err(AdmissionError::Invalid)?;
        if matches!(step, Step::Change { to, .. } if is_decided(to))
            && !is_decided(from)
            && self
                .durable
                .iter()
                .filter(|device| is_decided(Some(device.state)))
                .count()
                >= MAX_DECIDED
        {
            return Err(AdmissionError::Full);
        }
        Ok(step)
    }

    /// Apply an approval event and report its effects (0014 D15).
    pub(crate) fn apply(
        &mut self,
        al_mac: MacAddr,
        event: Event,
        now: Instant,
    ) -> Result<Step, AdmissionError> {
        let step = self.preview(al_mac, event)?;
        let Step::Change { to, save, .. } = step else {
            return Ok(step);
        };

        if self.state(al_mac) == Some(State::Discovered) {
            self.discovered.retain(|&(mac, _)| mac != al_mac);
        }
        match to {
            Some(State::Discovered) => self.record_search(al_mac, now),
            Some(State::AutoRejected) => self.record_auto_rejection(al_mac),
            Some(state) => {
                if let Some(device) = self
                    .durable
                    .iter_mut()
                    .find(|device| device.al_mac == al_mac)
                {
                    device.state = state;
                } else {
                    self.durable.push(Durable {
                        al_mac,
                        name: None,
                        state,
                    });
                }
            }
            None => self.durable.retain(|device| device.al_mac != al_mac),
        }
        self.save_pending |= save;
        Ok(step)
    }

    fn record_search(&mut self, al_mac: MacAddr, now: Instant) {
        if self.discovered.len() == MAX_DISCOVERED {
            if let Some((evicted, _)) = self.discovered.pop_front() {
                tracing::info!(device = %evicted, "evicted oldest discovered device");
            }
        }
        self.discovered.push_back((al_mac, now));
        tracing::info!(device = %al_mac, "device discovered, pending approval");
    }

    fn record_auto_rejection(&mut self, al_mac: MacAddr) {
        if self.auto_rejected_capacity > 0 {
            let mut auto_rejected =
                self.durable
                    .iter()
                    .enumerate()
                    .filter_map(|(index, device)| {
                        (device.state == State::AutoRejected).then_some(index)
                    });
            if let Some(oldest) = auto_rejected.next() {
                if auto_rejected.count() + 1 >= self.auto_rejected_capacity {
                    let evicted = self.durable.remove(oldest).al_mac;
                    tracing::info!(device = %evicted, "evicted oldest auto-rejected device");
                }
            }
            self.durable.push(Durable {
                al_mac,
                name: None,
                state: State::AutoRejected,
            });
        }
        tracing::info!(
            device = %al_mac,
            "device auto-rejected: no approval before the discovery timeout"
        );
    }

    /// Apply due discovery timeouts and return their MACs in first-contact order (0014 D15).
    pub(crate) fn tick(&mut self, now: Instant) -> Vec<MacAddr> {
        let mut due: Vec<_> = self
            .discovered
            .iter()
            .filter_map(|&(mac, contact)| {
                contact
                    .checked_add(self.timeout)
                    .filter(|&due| due <= now)
                    .map(|_| mac)
            })
            .collect();
        due.retain(|&mac| {
            if let Err(error) = self.apply(mac, Event::Timeout, now) {
                tracing::warn!(device = %mac, ?error, "discovery timeout not applied");
                return false;
            }
            true
        });
        due
    }

    /// Return the earliest representable discovery deadline (0014 D15).
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        self.discovered
            .iter()
            .filter_map(|&(_, contact)| contact.checked_add(self.timeout))
            .min()
    }

    /// Return and clear the pending durable save request (0014 D15).
    pub(crate) fn take_save_request(&mut self) -> bool {
        std::mem::take(&mut self.save_pending)
    }

    /// Queue another attempt after a failed save (0014 D16).
    pub(crate) fn mark_save_needed(&mut self) {
        self.save_pending = true;
    }

    /// Iterate over discovered devices in first-contact order (0014 D15).
    pub(crate) fn discovered(&self) -> impl Iterator<Item = MacAddr> + '_ {
        self.discovered.iter().map(|&(al_mac, _)| al_mac)
    }

    /// Iterate over the durable records in file order (0014 D15).
    pub(crate) fn entries(&self) -> impl Iterator<Item = (MacAddr, Option<&str>, State)> {
        self.entries_with(None)
    }

    /// Iterate over durable records in file order with a pending change applied for the save
    /// (0014 D15, D16).
    pub(crate) fn entries_with<'a>(
        &'a self,
        overlay: Option<Overlay<'a>>,
    ) -> impl Iterator<Item = (MacAddr, Option<&'a str>, State)> + 'a {
        let overlay = overlay.filter(|pending| pending.state != State::Discovered);
        let appended = overlay.filter(|pending| {
            !self
                .durable
                .iter()
                .any(|device| device.al_mac == pending.al_mac)
        });
        self.durable
            .iter()
            .map(move |device| {
                let name = device.name.as_deref();
                match overlay {
                    Some(pending) if pending.al_mac == device.al_mac => {
                        (device.al_mac, pending.name.or(name), pending.state)
                    }
                    _ => (device.al_mac, name, device.state),
                }
            })
            .chain(appended.map(|pending| (pending.al_mac, pending.name, pending.state)))
    }

    /// Set the label on an existing durable record as part of the caller's save (0014 D16).
    pub(crate) fn set_name(&mut self, al_mac: MacAddr, name: String) -> bool {
        let Some(device) = self
            .durable
            .iter_mut()
            .find(|device| device.al_mac == al_mac)
        else {
            return false;
        };
        device.name = Some(name);
        true
    }

    /// Drop an auto-rejection removed by the save's byte budget (0014 D15, D16).
    pub(crate) fn remove_auto_rejected(&mut self, al_mac: MacAddr) -> bool {
        let Some(index) = self
            .durable
            .iter()
            .position(|device| device.al_mac == al_mac && device.state == State::AutoRejected)
        else {
            return false;
        };
        self.durable.remove(index);
        true
    }
}

fn is_decided(state: Option<State>) -> bool {
    matches!(state, Some(State::Approved { .. } | State::Rejected))
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    reason = "0016 U27: unit tests read the real clock once, for the fixed start"
)]
mod tests {
    use super::*;

    const TIMEOUT: Duration = Duration::from_secs(10);

    fn mac(index: u16) -> MacAddr {
        let [high, low] = index.to_be_bytes();
        MacAddr::new([2, 0, 0, 0, high, low])
    }

    fn table(devices: Vec<DeviceEntry>, auto_rejected_capacity: u16) -> Admissions {
        Admissions::new(
            devices,
            &Admission {
                discovery_timeout_secs: TIMEOUT.as_secs(),
                auto_rejected_capacity,
                shared_with_upstream: true,
                admin_uid: None,
                admin_group: None,
            },
        )
    }

    fn device(index: u16, state: DeviceState, profile: Option<usize>) -> DeviceEntry {
        DeviceEntry {
            al_mac: mac(index),
            name: Some(format!("device {index}")),
            state,
            profile,
        }
    }

    #[test]
    fn transition_table() {
        use Event::{Approve, FirstSearch, Forget, Reject, Revoke, Timeout};
        use State::{Approved, AutoRejected, Discovered, Rejected};

        let change = |to, save, wake, warn_rotate| Step::Change {
            to,
            save,
            wake,
            warn_rotate,
        };
        let request_zero = Approve { profile: 0 };
        let request_one = Approve { profile: 1 };
        let approved_zero = Some(Approved { profile: 0 });
        let approved_one = Some(Approved { profile: 1 });
        let discovered = Some(Discovered);
        let rejected = Some(Rejected);
        let auto_rejected = Some(AutoRejected);
        let request_zero_step = change(approved_zero, true, true, false);
        let request_one_step = change(approved_one, true, true, false);
        let reject_step = change(rejected, true, false, false);
        let forget_step = change(None, true, false, false);

        let allowed = [
            (None, FirstSearch, change(discovered, false, false, false)),
            (None, request_zero, request_zero_step),
            (None, request_one, request_one_step),
            (None, Reject, reject_step),
            (discovered, request_zero, request_zero_step),
            (discovered, request_one, request_one_step),
            (discovered, Reject, reject_step),
            (
                discovered,
                Timeout,
                change(auto_rejected, true, false, false),
            ),
            (auto_rejected, request_zero, request_zero_step),
            (auto_rejected, request_one, request_one_step),
            (auto_rejected, Reject, reject_step),
            (rejected, request_zero, request_zero_step),
            (rejected, request_one, request_one_step),
            (approved_zero, request_one, request_one_step),
            (
                approved_zero,
                request_zero,
                Step::Unchanged(Already::Approved),
            ),
            (approved_zero, Revoke, change(rejected, true, true, true)),
            (rejected, Reject, Step::Unchanged(Already::Rejected)),
            (rejected, Forget, forget_step),
            (auto_rejected, Forget, forget_step),
        ];
        for (from, event, step) in allowed {
            assert_eq!(transition(from, event), Ok(step), "{from:?} + {event:?}");
        }
        for from in [None, discovered, approved_zero, rejected, auto_rejected] {
            for event in [
                FirstSearch,
                request_zero,
                request_one,
                Reject,
                Revoke,
                Forget,
                Timeout,
            ] {
                let expected = allowed
                    .iter()
                    .find(|&&(state, candidate, _)| state == from && candidate == event)
                    .map_or(Err(Invalid { from, event }), |&(_, _, step)| Ok(step));
                assert_eq!(transition(from, event), expected, "{from:?} + {event:?}");
            }
        }
    }

    #[test]
    fn preview_matches_apply_for_every_state_and_event() {
        let now = Instant::now();
        let events = [
            Event::FirstSearch,
            Event::Approve { profile: 0 },
            Event::Approve { profile: 1 },
            Event::Reject,
            Event::Revoke,
            Event::Forget,
            Event::Timeout,
        ];
        let entries = [
            (mac(1), Some("device 1"), State::Approved { profile: 0 }),
            (mac(2), Some("device 2"), State::Rejected),
            (mac(3), Some("device 3"), State::AutoRejected),
        ];
        for (al_mac, from) in entries
            .map(|(al_mac, _, state)| (al_mac, Some(state)))
            .into_iter()
            .chain([(mac(4), Some(State::Discovered)), (mac(5), None)])
        {
            for event in events {
                let mut admissions = table(
                    vec![
                        device(1, DeviceState::Approved, Some(0)),
                        device(2, DeviceState::Rejected, None),
                        device(3, DeviceState::AutoRejected, None),
                    ],
                    2,
                );
                assert!(admissions.searched(mac(4), now));
                let preview = admissions.preview(al_mac, event);
                assert_eq!(admissions.state(al_mac), from);
                assert!(admissions.entries().eq(entries));
                assert!(!admissions.take_save_request());

                admissions.mark_save_needed();
                assert_eq!(admissions.preview(al_mac, event), preview);
                assert!(admissions.take_save_request());
                assert_eq!(admissions.next_deadline(), Some(now + TIMEOUT));
                assert_eq!(
                    admissions.apply(al_mac, event, now),
                    preview,
                    "{from:?} + {event:?}"
                );
            }
        }
    }

    #[test]
    fn entries_with_replaces_a_durable_record_in_place() {
        let admissions = table(
            vec![
                device(1, DeviceState::Rejected, None),
                device(2, DeviceState::AutoRejected, None),
                device(3, DeviceState::Rejected, None),
            ],
            2,
        );
        let label = String::from("new label");
        for (name, expected) in [(Some(label.as_str()), "new label"), (None, "device 2")] {
            let overlay = Overlay {
                al_mac: mac(2),
                state: State::Approved { profile: 0 },
                name,
            };
            assert!(admissions.entries_with(Some(overlay)).eq([
                (mac(1), Some("device 1"), State::Rejected),
                (mac(2), Some(expected), State::Approved { profile: 0 }),
                (mac(3), Some("device 3"), State::Rejected),
            ]));
        }
        assert_eq!(admissions.state(mac(2)), Some(State::AutoRejected));
        assert!(admissions.entries_with(None).eq(admissions.entries()));
    }

    #[test]
    fn entries_with_appends_an_unknown_or_discovered_mac() {
        let mut admissions = table(vec![device(1, DeviceState::Rejected, None)], 2);
        assert!(admissions.searched(mac(2), Instant::now()));
        assert!(
            admissions
                .entries_with(None)
                .eq([(mac(1), Some("device 1"), State::Rejected)])
        );

        for al_mac in [mac(2), mac(3)] {
            let overlay = Overlay {
                al_mac,
                state: State::Approved { profile: 0 },
                name: Some("pending label"),
            };
            assert!(admissions.entries_with(Some(overlay)).eq([
                (mac(1), Some("device 1"), State::Rejected),
                (
                    al_mac,
                    Some("pending label"),
                    State::Approved { profile: 0 }
                ),
            ]));
        }
        assert_eq!(admissions.state(mac(2)), Some(State::Discovered));
        assert_eq!(admissions.state(mac(3)), None);
    }

    #[test]
    fn set_name_updates_only_durable_records_without_requesting_a_save() {
        let mut admissions = table(vec![device(1, DeviceState::Rejected, None)], 2);
        assert!(admissions.searched(mac(2), Instant::now()));
        assert!(admissions.set_name(mac(1), String::from("new label")));
        assert!(!admissions.set_name(mac(2), String::from("discovered")));
        assert!(!admissions.set_name(mac(3), String::from("unknown")));
        assert!(
            admissions
                .entries()
                .eq([(mac(1), Some("new label"), State::Rejected)])
        );
        assert_eq!(admissions.state(mac(2)), Some(State::Discovered));
        assert_eq!(admissions.state(mac(3)), None);
        assert!(!admissions.take_save_request());
    }

    #[test]
    fn remove_auto_rejected_preserves_admin_decisions_and_save_request() {
        let mut admissions = table(
            vec![
                device(1, DeviceState::Approved, Some(0)),
                device(2, DeviceState::AutoRejected, None),
                device(3, DeviceState::Rejected, None),
            ],
            2,
        );
        assert!(!admissions.remove_auto_rejected(mac(1)));
        assert!(!admissions.remove_auto_rejected(mac(3)));
        assert!(!admissions.remove_auto_rejected(mac(4)));
        assert!(admissions.remove_auto_rejected(mac(2)));
        assert!(!admissions.remove_auto_rejected(mac(2)));
        assert_eq!(admissions.state(mac(2)), None);
        assert!(admissions.entries().eq([
            (mac(1), Some("device 1"), State::Approved { profile: 0 }),
            (mac(3), Some("device 3"), State::Rejected),
        ]));
        assert!(!admissions.take_save_request());
    }

    #[test]
    fn mark_save_needed_requests_one_save() {
        let mut admissions = table(Vec::new(), 2);
        admissions.mark_save_needed();
        assert!(admissions.take_save_request());
        assert!(!admissions.take_save_request());
    }

    #[test]
    fn searched_preserves_first_contact() {
        let first = Instant::now();
        let mut admissions = table(Vec::new(), 2);
        assert!(admissions.searched(mac(1), first));
        assert_eq!(admissions.state(mac(1)), Some(State::Discovered));
        assert!(admissions.entries().next().is_none());
        assert!(!admissions.take_save_request());
        assert!(!admissions.searched(mac(1), first + Duration::from_secs(1)));
        assert_eq!(admissions.tick(first + TIMEOUT), [mac(1)]);
        assert_eq!(admissions.state(mac(1)), Some(State::AutoRejected));
    }

    #[test]
    fn searched_ignores_zero_and_multicast_al_macs() {
        let now = Instant::now();
        let mut admissions = table(Vec::new(), 2);
        let multicast = MacAddr::new([0x01, 0x00, 0x5e, 0x00, 0x00, 0x01]);

        for al_mac in [MacAddr::ZERO, multicast] {
            assert!(!admissions.searched(al_mac, now), "accepted {al_mac}");
            assert_eq!(admissions.state(al_mac), None);
        }
        assert!(admissions.discovered().next().is_none());
        assert_eq!(admissions.tick(now + TIMEOUT + Duration::from_secs(1)), []);
        assert!(!admissions.take_save_request());
    }

    #[test]
    fn discovered_capacity_evicts_oldest_first_contact() {
        let now = Instant::now();
        let mut admissions = table(Vec::new(), 2);
        for index in 1..=257 {
            assert!(admissions.searched(mac(index), now));
        }
        assert_eq!(admissions.state(mac(1)), None);
        for index in 2..=257 {
            assert_eq!(admissions.state(mac(index)), Some(State::Discovered));
        }
        assert!(!admissions.take_save_request());
    }

    #[test]
    fn tick_uses_exact_deadline_and_requests_one_save() {
        let first = Instant::now();
        let deadline = first + TIMEOUT;
        let mut admissions = table(Vec::new(), 2);
        assert_eq!(admissions.next_deadline(), None);
        assert!(admissions.searched(mac(1), first));
        assert_eq!(admissions.next_deadline(), Some(deadline));
        let just_before = deadline.checked_sub(Duration::from_nanos(1)).unwrap();
        assert_eq!(admissions.tick(just_before), []);
        assert!(!admissions.take_save_request());
        assert_eq!(admissions.tick(deadline), [mac(1)]);
        assert_eq!(admissions.state(mac(1)), Some(State::AutoRejected));
        assert!(admissions.take_save_request());
        assert!(!admissions.take_save_request());
        assert_eq!(admissions.next_deadline(), None);
    }

    #[test]
    fn tick_skips_unrepresentable_deadlines() {
        let first = Instant::now();
        let mut admissions = table(Vec::new(), 2);
        admissions.timeout = Duration::MAX;
        assert!(admissions.searched(mac(1), first));
        assert_eq!(admissions.next_deadline(), None);
        assert_eq!(admissions.tick(first), []);
        assert_eq!(admissions.state(mac(1)), Some(State::Discovered));
    }

    #[test]
    fn auto_rejected_capacity_preserves_admin_decisions() {
        let first = Instant::now();
        let mut admissions = table(
            vec![
                device(1, DeviceState::Approved, Some(0)),
                device(2, DeviceState::Rejected, None),
            ],
            2,
        );
        for index in [5, 4, 3] {
            assert!(admissions.searched(mac(index), first));
        }
        assert_eq!(admissions.tick(first + TIMEOUT), [mac(5), mac(4), mac(3)]);
        assert_eq!(admissions.state(mac(5)), None);
        assert!(admissions.entries().eq([
            (mac(1), Some("device 1"), State::Approved { profile: 0 }),
            (mac(2), Some("device 2"), State::Rejected),
            (mac(4), None, State::AutoRejected),
            (mac(3), None, State::AutoRejected),
        ]));
    }

    #[test]
    fn gate_and_eviction_protection_cover_all_states() {
        let first = Instant::now();
        let mut admissions = table(
            vec![
                device(1, DeviceState::Approved, Some(3)),
                device(2, DeviceState::Rejected, None),
                device(3, DeviceState::AutoRejected, None),
            ],
            2,
        );
        assert!(admissions.searched(mac(4), first));
        for (index, gate, decided) in [
            (1, Gate::Admitted { profile: 3 }, true),
            (2, Gate::Rejected, true),
            (3, Gate::Pending, false),
            (4, Gate::Pending, false),
            (5, Gate::Pending, false),
        ] {
            assert_eq!(admissions.gate(mac(index)), gate);
            assert_eq!(admissions.is_decided(mac(index)), decided);
        }
    }

    #[test]
    fn approving_discovered_appends_a_durable_entry() {
        let now = Instant::now();
        let mut admissions = table(vec![device(1, DeviceState::Rejected, None)], 2);
        assert!(admissions.searched(mac(2), now));
        assert_eq!(
            admissions.apply(mac(2), Event::Approve { profile: 1 }, now),
            Ok(Step::Change {
                to: Some(State::Approved { profile: 1 }),
                save: true,
                wake: true,
                warn_rotate: false,
            })
        );
        assert_eq!(admissions.next_deadline(), None);
        assert!(admissions.entries().eq([
            (mac(1), Some("device 1"), State::Rejected),
            (mac(2), None, State::Approved { profile: 1 }),
        ]));
        assert!(admissions.take_save_request());
    }

    #[test]
    fn apply_preserves_loaded_name_and_position_and_supports_revoke_and_forget() {
        let now = Instant::now();
        let mut admissions = table(
            vec![
                device(1, DeviceState::Approved, Some(0)),
                device(2, DeviceState::AutoRejected, None),
                device(3, DeviceState::Rejected, None),
            ],
            2,
        );
        assert!(
            admissions
                .apply(mac(2), Event::Approve { profile: 1 }, now)
                .is_ok()
        );
        assert!(admissions.entries().eq([
            (mac(1), Some("device 1"), State::Approved { profile: 0 }),
            (mac(2), Some("device 2"), State::Approved { profile: 1 }),
            (mac(3), Some("device 3"), State::Rejected),
        ]));
        assert_eq!(
            admissions.apply(mac(2), Event::Revoke, now),
            Ok(Step::Change {
                to: Some(State::Rejected),
                save: true,
                wake: true,
                warn_rotate: true,
            })
        );
        assert!(admissions.apply(mac(2), Event::Forget, now).is_ok());
        assert_eq!(admissions.state(mac(2)), None);
        assert!(admissions.entries().eq([
            (mac(1), Some("device 1"), State::Approved { profile: 0 }),
            (mac(3), Some("device 3"), State::Rejected),
        ]));
    }

    #[test]
    fn invalid_event_preserves_state_and_save_request() {
        let now = Instant::now();
        let mut admissions = table(Vec::new(), 2);
        assert!(admissions.searched(mac(1), now));
        let invalid = Err(AdmissionError::Invalid(Invalid {
            from: Some(State::Discovered),
            event: Event::Forget,
        }));
        assert_eq!(admissions.apply(mac(1), Event::Forget, now), invalid);
        assert_eq!(admissions.state(mac(1)), Some(State::Discovered));
        assert_eq!(admissions.next_deadline(), Some(now + TIMEOUT));
        assert!(!admissions.take_save_request());

        assert!(admissions.apply(mac(2), Event::Reject, now).is_ok());
        assert_eq!(admissions.apply(mac(1), Event::Forget, now), invalid);
        assert!(admissions.take_save_request());
    }

    #[test]
    fn full_decided_table_allows_existing_decisions_to_change() {
        let now = Instant::now();
        let mut devices: Vec<_> = (1..=255)
            .map(|index| device(index, DeviceState::Rejected, None))
            .collect();
        devices.push(device(256, DeviceState::Approved, Some(0)));
        let mut admissions = table(devices, 2);
        assert_eq!(
            admissions.apply(mac(257), Event::Approve { profile: 0 }, now),
            Err(AdmissionError::Full)
        );
        assert_eq!(admissions.state(mac(257)), None);
        assert!(!admissions.take_save_request());
        assert!(
            admissions
                .apply(mac(256), Event::Approve { profile: 1 }, now)
                .is_ok()
        );
        assert_eq!(
            admissions.state(mac(256)),
            Some(State::Approved { profile: 1 })
        );
        assert_eq!(admissions.entries().count(), MAX_DECIDED);
        assert!(admissions.take_save_request());
    }

    #[test]
    fn new_skips_approved_entries_missing_a_profile() {
        let mut admissions = table(
            vec![
                device(1, DeviceState::Approved, None),
                device(2, DeviceState::Approved, Some(0)),
            ],
            2,
        );
        assert_eq!(admissions.state(mac(1)), None);
        assert!(admissions.entries().eq([(
            mac(2),
            Some("device 2"),
            State::Approved { profile: 0 }
        ),]));
        assert!(!admissions.take_save_request());
    }

    #[test]
    fn timeout_at_capacity_evicts_the_loaded_auto_rejection_first() {
        let now = Instant::now();
        let mut admissions = table(vec![device(3, DeviceState::AutoRejected, None)], 2);
        assert!(admissions.searched(mac(1), now));
        assert_eq!(admissions.tick(now + TIMEOUT), [mac(1)]);
        assert_eq!(admissions.state(mac(3)), Some(State::AutoRejected));

        assert!(admissions.searched(mac(2), now + TIMEOUT));
        assert_eq!(admissions.tick(now + 2 * TIMEOUT), [mac(2)]);
        assert_eq!(admissions.state(mac(3)), None);
        assert!(admissions.entries().eq([
            (mac(1), None, State::AutoRejected),
            (mac(2), None, State::AutoRejected),
        ]));
    }

    #[test]
    fn rejecting_a_new_mac_at_the_decided_cap_preserves_entries_and_save_request() {
        let now = Instant::now();
        let limit = u16::try_from(MAX_DECIDED).unwrap();
        let devices = (1..=limit)
            .map(|index| device(index, DeviceState::Rejected, None))
            .collect();
        let mut admissions = table(devices, 2);
        let entries: Vec<_> = admissions
            .entries()
            .map(|(mac, name, state)| (mac, name.map(str::to_owned), state))
            .collect();
        assert!(!admissions.take_save_request());

        let al_mac = mac(limit + 1);
        let preview = admissions.preview(al_mac, Event::Reject);
        assert_eq!(preview, Err(AdmissionError::Full));
        assert_eq!(admissions.state(al_mac), None);
        assert!(!admissions.take_save_request());
        assert_eq!(admissions.apply(al_mac, Event::Reject, now), preview);
        assert!(
            admissions.entries().eq(entries
                .iter()
                .map(|(mac, name, state)| { (*mac, name.as_deref(), *state) }))
        );
        assert!(!admissions.take_save_request());
    }
}
