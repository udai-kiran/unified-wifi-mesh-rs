// SPDX-License-Identifier: Apache-2.0

//! The per-device Renew retry episode (note 0014 D17, D18): one scheduler for the 40 s `em_config` cancel and the
//! admin wakes.

use std::time::{Duration, Instant};

use em_cmd::NodeKey;
use em_core::CtrlState;
use em_crypto::rand::RandomSource;
use em_types::MacAddr;

use crate::CtrlCore;
use crate::admission::{AdmissionError, Event, Step};

/// The Renews one episode sends, the first included (`EM_MAX_RENEW_TX_THRESH`, `ba4180b:inc/em_base.h:115`).
pub(crate) const MAX_RENEW_TX: u8 = 5;
/// The time between two Renews of an episode, and from the fifth to the give-up.
pub(crate) const RENEW_INTERVAL: Duration = Duration::from_secs(1);

/// The longest an admin decision's wake waits for the device to settle (0014 erratum E10):
/// the agent's `cfg_renew` and `onewifi_cb` limits (each restarts after more than 10 s) and a margin.
pub(crate) const WAKE_DEFER_LIMIT: Duration = Duration::from_secs(25);

/// An admin decision's wake waiting for its device to settle (0014 erratum E10).
#[derive(Debug, Clone, Copy)]
pub(crate) struct DeferredWake {
    /// When the wake starts even if the device has not settled.
    pub(crate) due: Instant,
    /// Whether a Topology Response that answers a Query sent since the agent's last M2 and parses
    /// fully arrived since the deferral (accepted or rejected by D6). A heuristic: the agent
    /// normally answers only after its WSC exchange. Cleared by each M2 hand-off to the agent.
    pub(crate) answered: bool,
}

/// A radio of the episode that has not yet sent a fresh M1.
#[derive(Debug, Clone, Copy)]
pub(crate) struct WaitingRadio {
    /// The radio.
    pub(crate) key: NodeKey,
    /// The CMDU message ID and enrollee nonce of the last M1 answered for it before the start,
    /// if recorded (0014 D6, E6).
    pub(crate) stale_m1: Option<(u16, [u8; 16])>,
}

/// The Renew retry episode of one device (0014 D17, D18).
#[derive(Debug)]
pub(crate) struct Wake {
    /// Renews sent so far, the first included.
    pub(crate) sent: u8,
    /// When the episode started; a second start at the same instant does nothing.
    pub(crate) started: Instant,
    /// When the next Renew goes out or, after the fifth, when the episode gives up.
    pub(crate) due: Instant,
    /// The device's radios that have not sent a fresh M1 since the start, in node order, each
    /// with the CMDU message ID and nonce of its last answered M1 before the start, if recorded.
    pub(crate) waiting: Vec<WaitingRadio>,
}

impl<R: RandomSource> CtrlCore<R> {
    /// Starts a device's Renew retry episode and sends its first Renew if registered.
    ///
    /// Upstream retries (`em_configuration.cpp:850-938,6865-6866`) up to
    /// `EM_MAX_RENEW_TX_THRESH` (`inc/em_base.h:115`).
    ///
    /// intentional-difference:renew-retry-counter-per-episode. Upstream carries the count
    /// from one episode to the next and clears it only at the threshold and in the
    /// `cfg_renew` cancel hook (`em_configuration.cpp:935-938`, `em_orch_ctrl.cpp:171-175,
    /// 418-420`), so a later cancel could start with a spent budget (R1). Each device
    /// episode starts with a fresh budget.
    ///
    /// intentional-difference:renew-retry-without-cfg-renew-command. Upstream sends the
    /// retries only while a `cfg_renew` command is in progress (`em.cpp:546-559`), which a
    /// 10 s type-wide cancel ends (`em_orch_ctrl.cpp:157-163`). The controller has no such
    /// command; the device's episode sends them on its own deadline (R2).
    ///
    /// intentional-difference:renew-retry-per-device. Upstream counts Renews per radio node
    /// (`m_renew_tx_cnt`, `ba4180b:src/em/config/em_configuration.cpp:850-939`) and names the
    /// radio's band; the port's agent renews every radio on any Renew (0014 D17, E5), so the
    /// controller keeps one episode per device, which stops when every radio of the device has
    /// sent a fresh M1 since the start or after five Renews. A new start replaces a running
    /// episode; admin decisions wait for it instead (`apply_admission`, erratum E10).
    /// Each Renew carries the band of the first radio still waiting.
    ///
    /// A radio stops waiting when its M1 is answered through the radio flow, unless it carries
    /// both the CMDU message ID and the enrollee nonce of the last M1 answered before the start
    /// (a delayed copy; 0014 E6). Upstream's agent reuses its nonce in every M1
    /// (`ba4180b:src/em/em.cpp:3231`), so the nonce alone cannot tell a renewed M1 from a copy.
    pub(crate) fn start_wake(&mut self, agent_al: MacAddr, now: Instant) {
        if self
            .wakes
            .get(&agent_al)
            .is_some_and(|wake| wake.started == now)
        {
            return;
        }
        let radios = self.nodes.radios_of(agent_al);
        if radios.is_empty() {
            self.wakes.remove(&agent_al);
            tracing::debug!(agent = %agent_al, "renew not started: the device has no radio nodes");
            return;
        }
        let waiting = radios
            .into_iter()
            .map(|key| WaitingRadio {
                key,
                stale_m1: self.sent_m2.get(&key).map(|m2| (m2.m1_mid, m2.nonce)),
            })
            .collect();
        self.wakes.insert(
            agent_al,
            Wake {
                sent: 0,
                started: now,
                due: now,
                waiting,
            },
        );
        if self.registered {
            self.send_wake_renew(agent_al, now);
        } else {
            tracing::debug!(agent = %agent_al, "wake waits for registration");
        }
    }

    /// Starts the episode of the radio's owner in response to an orchestrator request.
    pub(crate) fn start_wake_for_radio(&mut self, radio: NodeKey, now: Instant) {
        let Some(link) = self.nodes.links.get(&radio) else {
            tracing::warn!(radio = %radio.mac, "renew not started: the radio has no owner");
            return;
        };
        self.start_wake(link.agent_al, now);
    }

    /// Retries or ends each device episode whose deadline is due.
    pub(crate) fn wake_tick(&mut self, now: Instant) {
        let due_agents: Vec<MacAddr> = self
            .wakes
            .iter()
            .filter(|(_, wake)| wake.due <= now)
            .map(|(&agent, _)| agent)
            .collect();
        for agent in due_agents {
            let wake = &self.wakes[&agent];
            if wake.sent >= MAX_RENEW_TX {
                let radios: Vec<MacAddr> = wake.waiting.iter().map(|radio| radio.key.mac).collect();
                tracing::warn!(%agent, ?radios, "wake stopped after five Renews; these radios never answered");
                self.wakes.remove(&agent);
            } else if self.registered {
                self.send_wake_renew(agent, now);
            }
        }
    }

    /// The next deadline at which a device episode can retry or give up.
    pub(crate) fn wake_deadline(&self) -> Option<Instant> {
        self.wakes
            .iter()
            .filter(|(_, wake)| self.registered || wake.sent >= MAX_RENEW_TX)
            .map(|(_, wake)| wake.due)
            .min()
    }

    /// Marks a radio answered after a successful M2 hand-off through its radio flow.
    pub(crate) fn wake_answered(
        &mut self,
        agent_al: MacAddr,
        radio: NodeKey,
        m1_mid: u16,
        nonce: [u8; 16],
    ) {
        if let Some(wake) = self.wakes.get_mut(&agent_al) {
            wake.waiting.retain(|entry| {
                if entry.key != radio {
                    return true;
                }
                if entry.stale_m1 == Some((m1_mid, nonce)) {
                    tracing::info!(agent = %agent_al, radio = %radio.mac, "wake: an M1 from before the wake does not count");
                    return true;
                }
                false
            });
            if wake.waiting.is_empty() {
                self.wakes.remove(&agent_al);
                tracing::info!(agent = %agent_al, "wake complete: every radio sent a fresh M1");
            }
        }
    }

    /// Removes a moved or evicted radio from every episode that was waiting for it.
    pub(crate) fn wake_forget_radio(&mut self, radio: NodeKey) {
        let agents: Vec<MacAddr> = self
            .wakes
            .iter()
            .filter(|(_, wake)| wake.waiting.iter().any(|entry| entry.key == radio))
            .map(|(&agent, _)| agent)
            .collect();
        for agent in agents {
            let wake = self.wakes.get_mut(&agent).expect("episode exists");
            wake.waiting.retain(|entry| entry.key != radio);
            if wake.waiting.is_empty() {
                self.wakes.remove(&agent);
                tracing::debug!(%agent, "wake stopped: no waiting radios remain after move or eviction");
            }
        }
    }

    fn send_wake_renew(&mut self, agent_al: MacAddr, now: Instant) {
        let wake = self.wakes.get_mut(&agent_al).expect("episode exists");
        let band = wake
            .waiting
            .iter()
            .find_map(|entry| self.nodes.table.get(entry.key).and_then(|node| node.band));
        wake.sent += 1;
        wake.due = now + RENEW_INTERVAL;
        if let Some(band) = band {
            self.send_renew(agent_al, band);
        } else {
            tracing::warn!(agent = %agent_al, "renew not sent: no waiting radio has a band");
        }
    }

    /// Whether any device radio is exchanging WSC messages or synchronizing topology.
    fn radios_in_flux(&self, agent_al: MacAddr) -> bool {
        self.nodes.radios_of(agent_al).into_iter().any(|radio| {
            matches!(
                self.nodes.state(radio),
                Some(CtrlState::WscM1Pending | CtrlState::WscM2Sent | CtrlState::TopoSyncPending)
            )
        })
    }

    /// Whether a running wake or a radio's state indicates the device is still settling.
    fn device_settling(&self, agent_al: MacAddr) -> bool {
        self.wakes.contains_key(&agent_al) || self.radios_in_flux(agent_al)
    }

    /// Starts deferred wakes in device order once ready or at their time limit.
    pub(crate) fn start_settled_wakes(&mut self, now: Instant) {
        let ready: Vec<_> = self
            .deferred_wakes
            .iter()
            .filter_map(|(agent, entry)| {
                if entry.due <= now {
                    Some((*agent, "time limit"))
                } else if !self.wakes.contains_key(agent)
                    && (entry.answered || !self.radios_in_flux(*agent))
                {
                    Some((*agent, "device settled"))
                } else {
                    None
                }
            })
            .collect();
        for (agent, reason) in ready {
            self.deferred_wakes.remove(&agent);
            tracing::info!(device = %agent, reason, "deferred wake started");
            self.start_wake(agent, now);
        }
    }

    /// Records that a current Topology Query was answered during the deferral.
    pub(crate) fn deferred_wake_answered(&mut self, agent_al: MacAddr) {
        if let Some(entry) = self.deferred_wakes.get_mut(&agent_al) {
            entry.answered = true;
        }
    }

    /// Clears the agent's deferred wake answer after every M2 hand-off to the agent, both the
    /// radio flow's and the stateless Tear Down. An answer describes the configuration before
    /// that M2 (0014 erratum E10).
    pub(crate) fn deferred_wake_m2_sent(&mut self, agent_al: MacAddr) {
        if let Some(entry) = self.deferred_wakes.get_mut(&agent_al) {
            entry.answered = false;
        }
    }

    /// Returns the earliest time limit among deferred wakes.
    pub(crate) fn deferred_wake_deadline(&self) -> Option<Instant> {
        self.deferred_wakes.iter().map(|(_, entry)| entry.due).min()
    }

    /// Marks the SSIDs of each radio's last M2 as no longer expected after an admin decision
    /// (0014 D6, erratum E10). The M1 message ID and nonce stay: they are the wake's stale-M1
    /// baseline (`start_wake`). Until a new M2 to the radio records its list, the Topology
    /// check rejects a Response that still reports one of the old SSIDs.
    fn forget_expected_ssids(&mut self, al_mac: MacAddr) {
        for radio in self.nodes.radios_of(al_mac) {
            if let Some(m2) = self.sent_m2.get_mut(&radio) {
                m2.ssids = Vec::new();
            }
        }
    }

    /// Applies an admin decision and wakes the device when the transition asks for it
    /// (0014 D15, D17). The admin requests call it (Stage 3 brief 7): an approve only
    /// after its save, a revoke or reject at once (D16).
    /// Before the wake, the SSIDs each radio's last M2 carried stop being expected (erratum E10).
    /// The wake starts at once when the device is settled: no running episode and no radio in
    /// `wsc_m1_pending`, `wsc_m2_sent` or `topo_sync_pending`. Otherwise it is deferred until the
    /// device settles, a Topology Response answering a current Query arrives, or `WAKE_DEFER_LIMIT`
    /// passes. A later decision while one is deferred restarts the deferral with a new deadline
    /// and no answer. A running episode is not replaced by an admin decision, except at the
    /// time limit, when the deferred wake's `start_wake` replaces it (erratum E10).
    /// Admin wakes have no upstream counterpart (0014 D16, D17).
    pub(crate) fn apply_admission(
        &mut self,
        al_mac: MacAddr,
        event: Event,
        now: Instant,
    ) -> Option<Result<Step, AdmissionError>> {
        let result = self.admission.as_mut()?.apply(al_mac, event, now);
        if matches!(result, Ok(Step::Change { wake: true, .. })) {
            self.forget_expected_ssids(al_mac);
            if self.nodes.radios_of(al_mac).is_empty() {
                tracing::info!(device = %al_mac, "no radio nodes to wake");
            } else if self.device_settling(al_mac) {
                let _ = self.deferred_wakes.insert(
                    al_mac,
                    DeferredWake {
                        due: now + WAKE_DEFER_LIMIT,
                        answered: false,
                    },
                );
                tracing::info!(device = %al_mac, "wake deferred: the device is still settling");
            } else {
                self.start_wake(al_mac, now);
            }
        }
        Some(result)
    }
}
