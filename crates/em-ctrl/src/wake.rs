// SPDX-License-Identifier: Apache-2.0

//! The per-device Renew retry episode (note 0014 D17, D18): one scheduler for the 40 s `em_config` cancel and the
//! admin wakes.

use std::time::{Duration, Instant};

use em_cmd::NodeKey;
use em_crypto::rand::RandomSource;
use em_types::MacAddr;

use crate::CtrlCore;
use crate::admission::{AdmissionError, Event, Step};

/// The Renews one episode sends, the first included (`EM_MAX_RENEW_TX_THRESH`, `ba4180b:inc/em_base.h:115`).
pub(crate) const MAX_RENEW_TX: u8 = 5;
/// The time between two Renews of an episode, and from the fifth to the give-up.
pub(crate) const RENEW_INTERVAL: Duration = Duration::from_secs(1);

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
    /// episode. Each Renew carries the band of the first radio still waiting.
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

    /// Applies an admin decision and wakes the device when the transition asks for it
    /// (0014 D15, D17). The admin requests call it (Stage 3 brief 7): an approve only
    /// after its save, a revoke or reject at once (D16).
    #[allow(dead_code, reason = "used by the admin requests, Stage 3 brief 7")]
    pub(crate) fn apply_admission(
        &mut self,
        al_mac: MacAddr,
        event: Event,
        now: Instant,
    ) -> Option<Result<Step, AdmissionError>> {
        let result = self.admission.as_mut()?.apply(al_mac, event, now);
        if matches!(result, Ok(Step::Change { wake: true, .. })) {
            if self.nodes.radios_of(al_mac).is_empty() {
                tracing::info!(device = %al_mac, "no radio nodes to wake");
            } else {
                self.start_wake(al_mac, now);
            }
        }
        Some(result)
    }
}
