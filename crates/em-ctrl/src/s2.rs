// SPDX-License-Identifier: Apache-2.0

//! The controller's handling of an M1, a Topology Response and the `em_config` proto
//! tick (note 0013 D3, D7).

use std::collections::VecDeque;
use std::time::Instant;

use em_cmd::{Command, CommandType, EmConfig, NodeKey, NodeKind};
use em_core::wsc::{self, ControllerEffect, Identity};
use em_core::{CtrlState, Node, configuration, topology};
use em_crypto::rand::RandomSource;
use em_db::Band;
use em_msg::{CmduHeader, TlvIter, readers, validate};
use em_orch::OrchRole;
use em_types::{FreqBand, MacAddr, ProfileType, TlvType};

use crate::admission::Gate;
use crate::rules::RadioLink;
use crate::{
    CtrlCore, EM_MAX_RADIO_PER_AGENT, Frame, M2Handoff, MAX_QUERY_MIDS, RenewEpisode, SentM2,
};

/// The Renews one retry episode sends, the first included (`EM_MAX_RENEW_TX_THRESH`,
/// `inc/em_base.h:115`).
const MAX_RENEW_TX: u8 = 5;

/// An M2 that was built and passed validation, with the time the build took.
struct BuiltM2 {
    output: wsc::M2Output,
    build_us: u128,
    ssids: Option<Vec<Vec<u8>>>,
    nonce: [u8; 16],
}

impl<R: RandomSource> CtrlCore<R> {
    /// The registrar identity in M2. The first 12 bytes of the UUID are the controller's AL
    /// MAC repeated twice; the last 4 are zero.
    fn identity(&self) -> Identity<'static> {
        let mut uuid = [0_u8; 16];
        if let Some(al_mac) = self.al_mac {
            uuid[..6].copy_from_slice(&al_mac.octets());
            uuid[6..12].copy_from_slice(&al_mac.octets());
        }
        Identity {
            uuid,
            manufacturer: b"em-ctrl",
            model: b"controller",
            serial: b"0001",
            primary_device_type: [0, 6, 0, 0x50, 0xf2, 4, 0, 1],
        }
    }

    /// An AP-Autoconfiguration WSC message: routed by the radio ID it carries
    /// (`em_ctrl.cpp:1240-1270`), then handled as an M1 when the radio waits for one
    /// (`em_configuration.cpp:6553-6556`).
    ///
    /// The M1 is checked in full before it changes anything (0014 D18 S2-03, S2-06).
    /// The order is: parse it; the routing RUID must equal the RUID of AP Radio Basic
    /// Capabilities; the sender must have a peer model to change any radio state, also for
    /// a known radio; a new radio or a move must leave the sender within
    /// [`EM_MAX_RADIO_PER_AGENT`] radios; the owner's M1 in `wsc_m2_sent` is ignored if
    /// the gate is off or the nonce matches the last answered M1. With the gate on, a
    /// different nonce or a missing record lets the M1 supersede the exchange (0014 D17).
    /// The M2 is then built and validated. A failed check or a failed build logs one line
    /// and returns with no change to any node, link, owner, mismatch flag, chain, deadline,
    /// retry counter, age or state, and does not refresh the sender's peer model in the
    /// eviction order. Only then does the radio change, and the M2 is handed over (the
    /// test-only hand-off failure comes after the changes).
    /// With the admission gate on, a valid M1 gets a Tear Down without changing radio
    /// state if the sender has no peer model, is at the radio cap for a new radio, or
    /// is not admitted and requests another agent's radio (0014 D14).
    pub(crate) fn handle_wsc(&mut self, remote: MacAddr, cmdu: &[u8], now: Instant) {
        let radio = match CmduHeader::parse(cmdu) {
            Ok((_, area)) => readers::radio_id(area).ok().flatten(),
            Err(_) => None,
        };
        let Some(radio) = radio else {
            tracing::debug!(%remote, "WSC message without a radio identifier ignored");
            return;
        };
        let key = NodeKey {
            mac: radio,
            kind: NodeKind::Radio,
        };
        let m1 = match wsc::parse_m1(cmdu) {
            Ok(m1) => m1,
            Err(error) => {
                tracing::warn!(radio = %radio, %remote, %error, "M1 rejected");
                return;
            }
        };
        // intentional-difference:m1-validated-before-state
        // Upstream creates the node from the routing RUID with `em_freq_band_unknown`
        // before the M1 is parsed (`em_ctrl.cpp:1259-1265`); a bad M1 left a node behind.
        // An M1 has no AP Radio Identifier TLV, so the routing RUID is the first TLV that
        // carries one; it must be the radio the M1 describes.
        if m1.radio() != radio {
            tracing::warn!(
                radio = %radio,
                described = %m1.radio(),
                %remote,
                "M1 refused: the routing radio differs from AP Radio Basic Capabilities"
            );
            return;
        }
        let gate = self
            .admission
            .as_ref()
            .map(|admission| admission.gate(remote));
        let gate_reason = gate.and_then(gate_tear_down_reason);
        // intentional-difference:admission-gate: upstream drops an M1 from an agent without a data model
        // when the radio is new (ba4180b:src/ctrl/em_ctrl.cpp:1254-1257; a known radio is handled with
        // its existing node's model, :1248-1253); with em-rs:Config a valid M1 is answered,
        // except for an identical retransmission on the sender's radio in wsc_m2_sent.
        // A non-admitted device is answered only with Tear Down (0014 D14, E3 items 3 and 7).
        let Some(peer) = self.models.get(&remote) else {
            if gate.is_some() {
                self.answer_tear_down_without_state(
                    remote,
                    &m1,
                    gate_reason.unwrap_or("no peer model"),
                );
            } else {
                tracing::warn!(radio = %radio, %remote, "M1 dropped: no peer model for this agent");
            }
            return;
        };
        let profile = peer.profile;
        let owner = self.nodes.links.get(&key).map(|link| link.agent_al);
        // intentional-difference:radio-cap-per-agent
        // Upstream defines `EM_MAX_RADIO_PER_AGENT` (`inc/em_base.h:90`) but does not
        // enforce it where it creates a radio node.
        if owner != Some(remote) && self.nodes.radios_of(remote).len() >= EM_MAX_RADIO_PER_AGENT {
            if gate.is_some() {
                self.answer_tear_down_without_state(
                    remote,
                    &m1,
                    "the agent has the most radios allowed",
                );
            } else {
                tracing::warn!(
                    radio = %radio,
                    %remote,
                    max = EM_MAX_RADIO_PER_AGENT,
                    "M1 refused: the agent has the most radios allowed"
                );
            }
            return;
        }
        if let Some(reason) = gate_reason.filter(|_| owner.is_some_and(|o| o != remote)) {
            self.answer_tear_down_without_state(remote, &m1, reason);
            return;
        }
        if owner == Some(remote) && self.nodes.state(key) == Some(CtrlState::WscM2Sent) {
            // intentional-difference:fresh-m1-supersedes
            // Upstream ignores any M1 in wsc_m2_sent (ba4180b:src/em/config/em_configuration.cpp:6553-6556).
            // With the gate on, only a matching recorded nonce marks an owner's M1 as a
            // retransmission. An ignored M1 leaves the radio and model order alone (R3).
            let sent = self.sent_m2.get(&key);
            if self.admission.is_none() || sent.is_some_and(|m2| m2.nonce == m1.enrollee_nonce()) {
                tracing::info!(radio = %key.mac, "M1 ignored: the M2 was sent already");
                return;
            }
            tracing::info!(radio = %key.mac, "fresh M1 supersedes the M2 exchange");
        }
        // intentional-difference:m1-validated-before-state
        // The M2 does not read node state (`wsc::build_m2` takes the M1, the identity, the
        // network rows, the message ID counter and the random source), so it is built and
        // validated before the radio changes. An M1 that cannot be answered, such as one
        // with no BSS capacity, then changes no node, link, chain, age or retry episode.
        let Some(built) = self.build_m2_for(&m1, gate) else {
            return;
        };
        // Only an accepted M1 with a built and validated M2 refreshes the model. A
        // pending or rejected device's M1 is refused even when answered (0014 D14, E1).
        if gate_reason.is_none() {
            self.touch_model(remote);
        }
        if owner.is_some_and(|current| current != remote) {
            self.move_radio(key, remote, profile, m1.band(), now);
        } else if owner.is_none() {
            self.create_radio(key, remote, profile, m1.band(), now);
        }
        // intentional-difference:mismatch-cleared-on-m1
        // Upstream clears a mismatch only when the Topology Response is good; a parsed,
        // accepted M1 from any radio of the agent is a fresh start for all of them (S2-08).
        for agent_radio in self.nodes.radios_of(remote) {
            if let Some(link) = self.nodes.links.get_mut(&agent_radio) {
                link.ssid_mismatch = false;
            }
        }
        if let Some(node) = self.nodes.table.get_mut(key) {
            node.state = CtrlState::WscM1Pending;
            // Upstream sets the radio band from the RF Bands attribute on every handled M1
            // (ba4180b:src/em/config/em_configuration.cpp:4742-4747).
            // intentional-difference:rf-band-60-ghz-kept: RF Bands 0x04 (60 GHz) is stored as 60 GHz, as node creation
            // already did; upstream maps it to 6 GHz (ba4180b:src/em/config/em_configuration.cpp:390-402, ba4180b:inc/em_base.h:153-157).
            node.band = Some(m1.band());
        }
        self.reset_agent_em_config_age(remote, now);
        self.answer_m1(key, remote, built, gate_reason, now);
    }

    /// Gives every `em_config` stage of the agent's radios a new start time.
    ///
    /// intentional-difference:em-config-age-per-agent. Upstream keeps one start time per
    /// command type and resets it for the whole type (`em_orch.cpp:72-88,129-138,222`), so
    /// one agent's progress keeps every other agent's 40 s from running out. Here an accepted
    /// M1 restarts the age of this agent's stages only. The M2 built for it is handed over
    /// in the same call at the same `now`, so it needs no second reset.
    fn reset_agent_em_config_age(&mut self, agent_al: MacAddr, now: Instant) {
        let radios = self.nodes.radios_of(agent_al);
        self.orch
            .reset_stage_start(CommandType::EmConfig, &radios, now);
    }

    /// Creates the radio node from the parsed M1 (`em_ctrl.cpp:1259-1269`).
    fn create_radio(
        &mut self,
        key: NodeKey,
        agent_al: MacAddr,
        profile: u8,
        band: em_types::FreqBand,
        now: Instant,
    ) {
        let band = Some(band);
        self.nodes
            .table
            .insert(Node::new(key, CtrlState::WscM1Pending, profile, band));
        self.nodes.links.insert(
            key,
            RadioLink {
                agent_al,
                ssid_mismatch: false,
            },
        );
        self.restart_proto_deadline(key, now);
        tracing::info!(radio = %key.mac, agent = %agent_al, ?band, "radio node created");
    }

    /// Hands a known radio to the agent that sent the M1, in one step (S2-06).
    ///
    /// intentional-difference:radio-owner-move. Upstream keeps the existing node and its first
    /// owner's data model (`ba4180b:src/ctrl/em_ctrl.cpp:1248-1253`), so the M2 (destination
    /// `get_peer_mac()`, `ba4180b:src/em/config/em_configuration.cpp:4165`,
    /// `ba4180b:inc/em.h:721`) and the Topology Query (`em_configuration.cpp:959`) go to the
    /// first owner's AL MAC; here the owner, profile and band follow the M1, the
    /// old owner's `em_config` for the radio is removed, and the per-radio state restarts.
    /// With the admission gate on, only an admitted agent can take a radio over (0014 D14).
    /// A gated move also clears the old owner's Query MIDs because those Queries covered
    /// the configuration that included this radio (0014 D6, erratum E4 item 4).
    fn move_radio(
        &mut self,
        key: NodeKey,
        new_owner: MacAddr,
        profile: u8,
        band: em_types::FreqBand,
        now: Instant,
    ) {
        let old_owner = self.nodes.links.get(&key).map(|link| link.agent_al);
        if self.admission.is_some() {
            if let Some(old_owner) = old_owner {
                self.query_mids.remove(&old_owner);
            }
        }
        self.remove_em_config_chain(key, now);
        if let Some(node) = self.nodes.table.get_mut(key) {
            node.profile = profile;
            node.band = Some(band);
            node.state = CtrlState::WscM1Pending;
        }
        self.nodes.links.insert(
            key,
            RadioLink {
                agent_al: new_owner,
                ssid_mismatch: false,
            },
        );
        self.reset_radio_per_radio_state(key);
        self.restart_proto_deadline(key, now);
        tracing::info!(
            radio = %key.mac,
            from = ?old_owner,
            to = %new_owner,
            "radio moved to another agent"
        );
    }

    /// Builds M2 and validates it (profile 3), without touching any node. `None` after one
    /// warn line when it cannot be built or fails validation.
    ///
    /// intentional-difference:per-device-m2-selection. With the admission gate on, an
    /// admitted agent gets its profile's rows for the M1 band, in list order (0014 D5).
    /// Upstream selects by haul index from one global list
    /// (`ba4180b:src/em/config/em_configuration.cpp:4205-4221`).
    /// When no row qualifies, the port sends one Tear Down M2 while upstream sends no M2
    /// (`ba4180b:src/em/config/em_configuration.cpp:4223-4226`).
    fn build_m2_for(&mut self, m1: &wsc::M1<'_>, gate: Option<Gate>) -> Option<BuiltM2> {
        let identity = self.identity();
        let rows = match gate {
            Some(Gate::Admitted { profile }) => {
                let indexes = self
                    .profiles
                    .get(profile)
                    .zip(profile_band(m1.band()))
                    .map_or(&[][..], |((_, profile), band)| profile.rows(band));
                self.networks.views_of(indexes)
            }
            Some(Gate::Pending | Gate::Rejected) => Vec::new(),
            None => self.networks.views(),
        };
        // The build runs on the loop task: its time is the loop's stall for the DH key
        // generation, the shared secret, the KDF and the AES encryptions (0013 D9).
        let started = (self.measure_now)();
        let built = match gate {
            Some(Gate::Admitted { .. }) => wsc::build_m2_in_list_order(
                m1,
                &identity,
                &rows,
                &mut self.msg_ids,
                &mut self.random,
            ),
            Some(Gate::Pending | Gate::Rejected) => {
                wsc::build_tear_down_m2(m1, &identity, &mut self.msg_ids, &mut self.random)
            }
            None => wsc::build_m2(m1, &identity, &rows, &mut self.msg_ids, &mut self.random),
        };
        let build_us = (self.measure_now)()
            .saturating_duration_since(started)
            .as_micros();
        let output = checked_m2(m1.radio(), built)?;
        // The builder reports positions in the views, which already resolve the profile indexes.
        let ssids = gate.map(|_| {
            output
                .sent_rows
                .iter()
                .filter_map(|&index| rows.get(index).map(|row| row.ssid.to_vec()))
                .collect()
        });
        Some(BuiltM2 {
            output,
            build_us,
            ssids,
            nonce: m1.enrollee_nonce(),
        })
    }

    /// Answers from M1 alone when admission is enabled and the radio flow is refused (0014 D14).
    fn answer_tear_down_without_state(
        &mut self,
        remote: MacAddr,
        m1: &wsc::M1<'_>,
        reason: &'static str,
    ) {
        let radio = m1.radio();
        let built =
            wsc::build_tear_down_m2(m1, &self.identity(), &mut self.msg_ids, &mut self.random);
        let Some(output) = checked_m2(radio, built) else {
            return;
        };
        if !self.hand_off_m2(remote, output.cmdu) {
            tracing::warn!(%radio, "M2 hand-off failed, no state change");
            return;
        }
        tracing::info!(%radio, agent = %remote, reason, "M1 answered with Tear Down");
    }

    /// Hands the built M2 over; then, in upstream's order, removes the radio's previous
    /// `em_config`, enters `wsc_m2_sent` and submits `em_config`
    /// (`em_configuration.cpp:6262-6275`). A failed hand-off applies none of them; the
    /// changes `handle_wsc` made before it stay.
    fn answer_m1(
        &mut self,
        key: NodeKey,
        remote: MacAddr,
        built: BuiltM2,
        gate_reason: Option<&'static str>,
        now: Instant,
    ) {
        let BuiltM2 {
            output,
            build_us,
            ssids,
            nonce,
        } = built;
        let mid = CmduHeader::parse(&output.cmdu).map_or(0, |(header, _)| header.msg_id);
        let m2_count = count_wsc_tlvs(&output.cmdu);
        let effects = output.post_handoff_effects(remote);
        if !self.hand_off_m2(remote, output.cmdu) {
            tracing::warn!(radio = %key.mac, "M2 hand-off failed; the M2's outputs are not applied");
            return;
        }
        if let Some(ssids) = ssids {
            self.sent_m2.insert(key, SentM2 { ssids, nonce });
            self.query_mids.remove(&remote);
        }
        tracing::info!(radio = %key.mac, mid, m2s = m2_count, build_us, "M2 sent");
        if let Some(reason) = gate_reason {
            tracing::info!(radio = %key.mac, agent = %remote, reason, "M1 answered with Tear Down");
        }
        for effect in effects {
            self.apply_controller_effect(effect, now);
        }
        self.run_event_pass(now);
    }

    /// Hands the M2 to the transport, or, with the test switch, does nothing and reports
    /// success (0013 D10).
    fn hand_off_m2(&mut self, remote: MacAddr, cmdu: Vec<u8>) -> bool {
        match self.m2_handoff {
            M2Handoff::Deliver => {
                self.outbox.push(Frame { remote, cmdu });
                true
            }
            M2Handoff::DropNext => {
                self.m2_handoff = M2Handoff::Deliver;
                tracing::warn!("M2 dropped by test switch");
                true
            }
            #[cfg(test)]
            M2Handoff::Fail => false,
        }
    }

    fn apply_controller_effect(&mut self, effect: ControllerEffect, now: Instant) {
        match effect {
            ControllerEffect::RemoveChainForNode(radio) => self.remove_em_config_chain(radio, now),
            ControllerEffect::SetState(radio, state) => {
                if let Some(node) = self.nodes.table.get_mut(radio) {
                    node.state = state;
                }
            }
            ControllerEffect::SubmitEmConfig { radio, agent_al } => {
                self.submit_em_config(EmConfig { radio, agent_al }, now);
            }
        }
    }

    /// Removes the `em_config` chain of a radio and sets the radio `unconfigured` when one ran.
    pub(crate) fn remove_em_config_chain(&mut self, radio: NodeKey, now: Instant) {
        if let Some(state_effect) = self
            .orch
            .remove_chain_for_node(radio, CtrlState::Unconfigured)
        {
            let mut out = Vec::new();
            self.rules.apply(&mut self.nodes, state_effect, &mut out);
            self.drain_orch_out(out, now);
        }
    }

    pub(crate) fn submit_em_config(&mut self, config: EmConfig, now: Instant) {
        let (chain, effects) = self.orch.submit(
            &mut self.rules,
            &mut self.nodes,
            Command::EmConfig(config),
            now,
        );
        let mut out = Vec::new();
        for effect in effects {
            self.rules.apply(&mut self.nodes, effect, &mut out);
        }
        self.drain_orch_out(out, now);
        if !self.orch.admit(&mut self.rules, &mut self.nodes, chain) {
            tracing::warn!(radio = %config.radio.mac, "em_config has no candidates: not ready");
        }
    }

    /// The proto tick of a radio node. A `misconfigured` radio gets the next Renew of its
    /// retry episode (see [`Self::start_renew_episode`]). Otherwise it is the Topology Query of
    /// `em_state_ctrl_topo_sync_pending` (`em_configuration.cpp:6869-6914`), only while
    /// `em_config` executes on it.
    pub(crate) fn dispatch_proto_tick(&mut self, key: NodeKey, now: Instant) {
        self.restart_proto_deadline(key, now);
        if key.kind == NodeKind::Radio && self.nodes.state(key) == Some(CtrlState::Misconfigured) {
            self.retry_renew(key);
            return;
        }
        if key.kind != NodeKind::Radio
            || self.nodes.state(key) != Some(CtrlState::TopoSyncPending)
            || !self.em_config_in_progress(key)
        {
            return;
        }
        self.topology_query_tick(key);
    }

    /// Starts a Renew retry episode for a radio whose `em_config` was cancelled: the count
    /// restarts at 0 and the first Renew goes out now.
    ///
    /// Upstream retries `em_configuration.cpp:850-938,6865-6866` up to
    /// `EM_MAX_RENEW_TX_THRESH` (`inc/em_base.h:115`).
    ///
    /// intentional-difference:renew-retry-counter-per-episode. Upstream carries the count
    /// from one episode to the next and clears it only at the threshold and in the
    /// `cfg_renew` cancel hook (`em_configuration.cpp:935-938`, `em_orch_ctrl.cpp:171-175,
    /// 418-420`), so a later cancel could start with a spent budget (R1).
    ///
    /// intentional-difference:renew-retry-without-cfg-renew-command. Upstream sends the
    /// retries only while a `cfg_renew` command is in progress (`em.cpp:546-559`), which a
    /// 10 s type-wide cancel ends (`em_orch_ctrl.cpp:157-163`). The controller has no such
    /// command; the idle proto tick of a misconfigured radio sends them (R2).
    ///
    /// A cancel can ask twice for the same radio in one instant: `transient` asks for every
    /// radio of the agent on the `topo_sync_pending` path, and `pre_process_cancel` asks again
    /// for the radios whose stage was active. A radio whose episode already started at `now`
    /// is left alone, so the first Renew goes out once. A cancel at a later instant starts a
    /// fresh episode (R1).
    pub(crate) fn start_renew_episode(&mut self, key: NodeKey, now: Instant) {
        let started_now = self
            .renew_counts
            .get(&key)
            .is_some_and(|episode| episode.started == now);
        if started_now {
            return;
        }
        self.send_renew(key);
        // The retries are one idle second apart, the first one a second after this Renew.
        self.restart_proto_deadline(key, now);
        self.renew_counts.insert(
            key,
            RenewEpisode {
                sent: 1,
                started: now,
            },
        );
    }

    /// One retry of the episode, on the idle proto tick of a misconfigured radio.
    fn retry_renew(&mut self, key: NodeKey) {
        let Some(episode) = self.renew_counts.get(&key).copied() else {
            return;
        };
        if episode.sent == 0 || episode.sent >= MAX_RENEW_TX {
            return;
        }
        self.send_renew(key);
        self.renew_counts.insert(
            key,
            RenewEpisode {
                sent: episode.sent + 1,
                ..episode
            },
        );
    }

    fn topology_query_tick(&mut self, key: NodeKey) {
        let Some(link) = self.nodes.links.get(&key).copied() else {
            return;
        };
        let radios = self.nodes.radios_of(link.agent_al);
        // The mismatch path (a Query every 10 s, then misconfigured after 120 s) is S3.
        if radios
            .iter()
            .any(|radio| self.nodes.links.get(radio).is_some_and(|l| l.ssid_mismatch))
        {
            return;
        }
        // The Query is per device: every radio of the agent must wait for it, and only the
        // first radio sends it (`em_configuration.cpp:6881-6910`).
        if radios
            .iter()
            .any(|radio| self.nodes.state(*radio) != Some(CtrlState::TopoSyncPending))
        {
            tracing::debug!(radio = %key.mac, "a radio of this agent is not in topo_sync_pending");
            return;
        }
        if radios.first() != Some(&key) {
            return;
        }
        let Some(al_mac) = self.al_mac else {
            return;
        };
        let al_key = NodeKey {
            mac: al_mac,
            kind: NodeKind::Al,
        };
        if let Some(node) = self.nodes.table.get_mut(al_key) {
            node.state = CtrlState::TopoSyncPending;
        }
        match topology::build_query(&mut self.msg_ids) {
            Ok(cmdu) => {
                tracing::info!(agent = %link.agent_al, radio = %key.mac, "Topology Query sent");
                let mid = self
                    .admission
                    .as_ref()
                    .and_then(|_| CmduHeader::parse(&cmdu).ok())
                    .map(|(header, _)| header.msg_id);
                self.outbox.push(Frame {
                    remote: link.agent_al,
                    cmdu,
                });
                if let Some(mid) = mid {
                    let mids = self
                        .query_mids
                        .get_or_insert_with(link.agent_al, VecDeque::new);
                    if mids.len() == MAX_QUERY_MIDS {
                        mids.pop_front();
                    }
                    mids.push_back(mid);
                }
            }
            Err(error) => tracing::warn!(%error, "Topology Query could not be built"),
        }
    }

    /// A Topology Response: accepted while any radio of the agent waits for it
    /// (`em_configuration.cpp:6597-6632`). Success moves every radio of the agent to
    /// `topo_synchronized`. Without the admission gate an unknown SSID flags a mismatch.
    ///
    /// intentional-difference:topology-response-mid. With the admission gate on, the
    /// Response must answer a Query sent since the agent's last M2 (0014 D6). Upstream
    /// accepts any Response while a radio waits
    /// (`ba4180b:src/em/config/em_configuration.cpp:6597-6632`).
    ///
    /// intentional-difference:topology-mismatch-not-latched. Upstream flags the radio
    /// (`ba4180b:src/em/config/em_configuration.cpp:2477`) and leaves the agent to its
    /// 10 s Query / 120 s mismatch path (`ba4180b:src/orch/em_orch_ctrl.cpp:95-144`),
    /// which the port defers to S3
    /// (`ssid-mismatch-path-deferred`). With the `em-rs:Config` section (0014 E4 J6),
    /// the controller rejects the Response and continues normal sync recovery with the
    /// next Query or the 40 s `em_config` cancel.
    pub(crate) fn handle_topology_response(&mut self, remote: MacAddr, cmdu: &[u8], now: Instant) {
        self.touch_model(remote);
        let radios = self.nodes.radios_of(remote);
        let waiting = radios
            .iter()
            .any(|radio| self.nodes.state(*radio) == Some(CtrlState::TopoSyncPending));
        if !waiting {
            tracing::debug!(%remote, "Topology Response ignored: no radio of this agent waits");
            return;
        }
        if let Some((header, _)) = self
            .admission
            .as_ref()
            .and_then(|_| CmduHeader::parse(cmdu).ok())
        {
            let mid = header.msg_id;
            if !self
                .query_mids
                .get(&remote)
                .is_some_and(|mids| mids.contains(&mid))
            {
                tracing::info!(
                    agent = %remote,
                    mid,
                    "Topology Response ignored: it answers no Query sent since the last M2"
                );
                return;
            }
        }
        let ssids = self.networks.ssids();
        let result = topology::parse_response(cmdu, &ssids, 3);
        let mismatch = result
            .as_ref()
            .ok()
            .filter(|_| self.admission.is_some())
            .and_then(|response| self.topology_radio_mismatch(&radios, response));
        match result {
            Ok(_) if mismatch.is_none() => {
                tracing::info!(agent = %remote, "Topology Response handled");
                for radio in radios {
                    if let Some(node) = self.nodes.table.get_mut(radio) {
                        node.state = CtrlState::TopoSynchronized;
                    }
                    if let Some(link) = self.nodes.links.get_mut(&radio) {
                        link.ssid_mismatch = false;
                    }
                    tracing::info!(radio = %radio.mac, "topo_synchronized");
                }
                self.run_event_pass(now);
            }
            Ok(_) | Err(topology::Error::SsidMismatch) => {
                if self.admission.is_some() {
                    if let Some((radio, reason)) = mismatch {
                        tracing::warn!(agent = %remote, %radio, reason, "Topology Response rejected: ssid mismatch");
                    } else {
                        tracing::warn!(agent = %remote, "Topology Response rejected: ssid mismatch");
                    }
                    return;
                }
                // Upstream flags the radio that handled the response; the first radio
                // sent the Query.
                if let Some(link) = radios
                    .first()
                    .and_then(|radio| self.nodes.links.get_mut(radio))
                {
                    link.ssid_mismatch = true;
                }
                tracing::warn!(agent = %remote, "ssid mismatch");
            }
            Err(error) => {
                tracing::warn!(agent = %remote, %error, "Topology Response rejected");
            }
        }
    }

    /// intentional-difference:topology-ssid-per-device. With the admission gate on,
    /// each reported radio with a BSS must belong to the agent, and each reported SSID
    /// must have been sent to that radio in its last M2 (0014 D6). Radios with no BSS
    /// are skipped (0014 E4 J5). Upstream checks every SSID
    /// against the whole list with `dm->is_ssid_match`
    /// (`ba4180b:src/em/config/em_configuration.cpp:2270-2286`).
    /// It looks up or creates each BSS under the reported RUID without checking that
    /// the radio belongs to the agent (`ba4180b:src/em/config/em_configuration.cpp:2249-2262`).
    fn topology_radio_mismatch(
        &self,
        radios: &[NodeKey],
        response: &topology::Response<'_>,
    ) -> Option<(MacAddr, &'static str)> {
        for radio in &response.operational_bss.radios {
            if radio.bsses.is_empty() {
                continue;
            }
            let key = NodeKey {
                mac: radio.ruid,
                kind: NodeKind::Radio,
            };
            if !radios.contains(&key) {
                return Some((radio.ruid, "unknown radio"));
            }
            let sent = self.sent_m2.get(&key);
            for bss in &radio.bsses {
                let ssid = bss.ssid.strip_suffix(&[0]).unwrap_or(bss.ssid);
                if !sent.is_some_and(|record| record.ssids.iter().any(|row| row == ssid)) {
                    return Some((radio.ruid, "SSID not sent to this radio"));
                }
            }
        }
        None
    }

    /// Sends one AP-Autoconfiguration Renew for a radio (`em_configuration.cpp:850-926`).
    pub(crate) fn send_renew(&mut self, key: NodeKey) {
        let (Some(al_mac), Some(link)) = (self.al_mac, self.nodes.links.get(&key).copied()) else {
            return;
        };
        let Some(band) = self.nodes.table.get(key).and_then(|node| node.band) else {
            tracing::warn!(radio = %key.mac, "renew not sent: the radio has no band");
            return;
        };
        let cmdu = match configuration::build_renew(al_mac, band, self.msg_ids.next_id()) {
            Ok(cmdu) => cmdu,
            Err(error) => {
                tracing::warn!(radio = %key.mac, %error, "renew could not be built");
                return;
            }
        };
        if let Err(error) = validate(&cmdu, ProfileType::MULTI_AP_PROFILE_3) {
            tracing::warn!(radio = %key.mac, %error, "renew failed validation, not sent");
            return;
        }
        tracing::info!(radio = %key.mac, agent = %link.agent_al, ?band, "renew sent");
        self.outbox.push(Frame {
            remote: link.agent_al,
            cmdu,
        });
    }
}

/// Logs a failed M2 build or validation before any state changes.
fn checked_m2(radio: MacAddr, built: Result<wsc::M2Output, wsc::Error>) -> Option<wsc::M2Output> {
    let output = match built {
        Ok(output) => output,
        Err(error) => {
            tracing::warn!(%radio, %error, "M2 could not be built");
            return None;
        }
    };
    if let Err(error) = validate(&output.cmdu, ProfileType::MULTI_AP_PROFILE_3) {
        tracing::warn!(%radio, %error, "M2 failed validation, not sent");
        return None;
    }
    Some(output)
}

/// Maps the M1 band to a device profile's band list (0014 D5).
fn profile_band(band: FreqBand) -> Option<Band> {
    match band {
        FreqBand::BAND_2_4_GHZ => Some(Band::Ghz2_4),
        FreqBand::BAND_5_GHZ => Some(Band::Ghz5),
        FreqBand::BAND_6_GHZ => Some(Band::Ghz6),
        _ => None,
    }
}

/// Records the admission decision that caused a Tear Down (0014 D15).
fn gate_tear_down_reason(gate: Gate) -> Option<&'static str> {
    match gate {
        Gate::Pending => Some("device pending approval"),
        Gate::Rejected => Some("device rejected"),
        Gate::Admitted { .. } => None,
    }
}

/// The number of WSC TLVs, one per M2.
fn count_wsc_tlvs(cmdu: &[u8]) -> usize {
    let Ok((_, area)) = CmduHeader::parse(cmdu) else {
        return 0;
    };
    TlvIter::new(area)
        .filter_map(Result::ok)
        .filter(|tlv| tlv.tlv_type == TlvType::WSC)
        .count()
}
