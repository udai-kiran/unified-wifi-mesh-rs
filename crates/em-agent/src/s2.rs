// SPDX-License-Identifier: Apache-2.0

//! The agent's handling of an M2, a Topology Query and a Renew (note 0013 D4).

use std::time::Instant;

use em_cmd::{CfgRenew, Command, CommandType, CommandView, NodeKey, NodeKind};
use em_core::topology::{self, Bss, Radio};
use em_core::{AgentState, Outputs, configuration, wsc};
use em_msg::{CmduHeader, readers};
use em_types::MacAddr;

use em_crypto::rand::RandomSource;

use crate::{AgentCore, Frame};

/// The states in which upstream refuses a renew (`em_agent.cpp:2438-2447`).
fn renew_is_refused_in(state: AgentState) -> bool {
    matches!(
        state,
        AgentState::AutoconfigRenewPending | AgentState::WscM2Pending | AgentState::WscM2Processed
    )
}

impl<R: RandomSource> AgentCore<R> {
    /// An AP-Autoconfiguration WSC message: an M2 for the radio its AP Radio Identifier
    /// names (`em_agent.cpp:2423-2433`, `em_configuration.cpp:6553-6556`).
    pub(crate) fn handle_wsc(
        &mut self,
        remote: MacAddr,
        cmdu: &[u8],
        now: Instant,
        frames: &mut Vec<Frame>,
    ) {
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
        let Some(state) = self.nodes.get(key).map(|node| node.state) else {
            tracing::debug!(%radio, "WSC message for an unknown radio ignored");
            return;
        };
        let mid = CmduHeader::parse(cmdu).map_or(0, |(header, _)| header.msg_id);
        let session = self.rules.wsc.session_mut(key);
        // The check runs on the loop task: its time is the loop's stall for the shared
        // secret, the KDF and the AES decryption (0013 D9).
        let check_started = (self.measure_now)();
        let accepted = wsc::accept_m2(session, state, remote, cmdu);
        let check_us = (self.measure_now)()
            .saturating_duration_since(check_started)
            .as_micros();
        let configs = match accepted {
            Ok(configs) => configs,
            Err(error) => {
                // A rejected M2 keeps the session; the 10 s wait still bounds the radio
                // (0013 D4).
                tracing::warn!(%radio, mid, reason = %error, "M2 rejected");
                return;
            }
        };
        tracing::info!(%radio, mid, bss = configs.len(), check_us, "M2 accepted");
        self.rules.wsc.clear(key);
        self.request_apply(radio, configs);
        let mut out = Outputs::new();
        self.set_state(key, AgentState::OwconfigPending, &mut out);
        self.finish_event(key, now, out, frames);
    }

    /// A Topology Query is answered for the whole device, and only when every radio is at
    /// least `onewifi_bssconfig_ind` (`em_configuration.cpp:6567-6592`).
    pub(crate) fn handle_topology_query(
        &mut self,
        remote: MacAddr,
        cmdu: &[u8],
        now: Instant,
        frames: &mut Vec<Frame>,
    ) {
        let (Some(al_mac), Some(confirmed)) = (self.al_mac, self.confirmed.as_ref()) else {
            tracing::debug!(%remote, "Topology Query ignored: the platform has not confirmed");
            return;
        };
        let keys = self.radio_keys();
        let states: Vec<AgentState> = keys
            .iter()
            .filter_map(|key| self.nodes.get(*key).map(|node| node.state))
            .collect();
        // intentional-difference:query-waits-for-renew
        // The gate (ba4180b:src/em/config/em_configuration.cpp:6567-6592) accepts
        // autoconfig_renew_pending, which sorts above onewifi_bssconfig_ind
        // (ba4180b:inc/em_base.h:2352-2353). The response would report pre-Renew BSSs and
        // set every radio to topo_synchronized, finishing cfg_renew without WSC.
        // 0014 D17: answer only once every radio's latest apply is confirmed.
        if states.contains(&AgentState::AutoconfigRenewPending) {
            tracing::debug!(%remote, "Topology Query ignored: a radio is renewing");
            return;
        }
        let bss_per_radio: Vec<Vec<Bss<'_>>> = keys
            .iter()
            .map(|key| {
                confirmed
                    .iter()
                    .filter(|bss| bss.radio == key.mac)
                    .map(|bss| Bss {
                        bssid: bss.bssid,
                        ssid: &bss.ssid,
                        enabled: true,
                        interface_mac: bss.bssid,
                        band: bss.band,
                        haul_type: bss.haul_type,
                        vap_mode: 0,
                    })
                    .collect()
            })
            .collect();
        let radios: Vec<Radio<'_>> = keys
            .iter()
            .zip(&bss_per_radio)
            .map(|(key, bsses)| Radio {
                ruid: key.mac,
                bsses,
            })
            .collect();
        let response = match topology::handle_query(cmdu, &states, al_mac, &radios, false) {
            Ok(Some(response)) => response,
            Ok(None) => {
                tracing::debug!(%remote, "Topology Query ignored: a radio is not ready");
                return;
            }
            Err(error) => {
                tracing::warn!(%error, %remote, "Topology Query rejected");
                return;
            }
        };
        tracing::info!(controller = %remote, "Topology Query answered");
        frames.push(Frame {
            remote,
            cmdu: response,
        });
        for key in keys {
            if let Some(node) = self.nodes.get_mut(key) {
                node.state = AgentState::TopoSynchronized;
                tracing::info!(radio = %key.mac, "topo_synchronized");
            }
        }
        self.run_event_pass(now);
    }

    /// A Renew starts one `cfg_renew` for every radio whose controller is the sender or
    /// unknown, skipping radios in the states upstream refuses. `EasyMesh` §7.1 calls for
    /// renewing “for each of its radios, irrespective of the value specified in the
    /// `SupportedFreqBand` TLV”.
    pub(crate) fn handle_renew(&mut self, cmdu: &[u8], now: Instant) {
        let route = match configuration::route_renew(cmdu) {
            Ok(route) => route,
            Err(error) => {
                tracing::warn!(%error, "Renew rejected");
                return;
            }
        };
        if self.orch.is_type_in_progress(CommandType::CfgRenew) {
            tracing::info!(band = ?route.band, "renew refused: a cfg_renew is in progress");
            return;
        }
        // intentional-difference:renew-refused-during-recovery
        // Upstream accepts the Renew (`em_agent.cpp:2438-2447`) and has no recovery
        // `dev_init`. Here the recovery search onboards every radio again, so a `cfg_renew`
        // queued behind it would re-onboard a radio a second time after synchronization
        // (0014 D18 S2-R2-ADV-01). The chain id goes stale when the chain ends.
        let recovery_running = self
            .recovery_dev_init
            .is_some_and(|chain| self.orch.command(chain).is_some());
        if recovery_running {
            tracing::info!(band = ?route.band, "renew refused: a recovery search is running");
            return;
        }
        let mut radios = Vec::new();
        // intentional-difference:renew-all-radios
        // Upstream re-runs WSC on the first radio of the Renew's band and drops the Renew when
        // that radio is in a refused state (ba4180b:src/agent/em_agent.cpp:2400-2455). EasyMesh
        // §7.1 asks the agent to re-run onboarding on every radio, irrespective of the band
        // (0014 D17); a radio in a refused state is skipped.
        for node in self
            .nodes
            .iter_mut()
            .filter(|node| node.key.kind == NodeKind::Radio)
        {
            let radio = node.key.mac;
            if let Some(controller) = node.controller.filter(|peer| peer.al_mac != route.al_mac) {
                tracing::info!(%radio, controller = %controller.al_mac, "renew skips a radio of another controller");
                continue;
            }
            let state = node.state;
            if renew_is_refused_in(state) {
                tracing::info!(%radio, ?state, "renew skips a radio in this state");
                continue;
            }
            if node.controller.is_none() {
                node.controller = Some(em_core::ControllerPeer {
                    al_mac: route.al_mac,
                    profile: node.profile,
                });
            }
            tracing::info!(%radio, band = ?route.band, "renew accepted");
            radios.push(node.key);
        }
        if radios.is_empty() {
            tracing::info!(band = ?route.band, "renew ignored: no radio can renew");
            return;
        }
        self.submit(Command::CfgRenew(CfgRenew { radios }), now);
    }
}
