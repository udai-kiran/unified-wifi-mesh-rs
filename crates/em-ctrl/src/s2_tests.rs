// SPDX-License-Identifier: Apache-2.0

//! Tests of the controller's S2 flow in virtual time (note 0013 D3, D7, D10).

use std::sync::OnceLock;
use std::time::{Duration, Instant};

use em_cmd::{ChainId, Command, CommandType, CommandView, EmConfig, NodeKey, NodeKind};
use em_core::configuration::build_search;
use em_core::topology::{self, Bss, Radio};
use em_core::wsc::{self, Identity, M1Params, Session};
use em_core::{AgentState, CtrlState, MsgIdCounter};
use em_crypto::rand::SeededRandom;
use em_db::load_reset_str;
use em_msg::bodies::{
    ApRadioAdvancedCapabilities, ApRadioBasicCapabilities, BasicOperatingClass,
    Profile2ApCapability,
};
use em_msg::wsc::{WscAttrId, WscAttrIter};
use em_msg::{CmduHeader, TlvIter, readers, validate};
use em_types::{FreqBand, MacAddr, MsgType, ProfileType, TlvType};

use crate::admission::{Event, Step};
use crate::wake::WAKE_DEFER_LIMIT;
use crate::{CtrlCore, EM_MAX_RADIO_PER_AGENT, Frame, M2Handoff};

const CONTROLLER: MacAddr = MacAddr::new([2, 0, 0, 0, 0, 2]);
const AGENT: MacAddr = MacAddr::new([2, 0, 0, 0, 0, 1]);
const OTHER_AGENT: MacAddr = MacAddr::new([2, 0, 0, 0, 0, 7]);
const RADIO_24: MacAddr = MacAddr::new([2, 0, 0, 0, 1, 1]);
const RADIO_5: MacAddr = MacAddr::new([2, 0, 0, 0, 1, 2]);
const OTHER_RADIO: MacAddr = MacAddr::new([2, 0, 0, 0, 2, 1]);
const SECOND: Duration = Duration::from_secs(1);

/// The core's random seed in the harness (and in the replay runs that must match).
const CORE_SEED: u64 = 0x5eed_0001;
/// The test agent's random seed.
const PEER_SEED: u64 = 0x5eed_0002;
/// A different core seed, for the replay run that must differ.
const OTHER_CORE_SEED: u64 = 0x5eed_0003;

/// The core's measurement clock and the start of virtual time: one instant, read once.
fn fixed_now() -> Instant {
    static BASE: OnceLock<Instant> = OnceLock::new();
    *BASE.get_or_init(Instant::now)
}

/// The shape of the Docker reset file: a WPA2 fronthaul row and a SAE backhaul row.
const RESET: &str = r#"{
  "wfa-dataelements:Reset": {
    "NetworkSSIDList": [
      {"SSID": "front", "PassPhrase": "front-pass", "Band": ["2.4", "5"], "Enable": true,
       "HaulType": ["Fronthaul"], "AuthType": "WPA2 Personal"},
      {"SSID": "back", "PassPhrase": "back-pass", "Band": ["2.4", "5"], "Enable": true,
       "HaulType": ["Backhaul"], "AuthType": "WPA3 Personal"}
    ]
  }
}"#;

fn key(mac: MacAddr) -> NodeKey {
    NodeKey {
        mac,
        kind: NodeKind::Radio,
    }
}

fn header_of(cmdu: &[u8]) -> CmduHeader {
    CmduHeader::parse(cmdu).unwrap().0
}

/// What an agent's radio holds after it sent M1.
struct AgentRadio {
    session: Session,
}

/// Drives a core with virtual time and records every frame with its offset from the start.
struct Harness {
    core: CtrlCore<SeededRandom>,
    /// The test agent's random source, for the M1 it builds.
    peer_random: SeededRandom,
    start: Instant,
    now: Instant,
    frames: Vec<(Duration, Frame)>,
    ids: MsgIdCounter,
}

impl Harness {
    fn with(drop_first_m2: bool) -> Self {
        Self::seeded(drop_first_m2, CORE_SEED, PEER_SEED)
    }

    /// A core and a test agent with the given random seeds, on the fixed clock.
    fn seeded(drop_first_m2: bool, core_seed: u64, peer_seed: u64) -> Self {
        let start = fixed_now();
        let mut core = CtrlCore::with_sources(
            load_reset_str(RESET).unwrap(),
            drop_first_m2,
            SeededRandom::new(core_seed),
            fixed_now,
        );
        core.registered(CONTROLLER).unwrap();
        Self {
            core,
            peer_random: SeededRandom::new(peer_seed),
            start,
            now: start,
            frames: Vec::new(),
            ids: MsgIdCounter::new(),
        }
    }

    fn new() -> Self {
        Self::with(false)
    }

    fn offset(&self) -> Duration {
        self.now - self.start
    }

    fn send(&mut self, remote: MacAddr, cmdu: &[u8]) {
        let offset = self.offset();
        for frame in self.core.received(remote, cmdu, self.now) {
            self.frames.push((offset, frame));
        }
    }

    /// Fires every deadline up to `span` from now, in order.
    fn run_for(&mut self, span: Duration) {
        let end = self.now + span;
        while let Some(due) = self.core.next_deadline() {
            if due > end {
                break;
            }
            self.now = self.now.max(due);
            let offset = self.offset();
            for frame in self.core.tick(self.now) {
                self.frames.push((offset, frame));
            }
            if let Some(d) = self
                .core
                .next_deadline()
                .filter(|&d| d <= self.now && d == due)
            {
                panic!("deadline {d:?} did not advance after tick");
            }
        }
        self.now = self.now.max(end);
    }

    /// A Search from the agent, so the controller has a peer model for it.
    fn search(&mut self, agent: MacAddr) {
        let search = build_search(agent, FreqBand::BAND_5_GHZ, 3, 1).unwrap();
        self.send(agent, &search);
    }

    /// An M1 from one of the agent's radios, sent to the controller.
    fn m1(&mut self, agent: MacAddr, radio: MacAddr, band: FreqBand) -> AgentRadio {
        let (cmdu, session) = self.build_m1(agent, radio, band);
        self.send(agent, &cmdu);
        AgentRadio { session }
    }

    /// An M1 as the agent builds it, not yet sent.
    fn build_m1(&mut self, agent: MacAddr, radio: MacAddr, band: FreqBand) -> (Vec<u8>, Session) {
        let mut session = Session::new();
        let params = m1_params(agent, radio, band);
        let cmdu =
            wsc::build_m1(&params, &mut self.ids, &mut self.peer_random, &mut session).unwrap();
        (cmdu, session)
    }

    fn frames_of(&self, msg_type: MsgType) -> Vec<(Duration, &Frame)> {
        self.frames
            .iter()
            .filter(|(_, frame)| header_of(&frame.cmdu).msg_type == msg_type)
            .map(|(offset, frame)| (*offset, frame))
            .collect()
    }

    /// All Renews sent to `agent`.
    fn renews_to(&self, agent: MacAddr) -> usize {
        self.frames_of(MsgType::AP_AUTOCONFIGURATION_RENEW)
            .iter()
            .filter(|(_, frame)| frame.remote == agent)
            .count()
    }

    /// The Renews sent to `agent` carrying this band.
    fn renews_for(&self, agent: MacAddr, band: FreqBand) -> usize {
        self.frames_of(MsgType::AP_AUTOCONFIGURATION_RENEW)
            .iter()
            .filter(|(_, frame)| {
                let (_, area) = CmduHeader::parse(&frame.cmdu).unwrap();
                frame.remote == agent && readers::freq_band(area).unwrap() == Some(band)
            })
            .count()
    }

    fn state(&self, radio: MacAddr) -> CtrlState {
        self.core.nodes.state(key(radio)).unwrap()
    }

    /// The agent the radio's active `em_config` chain was submitted for.
    fn chain_agent(&self, radio: MacAddr) -> Option<MacAddr> {
        let active = self.core.orch.active(key(radio))?;
        match self.core.orch.command(active.chain)? {
            Command::EmConfig(config) => Some(config.agent_al),
            _ => None,
        }
    }

    /// Whether the orchestrator still holds an `em_config` command for the radio, in any
    /// stage: pending, active or just finished.
    fn has_em_config_command(&self, radio: MacAddr) -> bool {
        (0..64).any(|id| {
            matches!(
                self.core.orch.command(ChainId(id)),
                Some(Command::EmConfig(config)) if config.radio == key(radio)
            )
        })
    }

    fn owner(&self, radio: MacAddr) -> Option<MacAddr> {
        self.core
            .nodes
            .links
            .get(&key(radio))
            .map(|link| link.agent_al)
    }

    fn mismatch(&self, radio: MacAddr) -> bool {
        self.core.nodes.links[&key(radio)].ssid_mismatch
    }

    fn set_mismatch(&mut self, radio: MacAddr) {
        self.core
            .nodes
            .links
            .get_mut(&key(radio))
            .unwrap()
            .ssid_mismatch = true;
    }

    fn proto_deadline(&self, radio: MacAddr) -> Option<Instant> {
        self.core
            .proto_deadlines
            .iter()
            .find(|deadline| deadline.key == key(radio))
            .map(|deadline| deadline.due)
    }

    /// Asserts that nothing is left of the radio: node, link and proto deadline.
    fn assert_radio_absent(&self, radio: MacAddr) {
        assert!(self.core.nodes().get(key(radio)).is_none());
        assert!(!self.core.nodes.links.contains_key(&key(radio)));
        assert!(self.proto_deadline(radio).is_none());
    }

    fn al_state(&self) -> CtrlState {
        self.core.nodes.table.iter().next().unwrap().state
    }

    /// A Topology Response from the agent for the given BSSs, one per radio.
    fn response(&mut self, agent: MacAddr, ssid: &[u8], radios: &[MacAddr]) {
        let reports: Vec<_> = radios.iter().map(|&radio| (radio, ssid)).collect();
        self.response_with_bsses(agent, &reports, 5);
    }

    fn response_with_bsses(&mut self, agent: MacAddr, reports: &[(MacAddr, &[u8])], msg_id: u16) {
        self.response_with_bsses_and_empty_radios(agent, reports, &[], msg_id);
    }

    fn response_with_bsses_and_empty_radios(
        &mut self,
        agent: MacAddr,
        reports: &[(MacAddr, &[u8])],
        empty_radios: &[MacAddr],
        msg_id: u16,
    ) {
        let bsses: Vec<[Bss<'_>; 1]> = reports
            .iter()
            .enumerate()
            .map(|(index, &(radio, ssid))| {
                let mut bssid = radio.octets();
                bssid[0] = 0x12 + u8::try_from(index).unwrap();
                [Bss {
                    bssid: MacAddr::new(bssid),
                    ssid,
                    enabled: true,
                    interface_mac: MacAddr::new(bssid),
                    band: FreqBand::BAND_5_GHZ,
                    haul_type: 0,
                    vap_mode: 0,
                }]
            })
            .collect();
        let mut view: Vec<Radio<'_>> = reports
            .iter()
            .zip(&bsses)
            .map(|((ruid, _), bss)| Radio {
                ruid: *ruid,
                bsses: bss,
            })
            .collect();
        view.extend(empty_radios.iter().map(|&ruid| Radio { ruid, bsses: &[] }));
        let cmdu = topology::build_response(agent, &view, msg_id, false).unwrap();
        self.send(agent, &cmdu);
    }

    fn last_query_mid(&self, agent: MacAddr) -> u16 {
        let (_, query) = self
            .frames_of(MsgType::TOPOLOGY_QUERY)
            .into_iter()
            .rfind(|(_, frame)| frame.remote == agent)
            .unwrap();
        header_of(&query.cmdu).msg_id
    }

    /// A Topology Response from the agent after all its BSSs were torn down.
    fn response_with_zero_bsses(&mut self, agent: MacAddr, radios: &[MacAddr], msg_id: u16) {
        let view: Vec<Radio<'_>> = radios
            .iter()
            .map(|&ruid| Radio { ruid, bsses: &[] })
            .collect();
        let cmdu = topology::build_response(agent, &view, msg_id, false).unwrap();
        self.send(agent, &cmdu);
    }

    /// A non-conforming agent's response with no local interface. Upstream's builder lists only BSS
    /// interfaces (`ba4180b:src/em/config/em_configuration.cpp:1171-1210`), but its own validation
    /// then stops the send (`:1859-1867`), so this form comes from other implementations.
    fn response_with_zero_local_interfaces(
        &mut self,
        agent: MacAddr,
        radios: &[MacAddr],
        msg_id: u16,
    ) {
        let view: Vec<Radio<'_>> = radios
            .iter()
            .map(|&ruid| Radio { ruid, bsses: &[] })
            .collect();
        let cmdu = topology::build_response(agent, &view, msg_id, false).unwrap();
        let (_, area) = CmduHeader::parse(&cmdu).unwrap();
        let mut offset = cmdu.len() - area.len();
        for tlv in TlvIter::new(area).map(Result::unwrap) {
            let end = offset + 3 + tlv.value.len();
            if tlv.tlv_type == TlvType::DEVICE_INFORMATION {
                let mut response = Vec::from(&cmdu[..=offset]);
                response.extend_from_slice(&7_u16.to_be_bytes());
                response.extend_from_slice(&agent.octets());
                response.push(0);
                response.extend_from_slice(&cmdu[end..]);

                let (_, area) = CmduHeader::parse(&response).unwrap();
                let device = TlvIter::new(area)
                    .map(Result::unwrap)
                    .find(|tlv| tlv.tlv_type == TlvType::DEVICE_INFORMATION)
                    .unwrap();
                assert_eq!(3 + device.value.len(), 10);
                self.send(agent, &response);
                return;
            }
            offset = end;
        }
        panic!("Topology Response is missing Device Information");
    }
}

fn m1_params(agent: MacAddr, radio: MacAddr, band: FreqBand) -> M1Params<'static> {
    M1Params {
        al_mac: agent,
        controller: CONTROLLER,
        band,
        identity: Identity {
            uuid: [5; 16],
            manufacturer: b"agent",
            model: b"model",
            serial: b"1",
            primary_device_type: [0, 6, 0, 0x50, 0xf2, 4, 0, 1],
        },
        basic: ApRadioBasicCapabilities {
            ruid: radio,
            max_bss: 4,
            operating_classes: vec![BasicOperatingClass {
                operating_class: 115,
                max_tx_power: 20,
                non_operable_channels: &[],
            }],
        },
        profile2: Profile2ApCapability {
            max_prioritization_rules: 0,
            byte_counter_units: 0,
            prioritization: false,
            dpp_onboarding: false,
            traffic_separation: false,
            max_vids: 0,
        },
        advanced: ApRadioAdvancedCapabilities {
            ruid: radio,
            combined_front_back: false,
            combined_profile_1_2: false,
            mscs: false,
            scs: false,
            qos_map: false,
            dscp_policy: false,
            qm_scs_traffic_description: false,
        },
    }
}

fn wsc_count(cmdu: &[u8]) -> usize {
    let (_, area) = CmduHeader::parse(cmdu).unwrap();
    TlvIter::new(area)
        .map(Result::unwrap)
        .filter(|tlv| tlv.tlv_type == TlvType::WSC)
        .count()
}

/// A harness with both radios of one agent through M1 and M2.
fn two_radios() -> (Harness, AgentRadio, AgentRadio) {
    let mut harness = Harness::new();
    harness.search(AGENT);
    let first = harness.m1(AGENT, RADIO_24, FreqBand::BAND_2_4_GHZ);
    let second = harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    (harness, first, second)
}

#[test]
fn an_m1_creates_the_radio_node_and_answers_with_a_verifiable_m2() {
    let mut harness = Harness::new();
    harness.search(AGENT);
    harness.frames.clear();
    let mut radio = harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);

    // The node records its agent and the band from RF Bands.
    let node = harness.core.nodes().get(key(RADIO_5)).unwrap();
    assert_eq!(node.band, Some(FreqBand::BAND_5_GHZ));
    assert_eq!(harness.core.nodes.links[&key(RADIO_5)].agent_al, AGENT);

    // One M2 frame, to the agent, with a new MID and one WSC TLV per haul.
    let m2s = harness.frames_of(MsgType::AP_AUTOCONFIGURATION_WSC);
    assert_eq!(m2s.len(), 1);
    let frame = m2s[0].1;
    assert_eq!(frame.remote, AGENT);
    assert_eq!(wsc_count(&frame.cmdu), 2);
    validate(&frame.cmdu, ProfileType::MULTI_AP_PROFILE_3).unwrap();
    // The agent side accepts it and gets the reset file's rows (0013 D6).
    let configs = wsc::accept_m2(
        &mut radio.session,
        AgentState::WscM2Pending,
        CONTROLLER,
        &frame.cmdu,
    )
    .unwrap();
    let ssids: Vec<&[u8]> = configs
        .iter()
        .map(|config| config.ssid.as_slice())
        .collect();
    assert_eq!(ssids, [&b"front"[..], &b"back"[..]]);
    assert_eq!(configs[0].authentication_type, wsc::AUTH_WPA2_PERSONAL);
    assert_eq!(configs[1].authentication_type, wsc::AUTH_SAE);
    assert!(harness.core.orch.is_type_in_progress(CommandType::EmConfig));
}

#[test]
fn an_m1_from_an_agent_without_a_peer_model_is_dropped() {
    let mut harness = Harness::new();
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert!(harness.core.nodes().get(key(RADIO_5)).is_none());
    assert_eq!(
        harness.frames_of(MsgType::AP_AUTOCONFIGURATION_WSC).len(),
        0
    );
    assert!(!harness.core.orch.is_type_in_progress(CommandType::EmConfig));
}

#[test]
fn an_m1_for_an_existing_radio_resets_it_unless_it_is_in_wsc_m2_sent() {
    let mut harness = Harness::new();
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);

    // A radio in wsc_m2_sent is not reset and no M2 is built.
    harness
        .core
        .nodes
        .table
        .get_mut(key(RADIO_5))
        .unwrap()
        .state = CtrlState::WscM2Sent;
    let before = harness.frames.len();
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_eq!(harness.frames.len(), before);
    assert_eq!(harness.state(RADIO_5), CtrlState::WscM2Sent);

    // In any other state the M1 is answered again.
    harness
        .core
        .nodes
        .table
        .get_mut(key(RADIO_5))
        .unwrap()
        .state = CtrlState::TopoSyncPending;
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_eq!(harness.frames.len(), before + 1);
}

/// The outputs of a handled M1 apply in upstream's order: remove the old `em_config`, then
/// `wsc_m2_sent`, then submit (`em_configuration.cpp:6262-6275`). With the wrong order the
/// state would end `unconfigured`.
#[test]
fn a_second_m1_leaves_the_radio_in_topo_sync_pending() {
    let mut harness = Harness::new();
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);

    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    // The old chain is gone and the new one waits for the radio to become idle.
    assert_eq!(harness.state(RADIO_5), CtrlState::WscM2Sent);
    harness.run_for(Duration::from_millis(600));
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    assert!(harness.core.orch.is_type_in_progress(CommandType::EmConfig));
}

#[test]
fn an_m1_on_another_band_updates_the_radio_band() {
    let mut harness = Harness::new();
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    assert_eq!(
        harness.core.nodes().get(key(RADIO_5)).unwrap().band,
        Some(FreqBand::BAND_5_GHZ)
    );
    harness.frames.clear();

    harness.m1(AGENT, RADIO_5, FreqBand::BAND_2_4_GHZ);

    let m2s = harness.frames_of(MsgType::AP_AUTOCONFIGURATION_WSC);
    assert_eq!(m2s.len(), 1);
    assert_eq!(m2s[0].1.remote, AGENT);
    assert_eq!(
        harness.core.nodes().get(key(RADIO_5)).unwrap().band,
        Some(FreqBand::BAND_2_4_GHZ)
    );
    harness.run_for(42 * SECOND);
    assert_eq!(harness.state(RADIO_5), CtrlState::Misconfigured);
    assert!(harness.renews_for(AGENT, FreqBand::BAND_2_4_GHZ) > 0);
    assert_eq!(harness.renews_for(AGENT, FreqBand::BAND_5_GHZ), 0);
}

#[test]
fn an_m1_on_60_ghz_keeps_60_ghz_for_the_renew() {
    // intentional-difference:rf-band-60-ghz-kept
    let mut harness = Harness::new();
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    assert_eq!(
        harness.core.nodes().get(key(RADIO_5)).unwrap().band,
        Some(FreqBand::BAND_5_GHZ)
    );
    harness.frames.clear();

    harness.m1(AGENT, RADIO_5, FreqBand::BAND_60_GHZ);

    let m2s = harness.frames_of(MsgType::AP_AUTOCONFIGURATION_WSC);
    assert_eq!(m2s.len(), 1);
    assert_eq!(m2s[0].1.remote, AGENT);
    assert_eq!(
        harness.core.nodes().get(key(RADIO_5)).unwrap().band,
        Some(FreqBand::BAND_60_GHZ)
    );
    harness.run_for(42 * SECOND);
    assert_eq!(harness.state(RADIO_5), CtrlState::Misconfigured);
    assert_eq!(
        harness.frames_of(MsgType::AP_AUTOCONFIGURATION_RENEW).len(),
        1
    );
    assert_eq!(harness.renews_for(AGENT, FreqBand::BAND_60_GHZ), 1);
}

#[test]
fn a_failed_hand_off_applies_none_of_the_outputs() {
    let mut harness = Harness::new();
    harness.search(AGENT);
    harness.core.m2_handoff = M2Handoff::Fail;
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_eq!(
        harness.frames_of(MsgType::AP_AUTOCONFIGURATION_WSC).len(),
        0
    );
    assert_eq!(harness.state(RADIO_5), CtrlState::WscM1Pending);
    assert!(!harness.core.orch.is_type_in_progress(CommandType::EmConfig));
}

// The test switch replaces the first M2's hand-off with a no-op that reports success
// (0013 D10): the radio goes through wsc_m2_sent as after a write the network lost.
#[test]
fn the_test_switch_drops_only_the_first_m2_and_applies_its_outputs() {
    let mut harness = Harness::with(true);
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_eq!(
        harness.frames_of(MsgType::AP_AUTOCONFIGURATION_WSC).len(),
        0
    );
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    assert!(harness.core.orch.is_type_in_progress(CommandType::EmConfig));

    // The agent restarts discovery and sends M1 again: this M2 is handed over.
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_eq!(
        harness.frames_of(MsgType::AP_AUTOCONFIGURATION_WSC).len(),
        1
    );
    harness.m1(AGENT, RADIO_24, FreqBand::BAND_2_4_GHZ);
    assert_eq!(
        harness.frames_of(MsgType::AP_AUTOCONFIGURATION_WSC).len(),
        2
    );
}

#[test]
fn a_query_is_sent_each_idle_second_once_every_radio_of_the_agent_waits() {
    let mut harness = Harness::new();
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_24, FreqBand::BAND_2_4_GHZ);
    // The second radio's M1 cannot be answered, so it stays in wsc_m1_pending.
    harness.core.m2_handoff = M2Handoff::Fail;
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.core.m2_handoff = M2Handoff::Deliver;
    assert_eq!(harness.state(RADIO_5), CtrlState::WscM1Pending);

    harness.run_for(5 * SECOND);
    assert_eq!(harness.frames_of(MsgType::TOPOLOGY_QUERY).len(), 0);
    assert_eq!(harness.al_state(), CtrlState::WscM1Pending);

    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.run_for(5 * SECOND + Duration::from_millis(500));
    // One Query per second, from the first radio only, to the agent.
    let queries = harness.frames_of(MsgType::TOPOLOGY_QUERY);
    assert_eq!(queries.len(), 5);
    assert!(queries.iter().all(|(_, frame)| frame.remote == AGENT));
    assert_eq!(harness.al_state(), CtrlState::TopoSyncPending);
}

#[test]
fn a_topology_response_synchronizes_every_radio_of_the_agent() {
    let (mut harness, _, _) = two_radios();
    harness.run_for(2 * SECOND);
    harness.response(AGENT, b"front", &[RADIO_24, RADIO_5]);
    assert_eq!(harness.state(RADIO_24), CtrlState::TopoSynchronized);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSynchronized);

    // em_config finishes, and no Query follows.
    harness.run_for(SECOND);
    assert!(!harness.core.orch.is_type_in_progress(CommandType::EmConfig));
    let queries = harness.frames_of(MsgType::TOPOLOGY_QUERY).len();
    harness.run_for(10 * SECOND);
    assert_eq!(harness.frames_of(MsgType::TOPOLOGY_QUERY).len(), queries);
}

#[test]
fn a_response_is_ignored_when_no_radio_of_the_agent_waits() {
    let mut harness = Harness::new();
    harness.search(AGENT);
    harness.search(OTHER_AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.response(OTHER_AGENT, b"front", &[OTHER_RADIO]);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
}

#[test]
fn an_unknown_ssid_flags_a_mismatch_and_keeps_the_radios_waiting() {
    let (mut harness, _, _) = two_radios();
    harness.run_for(2 * SECOND);
    harness.response(AGENT, b"stranger", &[RADIO_24, RADIO_5]);
    assert_eq!(harness.state(RADIO_24), CtrlState::TopoSyncPending);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    assert!(harness.core.nodes.links[&key(RADIO_24)].ssid_mismatch);

    // The 120 s path is S3: the 40 s cancel does not fire while a mismatch is flagged.
    harness.run_for(60 * SECOND);
    assert_eq!(harness.state(RADIO_24), CtrlState::TopoSyncPending);
    assert_eq!(
        harness.frames_of(MsgType::AP_AUTOCONFIGURATION_RENEW).len(),
        0
    );
}

// The 40 s cancel starts one episode for the device (0014 D17). The first Renew goes
// out at the cancel, then one per second, five in all (upstream: em_configuration.cpp:850-938,
// EM_MAX_RENEW_TX_THRESH 5, em_base.h:115).
#[test]
fn the_forty_second_cancel_marks_the_agents_radios_and_starts_one_renew_episode() {
    let (mut harness, _, _) = two_radios();
    harness.run_for(39 * SECOND);
    assert_eq!(harness.state(RADIO_24), CtrlState::TopoSyncPending);
    assert_eq!(
        harness.frames_of(MsgType::AP_AUTOCONFIGURATION_RENEW).len(),
        0
    );

    harness.run_for(3 * SECOND);
    assert_eq!(harness.state(RADIO_24), CtrlState::Misconfigured);
    assert_eq!(harness.state(RADIO_5), CtrlState::Misconfigured);
    let renews = harness.frames_of(MsgType::AP_AUTOCONFIGURATION_RENEW);
    // The first Renew and its first retry both name the band of the first waiting radio.
    let bands: Vec<FreqBand> = renews
        .iter()
        .map(|(_, frame)| {
            let (_, area) = CmduHeader::parse(&frame.cmdu).unwrap();
            assert_eq!(readers::al_mac_address(area).unwrap(), Some(CONTROLLER));
            readers::freq_band(area).unwrap().unwrap()
        })
        .collect();
    assert_eq!(bands, [FreqBand::BAND_2_4_GHZ, FreqBand::BAND_2_4_GHZ]);
    assert_eq!(renews[1].0.abs_diff(renews[0].0), SECOND);
    assert!(renews.iter().all(|(_, frame)| frame.remote == AGENT));

    // No command is left: no further Query, and the episode ends at five Renews.
    assert!(!harness.core.orch.is_type_in_progress(CommandType::EmConfig));
    let queries = harness.frames_of(MsgType::TOPOLOGY_QUERY).len();
    harness.run_for(120 * SECOND);
    assert_eq!(harness.renews_to(AGENT), 5);
    assert_eq!(harness.renews_for(AGENT, FreqBand::BAND_2_4_GHZ), 5);
    assert_eq!(harness.frames_of(MsgType::TOPOLOGY_QUERY).len(), queries);
}

// Each device's cancel gets its own budget of five Renews (0014 D17).
#[test]
fn the_cancel_is_scoped_to_the_radios_of_the_agent() {
    let (mut harness, _, _) = two_radios();
    harness.run_for(20 * SECOND);
    harness.search(OTHER_AGENT);
    harness.m1(OTHER_AGENT, OTHER_RADIO, FreqBand::BAND_5_GHZ);
    harness.run_for(22 * SECOND);
    // The first agent timed out; the second has run for 22 s and is not touched.
    assert_eq!(harness.state(RADIO_5), CtrlState::Misconfigured);
    assert_eq!(harness.state(OTHER_RADIO), CtrlState::TopoSyncPending);
    assert_eq!(harness.renews_to(OTHER_AGENT), 0);

    harness.run_for(22 * SECOND);
    assert_eq!(harness.state(OTHER_RADIO), CtrlState::Misconfigured);
    harness.run_for(20 * SECOND);
    assert_eq!(harness.renews_to(AGENT), 5);
    assert_eq!(harness.renews_for(AGENT, FreqBand::BAND_2_4_GHZ), 5);
    assert_eq!(harness.renews_to(OTHER_AGENT), 5);
    assert_eq!(harness.renews_for(OTHER_AGENT, FreqBand::BAND_5_GHZ), 5);
}

#[test]
fn an_m1_after_the_cancel_starts_a_new_em_config() {
    let (mut harness, _, _) = two_radios();
    harness.run_for(42 * SECOND);
    assert_eq!(harness.state(RADIO_5), CtrlState::Misconfigured);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.run_for(Duration::from_millis(600));
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    assert!(harness.core.orch.is_type_in_progress(CommandType::EmConfig));
}

// Replay tests (0016 AC3): output determinism only. With the clock and both random sources
// fixed, a scripted run gives the same outputs every time.

/// Everything the core produced for one scripted step.
#[derive(Debug, PartialEq, Eq)]
struct StepRecord {
    step: &'static str,
    /// Frames out: offset from the start, destination and CMDU bytes.
    frames: Vec<(Duration, MacAddr, Vec<u8>)>,
    next_deadline: Option<Instant>,
}

/// Records the frames the harness gained since `frames_before`, and the core's deadline.
fn record_step(
    records: &mut Vec<StepRecord>,
    step: &'static str,
    harness: &Harness,
    frames_before: usize,
) {
    let frames = harness.frames[frames_before..]
        .iter()
        .map(|(offset, frame)| (*offset, frame.remote, Vec::from(frame.cmdu.as_slice())))
        .collect();
    records.push(StepRecord {
        step,
        frames,
        next_deadline: harness.core.next_deadline(),
    });
}

/// Registered, Search answered, M1 from a seeded test agent, M2 out, ticks, Topology Response.
fn replay_script(core_seed: u64, peer_seed: u64) -> Vec<StepRecord> {
    let mut harness = Harness::seeded(false, core_seed, peer_seed);
    let mut records = Vec::new();
    record_step(&mut records, "registered", &harness, 0);

    let before = harness.frames.len();
    harness.search(AGENT);
    record_step(&mut records, "search", &harness, before);

    let before = harness.frames.len();
    harness.m1(AGENT, RADIO_24, FreqBand::BAND_2_4_GHZ);
    record_step(&mut records, "m1_2_4", &harness, before);

    let before = harness.frames.len();
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    record_step(&mut records, "m1_5", &harness, before);

    let before = harness.frames.len();
    harness.run_for(2 * SECOND);
    record_step(&mut records, "ticks", &harness, before);

    let before = harness.frames.len();
    harness.response(AGENT, b"front", &[RADIO_24, RADIO_5]);
    record_step(&mut records, "topology_response", &harness, before);

    let before = harness.frames.len();
    harness.run_for(SECOND);
    record_step(&mut records, "final", &harness, before);
    records
}

/// The first M2 the controller sent in a run.
fn first_m2(records: &[StepRecord]) -> &[u8] {
    records
        .iter()
        .flat_map(|record| &record.frames)
        .find(|(_, _, cmdu)| header_of(cmdu).msg_type == MsgType::AP_AUTOCONFIGURATION_WSC)
        .map(|(_, _, cmdu)| cmdu.as_slice())
        .unwrap()
}

/// 0016 AC3, output determinism only: two runs with the same seeds and clock give the same
/// frames and deadlines at every step.
#[test]
fn replay_same_seed_gives_identical_output() {
    let first = replay_script(CORE_SEED, PEER_SEED);
    let second = replay_script(CORE_SEED, PEER_SEED);
    assert_eq!(first, second);
    // The run is not trivially empty: the Search was answered and both M1s got an M2.
    let search_step = first.iter().find(|record| record.step == "search").unwrap();
    assert_eq!(search_step.frames.len(), 1);
    let m2_count = first
        .iter()
        .flat_map(|record| &record.frames)
        .filter(|(_, _, cmdu)| header_of(cmdu).msg_type == MsgType::AP_AUTOCONFIGURATION_WSC)
        .count();
    assert_eq!(m2_count, 2);
}

/// 0016 AC3: only the core's seed changes, and the controller's M2 changes with it, so the
/// core draws its M2 randomness from the injected source.
#[test]
fn replay_core_seed_reaches_m2() {
    let first = replay_script(CORE_SEED, PEER_SEED);
    let other = replay_script(OTHER_CORE_SEED, PEER_SEED);
    assert_ne!(first_m2(&first), first_m2(&other));
}

// M1 path (0014 D18 S2-03, S2-06, S2-08) and peer-model eviction (Q1, R3).

/// Radio `n` of an agent in the tests below, distinct from the named radios.
fn radio_mac(agent_number: u8, n: u8) -> MacAddr {
    MacAddr::new([2, 0, 0, agent_number, 3, n])
}

/// The AL MAC of the filler agent `n`, which only sends a Search.
fn filler_agent(n: u16) -> MacAddr {
    let [high, low] = n.to_be_bytes();
    MacAddr::new([4, 0, 0, 0, high, low])
}

/// The M1 with a TLV of `tlv_type` put before all others. A raw TLV is written, so the
/// value can name a radio other than the one the M1 describes.
fn with_tlv_first(cmdu: &[u8], tlv_type: TlvType, value: &[u8]) -> Vec<u8> {
    let (_, area) = CmduHeader::parse(cmdu).unwrap();
    let header_len = cmdu.len() - area.len();
    let mut out = Vec::from(&cmdu[..header_len]);
    out.push(u8::from(tlv_type));
    out.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
    out.extend_from_slice(value);
    out.extend_from_slice(area);
    out
}

/// A valid M1 for `radio` that carries an AP HT Capabilities TLV for `other` before AP Radio
/// Basic Capabilities, so `readers::radio_id` routes it by `other`.
fn m1_routed_by_other_radio(
    harness: &mut Harness,
    agent: MacAddr,
    radio: MacAddr,
    other: MacAddr,
) -> Vec<u8> {
    let (cmdu, _) = harness.build_m1(agent, radio, FreqBand::BAND_5_GHZ);
    let mut value = Vec::from(other.octets());
    value.push(0);
    let crafted = with_tlv_first(&cmdu, TlvType::AP_HT_CAPABILITIES, &value);
    // The test must reach the RUID check: the M1 parses, and routes by the other radio.
    let (_, area) = CmduHeader::parse(&crafted).unwrap();
    assert_eq!(readers::radio_id(area).unwrap(), Some(other));
    assert_eq!(wsc::parse_m1(&crafted).unwrap().radio(), radio);
    crafted
}

/// An M1 whose AP Radio Basic Capabilities TLV is gone. It routes by the AP Radio Advanced
/// Capabilities TLV and cannot be parsed.
fn m1_without_basic_capabilities(harness: &mut Harness, agent: MacAddr, radio: MacAddr) -> Vec<u8> {
    let (cmdu, _) = harness.build_m1(agent, radio, FreqBand::BAND_5_GHZ);
    let (_, area) = CmduHeader::parse(&cmdu).unwrap();
    let header_len = cmdu.len() - area.len();
    let first = TlvIter::new(area).next().unwrap().unwrap();
    assert_eq!(first.tlv_type, TlvType::AP_RADIO_BASIC_CAPABILITIES);
    let first_len = 3 + first.value.len();
    let mut out = Vec::from(&cmdu[..header_len]);
    out.extend_from_slice(&area[first_len..]);
    let (_, area) = CmduHeader::parse(&out).unwrap();
    assert_eq!(readers::radio_id(area).unwrap(), Some(radio));
    assert!(wsc::parse_m1(&out).is_err());
    out
}

/// An M1 that parses but whose M2 cannot be built: AP Radio Basic Capabilities says the
/// radio supports no BSS (`build_m2` returns `NoBssCapacity`). `build_m1` refuses to write
/// such a value, so the byte is patched in the frame.
fn m1_without_bss_capacity(harness: &mut Harness, agent: MacAddr, radio: MacAddr) -> Vec<u8> {
    let (mut cmdu, _) = harness.build_m1(agent, radio, FreqBand::BAND_5_GHZ);
    let (_, area) = CmduHeader::parse(&cmdu).unwrap();
    let header_len = cmdu.len() - area.len();
    let first = TlvIter::new(area).next().unwrap().unwrap();
    assert_eq!(first.tlv_type, TlvType::AP_RADIO_BASIC_CAPABILITIES);
    // The TLV header is 3 bytes; the value is the RUID (6 bytes), then the BSS maximum.
    cmdu[header_len + 3 + 6] = 0;
    assert_eq!(wsc::parse_m1(&cmdu).unwrap().radio(), radio);
    cmdu
}

// Upstream creates the node from the routing RUID before it parses the M1
// (em_ctrl.cpp:1259-1265), so a bad M1 left a node with an unknown band. Here nothing is made.
#[test]
fn a_bad_m1_for_a_new_radio_creates_nothing() {
    let mut harness = Harness::new();
    harness.search(AGENT);
    harness.frames.clear();

    let unparsable = m1_without_basic_capabilities(&mut harness, AGENT, RADIO_5);
    harness.send(AGENT, &unparsable);
    let mismatched = m1_routed_by_other_radio(&mut harness, AGENT, RADIO_5, OTHER_RADIO);
    harness.send(AGENT, &mismatched);

    harness.assert_radio_absent(RADIO_5);
    harness.assert_radio_absent(OTHER_RADIO);
    assert_eq!(harness.frames.len(), 0);
    assert!(!harness.core.orch.is_type_in_progress(CommandType::EmConfig));
    assert!(harness.core.next_deadline().is_none());
}

// Upstream resets a known radio to ctrl_wsc_m1_pending before it parses the M1
// (em_ctrl.cpp:1245-1250).
#[test]
fn a_bad_m1_for_a_known_radio_changes_nothing() {
    let mut harness = Harness::new();
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.run_for(Duration::from_millis(1500));
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    let deadline = harness.proto_deadline(RADIO_5);
    let frames = harness.frames.len();

    let unparsable = m1_without_basic_capabilities(&mut harness, AGENT, RADIO_5);
    harness.send(AGENT, &unparsable);
    let mismatched = m1_routed_by_other_radio(&mut harness, AGENT, RADIO_5, OTHER_RADIO);
    harness.send(AGENT, &mismatched);

    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    assert_eq!(harness.chain_agent(RADIO_5), Some(AGENT));
    assert!(harness.core.em_config_in_progress(key(RADIO_5)));
    assert_eq!(harness.proto_deadline(RADIO_5), deadline);
    assert_eq!(harness.frames.len(), frames);
}

// The M2 is built and validated before any state change. An M1 with no BSS capacity
// parses and passes every check, but its M2 cannot be built.
#[test]
fn an_m1_whose_m2_cannot_be_built_for_a_new_radio_creates_nothing() {
    let mut harness = Harness::new();
    harness.search(AGENT);
    harness.search(OTHER_AGENT);
    harness.frames.clear();
    let model_order: Vec<MacAddr> = harness.core.model_order.iter().copied().collect();

    let cmdu = m1_without_bss_capacity(&mut harness, AGENT, RADIO_5);
    harness.send(AGENT, &cmdu);

    harness.assert_radio_absent(RADIO_5);
    assert_eq!(harness.frames.len(), 0);
    assert!(!harness.core.orch.is_type_in_progress(CommandType::EmConfig));
    assert!(harness.core.next_deadline().is_none());
    // AGENT's model was not refreshed: it is still the oldest.
    let after: Vec<MacAddr> = harness.core.model_order.iter().copied().collect();
    assert_eq!(after, model_order);
}

#[test]
fn an_m1_whose_m2_cannot_be_built_leaves_a_waiting_radio_alone() {
    let mut harness = Harness::new();
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.run_for(Duration::from_millis(1500));
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    harness.set_mismatch(RADIO_5);
    let deadline = harness.proto_deadline(RADIO_5);
    let frames = harness.frames.len();

    let cmdu = m1_without_bss_capacity(&mut harness, AGENT, RADIO_5);
    harness.send(AGENT, &cmdu);

    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    assert_eq!(harness.chain_agent(RADIO_5), Some(AGENT));
    assert!(harness.core.em_config_in_progress(key(RADIO_5)));
    assert!(harness.mismatch(RADIO_5));
    assert_eq!(harness.proto_deadline(RADIO_5), deadline);
    assert_eq!(harness.frames.len(), frames);
}

// The failed M1 does not restart the 40 s age either: the cancel comes on schedule.
#[test]
fn an_m1_whose_m2_cannot_be_built_does_not_restart_the_age() {
    let mut harness = Harness::new();
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.run_for(30 * SECOND);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);

    let cmdu = m1_without_bss_capacity(&mut harness, AGENT, RADIO_5);
    harness.send(AGENT, &cmdu);
    harness.run_for(11 * SECOND);

    assert_eq!(harness.state(RADIO_5), CtrlState::Misconfigured);
}

// A failed M2 build leaves the radio waiting in the device's episode (0014 D17).
#[test]
fn an_m1_whose_m2_cannot_be_built_does_not_end_a_renew_episode() {
    let mut harness = cancelled_single_radio();
    harness.run_for(SECOND);
    let sent = harness.renews_for(AGENT, FreqBand::BAND_5_GHZ);
    assert!((1..5).contains(&sent));

    let cmdu = m1_without_bss_capacity(&mut harness, AGENT, RADIO_5);
    harness.send(AGENT, &cmdu);
    assert_eq!(harness.state(RADIO_5), CtrlState::Misconfigured);
    assert!(harness.core.wakes.contains_key(&AGENT));
    harness.run_for(20 * SECOND);

    assert_eq!(harness.state(RADIO_5), CtrlState::Misconfigured);
    assert_eq!(harness.renews_for(AGENT, FreqBand::BAND_5_GHZ), 5);
}

#[test]
fn a_move_whose_m2_cannot_be_built_leaves_the_radio_with_its_old_owner() {
    let mut harness = Harness::new();
    harness.search(AGENT);
    harness.search(OTHER_AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.run_for(Duration::from_millis(1500));
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    let deadline = harness.proto_deadline(RADIO_5);

    let cmdu = m1_without_bss_capacity(&mut harness, OTHER_AGENT, RADIO_5);
    harness.send(OTHER_AGENT, &cmdu);

    assert_eq!(harness.owner(RADIO_5), Some(AGENT));
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    assert_eq!(harness.chain_agent(RADIO_5), Some(AGENT));
    assert!(harness.core.em_config_in_progress(key(RADIO_5)));
    assert_eq!(harness.proto_deadline(RADIO_5), deadline);
}

// The routing RUID is the first TLV that carries one. An M1 from agent B that routes by
// agent A's radio must not touch it (upstream would reset and answer it, em_ctrl.cpp:1245-1270).
#[test]
fn an_m1_routed_by_another_agents_radio_leaves_that_radio_alone() {
    let mut harness = Harness::new();
    harness.search(AGENT);
    harness.search(OTHER_AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.run_for(Duration::from_millis(1500));
    let frames = harness.frames.len();

    let crafted = m1_routed_by_other_radio(&mut harness, OTHER_AGENT, OTHER_RADIO, RADIO_5);
    harness.send(OTHER_AGENT, &crafted);

    assert_eq!(harness.owner(RADIO_5), Some(AGENT));
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    assert_eq!(harness.chain_agent(RADIO_5), Some(AGENT));
    harness.assert_radio_absent(OTHER_RADIO);
    assert_eq!(harness.frames.len(), frames);
}

// Upstream drops an M1 from an agent without a data model only when it would create the
// node (em_ctrl.cpp:1253-1257); a known radio was reset and answered (S2-06).
#[test]
fn an_m1_without_a_peer_model_does_not_touch_a_known_radio() {
    let mut harness = Harness::new();
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.run_for(Duration::from_millis(1500));
    let frames = harness.frames.len();

    harness.m1(OTHER_AGENT, RADIO_5, FreqBand::BAND_5_GHZ);

    assert_eq!(harness.owner(RADIO_5), Some(AGENT));
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    assert_eq!(harness.chain_agent(RADIO_5), Some(AGENT));
    assert_eq!(harness.frames.len(), frames);
}

// Upstream defines EM_MAX_RADIO_PER_AGENT (em_base.h:90) and does not enforce it where it
// creates a radio node (em_ctrl.cpp:1259-1269).
#[test]
fn a_fifth_radio_of_one_agent_is_refused() {
    let mut harness = Harness::new();
    harness.search(AGENT);
    for n in 0..4 {
        harness.m1(AGENT, radio_mac(1, n), FreqBand::BAND_5_GHZ);
    }
    assert_eq!(harness.core.nodes.radios_of(AGENT).len(), 4);
    let frames = harness.frames.len();

    harness.m1(AGENT, radio_mac(1, 4), FreqBand::BAND_5_GHZ);

    harness.assert_radio_absent(radio_mac(1, 4));
    assert_eq!(harness.core.nodes.radios_of(AGENT).len(), 4);
    assert_eq!(harness.frames.len(), frames);
    // A known radio of the full agent still gets its M1 answered.
    harness.m1(AGENT, radio_mac(1, 0), FreqBand::BAND_5_GHZ);
    assert_eq!(harness.frames.len(), frames + 1);
}

// Upstream sends M2 to the M1's sender, but Topology Query and Renew to the first owner's
// data model (em_configuration.cpp:483,959). Here the radio moves as a whole.
#[test]
fn a_radio_moves_to_the_agent_that_sent_the_m1() {
    let (mut harness, _, _) = two_radios();
    harness.search(OTHER_AGENT);
    harness.set_mismatch(RADIO_5);
    harness.frames.clear();
    harness.run_for(Duration::from_millis(1500));
    harness.frames.clear();

    harness.m1(OTHER_AGENT, RADIO_5, FreqBand::BAND_5_GHZ);

    // M2 goes to the new agent; the radio and its chain follow the M1.
    let m2s = harness.frames_of(MsgType::AP_AUTOCONFIGURATION_WSC);
    assert_eq!(m2s.len(), 1);
    assert_eq!(m2s[0].1.remote, OTHER_AGENT);
    assert_eq!(harness.owner(RADIO_5), Some(OTHER_AGENT));
    assert!(!harness.mismatch(RADIO_5));
    assert_eq!(harness.core.nodes.radios_of(AGENT), [key(RADIO_24)]);
    assert_eq!(harness.core.nodes.radios_of(OTHER_AGENT), [key(RADIO_5)]);
    harness.run_for(Duration::from_millis(600));
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    assert_eq!(harness.chain_agent(RADIO_5), Some(OTHER_AGENT));
    assert_eq!(harness.chain_agent(RADIO_24), Some(AGENT));

    // The Query for each radio goes to its own agent; no Query goes to A for RADIO_5.
    harness.run_for(2 * SECOND);
    let query_targets: Vec<MacAddr> = harness
        .frames_of(MsgType::TOPOLOGY_QUERY)
        .iter()
        .map(|(_, frame)| frame.remote)
        .collect();
    assert!(query_targets.contains(&OTHER_AGENT));
    assert!(query_targets.contains(&AGENT));

    // After 40 s without an answer, each Renew goes to the agent that owns the radio.
    harness.run_for(45 * SECOND);
    let renews: Vec<(FreqBand, MacAddr)> = harness
        .frames_of(MsgType::AP_AUTOCONFIGURATION_RENEW)
        .iter()
        .map(|(_, frame)| {
            let (_, area) = CmduHeader::parse(&frame.cmdu).unwrap();
            (readers::freq_band(area).unwrap().unwrap(), frame.remote)
        })
        .collect();
    assert!(renews.contains(&(FreqBand::BAND_5_GHZ, OTHER_AGENT)));
    assert!(renews.contains(&(FreqBand::BAND_2_4_GHZ, AGENT)));
    assert!(!renews.contains(&(FreqBand::BAND_5_GHZ, AGENT)));
}

// Upstream does not enforce the radio cap (em_base.h:90); a move counts as a new radio of
// the receiving agent, and a refused move leaves the old owner's radio as it was.
#[test]
fn a_move_is_refused_when_the_new_agent_has_the_most_radios() {
    let mut harness = Harness::new();
    harness.search(AGENT);
    harness.search(OTHER_AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    for n in 0..4 {
        harness.m1(OTHER_AGENT, radio_mac(2, n), FreqBand::BAND_5_GHZ);
    }
    harness.run_for(Duration::from_millis(1500));
    let deadline = harness.proto_deadline(RADIO_5);
    let frames = harness.frames.len();

    harness.m1(OTHER_AGENT, RADIO_5, FreqBand::BAND_5_GHZ);

    assert_eq!(harness.owner(RADIO_5), Some(AGENT));
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    assert_eq!(harness.chain_agent(RADIO_5), Some(AGENT));
    assert_eq!(harness.proto_deadline(RADIO_5), deadline);
    assert_eq!(harness.core.nodes.radios_of(OTHER_AGENT).len(), 4);
    assert_eq!(harness.frames.len(), frames);
}

// Upstream clears a mismatch only in a good Topology Response and flags the first radio
// only (em_configuration.cpp:6597-6632). A fresh M1 on either radio clears the agent's flags.
#[test]
fn a_fresh_m1_clears_the_mismatch_of_every_radio_of_the_agent() {
    let (mut harness, _, _) = two_radios();
    harness.run_for(2 * SECOND);
    harness.response(AGENT, b"stranger", &[RADIO_24, RADIO_5]);
    assert!(harness.mismatch(RADIO_24));
    harness.set_mismatch(RADIO_5);
    harness.run_for(5 * SECOND);
    let queries = harness.frames_of(MsgType::TOPOLOGY_QUERY).len();
    harness.run_for(5 * SECOND);
    assert_eq!(harness.frames_of(MsgType::TOPOLOGY_QUERY).len(), queries);

    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);

    assert!(!harness.mismatch(RADIO_24));
    assert!(!harness.mismatch(RADIO_5));
    harness.run_for(3 * SECOND);
    assert!(harness.frames_of(MsgType::TOPOLOGY_QUERY).len() > queries);
}

// An M1 the owner's `wsc_m2_sent` rule ignores is never built and may be unanswerable, so
// it must not refresh the model: the owner stays the oldest and is the one evicted.
#[test]
fn an_ignored_m1_from_the_owner_does_not_refresh_its_model() {
    let mut harness = Harness::new();
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness
        .core
        .nodes
        .table
        .get_mut(key(RADIO_5))
        .unwrap()
        .state = CtrlState::WscM2Sent;
    fill_models(&mut harness, 255);
    assert_eq!(harness.core.models.len(), 256);
    let frames = harness.frames.len();

    let unanswerable = m1_without_bss_capacity(&mut harness, AGENT, RADIO_5);
    harness.send(AGENT, &unanswerable);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);

    assert_eq!(harness.frames.len(), frames);
    assert_eq!(harness.core.model_order.front(), Some(&AGENT));
    harness.search(filler_agent(1000));
    assert!(harness.core.peer(AGENT).is_none());
    assert!(harness.core.peer(filler_agent(0)).is_some());
}

/// Searches from `count` filler agents, so the peer-model table fills up.
fn fill_models(harness: &mut Harness, count: u16) {
    for n in 0..count {
        harness.search(filler_agent(n));
    }
}

// Upstream keeps peer models without limit; here the model heard from least recently goes
// (R3), so a Search, an M1 or a Topology Response keeps an agent in the table.
#[test]
fn a_search_keeps_a_model_in_a_full_table() {
    let mut harness = Harness::new();
    harness.search(AGENT);
    fill_models(&mut harness, 255);
    assert_eq!(harness.core.models.len(), 256);
    harness.search(AGENT);

    harness.search(filler_agent(1000));

    assert!(harness.core.peer(AGENT).is_some());
    assert!(harness.core.peer(filler_agent(0)).is_none());
    assert!(harness.core.peer(filler_agent(1)).is_some());
}

#[test]
fn an_m1_keeps_a_model_in_a_full_table() {
    let mut harness = Harness::new();
    harness.search(AGENT);
    fill_models(&mut harness, 255);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);

    harness.search(filler_agent(1000));

    assert!(harness.core.peer(AGENT).is_some());
    assert!(harness.core.peer(filler_agent(0)).is_none());
    assert!(harness.core.nodes().get(key(RADIO_5)).is_some());
}

// A refused M1 is no sign of life worth a place in the table: an agent at its radio cap
// could otherwise keep its model by sending M1s.
#[test]
fn an_m1_refused_at_the_radio_cap_does_not_keep_a_model_in_a_full_table() {
    let mut harness = Harness::new();
    harness.search(AGENT);
    for n in 0..4 {
        harness.m1(AGENT, radio_mac(1, n), FreqBand::BAND_5_GHZ);
    }
    fill_models(&mut harness, 255);
    assert_eq!(harness.core.models.len(), 256);

    harness.m1(AGENT, radio_mac(1, 4), FreqBand::BAND_5_GHZ);
    harness.assert_radio_absent(radio_mac(1, 4));
    harness.search(filler_agent(1000));

    assert!(harness.core.peer(AGENT).is_none());
    assert!(harness.core.peer(filler_agent(0)).is_some());
}

#[test]
fn a_topology_response_keeps_a_model_in_a_full_table() {
    let mut harness = Harness::new();
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    fill_models(&mut harness, 255);
    harness.run_for(2 * SECOND);
    harness.response(AGENT, b"front", &[RADIO_5]);

    harness.search(filler_agent(1000));

    assert!(harness.core.peer(AGENT).is_some());
    assert!(harness.core.peer(filler_agent(0)).is_none());
}

// Upstream never evicts, so its models never leave radio nodes behind. Here an evicted agent
// leaves nothing: no chain to time out, no node to tick, no Renew to an agent it forgot.
#[test]
fn an_evicted_agent_leaves_nothing_behind() {
    let mut harness = Harness::new();
    harness.search(AGENT);
    harness.search(OTHER_AGENT);
    harness.m1(AGENT, RADIO_24, FreqBand::BAND_2_4_GHZ);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.m1(OTHER_AGENT, OTHER_RADIO, FreqBand::BAND_5_GHZ);
    harness.run_for(2 * SECOND);
    harness.response(OTHER_AGENT, b"front", &[OTHER_RADIO]);
    harness.run_for(SECOND);
    assert_eq!(harness.state(OTHER_RADIO), CtrlState::TopoSynchronized);
    assert!(harness.core.orch.is_type_in_progress(CommandType::EmConfig));
    fill_models(&mut harness, 254);
    assert_eq!(harness.core.models.len(), 256);

    // The oldest model is AGENT's; the new Search evicts it.
    harness.search(filler_agent(1000));

    assert!(harness.core.peer(AGENT).is_none());
    assert!(harness.core.peer(OTHER_AGENT).is_some());
    harness.assert_radio_absent(RADIO_24);
    harness.assert_radio_absent(RADIO_5);
    harness.run_for(SECOND);
    assert!(!harness.core.orch.is_type_in_progress(CommandType::EmConfig));
    let frames = harness.frames.len();

    harness.run_for(41 * SECOND);

    assert_eq!(harness.frames.len(), frames);
    assert_eq!(harness.state(OTHER_RADIO), CtrlState::TopoSynchronized);
    assert_eq!(
        harness.frames_of(MsgType::AP_AUTOCONFIGURATION_RENEW).len(),
        0
    );

    // The agent has no peer model any more: its M1 is dropped (S2-06 path).
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.assert_radio_absent(RADIO_5);
    assert_eq!(harness.frames.len(), frames);
}

// A move does not wait for the M2: when the hand-off fails, the old owner's em_config for the
// radio is still gone and the radio waits for the new owner's M1 (the M2 path removes the
// chain only after a successful hand-off, em_configuration.cpp:6262-6275).
#[test]
fn a_move_removes_the_old_owners_chain_even_when_the_m2_cannot_be_handed_over() {
    let mut harness = Harness::new();
    harness.search(AGENT);
    harness.search(OTHER_AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.run_for(Duration::from_millis(1500));
    assert_eq!(harness.chain_agent(RADIO_5), Some(AGENT));

    harness.core.m2_handoff = M2Handoff::Fail;
    harness.m1(OTHER_AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.run_for(SECOND);

    assert_eq!(harness.owner(RADIO_5), Some(OTHER_AGENT));
    assert_eq!(harness.state(RADIO_5), CtrlState::WscM1Pending);
    assert!(!harness.core.orch.is_type_in_progress(CommandType::EmConfig));
}

// Renew retry (0014 D18 R1, R2). Upstream retries up to EM_MAX_RENEW_TX_THRESH = 5 while a
// cfg_renew command is in progress (em_configuration.cpp:850-938, em.cpp:546-559); the
// controller has no such command, so each device episode sends them on its own deadline
// (0014 D17).

/// One agent, one radio, M1 answered, run to the 40 s cancel and its first Renew.
fn cancelled_single_radio() -> Harness {
    let mut harness = Harness::new();
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    while harness.state(RADIO_5) != CtrlState::Misconfigured {
        harness.run_for(Duration::from_millis(250));
    }
    harness
}

#[test]
fn a_cancelled_radio_gets_exactly_five_renews_and_none_after() {
    let mut harness = cancelled_single_radio();
    assert_eq!(harness.renews_for(AGENT, FreqBand::BAND_5_GHZ), 1);

    harness.run_for(20 * SECOND);
    assert_eq!(harness.renews_for(AGENT, FreqBand::BAND_5_GHZ), 5);
    let renews = harness.frames_of(MsgType::AP_AUTOCONFIGURATION_RENEW);
    for pair in renews.windows(2).skip(1) {
        assert_eq!(pair[1].0.abs_diff(pair[0].0), SECOND);
    }

    harness.run_for(200 * SECOND);
    assert_eq!(harness.renews_for(AGENT, FreqBand::BAND_5_GHZ), 5);
}

#[test]
fn an_m1_during_the_retry_stops_it() {
    let mut harness = cancelled_single_radio();
    harness.run_for(2 * SECOND);
    let sent = harness.renews_for(AGENT, FreqBand::BAND_5_GHZ);
    assert!((2..5).contains(&sent));

    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    harness.run_for(20 * SECOND);

    assert_eq!(harness.renews_for(AGENT, FreqBand::BAND_5_GHZ), sent);
}

// Upstream carries the count into the next episode (em_configuration.cpp:935-938,
// em_orch_ctrl.cpp:171-175,418-420); here each cancel starts a fresh five (R1).
#[test]
fn a_second_cancel_starts_a_fresh_episode_of_five() {
    let mut harness = cancelled_single_radio();
    harness.run_for(SECOND);
    let first_episode = harness.renews_for(AGENT, FreqBand::BAND_5_GHZ);
    assert!((2..5).contains(&first_episode));

    // The M1 is answered, the agent never follows up: em_config is cancelled again.
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.run_for(100 * SECOND);

    assert_eq!(
        harness.renews_for(AGENT, FreqBand::BAND_5_GHZ),
        first_episode + 5
    );
}

// Each device's episode counts Renews independently of other devices (0014 D17).
#[test]
fn each_device_has_its_own_retry_count() {
    let (mut harness, _, _) = two_radios();
    harness.run_for(20 * SECOND);
    harness.search(OTHER_AGENT);
    harness.m1(OTHER_AGENT, OTHER_RADIO, FreqBand::BAND_5_GHZ);
    // The first agent's episode is over (cancel at 41 s); the second agent's cancel is at 61 s.
    harness.run_for(28 * SECOND);
    assert_eq!(harness.renews_to(AGENT), 5);
    assert_eq!(harness.renews_for(AGENT, FreqBand::BAND_2_4_GHZ), 5);
    assert_eq!(harness.renews_to(OTHER_AGENT), 0);

    harness.run_for(15 * SECOND);
    let second_agent = harness.renews_to(OTHER_AGENT);
    assert!((1..5).contains(&second_agent));
    assert_eq!(harness.renews_to(AGENT), 5);

    harness.run_for(20 * SECOND);
    assert_eq!(harness.renews_to(OTHER_AGENT), 5);
    assert_eq!(harness.renews_for(OTHER_AGENT, FreqBand::BAND_5_GHZ), 5);
    assert_eq!(harness.renews_to(AGENT), 5);
}

// The orchestrator activates one pending stage per pass, newest first. Reached here:
// RADIO_24 runs em_config from the start. RADIO_5 and OTHER_RADIO have their chains removed
// and are submitted again at once, with no pass in between, so both stages are pending.
// The pass at the 40 s cancel activates the newest (OTHER_RADIO) before the hook runs;
// RADIO_5 is still pending, so only the effects of `transient` can mark it.
// The cancel starts one Renew episode for AGENT (0014 D17).
#[test]
fn a_radio_with_a_pending_em_config_stage_is_marked_and_renewed_by_the_cancel() {
    let (mut harness, _, _) = two_radios();
    harness.search(OTHER_AGENT);
    harness.m1(OTHER_AGENT, OTHER_RADIO, FreqBand::BAND_5_GHZ);
    for radio in [RADIO_5, OTHER_RADIO] {
        harness.core.remove_em_config_chain(key(radio), harness.now);
    }
    // The 40 s cancel comes on the idle tick at 41 s; submit after the tick at 40.75 s.
    harness.run_for(Duration::from_millis(40_750));
    assert_eq!(harness.state(RADIO_24), CtrlState::TopoSyncPending);
    for radio in [RADIO_5, OTHER_RADIO] {
        let config = EmConfig {
            radio: key(radio),
            agent_al: harness.owner(radio).unwrap(),
        };
        harness.core.submit_em_config(config, harness.now);
    }
    assert_eq!(harness.state(RADIO_5), CtrlState::Unconfigured);
    assert!(harness.core.orch.active(key(RADIO_5)).is_none());

    harness.run_for(2 * SECOND);
    assert_eq!(harness.state(RADIO_24), CtrlState::Misconfigured);
    assert_eq!(harness.state(RADIO_5), CtrlState::Misconfigured);
    harness.run_for(20 * SECOND);
    assert_eq!(harness.renews_to(AGENT), 5);
    assert_eq!(harness.renews_for(AGENT, FreqBand::BAND_2_4_GHZ), 5);
    assert_eq!(harness.renews_to(OTHER_AGENT), 0);
}

// A move or an eviction is not a cancel (upstream comments out pre_process_cancel in
// remove_chain_for_node, em_orch.cpp:252). A move ends the device's episode when the
// moved radio was its last waiting radio (0014 D17).
#[test]
fn a_move_during_the_retry_stops_it() {
    let mut harness = cancelled_single_radio();
    harness.search(OTHER_AGENT);
    harness.run_for(SECOND);
    let sent = harness.renews_for(AGENT, FreqBand::BAND_5_GHZ);
    assert!((1..5).contains(&sent));
    assert!(harness.core.wakes.contains_key(&AGENT));

    harness.m1(OTHER_AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_eq!(harness.owner(RADIO_5), Some(OTHER_AGENT));
    assert!(!harness.core.wakes.contains_key(&AGENT));
    harness.run_for(10 * SECOND);

    assert_eq!(harness.renews_for(AGENT, FreqBand::BAND_5_GHZ), sent);
    assert_eq!(harness.renews_for(OTHER_AGENT, FreqBand::BAND_5_GHZ), 0);
}

// Eviction drops the device's Renew episode (0014 D17).
#[test]
fn an_eviction_during_the_retry_stops_it() {
    let mut harness = Harness::new();
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    fill_models(&mut harness, 255);
    harness.run_for(42 * SECOND + Duration::from_millis(500));
    let sent = harness.renews_for(AGENT, FreqBand::BAND_5_GHZ);
    assert!((1..5).contains(&sent));

    // AGENT's model is the oldest; the new Search evicts it.
    harness.search(filler_agent(1000));
    assert!(harness.core.peer(AGENT).is_none());
    assert!(harness.core.wakes.is_empty());
    harness.run_for(20 * SECOND);

    assert_eq!(harness.renews_for(AGENT, FreqBand::BAND_5_GHZ), sent);
}

// Per-agent 40 s age (0014 D18 S2-04). Upstream keeps one elapsed time per command type and
// resets it for the whole type (em_orch.cpp:72-88,129-138,222), so an agent held in
// mismatch past 40 s cancelled every agent that onboarded after it.
#[test]
fn an_agent_held_in_mismatch_does_not_cancel_a_new_agent() {
    let (mut harness, _, _) = two_radios();
    harness.run_for(2 * SECOND);
    harness.response(AGENT, b"stranger", &[RADIO_24, RADIO_5]);
    harness.run_for(50 * SECOND);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);

    harness.search(OTHER_AGENT);
    harness.m1(OTHER_AGENT, OTHER_RADIO, FreqBand::BAND_5_GHZ);
    harness.run_for(5 * SECOND);

    assert_eq!(harness.state(OTHER_RADIO), CtrlState::TopoSyncPending);
    let queries_to_new_agent = harness
        .frames_of(MsgType::TOPOLOGY_QUERY)
        .iter()
        .filter(|(_, frame)| frame.remote == OTHER_AGENT)
        .count();
    assert!(queries_to_new_agent >= 1);
    assert_eq!(
        harness.frames_of(MsgType::AP_AUTOCONFIGURATION_RENEW).len(),
        0
    );
}

// A fresh M1 on one radio of an agent restarts the 40 s of its other radios (upstream resets
// the one time of the whole type, em_orch.cpp:129-138,222).
#[test]
fn a_fresh_m1_extends_the_other_radios_of_the_agent() {
    let (mut harness, _, _) = two_radios();
    harness.run_for(30 * SECOND);
    harness.m1(AGENT, RADIO_24, FreqBand::BAND_2_4_GHZ);

    // 50 s after the first M1s: past their old 40 s, 20 s after the fresh M1.
    harness.run_for(20 * SECOND);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    assert_eq!(
        harness.frames_of(MsgType::AP_AUTOCONFIGURATION_RENEW).len(),
        0
    );

    harness.run_for(30 * SECOND);
    assert_eq!(harness.state(RADIO_5), CtrlState::Misconfigured);
}

// The M1 alone restarts the age; it does not wait for the M2 to be handed over.
#[test]
fn a_fresh_m1_extends_the_other_radios_even_when_the_m2_cannot_be_handed_over() {
    let (mut harness, _, _) = two_radios();
    harness.run_for(30 * SECOND);
    harness.core.m2_handoff = M2Handoff::Fail;
    harness.m1(AGENT, RADIO_24, FreqBand::BAND_2_4_GHZ);

    harness.run_for(20 * SECOND);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
}

// Upstream cancels the whole command type when a radio in another state is stuck
// (em_orch_ctrl.cpp:142-150); here only the radios of its agent are cancelled.
#[test]
fn a_stuck_radio_cancels_only_the_radios_of_its_agent() {
    let (mut harness, _, _) = two_radios();
    for radio in [RADIO_24, RADIO_5] {
        harness.core.nodes.table.get_mut(key(radio)).unwrap().state = CtrlState::Unconfigured;
    }
    harness.run_for(20 * SECOND);
    harness.search(OTHER_AGENT);
    harness.m1(OTHER_AGENT, OTHER_RADIO, FreqBand::BAND_5_GHZ);

    harness.run_for(22 * SECOND);

    assert_eq!(harness.state(RADIO_24), CtrlState::Misconfigured);
    assert_eq!(harness.state(RADIO_5), CtrlState::Misconfigured);
    assert!((1..5).contains(&harness.renews_for(AGENT, FreqBand::BAND_2_4_GHZ)));
    assert_eq!(harness.state(OTHER_RADIO), CtrlState::TopoSyncPending);
    assert_eq!(harness.renews_for(OTHER_AGENT, FreqBand::BAND_5_GHZ), 0);
}

// Upstream's type cancel marks only the candidates of cancelled em_config commands
// (em_orch.cpp:270-301). A sibling radio that finished its chain is not one of them.
// The device's Renew episode still waits for that sibling's fresh M1 (0014 D17).
#[test]
fn a_stuck_radio_leaves_a_finished_sibling_radio_of_its_agent_alone() {
    let mut harness = Harness::new();
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_24, FreqBand::BAND_2_4_GHZ);
    harness.run_for(2 * SECOND);
    harness.response(AGENT, b"front", &[RADIO_24]);
    harness.run_for(SECOND);
    assert_eq!(harness.state(RADIO_24), CtrlState::TopoSynchronized);
    assert!(!harness.core.orch.is_type_in_progress(CommandType::EmConfig));

    // RADIO_5 gets a good M1, then a second one whose M2 cannot be handed over. The M2 is
    // built before any state change, so a build failure would leave the radio as it was;
    // only the hand-off, which comes after the state change, can leave it in wsc_m1_pending
    // with its stage active.
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.core.m2_handoff = M2Handoff::Fail;
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_eq!(harness.state(RADIO_5), CtrlState::WscM1Pending);
    assert!(harness.core.orch.active(key(RADIO_5)).is_some());

    harness.run_for(60 * SECOND);

    assert_eq!(harness.state(RADIO_5), CtrlState::Misconfigured);
    assert_eq!(harness.renews_to(AGENT), 5);
    assert_eq!(harness.state(RADIO_24), CtrlState::TopoSynchronized);
    assert_eq!(harness.renews_for(AGENT, FreqBand::BAND_2_4_GHZ), 5);
}

// Rule (b) of the 40 s cancel: a radio stuck outside topo_sync_pending cancels
// em_config for its agent, and only the cancel hook marks and renews, for active stages.
// A stage still pending is dropped silently, as upstream (em_orch.cpp:278-302).
#[test]
fn a_pending_stage_of_the_agent_is_dropped_silently_by_a_non_topology_cancel() {
    let mut harness = Harness::new();
    harness.search(AGENT);
    harness.search(OTHER_AGENT);
    harness.m1(AGENT, RADIO_24, FreqBand::BAND_2_4_GHZ);
    harness.run_for(2 * SECOND);
    // RADIO_24 (X) is put in wsc_m1_pending by an M1 whose M2 cannot be handed over; its
    // stage stays active.
    harness.core.m2_handoff = M2Handoff::Fail;
    harness.m1(AGENT, RADIO_24, FreqBand::BAND_2_4_GHZ);
    harness.core.m2_handoff = M2Handoff::Deliver;
    assert_eq!(harness.state(RADIO_24), CtrlState::WscM1Pending);
    assert!(harness.core.orch.active(key(RADIO_24)).is_some());
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.m1(OTHER_AGENT, OTHER_RADIO, FreqBand::BAND_5_GHZ);
    for radio in [RADIO_5, OTHER_RADIO] {
        harness.core.remove_em_config_chain(key(radio), harness.now);
    }

    // The cancel comes on the idle tick after 40 s of age; submit just before it. The pass
    // activates the newest pending stage (OTHER_RADIO) and leaves RADIO_5 (Y) pending.
    harness.run_for(Duration::from_millis(40_750));
    for radio in [RADIO_5, OTHER_RADIO] {
        let config = EmConfig {
            radio: key(radio),
            agent_al: harness.owner(radio).unwrap(),
        };
        harness.core.submit_em_config(config, harness.now);
    }
    assert!(harness.core.orch.active(key(RADIO_5)).is_none());
    assert!(harness.has_em_config_command(RADIO_5));
    assert_eq!(harness.state(RADIO_24), CtrlState::WscM1Pending);
    assert_eq!(harness.renews_for(AGENT, FreqBand::BAND_2_4_GHZ), 0);

    harness.run_for(Duration::from_millis(250));
    assert_eq!(harness.state(RADIO_24), CtrlState::Misconfigured);
    assert_eq!(harness.renews_for(AGENT, FreqBand::BAND_2_4_GHZ), 1);
    assert_eq!(harness.state(RADIO_5), CtrlState::Unconfigured);
    assert_eq!(harness.renews_for(AGENT, FreqBand::BAND_5_GHZ), 0);
    assert!(!harness.has_em_config_command(RADIO_5));
    assert_ne!(harness.state(OTHER_RADIO), CtrlState::Misconfigured);

    harness.run_for(20 * SECOND);
    assert_eq!(harness.renews_for(AGENT, FreqBand::BAND_2_4_GHZ), 5);
    assert_eq!(harness.state(RADIO_5), CtrlState::Unconfigured);
    assert_eq!(harness.renews_for(AGENT, FreqBand::BAND_5_GHZ), 0);
    assert_eq!(harness.renews_for(OTHER_AGENT, FreqBand::BAND_5_GHZ), 0);
    assert_ne!(harness.state(OTHER_RADIO), CtrlState::Misconfigured);
}

/// The ordinary reset rows with admission enabled (0014 D14, D15).
const GATED_RESET: &str = r#"{
  "em-rs:Config": {
    "version": 1,
    "device_profiles": {"home": {"bands": {"5": ["front", "back"], "2.4": ["front"]}}},
    "devices": {
      "02:00:00:00:00:01": {"state": "approved", "device_profile": "home"},
      "02:00:00:00:00:07": {"state": "rejected"}
    },
    "admission": {"shared_with_upstream": false, "discovery_timeout_secs": 60}
  },
  "wfa-dataelements:Reset": {
    "NetworkSSIDList": [
      {"SSID": "front", "PassPhrase": "front-pass", "Band": ["2.4", "5"], "Enable": true,
       "HaulType": ["Fronthaul"], "AuthType": "WPA2 Personal"},
      {"SSID": "back", "PassPhrase": "back-pass", "Band": ["2.4", "5"], "Enable": true,
       "HaulType": ["Backhaul"], "AuthType": "WPA3 Personal"}
    ]
  }
}"#;

impl Harness {
    fn gated(reset: &str) -> Self {
        let start = fixed_now();
        let config = em_db::load_config_str(reset).unwrap();
        let mut core = CtrlCore::with_sources(
            config.networks,
            false,
            SeededRandom::new(CORE_SEED),
            fixed_now,
        )
        .with_policy(config.policy.unwrap());
        core.registered(CONTROLLER).unwrap();
        Self {
            core,
            peer_random: SeededRandom::new(PEER_SEED),
            start,
            now: start,
            frames: Vec::new(),
            ids: MsgIdCounter::new(),
        }
    }
}

fn assert_tear_down(harness: &Harness, agent: MacAddr, mut radio: AgentRadio) {
    let m2s = harness.frames_of(MsgType::AP_AUTOCONFIGURATION_WSC);
    assert_eq!(m2s.len(), 1);
    let frame = m2s[0].1;
    assert_eq!(frame.remote, agent);
    assert_eq!(wsc_count(&frame.cmdu), 1);
    let configs = wsc::accept_m2(
        &mut radio.session,
        AgentState::WscM2Pending,
        CONTROLLER,
        &frame.cmdu,
    )
    .unwrap();
    assert_eq!(configs.len(), 1);
    assert_eq!(configs[0].ssid, b"");
    assert!(configs[0].network_key.is_empty());
    assert!(configs[0].multi_ap.tear_down);
}

fn assert_single_ssid_m2(harness: &Harness, agent: MacAddr, session: &mut Session, ssid: &[u8]) {
    let m2s = harness.frames_of(MsgType::AP_AUTOCONFIGURATION_WSC);
    assert_eq!(m2s.len(), 1);
    assert_eq!(m2s[0].1.remote, agent);
    let configs = wsc::accept_m2(
        session,
        AgentState::WscM2Pending,
        CONTROLLER,
        &m2s[0].1.cmdu,
    )
    .unwrap();
    assert_eq!(configs.len(), 1);
    assert_eq!(configs[0].ssid, ssid);
    assert!(!configs[0].multi_ap.tear_down);
}

#[test]
fn an_approved_agent_gets_the_same_multi_bss_m2_as_without_the_gate() {
    let mut ungated = Harness::new();
    ungated.search(AGENT);
    ungated.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);

    let mut harness = Harness::gated(GATED_RESET);
    harness.search(AGENT);
    let mut radio = harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    let m2s = harness.frames_of(MsgType::AP_AUTOCONFIGURATION_WSC);
    assert_eq!(m2s.len(), 1);
    let frame = m2s[0].1;
    assert_eq!(
        frame,
        ungated.frames_of(MsgType::AP_AUTOCONFIGURATION_WSC)[0].1
    );
    let configs = wsc::accept_m2(
        &mut radio.session,
        AgentState::WscM2Pending,
        CONTROLLER,
        &frame.cmdu,
    )
    .unwrap();
    assert_eq!(configs.len(), 2);
    assert_eq!(configs[0].ssid, b"front");
    assert!(configs[0].multi_ap.fronthaul_bss);
    assert_eq!(configs[1].ssid, b"back");
    assert!(configs[1].multi_ap.backhaul_bss);
    // The same event pass advances WscM2Sent to TopoSyncPending.
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
}

#[test]
fn a_rejected_agent_gets_tear_down_and_proceeds_to_topology_queries() {
    let mut harness = Harness::gated(GATED_RESET);
    harness.search(OTHER_AGENT);
    let radio = harness.m1(OTHER_AGENT, OTHER_RADIO, FreqBand::BAND_5_GHZ);
    assert_tear_down(&harness, OTHER_AGENT, radio);
    // The same event pass advances WscM2Sent to TopoSyncPending.
    assert_eq!(harness.state(OTHER_RADIO), CtrlState::TopoSyncPending);

    harness.run_for(2 * SECOND);
    let queries = harness.frames_of(MsgType::TOPOLOGY_QUERY);
    assert_eq!(queries.len(), 2);
    assert!(queries.iter().all(|(_, frame)| frame.remote == OTHER_AGENT));
}

#[test]
fn an_unknown_agent_is_discovered_on_search_and_gets_tear_down() {
    let mut harness = Harness::gated(GATED_RESET);
    let unknown = filler_agent(0);
    harness.search(unknown);
    assert_eq!(
        harness.core.admission.as_ref().unwrap().state(unknown),
        Some(crate::admission::State::Discovered)
    );
    let radio = harness.m1(unknown, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_tear_down(&harness, unknown, radio);
}

#[test]
fn with_admission_an_m1_without_a_peer_model_gets_tear_down_without_creating_state() {
    for agent in [AGENT, OTHER_AGENT, filler_agent(0)] {
        let mut harness = Harness::gated(GATED_RESET);
        let radio = harness.m1(agent, RADIO_5, FreqBand::BAND_5_GHZ);
        assert_eq!(harness.frames.len(), 1);
        assert_tear_down(&harness, agent, radio);
        harness.assert_radio_absent(RADIO_5);
        assert!(harness.core.models.is_empty());
        assert!(harness.core.model_order.is_empty());
        assert!(harness.core.next_deadline().is_none());
        assert!(!harness.has_em_config_command(RADIO_5));
    }
}

#[test]
fn discovery_times_out_from_first_search_even_while_unregistered() {
    let mut harness = Harness::gated(GATED_RESET);
    let unknown = filler_agent(0);
    harness.search(unknown);
    let deadline = harness.now + 60 * SECOND;
    assert_eq!(harness.core.next_deadline(), Some(deadline));
    harness.run_for(30 * SECOND);
    harness.search(unknown);
    harness.core.unregistered();
    assert_eq!(harness.core.next_deadline(), Some(deadline));
    harness.run_for(31 * SECOND);
    assert_eq!(
        harness.core.admission.as_ref().unwrap().state(unknown),
        Some(crate::admission::State::AutoRejected)
    );
    assert!(harness.core.next_deadline().is_none());
}

#[test]
fn a_full_peer_table_evicts_the_oldest_unknown_instead_of_the_approved_agent() {
    let mut harness = Harness::gated(GATED_RESET);
    harness.search(AGENT);
    fill_models(&mut harness, 255);
    assert_eq!(harness.core.models.len(), 256);
    assert_eq!(harness.core.model_order.front(), Some(&AGENT));

    let newcomer = filler_agent(1000);
    harness.search(newcomer);
    assert_eq!(harness.core.models.len(), 256);
    assert!(harness.core.peer(AGENT).is_some());
    assert!(harness.core.peer(filler_agent(0)).is_none());
    assert!(harness.core.peer(filler_agent(1)).is_some());
    assert!(harness.core.peer(newcomer).is_some());
}

#[test]
fn a_search_gets_a_response_without_a_new_peer_when_all_models_are_decided() {
    let devices = (0..256)
        .map(|index| format!(r#""{}":{{"state":"rejected"}}"#, filler_agent(index)))
        .collect::<Vec<_>>()
        .join(",");
    let reset = format!(
        r#"{{"em-rs:Config":{{"version":1,"device_profiles":{{"home":{{"bands":{{"5":["front"]}}}}}},
             "devices":{{{devices}}},"admission":{{"shared_with_upstream":false}}}},{}"#,
        &RESET[1..]
    );
    let mut harness = Harness::gated(&reset);
    fill_models(&mut harness, 256);
    assert_eq!(harness.core.models.len(), 256);
    harness.frames.clear();

    let newcomer = filler_agent(1000);
    harness.search(newcomer);
    let responses = harness.frames_of(MsgType::AP_AUTOCONFIGURATION_RESPONSE);
    assert_eq!(responses.len(), 1);
    assert_eq!(responses[0].1.remote, newcomer);
    assert!(harness.core.peer(newcomer).is_none());
    assert_eq!(harness.core.models.len(), 256);
    assert_eq!(
        harness.core.admission.as_ref().unwrap().state(newcomer),
        Some(crate::admission::State::Discovered)
    );
}

// intentional-difference:admission-gate: upstream drops an M1 from an agent without a data model
#[test]
fn the_gate_answers_the_same_model_less_m1_that_upstream_drops() {
    let mut gated = Harness::gated(GATED_RESET);
    let mut ungated = Harness::new();
    let (m1, session) = gated.build_m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);

    gated.send(AGENT, &m1);
    assert_eq!(gated.frames.len(), 1);
    assert_tear_down(&gated, AGENT, AgentRadio { session });

    ungated.send(AGENT, &m1);
    assert_eq!(ungated.frames, []);
}

fn assert_refused_sender_cannot_take_radio(sender: MacAddr) {
    let mut harness = Harness::gated(GATED_RESET);
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.search(sender);
    harness.run_for(Duration::from_millis(100));
    harness.frames.clear();

    assert_eq!(harness.owner(RADIO_5), Some(AGENT));
    let state = harness.state(RADIO_5);
    let chain_agent = harness.chain_agent(RADIO_5);
    assert_eq!(chain_agent, Some(AGENT));
    let chain = harness.core.orch.active(key(RADIO_5)).unwrap().chain;
    let deadline = harness.proto_deadline(RADIO_5).unwrap();

    let radio = harness.m1(sender, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_eq!(harness.frames.len(), 1);
    assert_tear_down(&harness, sender, radio);
    assert_eq!(harness.owner(RADIO_5), Some(AGENT));
    assert_eq!(harness.state(RADIO_5), state);
    assert_eq!(harness.chain_agent(RADIO_5), chain_agent);
    assert_eq!(harness.core.orch.active(key(RADIO_5)).unwrap().chain, chain);
    assert_eq!(harness.proto_deadline(RADIO_5), Some(deadline));
}

#[test]
fn a_pending_sender_gets_tear_down_without_taking_another_agents_radio() {
    assert_refused_sender_cannot_take_radio(filler_agent(0));
}

#[test]
fn a_rejected_sender_gets_tear_down_without_taking_another_agents_radio() {
    assert_refused_sender_cannot_take_radio(OTHER_AGENT);
}

#[test]
fn with_admission_a_fifth_radio_gets_tear_down_without_changing_the_other_radios() {
    let mut harness = Harness::gated(GATED_RESET);
    harness.search(AGENT);
    let radios = [0, 1, 2, 3].map(|n| radio_mac(1, n));
    for radio in radios {
        harness.m1(AGENT, radio, FreqBand::BAND_5_GHZ);
    }
    harness.run_for(Duration::from_millis(100));
    harness.frames.clear();
    let radio_state = |harness: &Harness| {
        radios.map(|radio| {
            (
                harness.owner(radio),
                harness.state(radio),
                harness.chain_agent(radio),
                harness.proto_deadline(radio),
            )
        })
    };
    let before = radio_state(&harness);

    let fifth = radio_mac(1, 4);
    let radio = harness.m1(AGENT, fifth, FreqBand::BAND_5_GHZ);

    assert_eq!(harness.frames.len(), 1);
    assert_tear_down(&harness, AGENT, radio);
    harness.assert_radio_absent(fifth);
    assert_eq!(radio_state(&harness), before);
}

#[test]
fn with_admission_only_the_approved_agents_m1_refreshes_its_peer_model() {
    let mut harness = Harness::gated(GATED_RESET);
    let pending = filler_agent(0);
    harness.search(pending);
    harness.search(AGENT);
    harness.search(OTHER_AGENT);
    harness.frames.clear();
    assert_eq!(harness.core.model_order, [pending, AGENT, OTHER_AGENT]);

    let radio = harness.m1(pending, OTHER_RADIO, FreqBand::BAND_5_GHZ);
    assert_tear_down(&harness, pending, radio);
    assert_eq!(harness.core.model_order, [pending, AGENT, OTHER_AGENT]);

    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_eq!(harness.core.model_order, [pending, OTHER_AGENT, AGENT]);
}

#[test]
fn a_rejected_agent_with_zero_bsses_reaches_topo_synchronized() {
    for zero_local_interfaces in [false, true] {
        let mut harness = Harness::gated(GATED_RESET);
        harness.search(OTHER_AGENT);
        let radio = harness.m1(OTHER_AGENT, OTHER_RADIO, FreqBand::BAND_5_GHZ);
        assert_tear_down(&harness, OTHER_AGENT, radio);
        assert_eq!(harness.state(OTHER_RADIO), CtrlState::TopoSyncPending);

        harness.run_for(SECOND);
        let queries = harness.frames_of(MsgType::TOPOLOGY_QUERY);
        let (_, query) = queries.last().unwrap();
        assert_eq!(query.remote, OTHER_AGENT);
        let msg_id = header_of(&query.cmdu).msg_id;
        if zero_local_interfaces {
            // intentional-difference:zero-local-interfaces
            harness.response_with_zero_local_interfaces(OTHER_AGENT, &[OTHER_RADIO], msg_id);
        } else {
            // intentional-difference:radio-interface-without-bss
            harness.response_with_zero_bsses(OTHER_AGENT, &[OTHER_RADIO], msg_id);
        }
        assert_eq!(harness.state(OTHER_RADIO), CtrlState::TopoSynchronized);

        harness.run_for(60 * SECOND);
        assert!(
            harness
                .frames_of(MsgType::AP_AUTOCONFIGURATION_RENEW)
                .iter()
                .all(|(_, frame)| frame.remote != OTHER_AGENT)
        );
        assert_eq!(harness.state(OTHER_RADIO), CtrlState::TopoSynchronized);
    }
}

const ORDERED_PROFILE_AGENT: MacAddr = MacAddr::new([2, 0, 0, 0, 0, 3]);
const BAND_LIMITED_AGENT: MacAddr = MacAddr::new([2, 0, 0, 0, 0, 4]);
const PER_DEVICE_RESET: &str = r#"{
  "em-rs:Config": {
    "version": 1,
    "device_profiles": {
      "a": {"bands": {"5": ["front"], "2.4": ["back"]}},
      "b": {"bands": {"5": ["back"]}},
      "ordered": {"bands": {"5": ["back", "front"]}},
      "band-limited": {"bands": {"2.4": ["front"]}}
    },
    "devices": {
      "02:00:00:00:00:01": {"state": "approved", "device_profile": "a"},
      "02:00:00:00:00:07": {"state": "approved", "device_profile": "b"},
      "02:00:00:00:00:03": {"state": "approved", "device_profile": "ordered"},
      "02:00:00:00:00:04": {"state": "approved", "device_profile": "band-limited"}
    },
    "admission": {"shared_with_upstream": false, "discovery_timeout_secs": 60}
  },
  "wfa-dataelements:Reset": {
    "NetworkSSIDList": [
      {"SSID": "front", "PassPhrase": "front-pass", "Band": ["2.4", "5"], "Enable": true,
       "HaulType": ["Fronthaul"], "AuthType": "WPA2 Personal"},
      {"SSID": "back", "PassPhrase": "back-pass", "Band": ["2.4", "5"], "Enable": true,
       "HaulType": ["Backhaul"], "AuthType": "WPA3 Personal"}
    ]
  }
}"#;

#[test]
fn an_approved_device_gets_its_profile_rows_in_list_order() {
    // intentional-difference:per-device-m2-selection
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(ORDERED_PROFILE_AGENT);
    let mut radio = harness.m1(ORDERED_PROFILE_AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    let m2s = harness.frames_of(MsgType::AP_AUTOCONFIGURATION_WSC);
    assert_eq!(m2s.len(), 1);
    assert_eq!(m2s[0].1.remote, ORDERED_PROFILE_AGENT);
    let configs = wsc::accept_m2(
        &mut radio.session,
        AgentState::WscM2Pending,
        CONTROLLER,
        &m2s[0].1.cmdu,
    )
    .unwrap();
    assert_eq!(configs.len(), 2);
    assert_eq!(configs[0].ssid, b"back");
    assert_eq!(configs[1].ssid, b"front");
    assert_eq!(
        harness.core.sent_m2.get(&key(RADIO_5)).unwrap().ssids,
        [b"back".as_slice(), b"front".as_slice()]
    );
}

#[test]
fn two_approved_devices_get_their_own_ssids() {
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    for (agent, radio, ssid) in [
        (AGENT, RADIO_5, b"front".as_slice()),
        (OTHER_AGENT, OTHER_RADIO, b"back".as_slice()),
    ] {
        harness.frames.clear();
        harness.search(agent);
        let mut radio = harness.m1(agent, radio, FreqBand::BAND_5_GHZ);
        let m2s = harness.frames_of(MsgType::AP_AUTOCONFIGURATION_WSC);
        assert_eq!(m2s.len(), 1);
        assert_eq!(m2s[0].1.remote, agent);
        let configs = wsc::accept_m2(
            &mut radio.session,
            AgentState::WscM2Pending,
            CONTROLLER,
            &m2s[0].1.cmdu,
        )
        .unwrap();
        assert_eq!(configs.len(), 1);
        assert_eq!(configs[0].ssid, ssid);
    }
}

#[test]
fn the_device_key_is_the_cmdu_sender_not_the_m1_mac_attribute() {
    // 0014 D5 step 1: the sender selects the device profile.
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    harness.search(OTHER_AGENT);
    let (cmdu, mut session) = harness.build_m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_eq!(wsc::parse_m1(&cmdu).unwrap().enrollee_mac(), AGENT);
    harness.send(OTHER_AGENT, &cmdu);

    let m2s = harness.frames_of(MsgType::AP_AUTOCONFIGURATION_WSC);
    assert_eq!(m2s.len(), 1);
    assert_eq!(m2s[0].1.remote, OTHER_AGENT);
    let configs = wsc::accept_m2(
        &mut session,
        AgentState::WscM2Pending,
        CONTROLLER,
        &m2s[0].1.cmdu,
    )
    .unwrap();
    assert_eq!(configs.len(), 1);
    assert_eq!(configs[0].ssid, b"back");
}

#[test]
fn an_approved_device_without_rows_for_the_band_gets_a_tear_down() {
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(BAND_LIMITED_AGENT);
    let radio = harness.m1(BAND_LIMITED_AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_tear_down(&harness, BAND_LIMITED_AGENT, radio);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);

    // The replacement chain waits for the radio to become idle.
    harness.frames.clear();
    let radio = harness.m1(BAND_LIMITED_AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_tear_down(&harness, BAND_LIMITED_AGENT, radio);
    assert_eq!(harness.state(RADIO_5), CtrlState::WscM2Sent);
    let record = harness.core.sent_m2.get(&key(RADIO_5)).unwrap();
    assert_eq!(record.ssids, [] as [Vec<u8>; 0]);
}

#[test]
fn an_approved_device_on_a_band_outside_the_profile_lists_gets_a_tear_down() {
    // per-device-m2-selection, 0014 E4 J1: 60 GHz has no profile list.
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    let radio = harness.m1(AGENT, RADIO_5, FreqBand::BAND_60_GHZ);
    assert_tear_down(&harness, AGENT, radio);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    assert_eq!(
        harness.core.nodes().get(key(RADIO_5)).unwrap().band,
        Some(FreqBand::BAND_60_GHZ)
    );
    let record = harness.core.sent_m2.get(&key(RADIO_5)).unwrap();
    assert_eq!(record.ssids, [] as [Vec<u8>; 0]);
}

#[test]
fn a_pending_device_in_the_radio_flow_records_an_empty_m2() {
    let mut harness = Harness::gated(GATED_RESET);
    let pending = filler_agent(0);
    harness.search(pending);
    let (cmdu, session) = harness.build_m1(pending, RADIO_5, FreqBand::BAND_5_GHZ);
    let nonce = wsc::parse_m1(&cmdu).unwrap().enrollee_nonce();
    harness.send(pending, &cmdu);

    assert_tear_down(&harness, pending, AgentRadio { session });
    let record = harness.core.sent_m2.get(&key(RADIO_5)).unwrap();
    assert_eq!(record.ssids, [] as [Vec<u8>; 0]);
    assert_eq!(record.nonce, nonce);
}

#[test]
fn the_record_holds_the_answered_nonce() {
    let mut harness = Harness::gated(GATED_RESET);
    harness.search(AGENT);
    for _ in 0..2 {
        let (cmdu, _) = harness.build_m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
        let nonce = wsc::parse_m1(&cmdu).unwrap().enrollee_nonce();
        harness.send(AGENT, &cmdu);
        assert_eq!(
            harness.core.sent_m2.get(&key(RADIO_5)).unwrap().nonce,
            nonce
        );
    }
}

#[test]
fn a_fresh_m1_in_wsc_m2_sent_is_answered() {
    // intentional-difference:fresh-m1-supersedes
    let mut harness = Harness::gated(GATED_RESET);
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_eq!(harness.state(RADIO_5), CtrlState::WscM2Sent);
    let before = harness.frames_of(MsgType::AP_AUTOCONFIGURATION_WSC).len();

    let (cmdu, _) = harness.build_m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    let nonce = wsc::parse_m1(&cmdu).unwrap().enrollee_nonce();
    assert_ne!(
        harness.core.sent_m2.get(&key(RADIO_5)).unwrap().nonce,
        nonce
    );
    harness.send(AGENT, &cmdu);

    let m2s = harness.frames_of(MsgType::AP_AUTOCONFIGURATION_WSC);
    assert_eq!(m2s.len(), before + 1);
    assert_eq!(m2s[before].1.remote, AGENT);
    assert_eq!(
        harness.core.sent_m2.get(&key(RADIO_5)).unwrap().nonce,
        nonce
    );
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    assert!(harness.core.orch.is_type_in_progress(CommandType::EmConfig));
}

#[test]
fn an_identical_m1_retransmission_in_wsc_m2_sent_is_ignored() {
    let mut harness = Harness::gated(GATED_RESET);
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    let (cmdu, _) = harness.build_m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    let nonce = wsc::parse_m1(&cmdu).unwrap().enrollee_nonce();
    harness.send(AGENT, &cmdu);
    assert_eq!(harness.state(RADIO_5), CtrlState::WscM2Sent);
    let ssids = [b"front".to_vec(), b"back".to_vec()];
    let record = harness.core.sent_m2.get(&key(RADIO_5)).unwrap();
    assert_eq!(record.nonce, nonce);
    assert_eq!(record.ssids, ssids);
    let before = harness.frames.len();

    harness.send(AGENT, &cmdu);

    assert_eq!(harness.frames.len(), before);
    assert_eq!(harness.state(RADIO_5), CtrlState::WscM2Sent);
    let record = harness.core.sent_m2.get(&key(RADIO_5)).unwrap();
    assert_eq!(record.nonce, nonce);
    assert_eq!(record.ssids, ssids);
}

fn m1_with_changed_wsc_attribute(cmdu: &[u8], id: WscAttrId) -> Vec<u8> {
    let (_, area) = CmduHeader::parse(cmdu).unwrap();
    let wsc = TlvIter::new(area)
        .map(Result::unwrap)
        .find(|tlv| tlv.tlv_type == TlvType::WSC)
        .unwrap();
    let attr = WscAttrIter::new(wsc.value)
        .map(Result::unwrap)
        .find(|attr| attr.id == id.0)
        .unwrap();
    let offset = attr.value.as_ptr().addr() - cmdu.as_ptr().addr();
    let mut changed = cmdu.to_vec();
    changed[offset + attr.value.len() - 1] ^= 1;
    changed
}

#[test]
fn an_m1_with_the_recorded_nonce_and_another_public_key_is_a_retransmission() {
    // intentional-difference:fresh-m1-supersedes
    let mut harness = Harness::gated(GATED_RESET);
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    let (cmdu, _) = harness.build_m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    let nonce = wsc::parse_m1(&cmdu).unwrap().enrollee_nonce();
    harness.send(AGENT, &cmdu);
    assert_eq!(harness.state(RADIO_5), CtrlState::WscM2Sent);
    assert_eq!(harness.core.sent_m2[&key(RADIO_5)].nonce, nonce);
    let before = harness.frames.len();

    let changed_key = m1_with_changed_wsc_attribute(&cmdu, WscAttrId::PUBLIC_KEY);
    assert_eq!(wsc::parse_m1(&changed_key).unwrap().enrollee_nonce(), nonce);
    harness.send(AGENT, &changed_key);
    assert_eq!(harness.frames.len(), before);
    assert_eq!(harness.state(RADIO_5), CtrlState::WscM2Sent);

    let changed_nonce = m1_with_changed_wsc_attribute(&cmdu, WscAttrId::ENROLLEE_NONCE);
    let fresh_nonce = wsc::parse_m1(&changed_nonce).unwrap().enrollee_nonce();
    assert_ne!(fresh_nonce, nonce);
    harness.send(AGENT, &changed_nonce);
    assert_eq!(harness.frames.len(), before + 1);
    let (_, m2) = &harness.frames[before];
    assert_eq!(m2.remote, AGENT);
    assert_eq!(
        header_of(&m2.cmdu).msg_type,
        MsgType::AP_AUTOCONFIGURATION_WSC
    );
    assert_eq!(harness.core.sent_m2[&key(RADIO_5)].nonce, fresh_nonce);
}

#[test]
fn without_the_gate_a_fresh_m1_in_wsc_m2_sent_is_still_ignored() {
    let mut harness = Harness::new();
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_eq!(harness.state(RADIO_5), CtrlState::WscM2Sent);
    let before = harness.frames.len();

    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);

    assert_eq!(harness.frames.len(), before);
    assert_eq!(harness.state(RADIO_5), CtrlState::WscM2Sent);
}

#[test]
fn a_fresh_m1_clears_the_query_mids() {
    let mut harness = Harness::gated(GATED_RESET);
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.run_for(SECOND);
    let mid = harness.last_query_mid(AGENT);
    assert!(harness.core.query_mids[&AGENT].contains(&mid));

    // A second M2 would clear the Query MIDs before the fresh-M1 check runs.
    harness
        .core
        .nodes
        .table
        .get_mut(key(RADIO_5))
        .unwrap()
        .state = CtrlState::WscM2Sent;
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);

    assert!(!harness.core.query_mids.contains_key(&AGENT));
}

#[test]
fn a_fresh_m1_restarts_topology_sync_end_to_end() {
    // intentional-difference:fresh-m1-supersedes
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_eq!(
        harness.frames_of(MsgType::AP_AUTOCONFIGURATION_WSC).len(),
        1
    );
    harness.run_for(SECOND);
    let first_mid = harness.last_query_mid(AGENT);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);

    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_eq!(harness.state(RADIO_5), CtrlState::WscM2Sent);
    harness.frames.clear();
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_eq!(
        harness.frames_of(MsgType::AP_AUTOCONFIGURATION_WSC).len(),
        1
    );
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);

    let report = [(RADIO_5, b"front".as_slice())];
    harness.response_with_bsses(AGENT, &report, first_mid);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    assert!(!harness.mismatch(RADIO_5));

    harness.run_for(SECOND);
    let next_mid = harness.last_query_mid(AGENT);
    assert_ne!(next_mid, first_mid);
    harness.response_with_bsses(AGENT, &report, next_mid);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSynchronized);
}

#[test]
fn a_fresh_m1_replaces_the_recorded_ssids() {
    // intentional-difference:fresh-m1-supersedes (0014 D6, E4)
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    let (first_m1, mut first_session) = harness.build_m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.send(AGENT, &first_m1);
    assert_single_ssid_m2(&harness, AGENT, &mut first_session, b"front");
    harness.run_for(SECOND);
    let first_mid = harness.last_query_mid(AGENT);
    harness.response_with_bsses(AGENT, &[(RADIO_5, b"front")], first_mid);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSynchronized);

    // The same radio's new RF Band selects the other row of the device profile.
    harness.frames.clear();
    let (second_m1, mut second_session) = harness.build_m1(AGENT, RADIO_5, FreqBand::BAND_2_4_GHZ);
    assert_ne!(
        wsc::parse_m1(&first_m1).unwrap().enrollee_nonce(),
        wsc::parse_m1(&second_m1).unwrap().enrollee_nonce()
    );
    harness.send(AGENT, &second_m1);
    assert_single_ssid_m2(&harness, AGENT, &mut second_session, b"back");
    harness.run_for(SECOND);
    let mid = harness.last_query_mid(AGENT);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);

    harness.response_with_bsses(AGENT, &[(RADIO_5, b"front")], mid);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    harness.response_with_bsses(AGENT, &[(RADIO_5, b"back")], mid);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSynchronized);
}

#[test]
fn without_the_section_nothing_is_recorded() {
    let mut harness = Harness::new();
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert!(harness.core.sent_m2.is_empty());
}

#[test]
fn a_response_to_an_old_query_is_ignored() {
    // intentional-difference:topology-response-mid
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.run_for(SECOND);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    let mid = harness.last_query_mid(AGENT);

    harness.response_with_zero_bsses(AGENT, &[RADIO_5], mid.wrapping_sub(1));
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    assert!(!harness.mismatch(RADIO_5));

    harness.response_with_zero_bsses(AGENT, &[RADIO_5], mid);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSynchronized);
}

#[test]
fn a_new_m2_clears_the_query_mids() {
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.run_for(SECOND);
    let old_mid = harness.last_query_mid(AGENT);
    assert!(harness.core.query_mids[&AGENT].contains(&old_mid));

    harness.m1(AGENT, RADIO_24, FreqBand::BAND_2_4_GHZ);
    assert!(harness.core.sent_m2.contains_key(&key(RADIO_24)));
    assert!(!harness.core.query_mids.contains_key(&AGENT));

    harness.response_with_zero_bsses(AGENT, &[RADIO_5], old_mid);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    assert_eq!(harness.state(RADIO_24), CtrlState::TopoSyncPending);
}

#[test]
fn a_late_response_to_the_old_owner_after_a_move_is_ignored() {
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    harness.search(OTHER_AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.m1(AGENT, RADIO_24, FreqBand::BAND_2_4_GHZ);
    harness.run_for(SECOND);
    let old_mid = harness.last_query_mid(AGENT);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    assert_eq!(harness.state(RADIO_24), CtrlState::TopoSyncPending);

    harness.m1(OTHER_AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_eq!(harness.owner(RADIO_5), Some(OTHER_AGENT));
    harness.response_with_bsses(AGENT, &[(RADIO_5, b"front"), (RADIO_24, b"back")], old_mid);
    assert!(!harness.mismatch(RADIO_24));
    assert_eq!(harness.state(RADIO_24), CtrlState::TopoSyncPending);

    harness.run_for(SECOND);
    let new_mid = harness.last_query_mid(AGENT);
    assert_ne!(new_mid, old_mid);
    harness.response_with_bsses(AGENT, &[(RADIO_24, b"back")], new_mid);
    assert_eq!(harness.state(RADIO_24), CtrlState::TopoSynchronized);
}

#[test]
fn a_late_report_of_only_the_remaining_radio_after_a_move_is_ignored() {
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    harness.search(OTHER_AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.m1(AGENT, RADIO_24, FreqBand::BAND_2_4_GHZ);
    harness.run_for(SECOND);
    let old_mid = harness.last_query_mid(AGENT);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    assert_eq!(harness.state(RADIO_24), CtrlState::TopoSyncPending);

    harness.m1(OTHER_AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_eq!(harness.owner(RADIO_5), Some(OTHER_AGENT));
    harness.response_with_bsses(AGENT, &[(RADIO_24, b"back")], old_mid);

    assert_eq!(harness.state(RADIO_24), CtrlState::TopoSyncPending);
}

#[test]
fn the_query_mid_set_keeps_the_last_64() {
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    // Pause the orchestrator timeout while the radio's protocol ticks continue.
    harness.core.orch_deadline = None;
    harness.run_for(65 * SECOND);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);

    let sent: Vec<_> = harness
        .frames_of(MsgType::TOPOLOGY_QUERY)
        .into_iter()
        .map(|(_, frame)| header_of(&frame.cmdu).msg_id)
        .collect();
    assert_eq!(sent.len(), 65);
    let retained = &harness.core.query_mids[&AGENT];
    assert!(!retained.contains(&sent[0]));
    assert!(retained.iter().eq(&sent[1..]));
}

#[test]
fn a_conforming_response_on_an_older_kept_mid_synchronizes() {
    // intentional-difference:topology-response-mid
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.m1(AGENT, RADIO_24, FreqBand::BAND_2_4_GHZ);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    assert_eq!(harness.state(RADIO_24), CtrlState::TopoSyncPending);

    harness.run_for(SECOND);
    let q1 = harness.last_query_mid(AGENT);
    harness.run_for(SECOND);
    let q2 = harness.last_query_mid(AGENT);
    assert_ne!(q1, q2);

    harness.response_with_bsses(AGENT, &[(RADIO_5, b"front"), (RADIO_24, b"back")], q1);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSynchronized);
    assert_eq!(harness.state(RADIO_24), CtrlState::TopoSynchronized);
}

#[test]
fn a_mid_kept_for_another_agent_is_not_accepted() {
    // intentional-difference:topology-response-mid (0014 D6, E4)
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    harness.search(OTHER_AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.m1(OTHER_AGENT, OTHER_RADIO, FreqBand::BAND_5_GHZ);
    harness.run_for(SECOND);
    let agent_mid = harness.last_query_mid(AGENT);
    let other_mid = harness.last_query_mid(OTHER_AGENT);
    assert_ne!(agent_mid, other_mid);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    assert_eq!(harness.state(OTHER_RADIO), CtrlState::TopoSyncPending);

    let report = [(RADIO_5, b"front".as_slice())];
    harness.response_with_bsses(AGENT, &report, other_mid);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    harness.response_with_bsses(AGENT, &report, agent_mid);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSynchronized);
    assert_eq!(harness.state(OTHER_RADIO), CtrlState::TopoSyncPending);
}

#[test]
fn a_stateless_tear_down_to_a_refused_sender_keeps_the_owners_record() {
    // intentional-difference:topology-ssid-per-device (0014 D6, E4)
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    let pending = filler_agent(0);
    harness.search(AGENT);
    let mut radio = harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_single_ssid_m2(&harness, AGENT, &mut radio.session, b"front");
    harness.search(pending);
    harness.run_for(SECOND);
    let mid = harness.last_query_mid(AGENT);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    harness.frames.clear();

    let refused = harness.m1(pending, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_eq!(harness.frames.len(), 1);
    assert_tear_down(&harness, pending, refused);
    assert_eq!(harness.owner(RADIO_5), Some(AGENT));
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);

    harness.response_with_bsses(AGENT, &[(RADIO_5, b"front")], mid);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSynchronized);
}

#[test]
fn a_bss_with_an_ssid_sent_to_another_radio_is_a_mismatch() {
    // intentional-difference:topology-ssid-per-device
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.m1(AGENT, RADIO_24, FreqBand::BAND_2_4_GHZ);
    assert_eq!(
        harness.core.sent_m2[&key(RADIO_5)].ssids,
        [b"front".as_slice()]
    );
    assert_eq!(
        harness.core.sent_m2[&key(RADIO_24)].ssids,
        [b"back".as_slice()]
    );
    harness.run_for(SECOND);
    let mid = harness.last_query_mid(AGENT);

    harness.response_with_bsses(AGENT, &[(RADIO_5, b"back"), (RADIO_24, b"back")], mid);
    assert!(!harness.mismatch(RADIO_5));
    assert!(!harness.mismatch(RADIO_24));
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    assert_eq!(harness.state(RADIO_24), CtrlState::TopoSyncPending);

    harness.run_for(SECOND);
    assert_ne!(harness.last_query_mid(AGENT), mid);
}

#[test]
fn a_gated_mismatch_recovers_with_a_corrected_report() {
    // intentional-difference:topology-mismatch-not-latched
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.m1(AGENT, RADIO_24, FreqBand::BAND_2_4_GHZ);
    harness.run_for(SECOND);
    let mid = harness.last_query_mid(AGENT);

    harness.response_with_bsses(AGENT, &[(RADIO_5, b"back"), (RADIO_24, b"back")], mid);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    assert_eq!(harness.state(RADIO_24), CtrlState::TopoSyncPending);

    harness.run_for(SECOND);
    let next_mid = harness.last_query_mid(AGENT);
    assert_ne!(next_mid, mid);
    harness.response_with_bsses(AGENT, &[(RADIO_5, b"front"), (RADIO_24, b"back")], next_mid);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSynchronized);
    assert_eq!(harness.state(RADIO_24), CtrlState::TopoSynchronized);
}

#[test]
fn a_gated_globally_unknown_ssid_is_not_latched() {
    // intentional-difference:topology-mismatch-not-latched
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.m1(AGENT, RADIO_24, FreqBand::BAND_2_4_GHZ);
    harness.run_for(SECOND);
    let mid = harness.last_query_mid(AGENT);

    harness.response_with_bsses(
        AGENT,
        &[(RADIO_5, b"stranger"), (RADIO_24, b"stranger")],
        mid,
    );
    assert!(!harness.mismatch(RADIO_5));
    assert!(!harness.mismatch(RADIO_24));
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    assert_eq!(harness.state(RADIO_24), CtrlState::TopoSyncPending);
    assert_eq!(harness.last_query_mid(AGENT), mid);

    harness.run_for(SECOND);
    let next_mid = harness.last_query_mid(AGENT);
    assert_ne!(next_mid, mid);
    harness.response_with_bsses(AGENT, &[(RADIO_5, b"front"), (RADIO_24, b"back")], next_mid);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSynchronized);
    assert_eq!(harness.state(RADIO_24), CtrlState::TopoSynchronized);
}

// With admission enabled, the cancel still starts one Renew episode for the device (0014 D17).
#[test]
fn a_gated_mismatch_that_persists_ends_in_the_40_s_cancel() {
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.m1(AGENT, RADIO_24, FreqBand::BAND_2_4_GHZ);
    let report = [(RADIO_5, b"back".as_slice()), (RADIO_24, b"back")];

    for _ in 0..40 {
        harness.frames.clear();
        harness.run_for(SECOND);
        assert_eq!(harness.frames_of(MsgType::TOPOLOGY_QUERY).len(), 1);
        let mid = harness.last_query_mid(AGENT);
        harness.response_with_bsses(AGENT, &report, mid);
        for radio in [RADIO_5, RADIO_24] {
            assert_eq!(harness.state(radio), CtrlState::TopoSyncPending);
            assert!(!harness.mismatch(radio));
        }
        assert_eq!(
            harness.frames_of(MsgType::AP_AUTOCONFIGURATION_RENEW).len(),
            0
        );
    }

    // The stage exceeds its 40 whole seconds on the next idle tick.
    harness.run_for(SECOND);
    assert_eq!(harness.state(RADIO_5), CtrlState::Misconfigured);
    assert_eq!(harness.state(RADIO_24), CtrlState::Misconfigured);
    assert_eq!(harness.renews_to(AGENT), 1);
    assert_eq!(harness.renews_for(AGENT, FreqBand::BAND_5_GHZ), 1);
}

#[test]
fn after_a_gated_mismatch_and_a_radio_move_the_old_owner_can_synchronize() {
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    harness.search(OTHER_AGENT);
    harness.m1(AGENT, RADIO_24, FreqBand::BAND_2_4_GHZ);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.run_for(SECOND);
    let mid = harness.last_query_mid(AGENT);
    harness.response_with_bsses(AGENT, &[(RADIO_24, b"front"), (RADIO_5, b"front")], mid);
    assert_eq!(harness.state(RADIO_24), CtrlState::TopoSyncPending);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);

    harness.m1(OTHER_AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_eq!(harness.owner(RADIO_5), Some(OTHER_AGENT));
    assert_eq!(harness.owner(RADIO_24), Some(AGENT));
    harness.run_for(SECOND);
    let next_mid = harness.last_query_mid(AGENT);
    assert_ne!(next_mid, mid);
    harness.response_with_bsses(AGENT, &[(RADIO_24, b"back")], next_mid);
    assert_eq!(harness.state(RADIO_24), CtrlState::TopoSynchronized);
}

#[test]
fn a_mismatch_on_a_radio_that_then_moves_does_not_block_the_rest() {
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    harness.search(OTHER_AGENT);
    harness.m1(AGENT, RADIO_24, FreqBand::BAND_2_4_GHZ);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.run_for(SECOND);
    let mid = harness.last_query_mid(AGENT);

    harness.response_with_bsses(AGENT, &[(RADIO_24, b"back"), (RADIO_5, b"back")], mid);
    assert_eq!(harness.state(RADIO_24), CtrlState::TopoSyncPending);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);

    harness.m1(OTHER_AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_eq!(harness.owner(RADIO_5), Some(OTHER_AGENT));
    harness.run_for(SECOND);
    let next_mid = harness.last_query_mid(AGENT);
    assert_ne!(next_mid, mid);
    harness.response_with_bsses(AGENT, &[(RADIO_24, b"back")], next_mid);

    assert_eq!(harness.state(RADIO_24), CtrlState::TopoSynchronized);
}

#[test]
fn an_unknown_radio_with_a_bss_is_still_a_mismatch() {
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.run_for(SECOND);
    let mid = harness.last_query_mid(AGENT);

    harness.response_with_bsses(AGENT, &[(RADIO_5, b"front"), (OTHER_RADIO, b"front")], mid);
    assert!(!harness.mismatch(RADIO_5));
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    harness.run_for(SECOND);
    assert_ne!(harness.last_query_mid(AGENT), mid);
}

#[test]
fn at_the_radio_cap_sync_recovers_after_the_fifth_radios_bss_disappears() {
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    let radios = [0, 1, 2, 3, 4].map(|n| radio_mac(1, n));
    for &radio in &radios[..4] {
        harness.m1(AGENT, radio, FreqBand::BAND_5_GHZ);
    }
    harness.run_for(SECOND);
    let mid = harness.last_query_mid(AGENT);
    harness.frames.clear();

    let fifth = harness.m1(AGENT, radios[4], FreqBand::BAND_5_GHZ);
    assert_tear_down(&harness, AGENT, fifth);
    harness.assert_radio_absent(radios[4]);
    let report = radios.map(|radio| (radio, b"front".as_slice()));
    harness.response_with_bsses(AGENT, &report, mid);
    for &radio in &radios[..4] {
        assert_eq!(harness.state(radio), CtrlState::TopoSyncPending);
        assert!(!harness.mismatch(radio));
    }

    harness.run_for(SECOND);
    let next_mid = harness.last_query_mid(AGENT);
    assert_ne!(next_mid, mid);
    harness.response_with_bsses(AGENT, &report[..4], next_mid);
    for &radio in &radios[..4] {
        assert_eq!(harness.state(radio), CtrlState::TopoSynchronized);
    }
}

#[test]
fn a_mismatch_reported_before_a_stateless_tear_down_recovers() {
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    let radios = [0, 1, 2, 3, 4].map(|n| radio_mac(1, n));
    let (tracked, untracked) = radios.split_at(4);
    for &radio in tracked {
        harness.m1(AGENT, radio, FreqBand::BAND_5_GHZ);
    }
    harness.run_for(SECOND);
    let mid = harness.last_query_mid(AGENT);
    let report = radios.map(|radio| (radio, b"front".as_slice()));

    harness.response_with_bsses(AGENT, &report, mid);
    for &radio in tracked {
        assert_eq!(harness.state(radio), CtrlState::TopoSyncPending);
    }

    harness.frames.clear();
    let fifth = harness.m1(AGENT, untracked[0], FreqBand::BAND_5_GHZ);
    assert_tear_down(&harness, AGENT, fifth);
    harness.assert_radio_absent(untracked[0]);
    harness.run_for(SECOND);
    let next_mid = harness.last_query_mid(AGENT);
    assert_ne!(next_mid, mid);
    harness.response_with_bsses_and_empty_radios(AGENT, &report[..4], untracked, next_mid);

    for &radio in tracked {
        assert_eq!(harness.state(radio), CtrlState::TopoSynchronized);
    }
}

#[test]
fn a_reported_radio_without_bss_outside_the_agent_is_not_a_mismatch() {
    // intentional-difference:topology-ssid-per-device
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    let radios = [0, 1, 2, 3, 4].map(|n| radio_mac(1, n));
    for &radio in &radios[..4] {
        harness.m1(AGENT, radio, FreqBand::BAND_5_GHZ);
    }
    harness.run_for(SECOND);
    let mid = harness.last_query_mid(AGENT);
    harness.frames.clear();

    let fifth = harness.m1(AGENT, radios[4], FreqBand::BAND_5_GHZ);
    assert_tear_down(&harness, AGENT, fifth);
    harness.assert_radio_absent(radios[4]);
    harness.response_with_zero_bsses(AGENT, &radios, mid);

    for &radio in &radios[..4] {
        assert_eq!(harness.state(radio), CtrlState::TopoSynchronized);
        assert!(!harness.mismatch(radio));
    }
}

#[test]
fn a_row_cut_by_max_bss_is_not_recorded_and_its_report_is_a_mismatch() {
    // intentional-difference:topology-ssid-per-device
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(ORDERED_PROFILE_AGENT);
    let mut params = m1_params(ORDERED_PROFILE_AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    params.basic.max_bss = 1;
    let mut session = Session::new();
    let cmdu = wsc::build_m1(
        &params,
        &mut harness.ids,
        &mut harness.peer_random,
        &mut session,
    )
    .unwrap();
    harness.send(ORDERED_PROFILE_AGENT, &cmdu);
    let m2s = harness.frames_of(MsgType::AP_AUTOCONFIGURATION_WSC);
    assert_eq!(m2s.len(), 1);
    let configs = wsc::accept_m2(
        &mut session,
        AgentState::WscM2Pending,
        CONTROLLER,
        &m2s[0].1.cmdu,
    )
    .unwrap();
    assert_eq!(configs.len(), 1);
    assert_eq!(configs[0].ssid, b"back");
    assert_eq!(
        harness.core.sent_m2[&key(RADIO_5)].ssids,
        [b"back".as_slice()]
    );

    harness.run_for(SECOND);
    let mid = harness.last_query_mid(ORDERED_PROFILE_AGENT);
    harness.response_with_bsses(ORDERED_PROFILE_AGENT, &[(RADIO_5, b"front")], mid);
    assert!(!harness.mismatch(RADIO_5));
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    harness.run_for(SECOND);
    assert_ne!(harness.last_query_mid(ORDERED_PROFILE_AGENT), mid);
}

#[test]
fn a_missing_configured_bss_is_not_a_mismatch() {
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(ORDERED_PROFILE_AGENT);
    harness.m1(ORDERED_PROFILE_AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_eq!(harness.core.sent_m2[&key(RADIO_5)].ssids.len(), 2);
    harness.run_for(SECOND);
    let mid = harness.last_query_mid(ORDERED_PROFILE_AGENT);

    harness.response_with_bsses(ORDERED_PROFILE_AGENT, &[(RADIO_5, b"front")], mid);
    assert!(!harness.mismatch(RADIO_5));
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSynchronized);
}

#[test]
fn a_moved_or_evicted_radio_loses_its_record() {
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    harness.search(OTHER_AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert!(harness.core.sent_m2.contains_key(&key(RADIO_5)));

    // A failed hand-off shows that the old record was removed before its replacement.
    harness.core.m2_handoff = M2Handoff::Fail;
    harness.m1(OTHER_AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_eq!(harness.owner(RADIO_5), Some(OTHER_AGENT));
    assert!(!harness.core.sent_m2.contains_key(&key(RADIO_5)));
}

#[test]
fn eviction_also_removes_the_agents_query_mids() {
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    let pending = filler_agent(1000);
    harness.search(pending);
    harness.m1(pending, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.run_for(SECOND);
    let mid = harness.last_query_mid(pending);
    assert!(harness.core.query_mids[&pending].contains(&mid));
    assert!(harness.core.sent_m2.contains_key(&key(RADIO_5)));
    fill_models(&mut harness, 256);

    assert!(harness.core.peer(pending).is_none());
    assert!(!harness.core.query_mids.contains_key(&pending));
    assert!(!harness.core.sent_m2.contains_key(&key(RADIO_5)));
}

#[test]
fn without_the_gate_any_mid_and_a_globally_known_ssid_are_accepted() {
    let (mut harness, _, _) = two_radios();
    harness.run_for(SECOND);
    let mid = harness.last_query_mid(AGENT).wrapping_sub(1);
    assert!(harness.core.query_mids.is_empty());

    harness.response_with_bsses(AGENT, &[(OTHER_RADIO, b"back")], mid);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSynchronized);
    assert_eq!(harness.state(RADIO_24), CtrlState::TopoSynchronized);
}

// Per-device Renew episode and admin wake (0014 D17). Tag: renew-retry-per-device.

const WAKE_RESET: &str = r#"{
  "em-rs:Config": {
    "version": 1,
    "device_profiles": {
      "a": {"bands": {"5": ["front"], "2.4": ["back"]}},
      "b": {"bands": {"5": ["back"]}},
      "ordered": {"bands": {"5": ["back", "front"]}},
      "band-limited": {"bands": {"2.4": ["front"]}}
    },
    "devices": {
      "02:00:00:00:00:07": {"state": "approved", "device_profile": "b"},
      "02:00:00:00:00:03": {"state": "approved", "device_profile": "ordered"},
      "02:00:00:00:00:04": {"state": "approved", "device_profile": "band-limited"}
    },
    "admission": {"shared_with_upstream": false, "discovery_timeout_secs": 60}
  },
  "wfa-dataelements:Reset": {
    "NetworkSSIDList": [
      {"SSID": "front", "PassPhrase": "front-pass", "Band": ["2.4", "5"], "Enable": true,
       "HaulType": ["Fronthaul"], "AuthType": "WPA2 Personal"},
      {"SSID": "back", "PassPhrase": "back-pass", "Band": ["2.4", "5"], "Enable": true,
       "HaulType": ["Backhaul"], "AuthType": "WPA3 Personal"}
    ]
  }
}"#;

fn pending_device_with_two_radios() -> Harness {
    let mut harness = Harness::gated(WAKE_RESET);
    harness.search(AGENT);
    for (radio, band) in [
        (RADIO_5, FreqBand::BAND_5_GHZ),
        (RADIO_24, FreqBand::BAND_2_4_GHZ),
    ] {
        let session = harness.m1(AGENT, radio, band);
        assert_tear_down(&harness, AGENT, session);
        harness.frames.clear();
    }
    harness
}

/// A pending device whose two torn-down radios have synchronized.
fn settled_pending_device_with_two_radios() -> Harness {
    let mut harness = pending_device_with_two_radios();
    harness.run_for(SECOND);
    let mid = harness.last_query_mid(AGENT);
    harness.response_with_zero_bsses(AGENT, &[RADIO_5, RADIO_24], mid);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSynchronized);
    assert_eq!(harness.state(RADIO_24), CtrlState::TopoSynchronized);
    harness
}

/// Records the frames queued by an admin call without advancing the scheduler.
fn collect_admin_frames(harness: &mut Harness) {
    let offset = harness.offset();
    harness
        .frames
        .extend(harness.core.outbox.drain(..).map(|frame| (offset, frame)));
}

#[test]
fn the_episode_waits_for_every_radio_and_names_the_band_of_the_first_waiting_radio() {
    // The retry waits for every radio and names the first waiting radio's band (0014 D17, 0014 E6).
    let (mut harness, _, _) = two_radios();
    harness.run_for(41 * SECOND);
    assert_eq!(harness.state(RADIO_24), CtrlState::Misconfigured);
    assert_eq!(harness.state(RADIO_5), CtrlState::Misconfigured);
    assert_eq!(harness.renews_to(AGENT), 1);
    assert_eq!(harness.renews_for(AGENT, FreqBand::BAND_2_4_GHZ), 1);

    harness.m1(AGENT, RADIO_24, FreqBand::BAND_2_4_GHZ);
    harness.run_for(SECOND);
    assert_eq!(harness.renews_to(AGENT), 2);
    assert_eq!(harness.renews_for(AGENT, FreqBand::BAND_5_GHZ), 1);
    assert!(harness.core.wakes.contains_key(&AGENT));

    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert!(!harness.core.wakes.contains_key(&AGENT));
    harness.run_for(20 * SECOND);
    assert_eq!(harness.renews_to(AGENT), 2);
}

#[test]
fn the_episode_gives_up_one_second_after_the_fifth_renew() {
    // The bounded retry gives up one second after the fifth send (0014 E6).
    let mut harness = cancelled_single_radio();
    harness.run_for(4 * SECOND);
    assert_eq!(harness.renews_to(AGENT), 5);
    assert!(harness.core.wakes.contains_key(&AGENT));

    harness.run_for(SECOND);
    assert!(harness.core.wakes.is_empty());
    harness.run_for(60 * SECOND);
    assert_eq!(harness.renews_to(AGENT), 5);
}

#[test]
fn retries_wait_while_unregistered() {
    // Renew retries pause while the controller is unregistered (0014 E6).
    let mut harness = cancelled_single_radio();
    assert_eq!(harness.renews_to(AGENT), 1);
    harness.core.unregistered();
    harness.run_for(10 * SECOND);
    assert_eq!(harness.renews_to(AGENT), 1);

    harness.core.registered(CONTROLLER).unwrap();
    harness.run_for(10 * SECOND);
    assert_eq!(harness.renews_to(AGENT), 5);
}

#[test]
fn an_approve_wakes_a_pending_device_until_every_radio_answers() {
    // Approval wakes every torn-down radio even if the first Renew is lost (0014 D17).
    let mut harness = settled_pending_device_with_two_radios();
    assert!(matches!(
        harness
            .core
            .apply_admission(AGENT, Event::Approve { profile: 0 }, harness.now),
        Some(Ok(Step::Change { wake: true, .. }))
    ));
    collect_admin_frames(&mut harness);
    assert_eq!(harness.renews_to(AGENT), 1);
    harness.run_for(SECOND);
    assert_eq!(harness.renews_to(AGENT), 2);

    let mut radio = harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_single_ssid_m2(&harness, AGENT, &mut radio.session, b"front");
    assert!(harness.core.wakes.contains_key(&AGENT));
    harness
        .frames
        .retain(|(_, frame)| header_of(&frame.cmdu).msg_type != MsgType::AP_AUTOCONFIGURATION_WSC);
    let mut radio = harness.m1(AGENT, RADIO_24, FreqBand::BAND_2_4_GHZ);
    assert_single_ssid_m2(&harness, AGENT, &mut radio.session, b"back");
    assert!(harness.core.wakes.is_empty());
    harness.run_for(20 * SECOND);
    assert_eq!(harness.renews_to(AGENT), 2);
}

#[test]
fn a_revoke_wakes_the_device_and_its_m1_gets_tear_down() {
    // Revocation wakes the device for Tear Down and requests a rotation warning (0014 D17, 0014 E6).
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    let mut radio = harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_single_ssid_m2(&harness, AGENT, &mut radio.session, b"front");
    harness.run_for(SECOND);
    let mid = harness.last_query_mid(AGENT);
    harness.response_with_bsses(AGENT, &[(RADIO_5, b"front")], mid);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSynchronized);
    harness.frames.clear();

    assert!(matches!(
        harness
            .core
            .apply_admission(AGENT, Event::Revoke, harness.now),
        Some(Ok(Step::Change {
            wake: true,
            warn_rotate: true,
            ..
        }))
    ));
    collect_admin_frames(&mut harness);
    assert_eq!(harness.renews_to(AGENT), 1);
    let radio = harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_tear_down(&harness, AGENT, radio);
    assert!(harness.core.wakes.is_empty());
}

#[test]
fn a_decision_forgets_the_expected_ssids_but_keeps_the_m1_baseline() {
    // Revocation clears the expected SSIDs and preserves the wake baseline (0014 D6, erratum E10).
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    let mut radio = harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_single_ssid_m2(&harness, AGENT, &mut radio.session, b"front");
    let sent = &harness.core.sent_m2[&key(RADIO_5)];
    let (m1_mid, nonce) = (sent.m1_mid, sent.nonce);
    harness.run_for(SECOND);
    let mid = harness.last_query_mid(AGENT);
    harness.response_with_bsses(AGENT, &[(RADIO_5, b"front")], mid);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSynchronized);

    assert!(matches!(
        harness
            .core
            .apply_admission(AGENT, Event::Revoke, harness.now),
        Some(Ok(Step::Change { wake: true, .. }))
    ));
    let sent = &harness.core.sent_m2[&key(RADIO_5)];
    assert_eq!(sent.ssids, Vec::<Vec<u8>>::new());
    assert_eq!(sent.nonce, nonce);
    assert_eq!(sent.m1_mid, m1_mid);
    assert!(harness.core.wakes.contains_key(&AGENT));
    assert_eq!(
        harness.core.wakes[&AGENT].waiting[0].stale_m1,
        Some((m1_mid, nonce))
    );
}

#[test]
fn after_a_revoke_a_response_still_showing_the_old_ssid_is_rejected() {
    // A radio that retains its revoked BSS blocks synchronization (0014 D6, erratum E10).
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    let mut radio = harness.m1(AGENT, RADIO_24, FreqBand::BAND_2_4_GHZ);
    assert_single_ssid_m2(&harness, AGENT, &mut radio.session, b"back");
    harness.frames.clear();

    assert!(matches!(
        harness
            .core
            .apply_admission(AGENT, Event::Revoke, harness.now),
        Some(Ok(Step::Change { wake: true, .. }))
    ));
    collect_admin_frames(&mut harness);
    let radio = harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_tear_down(&harness, AGENT, radio);
    harness.run_for(SECOND);
    let mid = harness.last_query_mid(AGENT);

    harness.response_with_bsses(AGENT, &[(RADIO_24, b"back")], mid);
    assert_eq!(harness.state(RADIO_24), CtrlState::TopoSyncPending);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);

    harness.response_with_zero_bsses(AGENT, &[RADIO_24, RADIO_5], mid);
    assert_eq!(harness.state(RADIO_24), CtrlState::TopoSynchronized);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSynchronized);
}

#[test]
fn a_profile_change_forgets_the_old_profile_ssids() {
    // A profile change clears the SSIDs sent under the old profile (0014 D6, erratum E10).
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    let mut radio = harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_single_ssid_m2(&harness, AGENT, &mut radio.session, b"front");

    assert!(matches!(
        harness
            .core
            .apply_admission(AGENT, Event::Approve { profile: 1 }, harness.now),
        Some(Ok(Step::Change { wake: true, .. }))
    ));
    let sent = &harness.core.sent_m2[&key(RADIO_5)];
    assert_eq!(sent.ssids, Vec::<Vec<u8>>::new());
}

#[test]
fn an_approve_without_radio_nodes_sends_no_renew() {
    // Approval without radio nodes defers onboarding until the next M1 (0014 E6).
    let mut harness = Harness::gated(WAKE_RESET);
    harness.search(AGENT);
    assert!(matches!(
        harness
            .core
            .apply_admission(AGENT, Event::Approve { profile: 0 }, harness.now),
        Some(Ok(Step::Change { wake: true, .. }))
    ));
    collect_admin_frames(&mut harness);
    assert_eq!(
        harness.frames_of(MsgType::AP_AUTOCONFIGURATION_RENEW).len(),
        0
    );
    assert!(harness.core.wakes.is_empty());
}

#[test]
fn an_unchanged_approve_sends_no_renew() {
    // Approval with the same profile leaves the device asleep (0014 E6).
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    let mut radio = harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_single_ssid_m2(&harness, AGENT, &mut radio.session, b"front");
    assert!(matches!(
        harness
            .core
            .apply_admission(AGENT, Event::Approve { profile: 0 }, harness.now),
        Some(Ok(Step::Unchanged(_)))
    ));
    collect_admin_frames(&mut harness);
    assert_eq!(
        harness.frames_of(MsgType::AP_AUTOCONFIGURATION_RENEW).len(),
        0
    );
    assert!(harness.core.wakes.is_empty());
}

#[test]
fn a_decision_during_a_running_wake_waits_for_it() {
    // Re-approval waits for the running wake before starting its own (0014 D17, erratum E10).
    let mut harness = settled_pending_device_with_two_radios();
    assert!(matches!(
        harness
            .core
            .apply_admission(AGENT, Event::Approve { profile: 0 }, harness.now),
        Some(Ok(Step::Change { wake: true, .. }))
    ));
    collect_admin_frames(&mut harness);
    assert_eq!(harness.renews_to(AGENT), 1);

    assert!(matches!(
        harness
            .core
            .apply_admission(AGENT, Event::Approve { profile: 1 }, harness.now),
        Some(Ok(Step::Change { wake: true, .. }))
    ));
    collect_admin_frames(&mut harness);
    assert_eq!(harness.renews_to(AGENT), 1);
    assert!(harness.core.deferred_wakes.contains_key(&AGENT));
    harness.run_for(4 * SECOND);
    assert_eq!(harness.renews_to(AGENT), 5);
    harness.run_for(SECOND);
    assert_eq!(harness.renews_to(AGENT), 6);
    assert!(harness.core.deferred_wakes.is_empty());
    assert!(harness.core.wakes.contains_key(&AGENT));
    harness.run_for(20 * SECOND);
    assert_eq!(harness.renews_to(AGENT), 10);
}

#[test]
fn a_revoke_while_the_device_settles_waits_and_then_tears_down_every_radio() {
    // A current Response releases the deferral even when the old SSID makes it fail D6 (0014 erratum E10).
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    let mut radio = harness.m1(AGENT, RADIO_24, FreqBand::BAND_2_4_GHZ);
    assert_single_ssid_m2(&harness, AGENT, &mut radio.session, b"back");
    harness.frames.clear();

    assert!(matches!(
        harness
            .core
            .apply_admission(AGENT, Event::Revoke, harness.now),
        Some(Ok(Step::Change { wake: true, .. }))
    ));
    collect_admin_frames(&mut harness);
    assert_eq!(harness.renews_to(AGENT), 0);
    assert!(harness.core.deferred_wakes.contains_key(&AGENT));
    assert!(!harness.core.wakes.contains_key(&AGENT));

    let radio = harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_tear_down(&harness, AGENT, radio);
    harness.run_for(SECOND);
    let mid = harness.last_query_mid(AGENT);
    assert_eq!(harness.renews_to(AGENT), 0);

    harness.response_with_bsses(AGENT, &[(RADIO_24, b"back")], mid);
    assert_eq!(harness.state(RADIO_24), CtrlState::TopoSyncPending);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    assert_eq!(harness.renews_to(AGENT), 1);
    assert!(harness.core.deferred_wakes.is_empty());
    assert!(harness.core.wakes.contains_key(&AGENT));

    for (radio, band) in [
        (RADIO_24, FreqBand::BAND_2_4_GHZ),
        (RADIO_5, FreqBand::BAND_5_GHZ),
    ] {
        harness.frames.retain(|(_, frame)| {
            header_of(&frame.cmdu).msg_type != MsgType::AP_AUTOCONFIGURATION_WSC
        });
        let session = harness.m1(AGENT, radio, band);
        assert_tear_down(&harness, AGENT, session);
    }
    assert!(harness.core.wakes.is_empty());
    assert_eq!(
        harness.core.sent_m2[&key(RADIO_24)].ssids,
        Vec::<Vec<u8>>::new()
    );
    assert_eq!(
        harness.core.sent_m2[&key(RADIO_5)].ssids,
        Vec::<Vec<u8>>::new()
    );
}

#[test]
fn a_revoke_during_the_approval_wake_waits_for_it_and_the_answer() {
    // The E9 item 6 sequence: a revoke while the approval wake waits for the sibling's M1 (0014 erratum E10).
    let mut harness = settled_pending_device_with_two_radios();
    assert!(matches!(
        harness
            .core
            .apply_admission(AGENT, Event::Approve { profile: 0 }, harness.now),
        Some(Ok(Step::Change { wake: true, .. }))
    ));
    collect_admin_frames(&mut harness);
    assert_eq!(harness.renews_to(AGENT), 1);
    assert!(harness.core.wakes.contains_key(&AGENT));

    let mut radio = harness.m1(AGENT, RADIO_24, FreqBand::BAND_2_4_GHZ);
    assert_single_ssid_m2(&harness, AGENT, &mut radio.session, b"back");
    let waiting = &harness.core.wakes[&AGENT].waiting;
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].key, key(RADIO_5));

    harness.run_for(Duration::from_millis(500));
    assert_eq!(harness.renews_to(AGENT), 1);
    let waiting = &harness.core.wakes[&AGENT].waiting;
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].key, key(RADIO_5));

    assert!(matches!(
        harness
            .core
            .apply_admission(AGENT, Event::Revoke, harness.now),
        Some(Ok(Step::Change { wake: true, .. }))
    ));
    collect_admin_frames(&mut harness);
    assert_eq!(harness.renews_to(AGENT), 1);
    assert!(harness.core.deferred_wakes.contains_key(&AGENT));
    assert!(harness.core.wakes.contains_key(&AGENT));

    harness
        .frames
        .retain(|(_, frame)| header_of(&frame.cmdu).msg_type != MsgType::AP_AUTOCONFIGURATION_WSC);
    let radio = harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_tear_down(&harness, AGENT, radio);
    assert!(harness.core.wakes.is_empty());
    assert!(harness.core.deferred_wakes.contains_key(&AGENT));
    assert_eq!(harness.renews_to(AGENT), 1);

    harness.run_for(SECOND);
    assert_eq!(harness.renews_to(AGENT), 1);
    let mid = harness.last_query_mid(AGENT);
    harness.response_with_bsses(AGENT, &[(RADIO_24, b"back")], mid);
    assert_eq!(harness.state(RADIO_24), CtrlState::TopoSyncPending);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    assert_eq!(harness.renews_to(AGENT), 2);
    assert!(harness.core.deferred_wakes.is_empty());
    assert!(harness.core.wakes.contains_key(&AGENT));

    for (radio, band) in [
        (RADIO_24, FreqBand::BAND_2_4_GHZ),
        (RADIO_5, FreqBand::BAND_5_GHZ),
    ] {
        harness.frames.retain(|(_, frame)| {
            header_of(&frame.cmdu).msg_type != MsgType::AP_AUTOCONFIGURATION_WSC
        });
        let radio = harness.m1(AGENT, radio, band);
        assert_tear_down(&harness, AGENT, radio);
    }
    assert!(harness.core.wakes.is_empty());
    assert_eq!(
        harness.core.sent_m2[&key(RADIO_24)].ssids,
        Vec::<Vec<u8>>::new()
    );
    assert_eq!(
        harness.core.sent_m2[&key(RADIO_5)].ssids,
        Vec::<Vec<u8>>::new()
    );
}

#[test]
fn a_deferred_wake_starts_once_the_device_synchronizes() {
    // An accepted Topology Response starts the wake in the same receive call (0014 erratum E10).
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    let mut radio = harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_single_ssid_m2(&harness, AGENT, &mut radio.session, b"front");

    assert!(matches!(
        harness
            .core
            .apply_admission(AGENT, Event::Revoke, harness.now),
        Some(Ok(Step::Change { wake: true, .. }))
    ));
    collect_admin_frames(&mut harness);
    assert_eq!(harness.renews_to(AGENT), 0);
    assert!(harness.core.deferred_wakes.contains_key(&AGENT));

    harness.run_for(SECOND);
    let mid = harness.last_query_mid(AGENT);
    harness.response_with_zero_bsses(AGENT, &[RADIO_5], mid);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSynchronized);
    assert_eq!(harness.renews_to(AGENT), 1);
    assert!(harness.core.deferred_wakes.is_empty());
}

#[test]
fn a_deferred_wake_starts_at_the_time_limit() {
    // The time limit starts a wake even while the radio is still settling (0014 erratum E10).
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    let mut radio = harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_single_ssid_m2(&harness, AGENT, &mut radio.session, b"front");

    let frame_count = harness.frames.len();
    harness.run_for(Duration::from_millis(130));
    assert_eq!(harness.frames.len(), frame_count);
    assert!(matches!(
        harness
            .core
            .apply_admission(AGENT, Event::Revoke, harness.now),
        Some(Ok(Step::Change { wake: true, .. }))
    ));
    let decided = harness.offset();
    collect_admin_frames(&mut harness);
    assert_eq!(harness.renews_to(AGENT), 0);
    let due = harness.now + WAKE_DEFER_LIMIT;
    assert_eq!(harness.core.deferred_wakes[&AGENT].due, due);
    assert!(harness.core.next_deadline().is_some_and(|d| d <= due));

    harness.run_for(WAKE_DEFER_LIMIT + Duration::from_millis(200));
    let renews = harness.frames_of(MsgType::AP_AUTOCONFIGURATION_RENEW);
    assert_eq!(renews.len(), 1);
    assert_eq!(renews[0].1.remote, AGENT);
    assert_eq!(renews[0].0, decided + WAKE_DEFER_LIMIT);
    assert!(harness.core.deferred_wakes.is_empty());
}

/// Verifies that a deferred wake replaces the old episode before a coincident retry.
#[test]
fn a_retry_due_at_the_deferral_limit_sends_one_renew() {
    // The replacement sends the only Renew at the deferral limit (0014 erratum E10).
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    let mut radio = harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_single_ssid_m2(&harness, AGENT, &mut radio.session, b"front");
    assert!(matches!(
        harness
            .core
            .apply_admission(AGENT, Event::Revoke, harness.now),
        Some(Ok(Step::Change { wake: true, .. }))
    ));
    let due = harness.core.deferred_wakes[&AGENT].due;
    assert_eq!(due, harness.now + WAKE_DEFER_LIMIT);

    harness.run_for(WAKE_DEFER_LIMIT.checked_sub(2 * SECOND).unwrap());
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    assert_eq!(harness.renews_to(AGENT), 0);
    // This stands in for the 40 s cancel's wake.
    harness.core.start_wake(AGENT, harness.now);
    collect_admin_frames(&mut harness);
    assert_eq!(harness.renews_to(AGENT), 1);

    harness.run_for(2 * SECOND + Duration::from_millis(200));
    let due_offset = due - harness.start;
    assert_eq!(
        harness
            .frames_of(MsgType::AP_AUTOCONFIGURATION_RENEW)
            .into_iter()
            .filter(|(offset, frame)| *offset == due_offset && frame.remote == AGENT)
            .count(),
        1
    );
    assert!(harness.core.deferred_wakes.is_empty());
    assert_eq!(harness.core.wakes[&AGENT].sent, 1);
    assert_eq!(harness.renews_to(AGENT), 3);

    harness.run_for(10 * SECOND);
    assert_eq!(harness.renews_to(AGENT), 7);
}

#[test]
fn a_malformed_response_does_not_release_a_deferred_wake() {
    // A matching MID counts only when the Response parses fully (0014 erratum E10).
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    let mut radio = harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_single_ssid_m2(&harness, AGENT, &mut radio.session, b"front");
    assert!(matches!(
        harness
            .core
            .apply_admission(AGENT, Event::Revoke, harness.now),
        Some(Ok(Step::Change { wake: true, .. }))
    ));
    harness.run_for(SECOND);
    let mid = harness.last_query_mid(AGENT);

    let view = [Radio {
        ruid: RADIO_5,
        bsses: &[],
    }];
    let mut cmdu = topology::build_response(AGENT, &view, mid, false).unwrap();
    let (_, tlvs) = CmduHeader::parse(&cmdu).unwrap();
    let first = TlvIter::new(tlvs).next().unwrap().unwrap();
    assert_eq!(first.tlv_type, TlvType::DEVICE_INFORMATION);
    let start = cmdu.len() - tlvs.len();
    let end = start + 3 + first.value.len();
    drop(cmdu.drain(start..end));
    assert!(matches!(
        topology::parse_response(&cmdu, &harness.core.networks.ssids(), 3),
        Err(topology::Error::InvalidMessage)
    ));

    harness.send(AGENT, &cmdu);
    assert_eq!(harness.renews_to(AGENT), 0);
    assert!(!harness.core.deferred_wakes[&AGENT].answered);

    let bsses = [
        Bss {
            bssid: radio_mac(1, 0),
            ssid: b"elsewhere",
            enabled: true,
            interface_mac: radio_mac(1, 0),
            band: FreqBand::BAND_5_GHZ,
            haul_type: 0,
            vap_mode: 0,
        },
        Bss {
            bssid: radio_mac(1, 1),
            ssid: b"front",
            enabled: true,
            interface_mac: radio_mac(1, 1),
            band: FreqBand::BAND_5_GHZ,
            haul_type: 0,
            vap_mode: 0,
        },
    ];
    let view = [Radio {
        ruid: RADIO_5,
        bsses: &bsses,
    }];
    let mut cmdu = topology::build_response(AGENT, &view, mid, false).unwrap();
    // The builder rejects embedded NULs. Patch the first front SSID (in AP Operational BSS).
    let front = cmdu
        .windows(b"front\0".len())
        .position(|bytes| bytes == b"front\0")
        .unwrap();
    cmdu[front + 1] = 0;
    assert!(matches!(
        topology::parse_response(&cmdu, &[b"elsewhere"], 3),
        Err(topology::Error::InvalidMessage)
    ));
    assert!(matches!(
        topology::parse_response(&cmdu, &harness.core.networks.ssids(), 3),
        Err(topology::Error::SsidMismatch)
    ));
    harness.send(AGENT, &cmdu);
    assert_eq!(harness.renews_to(AGENT), 0);
    assert!(!harness.core.deferred_wakes[&AGENT].answered);

    let view = [Radio {
        ruid: RADIO_5,
        bsses: &bsses[..1],
    }];
    let cmdu = topology::build_response(AGENT, &view, mid, false).unwrap();
    assert!(topology::parse_response(&cmdu, &[b"elsewhere"], 3).is_ok());
    assert!(matches!(
        topology::parse_response(&cmdu, &harness.core.networks.ssids(), 3),
        Err(topology::Error::SsidMismatch)
    ));
    harness.send(AGENT, &cmdu);
    assert_eq!(harness.renews_to(AGENT), 0);
    assert!(!harness.core.deferred_wakes[&AGENT].answered);

    harness.response_with_zero_bsses(AGENT, &[RADIO_5], mid);
    assert_eq!(harness.renews_to(AGENT), 1);
    assert!(harness.core.deferred_wakes.is_empty());
}

#[test]
fn an_answer_before_a_later_m2_does_not_release_the_wake() {
    // An M2 invalidates an answer recorded during a running wake (0014 erratum E10).
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    let mut radio = harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_single_ssid_m2(&harness, AGENT, &mut radio.session, b"front");
    assert!(matches!(
        harness
            .core
            .apply_admission(AGENT, Event::Revoke, harness.now),
        Some(Ok(Step::Change { wake: true, .. }))
    ));

    // This stands in for the 40 s cancel's wake, which is not deferred.
    harness.core.start_wake(AGENT, harness.now);
    collect_admin_frames(&mut harness);
    assert_eq!(harness.renews_to(AGENT), 1);
    harness.run_for(SECOND);
    let mid = harness.last_query_mid(AGENT);
    harness.response_with_zero_bsses(AGENT, &[RADIO_5], mid);
    assert!(harness.core.wakes.contains_key(&AGENT));
    assert!(harness.core.deferred_wakes[&AGENT].answered);

    let renews = harness.renews_to(AGENT);
    harness
        .frames
        .retain(|(_, frame)| header_of(&frame.cmdu).msg_type != MsgType::AP_AUTOCONFIGURATION_WSC);
    let radio = harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_tear_down(&harness, AGENT, radio);
    assert!(harness.core.wakes.is_empty());
    assert!(!harness.core.deferred_wakes[&AGENT].answered);
    assert_eq!(harness.renews_to(AGENT), renews);
}

/// Verifies that a Tear Down for a refused radio invalidates a recorded answer.
#[test]
fn a_stateless_tear_down_clears_the_answer() {
    // An M2 from the radio-cap refusal path clears the answer (0014 erratum E10).
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    let cap = u8::try_from(EM_MAX_RADIO_PER_AGENT).unwrap();
    let mut radio = harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_single_ssid_m2(&harness, AGENT, &mut radio.session, b"front");
    // Fill the cap before revoking. Every radio must be pending for a device-wide Query.
    let mut radios = vec![RADIO_5];
    for n in 1..cap {
        let extra = radio_mac(1, n);
        harness.m1(AGENT, extra, FreqBand::BAND_5_GHZ);
        radios.push(extra);
    }
    assert_eq!(
        harness.core.nodes.radios_of(AGENT).len(),
        EM_MAX_RADIO_PER_AGENT
    );
    assert!(matches!(
        harness
            .core
            .apply_admission(AGENT, Event::Revoke, harness.now),
        Some(Ok(Step::Change { wake: true, .. }))
    ));

    // This stands in for the 40 s cancel's wake.
    harness.core.start_wake(AGENT, harness.now);
    collect_admin_frames(&mut harness);
    harness.run_for(SECOND);
    let mid = harness.last_query_mid(AGENT);
    harness.response_with_zero_bsses(AGENT, &radios, mid);
    for radio in radios {
        assert_eq!(harness.state(radio), CtrlState::TopoSynchronized);
    }
    assert!(harness.core.wakes.contains_key(&AGENT));
    assert!(harness.core.deferred_wakes[&AGENT].answered);

    harness.frames.clear();
    let extra = radio_mac(1, cap);
    let refused = harness.m1(AGENT, extra, FreqBand::BAND_5_GHZ);
    assert_tear_down(&harness, AGENT, refused);
    harness.assert_radio_absent(extra);
    assert!(harness.core.wakes.contains_key(&AGENT));
    assert!(!harness.core.deferred_wakes[&AGENT].answered);
}

#[test]
fn a_later_decision_restarts_the_deferral() {
    // Revocation restarts the deferral begun by a profile change (0014 erratum E10).
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    let mut radio = harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_single_ssid_m2(&harness, AGENT, &mut radio.session, b"front");
    assert!(matches!(
        harness
            .core
            .apply_admission(AGENT, Event::Approve { profile: 1 }, harness.now),
        Some(Ok(Step::Change { wake: true, .. }))
    ));
    let first_due = harness.now + WAKE_DEFER_LIMIT;
    assert_eq!(harness.core.deferred_wakes[&AGENT].due, first_due);

    harness.run_for(9 * SECOND);
    // This stands in for the 40 s cancel's wake.
    harness.core.start_wake(AGENT, harness.now);
    collect_admin_frames(&mut harness);
    harness.run_for(SECOND);
    let mid = harness.last_query_mid(AGENT);
    harness.response_with_bsses(AGENT, &[(RADIO_5, b"front")], mid);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSyncPending);
    assert!(harness.core.wakes.contains_key(&AGENT));
    assert!(harness.core.deferred_wakes[&AGENT].answered);

    assert!(matches!(
        harness
            .core
            .apply_admission(AGENT, Event::Revoke, harness.now),
        Some(Ok(Step::Change { wake: true, .. }))
    ));
    let due = harness.now + WAKE_DEFER_LIMIT;
    assert!(due > first_due);
    let deferred = &harness.core.deferred_wakes[&AGENT];
    assert_eq!(deferred.due, due);
    assert!(!deferred.answered);

    harness.run_for(5 * SECOND);
    assert!(harness.now < due);
    assert!(harness.core.wakes.is_empty());
    assert_eq!(harness.core.deferred_wakes[&AGENT].due, due);
    assert_eq!(harness.renews_to(AGENT), 5);
    harness.run_for(first_due + SECOND - harness.now);
    assert_eq!(harness.renews_to(AGENT), 5);
    harness.run_for(due + Duration::from_millis(200) - harness.now);
    assert_eq!(harness.renews_to(AGENT), 6);
    assert!(harness.core.deferred_wakes.is_empty());
}

#[test]
fn a_decision_on_a_settled_device_wakes_at_once() {
    // A settled device can wake immediately after the decision (0014 erratum E10).
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    let mut radio = harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert_single_ssid_m2(&harness, AGENT, &mut radio.session, b"front");
    harness.run_for(SECOND);
    let mid = harness.last_query_mid(AGENT);
    harness.response_with_bsses(AGENT, &[(RADIO_5, b"front")], mid);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSynchronized);

    assert!(matches!(
        harness
            .core
            .apply_admission(AGENT, Event::Revoke, harness.now),
        Some(Ok(Step::Change { wake: true, .. }))
    ));
    collect_admin_frames(&mut harness);
    assert_eq!(harness.renews_to(AGENT), 1);
    assert!(harness.core.deferred_wakes.is_empty());
}

#[test]
fn a_forgotten_device_evicted_while_deferred_leaves_no_deferred_wake() {
    // Eviction drops the deferred wake of a forgotten device (0014 erratum E10).
    let mut harness = Harness::gated(PER_DEVICE_RESET);
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert!(matches!(
        harness
            .core
            .apply_admission(AGENT, Event::Revoke, harness.now),
        Some(Ok(Step::Change { wake: true, .. }))
    ));
    assert!(harness.core.deferred_wakes.contains_key(&AGENT));
    assert!(matches!(
        harness
            .core
            .apply_admission(AGENT, Event::Forget, harness.now),
        Some(Ok(Step::Change { wake: false, .. }))
    ));

    fill_models(&mut harness, 255);
    assert!(harness.core.peer(AGENT).is_some());
    assert!(harness.core.deferred_wakes.contains_key(&AGENT));
    harness.search(filler_agent(1000));
    assert!(harness.core.peer(AGENT).is_none());
    assert!(harness.core.deferred_wakes.is_empty());
}

#[test]
fn without_the_section_apply_admission_does_nothing() {
    // Without an admission section, an admin call leaves the scheduler idle (0014 E6).
    let mut harness = Harness::new();
    harness.search(AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert!(
        harness
            .core
            .apply_admission(AGENT, Event::Approve { profile: 0 }, harness.now)
            .is_none()
    );
    collect_admin_frames(&mut harness);
    assert_eq!(
        harness.frames_of(MsgType::AP_AUTOCONFIGURATION_RENEW).len(),
        0
    );
}

#[test]
fn an_m1_from_before_the_wake_does_not_end_it() {
    // An answered M1 with the pre-wake enrollee nonce leaves the radio waiting (0014 E6).
    let mut harness = Harness::gated(WAKE_RESET);
    harness.search(AGENT);
    let (m1, session) = harness.build_m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.send(AGENT, &m1);
    assert_tear_down(&harness, AGENT, AgentRadio { session });

    harness.run_for(SECOND);
    let mid = harness.last_query_mid(AGENT);
    harness.response_with_zero_bsses(AGENT, &[RADIO_5], mid);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSynchronized);

    assert!(matches!(
        harness
            .core
            .apply_admission(AGENT, Event::Approve { profile: 0 }, harness.now),
        Some(Ok(Step::Change { wake: true, .. }))
    ));
    collect_admin_frames(&mut harness);
    assert_eq!(harness.renews_to(AGENT), 1);

    harness.send(AGENT, &m1);
    let m2s = harness.frames_of(MsgType::AP_AUTOCONFIGURATION_WSC);
    assert_eq!(m2s.len(), 2);
    assert_eq!(m2s[1].1.remote, AGENT);
    assert_eq!(harness.state(RADIO_5), CtrlState::WscM2Sent);
    let waiting = &harness.core.wakes[&AGENT].waiting;
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].key, key(RADIO_5));

    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert!(!harness.core.wakes.contains_key(&AGENT));
}

#[test]
fn a_cancel_while_unregistered_keeps_all_five_renews() {
    // An offline cancel preserves the full Renew budget until registration (0014 E6).
    let (mut harness, _, _) = two_radios();
    harness.run_for(39 * SECOND);
    harness.core.unregistered();
    harness.run_for(3 * SECOND);
    assert_eq!(harness.state(RADIO_24), CtrlState::Misconfigured);
    assert_eq!(harness.state(RADIO_5), CtrlState::Misconfigured);
    assert_eq!(
        harness.frames_of(MsgType::AP_AUTOCONFIGURATION_RENEW).len(),
        0
    );
    assert!(harness.core.wakes.contains_key(&AGENT));

    harness.core.registered(CONTROLLER).unwrap();
    harness.run_for(20 * SECOND);
    assert_eq!(harness.renews_to(AGENT), 5);
}

#[test]
fn the_give_up_runs_while_unregistered() {
    // The give-up deadline still runs offline after the fifth Renew (0014 E6).
    let mut harness = cancelled_single_radio();
    harness.run_for(4 * SECOND);
    assert_eq!(harness.renews_to(AGENT), 5);
    assert!(harness.core.wakes.contains_key(&AGENT));

    harness.core.unregistered();
    harness.run_for(2 * SECOND);
    assert!(harness.core.wakes.is_empty());
    assert!(
        harness
            .core
            .next_deadline()
            .is_none_or(|due| due >= harness.now)
    );
    assert_eq!(harness.renews_to(AGENT), 5);
}

#[test]
fn overlapping_episodes_of_two_devices_keep_their_own_counts() {
    // Concurrent device episodes each have their own five-Renew budget (0014 E6).
    let mut harness = Harness::new();
    harness.search(AGENT);
    harness.search(OTHER_AGENT);
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.run_for(2 * SECOND);
    harness.m1(OTHER_AGENT, OTHER_RADIO, FreqBand::BAND_5_GHZ);

    harness.run_for(41 * SECOND);
    assert_eq!(harness.state(RADIO_5), CtrlState::Misconfigured);
    assert_eq!(harness.state(OTHER_RADIO), CtrlState::Misconfigured);
    assert!(harness.core.wakes.contains_key(&AGENT));
    assert!(harness.core.wakes.contains_key(&OTHER_AGENT));

    harness.run_for(20 * SECOND);
    assert_eq!(harness.renews_to(AGENT), 5);
    assert_eq!(harness.renews_to(OTHER_AGENT), 5);
}

#[test]
fn a_move_leaves_the_other_radio_of_the_device_waiting() {
    // A move leaves the other radio waiting, and the next Renew carries its band (0014 E6).
    let (mut harness, _, _) = two_radios();
    harness.search(OTHER_AGENT);
    harness.run_for(41 * SECOND);
    assert_eq!(harness.renews_to(AGENT), 1);
    assert_eq!(harness.renews_for(AGENT, FreqBand::BAND_2_4_GHZ), 1);

    harness.m1(OTHER_AGENT, RADIO_24, FreqBand::BAND_2_4_GHZ);
    assert_eq!(harness.owner(RADIO_24), Some(OTHER_AGENT));
    let waiting = &harness.core.wakes[&AGENT].waiting;
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].key, key(RADIO_5));

    harness.run_for(SECOND);
    assert_eq!(harness.renews_to(AGENT), 2);
    assert_eq!(harness.renews_for(AGENT, FreqBand::BAND_5_GHZ), 1);
}

#[test]
fn a_failed_hand_off_does_not_end_the_wake() {
    // A fresh M1 counts only after successful M2 hand-off (0014 E6).
    let mut harness = cancelled_single_radio();
    harness.core.m2_handoff = M2Handoff::Fail;
    harness.m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    assert!(harness.core.wakes.contains_key(&AGENT));

    harness.run_for(20 * SECOND);
    assert_eq!(harness.renews_to(AGENT), 5);
}

#[test]
fn a_renewed_m1_that_reuses_the_nonce_with_a_new_mid_ends_the_wait() {
    // Upstream's agent reuses its enrollee nonce (ba4180b:src/em/em.cpp:3231); a new MID marks a renewed M1 (0014 E6).
    let mut harness = Harness::gated(WAKE_RESET);
    harness.search(AGENT);
    let (m1, session) = harness.build_m1(AGENT, RADIO_5, FreqBand::BAND_5_GHZ);
    harness.send(AGENT, &m1);
    assert_tear_down(&harness, AGENT, AgentRadio { session });

    harness.run_for(SECOND);
    let mid = harness.last_query_mid(AGENT);
    harness.response_with_zero_bsses(AGENT, &[RADIO_5], mid);
    assert_eq!(harness.state(RADIO_5), CtrlState::TopoSynchronized);

    assert!(matches!(
        harness
            .core
            .apply_admission(AGENT, Event::Approve { profile: 0 }, harness.now),
        Some(Ok(Step::Change { wake: true, .. }))
    ));
    collect_admin_frames(&mut harness);
    assert_eq!(harness.renews_to(AGENT), 1);

    let (mut header, body) = CmduHeader::parse(&m1).unwrap();
    header.msg_id = header.msg_id.wrapping_add(1);
    let mut renewed_m1 = Vec::with_capacity(m1.len());
    header.write(&mut renewed_m1);
    renewed_m1.extend_from_slice(body);

    harness.send(AGENT, &renewed_m1);
    let m2s = harness.frames_of(MsgType::AP_AUTOCONFIGURATION_WSC);
    assert_eq!(m2s.len(), 2);
    assert_eq!(m2s[1].1.remote, AGENT);
    assert!(!harness.core.wakes.contains_key(&AGENT));
}
