// SPDX-License-Identifier: Apache-2.0

use std::sync::OnceLock;
use std::time::{Duration, Instant};

use em_cmd::{ChainId, CommandType, CommandView, NodeKey, NodeKind, OrchState, RadioSpec};
use em_core::configuration::{build_renew, build_response, build_search};
use em_core::wsc::{self, AUTH_SAE, AUTH_WPA2_PERSONAL, Identity, NetworkSsid};
use em_core::{AgentState, MsgIdCounter, topology};
use em_crypto::rand::SeededRandom;
use em_crypto::{HashAlgorithm, hash};
use em_msg::{AL_SAP_BUDGET, CmduHeader, MsgBuilder, RAW_BUDGET, TlvIter, readers};
use em_types::{FreqBand, MacAddr, MsgType, TlvType};
use tokio::sync::mpsc::Receiver;

use crate::platform::{AppliedConfig, Confirmation, ConfirmedBss, FakePlatform, Platform};
use crate::{AgentCore, AlMacChanged, Frame};

const AGENT: MacAddr = MacAddr::new([2, 0, 0, 0, 0, 1]);
const OTHER_AGENT: MacAddr = MacAddr::new([2, 0, 0, 0, 0, 9]);
const CONTROLLER: MacAddr = MacAddr::new([2, 0, 0, 0, 0, 2]);
const RADIO_24: MacAddr = MacAddr::new([2, 0, 0, 0, 1, 1]);
const RADIO_5: MacAddr = MacAddr::new([2, 0, 0, 0, 1, 2]);
const SECOND: Duration = Duration::from_secs(1);

fn radio_key(mac: MacAddr) -> NodeKey {
    NodeKey {
        mac,
        kind: NodeKind::Radio,
    }
}

fn al_key() -> NodeKey {
    NodeKey {
        mac: AGENT,
        kind: NodeKind::Al,
    }
}

fn two_radios() -> Vec<RadioSpec> {
    vec![
        RadioSpec {
            ruid: RADIO_24,
            band: FreqBand::BAND_2_4_GHZ,
        },
        RadioSpec {
            ruid: RADIO_5,
            band: FreqBand::BAND_5_GHZ,
        },
    ]
}

/// A Search as the agent sent it: AL MAC, band and message ID.
struct SentSearch {
    al_mac: MacAddr,
    band: FreqBand,
    mid: u16,
}

fn read_search(frame: &Frame) -> SentSearch {
    let (header, area) = CmduHeader::parse(&frame.cmdu).unwrap();
    assert_eq!(header.msg_type, MsgType::AP_AUTOCONFIGURATION_SEARCH);
    assert!(header.relay);
    assert_eq!(frame.remote, MacAddr::IEEE1905_MULTICAST);
    SentSearch {
        al_mac: readers::al_mac_address(area).unwrap().unwrap(),
        band: readers::freq_band(area).unwrap().unwrap(),
        mid: header.msg_id,
    }
}

/// Drives a core with virtual time and records every frame with its offset
/// from the start.
struct Harness {
    core: AgentCore,
    platform: FakePlatform,
    confirmations: Receiver<Confirmation>,
    controller: ScriptedController,
    start: Instant,
    now: Instant,
    frames: Vec<(Duration, Frame)>,
}

impl Harness {
    fn new(profile: u8, radios: Vec<RadioSpec>) -> Self {
        let start = Instant::now();
        let mut platform = FakePlatform::new(Vec::from(radios.as_slice()));
        let confirmations = platform.confirmations();
        Self {
            core: AgentCore::new(profile, radios),
            platform,
            confirmations,
            controller: ScriptedController::new(),
            start,
            now: start,
            frames: Vec::new(),
        }
    }

    fn register(&mut self) {
        self.core.registered(AGENT, self.now).unwrap();
    }

    /// Fires every deadline up to `offset` from the start, in order.
    fn run_to(&mut self, offset: Duration) {
        let end = self.start + offset;
        while let Some(due) = self.core.next_deadline() {
            if due > end {
                break;
            }
            self.now = self.now.max(due);
            self.tick_now();
        }
        self.now = self.now.max(end);
    }

    fn tick_now(&mut self) {
        let offset = self.now - self.start;
        for frame in self.core.tick(self.now) {
            self.frames.push((offset, frame));
        }
    }

    fn deliver(&mut self, cmdu: &[u8]) {
        self.deliver_from(CONTROLLER, cmdu);
    }

    /// Delivers a CMDU and, like the loop, hands the platform requests to the fake
    /// platform and its confirmations back to the core.
    fn deliver_from(&mut self, remote: MacAddr, cmdu: &[u8]) {
        let offset = self.now - self.start;
        for frame in self.core.received(remote, cmdu, self.now) {
            self.frames.push((offset, frame));
        }
        for request in self.core.take_platform_requests() {
            self.platform
                .apply_radio_config(request.radio, request.apply_id, &request.bss);
        }
        while let Ok(confirmation) = self.confirmations.try_recv() {
            self.core.platform_confirmed(confirmation, self.now);
        }
    }

    fn searches(&self) -> Vec<(Duration, SentSearch)> {
        self.frames
            .iter()
            .filter(|(_, frame)| msg_type_of(&frame.cmdu) == MsgType::AP_AUTOCONFIGURATION_SEARCH)
            .map(|(offset, frame)| (*offset, read_search(frame)))
            .collect()
    }

    /// Every M1 the agent sent, with its offset, in order.
    fn m1_frames(&self) -> Vec<(Duration, &Frame)> {
        self.frames
            .iter()
            .filter(|(_, frame)| msg_type_of(&frame.cmdu) == MsgType::AP_AUTOCONFIGURATION_WSC)
            .map(|(offset, frame)| (*offset, frame))
            .collect()
    }

    /// Lets two orchestrator passes run. A finished stage is destroyed one pass after it
    /// finished and the next stage starts one pass later (`em_orch.cpp:521-572`), so a
    /// follow-up command starts about 500 ms after its trigger.
    fn settle(&mut self) {
        self.run_for(Duration::from_millis(600));
    }

    /// Runs for `span` of virtual time from now.
    fn run_for(&mut self, span: Duration) {
        self.run_to(self.now - self.start + span);
    }

    /// Delivers a Response for a radio's band.
    fn respond(&mut self, band: FreqBand) {
        self.deliver(&response_for(band, 3, 0x7000));
    }

    /// Answers the M1 at `index` with the scripted controller's M2 and delivers it.
    fn answer_m1(&mut self, index: usize) {
        let m1 = Vec::from(self.m1_frames()[index].1.cmdu.as_slice());
        let m2 = self.controller.m2_for(&m1);
        self.deliver(&m2);
    }

    /// Delivers a Topology Query and returns the answer, if any.
    fn query(&mut self) -> Option<Vec<u8>> {
        let query = topology::build_query(&mut self.controller.ids).unwrap();
        let before = self.frames.len();
        self.deliver(&query);
        self.frames
            .get(before)
            .map(|(_, frame)| Vec::from(frame.cmdu.as_slice()))
    }

    fn radio_states(&self) -> Vec<AgentState> {
        [RADIO_24, RADIO_5]
            .iter()
            .map(|ruid| self.state(*ruid))
            .collect()
    }

    /// Both radios to `topo_synchronized` through the whole flow, with every M2 delivered
    /// and one Query. Starts from a registered harness.
    fn onboard_both(&mut self) {
        self.run_for(SECOND);
        self.respond(FreqBand::BAND_2_4_GHZ);
        self.respond(FreqBand::BAND_5_GHZ);
        let first = self.m1_frames().len() - 2;
        self.answer_m1(first);
        self.answer_m1(first + 1);
        self.settle();
        assert!(self.query().is_some());
        self.settle();
        assert_eq!(
            self.radio_states(),
            [AgentState::TopoSynchronized, AgentState::TopoSynchronized]
        );
    }

    fn state(&self, ruid: MacAddr) -> AgentState {
        self.core.nodes().get(radio_key(ruid)).unwrap().state
    }

    fn orch_state(&self, ruid: MacAddr) -> OrchState {
        self.core.orch.orch_state(radio_key(ruid))
    }
}

fn msg_type_of(cmdu: &[u8]) -> MsgType {
    CmduHeader::parse(cmdu).unwrap().0.msg_type
}

fn mid_of(cmdu: &[u8]) -> u16 {
    CmduHeader::parse(cmdu).unwrap().0.msg_id
}

const FRONTHAUL_SSID: &[u8] = b"fronthaul-net";
const BACKHAUL_SSID: &[u8] = b"backhaul-net";
const ALL_BANDS: [FreqBand; 3] = [
    FreqBand::BAND_2_4_GHZ,
    FreqBand::BAND_5_GHZ,
    FreqBand::BAND_6_GHZ,
];

/// Builds the controller's M2 the way the real controller does, from a reset-file-like
/// pair of rows: WPA2 fronthaul and SAE backhaul.
struct ScriptedController {
    ids: MsgIdCounter,
    random: SeededRandom,
}

impl ScriptedController {
    fn new() -> Self {
        Self::with_seed(PEER_SEED)
    }

    fn with_seed(seed: u64) -> Self {
        Self {
            ids: MsgIdCounter::new(),
            random: SeededRandom::new(seed),
        }
    }

    fn m2_for(&mut self, m1_cmdu: &[u8]) -> Vec<u8> {
        let m1 = wsc::parse_m1(m1_cmdu).unwrap();
        let rows = [
            NetworkSsid {
                enabled: true,
                ssid: FRONTHAUL_SSID,
                network_key: b"front-pass",
                bands: &ALL_BANDS,
                haul_types: &[0],
                authentication_type: AUTH_WPA2_PERSONAL,
            },
            NetworkSsid {
                enabled: true,
                ssid: BACKHAUL_SSID,
                network_key: b"back-pass",
                bands: &ALL_BANDS,
                haul_types: &[1],
                authentication_type: AUTH_SAE,
            },
        ];
        let identity = Identity {
            uuid: [7; 16],
            manufacturer: b"controller",
            model: b"model",
            serial: b"1",
            primary_device_type: [0, 6, 0, 0x50, 0xf2, 4, 0, 1],
        };
        wsc::build_m2(&m1, &identity, &rows, &mut self.ids, &mut self.random)
            .unwrap()
            .cmdu
    }
}

/// The M2 with one bit of its first Authenticator flipped.
fn with_bad_authenticator(m2: &[u8]) -> Vec<u8> {
    let (header, area) = CmduHeader::parse(m2).unwrap();
    let mut builder = MsgBuilder::new(&header, AL_SAP_BUDGET);
    let mut flipped = false;
    for item in TlvIter::new(area) {
        let tlv = item.unwrap();
        let mut value = Vec::from(tlv.value);
        if tlv.tlv_type == TlvType::WSC && !flipped {
            *value.last_mut().unwrap() ^= 1;
            flipped = true;
        }
        builder.tlv(tlv.tlv_type, &value);
    }
    builder.finish().unwrap()
}

fn response_for(band: FreqBand, profile: u8, mid: u16) -> Vec<u8> {
    build_response(band, profile, mid).unwrap()
}

fn response_without_profile(band: FreqBand) -> Vec<u8> {
    let header = CmduHeader {
        msg_type: MsgType::AP_AUTOCONFIGURATION_RESPONSE,
        msg_id: 5,
        frag_id: 0,
        last_fragment: true,
        relay: false,
    };
    let mut builder = MsgBuilder::new(&header, RAW_BUDGET);
    builder
        .tlv(TlvType::SUPPORTED_ROLE, &[0])
        .tlv(TlvType::SUPPORTED_FREQ_BAND, &[u8::from(band)])
        .tlv(TlvType::IEEE1905_LAYER_SECURITY_CAPABILITY, &[0, 0, 0])
        .tlv(TlvType::CONTROLLER_CAPABILITY, &[0xc0]);
    builder.finish().unwrap()
}

#[test]
fn dev_init_is_submitted_only_after_the_first_registration() {
    let mut harness = Harness::new(3, two_radios());
    assert_eq!(harness.core.next_deadline(), None);
    harness.run_to(5 * SECOND);
    assert!(harness.core.nodes().iter().next().is_none());
    assert_eq!(harness.frames.len(), 0);
    assert!(!harness.core.orch.is_type_in_progress(CommandType::DevInit));

    harness.register();
    let keys: Vec<NodeKey> = harness.core.nodes().iter().map(|node| node.key).collect();
    assert_eq!(keys, [al_key(), radio_key(RADIO_24), radio_key(RADIO_5)]);
    assert!(harness.core.orch.is_type_in_progress(CommandType::DevInit));
    assert_eq!(harness.core.al_mac(), Some(AGENT));
    for ruid in [RADIO_24, RADIO_5] {
        let node = harness.core.nodes().get(radio_key(ruid)).unwrap();
        assert_eq!(node.state, AgentState::Unconfigured);
        assert_eq!(node.profile, 3);
        assert_eq!(harness.orch_state(ruid), OrchState::Progress);
    }
    assert_eq!(harness.core.nodes().get(al_key()).unwrap().band, None);
    assert_eq!(harness.orch_state(RADIO_5), OrchState::Progress);
    assert!(harness.core.orch.command(ChainId(0)).is_some());
}

#[test]
fn nodes_carry_the_configured_profile() {
    let mut harness = Harness::new(2, two_radios());
    harness.register();
    for node in harness.core.nodes().iter() {
        assert_eq!(node.profile, 2);
    }
}

#[test]
fn a_search_per_radio_on_each_idle_proto_tick_with_increasing_mids() {
    let mut harness = Harness::new(3, two_radios());
    harness.register();
    harness.run_to(Duration::from_millis(999));
    assert_eq!(harness.frames.len(), 0);
    harness.run_to(3 * SECOND);
    let searches = harness.searches();
    assert_eq!(searches.len(), 6);
    let mut last_mid = 0;
    for (index, (offset, search)) in searches.iter().enumerate() {
        assert_eq!(*offset, SECOND * u32::try_from(index / 2 + 1).unwrap());
        assert_eq!(search.al_mac, AGENT);
        let expected_band = if index % 2 == 0 {
            FreqBand::BAND_2_4_GHZ
        } else {
            FreqBand::BAND_5_GHZ
        };
        assert_eq!(search.band, expected_band);
        assert!(search.mid > last_mid);
        last_mid = search.mid;
    }
    assert_eq!(searches[0].1.mid, 1);
    assert_eq!(harness.state(RADIO_5), AgentState::AutoconfigRspPending);
}

#[test]
fn no_search_while_unregistered_and_reregistration_continues() {
    let mut harness = Harness::new(3, two_radios());
    harness.register();
    harness.run_to(Duration::from_millis(1500));
    assert_eq!(harness.frames.len(), 2);

    harness.core.unregistered();
    harness.run_to(6 * SECOND);
    assert_eq!(harness.frames.len(), 2);
    // Only the orchestrator deadline remains while the link is down.
    let due = harness.core.next_deadline().unwrap();
    assert!(due - harness.now <= Duration::from_millis(250));

    harness.core.registered(AGENT, harness.now).unwrap();
    harness.run_to(7 * SECOND);
    let searches = harness.searches();
    assert!(searches.len() > 2);
    // The same session continues: MIDs go on, nodes keep their state, and
    // dev_init was not submitted again.
    assert_eq!(searches[2].1.mid, 3);
    assert_eq!(harness.core.nodes().iter().count(), 3);
    assert!(harness.core.orch.command(ChainId(1)).is_none());
}

#[test]
fn registration_with_a_different_al_mac_is_fatal() {
    let mut harness = Harness::new(3, two_radios());
    harness.register();
    harness.run_to(Duration::from_millis(1500));
    harness.core.unregistered();
    let result = harness.core.registered(OTHER_AGENT, harness.now);
    assert_eq!(
        result,
        Err(AlMacChanged {
            recorded: AGENT,
            new: OTHER_AGENT
        })
    );
    assert_eq!(harness.core.al_mac(), Some(AGENT));
    assert_eq!(harness.core.nodes().iter().count(), 3);
    // The link stays down after a rejected registration.
    let before = harness.frames.len();
    harness.run_to(5 * SECOND);
    assert_eq!(harness.frames.len(), before);
}

// intentional-difference:search-until-found
// Upstream cancels dev_init once it is older than 10 s (`em_orch_agent.cpp:42-74`);
// the port keeps searching while any radio is unconfigured or waiting.
#[test]
fn searching_continues_past_ten_seconds() {
    let mut harness = Harness::new(3, two_radios());
    harness.register();
    harness.run_to(15 * SECOND);
    let searches = harness.searches();
    assert_eq!(searches.len(), 30);
    let (last_offset, last) = searches.last().unwrap();
    assert_eq!(*last_offset, 15 * SECOND);
    assert_eq!(last.mid, 30);
    assert!(harness.core.orch.command(ChainId(0)).is_some());
    assert_eq!(harness.orch_state(RADIO_24), OrchState::Progress);
    assert_eq!(harness.orch_state(RADIO_5), OrchState::Progress);
    assert_eq!(harness.state(RADIO_5), AgentState::AutoconfigRspPending);
}

// intentional-difference:search-until-found
// S1 asserted that the 10 s cancel resets only the last candidate. In S2 the "until found"
// reset also covers `wsc_m2_pending`, so a lost M2 never lets `dev_init` reach its cancel
// (0013 D5): the radios restart discovery under the same `dev_init` instead. The
// single-node cancel stays covered by `em-orch`'s own tests.
#[test]
fn after_both_responses_the_cancel_resets_only_the_last_candidate() {
    let mut harness = Harness::new(3, two_radios());
    harness.register();
    harness.run_to(3 * SECOND);
    harness.respond(FreqBand::BAND_2_4_GHZ);
    harness.respond(FreqBand::BAND_5_GHZ);
    assert_eq!(harness.radio_states(), [AgentState::WscM2Pending; 2]);

    // Neither M2 arrives. For 60 s the same `dev_init` stays active, is never cancelled and
    // no second one is submitted.
    let responses_at = harness.now - harness.start;
    let mut searching_again = false;
    for second in 1..=60 {
        harness.run_to(responses_at + second * SECOND);
        assert!(
            harness.core.orch.command(ChainId(0)).is_some(),
            "at {second} s"
        );
        assert!(
            harness.core.orch.command(ChainId(1)).is_none(),
            "at {second} s"
        );
        assert_eq!(harness.orch_state(RADIO_24), OrchState::Progress);
        assert_eq!(harness.orch_state(RADIO_5), OrchState::Progress);
        searching_again |= harness.state(RADIO_5) == AgentState::AutoconfigRspPending;
    }
    assert!(searching_again, "the radios restarted discovery");
    assert!(harness.core.orch.is_type_in_progress(CommandType::DevInit));
    assert!(harness.searches().len() > 4);
}

#[test]
fn a_radio_in_wsc_m2_pending_stops_resending() {
    let mut harness = Harness::new(3, two_radios());
    harness.register();
    harness.run_to(2 * SECOND);
    harness.deliver(&response_for(FreqBand::BAND_5_GHZ, 3, 1));
    let before = harness.frames.len();
    harness.run_to(5 * SECOND);
    let later: Vec<SentSearch> = harness.frames[before..]
        .iter()
        .map(|(_, frame)| read_search(frame))
        .collect();
    assert_eq!(later.len(), 3);
    assert!(
        later
            .iter()
            .all(|search| search.band == FreqBand::BAND_2_4_GHZ)
    );
}

#[test]
fn a_response_is_accepted_whatever_its_message_id() {
    let mut harness = Harness::new(3, two_radios());
    harness.register();
    harness.run_to(SECOND);
    assert_eq!(harness.searches()[1].1.mid, 2);
    harness.deliver(&response_for(FreqBand::BAND_5_GHZ, 3, 0xFFF0));
    assert_eq!(harness.state(RADIO_5), AgentState::WscM2Pending);
    let controller = harness
        .core
        .nodes()
        .get(radio_key(RADIO_5))
        .unwrap()
        .controller
        .unwrap();
    assert_eq!(controller.al_mac, CONTROLLER);
    assert_eq!(controller.profile, 3);
}

#[test]
fn a_response_routes_by_band_and_state() {
    let radios = vec![
        RadioSpec {
            ruid: RADIO_24,
            band: FreqBand::BAND_2_4_GHZ,
        },
        RadioSpec {
            ruid: RADIO_5,
            band: FreqBand::BAND_5_GHZ,
        },
        RadioSpec {
            ruid: MacAddr::new([2, 0, 0, 0, 1, 3]),
            band: FreqBand::BAND_5_GHZ,
        },
    ];
    let second_5ghz = radios[2].ruid;
    let mut harness = Harness::new(3, radios);
    harness.register();
    harness.run_to(SECOND);

    // A band no radio has is dropped.
    harness.deliver(&response_for(FreqBand::BAND_6_GHZ, 3, 1));
    for node in harness.core.nodes().iter() {
        assert!(node.controller.is_none());
    }

    // The first 5 GHz radio takes the first Response, the second the next.
    harness.deliver(&response_for(FreqBand::BAND_5_GHZ, 3, 2));
    assert_eq!(harness.state(RADIO_5), AgentState::WscM2Pending);
    assert_eq!(harness.state(second_5ghz), AgentState::AutoconfigRspPending);
    assert_eq!(harness.state(RADIO_24), AgentState::AutoconfigRspPending);
    harness.deliver(&response_for(FreqBand::BAND_5_GHZ, 3, 3));
    assert_eq!(harness.state(second_5ghz), AgentState::WscM2Pending);

    // Both are now excluded by state: a third 5 GHz Response changes nothing.
    harness.deliver(&response_for(FreqBand::BAND_5_GHZ, 3, 4));
    assert_eq!(harness.state(RADIO_5), AgentState::WscM2Pending);
    assert_eq!(harness.state(second_5ghz), AgentState::WscM2Pending);
    assert_eq!(harness.state(RADIO_24), AgentState::AutoconfigRspPending);
}

// intentional-difference:response-profile-required
#[test]
fn a_rejected_response_keeps_the_radio_searching() {
    let mut harness = Harness::new(3, two_radios());
    harness.register();
    harness.run_to(SECOND);
    harness.deliver(&response_without_profile(FreqBand::BAND_5_GHZ));
    assert_eq!(harness.state(RADIO_5), AgentState::AutoconfigRspPending);
    harness.run_to(2 * SECOND);
    assert_eq!(harness.frames.len(), 4);
}

#[test]
fn unrelated_and_garbled_cmdus_are_ignored() {
    let mut harness = Harness::new(3, two_radios());
    harness.register();
    harness.run_to(SECOND);
    let search = build_search(CONTROLLER, FreqBand::BAND_5_GHZ, 3, 9).unwrap();
    harness.deliver(&search);
    harness.deliver(&[1, 2, 3]);
    assert_eq!(harness.state(RADIO_5), AgentState::AutoconfigRspPending);
}

fn renew_for(band: FreqBand, controller: MacAddr) -> Vec<u8> {
    build_renew(controller, band, 0x60).unwrap()
}

fn registered(radios: Vec<RadioSpec>) -> Harness {
    let mut harness = Harness::new(3, radios);
    harness.register();
    harness
}

#[test]
fn m1_follows_the_response_with_a_new_mid_and_the_al_mac() {
    let mut harness = registered(two_radios());
    harness.run_for(SECOND);
    harness.respond(FreqBand::BAND_5_GHZ);
    let m1s = harness.m1_frames();
    assert_eq!(m1s.len(), 1);
    let (_, frame) = m1s[0];
    assert_eq!(frame.remote, CONTROLLER);
    let parsed = wsc::parse_m1(&frame.cmdu).unwrap();
    assert_eq!(parsed.radio(), RADIO_5);
    assert_eq!(parsed.band(), FreqBand::BAND_5_GHZ);
    assert_eq!(parsed.enrollee_mac(), AGENT);
    let searches = harness.searches();
    assert!(
        searches
            .iter()
            .all(|(_, search)| search.mid != mid_of(&frame.cmdu))
    );
    assert_ne!(mid_of(&frame.cmdu), 0x7000);
    assert_eq!(harness.state(RADIO_5), AgentState::WscM2Pending);
    assert!(harness.core.rules.wsc.is_active(radio_key(RADIO_5)));
}

// intentional-difference:onewifi-cb-per-device
// Upstream creates one `onewifi_cb` per radio (`em_agent.cpp:276-277`).
#[test]
fn two_radios_reach_topo_synchronized_with_one_confirmation() {
    let mut harness = registered(two_radios());
    harness.run_for(SECOND);
    harness.respond(FreqBand::BAND_2_4_GHZ);
    harness.respond(FreqBand::BAND_5_GHZ);
    harness.answer_m1(0);
    assert_eq!(harness.state(RADIO_24), AgentState::OwconfigPending);
    assert_eq!(harness.state(RADIO_5), AgentState::WscM2Pending);
    assert!(!harness.core.rules.wsc.is_active(radio_key(RADIO_24)));
    // No confirmation yet: a Query is not answered.
    assert!(harness.query().is_none());

    harness.answer_m1(1);
    harness.settle();
    // One confirmation for the device; one onewifi_cb moved both radios.
    assert_eq!(harness.radio_states(), [AgentState::OneWifiBssconfigInd; 2]);
    assert!(
        harness
            .core
            .orch
            .is_type_in_progress(CommandType::OneWifiCb)
    );
    assert!(!harness.core.orch.is_type_in_progress(CommandType::DevInit));
    assert!(
        harness.core.orch.command(ChainId(2)).is_none(),
        "one onewifi_cb only"
    );

    let response = harness.query().expect("every radio is ready");
    let parsed = topology::parse_response(&response, &[FRONTHAUL_SSID, BACKHAUL_SSID], 3).unwrap();
    assert_eq!(parsed.device.al_mac, AGENT);
    assert_eq!(parsed.operational_bss.radios.len(), 2);
    for radio in &parsed.operational_bss.radios {
        let ssids: Vec<&[u8]> = radio.bsses.iter().map(|bss| bss.ssid).collect();
        assert_eq!(ssids, [&b"fronthaul-net\0"[..], &b"backhaul-net\0"[..]]);
    }
    assert_eq!(harness.radio_states(), [AgentState::TopoSynchronized; 2]);
    harness.run_for(SECOND);
    assert!(
        !harness
            .core
            .orch
            .is_type_in_progress(CommandType::OneWifiCb)
    );
    assert_eq!(harness.orch_state(RADIO_24), OrchState::Idle);
}

#[test]
fn a_query_is_answered_with_the_query_mid_and_only_once_the_radios_are_ready() {
    let mut harness = registered(two_radios());
    harness.run_for(SECOND);
    harness.respond(FreqBand::BAND_2_4_GHZ);
    harness.respond(FreqBand::BAND_5_GHZ);
    assert!(harness.query().is_none(), "radios wait for their M2");
    harness.answer_m1(0);
    harness.answer_m1(1);
    harness.settle();
    let query = topology::build_query(&mut MsgIdCounter::new()).unwrap();
    let before = harness.frames.len();
    harness.deliver_from(CONTROLLER, &query);
    let answer = &harness.frames[before].1;
    assert_eq!(answer.remote, CONTROLLER);
    assert_eq!(mid_of(&answer.cmdu), mid_of(&query));
}

#[test]
fn a_rejected_m2_keeps_the_session_and_a_valid_one_is_then_accepted() {
    let mut harness = registered(two_radios());
    harness.run_for(SECOND);
    harness.respond(FreqBand::BAND_5_GHZ);
    let m1 = Vec::from(harness.m1_frames()[0].1.cmdu.as_slice());
    let valid = harness.controller.m2_for(&m1);

    harness.deliver(&with_bad_authenticator(&valid));
    assert_eq!(harness.state(RADIO_5), AgentState::WscM2Pending);
    assert!(harness.core.rules.wsc.is_active(radio_key(RADIO_5)));
    assert!(harness.core.take_platform_requests().is_empty());

    // An M2 from another sender is rejected as well.
    harness.deliver_from(OTHER_AGENT, &valid);
    assert_eq!(harness.state(RADIO_5), AgentState::WscM2Pending);

    harness.deliver(&valid);
    assert_eq!(harness.state(RADIO_5), AgentState::OwconfigPending);
    assert!(!harness.core.rules.wsc.is_active(radio_key(RADIO_5)));
}

#[test]
fn an_m2_is_accepted_only_in_wsc_m2_pending() {
    let mut harness = registered(two_radios());
    harness.run_for(SECOND);
    harness.respond(FreqBand::BAND_5_GHZ);
    let m1 = Vec::from(harness.m1_frames()[0].1.cmdu.as_slice());
    let m2 = harness.controller.m2_for(&m1);
    harness.deliver(&m2);
    assert_eq!(harness.state(RADIO_5), AgentState::OwconfigPending);
    // The same M2 again: the radio is no longer waiting for one.
    harness.deliver(&m2);
    assert_eq!(harness.state(RADIO_5), AgentState::OwconfigPending);
    assert!(harness.core.take_platform_requests().is_empty());
}

// intentional-difference:restart-discovery-on-m2-timeout
// Upstream has no M2 timer (`em_configuration.cpp:6781-6784`).
#[test]
fn a_lost_m2_is_recovered_by_the_restart_with_exactly_one_dev_init() {
    let mut harness = registered(two_radios());
    harness.run_for(SECOND);
    harness.respond(FreqBand::BAND_2_4_GHZ);
    harness.respond(FreqBand::BAND_5_GHZ);
    // The 2.4 GHz M2 arrives, the 5 GHz one is lost.
    harness.answer_m1(0);
    assert_eq!(harness.state(RADIO_24), AgentState::OwconfigPending);

    harness.run_for(12 * SECOND);
    assert_ne!(harness.state(RADIO_5), AgentState::WscM2Pending);
    assert!(!harness.core.rules.wsc.is_active(radio_key(RADIO_5)));
    assert_eq!(
        harness.state(RADIO_24),
        AgentState::OwconfigPending,
        "it waits"
    );
    harness.run_for(SECOND);
    assert_eq!(harness.state(RADIO_5), AgentState::AutoconfigRspPending);

    // The search under the same dev_init finds the controller again.
    harness.respond(FreqBand::BAND_5_GHZ);
    assert_eq!(harness.m1_frames().len(), 3);
    harness.answer_m1(2);
    harness.settle();
    assert_eq!(harness.radio_states(), [AgentState::OneWifiBssconfigInd; 2]);
    assert!(harness.query().is_some());
    assert_eq!(harness.radio_states(), [AgentState::TopoSynchronized; 2]);
    // chain 0 is the only dev_init; chain 1 is the onewifi_cb.
    assert!(matches!(
        harness.core.orch.command(ChainId(1)),
        Some(em_cmd::Command::OneWifiCb(_))
    ));
    assert!(harness.core.orch.command(ChainId(2)).is_none());
}

#[test]
fn the_restart_boundary_is_more_than_ten_seconds_after_the_hand_off() {
    let mut harness = registered(two_radios());
    harness.run_for(SECOND);
    harness.respond(FreqBand::BAND_5_GHZ);
    let handed_off = harness.now - harness.start;
    let frames_before = harness.frames.len();

    harness.run_to(handed_off + Duration::from_millis(10_900));
    assert_eq!(harness.state(RADIO_5), AgentState::WscM2Pending);
    assert!(harness.core.rules.wsc.is_active(radio_key(RADIO_5)));
    assert!(
        harness.frames[frames_before..]
            .iter()
            .all(|(_, frame)| read_search(frame).band == FreqBand::BAND_2_4_GHZ)
    );

    harness.run_to(handed_off + 12 * SECOND);
    assert_ne!(harness.state(RADIO_5), AgentState::WscM2Pending);
    assert!(!harness.core.rules.wsc.is_active(radio_key(RADIO_5)));
}

// intentional-difference:onewifi-cb-timeout-restart
// Upstream resets one radio and has no recovery (`em_orch_agent.cpp:64-71`).
#[test]
fn the_onewifi_cb_timeout_restarts_every_radio_under_a_new_dev_init() {
    let mut harness = registered(two_radios());
    harness.run_for(SECOND);
    harness.respond(FreqBand::BAND_2_4_GHZ);
    harness.respond(FreqBand::BAND_5_GHZ);
    harness.answer_m1(0);
    harness.answer_m1(1);
    harness.settle();
    assert_eq!(harness.radio_states(), [AgentState::OneWifiBssconfigInd; 2]);

    // No Query arrives. After more than 10 s the onewifi_cb is cancelled.
    harness.run_for(12 * SECOND);
    assert!(
        !harness
            .core
            .orch
            .is_type_in_progress(CommandType::OneWifiCb)
    );
    assert!(harness.core.orch.is_type_in_progress(CommandType::DevInit));
    // chain 0 dev_init, chain 1 onewifi_cb, chain 2 the new dev_init; no chain 3.
    assert!(matches!(
        harness.core.orch.command(ChainId(2)),
        Some(em_cmd::Command::DevInit(_))
    ));
    assert!(harness.core.orch.command(ChainId(3)).is_none());
    for ruid in [RADIO_24, RADIO_5] {
        assert!(!harness.core.rules.wsc.is_active(radio_key(ruid)));
        assert!(matches!(
            harness.state(ruid),
            AgentState::Unconfigured | AgentState::AutoconfigRspPending
        ));
    }
    harness.run_for(2 * SECOND);
    assert_eq!(
        harness.radio_states(),
        [AgentState::AutoconfigRspPending; 2]
    );

    // The flow completes the second time.
    harness.respond(FreqBand::BAND_2_4_GHZ);
    harness.respond(FreqBand::BAND_5_GHZ);
    let first = harness.m1_frames().len() - 2;
    harness.answer_m1(first);
    harness.answer_m1(first + 1);
    harness.settle();
    assert!(harness.query().is_some());
    assert_eq!(harness.radio_states(), [AgentState::TopoSynchronized; 2]);
}

/// The states in which a renew starts `cfg_renew` and those in which it is refused
/// (`em_agent.cpp:2438-2447`).
// intentional-difference:renew-all-radios
// Upstream checks only the state of the first radio matching the Renew's band.
#[test]
fn a_renew_is_refused_in_the_listed_states_and_accepted_otherwise() {
    let refused = [
        AgentState::AutoconfigRenewPending,
        AgentState::WscM2Pending,
        AgentState::WscM2Processed,
    ];
    let accepted = [
        AgentState::Unconfigured,
        AgentState::AutoconfigRspPending,
        AgentState::OwconfigPending,
        AgentState::OneWifiBssconfigInd,
        AgentState::TopoSynchronized,
    ];
    for state in refused.iter().chain(&accepted) {
        let mut harness = registered(two_radios());
        harness.onboard_both();
        for radio in [RADIO_24, RADIO_5] {
            harness.core.nodes.get_mut(radio_key(radio)).unwrap().state = *state;
        }
        harness.deliver(&renew_for(FreqBand::BAND_5_GHZ, CONTROLLER));
        let started = harness.core.orch.is_type_in_progress(CommandType::CfgRenew);
        assert_eq!(started, accepted.contains(state), "state {state:?}");
    }
}

// intentional-difference:renew-all-radios
// Upstream drops the whole Renew if its band's radio is in a refused state (em_agent.cpp:2435-2447).
#[test]
fn a_renew_skips_a_radio_in_a_refused_state_and_renews_the_other() {
    let mut harness = registered(two_radios());
    harness.onboard_both();
    harness
        .core
        .nodes
        .get_mut(radio_key(RADIO_5))
        .unwrap()
        .state = AgentState::WscM2Pending;
    harness.deliver(&renew_for(FreqBand::BAND_5_GHZ, CONTROLLER));
    assert!(harness.core.orch.is_type_in_progress(CommandType::CfgRenew));
    harness.run_for(Duration::from_millis(300));
    assert_eq!(harness.state(RADIO_24), AgentState::AutoconfigRenewPending);
    assert_eq!(harness.state(RADIO_5), AgentState::WscM2Pending);
}

// intentional-difference:renew-all-radios
// Upstream selects the first radio of the Renew's band (em_agent.cpp:2435-2442).
#[test]
fn a_renew_is_ignored_for_another_controller_or_a_running_cfg_renew() {
    let mut harness = registered(two_radios());
    harness.onboard_both();
    harness.deliver(&renew_for(FreqBand::BAND_5_GHZ, OTHER_AGENT));
    assert!(!harness.core.orch.is_type_in_progress(CommandType::CfgRenew));

    harness.deliver(&renew_for(FreqBand::BAND_5_GHZ, CONTROLLER));
    assert!(harness.core.orch.is_type_in_progress(CommandType::CfgRenew));
    // A second renew while the first runs is refused, whatever its band.
    harness.deliver(&renew_for(FreqBand::BAND_2_4_GHZ, CONTROLLER));
    harness.run_for(Duration::from_millis(300));
    assert_eq!(
        harness.radio_states(),
        [AgentState::AutoconfigRenewPending; 2]
    );
    // Chain 0 was dev_init and chain 1 was onewifi_cb.
    assert!(matches!(
        harness.core.orch.command(ChainId(2)),
        Some(em_cmd::Command::CfgRenew(renew))
            if renew.radios == [radio_key(RADIO_24), radio_key(RADIO_5)]
    ));
    assert!(harness.core.orch.command(ChainId(3)).is_none());
}

// intentional-difference:renew-all-radios
// Upstream ignores a Renew for a band with no radio (em_agent.cpp:2452-2455).
#[test]
fn a_renew_for_a_band_the_agent_lacks_renews_every_radio() {
    let mut harness = registered(two_radios());
    harness.onboard_both();
    harness.deliver(&renew_for(FreqBand::BAND_6_GHZ, CONTROLLER));
    assert!(harness.core.orch.is_type_in_progress(CommandType::CfgRenew));
    harness.run_for(Duration::from_millis(300));
    assert_eq!(
        harness.radio_states(),
        [AgentState::AutoconfigRenewPending; 2]
    );
}

// intentional-difference:query-waits-for-renew
// Upstream's gate answers in autoconfig_renew_pending (ba4180b:src/em/config/em_configuration.cpp:6567-6592).
#[test]
fn a_topology_query_during_a_renew_is_not_answered() {
    let mut harness = registered(two_radios());
    harness.onboard_both();
    let m1_count = harness.m1_frames().len();

    harness.deliver(&renew_for(FreqBand::BAND_5_GHZ, CONTROLLER));
    assert_eq!(
        harness.radio_states(),
        [AgentState::AutoconfigRenewPending; 2]
    );
    assert!(harness.query().is_none());
    assert_eq!(
        harness.radio_states(),
        [AgentState::AutoconfigRenewPending; 2]
    );
    assert!(harness.core.orch.is_type_in_progress(CommandType::CfgRenew));

    harness.run_for(SECOND);
    assert_eq!(harness.m1_frames().len(), m1_count + 2);
    assert_eq!(harness.radio_states(), [AgentState::WscM2Pending; 2]);
}

/// A Renew queued while `onewifi_cb` owns both radios stays pending until a Topology
/// Query is answered, then sends a fresh M1 for each radio. The query gate is upstream
/// `ba4180b:src/em/config/em_configuration.cpp:6567-6592`; idle-candidate activation is
/// `ba4180b:src/orch/em_orch.cpp:347-363`. This is 0014 erratum E9, seen in the Phase A
/// Docker run; the two cited rules are upstream's; the scenario also uses port differences
/// (device-wide `onewifi_cb`, `renew-all-radios`, a fresh enrollee nonce per M1), so the test
/// carries no tag of its own. In the port the
/// Query's own event pass marks the `onewifi_cb` candidates finished; the next orchestrator
/// pass ends the stage and the one after activates `cfg_renew`.
#[test]
#[allow(clippy::too_many_lines)]
fn a_renew_queued_behind_onewifi_cb_runs_after_the_query_is_answered() {
    let mut harness = registered(two_radios());
    harness.run_for(SECOND);
    harness.respond(FreqBand::BAND_2_4_GHZ);
    harness.respond(FreqBand::BAND_5_GHZ);
    let first = harness.m1_frames().len() - 2;
    harness.answer_m1(first);
    harness.answer_m1(first + 1);
    harness.settle();
    assert_eq!(harness.radio_states(), [AgentState::OneWifiBssconfigInd; 2]);
    assert!(
        harness
            .core
            .orch
            .is_type_in_progress(CommandType::OneWifiCb)
    );

    let m1_count = harness.m1_frames().len();
    harness.deliver(&renew_for(FreqBand::BAND_5_GHZ, CONTROLLER));
    assert!(harness.core.orch.is_type_in_progress(CommandType::CfgRenew));
    assert!(
        harness
            .core
            .orch
            .is_type_in_progress(CommandType::OneWifiCb)
    );
    assert_eq!(harness.radio_states(), [AgentState::OneWifiBssconfigInd; 2]);
    assert_eq!(harness.m1_frames().len(), m1_count);

    let response = harness
        .query()
        .expect("answered while cfg_renew is pending");
    let parsed = topology::parse_response(&response, &[FRONTHAUL_SSID, BACKHAUL_SSID], 3).unwrap();
    assert_eq!(parsed.device.al_mac, AGENT);
    assert_eq!(parsed.operational_bss.radios.len(), 2);
    let ruids: Vec<MacAddr> = parsed
        .operational_bss
        .radios
        .iter()
        .map(|radio| radio.ruid)
        .collect();
    assert_eq!(ruids, [RADIO_24, RADIO_5]);
    for radio in &parsed.operational_bss.radios {
        let ssids: Vec<&[u8]> = radio.bsses.iter().map(|bss| bss.ssid).collect();
        assert_eq!(ssids, [&b"fronthaul-net\0"[..], &b"backhaul-net\0"[..]]);
    }
    assert_eq!(harness.radio_states(), [AgentState::TopoSynchronized; 2]);

    harness.run_for(Duration::from_millis(250));
    assert!(
        !harness
            .core
            .orch
            .is_type_in_progress(CommandType::OneWifiCb)
    );
    assert!(harness.core.orch.is_type_in_progress(CommandType::CfgRenew));
    assert_eq!(harness.radio_states(), [AgentState::TopoSynchronized; 2]);
    assert_eq!(harness.m1_frames().len(), m1_count);

    harness.run_for(Duration::from_millis(250));
    assert_eq!(
        harness.radio_states(),
        [AgentState::AutoconfigRenewPending; 2]
    );

    harness.run_for(SECOND);
    let m1s = harness.m1_frames();
    assert_eq!(m1s.len(), m1_count + 2);
    let earlier_mids: Vec<u16> = m1s[..m1_count]
        .iter()
        .map(|(_, frame)| mid_of(&frame.cmdu))
        .collect();
    let earlier_24_nonce = wsc::parse_m1(&m1s[first].1.cmdu).unwrap().enrollee_nonce();
    let earlier_5_nonce = wsc::parse_m1(&m1s[first + 1].1.cmdu)
        .unwrap()
        .enrollee_nonce();
    let renewed_24_mid = mid_of(&m1s[m1_count].1.cmdu);
    let renewed_5_mid = mid_of(&m1s[m1_count + 1].1.cmdu);
    assert!(!earlier_mids.contains(&renewed_24_mid));
    assert!(!earlier_mids.contains(&renewed_5_mid));
    assert_ne!(renewed_24_mid, renewed_5_mid);
    assert_eq!(
        wsc::parse_m1(&m1s[m1_count].1.cmdu).unwrap().radio(),
        RADIO_24
    );
    assert_eq!(
        wsc::parse_m1(&m1s[m1_count + 1].1.cmdu).unwrap().radio(),
        RADIO_5
    );
    assert_ne!(
        wsc::parse_m1(&m1s[m1_count].1.cmdu)
            .unwrap()
            .enrollee_nonce(),
        earlier_24_nonce
    );
    assert_ne!(
        wsc::parse_m1(&m1s[m1_count + 1].1.cmdu)
            .unwrap()
            .enrollee_nonce(),
        earlier_5_nonce
    );
    assert_eq!(harness.radio_states(), [AgentState::WscM2Pending; 2]);

    harness.answer_m1(m1_count);
    harness.answer_m1(m1_count + 1);
    harness.settle();
    assert_eq!(harness.radio_states(), [AgentState::OneWifiBssconfigInd; 2]);
    assert!(!harness.core.orch.is_type_in_progress(CommandType::CfgRenew));
}

// intentional-difference:renew-all-radios
// Upstream re-runs WSC only for the first radio of the Renew's band (em_agent.cpp:2400-2447).
#[test]
fn a_renew_reruns_wsc_on_every_radio_and_confirms_again() {
    let mut harness = registered(two_radios());
    harness.onboard_both();
    let m1_count = harness.m1_frames().len();
    harness.deliver(&renew_for(FreqBand::BAND_5_GHZ, CONTROLLER));
    harness.run_for(Duration::from_millis(300));
    assert_eq!(
        harness.radio_states(),
        [AgentState::AutoconfigRenewPending; 2]
    );
    for radio in [RADIO_24, RADIO_5] {
        assert!(!harness.core.rules.wsc.is_active(radio_key(radio)));
    }
    // No Response is needed: M1 leaves from the proto tick.
    assert_eq!(harness.m1_frames().len(), m1_count);
    harness.run_for(SECOND);
    let m1s = harness.m1_frames();
    assert_eq!(m1s.len(), m1_count + 2);
    assert_eq!(
        wsc::parse_m1(&m1s[m1_count].1.cmdu).unwrap().radio(),
        RADIO_24
    );
    assert_eq!(
        wsc::parse_m1(&m1s[m1_count + 1].1.cmdu).unwrap().radio(),
        RADIO_5
    );
    assert_eq!(harness.radio_states(), [AgentState::WscM2Pending; 2]);

    harness.answer_m1(m1_count);
    harness.settle();
    assert!(harness.state(RADIO_24) > AgentState::WscM2Pending);
    assert_eq!(harness.state(RADIO_5), AgentState::WscM2Pending);
    assert!(harness.core.orch.is_type_in_progress(CommandType::CfgRenew));
    assert!(harness.query().is_none());

    harness.answer_m1(m1_count + 1);
    harness.settle();
    assert_eq!(harness.state(RADIO_5), AgentState::OneWifiBssconfigInd);
    assert!(!harness.core.orch.is_type_in_progress(CommandType::CfgRenew));
    assert!(harness.query().is_some());
    assert_eq!(harness.radio_states(), [AgentState::TopoSynchronized; 2]);
}

// intentional-difference:renew-timeout-restart
// Upstream's radio stays `unconfigured` (`em_orch_agent.cpp:64-71`).
// intentional-difference:renew-all-radios
// Upstream re-runs WSC only for the first radio of the Renew's band (em_agent.cpp:2400-2447).
#[test]
fn a_renew_followed_by_a_lost_m2_restarts_discovery_with_one_new_dev_init() {
    let mut harness = registered(two_radios());
    harness.onboard_both();
    let m1_count = harness.m1_frames().len();
    harness.deliver(&renew_for(FreqBand::BAND_5_GHZ, CONTROLLER));
    harness.run_for(2 * SECOND);
    assert_eq!(harness.m1_frames().len(), m1_count + 2);
    assert_eq!(harness.radio_states(), [AgentState::WscM2Pending; 2]);

    // Both M2s are lost. One new dev_init opens the search gate.
    harness.run_for(20 * SECOND);
    assert!(harness.core.orch.is_type_in_progress(CommandType::DevInit));
    assert!(!harness.core.orch.is_type_in_progress(CommandType::CfgRenew));
    // chain 0 dev_init, 1 onewifi_cb, 2 cfg_renew, 3 the recovery dev_init; no chain 4.
    assert!(matches!(
        harness.core.orch.command(ChainId(3)),
        Some(em_cmd::Command::DevInit(_))
    ));
    assert!(harness.core.orch.command(ChainId(4)).is_none());
    assert_eq!(
        harness.radio_states(),
        [AgentState::AutoconfigRspPending; 2]
    );

    // The search finds the controller and both radios complete.
    harness.respond(FreqBand::BAND_5_GHZ);
    harness.respond(FreqBand::BAND_2_4_GHZ);
    let first = harness.m1_frames().len() - 2;
    harness.answer_m1(first);
    harness.answer_m1(first + 1);
    harness.settle();
    assert!(harness.query().is_some());
    assert_eq!(harness.radio_states(), [AgentState::TopoSynchronized; 2]);
}

/// Brings the harness to a running recovery `dev_init` (chain 3): a renewed radio lost its M2.
fn harness_in_recovery_search() -> Harness {
    let mut harness = registered(two_radios());
    harness.onboard_both();
    harness.deliver(&renew_for(FreqBand::BAND_5_GHZ, CONTROLLER));
    harness.run_for(2 * SECOND);
    harness.run_for(20 * SECOND);
    assert!(matches!(
        harness.core.orch.command(ChainId(3)),
        Some(em_cmd::Command::DevInit(_))
    ));
    harness
}

// intentional-difference:renew-refused-during-recovery
// S2-R2-ADV-01: upstream accepts a Renew at any time (`em_agent.cpp:2438-2447`) and has no
// recovery `dev_init`. Here the Renew that arrives during the recovery search is refused,
// so no `cfg_renew` re-onboards a radio after the search synchronized it.
#[test]
fn a_renew_during_the_recovery_search_is_refused_and_causes_no_extra_onboarding() {
    let mut harness = harness_in_recovery_search();
    harness.deliver(&renew_for(FreqBand::BAND_5_GHZ, CONTROLLER));
    assert!(!harness.core.orch.is_type_in_progress(CommandType::CfgRenew));

    harness.respond(FreqBand::BAND_5_GHZ);
    harness.respond(FreqBand::BAND_2_4_GHZ);
    let first = harness.m1_frames().len() - 2;
    harness.answer_m1(first);
    harness.answer_m1(first + 1);
    harness.settle();
    assert!(harness.query().is_some());
    assert_eq!(harness.radio_states(), [AgentState::TopoSynchronized; 2]);

    let m1_count = harness.m1_frames().len();
    let search_count = harness.searches().len();
    let mut answered = m1_count;
    for _ in 0..60 {
        controller_second(&mut harness, &mut answered);
        assert!(!harness.core.orch.is_type_in_progress(CommandType::CfgRenew));
    }
    assert_eq!(harness.m1_frames().len(), m1_count, "no extra M1");
    assert_eq!(harness.searches().len(), search_count, "no new dev_init");
    assert_eq!(harness.radio_states(), [AgentState::TopoSynchronized; 2]);
}

// intentional-difference:renew-refused-during-recovery
// The refusal ends with the recovery chain: no flag is left behind.
#[test]
fn a_renew_after_the_recovery_search_completed_is_accepted() {
    let mut harness = harness_in_recovery_search();
    harness.respond(FreqBand::BAND_5_GHZ);
    harness.respond(FreqBand::BAND_2_4_GHZ);
    let first = harness.m1_frames().len() - 2;
    harness.answer_m1(first);
    harness.answer_m1(first + 1);
    harness.settle();
    assert!(harness.query().is_some());
    assert_eq!(harness.radio_states(), [AgentState::TopoSynchronized; 2]);
    assert!(harness.core.orch.command(ChainId(3)).is_none());

    harness.deliver(&renew_for(FreqBand::BAND_5_GHZ, CONTROLLER));
    assert!(harness.core.orch.is_type_in_progress(CommandType::CfgRenew));
}

/// 0013 D4: the controller sends one renew per radio back to back; the agent refuses the
/// second while the first `cfg_renew` runs, and the `onewifi_cb` restart completes it.
#[test]
fn two_renews_from_the_controller_timeout_complete_through_the_onewifi_cb_restart() {
    let mut harness = registered(two_radios());
    harness.run_for(SECOND);
    harness.respond(FreqBand::BAND_2_4_GHZ);
    harness.respond(FreqBand::BAND_5_GHZ);
    harness.answer_m1(0);
    harness.answer_m1(1);
    harness.settle();
    assert_eq!(harness.radio_states(), [AgentState::OneWifiBssconfigInd; 2]);

    // The controller sends no Query (its second radio node is misconfigured) and renews
    // both radios at its 40 s timeout.
    harness.run_for(Duration::from_millis(500));
    harness.deliver(&renew_for(FreqBand::BAND_2_4_GHZ, CONTROLLER));
    harness.deliver(&renew_for(FreqBand::BAND_5_GHZ, CONTROLLER));
    assert!(harness.core.orch.is_type_in_progress(CommandType::CfgRenew));

    // The onewifi_cb times out and the restart brings both radios back through discovery.
    harness.run_for(14 * SECOND);
    assert!(harness.core.orch.is_type_in_progress(CommandType::DevInit));
    // chain 0 dev_init, 1 onewifi_cb, 2 the one accepted cfg_renew, 3 the restart dev_init.
    // The restart cancelled the cfg_renew (S2-ADV-01), so its chain is gone.
    assert!(harness.core.orch.command(ChainId(2)).is_none());
    assert!(matches!(
        harness.core.orch.command(ChainId(3)),
        Some(em_cmd::Command::DevInit(_))
    ));

    // The scripted controller answers whatever the agent does until it is synchronized.
    let mut answered = harness.m1_frames().len();
    for _ in 0..120 {
        for band in [FreqBand::BAND_2_4_GHZ, FreqBand::BAND_5_GHZ] {
            let ruid = if band == FreqBand::BAND_2_4_GHZ {
                RADIO_24
            } else {
                RADIO_5
            };
            if harness.state(ruid) == AgentState::AutoconfigRspPending {
                harness.respond(band);
            }
        }
        while answered < harness.m1_frames().len() {
            harness.answer_m1(answered);
            answered += 1;
        }
        if harness
            .radio_states()
            .iter()
            .all(|state| *state >= AgentState::OneWifiBssconfigInd)
            && harness.query().is_some()
        {
            break;
        }
        harness.run_for(SECOND);
    }
    assert_eq!(harness.radio_states(), [AgentState::TopoSynchronized; 2]);
}

/// One second of the scripted controller: it answers a Search with a Response and an M1
/// with an M2, and sends a Query only when every radio waits for one, as the real
/// controller does for a device it has not yet seen synchronized. Returns whether a Query
/// was answered.
fn controller_second(harness: &mut Harness, answered_m1s: &mut usize) -> bool {
    for (band, ruid) in [
        (FreqBand::BAND_2_4_GHZ, RADIO_24),
        (FreqBand::BAND_5_GHZ, RADIO_5),
    ] {
        if harness.state(ruid) == AgentState::AutoconfigRspPending {
            harness.respond(band);
        }
    }
    while *answered_m1s < harness.m1_frames().len() {
        harness.answer_m1(*answered_m1s);
        *answered_m1s += 1;
    }
    let all_waiting = harness
        .radio_states()
        .iter()
        .all(|state| *state == AgentState::OneWifiBssconfigInd);
    let queried = all_waiting && harness.query().is_some();
    harness.run_for(SECOND);
    queried
}

// intentional-difference:onewifi-cb-timeout-restart
// S2-ADV-01: the restart drops the cfg_renew that the first renew started. The second renew
// is refused while that cfg_renew is in progress. Upstream has no recovery
// (`em_orch_agent.cpp:64-71`).
#[test]
fn the_onewifi_cb_restart_leaves_no_stale_cfg_renew_after_synchronization() {
    let mut harness = registered(two_radios());
    harness.run_for(SECOND);
    harness.respond(FreqBand::BAND_2_4_GHZ);
    harness.respond(FreqBand::BAND_5_GHZ);
    harness.answer_m1(0);
    harness.answer_m1(1);
    harness.settle();
    harness.run_for(Duration::from_millis(500));
    harness.deliver(&renew_for(FreqBand::BAND_2_4_GHZ, CONTROLLER));
    harness.deliver(&renew_for(FreqBand::BAND_5_GHZ, CONTROLLER));
    harness.run_for(14 * SECOND);

    let mut answered = harness.m1_frames().len();
    let mut synchronized = false;
    for _ in 0..120 {
        if controller_second(&mut harness, &mut answered) {
            synchronized = true;
            break;
        }
    }
    assert!(synchronized, "the restart completes onboarding");
    harness.settle();
    assert_eq!(harness.radio_states(), [AgentState::TopoSynchronized; 2]);

    // The real controller never Queries again: its other radio node is synchronized.
    let m1_count = harness.m1_frames().len();
    let search_count = harness.searches().len();
    for _ in 0..60 {
        let queried = controller_second(&mut harness, &mut answered);
        assert!(!queried, "no radio waits for a Query");
        assert!(!harness.core.orch.is_type_in_progress(CommandType::CfgRenew));
        assert!(!harness.core.orch.is_type_in_progress(CommandType::DevInit));
        assert!(
            !harness
                .core
                .orch
                .is_type_in_progress(CommandType::OneWifiCb)
        );
    }
    assert_eq!(harness.m1_frames().len(), m1_count, "no stale M1");
    assert_eq!(harness.searches().len(), search_count, "no new dev_init");
    assert_eq!(harness.radio_states(), [AgentState::TopoSynchronized; 2]);
}

/// A Renew accepted while the radios still search is queued behind `dev_init`
/// (`em_agent.cpp:2400-2447`). The `cfg_renew` stays queued and runs once `dev_init`
/// is done with the radios.
// intentional-difference:renew-all-radios
// Upstream re-runs WSC only for the first radio of the Renew's band (em_agent.cpp:2400-2447).
#[test]
fn a_renew_queued_behind_dev_init_still_runs_when_no_recovery_is_involved() {
    let mut harness = registered(two_radios());
    harness.run_for(SECOND);
    assert_eq!(
        harness.radio_states(),
        [AgentState::AutoconfigRspPending; 2]
    );
    harness.deliver(&renew_for(FreqBand::BAND_5_GHZ, CONTROLLER));
    assert!(harness.core.orch.is_type_in_progress(CommandType::CfgRenew));
    assert!(harness.core.orch.is_type_in_progress(CommandType::DevInit));

    // The searching radios onboard under dev_init; the queued cfg_renew has not started.
    let mut answered = 0;
    controller_second(&mut harness, &mut answered);
    assert_eq!(harness.m1_frames().len(), 2);
    assert!(harness.core.orch.is_type_in_progress(CommandType::CfgRenew));
    assert_eq!(harness.state(RADIO_5), AgentState::OneWifiBssconfigInd);

    // Once dev_init is done with the radios, cfg_renew sends an M1 for each radio
    // without submitting a recovery dev_init.
    controller_second(&mut harness, &mut answered);
    let m1s = harness.m1_frames();
    assert_eq!(m1s.len(), 4);
    assert_eq!(wsc::parse_m1(&m1s[2].1.cmdu).unwrap().radio(), RADIO_24);
    assert_eq!(wsc::parse_m1(&m1s[3].1.cmdu).unwrap().radio(), RADIO_5);
    assert!(!harness.core.orch.is_type_in_progress(CommandType::DevInit));
    assert_eq!(harness.radio_states(), [AgentState::WscM2Pending; 2]);
}

// intentional-difference:renew-timeout-all-radios
// Upstream resets only the radio being iterated (em_orch_agent.cpp:64-71).
#[test]
fn a_renew_timeout_resets_every_unfinished_radio_at_the_cancel() {
    let mut harness = registered(two_radios());
    harness.onboard_both();
    let m1_count = harness.m1_frames().len();
    let t0 = harness.now - harness.start;
    harness.deliver(&renew_for(FreqBand::BAND_5_GHZ, CONTROLLER));
    let m1_delay = Duration::from_millis(500);
    for deadline in &mut harness.core.proto_deadlines {
        deadline.due = harness.now + m1_delay;
    }
    harness.run_for(2 * SECOND);
    let m1s = harness.m1_frames();
    assert_eq!(m1s.len(), m1_count + 2);
    assert_eq!(m1s[m1_count].0, t0 + m1_delay);
    assert_eq!(m1s[m1_count + 1].0, t0 + m1_delay);
    assert_eq!(
        wsc::parse_m1(&m1s[m1_count].1.cmdu).unwrap().radio(),
        RADIO_24
    );
    assert_eq!(harness.radio_states(), [AgentState::WscM2Pending; 2]);
    for radio in [RADIO_24, RADIO_5] {
        assert!(harness.core.rules.wsc.is_active(radio_key(radio)));
    }

    // The per-radio M2 wait cannot expire until 11 whole seconds after M1.
    let m2_timeout = t0 + m1_delay + 11 * SECOND;
    while harness.radio_states() == [AgentState::WscM2Pending; 2] {
        let due = harness.core.next_deadline().unwrap();
        harness.now = harness.now.max(due);
        assert!(harness.now - harness.start < m2_timeout);
        harness.tick_now();
    }
    assert_eq!(harness.radio_states(), [AgentState::Unconfigured; 2]);
    for radio in [RADIO_24, RADIO_5] {
        assert!(!harness.core.rules.wsc.is_active(radio_key(radio)));
        // Recovery admission retires the cancelled stage before recovery can activate.
        assert_eq!(harness.orch_state(radio), OrchState::Idle);
    }
    assert!(!harness.core.orch.is_type_in_progress(CommandType::CfgRenew));
    // Chain 0 is startup dev_init, 1 is onewifi_cb, 2 is cfg_renew.
    assert!(matches!(
        harness.core.orch.command(ChainId(3)),
        Some(em_cmd::Command::DevInit(_))
    ));
    assert!(harness.core.orch.command(ChainId(4)).is_none());

    harness.answer_m1(m1_count);
    assert_eq!(harness.state(RADIO_24), AgentState::Unconfigured);
    assert!(!harness.core.rules.wsc.is_active(radio_key(RADIO_24)));

    harness.run_for(2 * SECOND);
    assert_eq!(
        harness.radio_states(),
        [AgentState::AutoconfigRspPending; 2]
    );
    harness.respond(FreqBand::BAND_2_4_GHZ);
    harness.respond(FreqBand::BAND_5_GHZ);
    assert_eq!(harness.m1_frames().len(), m1_count + 4);
    harness.answer_m1(m1_count + 2);
    harness.answer_m1(m1_count + 3);
    harness.settle();
    assert!(harness.query().is_some());
    assert_eq!(harness.radio_states(), [AgentState::TopoSynchronized; 2]);
}

fn confirmed_ssids(harness: &Harness) -> Vec<Vec<u8>> {
    harness
        .core
        .confirmed
        .as_ref()
        .unwrap()
        .iter()
        .map(|bss| Vec::from(bss.ssid.as_slice()))
        .collect()
}

// intentional-difference:confirmation-matches-applies
// Upstream takes OneWifi's callback as current without apply identifiers (em_agent.cpp:266-281).
#[test]
fn a_confirmation_of_an_older_apply_starts_no_onewifi_cb() {
    let mut harness = registered(two_radios());
    harness.onboard_both();
    let old_ssids = confirmed_ssids(&harness);
    let onboarding_applies = Vec::from(harness.core.latest_applies.as_slice());
    let onboarding_5 = *onboarding_applies
        .iter()
        .find(|apply| apply.radio == RADIO_5)
        .unwrap();

    let m1_count = harness.m1_frames().len();
    harness.deliver(&renew_for(FreqBand::BAND_5_GHZ, CONTROLLER));
    harness.run_for(SECOND);
    assert_eq!(harness.m1_frames().len(), m1_count + 2);
    for index in m1_count..m1_count + 2 {
        let m1 = Vec::from(harness.m1_frames()[index].1.cmdu.as_slice());
        let m2 = harness.controller.m2_for(&m1);
        harness.core.received(CONTROLLER, &m2, harness.now);
    }
    let requests = harness.core.take_platform_requests();
    assert_eq!(requests.len(), 2);
    assert_ne!(requests[0].apply_id, requests[1].apply_id);
    assert!(requests.iter().all(|request| {
        onboarding_applies
            .iter()
            .all(|apply| request.apply_id > apply.apply_id)
    }));
    let current_applies: Vec<_> = requests
        .iter()
        .map(|request| AppliedConfig {
            radio: request.radio,
            apply_id: request.apply_id,
        })
        .collect();
    let current_24 = *current_applies
        .iter()
        .find(|apply| apply.radio == RADIO_24)
        .unwrap();
    harness.core.platform_confirmed(
        Confirmation {
            bss: Vec::new(),
            applies: vec![current_24, onboarding_5],
        },
        harness.now,
    );
    assert!(
        !harness
            .core
            .orch
            .is_type_in_progress(CommandType::OneWifiCb)
    );
    assert_eq!(harness.radio_states(), [AgentState::OwconfigPending; 2]);
    assert_eq!(confirmed_ssids(&harness), old_ssids);

    harness.core.platform_confirmed(
        Confirmation {
            bss: Vec::new(),
            applies: current_applies,
        },
        harness.now,
    );
    harness.settle();
    assert!(
        harness
            .core
            .orch
            .is_type_in_progress(CommandType::OneWifiCb)
    );
    assert_eq!(harness.radio_states(), [AgentState::OneWifiBssconfigInd; 2]);
}

// intentional-difference:confirmation-matches-applies
// Upstream takes OneWifi's callback as current without apply identifiers (em_agent.cpp:266-281).
#[test]
fn a_late_confirmation_does_not_replace_the_current_bss() {
    let mut harness = registered(two_radios());
    harness.onboard_both();
    let current_ssids = confirmed_ssids(&harness);
    let stale_applies = harness
        .core
        .latest_applies
        .iter()
        .map(|apply| AppliedConfig {
            radio: apply.radio,
            apply_id: apply.apply_id - 1,
        })
        .collect();

    harness.core.platform_confirmed(
        Confirmation {
            bss: vec![ConfirmedBss {
                radio: RADIO_24,
                band: FreqBand::BAND_2_4_GHZ,
                bssid: RADIO_24,
                ssid: Vec::from(b"old"),
                haul_type: 0,
            }],
            applies: stale_applies,
        },
        harness.now,
    );
    assert_eq!(confirmed_ssids(&harness), current_ssids);
    assert!(harness.query().is_some());
}

// Replay tests (0016 AC3): output determinism only. With the clock and both random sources
// fixed, a scripted run gives the same outputs every time.

/// The seed of the test controller's random source in every replay run.
const PEER_SEED: u64 = 0x5eed_0001;
/// The agent core's seed in the runs that must match.
const CORE_SEED: u64 = 0x5eed_0002;
/// A different core seed, for the run that must differ.
const OTHER_CORE_SEED: u64 = 0x5eed_0003;

/// The core's measurement clock in replay runs: one instant, read once.
fn fixed_now() -> Instant {
    static BASE: OnceLock<Instant> = OnceLock::new();
    *BASE.get_or_init(Instant::now)
}

/// Everything the core produced for one scripted step.
#[derive(Debug, PartialEq, Eq)]
struct StepRecord {
    step: &'static str,
    /// Frames out: destination and CMDU bytes.
    frames: Vec<(MacAddr, Vec<u8>)>,
    /// Platform requests, in `Debug` form.
    platform_requests: Vec<String>,
    /// SHA-256 of each BSS network key in those requests, in order. `Debug` redacts the key,
    /// so this is what makes two runs with different keys differ. Digests only, so a failed
    /// comparison never prints key bytes.
    network_key_digests: Vec<Vec<u8>>,
    next_deadline: Option<Instant>,
}

/// Drives a seeded core through a scripted run and records each step.
struct Replay {
    core: AgentCore<SeededRandom>,
    platform: FakePlatform,
    confirmations: Receiver<Confirmation>,
    controller: ScriptedController,
    now: Instant,
    records: Vec<StepRecord>,
}

impl Replay {
    fn new(core_seed: u64, peer_seed: u64) -> Self {
        let mut platform = FakePlatform::new(two_radios());
        let confirmations = platform.confirmations();
        Self {
            core: AgentCore::with_sources(3, two_radios(), SeededRandom::new(core_seed), fixed_now),
            platform,
            confirmations,
            controller: ScriptedController::with_seed(peer_seed),
            now: fixed_now(),
            records: Vec::new(),
        }
    }

    fn record(&mut self, step: &'static str, frames: Vec<Frame>) {
        let mut platform_requests = Vec::new();
        let mut network_key_digests = Vec::new();
        for request in self.core.take_platform_requests() {
            self.platform
                .apply_radio_config(request.radio, request.apply_id, &request.bss);
            platform_requests.push(format!("{request:?}"));
            for bss in &request.bss {
                let digest = hash::digest(HashAlgorithm::Sha256, &[bss.network_key.expose()]);
                network_key_digests.push(Vec::from(digest.expose()));
            }
        }
        self.records.push(StepRecord {
            step,
            frames: frames
                .into_iter()
                .map(|frame| (frame.remote, frame.cmdu))
                .collect(),
            platform_requests,
            network_key_digests,
            next_deadline: self.core.next_deadline(),
        });
    }

    fn register(&mut self) {
        self.core.registered(AGENT, self.now).unwrap();
        self.record("registered", Vec::new());
    }

    /// Fires every deadline up to `offset` after the fixed start, in order, and records one
    /// step with all the frames they produced.
    fn tick_to(&mut self, step: &'static str, offset: Duration) {
        let end = fixed_now() + offset;
        let mut frames = Vec::new();
        while let Some(due) = self.core.next_deadline() {
            if due > end {
                break;
            }
            self.now = self.now.max(due);
            frames.extend(self.core.tick(self.now));
        }
        self.now = self.now.max(end);
        self.record(step, frames);
    }

    /// Delivers a CMDU from the controller, then hands the platform's confirmations back.
    fn deliver(&mut self, step: &'static str, cmdu: &[u8]) {
        let frames = self.core.received(CONTROLLER, cmdu, self.now);
        self.record(step, frames);
        while let Ok(confirmation) = self.confirmations.try_recv() {
            self.core.platform_confirmed(confirmation, self.now);
        }
    }

    /// Every M1 the core has sent so far, in order.
    fn m1_cmdus(&self) -> Vec<Vec<u8>> {
        self.records
            .iter()
            .flat_map(|record| &record.frames)
            .filter(|(_, cmdu)| msg_type_of(cmdu) == MsgType::AP_AUTOCONFIGURATION_WSC)
            .map(|(_, cmdu)| Vec::from(cmdu.as_slice()))
            .collect()
    }
}

/// Registered, Search, Response, M1, M2, the platform's confirmation, Topology Query.
fn replay_script(core_seed: u64, peer_seed: u64) -> Vec<StepRecord> {
    let mut replay = Replay::new(core_seed, peer_seed);
    replay.register();
    replay.tick_to("search", SECOND);
    replay.deliver(
        "response_2_4",
        &response_for(FreqBand::BAND_2_4_GHZ, 3, 0x7000),
    );
    replay.deliver("response_5", &response_for(FreqBand::BAND_5_GHZ, 3, 0x7001));
    replay.tick_to("m1", SECOND + Duration::from_millis(600));
    for (index, m1) in replay.m1_cmdus().into_iter().enumerate() {
        let m2 = replay.controller.m2_for(&m1);
        let step = if index == 0 { "m2_first" } else { "m2_second" };
        replay.deliver(step, &m2);
    }
    replay.tick_to("settle", 3 * SECOND);
    let query = topology::build_query(&mut replay.controller.ids).unwrap();
    replay.deliver("topology_query", &query);
    replay.tick_to("final", 4 * SECOND);
    replay.records
}

/// The first M1 the agent sent in a run.
fn first_m1(records: &[StepRecord]) -> &[u8] {
    records
        .iter()
        .flat_map(|record| &record.frames)
        .find(|(_, cmdu)| msg_type_of(cmdu) == MsgType::AP_AUTOCONFIGURATION_WSC)
        .map(|(_, cmdu)| cmdu.as_slice())
        .unwrap()
}

/// 0016 AC3, output determinism only: two runs with the same seeds and clock give the same
/// frames, platform requests and deadlines at every step.
#[test]
fn replay_same_seed_gives_identical_output() {
    let first = replay_script(CORE_SEED, PEER_SEED);
    let second = replay_script(CORE_SEED, PEER_SEED);
    assert_eq!(first, second);
    // The script reaches the Topology Query: the run is not trivially empty.
    assert!(first_m1(&first).len() > 100);
    let query_step = first
        .iter()
        .find(|record| record.step == "topology_query")
        .unwrap();
    assert_eq!(query_step.frames.len(), 1);
    assert!(
        first
            .iter()
            .any(|record| !record.platform_requests.is_empty())
    );
    // The key digests are non-empty too, so the comparison above covers the keys.
    assert!(
        first
            .iter()
            .any(|record| !record.network_key_digests.is_empty())
    );
}

// intentional-difference:radio-interface-without-bss
// Upstream lists one interface per BSS (`ba4180b:src/em/config/em_configuration.cpp:1171-1210`).
#[test]
fn a_radio_torn_down_by_m2_is_a_local_interface_in_the_topology_response() {
    let mut harness = registered(vec![RadioSpec {
        ruid: RADIO_5,
        band: FreqBand::BAND_5_GHZ,
    }]);
    harness.run_for(SECOND);
    harness.respond(FreqBand::BAND_5_GHZ);
    let m1 = Vec::from(harness.m1_frames()[0].1.cmdu.as_slice());
    let m1 = wsc::parse_m1(&m1).unwrap();
    let identity = Identity {
        uuid: [7; 16],
        manufacturer: b"controller",
        model: b"model",
        serial: b"1",
        primary_device_type: [0, 6, 0, 0x50, 0xf2, 4, 0, 1],
    };
    let m2 = wsc::build_tear_down_m2(
        &m1,
        &identity,
        &mut harness.controller.ids,
        &mut harness.controller.random,
    )
    .unwrap();
    harness.deliver(&m2.cmdu);
    harness.settle();
    assert_eq!(harness.state(RADIO_5), AgentState::OneWifiBssconfigInd);

    let response = harness
        .query()
        .expect("the platform confirmed the Tear Down");
    let parsed = topology::parse_response(&response, &[], 3).unwrap();
    let [interface] = parsed.device.interfaces.as_slice() else {
        panic!("expected one local interface");
    };
    assert_eq!(interface.mac, RADIO_5);
    assert_eq!(interface.media_type, em_types::MediaType::from(0x0108));
    assert_eq!(interface.media_info, []);
    assert_eq!(parsed.operational_bss.radios.len(), 1);
    assert_eq!(parsed.operational_bss.radios[0].bsses, []);

    let (_, area) = CmduHeader::parse(&response).unwrap();
    let device = TlvIter::new(area)
        .map(Result::unwrap)
        .find(|tlv| tlv.tlv_type == TlvType::DEVICE_INFORMATION)
        .unwrap();
    assert_eq!(3 + device.value.len(), 19);
}

/// 0016 AC3: only the core's seed changes, and the agent's M1 changes with it, so the core
/// draws its M1 randomness from the injected source.
#[test]
fn replay_core_seed_reaches_m1() {
    let first = replay_script(CORE_SEED, PEER_SEED);
    let other = replay_script(OTHER_CORE_SEED, PEER_SEED);
    assert_ne!(first_m1(&first), first_m1(&other));
}
