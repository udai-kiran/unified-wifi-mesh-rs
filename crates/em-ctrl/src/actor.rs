// SPDX-License-Identifier: Apache-2.0

//! The controller runs one tokio loop per process (0016 D2, D3b; 0019 R5). The app owns the
//! transport ([`TransportHandler`]) and the role ([`CtrlCore`]). Each pass
//! moves received SDUs into the core and the core's frames back into the transport.
//! All protocol logic is in the core.
//!
//! # Stop
//!
//! The `TransportIo` application channel accepts admin requests and save completions (0014 D16,
//! erratum E7 M7, M8). A future polled in the same task as the loop drops the channel's sender
//! when `stop` completes, and the closed channel is the stop signal.
//!
//! # Link changes
//!
//! After each service in a pass, the app compares the transport's link with what the role was last told and
//! tells it the difference in order ([`link_changes`]). A reconnect always gives `unregistered()`
//! before `registered()`, even if the loop never saw the state in between (0016 D5).

use std::fmt;
use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::time::Instant;

use em_cmd::admin::AdminReply;
use em_db::{WriteError, WriteOutcome};
use em_dm::NetworkSsidInfo;
use em_transport::{
    IoAction, IoEvent, LinkState, LoopApp, OutboundSdu, Role, Sdu, TransportConfig, TransportError,
    TransportHandler, TransportIo, TransportPolicy,
};
use em_types::MacAddr;
use tokio::sync::{mpsc, oneshot};

use crate::admin::SaveJob;
use crate::admin_io::{self, AdminInput};
use crate::{AlMacChanged, CtrlCore, Frame};

/// Maximum read services per pass (0016 D3b, 0019 R2).
const READ_BUDGET: usize = 64;

/// Capacity for queued admin requests and save completions (0014 D16, erratum E7 M7, M8).
const ADMIN_CHANNEL: usize = 8;

/// The local admin listener and reset-file save inputs (0014 D16).
pub struct AdminConfig {
    /// Path to bind the local admin socket.
    pub socket: PathBuf,
    /// Path to the reset file to save.
    pub reset_file: PathBuf,
    /// Exact loaded reset-file bytes used to detect external edits before saving.
    pub source: Vec<u8>,
}

impl fmt::Debug for AdminConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminConfig")
            .field("socket", &self.socket)
            .field("reset_file", &self.reset_file)
            .field("source_len", &self.source.len())
            .finish_non_exhaustive()
    }
}

/// What the controller needs.
#[derive(Debug)]
pub struct CtrlConfig {
    /// AL-SAP control socket path.
    pub control_path: PathBuf,
    /// AL-SAP data socket path.
    pub data_path: PathBuf,
    /// The reset file's `NetworkSSIDList` (0013 D2).
    pub networks: Vec<Box<NetworkSsidInfo>>,
    /// The reset file's `em-rs:Config` section, when present; it turns on the admission gate
    /// (0014 D3, D14). `None` keeps today's behaviour.
    pub policy: Option<em_db::Policy>,
    /// Local admin interface, used only when `policy` is `Some` (0014 D16).
    pub admin: Option<AdminConfig>,
    /// The test-only switch that drops the first M2's hand-off (0013 D10).
    pub drop_first_m2: bool,
}

/// Why the controller ended other than by a stop request. The process exits 1.
#[derive(Debug)]
pub enum ActorError {
    /// A registration returned a different AL MAC (0012 D9).
    AlMacChanged(AlMacChanged),
    /// The transport ended with an error, for example a rejected registration.
    Transport(TransportError),
    /// Setting up the admin socket is fatal with the policy section present
    /// (0014 D16, erratum E7 M12).
    AdminSocket {
        /// The socket path the controller tried to set up.
        path: PathBuf,
        /// The underlying filesystem or socket error.
        source: io::Error,
    },
}

impl fmt::Display for ActorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlMacChanged(error) => write!(f, "{error}"),
            Self::Transport(error) => write!(f, "transport ended: {error}"),
            Self::AdminSocket { path, source } => {
                write!(f, "admin socket {}: {source}", path.display())
            }
        }
    }
}

impl std::error::Error for ActorError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::AlMacChanged(error) => Some(error),
            Self::Transport(error) => Some(error),
            Self::AdminSocket { source, .. } => Some(source),
        }
    }
}

/// One thing the role has to be told about the link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinkChange {
    /// The registration of `session` is gone.
    Unregistered { session: u64 },
    /// The transport registered `session` with `al_mac`.
    Registered { session: u64, al_mac: MacAddr },
}

/// What the role has to be told when the link goes from `told` to `current`, in order.
///
/// A new session of a registered link is `Unregistered` then `Registered`, also when the loop
/// never saw the link lost in between.
fn link_changes(told: LinkState, current: LinkState) -> Vec<LinkChange> {
    if told == current {
        return Vec::new();
    }
    let mut changes = Vec::new();
    if told.al_mac.is_some() {
        changes.push(LinkChange::Unregistered {
            session: told.session,
        });
    }
    if let Some(al_mac) = current.al_mac {
        changes.push(LinkChange::Registered {
            session: current.session,
            al_mac,
        });
    }
    changes
}

/// The loop's application: owns the role and the transport handler.
struct CtrlApp {
    role: CtrlCore,
    handler: TransportHandler,
    /// The link state the role has been told about.
    told: LinkState,
    /// Recorded at the first registration (0012 D9).
    al_mac: Option<MacAddr>,
    /// The application channel is closed: the stop signal, until the application source serves it.
    application_closed: bool,
    application_ready: bool,
    /// The input received for the next application turn (0014 D16, erratum E7 M7, M8).
    app_input: Option<AdminInput>,
    /// The request that will be answered after its save (0014 D16, erratum E7 M7, M8).
    awaiting_save: Option<oneshot::Sender<AdminReply>>,
    /// Hands writes to the admin socket task (0014 D16, erratum E7 M7, M8).
    save_out: Option<mpsc::UnboundedSender<SaveJob>>,
    /// The stop signal was served: the role gets no further input.
    stopping: bool,
    /// A registration returned a different AL MAC: the loop ends at once.
    fatal: Option<AlMacChanged>,
}

impl CtrlApp {
    /// Builds the actor with an optional save dispatcher (0014 D16, erratum E7 M7, M8).
    fn new(role: CtrlCore, now: Instant, save_out: Option<mpsc::UnboundedSender<SaveJob>>) -> Self {
        let handler = TransportHandler::new(TransportPolicy::easymesh(), now);
        Self {
            role,
            handler,
            told: LinkState::default(),
            al_mac: None,
            application_closed: false,
            // The application source arms the first receive in the first pass.
            application_ready: true,
            app_input: None,
            awaiting_save: None,
            save_out,
            stopping: false,
            fatal: None,
        }
    }

    /// False once the role must get no further input.
    fn role_is_active(&self) -> bool {
        !self.stopping && self.fatal.is_none()
    }

    fn received_ready(&self) -> bool {
        self.role_is_active() && self.handler.received_ready()
    }

    fn role_deadline(&self) -> Option<Instant> {
        if self.role_is_active() {
            self.role.next_deadline()
        } else {
            None
        }
    }

    /// Tells the role about the link changes since the last time (0011 A5).
    fn sync_link(&mut self) {
        if !self.role_is_active() {
            return;
        }
        let current = self.handler.link();
        for change in link_changes(self.told, current) {
            self.tell_role(change);
            if self.fatal.is_some() {
                return;
            }
        }
        self.told = current;
    }

    fn tell_role(&mut self, change: LinkChange) {
        match change {
            LinkChange::Unregistered { session } => {
                self.role.unregistered();
                tracing::info!(session, "link lost, waiting to register");
            }
            LinkChange::Registered { session, al_mac } => {
                if let Err(changed) = self.role.registered(al_mac) {
                    self.fatal = Some(changed);
                    return;
                }
                if self.al_mac.is_none() {
                    tracing::info!(session, %al_mac, "registered");
                } else {
                    tracing::info!(session, %al_mac, "new session, same AL MAC");
                }
                self.al_mac = Some(al_mac);
            }
        }
    }

    /// Puts each frame into the outbound buffer of the current session, stamped with the
    /// recorded AL MAC (0012 D9). A frame of a dead session is dropped and counted by the
    /// transport.
    fn send_frames(&mut self, now: Instant, frames: Vec<Frame>) {
        if frames.is_empty() {
            return;
        }
        let Some(local) = self.al_mac else {
            tracing::warn!("frames built before the first registration were dropped");
            return;
        };
        for frame in frames {
            let outbound = OutboundSdu {
                session: self.handler.link().session,
                sdu: Sdu {
                    local,
                    remote: frame.remote,
                    cmdu: frame.cmdu,
                },
            };
            self.handler.send(now, outbound);
        }
    }

    /// Serves the stop signal or one admin input (0014 D16, erratum E7 M7, M8).
    fn serve_application(&mut self, now: Instant, actions: &mut Vec<IoAction>) {
        self.application_ready = false;
        if self.application_closed {
            self.stopping = true;
            self.handler.stop(now, actions);
            drop(self.app_input.take());
            // No receive is armed again.
            return;
        }
        if let Some(input) = self.app_input.take().filter(|_| self.role_is_active()) {
            match input {
                AdminInput::Request { request, reply } => {
                    let step = self.role.admin_request(request, now);
                    self.send_frames(now, step.frames);
                    if let Some(answer) = step.reply {
                        let _ = reply.send(answer);
                    } else if let Some(job) = step.save {
                        self.awaiting_save = Some(reply);
                        self.dispatch_save(job, now);
                    }
                }
                AdminInput::Saved { job, result } => self.finish_save(job, result, now),
            }
        }
        actions.push(IoAction::RecvApp);
    }

    /// Hands off a save or completes it immediately if the task is unavailable
    /// (0014 D16, erratum E7 M7, M8).
    fn dispatch_save(&mut self, job: SaveJob, now: Instant) {
        let job = if let Some(sender) = &self.save_out {
            match sender.send(job) {
                Ok(()) => return,
                Err(error) => error.0,
            }
        } else {
            job
        };
        self.finish_save(
            job,
            Err(WriteError::Write(io::Error::other("no save task"))),
            now,
        );
    }

    /// Routes a save's frames and any reply to the waiting request (0014 D16, erratum E7 M7, M8).
    fn finish_save(
        &mut self,
        job: SaveJob,
        result: Result<WriteOutcome, WriteError>,
        now: Instant,
    ) {
        let (reply, frames) = self.role.save_finished(job, result, now);
        self.send_frames(now, frames);
        if let Some(reply) = reply {
            if let Some(waiter) = self.awaiting_save.take() {
                let _ = waiter.send(reply);
            } else {
                tracing::warn!("save produced a reply without a waiting admin request");
            }
        }
    }

    fn serve_received(&mut self, now: Instant) {
        let Some(sdu) = self.handler.take_received() else {
            return;
        };
        let frames = self.role.received(sdu.remote, &sdu.cmdu, now);
        self.send_frames(now, frames);
    }

    fn serve_role_timer(&mut self, now: Instant) {
        let frames = self.role.tick(now);
        self.send_frames(now, frames);
    }
}

impl LoopApp<AdminInput> for CtrlApp {
    fn on_event(&mut self, event: IoEvent<AdminInput>) {
        match event {
            IoEvent::Transport(event) => self.handler.on_event(event),
            IoEvent::App(input) => {
                debug_assert!(self.app_input.is_none());
                self.app_input = Some(input);
                self.application_ready = true;
            }
            IoEvent::AppClosed => {
                self.application_closed = true;
                self.application_ready = true;
            }
        }
    }

    /// Serves ready sources in 0016 D3b order, then due timers. Read is budgeted at 64 and
    /// every other source at one (0019 R2, scheduler rules at `3d7eb2d`).
    fn pass(&mut self, now: Instant, actions: &mut Vec<IoAction>) {
        // Check finished before each service. Work after the end could hide the transport's
        // outcome behind a stop that was not asked for.
        let mut reads = 0;
        while reads < READ_BUDGET && self.handler.read_ready() {
            if self.finished() {
                return;
            }
            self.handler.serve_read(now, actions);
            self.sync_link();
            reads += 1;
        }
        if self.handler.registration_ready() {
            if self.finished() {
                return;
            }
            self.handler.serve_registration(now, actions);
            self.sync_link();
        }
        if self.application_ready {
            if self.finished() {
                return;
            }
            self.serve_application(now, actions);
            self.sync_link();
        }
        if self.received_ready() {
            if self.finished() {
                return;
            }
            self.serve_received(now);
            self.sync_link();
        }
        if self.handler.write_ready() {
            if self.finished() {
                return;
            }
            self.handler.serve_write(now, actions);
            self.sync_link();
        }
        if self.handler.next_deadline().is_some_and(|due| due <= now) {
            if self.finished() {
                return;
            }
            self.handler.tick(now, actions);
            self.sync_link();
        }
        if self.role_deadline().is_some_and(|due| due <= now) {
            if self.finished() {
                return;
            }
            self.serve_role_timer(now);
            self.sync_link();
        }
        // Timeouts and retries may queue saves (0014 D15, D16, erratum E7 M10).
        if self.role_is_active() && !self.finished() {
            if let Some(job) = self.role.poll_save(now) {
                self.dispatch_save(job, now);
            }
        }
    }

    fn has_ready_source(&self) -> bool {
        !self.finished()
            && (self.handler.read_ready()
                || self.handler.registration_ready()
                || self.application_ready
                || self.received_ready()
                || self.handler.write_ready())
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.handler
            .next_deadline()
            .into_iter()
            .chain(self.role_deadline())
            .min()
    }

    fn finished(&self) -> bool {
        self.fatal.is_some() || self.handler.outcome().is_some()
    }
}

/// Drops the application channel's sender when `stop` completes: that closes the channel, which
/// is the loop's stop signal.
async fn close_application_on_stop(
    sender: mpsc::Sender<AdminInput>,
    stop: impl Future<Output = ()>,
) {
    stop.await;
    drop(sender);
}

/// Runs the controller until `stop` completes (returns `Ok`) or the transport ends
/// or the AL MAC changes (returns the error; the process exits 1).
///
/// A stop closes the application channel; the loop then runs the transport's stop: queued
/// frames are written for at most 900 ms, then the sockets stay open for 100 ms (0016 D3b).
/// The admin socket path stays in place on exit. The next start removes the stale socket
/// before binding (0014 D16).
///
/// # Errors
///
/// [`ActorError`] when admin socket setup fails or the controller ends without a stop request.
///
/// # Panics
///
/// Never in practice: the loop ends only when the transport has finished or the AL MAC changed.
#[allow(
    clippy::disallowed_methods,
    reason = "0016 U27: the loop run reads the production clock once, as the loop's start time"
)]
pub async fn run(config: CtrlConfig, stop: impl Future<Output = ()>) -> Result<(), ActorError> {
    let (sender, application_events) = mpsc::channel::<AdminInput>(ADMIN_CHANNEL);
    let now = tokio::time::Instant::now().into_std();
    let mut role = CtrlCore::new(config.networks, config.drop_first_m2);
    let admin_uid = config
        .policy
        .as_ref()
        .and_then(|policy| policy.admission.admin_uid);
    let admin = match (config.policy.is_some(), config.admin) {
        (true, admin) => admin,
        (false, admin) => {
            if admin.is_some() {
                tracing::info!("admin interface is off without an em-rs:Config section");
            }
            None
        }
    };
    if let Some(policy) = config.policy {
        role = role.with_policy(policy);
    }
    let (mut app, admin_task) = if let Some(admin) = admin {
        let listener = match admin_io::bind(&admin.socket) {
            Ok(listener) => listener,
            Err(source) => {
                return Err(ActorError::AdminSocket {
                    path: admin.socket,
                    source,
                });
            }
        };
        tracing::info!(socket = %admin.socket.display(), "admin interface listening");
        role = role.with_reset_source(admin.source);
        let (save_tx, save_rx) = mpsc::unbounded_channel();
        (
            CtrlApp::new(role, now, Some(save_tx)),
            Some((listener, save_rx, admin.reset_file)),
        )
    } else {
        (CtrlApp::new(role, now, None), None)
    };
    let transport_config =
        TransportConfig::new(config.control_path, config.data_path, Role::Controller);
    let mut io = TransportIo::new(&transport_config, application_events);

    // One async block holds the two companion variants and preserves their conditional Send.
    // Both the companion and the loop run in this task. The companion closes the application
    // channel on stop, and the loop continues until the transport finishes.
    {
        let event_loop = em_transport::run_loop(&mut io, &mut app);
        let closer = async move {
            if let Some((listener, saves, reset_file)) = admin_task {
                admin_io::serve(listener, sender, saves, reset_file, admin_uid, stop).await;
            } else {
                close_application_on_stop(sender, stop).await;
            }
        };
        tokio::pin!(event_loop, closer);
        let mut waiting_for_stop = true;
        loop {
            tokio::select! {
                () = &mut event_loop => break,
                () = &mut closer, if waiting_for_stop => waiting_for_stop = false,
            }
        }
    }

    if let Some(changed) = app.fatal {
        return Err(ActorError::AlMacChanged(changed));
    }
    let outcome = app
        .handler
        .outcome()
        .expect("the loop ends only when the transport has finished or the AL MAC changed");
    let result = io.into_result(outcome);
    if !app.stopping {
        return result.map_err(ActorError::Transport);
    }
    match result {
        Ok(()) => tracing::info!("transport stopped"),
        Err(error) => tracing::warn!(%error, "transport ended with an error while stopping"),
    }
    Ok(())
}

// Tests moved or retired by step 5 (0016 D8 step 5), with their replacements:
//
// * `sync_link_returns_the_state_it_copied` (unit): retired. The actor no longer copies a
//   watch value; `CtrlApp::sync_link` reads `handler.link()` immediately after service. Replaced by
//   `link_changes_*` (the pure function) and `a_reconnect_tells_the_role_unregistered_then_registered`.
// * `frames_are_stamped_with_the_synced_session` (unit): retired. A frame is stamped when it is
//   handed to the transport, from the link the role was told about during the pass. Replaced by
//   `a_role_frame_lands_in_the_transport` (the frame is accepted into the session, not dropped
//   and counted) and `tests/actor.rs`
//   `a_search_is_answered_with_a_response_for_the_current_session`.
// * `pending.rs` `a_full_queue_drops_the_oldest_and_counts`: retired, tag
//   `intentional-difference:tx-buffer`. `PendingFrames` (64 frames, drop the oldest) is replaced
//   by the transport's outbound buffer (4 MiB, drop the oldest not yet started,
//   `dropped_send_overflow`, 0016 U12). The bound itself is tested in em-transport by
//   `the_outbound_buffer_overflow_counts_and_drops_the_oldest_not_started` (`TransportCore`) and
//   `outbound_buffer_of_4_mib_drops_the_oldest_unstarted_sdus_and_counts_them` (the loop, in
//   `em-transport/tests/loop_session.rs`).
#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "0016 U27: actor tests use the real clock and OS randomness"
)]
mod tests {
    use std::time::Duration;

    use em_cmd::admin::{AdminReply, AdminRequest, ErrorCode, Outcome};
    use em_core::configuration::build_search;
    use em_core::topology::{self, Bss, Radio};
    use em_core::wsc::{self, Identity, M1Params, Session};
    use em_core::{CtrlState, MsgIdCounter};
    use em_crypto::rand::OsRandom;
    use em_db::{DeviceState, WriteOutcome, load_config_str, load_reset_str};
    use em_msg::bodies::{
        ApRadioAdvancedCapabilities, ApRadioBasicCapabilities, BasicOperatingClass,
        Profile2ApCapability,
    };
    use em_transport::{
        Frame, IoAction, IoEvent, LinkState, LoopApp, TransportEvent, TransportIoAction,
        TransportOutcome, TransportPolicy,
    };
    use em_types::{FreqBand, MacAddr};
    use tokio::sync::{mpsc, oneshot};

    use super::{CtrlApp, LinkChange, link_changes};
    use crate::admin::SaveJob;
    use crate::admin_io::AdminInput;
    use crate::{CtrlCore, PROTO_IDLE};

    use std::time::Instant;

    const AL_MAC: MacAddr = MacAddr::new([2, 0, 0, 0, 0, 2]);
    const OTHER_AL_MAC: MacAddr = MacAddr::new([2, 0, 0, 0, 0, 9]);
    const AGENT: MacAddr = MacAddr::new([2, 0, 0, 0, 0, 1]);
    const RADIO: MacAddr = MacAddr::new([2, 0, 0, 0, 1, 2]);

    /// One network, so that an M1 is answered with an M2.
    const RESET: &str = r#"{"wfa-dataelements:Reset": {"NetworkSSIDList": [
      {"SSID": "front", "PassPhrase": "front-pass", "Band": ["5"], "Enable": true,
       "HaulType": ["Fronthaul"], "AuthType": "WPA2 Personal"}]}}"#;

    /// A gated reset with one profile and the minimum discovery timeout (0014 D16,
    /// erratum E7 M7, M8).
    const ADMIN_RESET: &str = r#"{
      "em-rs:Config": {
        "version": 1,
        "device_profiles": {"front": {"bands": {"5": ["front"]}}},
        "devices": {},
        "admission": {"shared_with_upstream": false, "discovery_timeout_secs": 60}
      },
      "wfa-dataelements:Reset": {"NetworkSSIDList": [
        {"SSID": "front", "PassPhrase": "front-pass", "Band": ["5"], "Enable": true,
         "HaulType": ["Fronthaul"], "AuthType": "WPA2 Personal"}
      ]}
    }"#;

    fn linked(session: u64, al_mac: Option<MacAddr>) -> LinkState {
        LinkState { session, al_mac }
    }

    #[test]
    fn link_changes_is_empty_without_a_change() {
        let registered = linked(1, Some(AL_MAC));
        assert_eq!(link_changes(registered, registered), []);
        assert_eq!(link_changes(LinkState::default(), LinkState::default()), []);
    }

    #[test]
    fn link_changes_registered_after_the_start() {
        assert_eq!(
            link_changes(LinkState::default(), linked(1, Some(AL_MAC))),
            [LinkChange::Registered {
                session: 1,
                al_mac: AL_MAC
            }]
        );
    }

    #[test]
    fn link_changes_unregistered_when_the_link_is_lost() {
        assert_eq!(
            link_changes(linked(1, Some(AL_MAC)), linked(1, None)),
            [LinkChange::Unregistered { session: 1 }]
        );
    }

    #[test]
    fn link_changes_registered_again_after_a_lost_link() {
        assert_eq!(
            link_changes(linked(1, None), linked(2, Some(AL_MAC))),
            [LinkChange::Registered {
                session: 2,
                al_mac: AL_MAC
            }]
        );
    }

    /// The loop never saw the link lost: session 1 straight to session 2. The role must still
    /// get `unregistered()` first (0016 D5).
    #[test]
    fn link_changes_unregistered_then_registered_when_the_loss_was_skipped() {
        assert_eq!(
            link_changes(linked(1, Some(AL_MAC)), linked(2, Some(AL_MAC))),
            [
                LinkChange::Unregistered { session: 1 },
                LinkChange::Registered {
                    session: 2,
                    al_mac: AL_MAC
                }
            ]
        );
    }

    /// Runs the app's pass with a clock the test moves and events from simulated I/O.
    struct Rig {
        app: CtrlApp,
        now: Instant,
        /// Captures writes that the actor dispatches (0014 D16, erratum E7 M7, M8).
        saves: Option<mpsc::UnboundedReceiver<SaveJob>>,
    }

    impl Rig {
        fn new() -> Self {
            Self::with_role(CtrlCore::new(Vec::new(), false))
        }

        /// A rig whose reset file has a network, so that the role answers an M1 and then has a
        /// protocol deadline.
        fn with_network() -> Self {
            Self::with_role(CtrlCore::new(load_reset_str(RESET).unwrap(), false))
        }

        fn with_role(role: CtrlCore) -> Self {
            let now = Instant::now();
            let app = CtrlApp::new(role, now, None);
            Self {
                app,
                now,
                saves: None,
            }
        }

        /// Loads a gated reset and captures the save jobs (0014 D16, erratum E7 M7, M8).
        fn with_admin(reset: &str) -> Self {
            let config = load_config_str(reset).unwrap();
            let bytes = config.source().to_vec();
            let role = CtrlCore::new(config.networks, false)
                .with_policy(config.policy.unwrap())
                .with_reset_source(bytes);
            let (save_out, saves) = mpsc::unbounded_channel::<SaveJob>();
            let now = Instant::now();
            Self {
                app: CtrlApp::new(role, now, Some(save_out)),
                now,
                saves: Some(saves),
            }
        }

        /// Delivers an admin request with a reply channel (0014 D16, erratum E7 M7, M8).
        fn request(&mut self, request: AdminRequest) -> oneshot::Receiver<AdminReply> {
            let (reply, receiver) = oneshot::channel();
            self.event(IoEvent::App(AdminInput::Request { request, reply }));
            receiver
        }

        /// Takes the only dispatched save job (0014 D16, erratum E7 M7, M8).
        fn take_save(&mut self) -> SaveJob {
            let saves = self.saves.as_mut().unwrap();
            let job = saves.try_recv().unwrap();
            assert!(matches!(
                saves.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ));
            job
        }

        /// One pass at the current time; returns the actions it produced.
        fn pass(&mut self) -> Vec<IoAction> {
            let mut actions = Vec::new();
            self.app.pass(self.now, &mut actions);
            actions
        }

        fn event(&mut self, event: IoEvent<AdminInput>) {
            self.app.on_event(event);
        }

        fn transport_event(&mut self, event: TransportEvent) {
            self.event(IoEvent::Transport(event));
        }

        fn advance(&mut self, by: Duration) {
            self.now += by;
        }

        /// Connects and registers with `al_mac`. The next pass can arm the first read.
        fn register(&mut self, al_mac: MacAddr) {
            let first = self.pass();
            assert!(first.contains(&IoAction::Transport(TransportIoAction::Connect)));
            self.transport_event(TransportEvent::Registered(response(al_mac)));
            self.pass();
            assert_eq!(self.app.handler.link().al_mac, Some(al_mac));
        }

        /// Ends the data socket and waits for the reconnect.
        fn lose_link(&mut self) {
            self.transport_event(TransportEvent::ReadEnded);
            self.pass();
            assert_eq!(self.app.handler.link().al_mac, None);
        }

        fn reconnect(&mut self, al_mac: MacAddr) {
            self.advance(Duration::from_secs(2));
            self.register(al_mac);
        }

        /// The data socket delivers a Search from the agent, as one unfragmented SDU frame.
        fn receive_search(&mut self) {
            let cmdu = build_search(AGENT, FreqBand::BAND_5_GHZ, 3, 1).unwrap();
            self.receive_cmdu(&cmdu);
        }

        /// The data socket delivers a Search, then an M1, from the agent (the controller answers
        /// an M1 only after a Search made the agent's model). The Response is fully written;
        /// returns the actions of the pass that handled the M1, with the M2 write in them.
        fn receive_search_then_m1(&mut self) -> Vec<IoAction> {
            self.receive_search();
            let response_pass = self.pass();
            self.finish_writes(&response_pass);
            self.receive_cmdu(&m1_cmdu());
            self.pass()
        }

        /// Reports every `Write` of `actions` as fully written.
        fn finish_writes(&mut self, actions: &[IoAction]) {
            for action in actions {
                if let IoAction::Transport(TransportIoAction::Write(octets)) = action {
                    self.transport_event(TransportEvent::Wrote(octets.len()));
                }
            }
            self.pass();
        }

        fn receive_cmdu(&mut self, cmdu: &[u8]) {
            self.transport_event(TransportEvent::Bytes(sdu_bytes(cmdu)));
        }

        /// Delivers 65 complete SDUs in one socket event after a read was armed.
        fn deliver_read_backlog(&mut self) {
            // The controller ignores Topology Queries, leaving any output to the role timer.
            let query = em_core::topology::build_query(&mut MsgIdCounter::new()).unwrap();
            self.transport_event(TransportEvent::Bytes(sdu_bytes(&query).repeat(65)));
        }
    }

    /// One unfragmented AL-SAP data frame, as in `tests/support/mod.rs` `write_sdu`.
    fn sdu_bytes(cmdu: &[u8]) -> Vec<u8> {
        let mut body = AL_MAC.octets().to_vec();
        body.extend_from_slice(&AGENT.octets());
        body.extend_from_slice(&[0, 1, 0]);
        body.extend_from_slice(cmdu);
        let mut frame = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
        frame.extend_from_slice(&body);
        frame
    }

    fn m1_cmdu() -> Vec<u8> {
        let params = M1Params {
            al_mac: AGENT,
            controller: AL_MAC,
            band: FreqBand::BAND_5_GHZ,
            identity: Identity {
                uuid: [5; 16],
                manufacturer: b"agent",
                model: b"model",
                serial: b"1",
                primary_device_type: [0, 6, 0, 0x50, 0xf2, 4, 0, 1],
            },
            basic: ApRadioBasicCapabilities {
                ruid: RADIO,
                max_bss: 2,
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
                ruid: RADIO,
                combined_front_back: false,
                combined_profile_1_2: false,
                mscs: false,
                scs: false,
                qos_map: false,
                dscp_policy: false,
                qm_scs_traffic_description: false,
            },
        };
        wsc::build_m1(
            &params,
            &mut MsgIdCounter::new(),
            &mut OsRandom::new(),
            &mut Session::new(),
        )
        .unwrap()
    }

    fn response(al_mac: MacAddr) -> Frame {
        let mut body = al_mac.octets().to_vec();
        body.push(1);
        Frame::Complete(body)
    }

    fn has_write(actions: &[IoAction]) -> bool {
        actions
            .iter()
            .any(|action| matches!(action, IoAction::Transport(TransportIoAction::Write(_))))
    }

    /// A read-only request is answered during its application turn (0014 D16, erratum E7 M7, M8).
    #[test]
    fn list_request_is_answered_in_the_pass() {
        let mut rig = Rig::with_admin(ADMIN_RESET);
        assert!(rig.pass().contains(&IoAction::RecvApp));
        let mut reply = rig.request(AdminRequest::List { state: None });
        assert!(rig.pass().contains(&IoAction::RecvApp));
        assert!(matches!(reply.try_recv(), Ok(AdminReply::Devices(rows)) if rows.is_empty()));
    }

    /// Approval of an unknown agent waits for its save (0014 D16, erratum E7 M7, M8).
    #[test]
    fn approve_replies_only_after_its_save_finishes() {
        let mut rig = Rig::with_admin(ADMIN_RESET);
        rig.register(AL_MAC);
        let mut reply = rig.request(AdminRequest::Approve {
            al_mac: AGENT,
            profile: "front".to_owned(),
            name: None,
        });
        rig.pass();
        assert_eq!(reply.try_recv(), Err(oneshot::error::TryRecvError::Empty));
        let job = rig.take_save();

        rig.event(IoEvent::App(AdminInput::Saved {
            job,
            result: Ok(WriteOutcome::Durable),
        }));
        rig.pass();
        assert_eq!(
            reply.try_recv(),
            Ok(AdminReply::Done(Outcome::Changed {
                rotate: false,
                durable: true
            }))
        );
    }

    /// An unavailable save task fails the request in the same pass (0014 D16, erratum E7 M7, M8).
    #[test]
    fn a_save_with_no_save_task_fails_at_once() {
        let mut rig = Rig::with_admin(ADMIN_RESET);
        rig.app.save_out = None;
        rig.pass();
        let mut reply = rig.request(AdminRequest::Approve {
            al_mac: AGENT,
            profile: "front".to_owned(),
            name: None,
        });
        rig.pass();
        assert_eq!(
            reply.try_recv(),
            Ok(AdminReply::Error(ErrorCode::SaveFailed))
        );
    }

    /// The pass dispatches the save queued by the discovery timer (0014 D16, erratum E7 M7, M8, M10).
    #[test]
    fn a_discovery_timeout_is_saved_by_the_pass() {
        let mut rig = Rig::with_admin(ADMIN_RESET);
        rig.register(AL_MAC);
        rig.receive_search();
        let search = rig.pass();
        rig.finish_writes(&search);

        rig.advance(Duration::from_secs(61));
        rig.pass();
        let job = rig.take_save();
        let saved = load_config_str(std::str::from_utf8(&job.bytes).unwrap()).unwrap();
        assert!(
            saved.policy.unwrap().devices.iter().any(|device| {
                device.al_mac == AGENT && device.state == DeviceState::AutoRejected
            })
        );
    }

    /// A simulated late request loses its reply sender during stop (0014 D16, erratum E7 M7, M8).
    #[test]
    fn a_request_after_the_stop_is_dropped() {
        let mut rig = Rig::with_admin(ADMIN_RESET);
        rig.register(AL_MAC);
        rig.event(IoEvent::AppClosed);
        rig.pass();
        assert!(rig.app.stopping);

        let mut reply = rig.request(AdminRequest::List { state: None });
        assert!(!rig.pass().contains(&IoAction::RecvApp));
        assert_eq!(reply.try_recv(), Err(oneshot::error::TryRecvError::Closed));
    }

    /// Revoking an onboarded radio writes its Renew while the reply waits for the save
    /// (0014 D16, erratum E7 M7, M8).
    #[test]
    fn revoke_sends_its_renew_in_the_same_pass() {
        let reset = ADMIN_RESET.replace(
            r#""devices": {}"#,
            r#""devices": {"02:00:00:00:00:01": {"state": "approved", "device_profile": "front"}}"#,
        );
        let mut rig = Rig::with_admin(&reset);
        rig.register(AL_MAC);
        let m2_pass = rig.receive_search_then_m1();
        assert!(has_write(&m2_pass), "no M2 after the M1");
        rig.finish_writes(&m2_pass);

        rig.advance(Duration::from_secs(1));
        rig.pass();
        let query_pass = rig.pass();
        assert!(has_write(&query_pass), "no Topology Query after the M2");
        let mid = *rig.app.role.query_mids[&AGENT].back().unwrap();
        rig.finish_writes(&query_pass);
        let bsses = [Bss {
            bssid: RADIO,
            ssid: b"front",
            enabled: true,
            interface_mac: RADIO,
            band: FreqBand::BAND_5_GHZ,
            haul_type: 0,
            vap_mode: 0,
        }];
        let radios = [Radio {
            ruid: RADIO,
            bsses: &bsses,
        }];
        let response = topology::build_response(AGENT, &radios, mid, false).unwrap();
        rig.receive_cmdu(&response);
        rig.pass();
        let radio = rig.app.role.nodes.radios_of(AGENT)[0];
        assert_eq!(
            rig.app.role.nodes.state(radio),
            Some(CtrlState::TopoSynchronized)
        );

        let mut reply = rig.request(AdminRequest::Revoke { al_mac: AGENT });
        assert!(has_write(&rig.pass()), "no Renew during the revoke pass");
        assert_eq!(reply.try_recv(), Err(oneshot::error::TryRecvError::Empty));
        let job = rig.take_save();

        rig.event(IoEvent::App(AdminInput::Saved {
            job,
            result: Ok(WriteOutcome::Durable),
        }));
        rig.pass();
        assert_eq!(
            reply.try_recv(),
            Ok(AdminReply::Done(Outcome::Changed {
                rotate: true,
                durable: true
            }))
        );
    }

    #[test]
    fn pass_serves_at_most_64_frames_of_the_read_source() {
        let mut rig = Rig::new();
        rig.register(AL_MAC);
        assert!(
            rig.pass()
                .contains(&IoAction::Transport(TransportIoAction::Read))
        );
        rig.deliver_read_backlog();

        rig.pass();
        assert_eq!(rig.app.handler.counters().sdus_received, 64);

        rig.pass();
        assert_eq!(rig.app.handler.counters().sdus_received, 65);
    }

    #[test]
    fn a_due_role_deadline_runs_while_the_read_source_stays_ready() {
        let mut rig = Rig::with_network();
        rig.register(AL_MAC);
        assert!(
            rig.pass()
                .contains(&IoAction::Transport(TransportIoAction::Read))
        );
        let m2_pass = rig.receive_search_then_m1();
        assert!(has_write(&m2_pass), "no M2 after the M1");
        rig.finish_writes(&m2_pass);
        assert!(
            !rig.app.handler.write_ready(),
            "outbound queue must be empty"
        );
        rig.advance(PROTO_IDLE);
        assert!(rig.app.role_deadline().is_some_and(|due| due <= rig.now));
        rig.deliver_read_backlog();

        rig.pass();
        assert!(rig.app.handler.read_ready(), "a frame is still waiting");
        assert!(
            rig.app.handler.write_ready(),
            "the due role timer did not queue a Topology Query"
        );
    }

    #[test]
    fn a_due_transport_timer_runs_before_a_due_role_timer() {
        let mut rig = Rig::with_network();
        rig.register(AL_MAC);
        let m2_pass = rig.receive_search_then_m1();
        assert!(has_write(&m2_pass), "no M2 after the M1");
        rig.transport_event(TransportEvent::WriteBlocked);
        rig.pass();

        // At the write-stall deadline the role's Topology Query is also due (0019 R6).
        rig.advance(TransportPolicy::easymesh().write_stall);
        assert_eq!(rig.app.handler.next_deadline(), Some(rig.now));
        assert!(rig.app.role_deadline().is_some_and(|due| due <= rig.now));

        let pass = rig.pass();
        assert!(pass.contains(&IoAction::Transport(TransportIoAction::CloseSession)));
        // Closing the session unregisters the role before it can queue the Query.
        assert_eq!(
            rig.app.handler.counters().dropped_send_disconnected,
            1,
            "only the blocked M2 should be dropped at session close"
        );
    }

    #[test]
    fn a_frame_produced_on_the_received_turn_is_written_in_the_same_pass() {
        let mut rig = Rig::new();
        rig.register(AL_MAC);
        assert!(
            rig.pass()
                .contains(&IoAction::Transport(TransportIoAction::Read))
        );
        rig.receive_search();

        assert!(
            has_write(&rig.pass()),
            "the Search must produce a Response Write in the same pass"
        );
    }

    /// A Search from the agent makes the core build a Response; the app hands it to the
    /// transport, which writes it.
    #[test]
    fn a_role_frame_lands_in_the_transport() {
        let mut rig = Rig::new();
        rig.register(AL_MAC);
        rig.receive_search();
        let actions = rig.pass();
        assert!(has_write(&actions), "no Write after the role's frame");
        assert_eq!(rig.app.handler.counters().dropped_send_disconnected, 0);
    }

    /// While the link is lost the role gets `unregistered()`; after the new session it is
    /// registered again. A role that missed `unregistered()` would answer on a dead session, and
    /// the transport would count the frame dropped.
    #[test]
    fn a_reconnect_tells_the_role_unregistered_then_registered() {
        let mut rig = Rig::new();
        rig.register(AL_MAC);

        rig.lose_link();
        assert_eq!(rig.app.told, linked(1, None));

        rig.reconnect(AL_MAC);
        assert_eq!(rig.app.told, linked(2, Some(AL_MAC)));
        assert!(rig.app.fatal.is_none());
        rig.receive_search();
        let actions = rig.pass();
        assert!(has_write(&actions), "no Response on the new session");
        assert_eq!(rig.app.handler.counters().dropped_send_disconnected, 0);
    }

    /// The M1 gives the role a Topology Query deadline. While the link is lost the role must
    /// not run it (`unregistered()` switches the proto tick off); after the reconnect the
    /// deadline, long past, fires at once. A role that missed `unregistered()` would build the
    /// Query on the dead session, and the transport would count it dropped.
    #[test]
    fn a_protocol_deadline_waits_for_the_reconnect() {
        let mut rig = Rig::with_network();
        rig.register(AL_MAC);
        let m2_pass = rig.receive_search_then_m1();
        assert!(has_write(&m2_pass), "no M2 after the M1");
        // The M2 sets the Topology Query deadline.
        let query_due = rig.now + PROTO_IDLE;
        rig.finish_writes(&m2_pass);

        rig.lose_link();
        // The test needs the deadline to fall due during the outage, before the reconnect.
        let reconnect_at = rig.now + TransportPolicy::easymesh().reconnect_delay;
        assert!(
            query_due < reconnect_at,
            "the premise no longer holds: the Query deadline is not inside the outage"
        );
        rig.advance(query_due.saturating_duration_since(rig.now));
        let outage = rig.pass();
        assert!(!has_write(&outage), "a frame was written during the outage");
        assert_eq!(rig.app.handler.counters().dropped_send_disconnected, 0);

        rig.reconnect(AL_MAC);
        let after = rig.pass();
        assert!(has_write(&after), "the Topology Query did not come back");
        assert_eq!(rig.app.handler.counters().dropped_send_disconnected, 0);
    }

    #[test]
    fn a_different_al_mac_ends_the_loop_at_once() {
        let mut rig = Rig::new();
        rig.register(AL_MAC);
        rig.lose_link();
        assert!(!rig.app.finished());

        rig.reconnect(OTHER_AL_MAC);
        let changed = rig.app.fatal.as_ref().expect("the AL MAC change is fatal");
        assert_eq!(changed.recorded, AL_MAC);
        assert_eq!(changed.new, OTHER_AL_MAC);
        assert!(rig.app.finished());
    }

    /// The pass handles the registration rejection before it reaches the closed channel. The
    /// finished check preserves the rejection by preventing the application source from stopping
    /// the transport.
    #[test]
    fn no_turn_is_served_after_the_transport_finished() {
        let mut rig = Rig::new();
        let first = rig.pass();
        assert!(first.contains(&IoAction::Transport(TransportIoAction::Connect)));
        let mut body = AL_MAC.octets().to_vec();
        body.push(0);
        rig.transport_event(TransportEvent::Registered(Frame::Complete(body)));
        rig.event(IoEvent::AppClosed);

        rig.pass();
        assert_eq!(
            rig.app.handler.outcome(),
            Some(TransportOutcome::Rejected { result: 0 })
        );
        assert!(!rig.app.stopping);
    }

    /// The pass finds the AL MAC change during registration. The finished check prevents the
    /// application source from stopping the transport in response to the closed channel.
    #[test]
    fn no_turn_is_served_after_an_al_mac_change() {
        let mut rig = Rig::new();
        rig.register(AL_MAC);
        rig.lose_link();
        rig.advance(Duration::from_secs(2));
        let connect = rig.pass();
        assert!(connect.contains(&IoAction::Transport(TransportIoAction::Connect)));
        rig.transport_event(TransportEvent::Registered(response(OTHER_AL_MAC)));
        rig.event(IoEvent::AppClosed);

        let pass = rig.pass();
        assert!(rig.app.fatal.is_some());
        assert!(!rig.app.stopping);
        assert!(!pass.contains(&IoAction::Transport(TransportIoAction::CloseSession)));
    }

    /// The role has deadlines pending when the application channel closes, and the transport is
    /// still draining a blocked write. The role must not run them: without the `stopping` check
    /// in `role_is_active` the role timer would fire during the drain.
    #[test]
    fn the_role_gets_no_input_after_the_application_channel_closed() {
        let mut rig = Rig::with_network();
        rig.register(AL_MAC);
        let m2_pass = rig.receive_search_then_m1();
        assert!(has_write(&m2_pass), "no M2 after the M1");
        rig.transport_event(TransportEvent::WriteBlocked);
        rig.pass();
        let pending = rig.app.role.next_deadline();
        assert!(pending.is_some(), "the M1 left no role deadline");

        rig.event(IoEvent::AppClosed);
        let stop_pass = rig.pass();
        assert!(rig.app.stopping);
        assert!(
            !stop_pass.contains(&IoAction::RecvApp),
            "a receive was armed after the stop"
        );

        // The test needs the earliest role deadline to fall due while the transport drains.
        let pending_at = pending.expect("checked above");
        let drain_ends = rig.now + TransportPolicy::easymesh().stop_write_limit;
        assert!(
            pending_at < drain_ends,
            "the premise no longer holds: the role deadline is not inside the drain"
        );
        rig.advance(pending_at.saturating_duration_since(rig.now));
        let drain = rig.pass();
        assert!(!rig.app.finished(), "the drain is still running");
        assert_eq!(rig.app.role.next_deadline(), pending, "the role ran");
        assert!(!has_write(&drain));
    }

    /// A frame is in flight and its write is blocked when the stop comes: the transport writes
    /// for 900 ms, lingers for 100 ms and finishes, so the stop takes 1 s (0016 D3b).
    #[test]
    fn a_stop_with_a_frame_in_flight_finishes_within_a_second() {
        let mut rig = Rig::new();
        rig.register(AL_MAC);
        rig.receive_search();
        let write_pass = rig.pass();
        assert!(has_write(&write_pass));
        rig.transport_event(TransportEvent::WriteBlocked);
        rig.pass();

        let stopped_at = rig.now;
        rig.event(IoEvent::AppClosed);
        rig.pass();
        assert!(!rig.app.finished());

        rig.advance(Duration::from_millis(900));
        rig.pass();
        assert!(!rig.app.finished(), "the linger is still running");
        rig.advance(Duration::from_millis(100));
        rig.pass();

        assert!(rig.app.finished());
        assert_eq!(rig.app.handler.outcome(), Some(TransportOutcome::Stopped));
        assert!(rig.now.duration_since(stopped_at) <= Duration::from_secs(1));
        assert!(rig.app.fatal.is_none());
    }
}
