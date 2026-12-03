// SPDX-License-Identifier: Apache-2.0

//! [`TransportHandler`] adapts [`TransportCore`] to socket events and actions (0019 R2, R3).
//!
//! The handler is synchronous (0016 D1). Its owner passes socket events to
//! [`TransportHandler::on_event`] and drives the handler in its own pass. The owner checks
//! readiness before each serve call and calls [`TransportHandler::tick`] when
//! [`TransportHandler::next_deadline`] is at or before the pass time. The order and budgets are
//! the owner's policy (0016 D3b). The serve methods and `tick` emit [`TransportIoAction`]s.
//!
//! # Readiness and serving
//!
//! | Query | Ready when | Serve method |
//! |---|---|---|
//! | [`TransportHandler::read_ready`] | a frame is in the splitter, a read ended, or a read may be armed | [`TransportHandler::serve_read`] handles one frame or the end of the stream and arms a read when needed |
//! | [`TransportHandler::registration_ready`] | a registration result is stored | [`TransportHandler::serve_registration`] gives the result to the core |
//! | [`TransportHandler::write_ready`] | a write failed, or no write is in flight and the core has a chunk | [`TransportHandler::serve_write`] emits one `Write` or handles the failure |
//!
//! # Reads are armed
//!
//! The `Io` reads the data socket only after a [`TransportIoAction::Read`], once per action. The
//! handler emits `Read` when the core is in a session, the splitter holds no frame and no read is
//! armed, so the splitter never holds more than one read plus one partial frame (the rule of
//! [`TransportCore::bytes_read`]).
//!
//! # Writes
//!
//! One [`TransportIoAction::Write`] is in flight at a time. It carries a copy of the core's chunk
//! (at most one frame). The `Io` writes it as soon as the pass ends, so the result is reported to
//! the core with the time of the pass that emitted the `Write` (the core's `wrote(now, ..)` rule:
//! a result is judged at the time the write was performed). Until the result arrives the core
//! keeps the SDU of the chunk (see [`TransportCore::write_issued`]), so a `send` in the same pass
//! cannot evict it.
//!
//! # Closing a session
//!
//! On `CloseSession` the handler forgets the armed read, the write in flight and every stored
//! socket event; the `Io` drops the events it has not delivered yet.

use std::io;
use std::time::Instant;

use crate::frame_splitter::Frame;
use crate::transport_core::{
    RegistrationStep, TransportAction, TransportCore, TransportOutcome, TransportPolicy,
};
use crate::{LinkState, OutboundSdu, Sdu, TransportCounters};

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    reason = "tests build inputs with the real clock; 0016 U27 allows test modules"
)]
mod tests;

/// What the `Io` reports about the sockets.
#[derive(Debug, PartialEq, Eq)]
pub enum TransportEvent {
    /// The registration response arrived on the control socket.
    Registered(Frame),
    /// A step of the registration attempt failed.
    RegistrationFailed {
        /// The step that failed.
        step: RegistrationStep,
        /// The kind of the I/O error; the `Io` keeps the error itself.
        kind: io::ErrorKind,
    },
    /// Octets arrived on the data socket, the answer to one `Read`.
    Bytes(Vec<u8>),
    /// The data socket reached end of file or a read failed.
    ReadEnded,
    /// The `Write` wrote this many octets.
    Wrote(usize),
    /// The `Write` wrote nothing: the socket would block.
    WriteBlocked,
    /// The socket can take bytes again after `WriteBlocked`.
    Writable,
    /// The `Write` failed.
    WriteFailed,
}

/// What the handler asks the `Io` to do.
#[derive(Debug, PartialEq, Eq)]
pub enum TransportIoAction {
    /// Start one registration attempt (see [`TransportAction::Connect`]).
    Connect,
    /// Close the sockets of the session or attempt, and drop undelivered socket events.
    CloseSession,
    /// Read the data socket once and report [`TransportEvent::Bytes`] or
    /// [`TransportEvent::ReadEnded`].
    Read,
    /// Write these octets to the data socket at once and report the result.
    Write(Vec<u8>),
}

/// A stored registration result, handled by [`TransportHandler::serve_registration`].
#[derive(Debug)]
enum RegistrationResult {
    Frame(Frame),
    Failed {
        step: RegistrationStep,
        kind: io::ErrorKind,
    },
}

/// Synchronous transport state driven by the owner's pass. See the module docs.
#[derive(Debug)]
pub struct TransportHandler {
    core: TransportCore,
    registration: Option<RegistrationResult>,
    read_ended: bool,
    write_failed: bool,
    /// A `Read` was emitted and its result has not arrived.
    read_armed: bool,
    /// The time of the pass that emitted the `Write` that is in flight.
    write_issued_at: Option<Instant>,
    /// The time of the last serve or tick call, used to check write readiness.
    last_now: Instant,
    outcome: Option<TransportOutcome>,
}

impl TransportHandler {
    /// A handler whose initial deadline is `now`, so the first due tick starts a connection.
    #[must_use]
    pub fn new(policy: TransportPolicy, now: Instant) -> Self {
        Self {
            core: TransportCore::new(policy, now),
            registration: None,
            read_ended: false,
            write_failed: false,
            read_armed: false,
            write_issued_at: None,
            last_now: now,
            outcome: None,
        }
    }

    // ----- the role's view -----

    /// The latest link state.
    #[must_use]
    pub fn link(&self) -> LinkState {
        self.core.link()
    }

    /// The counters.
    #[must_use]
    pub fn counters(&self) -> TransportCounters {
        self.core.counters()
    }

    /// How the transport ended, once it has.
    #[must_use]
    pub fn outcome(&self) -> Option<TransportOutcome> {
        self.outcome
    }

    /// True while the received queue holds an SDU for the role.
    #[must_use]
    pub fn received_ready(&self) -> bool {
        self.core.received_ready()
    }

    /// Hands the oldest received SDU to the role.
    pub fn take_received(&mut self) -> Option<Sdu> {
        self.core.take_received()
    }

    /// The role has an SDU to send (see [`TransportCore::send`]).
    pub fn send(&mut self, now: Instant, outbound: OutboundSdu) {
        self.core.send(now, outbound);
    }

    /// The role is gone (see [`TransportCore::stop`]).
    pub fn stop<A: From<TransportIoAction>>(&mut self, now: Instant, actions: &mut Vec<A>) {
        let mut core_actions = Vec::new();
        self.core.stop(now, &mut core_actions);
        self.route(&core_actions, actions);
    }

    // ----- the owner's pass -----

    /// Records a socket event. Write progress uses the time the write was issued.
    pub fn on_event(&mut self, event: TransportEvent) {
        match event {
            TransportEvent::Registered(frame) => {
                self.registration = Some(RegistrationResult::Frame(frame));
            }
            TransportEvent::RegistrationFailed { step, kind } => {
                self.registration = Some(RegistrationResult::Failed { step, kind });
            }
            TransportEvent::Bytes(bytes) => {
                self.read_armed = false;
                self.core.bytes_read(&bytes);
            }
            TransportEvent::ReadEnded => {
                self.read_armed = false;
                self.read_ended = true;
            }
            TransportEvent::Wrote(written) => {
                if let Some(issued_at) = self.write_issued_at.take() {
                    self.core.wrote(issued_at, written);
                }
            }
            TransportEvent::WriteBlocked => {
                self.write_issued_at = None;
                self.core.write_blocked();
            }
            TransportEvent::Writable => self.core.writable(),
            TransportEvent::WriteFailed => {
                self.write_issued_at = None;
                self.write_failed = true;
            }
        }
    }

    /// True when there is a frame or read end to handle, or a read can be armed.
    #[must_use]
    pub fn read_ready(&self) -> bool {
        self.core.read_ready() || self.read_ended || self.read_wanted()
    }

    /// True when a registration result is waiting.
    #[must_use]
    pub fn registration_ready(&self) -> bool {
        self.registration.is_some()
    }

    /// True when a write failed or a new write was ready at the last serve or tick time.
    #[must_use]
    pub fn write_ready(&self) -> bool {
        self.write_failed
            || (self.write_issued_at.is_none() && self.core.write_ready(self.last_now))
    }

    /// The next transport deadline, if one is set.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        self.core.next_deadline()
    }

    /// Handles one frame or a read end and arms the next read when needed.
    pub fn serve_read<A: From<TransportIoAction>>(&mut self, now: Instant, actions: &mut Vec<A>) {
        self.last_now = now;
        if self.read_ended {
            self.read_ended = false;
            let mut core_actions = Vec::new();
            self.core.read_ended(now, &mut core_actions);
            self.route(&core_actions, actions);
            return;
        }
        self.core.serve_read(now);
        if self.read_wanted() {
            self.read_armed = true;
            actions.push(TransportIoAction::Read.into());
        }
    }

    /// Gives the stored registration result to the core.
    pub fn serve_registration<A: From<TransportIoAction>>(
        &mut self,
        now: Instant,
        actions: &mut Vec<A>,
    ) {
        self.last_now = now;
        let Some(result) = self.registration.take() else {
            return;
        };
        let mut core_actions = Vec::new();
        match result {
            RegistrationResult::Frame(frame) => {
                self.core.registration_frame(now, frame, &mut core_actions);
            }
            RegistrationResult::Failed { step, kind } => {
                self.core
                    .registration_failed(now, step, kind, &mut core_actions);
            }
        }
        self.route(&core_actions, actions);
    }

    /// Handles a write failure or emits one write for the next chunk.
    pub fn serve_write<A: From<TransportIoAction>>(&mut self, now: Instant, actions: &mut Vec<A>) {
        self.last_now = now;
        if self.write_failed {
            self.write_failed = false;
            let mut core_actions = Vec::new();
            self.core.write_failed(now, &mut core_actions);
            self.route(&core_actions, actions);
            return;
        }
        if self.write_issued_at.is_some() || !self.core.write_ready(now) {
            return;
        }
        // The chunk is copied: the `Io` writes it after the pass, when the core may have moved on.
        let Some(chunk) = self.core.write_chunk(now).map(<[u8]>::to_vec) else {
            return;
        };
        self.core.write_issued();
        self.write_issued_at = Some(now);
        actions.push(TransportIoAction::Write(chunk).into());
    }

    /// Processes the transport timers due at `now`.
    pub fn tick<A: From<TransportIoAction>>(&mut self, now: Instant, actions: &mut Vec<A>) {
        self.last_now = now;
        let mut core_actions = Vec::new();
        self.core.tick(now, &mut core_actions);
        self.route(&core_actions, actions);
    }

    /// True when a read may be armed now.
    fn read_wanted(&self) -> bool {
        self.core.wants_bytes() && !self.read_armed
    }

    /// Turns the core's actions into `Io` actions and keeps the outcome.
    fn route<A: From<TransportIoAction>>(
        &mut self,
        core_actions: &[TransportAction],
        actions: &mut Vec<A>,
    ) {
        for action in core_actions {
            match *action {
                TransportAction::Connect => actions.push(TransportIoAction::Connect.into()),
                TransportAction::CloseSession => {
                    self.forget_session_state();
                    actions.push(TransportIoAction::CloseSession.into());
                }
                TransportAction::Finish(outcome) => self.outcome = Some(outcome),
            }
        }
    }

    /// The sockets are closed: what was armed or stored for them is void.
    fn forget_session_state(&mut self) {
        self.registration = None;
        self.read_ended = false;
        self.write_failed = false;
        self.read_armed = false;
        self.write_issued_at = None;
    }
}
