// SPDX-License-Identifier: Apache-2.0

//! Test probe for the AL-SAP client (note 0011 D5). Test tooling, not a product binary.
//!
//! ```text
//! alsap_probe --role agent|controller --control <path> --data <path> --fifo <path>
//! ```
//!
//! `run_loop` drives a `LoopApp` that owns a `TransportHandler` and prints events (note
//! 0019 R2, R4). `TransportIo` carries FIFO lines on its application channel. Each pass
//! follows 0016 D3b order and budgets (data-socket read 64, registration 1, FIFO commands 1,
//! received SDUs 1, data-socket write 1), then runs the transport timer if due.
//!
//! Registers, then stays connected. Every event is one line on stdout, flushed. The
//! `REGISTERED` and `DISCONNECTED` lines come from the transport's link state, a latest
//! value (note 0011 A5), checked after every event and after each source or timer is served
//! in the pass. Leaving a registered
//! state, to no AL MAC or to a new session, prints `DISCONNECTED`; reaching a new session
//! with an AL MAC prints `REGISTERED`.
//! Commands use the current link state, not the printed one, so each SDU carries the
//! session it was built for (A6).
//!
//! ```text
//! REGISTERED <al_mac>
//! RECEIVED local=<mac> remote=<mac> type=0x<4 hex> cmdu=<hex>
//! DISCONNECTED
//! SENT <remote> type=0x<4 hex> mid=<n>
//! ```
//!
//! Commands come from the FIFO, one per line (the probe creates it if missing and opens it
//! again at end of file). When the FIFO reader stops, the probe stops the transport, prints
//! nothing more to stdout and exits with a failure:
//!
//! ```text
//! send <remote_mac> ap-cap-query   unicast AP Capability Query (0x8001)
//! send multicast search            AP-Autoconfiguration Search to 01:80:c2:00:00:13
//! ```

#![allow(
    clippy::disallowed_methods,
    reason = "0016 U27: test tool with the real clock"
)]

use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Instant;

use em_msg::bodies::{
    AlMacAddress, AutoconfigFreqBand, FrequencyBand, Role as SearchedRoleCode, RoleValue,
    SearchedRole,
};
use em_msg::{AL_SAP_BUDGET, BuildError, CmduHeader, MsgBuilder, default_relay};
use em_transport::{
    IoAction, IoEvent, LinkState, LoopApp, OutboundSdu, Role, Sdu, TransportConfig,
    TransportHandler, TransportIo, TransportPolicy, run_loop,
};
use em_types::{FreqBand, MacAddr, MsgType};
use tokio::sync::mpsc;

/// Read budget per pass (0016 D3b).
const READ_BUDGET: usize = 64;

/// Command lines the FIFO reader may hold before it waits for the loop.
const FIFO_QUEUE_LEN: usize = 16;

struct Args {
    role: Role,
    control: PathBuf,
    data: PathBuf,
    fifo: PathBuf,
}

fn parse_args() -> Result<Args, String> {
    let mut role = None;
    let mut control = None;
    let mut data = None;
    let mut fifo = None;
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let value = args.next().ok_or_else(|| format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--role" => {
                role = Some(match value.as_str() {
                    "agent" => Role::Agent,
                    "controller" => Role::Controller,
                    other => return Err(format!("unknown role {other:?}")),
                });
            }
            "--control" => control = Some(PathBuf::from(value)),
            "--data" => data = Some(PathBuf::from(value)),
            "--fifo" => fifo = Some(PathBuf::from(value)),
            other => return Err(format!("unknown option {other:?}")),
        }
    }
    Ok(Args {
        role: role.ok_or("--role is required")?,
        control: control.ok_or("--control is required")?,
        data: data.ok_or("--data is required")?,
        fifo: fifo.ok_or("--fifo is required")?,
    })
}

/// Prints one line and flushes, so that a script reading a pipe sees it at once.
fn emit(line: &str) {
    let mut stdout = std::io::stdout().lock();
    // A closed stdout means nobody is watching; the probe has nothing left to do.
    if writeln!(stdout, "{line}")
        .and_then(|()| stdout.flush())
        .is_err()
    {
        std::process::exit(1);
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // Writing to a String cannot fail.
        let _ = write!(text, "{byte:02x}");
    }
    text
}

fn ensure_fifo(path: &Path) -> Result<(), String> {
    if path.exists() {
        return Ok(());
    }
    let status = Command::new("mkfifo")
        .arg(path)
        .status()
        .map_err(|error| format!("cannot run mkfifo: {error}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("mkfifo {} failed: {status}", path.display()))
    }
}

/// Reads command lines from the FIFO on a thread of its own (opening a FIFO blocks),
/// and opens it again whenever the writer closes it.
fn spawn_fifo_reader(path: PathBuf, lines: mpsc::Sender<String>) {
    std::thread::spawn(move || {
        loop {
            let file = match File::open(&path) {
                Ok(file) => file,
                Err(error) => {
                    eprintln!("cannot open {}: {error}", path.display());
                    return;
                }
            };
            for line in BufReader::new(file).lines() {
                let Ok(line) = line else {
                    break;
                };
                if lines.blocking_send(line).is_err() {
                    return;
                }
            }
        }
    });
}

enum FifoCommand {
    Unicast(MacAddr),
    MulticastSearch,
}

fn parse_command(line: &str) -> Result<FifoCommand, String> {
    let words: Vec<&str> = line.split_whitespace().collect();
    match words.as_slice() {
        ["send", "multicast", "search"] => Ok(FifoCommand::MulticastSearch),
        ["send", remote, "ap-cap-query"] => {
            let remote = remote
                .parse::<MacAddr>()
                .map_err(|error| format!("bad MAC {remote:?}: {error}"))?;
            Ok(FifoCommand::Unicast(remote))
        }
        _ => Err(format!("unknown command {line:?}")),
    }
}

fn header(msg_type: MsgType, msg_id: u16) -> CmduHeader {
    CmduHeader {
        msg_type,
        msg_id,
        frag_id: 0,
        last_fragment: true,
        relay: default_relay(msg_type),
    }
}

/// AP Capability Query with only End of Message (0x8001).
fn ap_capability_query(msg_id: u16) -> Result<Vec<u8>, BuildError> {
    MsgBuilder::new(&header(MsgType::AP_CAPABILITY_QUERY, msg_id), AL_SAP_BUDGET).finish()
}

/// AP-Autoconfiguration Search: the AL MAC, `SearchedRole` registrar and
/// `AutoconfigFreqBand` 2.4 GHz (0x00).
fn autoconfig_search(msg_id: u16, al_mac: MacAddr) -> Result<Vec<u8>, BuildError> {
    let mut builder = MsgBuilder::new(
        &header(MsgType::AP_AUTOCONFIGURATION_SEARCH, msg_id),
        AL_SAP_BUDGET,
    );
    builder
        .body(&AlMacAddress { mac: al_mac })
        .body(&SearchedRole(RoleValue {
            role: SearchedRoleCode::REGISTRAR,
        }))
        .body(&AutoconfigFreqBand(FrequencyBand {
            band: FreqBand::BAND_2_4_GHZ,
        }));
    builder.finish()
}

/// The remote address, the message type and the built CMDU for a command.
fn build_command(
    command: &FifoCommand,
    msg_id: u16,
    local: MacAddr,
) -> (MacAddr, MsgType, Result<Vec<u8>, BuildError>) {
    match command {
        FifoCommand::Unicast(remote) => (
            *remote,
            MsgType::AP_CAPABILITY_QUERY,
            ap_capability_query(msg_id),
        ),
        FifoCommand::MulticastSearch => (
            MacAddr::IEEE1905_MULTICAST,
            MsgType::AP_AUTOCONFIGURATION_SEARCH,
            autoconfig_search(msg_id, local),
        ),
    }
}

fn cmdu_type(cmdu: &[u8]) -> u16 {
    match CmduHeader::parse(cmdu) {
        Ok((header, _)) => header.msg_type.0,
        Err(_) => 0,
    }
}

fn print_received(sdu: &Sdu) {
    emit(&format!(
        "RECEIVED local={} remote={} type=0x{:04x} cmdu={}",
        sdu.local,
        sdu.remote,
        cmdu_type(&sdu.cmdu),
        hex(&sdu.cmdu)
    ));
}

/// Prints the lines for a change of link state from `previous` to `current`.
fn print_link_change(previous: LinkState, current: LinkState) {
    let was_registered = previous.al_mac.is_some();
    let new_session = current.session != previous.session;
    if was_registered && (current.al_mac.is_none() || new_session) {
        emit("DISCONNECTED");
    }
    match current.al_mac {
        Some(al_mac) if new_session => emit(&format!("REGISTERED {al_mac}")),
        _ => {}
    }
}

/// The probe's role: owns the handler, prints the events and runs the FIFO commands.
struct ProbeApp {
    handler: TransportHandler,
    /// The FIFO line the `Io` delivered, until the FIFO source runs.
    arrived: Option<String>,
    fifo_ready: bool,
    /// The FIFO reader stopped and the channel is closed.
    fifo_closed: bool,
    shown_link: LinkState,
    next_msg_id: u16,
}

impl ProbeApp {
    /// Prints a link change since the last call while the FIFO reader is running. Once the
    /// reader stops, the probe winds down quietly, matching the probe before the loop.
    fn refresh(&mut self) {
        let current = self.handler.link();
        if !self.fifo_closed {
            print_link_change(self.shown_link, current);
        }
        self.shown_link = current;
    }

    fn run_command(&mut self, line: &str, now: Instant) {
        if line.trim().is_empty() {
            return;
        }
        // The SDU is built from the link as it is now, not from `shown_link`, which lags
        // until the loop has printed the change (note 0011 A6).
        let current_link = self.handler.link();
        let Some(local) = current_link.al_mac else {
            eprintln!("alsap_probe: not registered, command ignored: {line}");
            return;
        };
        let command = match parse_command(line) {
            Ok(command) => command,
            Err(message) => {
                eprintln!("alsap_probe: {message}");
                return;
            }
        };
        let msg_id = self.next_msg_id;
        self.next_msg_id = self.next_msg_id.wrapping_add(1);
        let (remote, msg_type, built) = build_command(&command, msg_id, local);
        let cmdu = match built {
            Ok(cmdu) => cmdu,
            Err(error) => {
                eprintln!("alsap_probe: cannot build the message: {error:?}");
                return;
            }
        };
        let outbound = OutboundSdu {
            session: current_link.session,
            sdu: Sdu {
                local,
                remote,
                cmdu,
            },
        };
        self.handler.send(now, outbound);
        emit(&format!(
            "SENT {remote} type=0x{:04x} mid={msg_id}",
            msg_type.0
        ));
    }
}

impl LoopApp<String> for ProbeApp {
    fn on_event(&mut self, event: IoEvent<String>) {
        match event {
            IoEvent::Transport(event) => self.handler.on_event(event),
            IoEvent::App(line) => {
                self.arrived = Some(line);
                self.fifo_ready = true;
            }
            IoEvent::AppClosed => {
                self.fifo_closed = true;
                self.fifo_ready = true;
            }
        }
        self.refresh();
    }

    fn pass(&mut self, now: Instant, actions: &mut Vec<IoAction>) {
        for _ in 0..READ_BUDGET {
            if !self.handler.read_ready() {
                break;
            }
            self.handler.serve_read(now, actions);
            self.refresh();
        }
        if self.handler.registration_ready() {
            self.handler.serve_registration(now, actions);
            self.refresh();
        }
        if self.fifo_ready {
            self.fifo_ready = false;
            if self.fifo_closed {
                self.handler.stop(now, actions);
            } else {
                if let Some(line) = self.arrived.take() {
                    self.run_command(&line, now);
                }
                // Rearm here so the FIFO feeds the loop one line per pass.
                actions.push(IoAction::RecvApp);
            }
            self.refresh();
        }
        if self.handler.received_ready() {
            if let Some(sdu) = self.handler.take_received() {
                if !self.fifo_closed {
                    print_received(&sdu);
                }
            }
            self.refresh();
        }
        if self.handler.write_ready() {
            self.handler.serve_write(now, actions);
            self.refresh();
        }
        if self.handler.next_deadline().is_some_and(|due| due <= now) {
            self.handler.tick(now, actions);
            self.refresh();
        }
    }

    fn has_ready_source(&self) -> bool {
        self.handler.read_ready()
            || self.handler.registration_ready()
            || self.fifo_ready
            || self.handler.received_ready()
            || self.handler.write_ready()
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.handler.next_deadline()
    }

    fn finished(&self) -> bool {
        self.handler.outcome().is_some()
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(args) => args,
        Err(message) => {
            eprintln!("alsap_probe: {message}");
            eprintln!(
                "usage: alsap_probe --role agent|controller --control <path> --data <path> --fifo <path>"
            );
            return ExitCode::from(2);
        }
    };
    if let Err(message) = ensure_fifo(&args.fifo) {
        eprintln!("alsap_probe: {message}");
        return ExitCode::from(2);
    }

    let (lines_sender, lines) = mpsc::channel(FIFO_QUEUE_LEN);
    spawn_fifo_reader(args.fifo, lines_sender);

    let config = TransportConfig::new(args.control, args.data, args.role);
    let mut policy = TransportPolicy::easymesh();
    policy.reconnect_delay = config.reconnect_delay;

    let mut io = TransportIo::new(&config, lines);
    let now = tokio::time::Instant::now().into_std();
    let handler = TransportHandler::new(policy, now);
    let mut app = ProbeApp {
        handler,
        arrived: None,
        // The FIFO source arms the first receive in the first pass.
        fifo_ready: true,
        fifo_closed: false,
        shown_link: LinkState::default(),
        next_msg_id: 1,
    };
    run_loop(&mut io, &mut app).await;

    if app.fifo_closed {
        eprintln!("alsap_probe: the FIFO reader stopped");
        return ExitCode::FAILURE;
    }
    let outcome = app
        .handler
        .outcome()
        .expect("the loop ends only when the transport has finished");
    match io.into_result(outcome) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("alsap_probe: {error}");
            ExitCode::FAILURE
        }
    }
}
