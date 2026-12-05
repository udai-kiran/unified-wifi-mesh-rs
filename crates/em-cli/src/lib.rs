// SPDX-License-Identifier: Apache-2.0

//! Local admin client for the controller (0014 D16, erratum E7).

use std::fmt;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use em_cmd::admin::{
    AdminReply, AdminRequest, AdminState, ErrorCode, MAX_NAME_LEN, MAX_REPLY_LEN, Outcome,
    ReplyError, decode_reply, encode_request, is_valid_profile,
};
use em_types::MacAddr;

/// Default path to the controller's local admin socket.
pub const DEFAULT_SOCKET: &str = "/run/em-admin/admin.sock";

const ROTATE_WARNING: &str = "warning: this device knew the network passphrases; rotate them";

/// Command syntax printed for help and usage errors.
pub const USAGE: &str = "\
Usage:
    em-cli [--socket <path>] devices list [--state discovered|approved|rejected|auto-rejected]
    em-cli [--socket <path>] devices show <al-mac>
    em-cli [--socket <path>] devices approve <al-mac> --profile <name> [--name <label>]
    em-cli [--socket <path>] devices reject <al-mac>
    em-cli [--socket <path>] devices revoke <al-mac>
    em-cli [--socket <path>] devices forget <al-mac>
    em-cli [--socket <path>] profiles list
    em-cli --help | -h
";

/// A validated admin request and its destination.
#[derive(Debug, PartialEq, Eq)]
pub struct Invocation {
    /// Path to the Unix socket.
    pub socket: PathBuf,
    /// Request to send on the socket.
    pub request: AdminRequest,
}

/// The action selected by command-line parsing.
#[derive(Debug, PartialEq, Eq)]
pub enum Parsed {
    /// Connect and send the request.
    Run(Invocation),
    /// Print the usage text.
    Help,
}

/// Parses and validates command-line arguments, excluding the executable name.
/// Device commands that take an AL MAC require a nonzero unicast address (0014 D16, erratum E7).
///
/// # Errors
///
/// Returns a one-line reason if the arguments do not follow the command syntax.
pub fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Parsed, String> {
    let mut args = args.into_iter();
    let mut group = args.next();
    if matches!(group.as_deref(), Some("--help" | "-h")) {
        reject_extra(&mut args)?;
        return Ok(Parsed::Help);
    }
    let socket = if group.as_deref() == Some("--socket") {
        let path = args.next().ok_or("missing path after --socket")?;
        if path.is_empty() {
            return Err("socket path must not be empty".into());
        }
        group = args.next();
        PathBuf::from(path)
    } else {
        PathBuf::from(DEFAULT_SOCKET)
    };

    let request = match group.as_deref() {
        Some("devices") => parse_devices(&mut args)?,
        Some("profiles") if args.next().as_deref() == Some("list") => AdminRequest::Profiles,
        Some("profiles") => return Err("expected profiles list".into()),
        Some(_) => return Err("unknown command".into()),
        None => return Err("missing command".into()),
    };
    reject_extra(&mut args)?;
    Ok(Parsed::Run(Invocation { socket, request }))
}

fn reject_extra(args: &mut impl Iterator<Item = String>) -> Result<(), String> {
    if args.next().is_some() {
        return Err("unexpected extra arguments".into());
    }
    Ok(())
}

fn parse_devices(args: &mut impl Iterator<Item = String>) -> Result<AdminRequest, String> {
    match args.next().as_deref() {
        Some("list") => {
            let state = match args.next().as_deref() {
                None => None,
                Some("--state") => Some(parse_state(args.next().as_deref())?),
                Some(_) => return Err("expected --state after devices list".into()),
            };
            Ok(AdminRequest::List { state })
        }
        Some(command @ ("show" | "approve" | "reject" | "revoke" | "forget")) => {
            let al_mac = args
                .next()
                .ok_or("missing AL MAC address")?
                .parse::<MacAddr>()
                .map_err(|_| "invalid AL MAC address")?;
            if al_mac.is_zero() || al_mac.is_multicast() {
                return Err("invalid AL MAC: zero or multicast".into());
            }
            match command {
                "show" => Ok(AdminRequest::Show { al_mac }),
                "approve" => parse_approve(al_mac, args),
                "reject" => Ok(AdminRequest::Reject { al_mac }),
                "revoke" => Ok(AdminRequest::Revoke { al_mac }),
                "forget" => Ok(AdminRequest::Forget { al_mac }),
                _ => unreachable!(),
            }
        }
        Some(_) => Err("unknown devices subcommand".into()),
        None => Err("missing devices subcommand".into()),
    }
}

fn parse_state(state: Option<&str>) -> Result<AdminState, String> {
    match state {
        Some("discovered") => Ok(AdminState::Discovered),
        Some("approved") => Ok(AdminState::Approved),
        Some("rejected") => Ok(AdminState::Rejected),
        Some("auto-rejected") => Ok(AdminState::AutoRejected),
        Some(_) => Err("invalid admission state".into()),
        None => Err("missing admission state after --state".into()),
    }
}

fn parse_approve(
    al_mac: MacAddr,
    args: &mut impl Iterator<Item = String>,
) -> Result<AdminRequest, String> {
    let mut profile = None;
    let mut name = None;
    while let Some(option) = args.next() {
        match option.as_str() {
            "--profile" if profile.is_none() => {
                let value = args.next().ok_or("missing value after --profile")?;
                if !is_valid_profile(&value) {
                    return Err("invalid profile name".into());
                }
                profile = Some(value);
            }
            "--name" if name.is_none() => {
                let value = args.next().ok_or("missing value after --name")?;
                if value.is_empty()
                    || value.len() > MAX_NAME_LEN
                    || value.chars().any(char::is_control)
                {
                    return Err("invalid device label".into());
                }
                name = Some(value);
            }
            "--profile" | "--name" => return Err("duplicate approve option".into()),
            _ => return Err("expected --profile or --name after the AL MAC address".into()),
        }
    }
    Ok(AdminRequest::Approve {
        al_mac,
        profile: profile.ok_or("missing --profile")?,
        name,
    })
}

/// A failed request write, reply read, or reply decode.
#[derive(Debug)]
pub enum ExchangeError {
    /// The stream failed during I/O.
    Io(io::Error),
    /// The reply did not follow the admin protocol.
    Reply(ReplyError),
}

impl fmt::Display for ExchangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => error.fmt(f),
            Self::Reply(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for ExchangeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Reply(error) => Some(error),
        }
    }
}

/// Writes and flushes one request, then reads a bounded reply through EOF.
///
/// The stream must allow reading after a flush. The Unix socket path in
/// [`run`] also shuts down the write half between these steps.
///
/// # Errors
///
/// Returns an [`ExchangeError`] if I/O fails or the reply cannot be decoded.
pub fn exchange(
    stream: &mut (impl Read + Write),
    request: &AdminRequest,
) -> Result<AdminReply, ExchangeError> {
    write_request(stream, request).map_err(ExchangeError::Io)?;
    read_reply(stream)
}

fn write_request(stream: &mut impl Write, request: &AdminRequest) -> io::Result<()> {
    stream.write_all(encode_request(request).as_bytes())?;
    stream.flush()
}

fn read_reply(stream: &mut impl Read) -> Result<AdminReply, ExchangeError> {
    let mut bytes = Vec::new();
    stream
        .take((MAX_REPLY_LEN + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(ExchangeError::Io)?;
    decode_reply(&bytes).map_err(ExchangeError::Reply)
}

/// Prints a reply and returns exit code 0 for success or 1 for a controller error.
///
/// # Errors
///
/// Returns the underlying I/O error if writing the output fails.
pub fn render(reply: &AdminReply, out: &mut impl Write) -> io::Result<i32> {
    match reply {
        AdminReply::Devices(rows) => {
            writeln!(out, "AL MAC             STATE          PROFILE   NAME")?;
            if rows.is_empty() {
                writeln!(out, "(no devices)")?;
            }
            for row in rows {
                let mac = row.al_mac.to_string();
                let state = match row.state {
                    AdminState::Discovered => "discovered",
                    AdminState::Approved => "approved",
                    AdminState::Rejected => "rejected",
                    AdminState::AutoRejected => "auto-rejected",
                };
                let profile = row.profile.as_deref().unwrap_or("-");
                let name = row.name.as_deref().unwrap_or("-").escape_debug();
                writeln!(out, "{mac:<18} {state:<14} {profile:<9} {name}")?;
            }
        }
        AdminReply::Profiles(names) => {
            if names.is_empty() {
                writeln!(out, "(no profiles)")?;
            }
            for name in names {
                writeln!(out, "{name}")?;
            }
        }
        AdminReply::Done(Outcome::Changed { rotate, durable }) => {
            writeln!(out, "done")?;
            if *rotate {
                writeln!(out, "{ROTATE_WARNING}")?;
            }
            if !durable {
                writeln!(
                    out,
                    "warning: saved, but the directory flush failed; the change may not survive a power loss"
                )?;
            }
        }
        AdminReply::Done(Outcome::AlreadyApproved) => {
            writeln!(out, "already approved with this profile")?;
        }
        AdminReply::Done(Outcome::AlreadyRejected) => writeln!(out, "already rejected")?,
        AdminReply::Error(code) => {
            writeln!(out, "error: {}", error_text(*code))?;
            return Ok(1);
        }
    }
    Ok(0)
}

fn error_text(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::BadRequest => "the controller rejected the request as malformed",
        ErrorCode::Forbidden => "not authorized (root or admission.admin_uid only)",
        ErrorCode::UnknownDevice => "unknown device",
        ErrorCode::UnknownProfile => "unknown device profile",
        ErrorCode::InvalidTransition => "not allowed in the device's current state",
        ErrorCode::Full => "the approved and rejected list is full (256)",
        ErrorCode::Busy => "another change is being saved; try again",
        ErrorCode::ChangedOnDisk => {
            "Reset.json changed on disk; restart em-ctrl to reload it before making changes"
        }
        ErrorCode::TooLarge => "the change does not fit the reset file size limit",
        ErrorCode::SaveFailed => "saving failed; nothing was changed",
        ErrorCode::SaveFailedInForce => {
            "the change is in force but was not saved; the controller retries unless Reset.json changed on disk (then restart em-ctrl)"
        }
        ErrorCode::Internal => "internal controller error",
    }
}

/// Runs one invocation, with arguments excluding the executable name (0014 D16, erratum E7).
///
/// Replies and help go to `out`, and diagnostics go to `err`. The return
/// value is 0 for success, 1 for a controller error reply, 2 for invalid
/// arguments, or 3 for an I/O or protocol error. A revoke that took effect
/// but could not be saved also prints the passphrase rotation warning (0014 D16, erratum E7).
pub fn run(
    args: impl IntoIterator<Item = String>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> i32 {
    let Invocation { socket, request } = match parse_args(args) {
        Ok(Parsed::Run(invocation)) => invocation,
        Ok(Parsed::Help) => {
            return report_io(out.write_all(USAGE.as_bytes()).map(|()| 0), err);
        }
        Err(reason) => {
            let _ = write!(err, "em-cli: {reason}\n{USAGE}");
            return 2;
        }
    };

    let mut stream = match UnixStream::connect(&socket) {
        Ok(stream) => stream,
        Err(error) => {
            report_connect_error(&socket, &error, err);
            return 3;
        }
    };
    let timeout = Some(Duration::from_secs(5));
    let reply = stream
        .set_read_timeout(timeout)
        .and_then(|()| stream.set_write_timeout(timeout))
        .and_then(|()| write_request(&mut stream, &request))
        .and_then(|()| stream.shutdown(Shutdown::Write))
        .map_err(ExchangeError::Io)
        .and_then(|()| read_reply(&mut stream));
    match reply {
        Ok(reply) => {
            let result = render(&reply, out).and_then(|code| {
                if code == 1 && should_warn_revoke_save_failed(&request, &reply) {
                    writeln!(out, "{ROTATE_WARNING}")?;
                }
                Ok(code)
            });
            report_io(result, err)
        }
        Err(error) => report_error(error, err),
    }
}

fn should_warn_revoke_save_failed(request: &AdminRequest, reply: &AdminReply) -> bool {
    matches!(request, AdminRequest::Revoke { .. })
        && matches!(reply, AdminReply::Error(ErrorCode::SaveFailedInForce))
}

fn report_io(result: io::Result<i32>, err: &mut impl Write) -> i32 {
    result.unwrap_or_else(|error| report_error(error, err))
}

fn report_error(error: impl fmt::Display, err: &mut impl Write) -> i32 {
    let _ = writeln!(err, "em-cli: {error}");
    3
}

fn report_connect_error(socket: &Path, error: &io::Error, err: &mut impl Write) {
    let path = socket.display();
    match error.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
            let _ = writeln!(
                err,
                "em-cli: cannot reach the controller at {path}: em-ctrl is not running, or its Reset.json has no em-rs:Config section (the admin interface is off without it)"
            );
        }
        io::ErrorKind::PermissionDenied => {
            let _ = writeln!(
                err,
                "em-cli: permission denied on {path}: run as root or as a member of the admin group (admission.admin_group)"
            );
        }
        _ => {
            report_error(error, err);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use em_cmd::admin::DeviceRow;
    use std::io::Cursor;

    const MAC: &str = "00:11:22:33:44:55";

    fn parse(args: &[&str]) -> Result<Parsed, String> {
        parse_args(args.iter().map(|arg| (*arg).to_owned()))
    }

    fn assert_request(args: &[&str], request: AdminRequest) {
        assert_eq!(
            parse(args),
            Ok(Parsed::Run(Invocation {
                socket: PathBuf::from(DEFAULT_SOCKET),
                request,
            }))
        );
    }

    #[test]
    fn lists_devices_and_profiles() {
        assert_request(&["devices", "list"], AdminRequest::List { state: None });
        for (token, state) in [
            ("discovered", AdminState::Discovered),
            ("approved", AdminState::Approved),
            ("rejected", AdminState::Rejected),
            ("auto-rejected", AdminState::AutoRejected),
        ] {
            assert_request(
                &["devices", "list", "--state", token],
                AdminRequest::List { state: Some(state) },
            );
        }
        assert_request(&["profiles", "list"], AdminRequest::Profiles);
    }

    #[test]
    fn selects_a_device_by_mac() {
        let al_mac = MacAddr::new([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        for (command, request) in [
            ("show", AdminRequest::Show { al_mac }),
            ("reject", AdminRequest::Reject { al_mac }),
            ("revoke", AdminRequest::Revoke { al_mac }),
            ("forget", AdminRequest::Forget { al_mac }),
        ] {
            assert_request(&["devices", command, MAC], request);
        }
    }

    #[test]
    fn approves_with_or_without_a_label_in_either_option_order() {
        let al_mac = MacAddr::new([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        assert_request(
            &["devices", "approve", MAC, "--profile", "guest"],
            AdminRequest::Approve {
                al_mac,
                profile: "guest".into(),
                name: None,
            },
        );
        let label = "é".repeat(MAX_NAME_LEN / 2);
        for options in [
            ["--profile", "guest", "--name", label.as_str()],
            ["--name", label.as_str(), "--profile", "guest"],
        ] {
            let mut args = vec!["devices", "approve", MAC];
            args.extend(options);
            assert_request(
                &args,
                AdminRequest::Approve {
                    al_mac,
                    profile: "guest".into(),
                    name: Some(label.as_str().into()),
                },
            );
        }
    }

    #[test]
    fn rejects_zero_al_mac_for_devices_show() {
        assert_eq!(
            parse(&["devices", "show", "00:00:00:00:00:00"]),
            Err("invalid AL MAC: zero or multicast".into())
        );
    }

    #[test]
    fn rejects_multicast_al_mac_for_devices_reject() {
        assert_eq!(
            parse(&["devices", "reject", "01:00:5e:00:00:01"]),
            Err("invalid AL MAC: zero or multicast".into())
        );
    }

    #[test]
    fn parses_socket_override_and_help() {
        assert_eq!(
            parse(&["--socket", "/run/local.sock", "profiles", "list"]),
            Ok(Parsed::Run(Invocation {
                socket: PathBuf::from("/run/local.sock"),
                request: AdminRequest::Profiles,
            }))
        );
        for option in ["--help", "-h"] {
            assert_eq!(parse(&[option]), Ok(Parsed::Help));
        }
    }

    #[test]
    fn rejects_invalid_command_lines() {
        let cases: &[(&[&str], &str)] = &[
            (&[], "missing command"),
            (&["--socket"], "missing path after --socket"),
            (&["--socket", ""], "socket path must not be empty"),
            (
                &["--socket", "/tmp/admin.sock", "--help"],
                "unknown command",
            ),
            (&["-h", "extra"], "unexpected extra arguments"),
            (&["bogus"], "unknown command"),
            (&["devices"], "missing devices subcommand"),
            (&["devices", "bogus"], "unknown devices subcommand"),
            (&["devices", "show"], "missing AL MAC address"),
            (&["devices", "show", "bogus"], "invalid AL MAC address"),
            (
                &["devices", "show", MAC, "extra"],
                "unexpected extra arguments",
            ),
            (
                &["devices", "list", "extra"],
                "expected --state after devices list",
            ),
            (
                &["devices", "list", "--state"],
                "missing admission state after --state",
            ),
            (
                &["devices", "list", "--state", "bogus"],
                "invalid admission state",
            ),
            (
                &["devices", "list", "--state", "approved", "extra"],
                "unexpected extra arguments",
            ),
            (&["devices", "approve", MAC], "missing --profile"),
            (
                &["devices", "approve", MAC, "--profile"],
                "missing value after --profile",
            ),
            (
                &["devices", "approve", MAC, "--profile", "bad/name"],
                "invalid profile name",
            ),
            (
                &["devices", "approve", MAC, "--name"],
                "missing value after --name",
            ),
            (
                &[
                    "devices",
                    "approve",
                    MAC,
                    "--profile",
                    "guest",
                    "--profile",
                    "other",
                ],
                "duplicate approve option",
            ),
            (
                &[
                    "devices", "approve", MAC, "--name", "first", "--name", "second",
                ],
                "duplicate approve option",
            ),
            (
                &["devices", "approve", MAC, "guest"],
                "expected --profile or --name after the AL MAC address",
            ),
            (&["profiles"], "expected profiles list"),
            (&["profiles", "bogus"], "expected profiles list"),
            (
                &["profiles", "list", "--socket", "/run/local.sock"],
                "unexpected extra arguments",
            ),
        ];
        for &(args, reason) in cases {
            assert_eq!(parse(args), Err(reason.to_owned()), "{args:?}");
        }
        let too_long = "é".repeat(MAX_NAME_LEN / 2 + 1);
        for label in ["", "\u{1b}[31m", "line\nbreak", &too_long] {
            assert_eq!(
                parse(&[
                    "devices",
                    "approve",
                    MAC,
                    "--profile",
                    "guest",
                    "--name",
                    label
                ]),
                Err("invalid device label".to_owned())
            );
        }
    }

    #[test]
    fn run_reports_help_and_usage_before_connecting() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run(["--help".to_owned()], &mut out, &mut err), 0);
        assert_eq!(out, USAGE.as_bytes());
        assert_eq!(err.as_slice(), b"");

        out.clear();
        let args = ["--socket", "/nonexistent/admin.sock", "devices", "show"];
        assert_eq!(run(args.map(str::to_owned), &mut out, &mut err), 2);
        assert_eq!(out.as_slice(), b"");
        assert_eq!(
            err,
            format!("em-cli: missing AL MAC address\n{USAGE}").as_bytes()
        );
    }

    #[test]
    fn explains_unreachable_and_inaccessible_sockets() {
        let socket = Path::new("/run/em-admin/admin.sock");
        let mut err = Vec::new();
        for kind in [io::ErrorKind::NotFound, io::ErrorKind::ConnectionRefused] {
            report_connect_error(socket, &io::Error::from(kind), &mut err);
            assert_eq!(
                err.as_slice(),
                b"em-cli: cannot reach the controller at /run/em-admin/admin.sock: em-ctrl is not running, or its Reset.json has no em-rs:Config section (the admin interface is off without it)\n"
            );
            err.clear();
        }
        report_connect_error(
            socket,
            &io::Error::from(io::ErrorKind::PermissionDenied),
            &mut err,
        );
        assert_eq!(
            err.as_slice(),
            b"em-cli: permission denied on /run/em-admin/admin.sock: run as root or as a member of the admin group (admission.admin_group)\n"
        );
    }

    fn assert_render(reply: &AdminReply, code: i32, expected: &str) {
        let mut out = Vec::new();
        assert_eq!(render(reply, &mut out).unwrap(), code);
        assert_eq!(out, expected.as_bytes());
    }

    #[test]
    fn renders_empty_devices_and_profile_lists() {
        assert_render(
            &AdminReply::Devices(vec![]),
            0,
            "AL MAC             STATE          PROFILE   NAME\n(no devices)\n",
        );
        assert_render(&AdminReply::Profiles(vec![]), 0, "(no profiles)\n");
        assert_render(
            &AdminReply::Profiles(vec!["guest".into(), "office".into()]),
            0,
            "guest\noffice\n",
        );
    }

    #[test]
    fn renders_device_columns_and_escapes_the_label() {
        let reply = AdminReply::Devices(vec![
            DeviceRow {
                al_mac: MacAddr::ZERO,
                state: AdminState::AutoRejected,
                profile: None,
                name: None,
            },
            DeviceRow {
                al_mac: MacAddr::ZERO,
                state: AdminState::Approved,
                profile: Some("guest".into()),
                name: Some("\u{1b}[31m\nHall".into()),
            },
        ]);
        let mut out = Vec::new();
        assert_eq!(render(&reply, &mut out).unwrap(), 0);
        let output = String::from_utf8(out).unwrap();
        let name = output
            .strip_prefix(concat!(
                "AL MAC             STATE          PROFILE   NAME\n",
                "00:00:00:00:00:00  auto-rejected  -         -\n",
                "00:00:00:00:00:00  approved       guest     "
            ))
            .unwrap()
            .strip_suffix('\n')
            .unwrap();
        assert!(!name.as_bytes().contains(&0x1b));
        assert!(!name.as_bytes().contains(&b'\n'));
        assert_eq!(name, "\\u{1b}[31m\\nHall");
    }

    #[test]
    fn renders_all_success_outcomes() {
        let rotate_warning = format!("{ROTATE_WARNING}\n");
        let durable_warning = "warning: saved, but the directory flush failed; the change may not survive a power loss\n";
        for (rotate, durable, warnings) in [
            (false, true, String::new()),
            (true, true, format!("{ROTATE_WARNING}\n")),
            (false, false, durable_warning.to_owned()),
            (true, false, format!("{rotate_warning}{durable_warning}")),
        ] {
            assert_render(
                &AdminReply::Done(Outcome::Changed { rotate, durable }),
                0,
                &format!("done\n{warnings}"),
            );
        }
        assert_render(
            &AdminReply::Done(Outcome::AlreadyApproved),
            0,
            "already approved with this profile\n",
        );
        assert_render(
            &AdminReply::Done(Outcome::AlreadyRejected),
            0,
            "already rejected\n",
        );
    }

    #[test]
    fn warns_only_when_revoke_is_in_force_but_unsaved() {
        let al_mac = MacAddr::new([0, 1, 2, 3, 4, 5]);
        let revoke = AdminRequest::Revoke { al_mac };
        let reject = AdminRequest::Reject { al_mac };
        let save_failed = AdminReply::Error(ErrorCode::SaveFailedInForce);
        assert!(should_warn_revoke_save_failed(&revoke, &save_failed));
        assert!(!should_warn_revoke_save_failed(&reject, &save_failed));
        assert!(!should_warn_revoke_save_failed(
            &revoke,
            &AdminReply::Error(ErrorCode::SaveFailed)
        ));
    }

    #[test]
    fn renders_all_controller_errors() {
        for (code, expected) in [
            (
                ErrorCode::BadRequest,
                "the controller rejected the request as malformed",
            ),
            (
                ErrorCode::Forbidden,
                "not authorized (root or admission.admin_uid only)",
            ),
            (ErrorCode::UnknownDevice, "unknown device"),
            (ErrorCode::UnknownProfile, "unknown device profile"),
            (
                ErrorCode::InvalidTransition,
                "not allowed in the device's current state",
            ),
            (
                ErrorCode::Full,
                "the approved and rejected list is full (256)",
            ),
            (ErrorCode::Busy, "another change is being saved; try again"),
            (
                ErrorCode::ChangedOnDisk,
                "Reset.json changed on disk; restart em-ctrl to reload it before making changes",
            ),
            (
                ErrorCode::TooLarge,
                "the change does not fit the reset file size limit",
            ),
            (ErrorCode::SaveFailed, "saving failed; nothing was changed"),
            (
                ErrorCode::SaveFailedInForce,
                "the change is in force but was not saved; the controller retries unless Reset.json changed on disk (then restart em-ctrl)",
            ),
            (ErrorCode::Internal, "internal controller error"),
        ] {
            assert_render(&AdminReply::Error(code), 1, &format!("error: {expected}\n"));
        }
    }

    struct MemoryStream {
        reply: Cursor<Vec<u8>>,
        request: Vec<u8>,
        flushed: bool,
    }

    impl Read for MemoryStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            assert!(self.flushed);
            self.reply.read(buf)
        }
    }

    impl Write for MemoryStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.request.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flushed = true;
            Ok(())
        }
    }

    #[test]
    fn exchanges_encoded_request_and_decoded_reply() {
        let mut stream = MemoryStream {
            reply: Cursor::new(b"em-admin/1 ok profiles\nprofile guest\n".to_vec()),
            request: Vec::new(),
            flushed: false,
        };
        let request = AdminRequest::Profiles;
        assert_eq!(
            exchange(&mut stream, &request).unwrap(),
            AdminReply::Profiles(vec!["guest".into()])
        );
        assert_eq!(stream.request, encode_request(&request).as_bytes());
    }

    #[test]
    fn stops_reading_at_one_byte_over_the_reply_limit() {
        let mut stream = MemoryStream {
            reply: Cursor::new(vec![b'x'; 2 * MAX_REPLY_LEN]),
            request: Vec::new(),
            flushed: false,
        };
        assert!(matches!(
            exchange(&mut stream, &AdminRequest::Profiles),
            Err(ExchangeError::Reply(ReplyError::TooLong))
        ));
        assert_eq!(stream.reply.position(), (MAX_REPLY_LEN + 1) as u64);
    }
}
