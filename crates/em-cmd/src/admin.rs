// SPDX-License-Identifier: Apache-2.0

//! Local admin protocol defined by design note 0014 D16 and erratum E7 (M1, M2).
//!
//! Each connection carries one request line and one reply, framed by the caller.

use std::fmt::{self, Write as _};
use std::str;

use em_types::MacAddr;

/// Wire protocol version.
pub const PROTOCOL: &str = "em-admin/1";
/// Maximum request size in octets, including its newline.
pub const MAX_REQUEST_LEN: usize = 512;
/// Maximum reply size in octets, including all newlines.
pub const MAX_REPLY_LEN: usize = 65_536;
/// Maximum device label size in decoded octets.
pub const MAX_NAME_LEN: usize = 64;
/// Maximum profile name size in ASCII characters.
pub const MAX_PROFILE_LEN: usize = 32;

/// A device's admission state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminState {
    /// Discovered and awaiting a decision.
    Discovered,
    /// Approved for onboarding.
    Approved,
    /// Rejected by an administrator.
    Rejected,
    /// Rejected after the discovery timeout.
    AutoRejected,
}

impl AdminState {
    const fn token(self) -> &'static str {
        match self {
            Self::Discovered => "discovered",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::AutoRejected => "auto-rejected",
        }
    }

    fn parse(token: &str) -> Result<Self, RequestError> {
        match token {
            "discovered" => Ok(Self::Discovered),
            "approved" => Ok(Self::Approved),
            "rejected" => Ok(Self::Rejected),
            "auto-rejected" => Ok(Self::AutoRejected),
            _ => Err(RequestError::BadState),
        }
    }
}

/// A single request from an admin client.
#[derive(Debug, PartialEq, Eq)]
pub enum AdminRequest {
    /// List devices, optionally filtering by state.
    List {
        /// Admission state to include.
        state: Option<AdminState>,
    },
    /// Show a device.
    Show {
        /// Device AL MAC address.
        al_mac: MacAddr,
    },
    /// Approve a device with a profile and optional label.
    Approve {
        /// Device AL MAC address.
        al_mac: MacAddr,
        /// Requested profile name.
        profile: String,
        /// Optional device label.
        name: Option<String>,
    },
    /// Reject a device.
    Reject {
        /// Device AL MAC address.
        al_mac: MacAddr,
    },
    /// Revoke a device's approval.
    Revoke {
        /// Device AL MAC address.
        al_mac: MacAddr,
    },
    /// Forget a device.
    Forget {
        /// Device AL MAC address.
        al_mac: MacAddr,
    },
    /// List available profiles.
    Profiles,
}

/// One device in a show or list reply.
#[derive(Debug, PartialEq, Eq)]
pub struct DeviceRow {
    /// Device AL MAC address.
    pub al_mac: MacAddr,
    /// Device admission state.
    pub state: AdminState,
    /// Optional profile name. On the wire, `-` means absence and `%2D` means a
    /// profile named `-` (0014 D16, erratum E7).
    pub profile: Option<String>,
    /// Optional device label.
    pub name: Option<String>,
}

/// The result of a successful admission operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The operation changed admission state.
    Changed {
        /// Whether passphrases must rotate after a revoke.
        rotate: bool,
        /// Whether the directory flush succeeded after the rename.
        durable: bool,
    },
    /// The device was already approved.
    AlreadyApproved,
    /// The device was already rejected.
    AlreadyRejected,
}

/// A controller error reported to the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    /// The request was invalid.
    BadRequest,
    /// The client is unauthorized.
    Forbidden,
    /// The device was not found.
    UnknownDevice,
    /// The profile was not found.
    UnknownProfile,
    /// The requested transition is invalid for the current state.
    InvalidTransition,
    /// The device table is full.
    Full,
    /// Another operation is in progress.
    Busy,
    /// The configuration changed on disk.
    ChangedOnDisk,
    /// The configuration would exceed its size limit.
    TooLarge,
    /// Saving failed.
    SaveFailed,
    /// Saving failed and the change remains in force in memory.
    SaveFailedInForce,
    /// An internal error occurred.
    Internal,
}

impl ErrorCode {
    const fn token(self) -> &'static str {
        match self {
            Self::BadRequest => "bad-request",
            Self::Forbidden => "forbidden",
            Self::UnknownDevice => "unknown-device",
            Self::UnknownProfile => "unknown-profile",
            Self::InvalidTransition => "invalid-transition",
            Self::Full => "full",
            Self::Busy => "busy",
            Self::ChangedOnDisk => "changed-on-disk",
            Self::TooLarge => "too-large",
            Self::SaveFailed => "save-failed",
            Self::SaveFailedInForce => "save-failed-in-force",
            Self::Internal => "internal",
        }
    }

    fn parse(token: &str) -> Result<Self, ReplyError> {
        match token {
            "bad-request" => Ok(Self::BadRequest),
            "forbidden" => Ok(Self::Forbidden),
            "unknown-device" => Ok(Self::UnknownDevice),
            "unknown-profile" => Ok(Self::UnknownProfile),
            "invalid-transition" => Ok(Self::InvalidTransition),
            "full" => Ok(Self::Full),
            "busy" => Ok(Self::Busy),
            "changed-on-disk" => Ok(Self::ChangedOnDisk),
            "too-large" => Ok(Self::TooLarge),
            "save-failed" => Ok(Self::SaveFailed),
            "save-failed-in-force" => Ok(Self::SaveFailedInForce),
            "internal" => Ok(Self::Internal),
            _ => Err(ReplyError::Malformed),
        }
    }
}

/// The controller's complete reply to a request.
#[derive(Debug, PartialEq, Eq)]
pub enum AdminReply {
    /// Device rows in reply order.
    Devices(Vec<DeviceRow>),
    /// Profile names in reply order.
    Profiles(Vec<String>),
    /// A successful admission operation.
    Done(Outcome),
    /// An unsuccessful operation.
    Error(ErrorCode),
}

/// A request decoding failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestError {
    /// The request exceeds the wire size limit.
    TooLong,
    /// The request lacks a single terminating newline or contains a carriage return.
    NoNewline,
    /// The request contains non-ASCII bytes.
    NotAscii,
    /// The protocol version is missing or unrecognized.
    BadVersion,
    /// The verb is unrecognized.
    UnknownVerb,
    /// The request has missing, extra, or empty tokens.
    WrongArgCount,
    /// The MAC address is invalid, zero or multicast (0014 D16, erratum E7).
    BadMac,
    /// The profile name is invalid.
    BadProfile,
    /// The device label is invalid.
    BadName,
    /// The admission state is unrecognized.
    BadState,
}

impl fmt::Display for RequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLong => "request is too long",
            Self::NoNewline => "invalid request line ending",
            Self::NotAscii => "request is not ASCII",
            Self::BadVersion => "invalid protocol version",
            Self::UnknownVerb => "unknown request verb",
            Self::WrongArgCount => "wrong number of arguments",
            Self::BadMac => "invalid MAC address",
            Self::BadProfile => "invalid profile name",
            Self::BadName => "invalid device label",
            Self::BadState => "invalid admission state",
        })
    }
}

impl std::error::Error for RequestError {}

/// A reply decoding failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyError {
    /// The reply exceeds the wire size limit.
    TooLong,
    /// The reply contains invalid UTF-8.
    NotUtf8,
    /// The protocol version is missing or unrecognized.
    BadVersion,
    /// The reply violates the wire grammar.
    Malformed,
}

impl fmt::Display for ReplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLong => "reply is too long",
            Self::NotUtf8 => "reply is not UTF-8",
            Self::BadVersion => "invalid protocol version",
            Self::Malformed => "malformed reply",
        })
    }
}

impl std::error::Error for ReplyError {}

/// Returns whether a profile name meets the wire length and character rules.
#[must_use]
pub fn is_valid_profile(name: &str) -> bool {
    (1..=MAX_PROFILE_LEN).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
}

/// Percent-encodes a device label, using uppercase hexadecimal digits.
///
/// A lone hyphen is escaped because it marks an absent label in a device row.
#[must_use]
pub fn encode_name(name: &str) -> String {
    if name == "-" {
        return "%2D".to_owned();
    }
    let mut token = String::with_capacity(name.len());
    for byte in name.bytes() {
        if byte.is_ascii_graphic() && byte != b'%' {
            token.push(char::from(byte));
        } else {
            let _ = write!(token, "%{byte:02X}");
        }
    }
    token
}

/// Decodes a percent-encoded device label.
///
/// # Errors
///
/// Returns [`RequestError::BadName`] for an invalid token, invalid UTF-8, or a
/// decoded label that is empty, too long, or contains control characters.
pub fn decode_name(token: &str) -> Result<String, RequestError> {
    let mut bytes = token.bytes();
    let mut decoded = Vec::with_capacity(token.len().min(MAX_NAME_LEN));
    while let Some(byte) = bytes.next() {
        if decoded.len() == MAX_NAME_LEN {
            return Err(RequestError::BadName);
        }
        let byte = match byte {
            b'%' => {
                let mut digit = || {
                    bytes
                        .next()
                        .and_then(|byte| char::from(byte).to_digit(16))
                        .ok_or(RequestError::BadName)
                };
                u8::try_from(digit()? * 16 + digit()?).map_err(|_| RequestError::BadName)?
            }
            byte if byte.is_ascii_graphic() => byte,
            _ => return Err(RequestError::BadName),
        };
        decoded.push(byte);
    }
    let name = String::from_utf8(decoded).map_err(|_| RequestError::BadName)?;
    if name.is_empty() || name.chars().any(char::is_control) {
        return Err(RequestError::BadName);
    }
    Ok(name)
}

/// Encodes a request as one newline-terminated line.
///
/// Profile names and device labels supplied by the caller must meet the wire rules.
#[must_use]
pub fn encode_request(request: &AdminRequest) -> String {
    let mut line = format!("{PROTOCOL} ");
    match request {
        AdminRequest::List { state } => {
            line.push_str("list");
            if let Some(state) = state {
                let _ = write!(line, " {}", state.token());
            }
        }
        AdminRequest::Show { al_mac } => {
            let _ = write!(line, "show {al_mac}");
        }
        AdminRequest::Approve {
            al_mac,
            profile,
            name,
        } => {
            let _ = write!(line, "approve {al_mac} {profile}");
            if let Some(name) = name {
                let _ = write!(line, " {}", encode_name(name));
            }
        }
        AdminRequest::Reject { al_mac } => {
            let _ = write!(line, "reject {al_mac}");
        }
        AdminRequest::Revoke { al_mac } => {
            let _ = write!(line, "revoke {al_mac}");
        }
        AdminRequest::Forget { al_mac } => {
            let _ = write!(line, "forget {al_mac}");
        }
        AdminRequest::Profiles => line.push_str("profiles"),
    }
    line.push('\n');
    line
}

/// Decodes one complete admin request line.
///
/// MAC arguments must be nonzero unicast addresses (0014 D16, erratum E7).
///
/// # Errors
///
/// Returns a [`RequestError`] if the size, framing, version, verb, argument
/// count, or an argument violates the wire rules.
pub fn decode_request(line: &[u8]) -> Result<AdminRequest, RequestError> {
    if line.len() > MAX_REQUEST_LEN {
        return Err(RequestError::TooLong);
    }
    if !line.is_ascii() {
        return Err(RequestError::NotAscii);
    }
    let body = line.strip_suffix(b"\n").ok_or(RequestError::NoNewline)?;
    if body.iter().any(|byte| matches!(byte, b'\n' | b'\r')) {
        return Err(RequestError::NoNewline);
    }
    let body = str::from_utf8(body).map_err(|_| RequestError::NotAscii)?;
    let mut tokens = body.split(' ');
    if tokens.next() != Some(PROTOCOL) {
        return Err(RequestError::BadVersion);
    }
    let verb = tokens.next().ok_or(RequestError::WrongArgCount)?;
    let args: Vec<_> = tokens.collect();
    match (verb, args.as_slice()) {
        ("list", []) => Ok(AdminRequest::List { state: None }),
        ("list", [state]) if !state.is_empty() => Ok(AdminRequest::List {
            state: Some(AdminState::parse(state)?),
        }),
        ("approve", [mac, profile] | [mac, profile, _]) if !args.contains(&"") => {
            let al_mac = parse_request_mac(mac)?;
            if !is_valid_profile(profile) {
                return Err(RequestError::BadProfile);
            }
            let name = args.get(2).map(|token| decode_name(token)).transpose()?;
            Ok(AdminRequest::Approve {
                al_mac,
                profile: (*profile).to_owned(),
                name,
            })
        }
        ("show" | "reject" | "revoke" | "forget", [mac]) if !mac.is_empty() => {
            let al_mac = parse_request_mac(mac)?;
            Ok(match verb {
                "show" => AdminRequest::Show { al_mac },
                "reject" => AdminRequest::Reject { al_mac },
                "revoke" => AdminRequest::Revoke { al_mac },
                _ => AdminRequest::Forget { al_mac },
            })
        }
        ("profiles", []) => Ok(AdminRequest::Profiles),
        ("" | "list" | "approve" | "show" | "reject" | "revoke" | "forget" | "profiles", _) => {
            Err(RequestError::WrongArgCount)
        }
        _ => Err(RequestError::UnknownVerb),
    }
}

fn parse_request_mac(token: &str) -> Result<MacAddr, RequestError> {
    let mac: MacAddr = token.parse().map_err(|_| RequestError::BadMac)?;
    if mac.is_zero() || mac.is_multicast() {
        return Err(RequestError::BadMac);
    }
    Ok(mac)
}

/// Encodes a complete reply. An oversized reply becomes `em-admin/1 err internal\n`.
///
/// Profile names and device labels supplied by the caller must meet the wire rules.
/// A device row uses `-` for an absent profile and `%2D` for a profile named `-`
/// (0014 D16, erratum E7).
#[must_use]
pub fn encode_reply(reply: &AdminReply) -> String {
    let mut wire = format!("{PROTOCOL} ");
    match reply {
        AdminReply::Devices(rows) => {
            wire.push_str("ok devices\n");
            for row in rows {
                let profile = match row.profile.as_deref() {
                    Some("-") => "%2D",
                    Some(profile) => profile,
                    None => "-",
                };
                let name = row
                    .name
                    .as_deref()
                    .map_or_else(|| "-".to_owned(), encode_name);
                let _ = writeln!(
                    wire,
                    "device {} {} {profile} {name}",
                    row.al_mac,
                    row.state.token()
                );
                if wire.len() > MAX_REPLY_LEN {
                    break;
                }
            }
        }
        AdminReply::Profiles(profiles) => {
            wire.push_str("ok profiles\n");
            for profile in profiles {
                let _ = writeln!(wire, "profile {profile}");
                if wire.len() > MAX_REPLY_LEN {
                    break;
                }
            }
        }
        AdminReply::Done(Outcome::Changed { rotate, durable }) => {
            wire.push_str("ok changed");
            if *rotate {
                wire.push_str(" rotate");
            }
            if !durable {
                wire.push_str(" not-durable");
            }
            wire.push('\n');
        }
        AdminReply::Done(Outcome::AlreadyApproved) => wire.push_str("ok already-approved\n"),
        AdminReply::Done(Outcome::AlreadyRejected) => wire.push_str("ok already-rejected\n"),
        AdminReply::Error(code) => {
            let _ = writeln!(wire, "err {}", code.token());
        }
    }
    if wire.len() > MAX_REPLY_LEN {
        return format!("{PROTOCOL} err internal\n");
    }
    wire
}

/// Decodes a complete reply, including its final newline.
///
/// In a device row, `-` means an absent profile and `%2D` means a profile named
/// `-`. Other profile tokens must meet the profile name rules (0014 D16, erratum E7).
///
/// # Errors
///
/// Returns a [`ReplyError`] if the reply is too long, has invalid UTF-8 or an
/// unrecognized version, or violates the wire grammar.
pub fn decode_reply(bytes: &[u8]) -> Result<AdminReply, ReplyError> {
    if bytes.len() > MAX_REPLY_LEN {
        return Err(ReplyError::TooLong);
    }
    let wire = str::from_utf8(bytes).map_err(|_| ReplyError::NotUtf8)?;
    let version = wire.split([' ', '\n']).next();
    if version != Some(PROTOCOL) {
        return Err(ReplyError::BadVersion);
    }
    let wire = wire.strip_suffix('\n').ok_or(ReplyError::Malformed)?;
    let mut lines = wire.split('\n');
    let header = lines.next().ok_or(ReplyError::Malformed)?;
    let header = header.strip_prefix(PROTOCOL).ok_or(ReplyError::Malformed)?;
    match header {
        " ok devices" => lines
            .map(decode_device)
            .collect::<Result<_, _>>()
            .map(AdminReply::Devices),
        " ok profiles" => lines
            .map(decode_profile)
            .collect::<Result<_, _>>()
            .map(AdminReply::Profiles),
        _ if lines.next().is_none() => decode_terminal_reply(header),
        _ => Err(ReplyError::Malformed),
    }
}

fn decode_device(line: &str) -> Result<DeviceRow, ReplyError> {
    let mut tokens = line.split(' ');
    let (Some("device"), Some(mac), Some(state), Some(profile), Some(name), None) = (
        tokens.next(),
        tokens.next(),
        tokens.next(),
        tokens.next(),
        tokens.next(),
        tokens.next(),
    ) else {
        return Err(ReplyError::Malformed);
    };
    let al_mac = mac.parse().map_err(|_| ReplyError::Malformed)?;
    let state = AdminState::parse(state).map_err(|_| ReplyError::Malformed)?;
    let profile = match profile {
        "-" => None,
        "%2D" => Some("-".to_owned()),
        profile if is_valid_profile(profile) => Some(profile.to_owned()),
        _ => return Err(ReplyError::Malformed),
    };
    let name = match name {
        "-" => None,
        name => Some(decode_name(name).map_err(|_| ReplyError::Malformed)?),
    };
    Ok(DeviceRow {
        al_mac,
        state,
        profile,
        name,
    })
}

fn decode_profile(line: &str) -> Result<String, ReplyError> {
    let profile = line.strip_prefix("profile ").ok_or(ReplyError::Malformed)?;
    if !is_valid_profile(profile) {
        return Err(ReplyError::Malformed);
    }
    Ok(profile.to_owned())
}

fn decode_terminal_reply(header: &str) -> Result<AdminReply, ReplyError> {
    let outcome = match header {
        " ok already-approved" => Outcome::AlreadyApproved,
        " ok already-rejected" => Outcome::AlreadyRejected,
        " ok changed"
        | " ok changed rotate"
        | " ok changed not-durable"
        | " ok changed rotate not-durable" => Outcome::Changed {
            rotate: header.contains(" rotate"),
            durable: !header.ends_with(" not-durable"),
        },
        _ => {
            let code = header.strip_prefix(" err ").ok_or(ReplyError::Malformed)?;
            return ErrorCode::parse(code).map(AdminReply::Error);
        }
    };
    Ok(AdminReply::Done(outcome))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: MacAddr = MacAddr::new([2, 0, 0, 0, 0, 1]);

    #[test]
    fn request_round_trips() {
        let requests = [
            AdminRequest::List { state: None },
            AdminRequest::Show { al_mac: MAC },
            AdminRequest::Approve {
                al_mac: MAC,
                profile: "Office_5.0-GHz".to_owned(),
                name: None,
            },
            AdminRequest::Approve {
                al_mac: MAC,
                profile: "-".to_owned(),
                name: Some("Hall café %".to_owned()),
            },
            AdminRequest::Reject { al_mac: MAC },
            AdminRequest::Revoke { al_mac: MAC },
            AdminRequest::Forget { al_mac: MAC },
            AdminRequest::Profiles,
        ];
        for request in requests {
            assert_eq!(
                decode_request(encode_request(&request).as_bytes()),
                Ok(request)
            );
        }
        for (state, token) in [
            (AdminState::Discovered, "discovered"),
            (AdminState::Approved, "approved"),
            (AdminState::Rejected, "rejected"),
            (AdminState::AutoRejected, "auto-rejected"),
        ] {
            let request = AdminRequest::List { state: Some(state) };
            let line = format!("em-admin/1 list {token}\n");
            assert_eq!(encode_request(&request), line);
            assert_eq!(decode_request(line.as_bytes()), Ok(request));
        }
    }

    #[test]
    fn request_length_is_checked_before_framing_or_content() {
        // Valid fields cannot fill 512 bytes, so check that parsing reaches the verb.
        let mut at_limit = format!("em-admin/1 {}\n", "x".repeat(MAX_REQUEST_LEN - 12));
        assert_eq!(at_limit.len(), MAX_REQUEST_LEN);
        assert_eq!(
            decode_request(at_limit.as_bytes()),
            Err(RequestError::UnknownVerb)
        );
        at_limit.push('x');
        assert_eq!(
            decode_request(at_limit.as_bytes()),
            Err(RequestError::TooLong)
        );
    }

    #[test]
    fn request_errors_follow_wire_validation_order() {
        use RequestError::{
            BadMac, BadName, BadProfile, BadState, BadVersion, NoNewline, NotAscii, UnknownVerb,
            WrongArgCount,
        };
        let cases: &[(&[u8], RequestError)] = &[
            (b"em-admin/1 profiles", NoNewline),
            (b"em-admin/1 profiles\r", NoNewline),
            (b"em-admin/1 profiles\r\n", NoNewline),
            (b"em-admin/1 profiles\n\n", NoNewline),
            (b"em-admin/1 appro\rve\n", NoNewline),
            (b"em-admin/1 \xff", NotAscii),
            (b"em-admin/1  profiles\n", WrongArgCount),
            (b"em-admin/1 list  approved\n", WrongArgCount),
            (b"em-admin/1 list \n", WrongArgCount),
            (b"em-admin/1 approve invalid  name\n", WrongArgCount),
            (b" em-admin/1 profiles\n", BadVersion),
            (b"em-admin/2 profiles\n", BadVersion),
            (b"em-admin/1 help  \n", UnknownVerb),
            (b"em-admin/1 profiles extra\n", WrongArgCount),
            (b"em-admin/1 show\n", WrongArgCount),
            (b"em-admin/1 show invalid extra\n", WrongArgCount),
            (b"em-admin/1 show invalid\n", BadMac),
            (b"em-admin/1 show 00:00:00:00:00:00\n", BadMac),
            (b"em-admin/1 reject 01:00:5e:00:00:01\n", BadMac),
            (b"em-admin/1 revoke 01:00:5e:00:00:01\n", BadMac),
            (b"em-admin/1 forget 00:00:00:00:00:00\n", BadMac),
            (b"em-admin/1 approve 00:00:00:00:00:00 guest\n", BadMac),
            (b"em-admin/1 approve 01:00:5e:00:00:01 guest\n", BadMac),
            (
                b"em-admin/1 approve 020000000001 bad/profile %\n",
                BadProfile,
            ),
            (b"em-admin/1 approve 020000000001 guest %\n", BadName),
            (b"em-admin/1 list pending\n", BadState),
        ];
        for &(input, expected) in cases {
            assert_eq!(
                decode_request(input),
                Err(expected),
                "input: {}",
                String::from_utf8_lossy(input)
            );
        }
    }

    #[test]
    fn mac_encoding_is_canonical() {
        for mac in ["AA:BB:CC:DD:EE:FF", "AABBCCDDEEFF"] {
            let line = format!("em-admin/1 show {mac}\n");
            let request = decode_request(line.as_bytes()).unwrap();
            assert_eq!(
                encode_request(&request),
                "em-admin/1 show aa:bb:cc:dd:ee:ff\n"
            );
        }
    }

    #[test]
    fn profile_rules() {
        for valid in ["A-z_0.9", "-", &"x".repeat(32)] {
            assert!(is_valid_profile(valid));
        }
        for invalid in ["", "x/y", "é", "two words", &"x".repeat(33)] {
            assert!(!is_valid_profile(invalid));
        }
    }

    #[test]
    fn name_rules() {
        let text = "Hall café %";
        assert_eq!(encode_name(text), "Hall%20caf%C3%A9%20%25");
        assert_eq!(decode_name("Hall%20caf%c3%a9%20%25").unwrap(), text);
        assert_eq!(encode_name("a-b"), "a-b");
        assert_eq!(encode_name("-"), "%2D");
        let max = "é".repeat(32);
        assert_eq!(decode_name(&encode_name(&max)), Ok(max));
        let too_long = format!("{}x", "é".repeat(32));
        assert_eq!(
            decode_name(&encode_name(&too_long)),
            Err(RequestError::BadName)
        );
        for invalid in [
            "",
            "%",
            "%G1",
            "%4",
            "%0A",
            "%C2%85",
            "%FF",
            "raw space",
            "é",
        ] {
            assert_eq!(decode_name(invalid), Err(RequestError::BadName));
        }
    }

    #[test]
    fn list_reply_round_trips() {
        for (reply, wire) in [
            (AdminReply::Devices(vec![]), "em-admin/1 ok devices\n"),
            (AdminReply::Profiles(vec![]), "em-admin/1 ok profiles\n"),
            (
                AdminReply::Devices(vec![
                    DeviceRow {
                        al_mac: MAC,
                        state: AdminState::Approved,
                        profile: Some("guest".to_owned()),
                        name: Some("-".to_owned()),
                    },
                    DeviceRow {
                        al_mac: MAC,
                        state: AdminState::Discovered,
                        profile: None,
                        name: None,
                    },
                ]),
                concat!(
                    "em-admin/1 ok devices\n",
                    "device 02:00:00:00:00:01 approved guest %2D\n",
                    "device 02:00:00:00:00:01 discovered - -\n"
                ),
            ),
            (
                AdminReply::Profiles(vec!["guest".to_owned(), "Home_5GHz".to_owned()]),
                "em-admin/1 ok profiles\nprofile guest\nprofile Home_5GHz\n",
            ),
        ] {
            assert_eq!(encode_reply(&reply), wire);
            assert_eq!(decode_reply(wire.as_bytes()), Ok(reply));
        }
    }

    #[test]
    fn device_reply_distinguishes_hyphen_profile_from_absence() {
        let with_profile = AdminReply::Devices(vec![DeviceRow {
            al_mac: MAC,
            state: AdminState::Approved,
            profile: Some("-".to_owned()),
            name: None,
        }]);
        let without_profile = AdminReply::Devices(vec![DeviceRow {
            al_mac: MAC,
            state: AdminState::Approved,
            profile: None,
            name: None,
        }]);
        let with_profile_wire = encode_reply(&with_profile);
        let without_profile_wire = encode_reply(&without_profile);
        assert_ne!(with_profile_wire, without_profile_wire);
        assert_eq!(
            with_profile_wire,
            "em-admin/1 ok devices\ndevice 02:00:00:00:00:01 approved %2D -\n"
        );
        assert_eq!(decode_reply(with_profile_wire.as_bytes()), Ok(with_profile));
        assert_eq!(
            decode_reply(without_profile_wire.as_bytes()),
            Ok(without_profile)
        );
    }

    #[test]
    fn outcome_reply_round_trips() {
        for (outcome, suffix) in [
            (
                Outcome::Changed {
                    rotate: false,
                    durable: true,
                },
                "changed",
            ),
            (
                Outcome::Changed {
                    rotate: true,
                    durable: true,
                },
                "changed rotate",
            ),
            (
                Outcome::Changed {
                    rotate: false,
                    durable: false,
                },
                "changed not-durable",
            ),
            (
                Outcome::Changed {
                    rotate: true,
                    durable: false,
                },
                "changed rotate not-durable",
            ),
            (Outcome::AlreadyApproved, "already-approved"),
            (Outcome::AlreadyRejected, "already-rejected"),
        ] {
            let reply = AdminReply::Done(outcome);
            let wire = format!("em-admin/1 ok {suffix}\n");
            assert_eq!(encode_reply(&reply), wire);
            assert_eq!(decode_reply(wire.as_bytes()), Ok(reply));
        }
    }

    #[test]
    fn error_reply_round_trips() {
        for (code, token) in [
            (ErrorCode::BadRequest, "bad-request"),
            (ErrorCode::Forbidden, "forbidden"),
            (ErrorCode::UnknownDevice, "unknown-device"),
            (ErrorCode::UnknownProfile, "unknown-profile"),
            (ErrorCode::InvalidTransition, "invalid-transition"),
            (ErrorCode::Full, "full"),
            (ErrorCode::Busy, "busy"),
            (ErrorCode::ChangedOnDisk, "changed-on-disk"),
            (ErrorCode::TooLarge, "too-large"),
            (ErrorCode::SaveFailed, "save-failed"),
            (ErrorCode::SaveFailedInForce, "save-failed-in-force"),
            (ErrorCode::Internal, "internal"),
        ] {
            let reply = AdminReply::Error(code);
            let wire = format!("em-admin/1 err {token}\n");
            assert_eq!(encode_reply(&reply), wire);
            assert_eq!(decode_reply(wire.as_bytes()), Ok(reply));
        }
    }

    #[test]
    fn reply_size_limit() {
        let header = "em-admin/1 ok profiles\n";
        let long_row = "profile p1234567\n";
        let row_overhead = "profile \n".len();
        let count = (MAX_REPLY_LEN - header.len() - row_overhead - 1) / long_row.len();
        let last_len = MAX_REPLY_LEN - header.len() - count * long_row.len() - row_overhead;
        let profiles = (0..count)
            .map(|_| "p1234567".to_owned())
            .chain(std::iter::once("a".repeat(last_len)))
            .collect();
        let mut reply = AdminReply::Profiles(profiles);
        let mut wire = encode_reply(&reply);
        assert_eq!(wire.len(), MAX_REPLY_LEN);
        assert_eq!(decode_reply(wire.as_bytes()).as_ref(), Ok(&reply));
        wire.push('x');
        assert_eq!(decode_reply(wire.as_bytes()), Err(ReplyError::TooLong));

        let AdminReply::Profiles(profiles) = &mut reply else {
            unreachable!();
        };
        profiles.push("x".to_owned());
        assert_eq!(encode_reply(&reply), "em-admin/1 err internal\n");
    }

    #[test]
    fn reply_rejects_invalid_version_and_framing() {
        assert_eq!(decode_reply(b"em-admin/1 \xff"), Err(ReplyError::NotUtf8));
        assert_eq!(
            decode_reply(b"em-admin/2 ok changed"),
            Err(ReplyError::BadVersion)
        );
        for wire in [
            "em-admin/1 ok changed",
            "em-admin/1 ok changed\nprofile guest\n",
            "em-admin/1 ok changed not-durable rotate\n",
            "em-admin/1 ok changed  rotate\n",
            "em-admin/1 ok changed\r\n",
            "em-admin/1 err internal\n\n",
            "em-admin/1 err unknown\n",
            "em-admin/1 ok unknown\n",
            "em-admin/1 ok profiles\nprofile bad/name\n",
            "em-admin/1 ok profiles\nprofile guest \n",
            "em-admin/1 ok devices\ndevice bad approved guest -\n",
            "em-admin/1 ok devices\ndevice 000000000000 pending guest -\n",
            "em-admin/1 ok devices\ndevice 000000000000 approved  -\n",
            "em-admin/1 ok devices\ndevice 000000000000 approved %2d -\n",
            "em-admin/1 ok devices\ndevice 000000000000 approved guest %0A\n",
            "em-admin/1 ok devices\ndevice 000000000000 approved guest \n",
        ] {
            assert_eq!(decode_reply(wire.as_bytes()), Err(ReplyError::Malformed));
        }
    }
}
