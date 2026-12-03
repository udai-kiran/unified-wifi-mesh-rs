// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeSet;
use std::fmt;

use em_dm::{HaulType, MacAddr, NetworkSsidInfo};
use serde::Deserialize;
use serde_json::value::RawValue;

use crate::{CONFIG_KEY, JsonObject};

/// Radio band named in a device profile (0014 D3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Band {
    /// 2.4 GHz.
    Ghz2_4,
    /// 5 GHz.
    Ghz5,
    /// 6 GHz.
    Ghz6,
}

impl Band {
    fn key(self) -> &'static str {
        match self {
            Self::Ghz2_4 => "2.4",
            Self::Ghz5 => "5",
            Self::Ghz6 => "6",
        }
    }

    fn from_key(key: &str) -> Option<Self> {
        match key {
            "2.4" => Some(Self::Ghz2_4),
            "5" => Some(Self::Ghz5),
            "6" => Some(Self::Ghz6),
            _ => None,
        }
    }
}

/// Ordered SSID row selections for a device's radios.
#[derive(Debug, Default)]
pub struct DeviceProfile {
    rows: [Vec<usize>; 3],
}

impl DeviceProfile {
    /// Return indexes into [`crate::ResetConfig::networks`] in profile order.
    #[must_use]
    pub fn rows(&self, band: Band) -> &[usize] {
        &self.rows[band as usize]
    }
}

/// A durable admission decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceState {
    /// Admitted with a configured device profile.
    Approved,
    /// Rejected by an administrator.
    Rejected,
    /// Rejected automatically.
    AutoRejected,
}

/// A device's durable admission record.
#[derive(Debug)]
pub struct DeviceEntry {
    /// The device's AL MAC.
    pub al_mac: MacAddr,
    /// Optional administrator-supplied display name.
    pub name: Option<String>,
    /// The recorded admission decision.
    pub state: DeviceState,
    /// Index into [`Policy::profiles`] for an approved device.
    pub profile: Option<usize>,
}

/// Admission settings from the reset file.
#[derive(Debug, PartialEq, Eq)]
pub struct Admission {
    /// Number of seconds before discovery expires.
    pub discovery_timeout_secs: u64,
    /// Maximum number of automatically rejected devices.
    pub auto_rejected_capacity: u16,
    /// Whether the reset file is shared with the upstream controller.
    pub shared_with_upstream: bool,
    /// Optional administrator user ID.
    pub admin_uid: Option<u32>,
    /// Optional administrator group name.
    pub admin_group: Option<String>,
}

impl Default for Admission {
    fn default() -> Self {
        Self {
            discovery_timeout_secs: 86_400,
            auto_rejected_capacity: 64,
            shared_with_upstream: true,
            admin_uid: None,
            admin_group: None,
        }
    }
}

/// Decoded version 1 controller policy (0014 D3 and D4).
pub struct Policy {
    /// Opaque JSON for the base MAC resolver.
    pub base_mac: Option<Box<RawValue>>,
    /// Named device profiles in file order.
    pub profiles: Vec<(String, DeviceProfile)>,
    /// Durable admission records in file order.
    pub devices: Vec<DeviceEntry>,
    /// Admission settings with defaults applied.
    pub admission: Admission,
}

impl fmt::Debug for Policy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Policy")
            .field("base_mac", &self.base_mac.as_ref().map(|_| "<opaque JSON>"))
            .field("profiles", &self.profiles)
            .field("devices", &self.devices)
            .field("admission", &self.admission)
            .finish()
    }
}

impl Policy {
    /// Find a profile by an exact name, returning its index and a reference.
    #[must_use]
    pub fn profile(&self, name: &str) -> Option<(usize, &DeviceProfile)> {
        self.profiles
            .iter()
            .enumerate()
            .find_map(|(index, (key, profile))| (key == name).then_some((index, profile)))
    }
}

/// A policy validation failure at a specific JSON path.
#[derive(Debug)]
pub struct PolicyError {
    /// Location of the failure, rooted at `em-rs:Config`.
    pub path: String,
    /// Why the section was rejected.
    pub problem: PolicyProblem,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.problem)
    }
}

impl std::error::Error for PolicyError {}

/// A policy validation failure without input values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyProblem {
    /// A value has the wrong JSON type.
    WrongType {
        /// The required JSON type.
        expected: &'static str,
    },
    /// A required field is absent.
    Missing,
    /// The object contains an unrecognized field.
    UnknownField,
    /// The object repeats a JSON key.
    DuplicateKey,
    /// The schema version is unsupported.
    UnsupportedVersion,
    /// A profile, device or group name violates its format.
    InvalidName,
    /// A profile uses an unrecognized band.
    UnknownBand,
    /// The reference matches no SSID row.
    UnknownSsid,
    /// The reference matches more than one SSID row.
    AmbiguousSsid,
    /// The row lacks exactly one canonical haul type.
    NotSingleHaul,
    /// The row does not list the selected band.
    BandNotListed,
    /// The row uses an unrecognized authentication type.
    InvalidAuthType,
    /// Effective authentication requires a passphrase.
    MissingPassphrase,
    /// The passphrase violates the WPA format.
    InvalidPassphrase,
    /// The band list names a row twice.
    RepeatedRow,
    /// The band list selects two rows with the same haul.
    RepeatedHaul,
    /// The profiles lack an enabled PSK fronthaul on 2.4 or 5 GHz.
    NoPskFronthaul,
    /// The device key is not a valid unicast, nonzero AL MAC.
    InvalidAlMac,
    /// Different keys identify the same AL MAC.
    DuplicateAlMac,
    /// The device state is unrecognized.
    InvalidState,
    /// A rejected device specifies a profile.
    ProfileNotAllowed,
    /// The device references an undefined profile.
    UnknownProfile,
    /// The combined approved and rejected device limit was exceeded.
    TooManyDevices {
        /// Maximum number of approved and rejected devices combined.
        capacity: usize,
    },
    /// The automatically rejected device limit was exceeded.
    TooManyAutoRejected {
        /// Maximum number of automatically rejected devices.
        capacity: u16,
    },
    /// An integer falls outside the supported inclusive range.
    OutOfRange {
        /// Lower bound.
        min: u64,
        /// Upper bound.
        max: u64,
    },
    /// Vendor manifests were supplied before vendor admission is supported.
    VendorManifestsNotEmpty,
}

impl fmt::Display for PolicyProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::WrongType { expected } => return write!(f, "expected {expected}"),
            Self::Missing => "missing required field",
            Self::UnknownField => "unknown field",
            Self::DuplicateKey => "duplicate key",
            Self::UnsupportedVersion => "unsupported version",
            Self::InvalidName => "invalid name",
            Self::UnknownBand => "unknown band",
            Self::UnknownSsid => "unknown SSID",
            Self::AmbiguousSsid => "ambiguous SSID",
            Self::NotSingleHaul => "row must have exactly one canonical haul type",
            Self::BandNotListed => "band is not listed on the row",
            Self::InvalidAuthType => "invalid authentication type",
            Self::MissingPassphrase => "missing required passphrase",
            Self::InvalidPassphrase => {
                "passphrase must be 8 to 63 printable ASCII characters or 64 hex digits"
            }
            Self::RepeatedRow => "repeated SSID row",
            Self::RepeatedHaul => "repeated haul type",
            Self::NoPskFronthaul => "missing enabled PSK fronthaul on 2.4 or 5 GHz",
            Self::InvalidAlMac => "invalid AL MAC",
            Self::DuplicateAlMac => "duplicate AL MAC",
            Self::InvalidState => "invalid device state",
            Self::ProfileNotAllowed => "profile is only allowed for approved devices",
            Self::UnknownProfile => "unknown device profile",
            Self::TooManyDevices { .. } => "too many approved or rejected devices",
            Self::TooManyAutoRejected { .. } => "too many automatically rejected devices",
            Self::OutOfRange { .. } => "integer outside the allowed range",
            Self::VendorManifestsNotEmpty => "vendor manifests must be empty",
        };
        f.write_str(message)
    }
}

use PolicyProblem::{
    AmbiguousSsid, BandNotListed, DuplicateAlMac, DuplicateKey, InvalidAlMac, InvalidAuthType,
    InvalidName, InvalidPassphrase, InvalidState, Missing, MissingPassphrase, NoPskFronthaul,
    NotSingleHaul, OutOfRange, ProfileNotAllowed, RepeatedHaul, RepeatedRow, TooManyAutoRejected,
    TooManyDevices, UnknownBand, UnknownField, UnknownProfile, UnknownSsid, UnsupportedVersion,
    VendorManifestsNotEmpty, WrongType,
};

fn error(path: impl Into<String>, problem: PolicyProblem) -> PolicyError {
    PolicyError {
        path: path.into(),
        problem,
    }
}

fn parse<'a, T: Deserialize<'a>>(
    raw: &'a str,
    path: &str,
    expected: &'static str,
) -> Result<T, PolicyError> {
    // serde_json's diagnostics may include values. Report only the expected type.
    serde_json::from_str(raw).map_err(|_| error(path, WrongType { expected }))
}

fn required<'a>(value: Option<&'a RawValue>, path: &str) -> Result<&'a RawValue, PolicyError> {
    value.ok_or_else(|| error(path, Missing))
}

fn key_segment(key: impl fmt::Display) -> String {
    format!(r#"["{key}"]"#)
}

fn members<'a>(
    raw: &'a str,
    path: &str,
    segment: impl Fn(&str) -> Option<String>,
) -> Result<Vec<(String, &'a RawValue)>, PolicyError> {
    let object: JsonObject<'_> = parse(raw, path, "an object")?;
    let mut seen = BTreeSet::new();
    for (index, (key, _)) in object.0.iter().enumerate() {
        if !seen.insert(key.as_str()) {
            let suffix = segment(key).unwrap_or_else(|| format!("[#{index}]"));
            return Err(error(format!("{path}{suffix}"), DuplicateKey));
        }
    }
    Ok(object.0)
}

fn fields<'a, const N: usize>(
    raw: &'a str,
    path: &str,
    names: [&str; N],
) -> Result<[Option<&'a RawValue>; N], PolicyError> {
    let object = members(raw, path, |key| {
        names.contains(&key).then(|| format!(".{key}"))
    })?;
    let mut values = [None; N];
    for (index, (key, value)) in object.into_iter().enumerate() {
        let field = names
            .iter()
            .position(|name| *name == key)
            .ok_or_else(|| error(format!("{path}[#{index}]"), UnknownField))?;
        values[field] = Some(value);
    }
    Ok(values)
}

// Classify integers by JSON spelling so integers beyond Rust's numeric bounds
// still receive the version or range error. RawValue already verified JSON syntax.
fn integer(value: &RawValue, path: &str) -> Result<Option<u64>, PolicyError> {
    let raw = value.get();
    if !raw
        .strip_prefix('-')
        .unwrap_or(raw)
        .bytes()
        .all(|byte| byte.is_ascii_digit())
    {
        return Err(error(
            path,
            WrongType {
                expected: "an integer",
            },
        ));
    }
    Ok(if raw == "-0" {
        Some(0)
    } else {
        raw.parse().ok()
    })
}

fn bounded<T: TryFrom<u64>>(
    value: &RawValue,
    path: &str,
    min: u64,
    max: u64,
) -> Result<T, PolicyError> {
    integer(value, path)?
        .filter(|number| (min..=max).contains(number))
        .and_then(|number| T::try_from(number).ok())
        .ok_or_else(|| error(path, OutOfRange { min, max }))
}

pub(crate) fn decode_policy(
    section: &str,
    networks: &[Box<NetworkSsidInfo>],
    exact_hauls: &[Option<HaulType>],
) -> Result<Policy, PolicyError> {
    let [version, profiles, devices, admission, base_mac] = fields(
        section,
        CONFIG_KEY,
        [
            "version",
            "device_profiles",
            "devices",
            "admission",
            "base_mac",
        ],
    )?;
    let path = "em-rs:Config.version";
    if integer(required(version, path)?, path)? != Some(1) {
        return Err(error(path, UnsupportedVersion));
    }

    let path = "em-rs:Config.device_profiles";
    let profiles = decode_profiles(required(profiles, path)?, path, networks, exact_hauls)?;
    let admission = admission
        .map(decode_admission)
        .transpose()?
        .unwrap_or_default();
    let mut policy = Policy {
        base_mac: base_mac.map(ToOwned::to_owned),
        profiles,
        devices: Vec::new(),
        admission,
    };
    if let Some(devices) = devices {
        policy.devices = decode_devices(devices, &policy)?;
    }
    Ok(policy)
}

fn valid_profile_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}

fn decode_profiles(
    raw: &RawValue,
    path: &str,
    networks: &[Box<NetworkSsidInfo>],
    exact_hauls: &[Option<HaulType>],
) -> Result<Vec<(String, DeviceProfile)>, PolicyError> {
    let profiles = members(raw.get(), path, |key| {
        valid_profile_name(key).then(|| key_segment(key))
    })?;
    let mut decoded = Vec::with_capacity(profiles.len());
    let mut has_psk = false;
    for (index, (key, value)) in profiles.into_iter().enumerate() {
        if !valid_profile_name(&key) {
            return Err(error(format!("{path}[#{index}]"), InvalidName));
        }
        let profile_path = format!("{path}{}", key_segment(&key));
        let [bands] = fields(value.get(), &profile_path, ["bands"])?;
        let bands_path = format!("{profile_path}.bands");
        let raw = required(bands, &bands_path)?;
        let bands = members(raw.get(), &bands_path, |key| {
            Band::from_key(key).map(|band| key_segment(band.key()))
        })?;
        let mut profile = DeviceProfile::default();
        for (position, (key, list)) in bands.into_iter().enumerate() {
            let band = Band::from_key(&key)
                .ok_or_else(|| error(format!("{bands_path}[#{position}]"), UnknownBand))?;
            let band_path = format!("{bands_path}{}", key_segment(band.key()));
            let (rows, band_has_psk) = decode_band(list, &band_path, band, networks, exact_hauls)?;
            profile.rows[band as usize] = rows;
            has_psk |= band_has_psk;
        }
        decoded.push((key, profile));
    }
    if !has_psk {
        return Err(error(path, NoPskFronthaul));
    }
    Ok(decoded)
}

fn decode_band(
    list: &RawValue,
    path: &str,
    band: Band,
    networks: &[Box<NetworkSsidInfo>],
    exact_hauls: &[Option<HaulType>],
) -> Result<(Vec<usize>, bool), PolicyError> {
    let list: Vec<&RawValue> = parse(list.get(), path, "an array")?;
    let mut rows = Vec::new();
    let mut hauls = Vec::new();
    let mut has_psk = false;
    for (index, value) in list.into_iter().enumerate() {
        let row_path = format!("{path}[{index}]");
        let ssid: String = parse(value.get(), &row_path, "a string")?;
        let mut matching = networks
            .iter()
            .enumerate()
            .filter(|(_, row)| row.ssid.as_bytes() == ssid.as_bytes());
        let (index, row) = matching
            .next()
            .ok_or_else(|| error(&row_path, UnknownSsid))?;
        if matching.next().is_some() {
            return Err(error(row_path, AmbiguousSsid));
        }
        let haul = exact_hauls
            .get(index)
            .copied()
            .flatten()
            .ok_or_else(|| error(&row_path, NotSingleHaul))?;
        has_psk |= validate_row(row, haul, band, &row_path)?;
        if rows.contains(&index) {
            return Err(error(row_path, RepeatedRow));
        }
        if hauls.contains(&haul) {
            return Err(error(row_path, RepeatedHaul));
        }
        rows.push(index);
        hauls.push(haul);
    }
    Ok((rows, has_psk))
}

fn validate_row(
    row: &NetworkSsidInfo,
    haul: HaulType,
    band: Band,
    path: &str,
) -> Result<bool, PolicyError> {
    if !row
        .band
        .as_slice()
        .iter()
        .any(|listed| listed.as_bytes() == band.key().as_bytes())
    {
        return Err(error(path, BandNotListed));
    }
    let auth = row.auth_type.as_bytes();
    // 0014 D4 requires exact authentication and band names (em-core wsc.rs:518-540).
    // On 6 GHz the M2 builder upgrades Open, WPA2 and transition rows to SAE (wsc.rs:719-735).
    let psk = matches!(auth, b"WPA2 Personal" | b"WPA3 Transition");
    let passphrase_required = match auth {
        b"Enhanced Open" => false,
        b"Open" => band == Band::Ghz6,
        b"WPA2 Personal" | b"WPA3 Personal" | b"WPA3 Transition" => true,
        _ => return Err(error(path, InvalidAuthType)),
    };
    // The M2 builder rejects keys over 64 octets for all authentication types (wsc.rs:613).
    validate_passphrase(
        row.pass_phrase.expose().as_bytes(),
        passphrase_required,
        path,
    )?;
    // The M2 builder treats every non-backhaul BSS as fronthaul (wsc.rs:743-745).
    Ok(band != Band::Ghz6 && row.enable && haul != HaulType::BACKHAUL && psk)
}

fn validate_passphrase(passphrase: &[u8], required: bool, path: &str) -> Result<(), PolicyError> {
    match passphrase.len() {
        0 if required => Err(error(path, MissingPassphrase)),
        0 => Ok(()),
        8..=63 if passphrase.iter().all(|byte| (0x20..=0x7e).contains(byte)) => Ok(()),
        64 if passphrase.iter().all(u8::is_ascii_hexdigit) => Ok(()),
        _ => Err(error(path, InvalidPassphrase)),
    }
}

fn al_mac(key: &str) -> Option<MacAddr> {
    key.parse::<MacAddr>()
        .ok()
        .filter(|mac| !mac.is_zero() && !mac.is_multicast())
}

fn decode_devices(raw: &RawValue, policy: &Policy) -> Result<Vec<DeviceEntry>, PolicyError> {
    const PATH: &str = "em-rs:Config.devices";
    const CAPACITY: usize = 256;
    let devices = members(raw.get(), PATH, |key| al_mac(key).map(key_segment))?;
    let mut seen = BTreeSet::new();
    let mut decoded = Vec::new();
    let mut durable = 0;
    let mut auto_rejected = 0;
    let capacity = policy.admission.auto_rejected_capacity;
    for (index, (key, value)) in devices.into_iter().enumerate() {
        let mac = al_mac(&key).ok_or_else(|| error(format!("{PATH}[#{index}]"), InvalidAlMac))?;
        let path = format!("{PATH}{}", key_segment(mac));
        if !seen.insert(mac) {
            return Err(error(path, DuplicateAlMac));
        }
        let entry = decode_device(value, &path, mac, policy)?;
        match entry.state {
            DeviceState::AutoRejected => auto_rejected += 1,
            DeviceState::Approved | DeviceState::Rejected => durable += 1,
        }
        decoded.push(entry);
    }
    if durable > CAPACITY {
        return Err(error(PATH, TooManyDevices { capacity: CAPACITY }));
    }
    if auto_rejected > usize::from(capacity) {
        return Err(error(PATH, TooManyAutoRejected { capacity }));
    }
    Ok(decoded)
}

fn decode_device(
    raw: &RawValue,
    path: &str,
    mac: MacAddr,
    policy: &Policy,
) -> Result<DeviceEntry, PolicyError> {
    let [state, name, profile] = fields(raw.get(), path, ["state", "name", "device_profile"])?;
    let state_path = format!("{path}.state");
    let state: String = parse(required(state, &state_path)?.get(), &state_path, "a string")?;
    let state = match state.as_str() {
        "approved" => DeviceState::Approved,
        "rejected" => DeviceState::Rejected,
        "auto_rejected" => DeviceState::AutoRejected,
        _ => return Err(error(state_path, InvalidState)),
    };

    let name = name
        .map(|name| {
            let path = format!("{path}.name");
            let name: String = parse(name.get(), &path, "a string")?;
            if name.len() > 64 || name.chars().any(char::is_control) {
                return Err(error(path, InvalidName));
            }
            Ok(name)
        })
        .transpose()?;

    let profile_path = format!("{path}.device_profile");
    let profile = match (state, profile) {
        (DeviceState::Approved, profile) => {
            let name: String = parse(
                required(profile, &profile_path)?.get(),
                &profile_path,
                "a string",
            )?;
            Some(
                policy
                    .profile(&name)
                    .ok_or_else(|| error(profile_path, UnknownProfile))?
                    .0,
            )
        }
        (_, Some(_)) => return Err(error(profile_path, ProfileNotAllowed)),
        (_, None) => None,
    };
    Ok(DeviceEntry {
        al_mac: mac,
        name,
        state,
        profile,
    })
}

fn valid_group(group: &str) -> bool {
    let mut bytes = group.bytes();
    group.len() <= 32
        && bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte == b'_')
        && bytes
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"_-".contains(&byte))
}

fn decode_admission(raw: &RawValue) -> Result<Admission, PolicyError> {
    const PATH: &str = "em-rs:Config.admission";
    let [timeout, capacity, shared, uid, group, manifests] = fields(
        raw.get(),
        PATH,
        [
            "discovery_timeout_secs",
            "auto_rejected_capacity",
            "shared_with_upstream",
            "admin_uid",
            "admin_group",
            "vendor_manifests",
        ],
    )?;
    let mut admission = Admission::default();
    if let Some(timeout) = timeout {
        admission.discovery_timeout_secs = bounded(
            timeout,
            "em-rs:Config.admission.discovery_timeout_secs",
            60,
            2_592_000,
        )?;
    }
    if let Some(capacity) = capacity {
        let path = "em-rs:Config.admission.auto_rejected_capacity";
        admission.auto_rejected_capacity = bounded(capacity, path, 1, 256)?;
    }
    if let Some(shared) = shared {
        admission.shared_with_upstream = parse(
            shared.get(),
            "em-rs:Config.admission.shared_with_upstream",
            "a boolean",
        )?;
    }
    if let Some(uid) = uid {
        let path = "em-rs:Config.admission.admin_uid";
        let max = u64::from(u32::MAX);
        admission.admin_uid = Some(bounded(uid, path, 0, max)?);
    }
    if let Some(group) = group {
        let path = "em-rs:Config.admission.admin_group";
        let group: String = parse(group.get(), path, "a string")?;
        if !valid_group(&group) {
            return Err(error(path, InvalidName));
        }
        admission.admin_group = Some(group);
    }
    if let Some(manifests) = manifests {
        let path = "em-rs:Config.admission.vendor_manifests";
        let list: Vec<&RawValue> = parse(manifests.get(), path, "an array")?;
        if !list.is_empty() {
            return Err(error(path, VendorManifestsNotEmpty));
        }
    }
    Ok(admission)
}

#[cfg(test)]
mod tests;
