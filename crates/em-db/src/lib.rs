// SPDX-License-Identifier: Apache-2.0

//! Load the controller's reset-file SSID configuration (0013 D2).
//!
//! The returned records are boxed for the `em-dm` ownership boundary. They are in file order;
//! no table or persistence is involved. See the crate README for the pinned upstream behavior
//! and the deliberate differences at the configuration boundary.

use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::ops::Range;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use em_dm::model::network::MAX_NET_SSIDS;
use em_dm::{
    BoundedVec, CStrBytes, HaulType, MacAddr, NetId, NetworkSsidInfo, Secret, StringError,
};
use serde::Deserialize;
use serde::de::{MapAccess, Visitor};
use serde_json::value::RawValue;

mod policy;
mod save;

pub use policy::{
    Admission, Band, DeviceEntry, DeviceProfile, DeviceState, Policy, PolicyError, PolicyProblem,
};
pub use save::{
    DeviceRecord, LARGE_RESET_FILE_LEN, SpliceError, Spliced, WriteError, WriteOutcome,
    splice_devices, write_reset_file,
};

/// Maximum reset-file size in octets, including any initial UTF-8 BOM (0014 D4).
pub const MAX_RESET_FILE_LEN: usize = 65_536;

/// Maximum size of a sectioned reset file shared with upstream (0014 D2).
///
/// Upstream reads into a buffer that starts 64 octets into a 4096-octet stack buffer,
/// leaving 4031 octets for file contents and one for the terminating NUL
/// (`em_cmd_exec.cpp:54-76`, `em_base.h:421`, `em_cli.cpp:43-52`).
pub const MAX_SHARED_RESET_FILE_LEN: usize = 4031;

const CONFIG_KEY: &str = "em-rs:Config";

/// Why a reset-file field cannot be represented or has an invalid shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldProblem {
    /// A required field is absent.
    Missing,
    /// An exact member is duplicated or a case variant is present.
    Ambiguous,
    /// A field has a different JSON type from the one shown here.
    WrongType {
        /// The expected JSON type.
        expected: &'static str,
    },
    /// The required SSID list is empty.
    Empty,
    /// An array has more entries than the model can store.
    TooMany {
        /// The number of entries in the input.
        actual: usize,
        /// The number of entries supported by the model.
        capacity: usize,
    },
    /// A string exceeds its model bound or contains an embedded NUL.
    String(StringError),
    /// A mobility domain is not a supported MAC address.
    InvalidMobilityDomain,
    /// A VLAN ID is not an integer in the range 0 through 65535.
    InvalidVlanId,
}

impl fmt::Display for FieldProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("missing required field"),
            Self::Ambiguous => f.write_str("duplicate or case-variant member"),
            Self::WrongType { expected } => write!(f, "expected {expected}"),
            Self::Empty => f.write_str("must not be empty"),
            Self::TooMany { actual, capacity } => {
                write!(f, "{actual} entries exceed the capacity of {capacity}")
            }
            Self::String(error) => write!(f, "{error}"),
            Self::InvalidMobilityDomain => f.write_str("invalid mobility-domain MAC address"),
            Self::InvalidVlanId => f.write_str("expected an integer in the range 0..=65535"),
        }
    }
}

impl std::error::Error for FieldProblem {}

/// Failure to read or decode a reset file.
#[derive(Debug)]
pub enum ResetError {
    /// The reset file does not exist.
    MissingFile {
        /// Path that was requested.
        path: PathBuf,
        /// The underlying operating-system error.
        source: io::Error,
    },
    /// The reset file could not be read as UTF-8.
    ReadFile {
        /// Path that was requested.
        path: PathBuf,
        /// The underlying operating-system or UTF-8 error.
        source: io::Error,
    },
    /// The reset file exceeds the size limit.
    TooLarge {
        /// Maximum size in octets.
        limit: usize,
    },
    /// A reset file with a policy is not a regular file.
    NotRegularFile {
        /// Path that was requested.
        path: PathBuf,
    },
    /// A reset file with a policy grants permissions to its group or others.
    InsecureMode {
        /// Path that was requested.
        path: PathBuf,
        /// File mode reported by the operating system.
        mode: u32,
    },
    /// The configuration policy failed validation.
    Policy(PolicyError),
    /// The input is not valid JSON.
    Json(serde_json::Error),
    /// A field has an invalid value or does not fit the model.
    Field {
        /// Zero-based SSID row index, or `None` for the reset envelope.
        row: Option<usize>,
        /// The reset-file field name.
        field: &'static str,
        /// Why the field was rejected.
        problem: FieldProblem,
    },
}

impl fmt::Display for ResetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingFile { path, source } => {
                write!(f, "reset file {} is missing: {source}", path.display())
            }
            Self::ReadFile { path, source } => {
                write!(f, "cannot read reset file {}: {source}", path.display())
            }
            Self::TooLarge { limit } => write!(f, "reset file exceeds {limit} octets"),
            Self::NotRegularFile { path } => {
                write!(f, "reset file {} must be a regular file", path.display())
            }
            Self::InsecureMode { path, mode } => write!(
                f,
                "reset file {} has mode {:04o}. Remove group and other permissions (e.g. chmod 600)",
                path.display(),
                mode & 0o7777
            ),
            Self::Policy(error) => write!(f, "{error}"),
            Self::Json(source) => write!(f, "invalid reset JSON: {source}"),
            Self::Field {
                row,
                field,
                problem,
            } => {
                if let Some(row) = row {
                    write!(f, "NetworkSSIDList[{row}].{field}: {problem}")
                } else {
                    write!(f, "{field}: {problem}")
                }
            }
        }
    }
}

impl std::error::Error for ResetError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::MissingFile { source, .. } | Self::ReadFile { source, .. } => Some(source),
            Self::Json(source) => Some(source),
            Self::Field { problem, .. } => Some(problem),
            Self::Policy(error) => Some(error),
            Self::TooLarge { .. } | Self::NotRegularFile { .. } | Self::InsecureMode { .. } => None,
        }
    }
}

/// A loaded reset file with its SSID rows, optional policy, and original bytes.
pub struct ResetConfig {
    /// The `NetworkSSIDList` rows in file order.
    pub networks: Vec<Box<NetworkSsidInfo>>,
    /// The decoded `em-rs:Config` section, when the file has one (0014 D3).
    pub policy: Option<Policy>,
    source: Vec<u8>,
    section_span: Option<Range<usize>>,
    #[cfg(test)]
    exact_hauls: Vec<Option<HaulType>>,
}

impl ResetConfig {
    /// Return the exact input bytes, including any initial UTF-8 BOM.
    #[must_use]
    pub fn source(&self) -> &[u8] {
        &self.source
    }

    /// Moves the exact input bytes out, leaving an empty buffer; the controller keeps them as the
    /// expected file content for its saves (0014 D16).
    #[must_use]
    pub fn take_source(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.source)
    }

    /// Return the range of the `em-rs:Config` JSON value in [`Self::source`].
    #[must_use]
    pub fn section_span(&self) -> Option<Range<usize>> {
        self.section_span.as_ref().map(|span| span.start..span.end)
    }

    /// Return each row's haul type when that row has exactly one canonical haul name.
    #[cfg(test)]
    pub(crate) fn exact_hauls(&self) -> &[Option<HaulType>] {
        &self.exact_hauls
    }
}

impl fmt::Debug for ResetConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResetConfig")
            .field("networks", &self.networks)
            .field("policy", &self.policy)
            .field("section_span", &self.section_span)
            .field("source_len", &self.source.len())
            .finish_non_exhaustive()
    }
}

/// Read a reset file and return its SSID rows in file order.
///
/// # Errors
///
/// Returns [`ResetError`] for the same failures as [`load_config_file`], including an invalid
/// `em-rs:Config` section.
pub fn load_reset_file(path: impl AsRef<Path>) -> Result<Vec<Box<NetworkSsidInfo>>, ResetError> {
    Ok(load_config_file(path)?.networks)
}

/// Decode reset JSON and return its SSID rows in file order.
///
/// # Errors
///
/// Returns [`ResetError`] for the same failures as [`load_config_str`], including an invalid
/// `em-rs:Config` section.
pub fn load_reset_str(input: &str) -> Result<Vec<Box<NetworkSsidInfo>>, ResetError> {
    Ok(load_config_str(input)?.networks)
}

/// Read the SSID rows and decode the optional `em-rs:Config` section in a reset file.
///
/// A file with the section must be a regular file with no group or other permissions.
///
/// # Errors
///
/// Returns [`ResetError`] for a missing, unreadable, oversized or non-UTF-8 file, invalid
/// JSON, an invalid field or policy, a value that exceeds an `em-dm` bound, or a
/// sectioned file with an invalid type or mode.
pub fn load_config_file(path: impl AsRef<Path>) -> Result<ResetConfig, ResetError> {
    let path = path.as_ref();
    let read_error = |source: io::Error| {
        if source.kind() == io::ErrorKind::NotFound {
            ResetError::MissingFile {
                path: path.to_path_buf(),
                source,
            }
        } else {
            ResetError::ReadFile {
                path: path.to_path_buf(),
                source,
            }
        }
    };
    let file = fs::File::open(path).map_err(read_error)?;
    let mut bytes = Vec::new();
    // intentional-difference:reset-file-size: upstream reads through EOF (em_cmd_exec.cpp:54-76).
    (&file)
        .take(MAX_RESET_FILE_LEN as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(read_error)?;
    check_file_len(bytes.len())?;
    let input = String::from_utf8(bytes).map_err(|_| {
        read_error(io::Error::new(
            io::ErrorKind::InvalidData,
            "stream did not contain valid UTF-8",
        ))
    })?;
    let config = decode_config(input)?;
    if config.policy.is_some() {
        // Check type and mode on the same handle used to read the sectioned file.
        let metadata = file.metadata().map_err(read_error)?;
        if !metadata.is_file() {
            return Err(ResetError::NotRegularFile {
                path: path.to_path_buf(),
            });
        }
        let mode = metadata.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(ResetError::InsecureMode {
                path: path.to_path_buf(),
                mode,
            });
        }
    }
    Ok(config)
}

/// Decode the SSID rows and the optional `em-rs:Config` section in reset JSON.
///
/// The string loader has no file handle and cannot check the file type or mode.
///
/// # Errors
///
/// Returns [`ResetError`] for oversized input, invalid JSON, an invalid field or policy, or a
/// value that exceeds an `em-dm` bound.
pub fn load_config_str(input: &str) -> Result<ResetConfig, ResetError> {
    decode_config(input)
}

fn check_file_len(len: usize) -> Result<(), ResetError> {
    if len > MAX_RESET_FILE_LEN {
        return Err(ResetError::TooLarge {
            limit: MAX_RESET_FILE_LEN,
        });
    }
    Ok(())
}

struct Framed {
    #[allow(clippy::vec_box)]
    networks: Vec<Box<NetworkSsidInfo>>,
    exact_hauls: Vec<Option<HaulType>>,
    section_span: Option<Range<usize>>,
}

fn frame(original: &str) -> Result<Framed, ResetError> {
    check_file_len(original.len())?;
    // Validate the entire document before checking its shape. Otherwise a wrong-shaped prefix
    // such as `[` can mask malformed JSON as an object type error.
    // cJSON_Parse accepts an initial UTF-8 BOM (dm_easy_mesh.cpp:903-904).
    let parsed_input = original.strip_prefix('\u{feff}').unwrap_or(original);
    let json: &RawValue = serde_json::from_str(parsed_input).map_err(ResetError::Json)?;
    let root: JsonObject<'_> = parse(json, "$", None, "an object")?;
    let section_span = config_section(&root)?.map(|value| {
        let raw = value.get();
        let offset = raw.as_ptr().addr() - parsed_input.as_ptr().addr();
        let start = offset + (original.len() - parsed_input.len());
        let end = start + raw.len();
        debug_assert!(&original.as_bytes()[start..end] == raw.as_bytes());
        start..end
    });

    // decode_config_reset selects this object and its NetworkSSIDList (dm_easy_mesh.cpp:862-864,
    // 894-912, 951-973). The network record is not applied (dm_easy_mesh_ctrl.cpp:10861-10867).
    let reset = required(&root, "wfa-dataelements:Reset", None)?;
    let network: JsonObject<'_> = parse(reset, "wfa-dataelements:Reset", None, "an object")?;
    let list = required(&network, "NetworkSSIDList", None)?;
    let rows: Vec<&RawValue> = parse(list, "NetworkSSIDList", None, "an array")?;
    if rows.is_empty() {
        return Err(invalid(None, "NetworkSSIDList", FieldProblem::Empty));
    }
    check_capacity(rows.len(), MAX_NET_SSIDS, "NetworkSSIDList", None)?;
    let (networks, exact_hauls): (Vec<_>, Vec<_>) = rows
        .into_iter()
        .enumerate()
        .map(|(index, row)| decode_row(row, index))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .unzip();
    Ok(Framed {
        networks,
        exact_hauls,
        section_span,
    })
}

fn decode_config(input: impl AsRef<str> + Into<Vec<u8>>) -> Result<ResetConfig, ResetError> {
    let original = input.as_ref();
    let Framed {
        networks,
        exact_hauls,
        section_span,
    } = frame(original)?;
    let policy = section_span
        .as_ref()
        .map(|span| policy::decode_policy(&original[span.start..span.end], &networks, &exact_hauls))
        .transpose()
        .map_err(ResetError::Policy)?;
    if policy
        .as_ref()
        .is_some_and(|policy| policy.admission.shared_with_upstream)
        && original.len() > MAX_SHARED_RESET_FILE_LEN
    {
        return Err(ResetError::TooLarge {
            limit: MAX_SHARED_RESET_FILE_LEN,
        });
    }
    Ok(ResetConfig {
        networks,
        policy,
        source: input.into(),
        section_span,
        #[cfg(test)]
        exact_hauls,
    })
}

/// Frames reset JSON without decoding the `em-rs:Config` section, for the policy unit tests.
#[cfg(test)]
pub(crate) fn frame_config_str(input: &str) -> Result<ResetConfig, ResetError> {
    let Framed {
        networks,
        exact_hauls,
        section_span,
    } = frame(input)?;
    Ok(ResetConfig {
        networks,
        policy: None,
        source: input.into(),
        section_span,
        exact_hauls,
    })
}

fn config_section<'a>(root: &JsonObject<'a>) -> Result<Option<&'a RawValue>, ResetError> {
    // intentional-difference:reset-config-key: upstream ignores em-rs:Config entirely, but looks
    // up its own members with cJSON's case-insensitive first match (dm_easy_mesh.cpp:862-864,894-958),
    // so 0014 D2 rejects a duplicate or case-variant section key rather than picking one.
    let mut matching = root
        .0
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case(CONFIG_KEY));
    match matching.next() {
        None => Ok(None),
        Some((key, value)) if key == CONFIG_KEY && matching.next().is_none() => Ok(Some(*value)),
        Some(_) => Err(invalid(None, CONFIG_KEY, FieldProblem::Ambiguous)),
    }
}

// Preserve object member order and duplicates: cJSON_GetObjectItem finds the first key, without
// regard to ASCII case (dm_network_ssid.cpp:45-106). serde_json::Value's map would discard
// duplicate keys before the lookup. RawValue also lets us ignore network fields without parsing
// them as model fields.
#[derive(Deserialize)]
#[serde(transparent)]
pub(crate) struct JsonObject<'a>(
    #[serde(borrow, deserialize_with = "object_members")] pub(crate) Vec<(String, &'a RawValue)>,
);

fn object_members<'de, D>(deserializer: D) -> Result<Vec<(String, &'de RawValue)>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct ObjectVisitor;

    impl<'de> Visitor<'de> for ObjectVisitor {
        type Value = Vec<(String, &'de RawValue)>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a JSON object")
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut members = Vec::new();
            while let Some(member) = map.next_entry()? {
                members.push(member);
            }
            Ok(members)
        }
    }

    deserializer.deserialize_map(ObjectVisitor)
}

impl<'a> JsonObject<'a> {
    fn get(&self, name: &str) -> Option<&'a RawValue> {
        self.0.iter().find_map(|(key, value)| {
            // cJSON stores object names as C strings, which end at the first NUL.
            let key = key.split('\0').next().unwrap_or_default();
            key.eq_ignore_ascii_case(name).then_some(*value)
        })
    }
}

fn invalid(row: Option<usize>, field: &'static str, problem: FieldProblem) -> ResetError {
    ResetError::Field {
        row,
        field,
        problem,
    }
}

fn required<'a>(
    object: &JsonObject<'a>,
    field: &'static str,
    row: Option<usize>,
) -> Result<&'a RawValue, ResetError> {
    object
        .get(field)
        .ok_or_else(|| invalid(row, field, FieldProblem::Missing))
}

fn parse<'a, T: Deserialize<'a>>(
    value: &'a RawValue,
    field: &'static str,
    row: Option<usize>,
    expected: &'static str,
) -> Result<T, ResetError> {
    // The outer parse has already validated the complete JSON document. Do not include the
    // rejected value in an error: it may contain a passphrase.
    serde_json::from_str(value.get())
        .map_err(|_| invalid(row, field, FieldProblem::WrongType { expected }))
}

fn check_capacity(
    actual: usize,
    capacity: usize,
    field: &'static str,
    row: Option<usize>,
) -> Result<(), ResetError> {
    if actual > capacity {
        return Err(invalid(
            row,
            field,
            FieldProblem::TooMany { actual, capacity },
        ));
    }
    Ok(())
}

fn optional_string<const CAP: usize>(
    object: &JsonObject<'_>,
    field: &'static str,
    row: usize,
) -> Result<CStrBytes<CAP>, ResetError> {
    let Some(value) = object.get(field) else {
        return Ok(CStrBytes::default());
    };
    let text: String = parse(value, field, Some(row), "a string")?;
    CStrBytes::new(text.as_bytes())
        .map_err(|error| invalid(Some(row), field, FieldProblem::String(error)))
}

fn string_list<const COUNT: usize, const CAP: usize>(
    object: &JsonObject<'_>,
    field: &'static str,
    row: usize,
) -> Result<BoundedVec<CStrBytes<CAP>, COUNT>, ResetError> {
    let Some(value) = object.get(field) else {
        return Ok(BoundedVec::new());
    };
    let strings: Vec<String> = parse(value, field, Some(row), "an array of strings")?;
    check_capacity(strings.len(), COUNT, field, Some(row))?;
    let items = strings
        .iter()
        .map(|text| {
            CStrBytes::new(text.as_bytes())
                .map_err(|error| invalid(Some(row), field, FieldProblem::String(error)))
        })
        .collect::<Result<Vec<_>, _>>()?;
    BoundedVec::try_from_vec(items).map_err(|error| {
        invalid(
            Some(row),
            field,
            FieldProblem::TooMany {
                actual: error.requested,
                capacity: error.capacity,
            },
        )
    })
}

fn hauls(
    object: &JsonObject<'_>,
    row: usize,
) -> Result<(BoundedVec<HaulType, 8>, Option<HaulType>), ResetError> {
    const ORDERED_HAULS: [HaulType; 5] = [
        HaulType::FRONTHAUL,
        HaulType::BACKHAUL,
        HaulType::IOT,
        HaulType::CONFIGURATOR,
        HaulType::HOTSPOT,
    ];

    let Some(value) = object.get("HaulType") else {
        return Ok((BoundedVec::new(), None));
    };
    let strings: Vec<String> = parse(value, "HaulType", Some(row), "an array of strings")?;
    check_capacity(strings.len(), 8, "HaulType", Some(row))?;
    let mut items = Vec::with_capacity(strings.len());
    let mut exact_haul = None;
    for value in &strings {
        if let Some(position) = value.as_bytes().iter().position(|byte| *byte == 0) {
            return Err(invalid(
                Some(row),
                "HaulType",
                FieldProblem::String(StringError::EmbeddedNul { position }),
            ));
        }
        // strncmp compares strlen(input) bytes, in this order: prefixes and the empty string
        // match, and unknown values become em_haul_type_max (dm_network_ssid.cpp:253-269).
        let matched = ORDERED_HAULS
            .into_iter()
            .find(|&haul| haul_name(haul).starts_with(value));
        if strings.len() == 1 {
            exact_haul = matched.filter(|&haul| haul_name(haul) == value);
        }
        items.push(matched.unwrap_or(HaulType(5)));
    }
    let items = BoundedVec::try_from_vec(items).map_err(|error| {
        invalid(
            Some(row),
            "HaulType",
            FieldProblem::TooMany {
                actual: error.requested,
                capacity: error.capacity,
            },
        )
    })?;
    Ok((items, exact_haul))
}

fn haul_name(haul: HaulType) -> &'static str {
    // dm_network_ssid.cpp:222-247; the default zeroed slot is Fronthaul.
    match haul {
        HaulType::FRONTHAUL => "Fronthaul",
        HaulType::BACKHAUL => "Backhaul",
        HaulType::IOT => "IoT",
        HaulType::CONFIGURATOR => "Configurator",
        HaulType::HOTSPOT => "Hotspot",
        _ => "Unknown",
    }
}

fn decode_row(
    value: &RawValue,
    row: usize,
) -> Result<(Box<NetworkSsidInfo>, Option<HaulType>), ResetError> {
    let object: JsonObject<'_> = parse(value, "NetworkSSIDList", Some(row), "an object")?;
    let (haul_type, exact_haul) = hauls(&object, row)?;
    let first_haul = haul_type
        .as_slice()
        .first()
        .copied()
        .unwrap_or(HaulType::FRONTHAUL);

    // intentional-difference:reset-global-id: upstream uses the file's ID for the SSID key
    // (dm_easy_mesh.cpp:951-973; dm_network_ssid.cpp:108); D2 ignores that network entry and
    // attaches the rows to the bootstrapped GLOBAL_NET_ID (dm_easy_mesh_ctrl.cpp:10823-10824,
    // 10861-10867).
    let id = format!("{}@{}", haul_name(first_haul), NetId::GLOBAL);
    let id = CStrBytes::new(id.as_bytes())
        .map_err(|error| invalid(Some(row), "ID", FieldProblem::String(error)))?;

    let mobility_domain = if let Some(value) = object.get("MobilityDomain") {
        let text: String = parse(value, "MobilityDomain", Some(row), "a string")?;
        text.parse::<MacAddr>().map_err(|_| {
            invalid(
                Some(row),
                "MobilityDomain",
                FieldProblem::InvalidMobilityDomain,
            )
        })?
    } else {
        MacAddr::ZERO
    };
    let vlan_id = if let Some(value) = object.get("VLANID") {
        serde_json::from_str::<u16>(value.get())
            .map_err(|_| invalid(Some(row), "VLANID", FieldProblem::InvalidVlanId))?
    } else {
        0
    };
    let enable = object.get("Enable").map_or(Ok(false), |value| {
        parse(value, "Enable", Some(row), "a boolean")
    })?;
    let advertisement = object
        .get("AdvertisementEnabled")
        .map_or(Ok(false), |value| {
            parse(value, "AdvertisementEnabled", Some(row), "a boolean")
        })?;

    // A fresh upstream row is zeroed before decoding; Band and AKMsAllowed retain their string
    // elements and order, while HaulType is converted above (dm_network_ssid.cpp:45-106).
    let network = Box::new(NetworkSsidInfo {
        id,
        ssid: optional_string(&object, "SSID", row)?,
        pass_phrase: Secret::new(optional_string(&object, "PassPhrase", row)?),
        band: string_list(&object, "Band", row)?,
        enable,
        akm: string_list(&object, "AKMsAllowed", row)?,
        suite_select: optional_string(&object, "SuiteSelector", row)?,
        advertisement,
        mfp: optional_string(&object, "MFPConfig", row)?,
        mobility_domain,
        haul_type,
        auth_type: optional_string(&object, "AuthType", row)?,
        vlan_id,
    });
    Ok((network, exact_haul))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn take_source_moves_the_exact_bytes_including_the_bom() {
        let input = "\u{feff}{\"wfa-dataelements:Reset\":{\"NetworkSSIDList\":[{}]}}\n";
        let mut config = load_config_str(input).unwrap();

        assert_eq!(config.take_source(), input.as_bytes());
        assert_eq!(config.source(), b"");
    }

    #[test]
    fn exact_hauls_keep_row_order_and_require_a_single_canonical_name() {
        let canonical = load_config_str(
            r#"{"wfa-dataelements:Reset":{"NetworkSSIDList":[
                {"HaulType":["Fronthaul"]}, {"HaulType":["Backhaul"]}, {"HaulType":["IoT"]},
                {"HaulType":["Configurator"]}, {"HaulType":["Hotspot"]}
            ]}}"#,
        )
        .unwrap();
        assert_eq!(
            canonical.exact_hauls(),
            &[
                Some(HaulType::FRONTHAUL),
                Some(HaulType::BACKHAUL),
                Some(HaulType::IOT),
                Some(HaulType::CONFIGURATOR),
                Some(HaulType::HOTSPOT),
            ]
        );

        let noncanonical = load_config_str(
            r#"{"wfa-dataelements:Reset":{"NetworkSSIDList":[
                {}, {"HaulType":[]}, {"HaulType":["Fronthaul","Backhaul"]},
                {"HaulType":["Front"]}, {"HaulType":[""]}
            ]}}"#,
        )
        .unwrap();
        assert_eq!(noncanonical.exact_hauls(), &[None; 5]);

        let case_variant = load_config_str(
            r#"{"wfa-dataelements:Reset":{"NetworkSSIDList":[{"HaulType":["fronthaul"]}]}}"#,
        )
        .unwrap();
        assert_eq!(case_variant.exact_hauls(), &[None]);
    }
}
