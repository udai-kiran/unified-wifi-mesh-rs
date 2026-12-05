// SPDX-License-Identifier: Apache-2.0

//! Reset-file saves (0014 D15 byte budget, D16 Saving, and erratum E7 items M3 and M4).

use std::ffi::OsString;
use std::fmt::{self, Write as _};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write as _};
use std::ops::Range;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use em_dm::MacAddr;

use crate::{
    DeviceState, JsonObject, MAX_RESET_FILE_LEN, MAX_SHARED_RESET_FILE_LEN, ResetConfig,
    ResetError, load_config_str,
};

/// One durable admission record to write, borrowed from the controller's table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceRecord<'a> {
    /// The device's AL MAC.
    pub al_mac: MacAddr,
    /// Optional display name.
    pub name: Option<&'a str>,
    /// The recorded admission decision.
    pub state: DeviceState,
    /// The configured profile name for an approved device.
    pub profile: Option<&'a str>,
}

/// Size above which a save is reported as large (0014 D16 Saving, step 3).
pub const LARGE_RESET_FILE_LEN: usize = 3072;

/// The result of a validated splice (0014 D16, erratum E7).
pub struct Spliced {
    /// The complete new file.
    pub bytes: Vec<u8>,
    /// The new file decoded by the full string loader.
    pub config: ResetConfig,
    /// Automatically rejected entries dropped to fit the byte budget, oldest first.
    pub dropped: Vec<MacAddr>,
    /// Whether the file exceeds [`LARGE_RESET_FILE_LEN`].
    pub large: bool,
}

impl fmt::Debug for Spliced {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Spliced")
            .field("bytes_len", &self.bytes.len())
            .field("config", &self.config)
            .field("dropped", &self.dropped)
            .field("large", &self.large)
            .finish_non_exhaustive()
    }
}

/// Failure to splice a reset file.
#[derive(Debug)]
pub enum SpliceError {
    /// The source has no `em-rs:Config` section.
    NoSection,
    /// The source is not UTF-8.
    NotUtf8,
    /// The source or spliced file failed validation.
    Load(ResetError),
    /// The file still exceeds the budget after removing all automatically rejected entries.
    TooLarge {
        /// Maximum size in octets.
        limit: usize,
    },
}

impl fmt::Display for SpliceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSection => f.write_str("reset file has no em-rs:Config section"),
            Self::NotUtf8 => f.write_str("reset file is not UTF-8"),
            Self::Load(error) => write!(f, "{error}"),
            Self::TooLarge { limit } => write!(f, "save would exceed {limit} octets"),
        }
    }
}

impl std::error::Error for SpliceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Load(error) => Some(error),
            _ => None,
        }
    }
}

/// Update the policy's devices while preserving the rest of the reset file byte for byte.
///
/// Records are in file order, with the oldest automatically rejected entries first.
/// Compact formatting is tried before dropping any records to fit the budget
/// (0014 D16, erratum E7).
///
/// # Errors
///
/// Returns [`SpliceError`] for invalid UTF-8, loader failures, a missing policy, or a save that
/// cannot fit the byte budget.
pub fn splice_devices(source: &[u8], records: &[DeviceRecord<'_>]) -> Result<Spliced, SpliceError> {
    let input = std::str::from_utf8(source).map_err(|_| SpliceError::NotUtf8)?;
    let original = load_config_str(input).map_err(SpliceError::Load)?;
    let section = original.section_span().ok_or(SpliceError::NoSection)?;
    let policy = original.policy.ok_or(SpliceError::NoSection)?;
    let limit = if policy.admission.shared_with_upstream {
        MAX_SHARED_RESET_FILE_LEN
    } else {
        MAX_RESET_FILE_LEN
    };
    let (range, insert) = devices_span(input, section)?;
    let mut remaining: Vec<_> = records.iter().collect();
    let mut dropped = Vec::new();
    let output = loop {
        let pretty = render_splice(input, &range, insert, &remaining, false);
        if pretty.len() <= limit {
            break pretty;
        }
        let compact = render_splice(input, &range, insert, &remaining, true);
        if compact.len() <= limit {
            break compact;
        }
        let oldest = remaining
            .iter()
            .position(|record| record.state == DeviceState::AutoRejected)
            .ok_or(SpliceError::TooLarge { limit })?;
        dropped.push(remaining.remove(oldest).al_mac);
    };
    let config = load_config_str(&output).map_err(SpliceError::Load)?;
    debug_assert!(config.policy.is_some());
    Ok(Spliced {
        large: output.len() > LARGE_RESET_FILE_LEN,
        bytes: output.into_bytes(),
        config,
        dropped,
    })
}

fn render_splice(
    input: &str,
    range: &Range<usize>,
    insert: bool,
    records: &[&DeviceRecord<'_>],
    compact: bool,
) -> String {
    let mut output = String::from(&input[..range.start]);
    if !insert || !records.is_empty() {
        if insert {
            output.push_str(if compact {
                ",\"devices\":"
            } else {
                ",\n    \"devices\": "
            });
        }
        append_devices(&mut output, records, compact);
    }
    output.push_str(&input[range.end..]);
    output
}

fn devices_span(input: &str, section: Range<usize>) -> Result<(Range<usize>, bool), SpliceError> {
    let object: JsonObject<'_> = serde_json::from_str(&input[section])
        .map_err(|error| SpliceError::Load(ResetError::Json(error)))?;
    let span = |raw: &str| {
        let start = raw.as_ptr().addr() - input.as_ptr().addr();
        start..start + raw.len()
    };
    if let Some((_, raw)) = object.0.iter().find(|(key, _)| key == "devices") {
        return Ok((span(raw.get()), false));
    }
    // A validated section contains at least the version and device profiles.
    let (_, last) = object.0.last().ok_or(SpliceError::NoSection)?;
    let end = span(last.get()).end;
    Ok((end..end, true))
}

fn append_devices(output: &mut String, records: &[&DeviceRecord<'_>], compact: bool) {
    let (indent, space) = if compact { ("", "") } else { ("\n      ", " ") };
    output.push('{');
    for (index, record) in records.iter().enumerate() {
        if index != 0 {
            output.push(',');
        }
        write!(output, "{indent}\"{}\":{space}{{", record.al_mac).expect("writing to a String");
        if let Some(name) = record.name {
            let name = serde_json::to_string(name).expect("serializing a JSON string");
            write!(output, "\"name\":{space}{name},{space}").expect("writing to a String");
        }
        let state = match record.state {
            DeviceState::Approved => "approved",
            DeviceState::Rejected => "rejected",
            DeviceState::AutoRejected => "auto_rejected",
        };
        write!(output, "\"state\":{space}\"{state}\"").expect("writing to a String");
        if let (DeviceState::Approved, Some(profile)) = (record.state, record.profile) {
            let profile = serde_json::to_string(profile).expect("serializing a JSON string");
            write!(output, ",{space}\"device_profile\":{space}{profile}")
                .expect("writing to a String");
        }
        output.push('}');
    }
    if !compact && !records.is_empty() {
        output.push_str("\n    ");
    }
    output.push('}');
}

/// The outcome once the reset file has been replaced.
#[derive(Debug)]
pub enum WriteOutcome {
    /// The file and directory were flushed to disk.
    Durable,
    /// The rename succeeded, but the directory flush failed.
    NotFlushed(io::Error),
}

/// A save failure before the reset file was replaced.
#[derive(Debug)]
pub enum WriteError {
    /// The current file differs from the expected bytes or exceeds the read limit.
    ChangedOnDisk,
    /// The current file could not be read.
    Read(io::Error),
    /// The temporary file could not be prepared or renamed over the reset file.
    Write(io::Error),
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ChangedOnDisk => f.write_str("reset file changed on disk"),
            Self::Read(error) => write!(f, "cannot read reset file: {error}"),
            Self::Write(error) => write!(f, "cannot write reset file: {error}"),
        }
    }
}

impl std::error::Error for WriteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ChangedOnDisk => None,
            Self::Read(error) | Self::Write(error) => Some(error),
        }
    }
}

/// Replace a reset file after checking it against the last loaded or saved bytes.
///
/// Callers serialize saves to a given path. An external edit between the byte check and rename can
/// still be overwritten. The regular-file check follows symlinks and is best effort. A path
/// swap between the metadata check and open can bypass it (0014 D16, erratum E7).
///
/// # Errors
///
/// Returns [`WriteError`] if the current file differs, cannot be read, or cannot be replaced.
pub fn write_reset_file(
    path: &Path,
    bytes: &[u8],
    expected: &[u8],
) -> Result<WriteOutcome, WriteError> {
    write_with(&mut RealFs, path, bytes, expected)
}

trait SaveFs {
    type Temp;

    fn read_bounded(&mut self, path: &Path) -> io::Result<Vec<u8>>;
    fn remove(&mut self, path: &Path) -> io::Result<()>;
    fn create_new_0600(&mut self, path: &Path) -> io::Result<Self::Temp>;
    fn write_all_sync(&mut self, file: Self::Temp, bytes: &[u8]) -> io::Result<()>;
    fn rename(&mut self, from: &Path, to: &Path) -> io::Result<()>;
    fn sync_dir(&mut self, path: &Path) -> io::Result<()>;
}

struct RealFs;

impl SaveFs for RealFs {
    type Temp = File;

    fn read_bounded(&mut self, path: &Path) -> io::Result<Vec<u8>> {
        if !fs::metadata(path)?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "reset file is not a regular file",
            ));
        }
        let mut bytes = Vec::new();
        File::open(path)?
            .take(MAX_RESET_FILE_LEN as u64 + 1)
            .read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    fn remove(&mut self, path: &Path) -> io::Result<()> {
        fs::remove_file(path)
    }

    fn create_new_0600(&mut self, path: &Path) -> io::Result<File> {
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
    }

    fn write_all_sync(&mut self, mut file: File, bytes: &[u8]) -> io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()
    }

    fn rename(&mut self, from: &Path, to: &Path) -> io::Result<()> {
        fs::rename(from, to)
    }

    fn sync_dir(&mut self, path: &Path) -> io::Result<()> {
        File::open(path)?.sync_all()
    }
}

fn write_with(
    fs: &mut impl SaveFs,
    path: &Path,
    bytes: &[u8],
    expected: &[u8],
) -> Result<WriteOutcome, WriteError> {
    let current = fs.read_bounded(path).map_err(WriteError::Read)?;
    if current.len() > MAX_RESET_FILE_LEN || current != expected {
        return Err(WriteError::ChangedOnDisk);
    }

    let dir = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| WriteError::Write(io::Error::from(io::ErrorKind::InvalidInput)))?;
    let mut temp_name = OsString::from(".");
    temp_name.push(name);
    temp_name.push(".em-rs-save");
    let temp = dir.join(temp_name);
    if let Err(error) = fs.remove(&temp) {
        if error.kind() != io::ErrorKind::NotFound {
            return Err(WriteError::Write(error));
        }
    }
    let replacement = fs
        .create_new_0600(&temp)
        .and_then(|file| fs.write_all_sync(file, bytes))
        .and_then(|()| fs.rename(&temp, path));
    if let Err(error) = replacement {
        let _ = fs.remove(&temp);
        return Err(WriteError::Write(error));
    }
    Ok(match fs.sync_dir(dir) {
        Ok(()) => WriteOutcome::Durable,
        Err(error) => WriteOutcome::NotFlushed(error),
    })
}

#[cfg(test)]
mod tests;
