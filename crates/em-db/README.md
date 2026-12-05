# em-db

The first `em-db` code loads the `NetworkSSIDList` from an upstream-shaped `Reset.json` for the
controller's in-memory configuration ([0013 D2](../../docs/0013-s2-onboarding.md)). SQLite,
other tables, and persistence are outside this slice. `em-ctrl` calls the path loader at
startup.

`load_reset_file(path)` and `load_reset_str(json)` return `Result<Vec<Box<NetworkSsidInfo>>,
ResetError>`, preserving row order. The boxes are the `em-dm` large-record handoff. Missing files,
read failures, malformed JSON, invalid field values, and model bounds violations return typed
errors; field errors identify the row and field without including the rejected value, which may
be a credential. The path loader does not choose a default path or apply the configuration.

The upstream baseline is `rdkcentral/unified-wifi-mesh` @ `ba4180b`:

- `src/ctrl/dm_easy_mesh_ctrl.cpp:10811-10824,10841-10867` bootstraps `GLOBAL_NET_ID` and
  applies only the reset file's SSID list, not its network record. The file's `ID`,
  `ControllerID`, `ColocatedAgentID`, `Interfaces`, `NumberOfDevices`, and `TimeStamp` are
  ignored here, as are unknown fields.
- `src/dm/dm_easy_mesh.cpp:862-864,894-912,951-973` selects `wfa-dataelements:Reset` and
  its non-empty `NetworkSSIDList` and decodes rows in array order.
- `src/dm/dm_network_ssid.cpp:45-108` zeros each row before reading its optional fields, keeps
  the `Band` and `AKMsAllowed` strings in order, converts every `HaulType`, and constructs an
  ID from the first haul. Object lookups use cJSON's case-insensitive lookup, so both
  `PassPhrase` and `Passphrase` are accepted. Duplicate keys use the first matching key.
- `src/dm/dm_network_ssid.cpp:222-269` maps haul names by a case-sensitive prefix comparison
  against the input length; even an empty string matches `Fronthaul`. An unknown name maps to
  the upstream `em_haul_type_max` value (5), formatted as `Unknown` in the row ID. If the haul
  list is absent or empty, the zeroed first haul produces `Fronthaul` in the ID.
- `src/dm/dm_network_ssid.cpp:87-90` and `src/dm/dm_easy_mesh.cpp:2070-2080` decode the
  mobility domain as a MAC address; both the colon-separated and compact hexadecimal forms
  are supported.

Deliberate differences are tested using the corresponding `intentional-difference` tags:

- `reset-global-id`: while it never applies the network record, upstream's reset decoder uses
  the file's `ID` to construct each SSID ID (`src/dm/dm_easy_mesh.cpp:951-973`,
  `src/dm/dm_network_ssid.cpp:108`, `src/ctrl/dm_easy_mesh_ctrl.cpp:10861-10867`). D2 instead
  ignores that ID completely and always constructs `<first-haul>@OneWifiMesh`. The loader also
  does not require or parse `Interfaces`, which upstream checks at
  `src/dm/dm_easy_mesh.cpp:914-917` before processing the list.
- `reset-file-required`: upstream logs and continues when the file cannot be loaded
  (`src/ctrl/dm_easy_mesh_ctrl.cpp:10856-10858`); the loader returns the read error to its caller,
  as required by 0013 D2.
- `reset-invalid-document`: upstream's reset decoder reports malformed JSON, a missing list, or
  an empty list (`src/dm/dm_easy_mesh.cpp:903-912,953-963`), but the bootstrap caller ignores
  that return value (`src/ctrl/dm_easy_mesh_ctrl.cpp:10861-10867`). The loader returns the error,
  and requires the whole input to be JSON rather than accepting trailing non-JSON content.
- `reset-bounds`: instead of upstream's truncating `snprintf` and unchecked array writes
  (`src/dm/dm_network_ssid.cpp:45-59,67-71,75-84,92-106`,
  `src/dm/dm_easy_mesh.cpp:959-973`), inputs exceeding model string, list, or five-row bounds are
  errors. The model's SSID limit is 32 bytes; its exact-limit acceptance is covered by
  `reset-ssid-32` (`src/dm/dm_network_ssid.cpp:46-47`, 0007 A1).
- `reset-invalid-values`: embedded NULs, incorrect JSON types, malformed mobility-domain MACs,
  and VLAN IDs other than integers in `0..=65535` are errors. Upstream uses C strings, cJSON
  coercions, unchecked `sscanf`, and a numeric cast instead (`src/dm/dm_network_ssid.cpp:45-106`,
  `src/dm/dm_easy_mesh.cpp:2070-2080`).
- `reset-file-size` limits the input size. Upstream reads through EOF (`em_cmd_exec.cpp:54-76`).
- `reset-file-port-section` loads the optional `em-rs:Config` section (0014 D2).
  Upstream reads only `wfa-dataelements:Reset` (`dm_easy_mesh.cpp:862-864,894-958`).
- `reset-config-key` rejects duplicate or case-variant section keys (0014 D2). Upstream ignores
  `em-rs:Config` and uses cJSON's case-insensitive first match for its own members
  (`dm_easy_mesh.cpp:862-864,894-958`).
- `reset-file-mode` requires `mode & 0o077 == 0` when the section is present (0014 D4).
  Upstream opens the file with `fopen` without checking its mode (`em_cmd_exec.cpp:54-76`).
- `reset-section-strict-rows` requires exact haul and authentication names on referenced rows
  (0014 D4). Upstream matches haul names by prefix and defaults unknown authentication names to
  WPA3 Personal (`dm_network_ssid.cpp:253-269`, `em_configuration.cpp:6018-6025`).
- `psk-fronthaul-required` requires at least one profile with an enabled PSK fronthaul on 2.4 or
  5 GHz (0014 D4).
  Upstream builds M2s by haul and band without this requirement (`em_configuration.cpp:2896-3166,4205-4227`).

The exact upstream fixture is in `tests/data/Reset.json`; its source and pin are recorded in
`tests/reset.rs`. No fixture credentials are included in loader error messages.

## The `em-rs:Config` section (0014 Phase A)

`load_config_file(path)` and `load_config_str(json)` return a `ResetConfig` with the SSID rows in
file order in `networks` and the optional decoded `policy`. `source()` returns the original bytes,
including any BOM. `section_span()` gives the byte range of the policy value in those bytes for
the splice save in 0014 D16. The legacy loaders return only the rows and still reject invalid
policy sections. `em-ctrl` applies the policy (Stage 3 briefs 3 to 7); `take_source()` moves the
original bytes out so the controller can keep them for its saves without a copy.

Both loaders enforce a 64 KiB bound before parsing. When the section sets
`admission.shared_with_upstream` to true or leaves it at its default of true, the bound is 4031
octets. The upstream command reads into a buffer 64 octets into a 4096-octet stack buffer and
needs one octet for the terminating NUL (`em_cmd_exec.cpp:54-76`, `em_base.h:421`,
`em_cli.cpp:43-52`). With a section present, the path loader requires an opened regular file
with no group or other permission bits (`mode & 0o077 == 0`, for example `chmod 600`). The string
loader cannot check the file type or mode. Sectionless files retain the existing file handling
and use the 64 KiB bound.

The top-level key must match `em-rs:Config` exactly. A second exact key or any ASCII case variant
is an ambiguity error. All D4 validation failures are fatal.

- The section requires version 1. Every schema object in the section rejects duplicate and
  unknown keys. The loader preserves `base_mac` verbatim as opaque JSON. Its contents,
  including duplicate keys, are checked only when running `--resolve-al-mac` (0014 D3).
- Profiles use band keys `2.4`, `5`, and `6`. Each SSID reference must resolve to one row with
  exactly one canonical haul type and the specified band. Each band list may use a row and
  a haul type only once. Canonical hauls are `Fronthaul`, `Backhaul`, `IoT`, `Configurator`, and
  `Hotspot`.
- Referenced rows use `Open`, `Enhanced Open`, `WPA2 Personal`, `WPA3 Personal`, or
  `WPA3 Transition` exactly. Effective authentication requires a passphrase except for Open
  and Enhanced Open. On 6 GHz, Open, WPA2 Personal, and WPA3 Transition use SAE and require a
  passphrase (`wsc.rs:719-735`). Every non-empty passphrase must be 8 to 63 printable ASCII
  octets (`0x20..=0x7E`) or exactly 64 ASCII hexadecimal digits. Across all profiles there
  must be at least one enabled PSK fronthaul row on 2.4 or 5 GHz. Policy errors identify the
  failure path without echoing passphrases.
- Device keys must resolve to distinct nonzero unicast AL MACs. Approved devices require an
  existing profile. Rejected and auto-rejected devices may omit the name and must omit the profile.
  Up to 256 approved and rejected devices combined are accepted, with a separate configured
  limit for auto-rejected devices.
- Admission settings require a discovery timeout from 60 to 2,592,000 seconds, a boolean
  `shared_with_upstream`, a 32-bit unsigned `admin_uid`, and an `admin_group` matching
  `[a-z_][a-z0-9_-]{0,31}` when those fields are supplied. `vendor_manifests` must be empty
  if supplied.

### Interpretations (0014 erratum E2, accepted by the user 2026-12-03)

| ID | Interpretation |
| --- | --- |
| I1 | PSK means effective authentication with the WPA2-PSK bit (`WPA2 Personal` or `WPA3 Transition`) on a non-backhaul row on 2.4 or 5 GHz, as in em-core's `no fronthaul M2 carries PSK` check. |
| I2 | `version` and `device_profiles` are required. `devices`, `admission`, and `base_mac` are optional. |
| I3 | `auto_rejected_capacity` ranges from 1 to 256. |
| I4 | Profile names contain 1 to 32 characters from `[A-Za-z0-9_.-]`. |
| I5 | A device `name` has at most 64 octets and contains no control characters. |
| I6 | The only accepted spelling is one exact top-level `em-rs:Config` member. Any additional match or ASCII case variant is a load error. |
| I7 | Both size limits count the whole file, including the BOM. |
| I8 | `admin_group`, when given, must match `[a-z_][a-z0-9_-]{0,31}`. This is a project restriction (a conservative portable form); system group names outside it, such as `Mesh.Admin`, are rejected. |
| I9 | A non-empty passphrase on a referenced row is format-checked for every authentication, `Open` and `Enhanced Open` included, because the M2 builder refuses a key over 64 octets (`wsc.rs:613`). An empty one is an error only when the effective authentication needs a passphrase. |

### Splice save (`src/save.rs`; 0014 D15, D16, erratum E7 items 3, 4 and 8)

`splice_devices(source, records)` rewrites only the value of the `devices` member inside
`em-rs:Config`, or appends that member as the section's last one; every other byte, the BOM
included, is kept. Records are written in the given order with lowercase MACs. While the result
exceeds the budget (4031 octets with `shared_with_upstream`, else 64 KiB), the oldest
AutoRejected entry in file order is dropped and reported in `Spliced::dropped`, after a compact
form (no line breaks or indentation in `devices`) has also failed to fit; with none left it
fails with `SpliceError::TooLarge`. The result is checked again with the full string loader, and
`Spliced::large` flags a file over 3072 octets (D16 Saving, step 3).

`write_reset_file(path, bytes, expected)` refuses with `WriteError::ChangedOnDisk` when the file
on disk is not `expected` (the bytes last loaded or saved). Otherwise it writes
`.<name>.em-rs-save` next to it (created exclusively, mode 0600), syncs it, renames it over the
file and syncs the directory. A failure before the rename leaves the file untouched; a failed
directory sync after the rename is `WriteOutcome::NotFlushed`, since the change is visible but may
not survive a power loss. A path that is no longer a regular file (a FIFO, a directory) is refused as
`WriteError::Read` before it is opened. The checks are best effort: an edit between the check and the rename can
still be overwritten (D16 External edits). The file operations go through a private trait so the
tests inject failures at each step.

### Open points

- The path loader still opens and reads FIFOs. A FIFO with no writer or with a writer that
  stays open can block startup. The regular-file check runs after the read, and sectionless
  files retain their existing behavior (0014 D1/D12).
- The tests here check the D3 fixture with the Rust reader only. The upstream reader check moved to
  Stage 4 by user decision (erratum E8 item 7). `tests/docker_fixture.rs` pins
  `docker/Reset-phase-a.json` as loadable (erratum E8 item 8).
