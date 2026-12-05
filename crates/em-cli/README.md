# em-cli

The admin client for the controller's admission gate (note
[0014](../../docs/0014-init-config-and-al-mac.md) D16, erratum E7). It sends one request over the
controller's admin socket and prints the reply. The upstream Go TUI and web front ends, and upstream's
`em_cli` command set, are out of scope for now.

## Upstream source

- `src/cli/em_cli.cpp`, `src/cli/em_cmd_cli.cpp`
- `inc/em_cli*.h`, `inc/em_cmd_cli.h`

Base: `rdkcentral/unified-wifi-mesh` @ `ba4180b`. The admin protocol has no upstream counterpart: upstream has
no admission gate.

## Usage

```text
em-cli [--socket <path>] devices list [--state discovered|approved|rejected|auto-rejected]
em-cli [--socket <path>] devices show <al-mac>
em-cli [--socket <path>] devices approve <al-mac> --profile <name> [--name <label>]
em-cli [--socket <path>] devices reject <al-mac>
em-cli [--socket <path>] devices revoke <al-mac>
em-cli [--socket <path>] devices forget <al-mac>
em-cli [--socket <path>] profiles list
em-cli --help | -h
```

The default socket is `/run/em-admin/admin.sock`, the same as `em-ctrl --admin-socket`. The caller must be
root or the section's `admission.admin_uid`; the controller replies `forbidden` to anyone else.

Exit codes: 0 for an `ok` reply (including `already-approved` and `already-rejected`), 1 for an `err` reply,
2 for a usage error, 3 when the socket cannot be reached or the reply cannot be read. A missing or refused
socket names both possible causes, because the controller creates no socket without the `em-rs:Config`
section (E7 M6).

## Design

- The crate uses only `std`, `em-cmd` (the protocol codec in `em_cmd::admin`) and `em-types` (MAC
  parsing). It has no runtime: one blocking connect, write and read to EOF.
- `parse_args` validates everything the controller would reject (MAC, including zero and multicast, state,
  profile name, label length and control characters) before connecting. A revoke that replies
  `save-failed-in-force` also prints the passphrase-rotation warning, as a saved revoke does. `render` prints device names with `escape_debug`, so a label
  cannot inject terminal control sequences.
- Wire format, error codes and limits: E7 items 1 and 2.

## Status

Implemented (Stage 3 brief 7): argument parsing, the exchange and rendering, with unit tests and socket tests
against a fake server. The end-to-end check against `em-ctrl` is in `crates/em-ctrl/tests/admin.rs`. The Docker
check is `docker/run-phase-a.sh` (P3 to P11, erratum E8): uid 1000 is allowed, a group member who is not
`admin_uid` gets `forbidden`, and a non-member cannot open the socket. See [STATUS.md](../../STATUS.md).
