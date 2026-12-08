# unified-wifi-mesh-rs

A Rust port of [rdkcentral/unified-wifi-mesh](https://github.com/rdkcentral/unified-wifi-mesh),
the RDK Wi-Fi EasyMesh **Controller** and **Agent**.

> **Status:** `em-types`, `em-utils`, `em-crypto` and `em-msg` are ported (`em-msg`: framing, validation, all TLV bodies, the typed WSC attributes and the field readers); `em-dm` is ported (records, enums, models and operations done); `em-transport` is done as slice S0 (AL-SAP client and Docker harness; review pending); S1 (controller discovery) and S2 (onboarding through WSC M1/M2 to `topo_synchronized`) are implemented with minimal `em-cmd`, `em-orch`, `em-easyconnect`, `em-core`, `em-db`, `em-agent` and `em-ctrl`; the agent and controller run one tokio loop per process (note [0019](docs/0019-loop-on-tokio.md)) with the transport's `TransportCore`, `TransportHandler` and `TransportIo`, and the old transport actor is deleted (0016 D8 step 5b); the role cores take their clock and randomness as inputs and use no hash map (0016 D8 step 6); S2 hardening is done (secure-onboarding Stage 2: M1 and its M2 checked before any state change, per-agent 40 s age, controller Renew retry, LRU peer-model eviction; 0014 D18, E1); Stage 3 is complete (Phase A Docker checks in brief 8; brief 10 defers an admin decision's wake until the device settles, or answers a Topology Query once any running wake has ended, or 25 s pass (the first Renew still waits for registration), and makes a decision forget the expected SSIDs, erratum E10; the `em-rs:Config` section of `Reset.json`, M2 rows per device profile, the controller's admission gate, per-device M2 and Topology check, the agent's Renew on every radio, the controller's per-device Renew retry and wake, and the admin socket with its `Reset.json` save and the `em-cli` client; 0014 D2 to D6, D14 to D17, D11, errata E8 to E10; closed by erratum E11, which accepts that a revoke is not confirmed by a Topology Response); the others have not been started. Progress is
> tracked in [STATUS.md](STATUS.md).

## Porting base

| | |
|---|---|
| Upstream | `rdkcentral/unified-wifi-mesh` |
| Branch | `develop` |
| Commit | `ba4180ba36748629f10c20babc4320dd69c9db4f` |

Every component README names the upstream files it ports, at this commit.

## Approach

- **Component by component, bottom-up.** Leaf components (types, utilities, the CMDU/TLV codec)
  are ported first so each one can be built and tested in isolation before anything depends on it.
- **One Cargo crate per component** under `crates/`. A crate gets its `Cargo.toml` only when its
  port starts. Until then the directory holds a README describing its scope.
- **Behavioural parity first.** Each crate is tested against the upstream behaviour it replaces.
  Redesign is a separate, explicit step.
- **Hard rules** ([docs/0004](docs/0004-runtime-and-ownership.md)), enforced by the compiler and
  clippy:
  - no `unsafe`
  - no `.clone()` anywhere, tests included, and that covers `Arc`, `Rc` and channel senders.
    Ownership is moved or borrowed instead.
- **Async on tokio, as actors.** Each stateful component is a task that owns its state and talks
  to the others only through channels. Pure data and logic crates stay synchronous.
- **AL-SAP transport.** The 1905 layer is [rdkcentral/ieee1905-rs](https://github.com/rdkcentral/ieee1905-rs),
  run as a separate process; the port talks to it over AL-SAP (docs/0010 D2). A raw-socket backend is
  deferred.

## Layout

```
crates/
  em-types/        MacAddr, InterfaceName, Interface; wire codes MsgType, TlvType, FreqBand,
                   MediaType, ProfileType, ServiceType   (part of inc/em_base.h, see docs/0001)
  em-utils/        channel table, AKM map, UTC timestamps, hex dump  (src/utils, see docs/0003)
  em-msg/          CMDU / TLV encode, decode, validation         (src/em/em_msg.cpp)
  em-crypto/       1905 / AES-SIV / key-derivation crypto        (src/util_crypto, src/em/crypto)
  em-dm/           EasyMesh data model                           (src/dm)
  em-db/           SQLite persistence (controller)               (src/db)
  em-transport/    AL-SAP client to ieee1905-rs                  (src/al-sap, see docs/0011)
  em-easyconnect/  DPP / Wi-Fi Easy Connect                      (src/em/prov/easyconnect)
  em-cmd/          management requests, commands, IPC execution  (src/cmd)
  em-core/         protocol engine: em_t + per-area handlers     (src/em)
  em-orch/         command orchestration                         (src/orch)
  em-agent/        Agent binary + OneWifi integration            (src/agent)
  em-ctrl/         Controller binary + TR-181                    (src/ctrl)
  em-cli/          CLI backend                                   (src/cli C++ glue)
docs/              design notes and porting decisions
```

The slice crates `em-easyconnect`, `em-cmd`, `em-orch`, `em-core`, `em-db`, `em-agent` and `em-ctrl`
implement only what controller discovery and onboarding need (notes [0012](docs/0012-s1-discovery.md) D1,
[0013](docs/0013-s2-onboarding.md) D1). The rest of each upstream source is not ported yet; `em-db` holds only
the reset-file loader.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

This is a derivative work of `rdkcentral/unified-wifi-mesh`. Ported files are modified from
the original, and upstream copyright and attribution are kept in `NOTICE`.
