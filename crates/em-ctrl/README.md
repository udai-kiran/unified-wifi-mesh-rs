# em-ctrl

Controller binary (`em-ctrl`). The upstream counterpart `onewifi_em_ctrl` (controller manager, network-wide data model, topology, TR-181 / rbus) is not ported; S1 implements AP-Autoconfiguration discovery with an in-memory peer model; S2 answers each M1 with an M2 and drives `em_config` to the agent's Topology Response, with the `NetworkSSIDList` from a reset file.

## Upstream source

- `src/ctrl/*.cpp`, `src/ctrl/tr_181/`
- `inc/em_ctrl.h`, `inc/dm_easy_mesh_ctrl.h`, `inc/em_cmd_ctrl.h`, `inc/em_network_topo.h`, `inc/tr_181.h`

Base: `rdkcentral/unified-wifi-mesh` @ `ba4180b`.

## Status

S1 library part (synchronous core, tested without sockets) and the tokio event loop with `main` and the command line implemented. The controller runs on the loop since D8 step 5 (note 0016). The Docker exit checks are in `docker/run-s1.sh` (0012 D8). The S2 core flow (note [0013](../../docs/0013-s2-onboarding.md) D2, D3, D7) is implemented and tested without sockets; its Docker checks are in `docker/run-s2.sh` (0013 D10). Stage 3 brief 3 adds the optional admission gate (0014 D14, D15) and brief 7 its admin socket and save (D16, erratum E7). See [STATUS.md](../../STATUS.md).

## S1 library part (note 0012 D3, D9, D10)

`CtrlCore` is the synchronous controller role: a `NodeTable<CtrlState>`, the process
`MsgIdCounter`, `em_cmd::NoCommands` as the command view, and an in-memory map of peer
models by AL MAC. It has no sockets and no runtime.

- Inputs: `registered(al_mac)` and `received(remote, cmdu, now)`; the output is the
  `Frame`s to send.
- The first `registered` creates the AL node with the registered AL MAC (a temporary
  difference until the database exists). The same AL MAC later changes nothing; a
  different one returns `AlMacChanged` (fatal for the process).
- `received` routes a Search (`route_search`), lets the AL node handle it
  (`handle_search`), then commits the peer model: created with the routed profile (1 when
  absent, malformed or 4 or more) and `is_emplus_agent` when none exists, otherwise only
  `is_emplus_agent` is updated. The commit happens whatever the handler did, as upstream
  requests it in routing.
- Peer models are capped at 256. When the table is full, a new AL MAC evicts the model
  heard from least recently (`intentional-difference:peer-model-lru-eviction`, see M1 checks
  and eviction below). Upstream keeps them without limit. S2 keeps the map in memory, as
  nothing is persisted (0013 D2).
- Log lines for the Docker checks: `peer model created` (agent, profile), `existing peer
  model` (agent), `Response sent` (band, mid, profile). `em-core` also logs
  `autoconfiguration Response handed off`; the wording differs on purpose.

## S2 flow (note 0013 D2, D3, D7, D10)

`CtrlCore::new(networks, drop_first_m2)` takes the reset file's rows (`em_db::load_reset_file`)
and the test switch, and owns an `Orchestrator<CtrlRules>` for `em_config`, a `CtrlNodes`
table (the node table plus each radio's agent AL MAC and `ssid_mismatch` flag), a proto
deadline per radio node and the 250 ms orchestrator deadline. `tick(now)`,
`next_deadline()` and `unregistered()` mirror the agent's.

`CtrlCore<R>` takes its random source as a type parameter, `R = OsRandom` by default.
`CtrlCore::new` is the production constructor (OS randomness and the real clock).
`CtrlCore::with_sources` takes any random source and a measurement clock, which the replay
tests use. The clock is read only for the M2 build timing (`build_us`).

- **M1 routing** (`em_ctrl.cpp:1240-1270`). The radio ID in an AP-Autoconfiguration WSC
  message selects the node. The M1 is checked before anything changes (see M1 checks and
  eviction below). The sender needs a peer model (a Search made it), for a known radio too;
  without one the M1 is dropped and logged (with the `em-rs:Config` section it gets the stateless
  Tear Down described under Admission gate). An existing node goes to `ctrl_wsc_m1_pending`
  unless it is in `wsc_m2_sent`, where the M1 is ignored (with the `em-rs:Config` section, only an
  identical retransmission is; see below); a known radio of another agent is
  moved (see M1 checks and eviction below). A new node records its agent's AL MAC and the
  band from the M1's RF Bands. The M1 is handled only in `ctrl_wsc_m1_pending`.
- **M2.** `em_core::wsc::build_m2` builds one WSC TLV per haul from the rows, the frame is
  validated at profile 3 and handed to the transport, and then, in upstream's order
  (`em_configuration.cpp:6262-6275`), `RemoveChainForNode`, `SetState(wsc_m2_sent)` and
  `SubmitEmConfig` apply. A failed hand-off applies none of them.
  `--test-drop-first-m2` makes the first M2's hand-off a no-op that reports success.
- **`em_config`** (`CtrlRules`, `em_orch_ctrl.cpp`): candidate the radio; ready to start
  in `unconfigured`, `wsc_m2_sent`, `topo_synchronized` or `misconfigured`, with the move
  `wsc_m2_sent` to `topo_sync_pending` as a readiness effect; finishes at
  `topo_synchronized`, and a radio regressed to `wsc_m2_sent` is moved to
  `topo_sync_pending` (`:196-203`).
- **Topology Query.** On each idle second (the proto tick, only while `em_config` is
  `Progress` on the radio, `em.cpp:538-546`) a radio in `topo_sync_pending` sends a Query
  when every radio of its agent is in `topo_sync_pending`, and only the first radio sends
  it; the controller's AL node then enters `topo_sync_pending`.
- **Topology Response.** Accepted while any radio of the agent is in `topo_sync_pending`;
  `em_core::topology::parse_response` checks every reported SSID against the list. Success
  moves every radio of the agent to `topo_synchronized`. An unknown SSID flags the
  agent's first radio and is logged (`ssid mismatch`); the 120 s mismatch path is S3. With the
  `em-rs:Config` section the flag is not set and the Response is rejected (see below, J6).
- **40 s cancel.** A radio in `topo_sync_pending` more than 40 s into `em_config`, with no
  mismatch flagged, sets every radio of its agent `misconfigured`, starts the agent's Renew
  episode (below) and cancels their `em_config` (`cancel_scoped`). A radio in
  another state past 40 s cancels the `em_config` of its agent's radios only; the cancel
  hook then sets the radios whose stage was active `misconfigured` and starts the agent's
  episode. No command is left, so no Query follows.

Log lines for the Docker checks: `radio node created` (radio, agent, band), `M2 sent`
(radio, mid, m2s, build_us), `M2 dropped by test switch`, `Topology Query sent` (agent, radio),
`Topology Response handled` (agent), `topo_synchronized` (radio), `ssid mismatch`,
`em_config cancelled`, `renew sent` (agent, band), `wake complete: every radio sent a fresh M1` (agent),
`wake stopped after five Renews; these radios never answered` (agent, radios). An M1 without a peer model logs
`M1 dropped: no peer model for this agent`.

### Renew retry, admin wake and per-agent age (0014 D17, D18 R1, R2, S2-04; erratum E6)

One scheduler per device (`src/wake.rs`, `CtrlCore::wakes`, a `SortedVecMap` keyed by the
agent's AL MAC; no entry means no episode) serves both the 40 s cancel and the admin wakes, in
both modes. `CtrlRules::transient` (the 40 s path of a radio in `topo_sync_pending`) and
`CtrlRules::pre_process_cancel` (every cancel that reaches an active stage) set a cancelled
radio `misconfigured` and emit `RoleEffect::Renew`; the core turns each one into
`start_wake` for the radio's owner. `CtrlCore::apply_admission` (called by the admin requests,
see "Admin socket and save") applies a D15 transition and, when it asks for a wake and the device has radio
nodes, calls `start_wake` too, but only when the device is settled (erratum E10). A decision that asks
for a wake first empties the SSID list of each radio's `sent_m2` record, keeping the M1 MID and nonce
(the stale-M1 baseline), so the D6 check rejects a Response that still reports an old SSID. The device is
settled when it has no running episode and no radio in `wsc_m1_pending`, `wsc_m2_sent` or
`topo_sync_pending`. Otherwise the wake waits in `CtrlCore::deferred_wakes`. It starts at the end of
`received` or `tick` once the device settles, or once the agent has answered with no episode running, or at
`WAKE_DEFER_LIMIT` (25 s) in any case. An answer is a Topology Response that arrives while a radio of the
agent is in `topo_sync_pending`, passes the Query-MID check and that `topology::parse_response` accepts
(other TLV bodies are framed but not decoded), accepted or rejected by D6 (a heuristic: the agent normally answers only after its WSC
exchange); every M2 hand-off to the agent, the stateless Tear Down included, clears it. `tick` starts
deferred wakes before and after `wake_tick`, so a replacement due now is sent instead of the old retry. A later decision that asks for a wake restarts the deferral (new deadline, no answer; `forget` does not); an
eviction drops it. At the limit the deferred wake replaces a running episode.
Without this, Renews sent while the agent's earlier `cfg_renew` ran were all refused and a revoked radio
could keep its credentials (E9 item 6). The 40 s cancel's wake is not deferred.

`start_wake` takes every radio of the device as waiting, with the CMDU MID and nonce of its last
answered M1 (recorded only with the section), and sends the first Renew to the device at once (while unregistered, on the first tick
after registration). A second start in the same instant as a running episode's does nothing; a
later one (the 40 s cancel) replaces the episode with a fresh five. An admin decision waits for the
running episode instead (E10). Each Renew carries the band of the first
radio still waiting. The retries go out 1 s apart on the episode's own deadline, five Renews in
all, only while registered. A radio stops waiting when an M1 that is not a copy of that one (same MID
and nonce, a heuristic; upstream agents reuse the nonce, 0014 E6) is answered through the radio flow (the M2 is handed over, Tear Down included); when none is left the
episode ends. One second after the fifth Renew it ends, also while unregistered, and logs the
radios that never answered. A move or an eviction is not a
cancel: the radio leaves every episode (an eviction drops the agent's episode) and nothing is
sent. The retry is upstream's (`em_orch_ctrl.cpp:75-92,171-175,403-420`,
`em_configuration.cpp:850-938,6865-6866`, `EM_MAX_RENEW_TX_THRESH` 5 at `em_base.h:115`).

- `intentional-difference:renew-retry-per-device`: upstream counts Renews per radio node
  (`m_renew_tx_cnt`, `em_configuration.cpp:850-939`) and names that radio's band; the port's
  agent renews every radio on any Renew (0014 D17, E5), so the controller keeps one episode
  per device that stops when every radio has sent a fresh M1 since the start.

- `intentional-difference:renew-retry-counter-per-episode`: upstream carries the count from
  one episode to the next and clears it only at the threshold and in the `cfg_renew` cancel
  hook (`em_orch_ctrl.cpp:171-175,418-420`); a cancel here always starts at 0 (R1).
- `intentional-difference:renew-retry-without-cfg-renew-command`: upstream sends the retries
  only while a `cfg_renew` command is in progress (`em.cpp:546-559`) and cancels it type-wide
  after 10 s (`em_orch_ctrl.cpp:157-163`). The controller has no such command (R2).
- `intentional-difference:em-config-age-per-agent`: the 40 s test reads the stage's own age
  (`TransientOut::stage_elapsed`), and an accepted M1 restarts the age of the agent's
  `em_config` stages (`Orchestrator::reset_stage_start`). Upstream keeps one time for the
  command type and resets it for the whole type (`em_orch.cpp:72-88,129-138,222`), so a
  busy agent kept every other agent's timeout from firing. The M2 hand-off needs no second
  reset: it runs inside the same call at the same time.
- `intentional-difference:em-config-cancel-per-agent`: the cancel of a stuck radio in a state
  other than `topo_sync_pending` covers the radios of its agent, where upstream cancels the
  whole type (`em_orch_ctrl.cpp:142-150`); only the candidates of active stages are marked
  and renewed, by the cancel hook, as upstream.

The two cancel branches mark different radios. Rule (a): a radio in `topo_sync_pending` past 40 s
sets every radio of its agent `misconfigured` and starts its Renew episode, then cancels their `em_config`;
upstream's 40 s path does the same itself (`em_orch_ctrl.cpp:75-92`). Rule (b): a radio in any
other state past 40 s only cancels `em_config` for the radios of its agent (`transient`). Upstream
cancels the whole type there (`em_orch_ctrl.cpp:142-150`), and its cancel hook marks and renews
the candidates of the active stages only; a stage still pending is dropped silently
(`em_orch.cpp:278-302`). Here `pre_process_cancel` is that hook. So a radio whose `em_config` was
still queued is left `unconfigured` with no chain or Query until its agent sends a new M1, as
upstream; the hook of an active sibling starts the device's episode, which counts that radio
among the waiting ones (and its band can be the one the Renews carry, 0014 E6 L1). A
sibling whose finished stage is still in the orchestrator's active list is hooked, as upstream;
once its chain is destroyed it is left alone. The tests reach rule (b) by setting a
radio's state directly, or through the test-only hand-off failure, which leaves a radio in
`wsc_m1_pending` with its stage active. A failed M2 build no longer does this, since the M2 is
built before any state change (see M1 checks and eviction below).

### M1 checks and eviction (0014 D18 S2-03, S2-06, S2-08, Q1, R3)

`handle_wsc` checks an M1 in full before it changes anything: parse it (`M1 rejected`); the
routing RUID (`readers::radio_id`, the first TLV that carries one) must equal the RUID of
AP Radio Basic Capabilities (`M1 refused: the routing radio differs ...`); the sender must
have a peer model, also for a known radio (`M1 dropped: no peer model ...`); a new radio or a
move must leave the sender within `EM_MAX_RADIO_PER_AGENT` = 4 radios (`M1 refused: the
agent has the most radios allowed`). A refusal changes no node, link, owner, band, mismatch
flag, chain or deadline. The `wsc_m2_sent` rule (`M1 ignored`) comes after the checks and
applies to the radio's owner only and changes nothing, model order included. Then the M2 is
built and validated, still before any change: an M1 whose M2 cannot be built (`M2 could not
be built`, for example `max_bss` = 0) or fails validation (`M2 failed validation, not sent`)
changes no node, link, owner, mismatch flag, chain, deadline, retry counter, age, state or
model order. The peer model is refreshed in the eviction order only after a successful build.

- `intentional-difference:m1-validated-before-state`: upstream creates the node from the
  routing RUID with an unknown band before it parses the M1 (`em_ctrl.cpp:1259-1265`); here
  the M2 is also built and validated before any state change.
- `intentional-difference:radio-cap-per-agent`: upstream defines `EM_MAX_RADIO_PER_AGENT`
  (`inc/em_base.h:90`) and does not enforce it.
- `intentional-difference:radio-owner-move`: an M1 for a known radio from another agent
  moves it in one step (owner, profile, band, mismatch cleared, the old `em_config` removed,
  `wsc_m1_pending`, `reset_radio_per_radio_state`; log `radio moved to another agent`).
  Upstream keeps the node and the first owner's data model (`em_ctrl.cpp:1248-1253`), so the M2
  (`get_peer_mac()`, `em_configuration.cpp:4165`, `inc/em.h:721`) and the Query (`:959`) go to the
  first owner. Any agent with a peer model can take a radio until
  Stage 3 (accepted risk R4).
- `intentional-difference:mismatch-cleared-on-m1`: an accepted M1 clears `ssid_mismatch` on
  every radio of its agent.
- `intentional-difference:peer-model-lru-eviction`: peer models are evicted least recently
  heard from. A Search, an M1 whose M2 was built and validated (an M1 that is refused or
  that the owner's `wsc_m2_sent` rule ignores does not count) and a Topology Response
  refresh the model. Eviction removes the agent's `em_config` chains, then its radio nodes,
  links and per-radio state (`reset_radio_per_radio_state`), and logs
  `peer model evicted, the table is full`.

### Admission gate (0014 D14, D15, erratum E3)

The gate is on only when the reset file has an `em-rs:Config` section: `main` loads it with
`em_db::load_config_file`, `CtrlConfig::policy` carries it, and `CtrlCore::with_policy` turns it on
(log line `admission gate admission_gate=true`). Without the section nothing below applies, except the
band bullet at the end of the per-device section, which applies in both modes.

- `src/admission.rs` is pure. `transition` is the D15 table (every other pair is `Invalid`).
  `Admissions` keeps the durable Approved, Rejected and AutoRejected entries in file order (names
  kept), Discovered devices in memory (at most 256, oldest first contact evicted), the discovery
  timer from first contact (never extended), the AutoRejected capacity (oldest dropped first) and
  one cap of 256 on Approved plus Rejected (I10).
- A routed Search from an unknown device makes it Discovered. Peer-model eviction skips Approved and
  Rejected devices; when only those remain, the Search is answered and no model is created.
- The M1 gate: Approved gets M2 from its device profile (below); Rejected, Discovered,
  AutoRejected and unknown devices get one Tear Down, logged `device rejected` or
  `device pending approval` (I11). A non-admitted device with a peer model, naming a radio it already
  has or a new one while under the radio cap, goes through the normal radio flow with zero BSSs and reaches
  `topo_synchronized` (I15, 0005 A2: our agent lists the radio as an interface; the controller
  tolerates agents that send none).
- `intentional-difference:admission-gate`: every valid M1 is answered, except the owner's identical
  retransmission for its radio in `wsc_m2_sent` and an M1 with no BSS capacity (E4 items 5 and 6). An M1 from a sender without a
  peer model (upstream drops it when the radio is new, `em_ctrl.cpp:1254-1257`, and handles it with the
  existing node's model when the radio is known, `:1248-1253`), at the four-radio cap naming a new radio, or (non-admitted)
  naming another agent's radio gets a Tear Down built from the M1 alone, logged with its reason, and
  changes no radio, link or Query-MID state, so that radio does not enter topology synchronization (it
  only clears the answer of a deferred admin wake, E10); the device's
  other radios are unaffected (I12, E3 item 7).
  Only an admitted device's M1 refreshes its model in the eviction order (I13).
- Per-device M2 and Topology check (0014 D5, D6, D17, erratum E4), with the section only:
  - `per-device-m2-selection`: an admitted device gets its profile's rows for the M1 band, in list
    order, up to the radio's BSS capacity; no rows (or a band outside 2.4/5/6 GHz) gives a Tear Down.
  - Per radio, the SSIDs the last M2 carried and the answered M1's nonce are recorded.
  - `topology-ssid-per-device`: each reported radio with a BSS must be the agent's and each SSID in the
    AP Operational BSS TLV must have been sent to that radio (the BSS Configuration Report is not checked, as upstream); a configured BSS missing from the report is not a mismatch.
  - `topology-response-mid`: a Response must answer a Query sent since the agent's last radio-flow M2
    (the last 64 MIDs are kept; a stateless Tear Down does not clear them); others are ignored. A move clears the old owner's MIDs.
  - `topology-mismatch-not-latched`: a mismatch rejects the Response without setting the mismatch flag,
    so the next Query or the 40 s cancel recovers (J6). Limits in E4: steady unrelated traffic can postpone
    the cancel, a Renew answered with a fresh M1 starts a new episode, an earlier conforming report on a kept
    MID still completes sync, and after the 16-bit MID counter wraps a very late Response can match a reused MID.
  - `fresh-m1-supersedes`: an M1 for a radio in `wsc_m2_sent` with a new nonce restarts the exchange;
    an identical retransmission is still ignored.
- The radio's band follows every M1 answered through the radio flow (not a stateless Tear Down), as upstream (E4 item 7). RF Bands 60 GHz is kept as 60 GHz
  where upstream maps it to 6 GHz (`intentional-difference:rf-band-60-ghz-kept`, as node creation already did;
  `ba4180b:src/em/config/em_configuration.cpp:390-402`, `ba4180b:inc/em_base.h:153-157`).
- Discovered devices whose 24-hour timer expires become AutoRejected and are saved (internal save,
  below).

### Admin socket and save (0014 D16, erratum E7)

With the section, `run` binds the admin socket before the transport starts (`--admin-socket`, default
`/run/em-admin/admin.sock`): a stale socket is removed, a path that is not a socket is never deleted,
and the socket gets mode 0660. A socket counts as stale only when a connect to it is refused; a live one,
or one that cannot be probed, is kept and startup fails. Any failure there is fatal (`ActorError::AdminSocket`, exit 1; E7 M12).
Without the section no socket is created. `main` saves to the canonical reset-file path, so a symlinked
`Reset.json` is written through the link. A zero or multicast AL MAC is refused by every request and
ignored in a Search (E7 item 15). The client is `em-cli`; the wire format is `em_cmd::admin`.

- `src/admin_io.rs` (the I/O task) owns the only sender of the loop's application channel
  (`AdminInput`), because senders are never cloned (0004). It accepts at most 4 connections, checks the
  peer's UID (root or `admission.admin_uid`, else `forbidden`), reads one request within 2 s and 513
  octets, forwards it with a oneshot reply, and runs each file write in `spawn_blocking`, sending the
  result back as `AdminInput::Saved`. At stop it returns and drops the sender, the loop's stop signal.
  After writing a reply, it half-closes the write side and uses a separate pool of up to 16 drains
  to discard up to 64 KiB of unread input for up to 2 s before closing (erratum E8 item 9).
- `src/admin.rs` (in `CtrlCore`, pure) handles the requests. `list`, `show` and `profiles` always
  answer. Approve is applied only after its save is durable on disk: the core previews the transition,
  splices the would-be table (`em_db::splice_devices`), and replies once the write has renamed the
  file; a failed save replies `save-failed` and changes nothing. Reject, revoke and forget apply at
  once (a revoke's first Renew goes out in the same pass when the device has radio nodes, is settled and
  the controller is registered; an unsettled device's wake is deferred, E10), then save; a failed save keeps them in force,
  replies `save-failed-in-force` and retries every 10 s, as does a failed internal save. One save at a
  time: another mutating request replies `busy`. After `changed-on-disk` approves are refused until
  restart (M11). AutoRejected entries dropped by the byte budget leave the table only after the rename.
- `src/actor.rs` dispatches the core's save job to the I/O task, feeds `Saved` back through
  `save_finished`, and calls `poll_save` at the end of each pass; the retry time joins the core's
  deadlines only while no save is in flight (`AdminStore::retry_deadline`).
- Limits (E7 item 14): the socket file stays after exit; a panicked write leaves mutating requests
  `busy` until restart; a reply write has no time limit. The init script sets up `/run/em-admin` and its group;
  in Docker this is done by `docker/entrypoint.sh` in `HARNESS_MODE=s2a` (erratum E8 item 4).

## Running (note 0012 D7, D9)

```sh
cargo run -p em-ctrl --release -- \
    --control /tmp/al_em_ctrl_control_socket --data /tmp/al_em_ctrl_data_socket \
    --reset-file /nvram/Reset.json
```

- `--control` and `--data`: the AL-SAP sockets; the defaults are upstream's controller paths
  (`/tmp/al_em_ctrl_control_socket`, `/tmp/al_em_ctrl_data_socket`).
- `--reset-file`: the `Reset.json` whose `NetworkSSIDList` supplies the M2 rows; default
  `/nvram/Reset.json`. A missing or invalid file is logged and the process exits 1
  (`intentional-difference:reset-file-required`; upstream continues with no SSIDs).
- `--admin-socket`: the admin socket path, used only with the `em-rs:Config` section; default
  `/run/em-admin/admin.sock`. Its directory must exist; a failure to set it up exits 1.
- `--test-drop-first-m2`: test only. The first M2 is built and its outputs apply as after a
  real write, but it is not handed to the transport (logged `M2 dropped by test switch`).
  The Docker lost-M2 check uses it.
- A bad argument prints the usage on stderr and exits 2.
- Logs go to stdout as plain text; the level comes from `RUST_LOG` (default `info`).
- SIGTERM or SIGINT: the controller stops as described in "The loop" below and exits 0. A
  rejected registration, an ended transport or a changed AL MAC logs an error and exits 1.

### The loop (`src/actor.rs`)

One tokio loop per process drives the controller through `em_transport::run_loop`
([0019 R2, R4, R5](../../docs/0019-loop-on-tokio.md)). Each pass checks readiness before
servicing the data socket read (up to 64 frames), registration, the application channel
(which closes at stop), a received SDU for the role, and the data socket write, in that
order (0016 D3b). Each source after read can be serviced once per pass. The pass then runs
each due timer once, transport first and role second. `run_loop` performs the pass's
actions, delivers events, and yields if work is ready or waits for an event or deadline.

- **Link changes.** After each service in the pass, the app compares the transport's link
  with the one the role was last told, and tells the role the difference in order. A new session of a registered
  link gives `unregistered()` and then `registered()`, also when the loop never saw the link
  lost in between.
- **Frames.** A role frame goes straight into the transport's outbound buffer for the current
  session, stamped with that session and the recorded AL MAC. The buffer holds 4 MiB of
  stored encoded octets. When a frame does not fit, whole SDUs are dropped, oldest first,
  never one that has started or whose write is in flight (0016 E12 item 9; difference
  `tx-buffer`). If dropping cannot make room (the frame alone, or the frame and the protected
  SDU, are over 4 MiB), the new frame is refused and nothing is dropped. There is no separate pending queue.
- **Stop.** A future polled in the same task drops the application channel's sender when
  `stop` completes; the closed channel is the stop signal. The role gets no further input. In a
  session the transport then writes the frames it has queued for at most 900 ms and keeps its
  sockets open for 100 ms; without a session it finishes at once. `run` returns `Ok` and logs
  `transport stopped`.
- **Errors.** A transport that ends without a stop returns `ActorError::Transport` with its
  error. A changed AL MAC returns `ActorError::AlMacChanged` at once, without the transport
  stop.

Log lines the Docker checks can match (target `em_ctrl::actor`): `registered` (session,
al_mac), `new session, same AL MAC`, `link lost, waiting to register`, `transport stopped`, and
`transport ended with an error while stopping` (warn). The S2 lines above come from the core.
`em-ctrl stopped` (error) is logged by `main`.

### Tests

The package has 203 library tests, 9 in `tests/actor.rs`, 4 in `tests/admin.rs` and 5 in `tests/binary.rs`.

`tests/actor.rs` runs the controller against a fake AL-SAP service over UNIX sockets in a
temporary directory (a trimmed copy of `em-transport`'s test support), in paused time: a
Search answered with a Response on the live session, the same AL MAC on a new session (the
log shows the lost link first), a different AL MAC (fatal), a rejected registration (error
result, also on a reconnect), the stop path (under 1 s), and an M1 answered with an M2 followed
by a Topology Query on the role's own deadline. `tests/binary.rs` runs the binary with a
missing and an invalid reset file (exit 1), a sectioned file (admission on, admin socket listening on a
private path), an admin socket whose directory is missing (exit 1, bounded by a 10 s wait), and an approve
through a symlinked reset file that updates the link's target and keeps the link. `tests/admin.rs` runs the controller with a
real admin socket: an approve over the socket that is on disk before the reply arrives, the bind failure,
no socket without the section, and a regular file at the socket path left untouched. The admin core tests
(`src/admin_tests.rs`) cover the read requests, the approve-after-save rule, a failed write and a rename whose
directory flush fails, `busy`, the changed-on-disk latch, the byte-budget drop, the 10 s retry and the deadline while a
save is in flight; `src/admin_io.rs` tests the peer UID check, a malformed request, the 2 s read limit, the connection
cap, successive saves, the sender dropped at stop, and the stale-socket probe (a live socket is kept, also
when the probe is refused permission; a stale one is replaced).

The unit tests in `src/actor.rs` check the link-change function on its own (including a loss
the loop never saw), a role frame reaching the transport, the reconnect order, a protocol
deadline that waits for the reconnect (no frame during the outage), a changed AL MAC, the pass
ending when the transport finishes or the AL MAC changes, the role's pending deadlines after
a stop, and a stop with a frame in flight (within 1 s). The tests drive the pass with a clock
they move. They also check the 64-frame read budget, a role deadline due during a read
backlog, and a received Search producing a Response write in the same pass (0019 R6).

The core tests (`src/s2_tests.rs`, virtual time, `em-db`'s `load_reset_str` for the rows)
cover M1 routing (new node, reset, no peer model, a radio in `wsc_m2_sent`), an M2 that the
agent side accepts with the reset file's SSIDs, the output order (a radio in
`topo_sync_pending` after a second M1), a failed hand-off, `--test-drop-first-m2`, the
device-wide Query gate, a Topology Response, an SSID mismatch, the 40 s cancel with five
Renews per device, the retry (an M1 from every radio, a move and an eviction stop it; a second
cancel starts a fresh five; counts per device; the band of the first waiting radio; no retry
while unregistered, all five kept for a cancel while unregistered, the give-up after the fifth also
while unregistered; overlapping episodes of two devices; a stale pre-wake M1, a failed hand-off and a
move of one radio do not end the episode), the admin wake (approve, revoke, a decision
during a running wake waits for it, no wake without radio nodes or for an unchanged approve, nothing
without the section; E10: the expected SSIDs forgotten with the MID and nonce kept, a Response with the
revoked SSID rejected, the revoke during a settling device and during the approval wake each ending with Tear Down M2s to every
radio, release
when the device synchronizes or at the 25 s limit (off the tick grid), at once on a settled device, dropped
at eviction, not released by a malformed Response, one with an SSID outside the network list or an answer
from before a later M2 (radio flow or stateless Tear Down), restarted by a later decision that also clears
a recorded answer, one Renew when a retry falls on the limit), the per-agent 40 s age, the cancel scoped to one agent, and a
new `em_config` after the cancel.

The replay tests (`replay_same_seed_gives_identical_output`, `replay_core_seed_reaches_m2`, 0016
AC3) run a scripted session through `CtrlCore::with_sources`, with a fixed clock, the `SeededRandom`
source of `em-crypto` for the core, and a seeded test agent that builds the M1 (feature
`test-random`, enabled only in dev-dependencies). Two runs with the same seeds must give the same
frames and deadlines (the controller has no platform, so no platform requests). A run with a
different core seed must change the core's M2. They check output determinism only.

## Open points

- A Search that arrives before the first registration is dropped without a model, since
  no AL node exists to handle it (upstream creates the AL node before it can receive).
- A Search whose AL MAC or band cannot be read is dropped without a model, as upstream's
  routing returns before the commit.
- Messages other than a Search, an M1 and a Topology Response are ignored.
- The stop in a session takes at most 1 s (900 ms of writes, then 100 ms of linger; 0016 D3b,
  U8); without a session it finishes at once. Tests run it on the virtual clock.
- A transport that ends without a stop is always an error exit (1).
- `--help` is not special: it is an unknown option and exits 2.
- `CtrlConfig` has no reconnect delay: the transport's default of 2 s applies.
- `OrchRole::on_start` sees no node state, so `em.cpp:173-175` (`wsc_m2_sent` to
  `topo_sync_pending` when `topo_sync` starts) is a readiness effect of
  `ready_for_exec`, which the orchestrator applies just before it starts the node.
- Upstream's cancel hook also posts a `cfg_renew` bus event (`em_orch_ctrl.cpp:404-416`);
  the port sets the radio `misconfigured` and starts its device's Renew episode, which sends
  five renews in all (see "Renew retry").
- The Topology Response is validated at profile 3, and the SSIDs are compared with every
  row of the list, enabled or not. Upstream uses the peer's profile.
- A radio node's profile is the one in the agent's peer model. The M2 hand-off in the core
  only places the frame in the output queue and cannot fail outside the tests; the M2 is
  built and validated before any change.
- While an SSID mismatch is flagged the port sends no Query, and the 40 s topology path does
  not cancel that agent's `em_config` (the S3 path); a mismatched agent stays in
  `topo_sync_pending`.
- A radio node leaves the table only when its agent is evicted from the peer model table; a
  move keeps the node (0014 D18 Q1).
- `CtrlCore::new` takes the reset-file rows and the test switch; `CtrlConfig` gained both.
