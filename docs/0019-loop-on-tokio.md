# 0019: Remove `LoopCore`: the agent and controller loop in plain tokio

| | |
|---|---|
| Status | **Accepted** (2026-12-03, user), rev 1. Direction chosen by the user ("do A": remove `LoopCore` and migrate the loop to tokio); R1 to R9 accepted; O1 to O3 decided as proposed (U1 to U3 below); erratum E1 |
| Date | 2026-12-03 |
| Follows | [0016](0016-sans-io-cores.md) D1, D2, D3, D3b, D4, D5, U13 to U16, U19, U28, E11, E12, E13; [0017](0017-verification-workflow.md) A2, A3; [0004](0004-runtime-and-ownership.md) R1, R3, R4 |
| Amends | 0016 D2 (the `em-event-loop` crate, `LoopCore`, the runtime-free driver and its `Io`/`App` traits are removed; the loop is tokio code), D3 (the pass mechanism is written in each loop application), D7 (P6 and the `LoopCore` model test are retired), D8 step 3, AC1 and AC3 (the `em-event-loop` items), U13 to U16 and U28 (superseded), E11 item 5 and item 7 (the yield moves into the tokio round, unchanged in effect); 0017 A2 (a), (c) and A3 (no proven core remains; `crates/em-event-loop/verify/` is deleted); 0018 (its sentence "`em-event-loop` is unchanged (frozen, 0017 A3)" no longer applies; the rest of the deferred note is unaffected) |
| Affects | `crates/em-event-loop` (deleted); `em-transport` (`handler.rs`, `tokio_io.rs`, `lib.rs`, `examples/alsap_probe.rs`, `tests/loop_support/`, `src/handler/tests.rs`); `em-agent` and `em-ctrl` (`actor.rs` and tests); workspace `Cargo.toml` and `Cargo.lock`; `STATUS.md`, READMEs |

## Context

Note 0016 split the agent and the controller into pure cores driven by one event loop per process. The loop is the
`em-event-loop` crate: `LoopCore`, a runtime-free, turn-by-turn scheduler (sources with an order, budgets, ready and pause
flags; handlers with deadlines; `next_turn()` answers `Serve`, `Deadline` or `PassDone`), plus a generic async driver `run`
over two traits, `Io` and `App`. `LoopCore` was written in the Aeneas style and proved in Lean (0017), and its proofs were
frozen by 0017 A2 (c). The tokio `Io` lives in `em-transport` (`TransportIo`, 0016 U19).

Where it is used today (`3d7eb2d`):

| Crate | Use |
|---|---|
| `em-transport` | `TransportHandler` takes `&mut LoopCore<Instant>` in `new`, `send`, `stop`, `on_event` and `serve`, and sets its own sources' ready flags and its timer deadline in `refresh` (`handler.rs:143-387`); `TransportIo` implements `em_event_loop::Io` (`tokio_io.rs:348-391`); the probe (`examples/alsap_probe.rs`) and the loop test role (`tests/loop_support/mod.rs`) implement `App` |
| `em-agent`, `em-ctrl` | `AgentApp`/`CtrlApp` implement `App`: five sources (read 64, registration 1, application 1, received 1, write 1) and two timers (transport, role), as in 0016 D3b; `run` drives them with `em_event_loop::run` (`em-agent/src/actor.rs:36-56`, `:310-350`, `:400-430`) |
| `em-event-loop` | 291 lines of `LoopCore`, 134 lines of driver, 45 tests, `verify/` (Lean, scripts, mutants) |

What the abstraction costs now:

- **Indirection.** Every source and timer has a numeric id; every handler reports readiness into the scheduler after
  every change (`refresh`) and is called back with a `Turn` that it must match against its own ids. The order of a pass,
  which is the actual policy (0016 D3b), can only be read by combining the `BUDGETS` array, the id constants and the
  `LoopCore` spec.
- **A second I/O abstraction.** The `Io` trait exists so that the driver needs no runtime; there is one implementation,
  and it is tokio (`TransportIo`).
- **Verification overhead without a current user.** 0017 A2 cut the proof workflow back because it found no Rust defect
  and the Rust tests caught every planted bug; `LoopCore` is the only proven core and is frozen. Nothing scheduled
  (0016 D6 `Offload`, secure-onboarding stages) needs the pause flags or the generic time type.

What must not be lost: the D3b policy (order, budgets, readiness re-checked at every turn, deadlines after the sources,
transport timer before the role timer), the driver rule (every action of a pass is performed before the next wait;
no wait while a source is ready; a yield between busy passes), and every E11 lesson (yield between passes on a
current-thread runtime; `yield_now` polls the wait branches without blocking; writable before readable in the `select!`).

## Decision

### R1. Delete `em-event-loop`

The crate is removed: `LoopCore`, the driver (`run`, `Io`, `App`), the tests, `verify/` (Lean, extraction, mutants,
`spec-en.md`), and the workspace member. Git history keeps it; the last commit with the crate is the commit before the
one that deletes it, and `3d7eb2d` is cited as the reference in doc comments. No other crate gains a dependency.

### R2. The pass is plain code in each loop application (amends 0016 D3)

Each loop application (`em-agent`, `em-ctrl`, the probe, the loop test role) has a synchronous method

```rust
fn pass(&mut self, now: Instant, actions: &mut Vec<IoAction>)
```

that serves the D3b sources in order, each **while it is ready and under its budget, checking readiness again before
every turn**, then runs each **due** timer once, transport timer first, role timer second. Budgets are named constants
next to the code (`READ_BUDGET = 64`, the others 1). A source is never revisited after the pass has moved past it, as in
`LoopCore` (`first_eligible_source` scans forward from the last source served). A timer is due when its deadline is at or
before `now`; the deadline is read from the handler or the role core when the deadline phase reaches it, so a deadline set
during the pass counts (as `LoopCore`'s `set_deadline` during a pass did). Pause flags are not carried over: nothing uses
them (0016 D6 `Offload` is not built; when it is, its note adds the pause to `pass`).

The 0016 D3b table (order, budgets, which source is paused while a job is out) stays the policy and stays in 0016; this
note changes where it is written, not what it says. **No observable behaviour changes**, so there is no new row in 0016's
intentional differences.

### R3. `TransportHandler` without the scheduler (amends 0016 D4's handler wiring)

`TransportHandler` keeps its state and its rules (`handler.rs`), and loses `LoopCore`, `TransportSources`, `SourceId`,
`HandlerId` and `Turn`:

| Today | After |
|---|---|
| `new(policy, now, sources, &mut LoopCore)` | `new(policy, now)` |
| `refresh(&mut LoopCore)` sets three ready flags and a deadline | three queries, `read_ready()`, `registration_ready()`, `write_ready()`, plus `next_deadline()`, each the exact expression `refresh` computes today |
| `serve(turn, now, &mut LoopCore, actions) -> bool` | `serve_read(now, actions)`, `serve_registration(now, actions)`, `serve_write(now, actions)`, `tick(now, actions)` (public) |
| `send`, `stop`, `on_event` take `&mut LoopCore` | they do not |

The bookkeeping `serve` does today (`last_now = now` before each turn) moves into the four public methods unchanged.

### R4. The round is tokio code next to `TransportIo` (amends 0016 D2's driver, U14)

`TransportIo` no longer implements a trait. Its methods become inherent: `now`, `wait(deadline)` (async),
`yield_now` (async), `poll_events`, `perform`; their bodies do not change (E11 items 5, 7, 9 stay as they are).

The round loop moves from `em_event_loop::run` into `em-transport`'s tokio module as

```rust
pub trait LoopApp<E> {
    fn on_event(&mut self, event: IoEvent<E>);
    fn pass(&mut self, now: Instant, actions: &mut Vec<IoAction>);
    fn has_ready_source(&self) -> bool;
    fn next_deadline(&self) -> Option<Instant>;
    fn finished(&self) -> bool;
}

pub async fn run_loop<E: Send, A: LoopApp<E>>(io: &mut TransportIo<E>, app: &mut A)
```

with the driver's rules word for word (0016 D2 driver rule, E11 items 5 and 7): deliver the events available; until
`finished()`: one pass at `io.now()`; perform every action of the pass in the order produced; deliver events; stop if
finished; if a source is still ready, `yield_now`, else `wait(next_deadline)`; deliver events. `finished()` is checked only
between passes. This is about 30 lines of tokio code, tied to `TransportIo`, with one implementation per loop
application. It is kept as one function rather than written out in each of the four applications because its ordering
rules are the subtle part (O1).

### R5. `em-agent` and `em-ctrl`

`AgentApp` and `CtrlApp` implement `LoopApp` instead of `App`. `serve(turn, ..)`'s per-turn work (the
`finished()` guard, then `sync_link` and the role refresh after every turn) stays per turn inside `pass`: after each
served turn the app runs `sync_link`, exactly where `serve` runs it today. `refresh`'s two outputs become the
`RECEIVED` readiness (`role_is_active() && handler.received_ready()`) and the role deadline (`None` while not active),
read by `pass` and `next_deadline`. `run` keeps its signature, its forwarder (`forward_confirmations` /
`close_application_on_stop`) and its end handling; it calls `run_loop` instead of `em_event_loop::run`. Log lines are
unchanged (0016 D5).

### R6. Verification after the change (amends 0017 A2, A3; 0016 D7, AC3)

- **No proven core remains.** 0017's A2 (a) list becomes empty; any future proof target needs a user decision, as A2
  already says. The workflow of 0017 (spec, then tests, Codex review) stays for other cores.
- **Retired:** the `LoopCore` spec examples (34), its model test (1) and the driver tests (10), with `verify/`. P6 is
  retired with `LoopCore`.
- **What replaces them:**
  - the D3b pass in each role, by unit tests on the existing deterministic harness (the test plays the `Io` and calls
    `pass` with a clock it moves): sources in order; the read budget of 64 per pass (65 frames waiting: 64 handled, the
    65th in the next pass); readiness re-checked at every turn (a role frame produced on the received turn is written in
    the same pass); a due deadline runs although the read source is still ready; transport timer before role timer;
    no turn served after `finished()`;
  - the driver rules, by the existing socket tests in `em-transport/tests/loop_session.rs` (the E11 starvation, yield
    and stop tests) plus any driver test with no counterpart, ported to `loop_session.rs`. The implementation step lists
    each of the 10 driver tests with its replacement (R8).
- Every other test keeps its assertions (0016 AC2): `loop_session.rs` (66), the handler tests (rewritten to call the R3
  methods instead of feeding turns), the agent and controller actor tests, `docker/run-s0.sh` to `run-s2.sh`.

### R7. 0004 and the rest of 0016 stand

One loop per process owns the data model through the role (0002 D1 as amended by 0016) is unchanged. 0004 R3, R4 and R6
as amended by 0016 D2 are unchanged in substance: one tokio task per role, timers as the loop's deadline. The cores, the
D1 core rule, D4 `TransportCore`, D5 and E15 (clock and randomness as inputs, replay tests, clippy bans) are untouched.

### R8. Order of work

1. This note accepted by the user.
2. `em-transport`: R3 (`handler.rs` and its tests), then R4 (`tokio_io.rs`), then the probe and `tests/loop_support/` on
   `run_loop`; the `em-event-loop` dependency removed from `em-transport`.
3. `em-agent` and `em-ctrl` on `run_loop` (R5), in parallel, with the R6 pass tests.
4. Delete `crates/em-event-loop` and the workspace member; `Cargo.lock` regenerated (only the crate's entries go).
5. Documentation: `STATUS.md` (component rows 7 and 15, a log entry, follow-ups), the crate READMEs, the root README
   status line, 0016/0017/0018 status lines pointing here, the tracking page §9.
6. Checks: the standard set on stable and 1.85.0, the generator tests, `docker/run-s0.sh` to `run-s2.sh`; one Codex
   review of the whole change (0017 A2 (d)).

### R9. Parity

Nothing here touches upstream parity: the loop is a port-only construct (0016 D2). No parity cite changes.

## Alternatives considered

| Alternative | Why not chosen |
|---|---|
| B: keep the driver and its `Io`/`App` traits, drop only `LoopCore` | Keeps a runtime-free abstraction with one implementation; the traits exist only to keep tokio out of a crate that no longer needs to be proved |
| C: back to the pre-0016 actors joined by channels (`b6995f2`) | Brings back the inner channels and two `select!` loops that 0016 replaced, and the tests retired with them |
| Write the round loop out in each of the four applications (no `LoopApp`) | Four copies of the ordering rules of R4 (when `finished()` is checked, actions before the wait, yield or wait); the probe and the test role would drift from the daemons (O1) |
| Keep `LoopCore` but stop maintaining the proofs | Already the state since 0017 A2; leaves the indirection that motivates this note |

## Acceptance criteria

1. No crate depends on `em-event-loop`; the crate and its member are gone; no new dependency anywhere.
2. Every test that existed keeps its assertions or is listed as retired with its replacement (R6); the R6 pass tests
   exist and fail when the pass order or the read budget is changed (each shown once by a planted change).
3. `docker/run-s0.sh`, `run-s1.sh`, `run-s2.sh` pass.
4. The standard checks pass on stable and 1.85.0 (`cargo test --workspace`, clippy pedantic with `-D warnings`, `fmt`,
   `doc`); the generator tests pass.
5. `STATUS.md`, the READMEs and the referenced notes' status lines are updated.

## Open points (decided)

| Id | Question | Proposed |
|---|---|---|
| O1 | One shared `run_loop` with a small `LoopApp` trait in `em-transport` (R4), or the round written out in each application with no trait | Shared `run_loop` |
| O2 | `spec-en.md` of `em-event-loop`: delete with the crate, or move to `docs/` as the record of the D3b pass rules | Delete; R2 and the R6 tests carry the rules, and git keeps the file |
| O3 | Name of the pass budgets: constants in each role crate (as `BUDGETS` is today), or a shared `LoopBudgets` in `em-transport::policy` | Constants in each role crate (0016 U15: policy lives in the applications) |

## User decisions

| Id | Date | Decision |
|---|---|---|
| U1 | 2026-12-03 | O1: one shared `run_loop` with the `LoopApp` trait in `em-transport` |
| U2 | 2026-12-03 | O2: `spec-en.md` is deleted with the crate |
| U3 | 2026-12-03 | O3: pass budgets are constants in each role crate |

## Errata

- **E1 (2026-12-03, implementation): the driver tests' replacements (R6).** R6 said each of the 10 driver
  tests of `em-event-loop` (`src/driver_tests.rs` at `3d7eb2d`) is listed with its replacement, and any test
  with no counterpart is ported to `loop_session.rs`. `run_loop` is tied to the concrete `TransportIo`, so the
  driver's fake-`Io` tests cannot be ported as they were, and four rules have no socket-level observable. Those
  four are held by the structure of `run_loop` and by types instead; the coordinator's review and the 1b
  verification checked `run_loop` statement by statement against `driver.rs` `run` at `3d7eb2d` (only `core`
  replaced by `app`).

  | Driver test (retired) | Replacement |
  |---|---|
  | `actions_are_performed_in_order_before_the_next_poll` | Structural: one `for action in actions.drain(..)` loop before the next `deliver_events`. Indirectly every `loop_session.rs` test that checks write order |
  | `events_between_passes_are_delivered_without_a_wait` | Structural: `deliver_events` right after the actions are performed |
  | `a_source_still_ready_after_a_pass_gets_another_pass_at_once` | `loop_session.rs`: `continuously_ready_sender_does_not_starve_reads`, `..._on_a_current_thread_runtime`, `continuously_ready_reads_do_not_starve_the_sender` |
  | `events_that_arrive_during_the_yield_are_served_by_the_next_pass` | `loop_session.rs`: `registration_completes_while_the_application_channel_is_always_busy`, `blocked_write_resumes_while_the_application_channel_is_always_busy` (0016 E11 item 7) |
  | `wait_gets_the_next_deadline_and_the_due_deadline_runs` | `loop_session.rs` timer tests: `stop_whose_writes_cannot_finish_ends_within_900_ms_plus_the_linger`, `loop_stays_for_the_linger_after_the_sender_is_dropped_and_then_ends` |
  | `a_source_ready_after_every_turn_does_not_hold_back_a_due_deadline` | `em-agent` and `em-ctrl`: `a_due_role_deadline_runs_while_the_read_source_stays_ready` (the pass level, R6) |
  | `finishing_stops_after_the_last_pass_actions_are_performed` | `tokio_io.rs`: `run_loop_performs_the_last_pass_actions_and_delivers_their_events` (added after the first review); the stop path also by `loop_session.rs`: `dropping_the_sender_writes_the_queued_sdus_lingers_and_ends_ok` |
  | `nothing_ready_and_no_deadline_waits_with_none` | Structural: `io.wait(app.next_deadline())` in the only non-ready branch |
  | `the_run_future_is_send` | `tokio_io.rs`: `run_loop_future_is_send` (ported) |
  | `no_action_is_performed_before_the_pass_ends` | By types: `LoopApp::pass` has no access to `TransportIo`; it can only push to `actions`, which `run_loop` performs after `pass` returns |

  Several replacements are partial: the busy-source, busy-channel and timer tests over sockets assert that
  progress happens and when the loop ends, not the exact count of yields, waits and passes that the fake-`Io`
  tests asserted. The two rows whose rule had no direct test at all after the first review get one:
  `run_loop_performs_the_last_pass_actions_and_delivers_their_events` (`tokio_io.rs`) for
  `finishing_stops_after_the_last_pass_actions_are_performed`, and `a_due_transport_timer_runs_before_a_due_role_timer`
  (em-agent, em-ctrl) for the order of the two timers (the spec example `s8_two_due_handlers_run_in_order`); each
  is shown to fail under its planted change.

  The `LoopCore` spec examples (34) and model test (1) are retired with `LoopCore`; the D3b pass rules they
  stood for in this project are pinned by the R6 pass tests, each shown to fail under its planted change.

  **Known gap (low):** no test fails if the application source and the received source swap places in a
  role's `pass` (R6 lists "sources in order"). The order is visible in `pass` and was checked by reading it
  against 0016 D3b and `LoopCore`; the read budget, the received-before-write order and the timer order are
  pinned by tests.

  Also retired, because the API they checked is gone: in `em-transport/src/handler/tests.rs`, the rig's
  `assert!(served, ...)` (a turn given to the handler was served) and the test `a_foreign_turn_is_not_served`.

  **Test role only, not the daemons:** the loop test role (`tests/loop_support/mod.rs`) reads "the channel to
  the test has room" live in each pass, where `LoopCore` kept the value sampled at the last refresh. When the
  test frees a slot, the loop may now forward the next SDU before the test's `AppInput::Wake` arrives. This
  makes forwarding at most earlier, never later; `loop_session.rs` passes with its tests unchanged (one comment
  now names `TransportIo::yield_now`). The agent, controller and
  probe have no such input.

## Revision history

- erratum E1 (2026-12-03): the replacements of the 10 driver tests, four of them held by structure and types rather than tests. Recorded as an erratum, not by editing R6.
- rev 1 (2026-12-03, accepted): after the user chose option A; R1 to R9 and O1 to O3 as proposed accepted the same day.
