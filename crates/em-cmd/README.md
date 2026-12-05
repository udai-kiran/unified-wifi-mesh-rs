# em-cmd

Shared command data and a read-only orchestration view. The S1 `DevInit` plan
and S2 `OneWifiCb`, `CfgRenew` and `EmConfig` plans share node keys and
orchestration and status enums. A chain owns its command; consumers borrow it
through `CommandView`. See [0012 D10](../../docs/0012-s1-discovery.md) and
[0013 D3–D4](../../docs/0013-s2-onboarding.md).

## Upstream source

- `src/cmd/em_cmd_dev_init.cpp:38-55` (the two-stage plan)
- `src/cmd/em_cmd_onewifi_cb.cpp:38-54`, `src/cmd/em_cmd_cfg_renew.cpp:29-45`,
  `src/cmd/em_cmd_em_config.cpp:38-71` (S2 command plans)
- `src/orch/em_orch_agent.cpp:347-353,397-405`,
  `src/orch/em_orch_ctrl.cpp:530-545,593-599` (candidate and BSS-delete inputs)
- `inc/em_base.h:3667-3674,3694-3704` and `src/em/em.cpp:283-293` (states and status)

Base: `rdkcentral/unified-wifi-mesh` @ `ba4180b`.

## Open points

- The plan exposes its upstream `submit` flag as `PlanStage::submit`; the
  role's `pre_process` return determines whether that stage is admitted, as in
  `src/orch/em_orch.cpp:52-64` and `src/orch/em_orch_agent.cpp:317`. An S1
  role should return the plan's flag after performing its stage's effects.
- `ActiveOp::stage` is the zero-based index into the complete plan, including
  stages that only pre-process. Its command becomes visible through `active`
  when execution starts, matching the pointer assignment in
  `src/em/em.cpp:86-92`.
- `OneWifiCb` carries radio node keys in platform order; confirmed BSS records
  live in the role's model. The per-device list follows 0013 D4, while upstream
  selects one candidate from the first BSS. `CfgRenew` carries the radio keys
  the Renew covers, in node order (0014 D17); upstream names one radio.
  `EmConfig` carries a radio key and the agent AL MAC for BSS deletion. Callers
  are responsible for supplying radio-kind keys.
- `EmConfig` stops after `TopoSync`; the rest of upstream's plan is deferred
  by 0013 D3.

## Admin protocol (`src/admin.rs`; 0014 D16, erratum E7 items 1 and 2)

The wire format shared by `em-ctrl`'s admin socket and `em-cli`, with no I/O: `AdminRequest` and
`AdminReply` with `encode_request`/`decode_request` and `encode_reply`/`decode_reply`. A request is
one ASCII line `em-admin/1 <verb> [args]\n` of at most `MAX_REQUEST_LEN` (512) octets; a reply is a
status line (`em-admin/1 ok <kind>` or `em-admin/1 err <code>`), body lines, then EOF, at most
`MAX_REPLY_LEN` (64 KiB). The twelve `ErrorCode`s travel in kebab case. Device names are
percent-encoded by `encode_name`; `decode_name` enforces E2 I5 (at most 64 octets, no control
characters), and `is_valid_profile` checks a profile name (1 to 32 octets of ASCII letters, digits, `_`, `.`, `-`). Decoders reject anything
outside the grammar (extra spaces, `\r`, unknown verbs, kinds or codes) rather than guess.
The protocol has no upstream counterpart.

## Status

S1 and S2 command and view types are implemented. The S2 role flows that use
them are in `em-agent` and `em-ctrl` (0013 D3 and D4). The admin protocol is
implemented (Stage 3 brief 7) and used by `em-ctrl` and `em-cli`.
