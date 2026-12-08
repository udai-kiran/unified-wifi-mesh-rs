# 0014: A `Reset.json` extension for per-AP profiles, and an AL MAC derived from the base MAC

| | |
|---|---|
| Status | **Accepted** (2026-11-22, user), rev 8 after two rounds of pre-implementation review. Open choices 3 and 6 wait for the Stage 1 result; the 0012 D9 amendment is conditional on Phase C. Phase A done (closed 2026-12-09, erratum E11): D2 to D4 implemented in `em-db` (erratum E2, 2026-12-03); D5 in `em-core`; D14 and D15 in `em-ctrl` (erratum E3); D5 selection, D6 and D17's fresh-M1 rule in `em-ctrl` (erratum E4); D17's agent change in `em-agent` (erratum E5); D17's per-device retry and wake in `em-ctrl` (erratum E6); D16 (erratum E7); D11 Docker checks (erratum E8); errata E9 and E10 close review items. Phases B and C not started |
| Date | 2026-11-22 |
| Upstream | `rdkcentral/unified-wifi-mesh` @ `ba4180ba36748629f10c20babc4320dd69c9db4f` |
| 1905 layer | `rdkcentral/ieee1905-rs` @ `a6443225db82f7e8aed1c29644d2ed0b947b4d6e` |
| Platform source read | `rdkcentral/OneWifi` @ `59be72f` |
| Follows | [0013](0013-s2-onboarding.md) D2, D6, D7, E1; [0012](0012-s1-discovery.md) D9; [0011](0011-em-transport-s0.md); [0010](0010-vertical-slices-and-transport.md) D1 (slice order) |
| Amends, if accepted | 0013 D2 (an optional port section in the reset file), D4 (a Renew re-runs WSC on every radio), D6 (`m2-row-search`: rows come from the device's profile), D7 (per-device SSID check, Response MID, fresh M1, mismatch latch, owner update, per-agent `em_config` age, renew retry); 0013 E2 (renew retry decided); 0012 D9 (the registered AL MAC is checked against the expected one, Phase C); 0010 D1 (slice order); 0002 D2 (`em-cmd` carries the admin protocol) |
| Affects | `em-db` (section, source bytes and splice), `em-types` (a MAC helper), `em-cmd` (admin protocol), `em-orch` (per-node `em_config` age), `em-core` (M2 row order, renew counter), `em-agent` (Renew on every radio, multi-radio timeout), `em-ctrl`, new `em-cli` crate, `docker/`, and a patch to `ieee1905-rs` (Phase C) |
| Spec | EasyMesh §5, §6.1, §7.1, §13; IEEE 1905.1 §3.1, §4.4, §7.1.1, §10.1.3 |

## Context

### What the controller does today

`em-ctrl` loads one network-wide `NetworkSSIDList` from `/nvram/Reset.json` (0013 D2). For each M1, `build_m2`
(`crates/em-core/src/wsc.rs:701-748`) walks the haul indices `0..min(max_bss, 5)` and takes the first enabled row
matching that haul, the radio's band and the M1's authentication flags. This has four limits:

1. **No per-AP choice.** The sender is not an input, so two APs with the same bands and authentication get the same
   networks.
2. **One network per haul type per radio.** The haul types are fronthaul (0), backhaul (1), IoT (2), configurator (3)
   and hotspot (4) (`inc/em_base.h:2489-2494`). A second network on a radio must use another haul type.
3. **The haul index is capped by `max_bss`.** With `max_bss = 2`, only hauls 0 and 1 are considered, so a hotspot
   network is dropped even when the radio has a free BSS.
4. **The SSID check is global.** A Topology Response passes if each SSID appears anywhere in the list
   (`crates/em-core/src/topology.rs:292-302`, as upstream).

### What the standards require

- The controller answers each radio's M1 with one M2 per BSS to configure, or one Tear Down M2, within one second, and
  sends no more M2s than the radio's advertised maximum (EasyMesh §7.1). Each M2's N2 is unique.
- How the controller **chooses** those BSSs is not defined. §7.1's footnote says the specification "only partially
  defines" the controller's algorithms. A per-AP policy is therefore allowed, and so is a shared list.
- The controller "shall configure at least PSK on at least one fronthaul BSS" (§7.1).
- The AL MAC is "a locally administered" EUI-48 that uniquely identifies the abstraction layer (1905.1 §3.1). It must
  not conflict with any other MAC or AL MAC in the 1905 network (§4.4).
- A role configured out of band "shall be stored in non-volatile memory" and used after a restart (EasyMesh §6.1).

"Multi-AP Profile" in EasyMesh means the **feature level** (Profile-1 to 3). This note calls the new concept a
**device profile** and never shortens it to "profile" where the two could be confused.

### How the AL MAC is set today

The pinned daemon uses the MAC of its `--interface` as the AL MAC (`ieee1905-core/src/main.rs:126`,
`interface_manager.rs:65-78`) and has no option to change it. `em-ctrl` and `em-agent` learn it at registration.

RDK's Banana Pi script derives every Wi-Fi MAC by adding to the `erouter0` or `eth0` MAC, uses `wifi1.3`'s MAC as the AL
MAC, and writes it to `/nvram/EasymeshCfg.json` (OneWifi `config/openwrt/banana-pi/wifi_interface_up.sh:17-55,124-153`).
That AL MAC is not forced to be locally administered, and it equals an interface MAC.

### Evidence from this host and disposable experiments

Run on 2026-11-22. Nothing in the repository or the pinned daemon was changed.

| Observation | Result |
|---|---|
| Host physical NICs (`enp5s0`, `wlp6s0`) | `addr_assign_type` = 0 |
| Host bridges and veths | `addr_assign_type` = 3 (set) |
| Container `eth0` (veth, MAC from compose) | type 3 |
| Same container after `ip link set … address` | still type 3, and `ip -j link` reports no `permaddr` |
| Device tree on this x86 host | absent (`/sys/firmware/devicetree/base` does not exist) |
| Daemon with only the AL MAC changed | registers with the new AL MAC, but **onboarding fails**: `em-ctrl` never receives a Search |
| Cause | SDU delivery treats the Ethernet source as the sender's AL MAC and compares the frame destination with the AL MAC (`cmdu_handler.rs:971-982`) |
| Both daemons with that delivery path fixed (20 changed lines) | **Two-radio onboarding completes** to `topo_synchronized` on both sides, with AL MACs `06:42:…` over interfaces `02:42:…` |
| **Patched controller daemon, stock agent daemon** | **Onboarding fails.** In 75 s the agent sent 154 Searches and the controller sent 154 Responses, but the agent never saw one |

The sender's Ethernet source is its interface MAC (`cmdu_proxy.rs:901`), and a stock receiver looks that up as an AL MAC
(`cmdu_handler.rs:980`). **A separate AL MAC therefore needs the receive fix on every daemon in the network.**

The experiment's patch is at `/home/udai/MEGA/learning-tracking/wifi-easymesh-r6/init-config/spike-ieee1905-al-mac.patch`.
It reads the AL MAC from an environment variable and is evidence only. It proves one onboarding, not the daemon's other
paths: `run-s0/s1/s2`, the eviction run, LLDP and link metrics were not run with it. `cmdu_handler.rs` has 78 non-test
lines naming `source_mac` (45 outside logging), and each needs checking. Two daemon `ERROR` lines ("missing
Profile2ApCapability TLV") appeared on M2. That handler logs this for any WSC without the TLV (`cmdu_handler.rs:840-841`),
so the patch does not cause them.

## Decision

### D1. Scope and phases

The work is three phases, so per-AP configuration does not wait for the daemon:

- **Phase A:** the `Reset.json` extension, admission and per-AP selection (D2 to D6, D10 to D18). Works with the stock daemon.
- **Phase B:** read the base MAC, derive the AL MAC, and run D9 **step 1 only**: resolve once per boot, store it, log it. Nothing applies it.
  The stock daemon keeps the interface MAC as the AL MAC.
- **Phase C:** D9 steps 2 to 4 (daemon `--al-mac` and the registration check). **It needs the receive fix on the controller's and every
  agent's daemon**, so it cannot ship for the controller alone (open choice 3).

**Section presence is the branch.** With `em-rs:Config` present, D4 to D6, D14 to D16, and D17's wake and fresh-M1 rule apply. Without
it, the controller keeps today's policy: global haul-order selection, the global SSID check, no admission gate, no admin changes and no
file-mode check. D18 (S2 hardening), D17's agent change (Renew on every radio, multi-radio timeout) and the bounded read apply in **both**
modes, and after Stage 3 so does the per-device retry.

Agent base-MAC derivation stays out of scope (open choice 6), but the agent's daemon patch is in scope for Phase C.

### D2. One file: `Reset.json` with an optional port section (user decision)

There is **no separate `init_config.json`**. The port adds one top-level member, `em-rs:Config`, beside upstream's
`wfa-dataelements:Reset`. The path and flag stay as they are: `/nvram/Reset.json` and `--reset-file`.

**Nothing rejects the new key** (checked 2026-11-22):

- Upstream looks up `wfa-dataelements:Reset` by name and reads named children (`dm_easy_mesh.cpp:862-864,894-958`).
- The port's loader accepted a new key at the top level, inside the Reset object and inside a row, in a scratch probe.
- Upstream's CLI decodes and re-encodes the file's known fields in memory, so it drops the section from what it sends but does
  not rewrite the file (`src/cli/em_cli.cpp:52-61`).

**Key matching.** The port matches `em-rs:Config` exactly and case-sensitively. A second top-level member with the same name, or one that
differs only in ASCII case, is a load error, because upstream's lookup ignores case and a stale copy could carry another policy.

**Size limit if upstream reads the same file.** Upstream reads the file with an unbounded `strncat` into `subdoc->buff`, which sits 64 octets
into a 4096-octet stack buffer (`em_cmd_exec.cpp:54-76`, `em_base.h:421`, `em_cli.cpp:43-52`). So at most **4031 octets** of file fit, plus the
terminating NUL; upstream's sample file is 3064. A larger file can **overflow upstream's stack**. With `shared_with_upstream` true, the limit is enforced at load (D4) and on every
save (D16).

- Read once at startup. There is no hot reload; changes made through `em-cli` (D16) apply without a restart.

### D3. Schema (version 1)

```json
{
  "em-rs:Config": {
    "version": 1,
    "base_mac": { "strategy": "json_file", "mac": "d8:3a:dd:a2:05:5c" },
    "device_profiles": {
      "default": { "bands": { "2.4": ["Home", "Backhaul"], "5": ["Home", "Guest", "Backhaul"] } },
      "garage":  { "bands": { "2.4": ["Guest"] } }
    },
    "devices": {
      "02:42:c0:a8:65:02": { "name": "garage-ap", "state": "approved", "device_profile": "garage" },
      "02:42:c0:a8:65:09": { "name": "old-ap", "state": "rejected" },
      "02:42:c0:a8:65:0a": { "state": "auto_rejected" }
    },
    "admission": {
      "discovery_timeout_secs": 86400,
      "auto_rejected_capacity": 64,
      "shared_with_upstream": true,
      "admin_uid": 1000,
      "vendor_manifests": []
    }
  },
  "wfa-dataelements:Reset": {
    "Interfaces": {},
    "NetworkSSIDList": [
      { "SSID": "Home", "PassPhrase": "change-me-home", "Band": ["2.4", "5"], "Enable": true,
        "HaulType": ["Fronthaul"], "AuthType": "WPA2 Personal" },
      { "SSID": "Guest", "PassPhrase": "change-me-guest", "Band": ["2.4", "5"], "Enable": true,
        "HaulType": ["Hotspot"], "AuthType": "WPA2 Personal" },
      { "SSID": "Backhaul", "PassPhrase": "change-me-backhaul", "Band": ["2.4", "5"], "Enable": true,
        "HaulType": ["Backhaul"], "AuthType": "WPA3 Personal" }
    ]
  }
}
```

This example is complete and is a test fixture for both readers: the port's loader, and upstream's `decode_config_reset`, which requires
`Interfaces` (`dm_easy_mesh.cpp:914-917`).

- **Networks stay in `NetworkSSIDList`**, so there is no second copy of SSIDs or passphrases. Device profiles refer to rows by SSID.
- `device_profiles` map a band (`2.4`, `5`, `6`) to an **ordered** list of SSIDs. An absent band or an empty list means a Tear Down M2
  for that band's radios.
- `devices` holds the **durable decisions**, keyed by AL MAC. `state` is `approved` (with a `device_profile`), `rejected` or
  `auto_rejected`. An `approved` or `rejected` entry written by hand is a pre-configured device. At most 256 `approved` plus `rejected`
  entries, and at most `auto_rejected_capacity` (default 64, at most 256) `auto_rejected` entries.
- `base_mac` is **optional**. Without it nothing is derived (Phase B is off). It is validated and resolved only by `--resolve-al-mac`
  (D9 step 1), so a bad value never stops the controller from serving Phase A. The controller's own loader treats `base_mac` as opaque
  JSON; only `--resolve-al-mac` decodes it, including the strategy name.
- `admission`: `discovery_timeout_secs` is 60 to 2592000. `shared_with_upstream` (default true) makes the 4031-octet limit a hard limit
  (D16). `admin_uid` and `admin_group` are optional (D16). `vendor_manifests` must be empty until the vendor path is built.
- **Capacity:** the loader keeps upstream's limit of **five rows** (`reset-bounds`, `MAX_NET_SSIDS`), so the network has at most five
  distinct networks to share among its APs. Raising it is a separate decision.

### D4. Validation at load (all failures are fatal)

The `wfa-dataelements:Reset` object keeps its upstream-compatible parsing. These rules apply only when `em-rs:Config` is present:

- `version` must be 1. Unknown fields **inside `em-rs:Config`** are rejected, so a typo cannot silently disable a rule.
- **Duplicate JSON keys are rejected** in `device_profiles`, each `bands` object and `devices`. `serde_json`'s default map decoding
  keeps the last value, so this needs a custom visitor. AL MAC keys are compared after parsing, so `AA:…` and `aa:…` are duplicates.
- Every reference resolves to one row. A referenced SSID must be unique in the list, have **exactly one** `HaulType`, and include the
  band that names it. A band list names a row once, and two rows in one band list cannot share a haul type (decision 5).
- Referenced rows use exact values. `AuthType`: `Open`, `Enhanced Open`, `WPA2 Personal`, `WPA3 Personal`, `WPA3 Transition`. `HaulType`:
  `Fronthaul`, `Backhaul`, `IoT`, `Configurator`, `Hotspot`. The existing helpers cannot be reused here: `authentication_type` maps any
  unknown string to SAE and `network_band` matches prefixes (`crates/em-core/src/wsc.rs:518-540`).
- **The effective authentication is validated per band.** On 6 GHz the M2 builder converts `Open`, WPA2 and transition rows to SAE
  (`wsc.rs:719-735`), so a row listed under `6` must have a valid SAE passphrase even if its `AuthType` is `Open`. Otherwise a keyless SAE
  M2 could be sent.
- A passphrase is 8 to 63 printable ASCII octets (0x20 to 0x7E) or exactly 64 hex digits, required unless the effective authentication is
  `Open` or `Enhanced Open`. This fits em-core's 64-octet key limit. The rule is the usual WPA form; the 802.11 text is not in the
  `usp-spec` index and has not been checked against it.
- **PSK on a fronthaul (decided by the user):** §7.1 requires PSK on at least one fronthaul BSS. Load fails unless at least one device
  profile lists an **enabled** PSK fronthaul row on 2.4 or 5 GHz. The check uses the file's profiles only, not device state, so an admin
  change can never make the file unloadable. 6 GHz stays SAE-only. A single radio
  whose `max_bss` cut removes its PSK fronthaul still only logs a warning.
- AL MAC keys must be unicast and non-zero.
- The file is read with a bound of **64 KiB** in **both** modes, before parsing (closing S2-R2-03). With `shared_with_upstream` true, a file
  over 4031 octets is rejected at load too.
- The file must be a regular file with no group or other permissions (`mode & 0o077 == 0`). It holds passphrases, and `std::os::unix`
  exposes this without `unsafe`.
- **No error or log contains a passphrase.** `serde_json` errors can quote a rejected value, so a test asserts this.

### D5. Selecting the networks for an M1

1. **Key:** the CMDU's source AL MAC from the transport (`remote`), **not** M1's MAC Address attribute. An upstream agent
   puts its radio MAC there (`em_configuration.cpp:3347-3350`).
2. Apply the admission gate (D14). Anything other than an admitted device gets step 6.
3. Take the device profile's list for the M1's band.
4. Keep networks that are enabled and whose effective authentication the M1 allows.
5. Send the first `max_bss` in **list order**, and log any that are skipped or cut by name.
6. If nothing remains, send one Tear Down M2 (§7.1).

With the section present, `build_m2` takes rows in the order given, rather than by haul index up to `max_bss`. This removes limit 3 there.
**With the section absent**, selection keeps today's haul-order rule, and a new test pins it with rows out of haul order and a capped
`max_bss`, because the existing test rows are already in ascending haul order.

A radio with five M2s exceeds 1500 octets, so the CMDU must be fragmented at TLV boundaries (1905.1 §7.1.1). The fake agent advertises
at most four BSSs per radio (`crates/em-agent/src/wsc.rs:19-20`), so D11 adds a five-BSS test radio.

### D6. Per-device Topology check

With the section present:

- For each radio, the controller **records the SSIDs it actually sent in the last M2**, replaced on each new M2. This reflects the
  `max_bss` and authentication filtering and needs no band lookup.
- The Topology Response is checked **per radio** against that record (tag `topology-ssid-per-device`). An unknown RUID is a mismatch.
  As upstream, a configured BSS that is missing from the report is not a mismatch.
- **A Response completes only the current configuration.** The controller keeps the MIDs of every Topology Query it has sent to the device
  since that device's last M2 (at most 64), and a new M2 to any radio of the device clears the set. A Response whose MID is not in the set
  is ignored (tag `topology-response-mid`), so a late
  zero-BSS report from a Tear Down cycle cannot complete an approval cycle. Today any Response completes every waiting radio
  (`crates/em-ctrl/src/s2.rs:262-285`).

With the section absent, today's global check stays.

### D7. Reading the base MAC at startup

The base MAC is read through a **pluggable strategy**. `em-rs:Config.base_mac.strategy` names exactly one. **There is no automatic
guessing or fallback across strategies**, so the AL MAC cannot change because a board gained an interface. (RDK's script has that
hazard: it prefers `erouter0` when present.)

**Version 1 implements one strategy, `json_file`**, which reads the `mac` field from this same file (D3).

**Rules for every strategy:**

- A strategy only returns a base MAC. Validation (unicast, non-zero), derivation (D8) and storage (D9) are shared and live outside it.
- Strategies are variants of one closed enum, decoded from the `strategy` tag, so an unknown name is an error in `--resolve-al-mac`. Adding one means
  adding a variant, its fields and its tests.
- Reads go through a configurable filesystem root, so tests run without real hardware.

**Possible later strategies.** None is designed or built here; each gets its own decision when a platform needs it:

| Strategy | Note for that later decision |
|---|---|
| NAND or NVMEM | A plain read of `/dev/mtdX` returns data even after an uncorrectable ECC error (`drivers/mtd/mtdchar.c`), so it needs its own integrity check |
| Network interface | `addr_assign_type = 0` is also the kernel's default (`linux/netdevice.h:60`), so it is not proof the MAC is permanent |
| Device tree | Absent on x86 |

### D8. Deriving the AL MAC

```text
reject a multicast or zero base MAC
if bit 1 of octet 0 is clear (factory MAC): set it     d8:3a:… -> da:3a:…
if it is already set (local MAC):                      fatal (user decision 7)
```

- **Uniqueness holds only among factory MACs.** A local MAC can equal another device's derived AL MAC: factory `d8:…` derives
  `da:…`, which is also a valid local address. This is why the already-local case is not silently accepted.
- The result is compared with every local interface MAC. A match is fatal, because some Wi-Fi drivers make extra BSSIDs with
  the same bit. The check runs **once**, when the value is resolved (D9 step 1). A BSS created later is not covered.
- Fatal here means `--resolve-al-mac` fails. The controller itself still starts and serves Phase A on the interface-MAC AL MAC.
- If a peer reports the controller's AL MAC in a Search, or a port MAC equal to it, the controller logs an error and ignores
  that message (1905.1 §4.4). This is part of Phase C.
- The function is pure and lives beside `MacAddr` in `em-types`, with tests for each case.

### D9. Startup order and the daemon

The daemon starts **before** `em-ctrl` and needs the AL MAC when it starts. To keep one identity per boot, the value is
resolved **once** and stored:

```text
1. em-ctrl --resolve-al-mac --reset-file /nvram/Reset.json --output /run/em/al_mac        (Phase B)
      if the file exists: validate it and keep it. Otherwise: D7, D8, then publish by hard-linking a temp file to the name, which fails if it
      already exists; a resolver that loses the race rereads the file and keeps the winner's value
2. ieee1905 --interface eth0 --al-mac "$(cat /run/em/al_mac)"                             (Phase C)
3. em-ctrl --reset-file /nvram/Reset.json --al-mac-file /run/em/al_mac                     (Phase C)
4. registration returns an AL MAC, which must equal the file's value, otherwise exit 1     (Phase C)
```

- `/run` is cleared at boot, so the value lives for one boot. A daemon or `em-ctrl` restart rereads it and never resolves again.
- `/run/em` is owned by root with mode 0755; `/run/em/al_mac` is root-owned, mode 0644. The admin socket lives elsewhere (D16).
- **Changing `base_mac`** takes effect at the next boot. To apply it sooner: stop `em-ctrl` and the daemon, delete the file, and
  run steps 1 to 3. Editing `Reset.json` alone changes nothing until then, so it cannot cause a crash loop.
- In Phase B only step 1 runs, and the value is logged. Step 4 is never enabled with a stock daemon, which returns the interface MAC.
- Step 4 extends 0012 D9, which already treats a changed AL MAC as fatal.

The daemon patch (open choice 3), **applied to every node in the network**, must:

1. Add `--al-mac` and use it at `main.rs:126` and the registration and role paths in `al_sap.rs:261,269,277,348`.
2. Accept frames addressed to the forwarding MAC as well as the AL MAC.
3. Resolve an incoming frame's source to the sender's AL MAC before delivering the SDU.
4. Audit every use of the frame source as an AL MAC in `cmdu_handler.rs`, and check LLDP, whose chassis ID is the AL MAC
   (`main.rs:147`).

It is applied in the Docker build after the existing pinned-hash check, kept in `docker/patches/`, and offered upstream. The
pin stays unchanged.

### D10. Recorded differences from upstream

Each gets an `intentional-difference` tag, an upstream cite and a test: `reset-file-port-section`, `per-device-m2-selection`,
`admission-gate`, `admin-interface`, `renew-all-radios`, `renew-unicast-wake`, `renew-retry-per-device`, `psk-fronthaul-required`,
`topology-ssid-per-device`, `topology-response-mid`, `fresh-m1-supersedes`, `mismatch-cleared-by-m1` (S2-08), `em-config-age-per-agent`
(S2-04), `m1-owner-update` (S2-06), `radio-node-after-m1-parse` (S2-03), `al-mac-from-base-mac`, `al-mac-registration-check`.

### D11. Tests and Docker checks

Unit and core tests (virtual time, no sockets):

- **Loader:** every D4 rule, including duplicate keys in all three maps, top-level duplicates and case variants, MAC case, strict values,
  6 GHz effective authentication, the PSK-fronthaul rule, file size and mode, multibyte passphrases, the D3 example as a fixture, and no
  secret in any error. A file **without** the section behaves exactly as today, including the global Topology check.
- **Admission:** every row of the D15 table, every invalid transition, the timeout boundary, AutoRejected persistence and its capacity,
  peer-model protection, and that no M2 to a non-admitted device carries a credential.
- **Fresh M1 and wake:** a fresh M1 while a radio is in `wsc_m2_sent` with an `em_config` waiting; a lost wake retried and exhausted; a
  wake while the agent's `cfg_renew` is busy; approve and revoke while a credential-bearing or Tear Down M2 is in flight; a delayed
  Topology Response from an older cycle.
- **Admin interface:** unauthorized peer, oversized and malformed requests, save failures before and after rename, an external edit
  between load and save, escaped keys and BOM in sibling members, the hard size limit, and a delayed save while an M1 is answered on time.
- **Selection:** two devices with different networks, list order and `max_bss`, authentication filtering, Tear Down, and the legacy
  haul-order test.
- **Agent Renew:** two radios renewed, one M2 delivered and one dropped until the command expires; a Renew during recovery; no stale
  command after synchronization.
- **Resolver (Phase B):** the `json_file` strategy (valid, missing, malformed, oversized), an unknown strategy, each D8 case, the collision
  check, one value across same-boot restarts, and the `base_mac` change procedure.

Docker checks, by phase:

- **Phase A:** discover, list, approve and onboard a two-radio AP through `em-cli` with no process restart; reject; timeout; a lost
  approval wake recovered; two agents on different device profiles, each receiving only its own SSIDs (checked by SSID, closing
  S2-12); a five-BSS radio across fragmentation; a mismatch that recovers on an M1 from a non-first radio; `run-s0`, `run-s1` and
  `run-s2` still passing.
- **Phase B:** the resolved value is logged and unchanged across same-boot restarts.
- **Phase C:** all nodes on the patched daemon with derived AL MACs, and a mixed-daemon run that must fail clearly.

### D12. Migration from a plain `Reset.json`

No conversion is needed. An existing file keeps working unchanged. To enable per-AP policy, add `em-rs:Config`, make each row it
references single-haul, and set the file mode to 0600.

### D13. Harness migration

- `run-s0`, `run-s1` and `run-s2` keep the current path and file, so they need no change.
- A new Phase A harness mode uses a `Reset.json` with the section, installed with mode 0600, because a plain `COPY` keeps the repository
  file's mode. Daemon `--al-mac` is used only by a later Phase C mode.

### D14. Admission gate (user decision)

**A radio is onboarded only if its device is admitted.** The decision is per device (AL MAC) and is enforced on every M1:

```text
Rejected?                     -> Tear Down
Approved by an admin?         -> M2 from its device profile
Pre-configured in Reset.json? -> M2 from its device profile
Vendor proven by signature?   -> M2 from the vendor's device profile (after DPP; off by default)
Otherwise                     -> Discovered (or AutoRejected), Tear Down, wait for the admin
```

- Rejected is checked first, so a revoked device cannot readmit itself through another path.
- A Search still gets a Response in every state (§6.1), and an M1 is always answered within one second (§7.1). Only an admitted device
  receives credentials.
- **Same vendor means "same vendor and sold to this owner":** a vendor-signed manifest of device keys, built after DPP and off by default.
  An OUI cannot prove a vendor, because it can be forged and setting the local bit changes it. M1's Manufacturer is free text. A genuine
  device is also not necessarily this owner's device.
- **Peer models of admitted devices are not evicted.** Today the 256-entry peer-model table evicts the oldest model whatever its state
  (`crates/em-ctrl/src/lib.rs:302-330`), and an M1 for an unseen radio without a model is dropped (`s2.rs:86-89`). With the section
  present, eviction skips Approved and Rejected devices; if only those remain, a new Search is answered but no model is created.
- **Every valid M1 is still answered.** With the section present, an M1 from a device with no peer model gets a Tear Down built from the M1
  alone, with no model and no radio node created, so §7.1's one-second answer holds for any device.
- If `em-rs:Config` is absent there is no gate.

### D15. Approval state machine (user decision)

This is separate from the per-radio protocol state (`CtrlState`). A refused device can be protocol-synchronized with zero BSSs.

```text
(unknown)                --first Search-------------->  DISCOVERED
(unknown)                --approve / reject by MAC--->  APPROVED / REJECTED
DISCOVERED               --approve / reject---------->  APPROVED / REJECTED
DISCOVERED               --timeout (24 h)------------>  AUTO_REJECTED
AUTO_REJECTED            --approve / reject---------->  APPROVED / REJECTED
REJECTED                 --approve------------------->  APPROVED
APPROVED                 --approve, new profile------>  APPROVED
APPROVED                 --revoke-------------------->  REJECTED
APPROVED                 --approve, same profile----->  APPROVED (no change)
REJECTED                 --reject-------------------->  REJECTED (no change)
REJECTED, AUTO_REJECTED  --forget-------------------->  (unknown)
```

The table below is authoritative; the diagram lists the same edges.

| From | Event | To | Side effect |
|---|---|---|---|
| none | First Search | Discovered | Log; shown by `em-cli` |
| none | Approve + device profile | Approved | Save; wake if the device has radio nodes, otherwise it is admitted on its next M1 |
| none | Reject | Rejected | Save |
| Discovered | Approve + device profile | Approved | Save, then wake (D17) |
| Discovered | Reject | Rejected | Save |
| Discovered | Timeout | AutoRejected | Save (bounded, see below), log |
| AutoRejected | Approve + device profile | Approved | Save, then wake |
| AutoRejected | Reject | Rejected | Save |
| Rejected | Approve + device profile | Approved | Save, then wake |
| Approved | Approve + another device profile | Approved | Save, then wake |
| Approved | Revoke | Rejected | Save, wake so it receives Tear Down, and warn that passphrases must rotate |
| Rejected, AutoRejected | Forget | none | Save; next contact is Discovered |
| Approved | Approve, same profile | Approved | No change; reported as already approved |
| Rejected | Reject | Rejected | No change; reported as already rejected |
| any other pair | | | Invalid; the request fails and nothing changes |

- The timer runs from **first contact** and is never extended. The default is **24 hours**. It uses monotonic time through the core's
  existing `tick` and `next_deadline`.
- **AutoRejected persists (decided by the user):** it is saved to `devices` and survives restart and table pressure. At most
  `auto_rejected_capacity` (default 64) entries are kept; when full, the oldest AutoRejected entry is dropped. Each device is written at
  most once, at its timeout, so a Search flood can only churn this capped list.
- **Byte budget:** when a save would exceed the size limit, the oldest AutoRejected entries are dropped until it fits, before any admin
  decision is refused. "Oldest" is the entry's order in the file, which the splice writer keeps. Under `shared_with_upstream` the real
  capacity is small: with upstream's 3064-octet sample rows, about a dozen AutoRejected entries fit.
- **Discovered is memory only**, at most 256 entries, oldest evicted first. A controller restart forgets Discovered devices; one that makes
  contact again starts a new timer; this is an accepted limit of the one-file design. A torn-down device that never searches again can still be approved by AL MAC (`none` → Approved).
- Approved and Rejected entries are never evicted. If they reach their cap of 256, approve and reject requests for new devices fail with
  a clear error.
- A Tear Down caused by this gate logs "pending approval" or "rejected", not the misleading "no fronthaul M2 carries PSK" warning.
- The transition is a pure function, so every row is tested without sockets.

### D16. Admin interface and `em-cli`

```text
em-cli devices list [--state discovered|approved|rejected|auto-rejected]
em-cli devices show <al-mac>
em-cli devices approve <al-mac> --profile <name> [--name <label>]
em-cli devices reject <al-mac>
em-cli devices revoke <al-mac>
em-cli devices forget <al-mac>
em-cli profiles list
```

- **Transport:** a local UNIX socket at `/run/em-admin/admin.sock`. There is no network listener. A remote interface (for example USP)
  is a later decision.
- **Authorization:** the init script (in Docker, the entrypoint) creates `/run/em-admin` owned by root and the group named by
  `admission.admin_group` (default `root`), mode 2750, so the setgid bit gives the socket that group. `em-ctrl` removes a stale socket and
  binds a new one with mode 0660. The controller also checks
  the peer's UID with tokio's `UnixStream::peer_cred` and accepts root and the optional `admission.admin_uid`. tokio's `net` feature is
  already in the workspace through `em-transport`, so no new crate is needed. A non-root end-to-end test covers the configured UID.
- **Section absent:** the admin interface is not started, and `em-cli` reports that no policy section exists.
- **Protocol:** one versioned, line-based text request per connection, at most 512 octets, at most 4 connections. It uses only `std`.
- **Actor scheduling:** connections are read and parsed in their own small tasks with a 2 s limit, outside the role actor's loop. Each sends
  a typed request into the actor over a bounded channel with a reply channel. The actor applies it in `CtrlCore` and starts the save. The
  save runs in a blocking task, and its completion comes back to the actor as another input. The actor never awaits socket reads or file
  I/O, so it keeps answering M1s on time. One save is in flight at a time; other requests wait or get "busy".
- **Saving:**
  1. Re-read the file. If its bytes differ from the last loaded or saved version, refuse with "changed on disk", so an external edit is
     never overwritten.
  2. Splice the new `em-rs:Config` value into the **original bytes**, replacing only that member's value span. Sibling members keep their
     exact bytes, spelling, escapes, whitespace and BOM. The loader therefore records the source bytes and the span of that member.
  3. Check the size: above 3 KiB, warn; above 4031 octets with `shared_with_upstream` true, or above 64 KiB, refuse.
  4. Write a temp file in the same directory with mode 0600, flush it, rename it over the file, then flush the directory.
- **Before the rename**, the spliced bytes go through the full loader, so a save can never write a file that fails to load.
- **When a change takes effect:** an approve or re-approve takes effect only after the rename, so no credentials go out under a policy that
  might not be saved. A revoke or reject takes effect at once, because it only withholds credentials, and is then saved. A failure before
  the rename returns an error: an approve stays unapplied; a revoke or reject stays in force in memory and its save is retried. A failure
  after the rename (the directory flush) keeps the change, and the reply says it may not survive a power loss.
- **Internal saves** (Discovered to AutoRejected at timeout) queue behind any save in flight. If one fails, the device stays AutoRejected
  in memory and is written by the next successful save.
- **External edits:** the byte check catches most edits made outside `em-cli`, but it is best effort, because an edit landing between the
  check and the rename can be lost. Edit the file only while `em-ctrl` is stopped. After "changed on disk", saves are refused until `em-ctrl`
  restarts and reloads the file.
- Output never contains a passphrase. Device-supplied text is shown escaped, because a Search or M1 is untrusted.
- `em-cli` is a new workspace crate. Its original scope, a port of upstream's `src/cli/em_cli.cpp`, becomes a later decision; this amends the
  STATUS row and the crate README. The protocol types live in `em-cmd`, which amends 0002 D2's scope for that crate.

### D17. Waking an approved AP: Renew covers every radio (user decisions)

After Tear Down an AP settles and does not ask again, so approve, re-approve and revoke **wake** it with an AP-Autoconfiguration Renew.

- **Unicast to that AP (decided by the user).** Only the affected AP re-runs onboarding. IEEE 1905.1 §10.1.3 says the Renew is relayed
  multicast; sending it unicast matches upstream and the port's current path (`crates/em-core/src/configuration.rs:175-182`). This does **not** conform
  to 1905.1 §6.3.10 and §10.1.3; it is a deliberate compatibility choice, and Stage 4 tests that prplMesh agents accept it. Tag
  `renew-unicast-wake`.
- **Bounded retry, per device (decided by the user).** The wake uses the D18 retry: up to five Renews for that device, counted from the
  first send. It stops when **every** radio the controller knows for that device has sent a fresh M1 since the wake (user decision, revised
  2026-11-22). After five sends it stops and logs the radios that never answered. A new wake for the same device replaces a running one
  instead of adding a second. Tag `renew-retry-per-device`.
- **Agent change:** on a Renew, re-run WSC for **every radio**, as §7.1 requires ("for each of its radios, irrespective of the value specified
  in the SupportedFreqBand TLV"). Upstream and the port pick one radio by band (`em_agent.cpp:2400-2447`). Tag `renew-all-radios`.
- `cfg_renew` carries a list of radios. A radio in a state that refuses a Renew is skipped and logged. If the agent's `cfg_renew` is already
  running, the Renew is dropped, and the controller's retry covers it.
- **Multi-radio timeout:** when the shared `cfg_renew` expires, every unfinished radio has its WSC session cleared and returns to
  `unconfigured`, not only the radio that triggered the timeout, and `reopen_search` takes ownership of recovery exactly once
  (`crates/em-agent/src/rules.rs:208-241`, `src/lib.rs:378-429`).
- **Confirmation matches the current applies.** The agent answers a Topology Query, or submits `onewifi_cb`, only after the platform has
  confirmed every radio's latest apply. Each apply carries an identifier that its confirmation echoes; today the fake platform's snapshot
  has none (`crates/em-agent/src/platform.rs:169`, `src/lib.rs:262`).
- **A fresh M1 supersedes the old exchange** (tag `fresh-m1-supersedes`). Today an M1 for a radio in `wsc_m2_sent` is dropped before
  selection (`crates/em-ctrl/src/s2.rs:52-60,76-82`). With the section present, a validated M1 whose enrollee nonce differs from the last
  answered one restarts that radio at `wsc_m1_pending`. It removes the old `em_config` chain, updates the owner, clears the device's
  mismatch and goes through the gate and selection. An identical retransmission is still ignored.
- **Exit test:** after one `approve`, both radios of a torn-down AP reach `topo_synchronized` with their networks and no process restart,
  including when the first Renew is lost.

### D18. S2 hardening and the controller retry

These change S2 behaviour and are Stage 2 of the plan. Each is an amendment to 0013 and gets its tag, an upstream cite and a test.

- **Renew retry (decided by the user, 0013 E2):** after the 40 s `em_config` cancel, the controller retries the Renew up to five times, as
  upstream does (`em_orch_ctrl.cpp:171-175,404-422`; `em_configuration.cpp:938,6865`). It needs controller `CfgRenew` rules and a counter.
  In Stage 2 the count is per radio, as upstream, because the agent still renews one radio: the retry starts at the 40 s cancel, counts the
  first send toward five, sends one Renew per idle second while the radio is `misconfigured`, and stops when that radio reaches
  `wsc_m2_sent` or after five sends. In Stage 3 the cancel path and admin wakes share one per-device scheduler (D17), in both modes.
- **S2-03:** a radio node is created only from an M1 that parses, so it always has a band. The AP Radio Identifier used for routing must
  equal the RUID in AP Radio Basic Capabilities, or the M1 is rejected before any state changes.
- **S2-06:** an M1 updates a radio's owner atomically, so M2, the selection, Queries and Renews agree on one AL MAC.
- **S2-08:** a new M1 from any radio clears `ssid_mismatch` for **every radio of that device**. The flag is set on the first radio but
  blocks the whole device's Query (`crates/em-ctrl/src/s2.rs:219-224,290-295`).
- **S2-04:** the 40 s `em_config` age is per agent. `em-orch` keeps elapsed time per command type (`crates/em-orch/src/lib.rs:58-101,168`),
  so one agent held in mismatch can cancel another's. The fix adds a per-node start time for `em_config` in `em-orch`, chosen over a role
  timer because the cancel already lives there. It also covers the two remaining type-wide paths: the transient hook's whole-type cancel
  (`crates/em-ctrl/src/rules.rs:207-210`) and `remove_chain_for_node` resetting the type-wide elapsed time (`crates/em-orch/src/lib.rs:646-648`).
  Each becomes per agent, with a test.
- **S2-R2-ADV-01:** a Renew that arrives while a recovery `dev_init` runs is refused, so no stale `cfg_renew` runs after synchronization.

## Open choices

| # | Choice | Options | Recommendation |
|---|---|---|---|
| 1 | Configuration file | **Decided by the user (2026-11-22):** extend `Reset.json` with an optional section; no `init_config.json` | Decided |
| 2 | Unlisted AP | **Decided by the user (2026-11-22):** it stays Discovered and gets Tear Down until admitted (D14, D15) | Decided |
| 3 | Daemon AL MAC | Patch every daemon (Phase C); or stay on interface-MAC AL MACs for now | **Do A and B, and hold C** until the receive fix is accepted upstream or every node runs our patched daemon |
| 4 | Base MAC strategy | **Decided by the user (2026-11-22):** a pluggable strategy named in the config. `json_file` now; NAND and others when needed | Decided |
| 5 | Same haul type twice on a radio | **Decided by the user (2026-11-22):** forbidden in v1 to keep it basic; support what EasyMesh allows later. OneWifi applies each M2 to the VAP of that haul type, so a repeat would silently overwrite the earlier one (`wifi_easymesh_translator.c:3203-3205` at `59be72f`) | Decided |
| 6 | Agents | Controller only; or derive agent AL MACs too | **Controller only** for derivation. Agents still need the patched daemon in Phase C |
| 7 | Already-local base MAC | **Decided by the user (2026-11-22):** fatal. Provision a factory-style base in `em-rs:Config` instead | Decided |
| 8 | Slice order | **Decided by the user (2026-11-22):** DPP, 1905 keys and encryption come before S3 to S6, so those slices are developed and tested with protection on. 0010 D1 gets an amendment when this note is accepted | Decided |
| 9 | Vendor path | **Decided by the user (2026-11-22):** after DPP, as a signed "sold to this owner" manifest, off by default | Decided |
| 10 | Discovery timeout | **Decided by the user (2026-11-22):** 24 hours by default, configurable | Decided |
| 11 | AutoRejected | **Decided by the user (2026-11-22):** stays until an admin acts | Decided |
| 12 | Renew | **Decided by the user (2026-11-22):** the agent re-runs WSC on every radio (§7.1) | Decided |
| 13 | AutoRejected storage | **Decided by the user (2026-11-22):** persisted in `devices`, capped (default 64), oldest dropped (D15) | Decided |
| 14 | Wake addressing | **Decided by the user (2026-11-22):** unicast Renew to that AP, as upstream; a recorded difference from 1905.1 §10.1.3 (D17) | Decided |
| 15 | PSK fronthaul rule | **Decided by the user (2026-11-22):** a config with no PSK fronthaul on 2.4 or 5 GHz is rejected at load (D4) | Decided |
| 16 | Renew retry unit | **Decided by the user (2026-11-22, stop condition revised):** per device once Renew covers every radio, at most five Renews, stopping when every radio of the device has sent a fresh M1 (D17, D18) | Decided |

## Security

**Threat.** 1905 frames are not protected on plain Ethernet. In a Docker capture on 2026-11-22, a bystander on the same bridge saw
every multicast Search and Topology Discovery, including AL MACs. An on-path capture also saw the unicast traffic, including SSIDs
in the Topology Response. No passphrase appeared, because M2 encrypts it. That encryption stops passive listeners only: WSC here is
unauthenticated, so from reading the code, a device that sends a Search and an M1 is given the credentials, and a device can also
pose as the controller. These active attacks were not run.

**A device profile is not access control.** The AL MAC is unauthenticated and visible in Searches, so it can be copied.

**What the standards offer** (searched 2026-11-22):

- EasyMesh §5.3 and §13 already define the strongest fix: DPP with out-of-band bootstrapping, a MIC on multicast and AES-SIV on
  unicast. It remains conditional. A PBC-onboarded agent cannot use 1905-layer security unless it also does DPP (§5).
- The latest EasyMesh found is [v6.1](https://www.wi-fi.org/system/files/Wi-Fi%20EasyMesh%20Specification%20v6.1.pdf) (2025-12-15).
  It keeps PBC/WSC, keeps Search and Response unencrypted, and adds a rule that an Agent discards messages from devices not in the
  latest Agent List. Without a MIC, that rule relies on a spoofable address. This reading comes from a web research pass and was not
  checked through `usp-spec`.
- IEEE 1905.1-2013 and 1905.1a-2014 are [inactive, with no active project](https://standards.ieee.org/ieee/1905.1/4995/).
- The pinned [ieee1905-rs](https://github.com/rdkcentral/ieee1905-rs/blob/a6443225db82f7e8aed1c29644d2ed0b947b4d6e/README.md) has no MIC
  or encryption. Published research reports [password leakage through EasyMesh](https://i.blackhat.com/BH-US-24/Presentations/US24-Zhou-Fallen-Tower-of-Babel-Rooting-Wednesday.pdf).

Until slice S7, a wired deployment needs an isolated management VLAN or MACsec (802.1AE). EasyMesh defines neither for this purpose.

## Accepted risks (user, 2026-11-22)

- **Cross-testing partner:** prplMesh is the second implementation. At `3ff8bea` (2026-11-20) it claims R1 to R5 with R6 in development, has
  R6/MLO code and a dummy radio backend, and no Wi-Fi Alliance certificate naming it was found.
- **No independent peer for 1905 security:** neither prplMesh nor upstream at the pin uses the MIC or Encrypted Payload TLVs in role code, and
  prplMesh's controller does not use the DPP chirp. Stages 7 to 9 rely on spec-derived vectors and our own test peer. The port makes **no
  multi-vendor security claim** from them.
- **R6 reference:** upstream describes itself as R5-based and prplMesh's R6 is unfinished, so the specification is the reference for R6 behaviour.
- **Build:** prplMesh's documented Docker builder is Ubuntu 18.04, so building it is the first task of Stage 4.
- **Until DPP**, admission is by AL MAC, which can be copied. The gate stops accidents, not attackers.
- **Revoke is not confirmed** (user, 2026-12-09, erratum E11). After a revoke, no Topology Response has to show that the
  device removed its BSSs, so a lost Tear Down M2 can leave its credentials on a radio until the next M2 exchange.

## Alternatives considered

| Alternative | Why not |
|---|---|
| A separate `init_config.json` | Nothing rejects a new key in `Reset.json`, so a second file adds no safety and would duplicate passphrases |
| New keys inside `wfa-dataelements:Reset` | A top-level section keeps upstream's object untouched and keeps the port's schema separate |
| Key device profiles by radio ID | Finer than needed, and a device's radios are managed together; can be added later |
| Key device profiles by M1's MAC Address attribute | An upstream agent sends its radio MAC there |
| Key device profiles by base MAC | The controller never sees an agent's base MAC |
| Store device profiles in SQLite | No database exists yet; a later `em-db` step can import this file |
| Set the interface MAC to the derived value | Changes the device's visible MAC, leaves the AL MAC equal to an interface MAC, fails the D8 collision check, and would make a later network-interface strategy read type 3 on the next boot |
| Derive the AL MAC inside the daemon | Puts the port's policy into an external project |
| Let `em-ctrl` launch the daemon | Changes process ownership for one value |

## Follow-ups

- **Restart gap:** after a controller restart, agents already in `topo_synchronized` keep their old networks. Approved devices can be
  woken by D17, but a startup policy for this needs its own note (Stage 5).
- **Stale radios:** an agent that returns with fewer radios under the same AL MAC keeps its old radio nodes, which block the device-wide
  Query (S2-R2-01). Ageing model, radio links, deadlines, chains and SSID records together needs its own decision.
- **§6.1 role persistence:** the role is still chosen by which binary runs.
- `ip -j link` `permaddr` as a fourth base MAC source, once tested on real hardware.
- **Several BSSs of one haul type on a radio:** EasyMesh §7.1 allows it, and v1 does not. Add it later, for agents shown to handle it, because
  OneWifi keeps one slot per haul type.
- Check the EasyMesh v6.1 Agent List filter against the project's spec source, and decide whether the port adopts it.

## Acceptance criteria

1. The user has decided the remaining open choices.
2. D2 to D6 and D10 to D18 are implemented with no new dependency, on stable and 1.85.0.
3. D7, D8 and D9 step 1 are implemented, and `em-ctrl --resolve-al-mac` gives one value per boot.
4. If Phase C is chosen: `em-ctrl` refuses an AL MAC that differs from the resolved one, and the patched daemons pass D11.
5. `STATUS.md`, READMEs and amendment pointers in 0012 and 0013 (and 0010 if S7 moves) are updated.

## Errata

- **E1 (2026-11-25, Stage 2 implementation; plan review of the Stage 2 contract and user decisions Q1 to Q5, R1 to
  R4).** D18 as implemented:
  1. **S2-03 wording.** An M1 carries no AP Radio Identifier TLV. The rule is: the RUID the controller routes by (the
     first radio-bearing TLV, `readers::radio_id`) must equal the RUID of the M1's AP Radio Basic Capabilities TLV.
     The M1 is parsed and checked (RUID, peer model, also for a known radio, and at most 4 radios per agent,
     `EM_MAX_RADIO_PER_AGENT`), and its M2 is built and validated, before any state changes; a new radio node is
     created from the parsed M1. A failed check, build or validation changes nothing (user decision, 2026-11-25).
  2. **Renew retry mechanism (R1, R2).** No controller `cfg_renew` command: a per-radio counter on the controller,
     sent from the proto tick while the radio is `misconfigured`. Two rules start an episode: the 40 s
     `topo_sync_pending` timeout marks and renews every radio of the agent (upstream `em_orch_ctrl.cpp:75-92`); any
     other `em_config` cancel marks and renews exactly the candidates of active stages, through the cancel hook, and
     drops pending stages with no state change (upstream `em_orch.cpp:270-302`). The counter restarts at each episode (upstream
     carries it over); the episode stops when the radio leaves `misconfigured` or after 5. Upstream's 10 s
     `cfg_renew` cancel is not ported.
  3. **S2-04 mechanism.** `em-orch` gives the transient hook its own stage's age and lets the role restart the stage
     start of chosen candidates. An accepted M1 restarts the age of all the agent's `em_config` stages; the
     non-`topo_sync_pending` branch cancels only that agent's radios (item 2 gives which radios are marked). The type-wide elapsed value is unchanged.
  4. **Added to D18.** Peer-model eviction (Q1, R3): least recently heard from. A Search, an M1 whose M2 was
     built (not one that is refused or ignored) and a Topology Response refresh a model. Eviction removes the agent's chains, radio nodes, links,
     deadlines and retry state. S2-06 lets any agent with a peer model take a radio over (R4, an accepted risk
     until admission).
  5. **Cites.** D18's file:line cites were taken at `78a5c83`, before note 0016 moved the roles onto the event loop,
     and no longer match the code. The current places are named in the crate READMEs and the `intentional-difference`
     tags.
- **E2 (2026-12-03, Stage 3 brief 1, `em-db`).** D3 and D4 as implemented. D3/D4 leave these points open; the
  implementation takes the following, **accepted by the user (2026-12-03)**:
  1. **I1, PSK.** A row counts as PSK when its effective authentication has the WPA2-PSK bit (`WPA2 Personal` or
     `WPA3 Transition`), on 2.4 or 5 GHz, and its haul is not `Backhaul`. This is the same test as em-core's
     `no fronthaul M2 carries PSK` warning, which treats every non-backhaul BSS as fronthaul.
  2. **I2, required members.** `version` and `device_profiles` are required; `devices`, `admission` and `base_mac` are
     optional, and every `admission` field defaults as D3 says.
  3. **I3.** `auto_rejected_capacity` is 1 to 256 (D3 gives only the upper bound).
  4. **I4.** Profile names are 1 to 32 characters from `[A-Za-z0-9_.-]`, because D16's admin protocol is
     whitespace-separated.
  5. **I5.** A device `name` is at most 64 octets with no control characters.
  6. **I6.** Any top-level member equal to `em-rs:Config` ignoring ASCII case, other than a single exact-case member,
     fails the load, including a lone case variant. This applies to the legacy loaders too.
  7. **I7.** The 64 KiB bound and the 4031-octet limit count the whole file, an initial BOM included.
  8. **I8.** `admission.admin_group`, when given, matches `[a-z_][a-z0-9_-]{0,31}`. This is a project restriction
     (a conservative portable form), not a system rule: valid system groups such as `Mesh.Admin` are rejected.
  9. **I9, passphrase format.** A non-empty passphrase on a referenced row is format-checked for every authentication,
     `Open` and `Enhanced Open` included, because the M2 builder refuses a key over 64 octets (`wsc.rs:613`). An empty
     passphrase is an error only when the effective authentication needs one, as D4 says.
  10. **Mechanics.** The section is decoded by hand from raw JSON (not with `serde` derives), so every error carries a
     path and a typed problem and never a JSON value. The mode and regular-file checks use the metadata of the opened
     handle and apply only when the section is present (D1, D12). The legacy row-only loaders wrap the new ones, so an
     invalid section is fatal for them as well. `em-ctrl` does not apply the policy yet (Stage 3 briefs 3 and 4).
- **E3 (2026-12-03, Stage 3 brief 3, `em-ctrl`).** D14 and D15 as implemented. D14/D15 leave these points open; the
  implementation takes the following (I10 to I15, shown to the user 2026-12-03; I15 decided by the user):
  1. **I10, the cap of 256.** "Approved and Rejected entries ... reach their cap of 256" is one cap on the two together,
     as `em-db` already enforces at load. A new decision past it fails with no change; changing an existing decided
     entry still works.
  2. **I11, AutoRejected at the gate.** D14's diagram puts AutoRejected under "Otherwise", so its Tear Down is logged
     "pending approval"; only an admin Rejected is logged "rejected".
  3. **I12, every valid M1 is answered.** With the section present, an M1 that today is dropped or refused after the
     parse and routing checks gets a Tear Down built from the M1 alone, with no model, node, link, deadline, chain,
     retry or admission change: a sender with no peer model, a sender at the four-radio cap whose M1 names a new radio, and a non-admitted sender
     whose M1 names another agent's radio (so a refused device cannot take a radio from an admitted one). Without the
     section each keeps its S2 behaviour. Tag `intentional-difference:admission-gate` (upstream drops the M1,
     `ba4180b:src/ctrl/em_ctrl.cpp:1254-1257`).
  4. **I13, eviction order.** E1 item 4's "refused" includes the gate: a Pending or Rejected device's M1 does not move its
     peer model to the back of the eviction order, even when it is answered. When every model belongs to an Approved
     or Rejected device, a new Search is answered and no model is created.
  5. **I14, what this brief leaves out.** The transition table returns `save`, `wake` and `warn_rotate`; the save is
     only flagged (brief 7 writes the file) and the wake is not sent (brief 6). Until brief 7, AutoRejected entries
     live in memory. Admitted devices still get the global list (`build_m2`) until brief 4.
  6. **I15, refused devices synchronize (user decision B + C).** A refused device has zero BSSs. Its Topology
     Response's Device Information then had zero local interfaces (10 octets), which IEEE 1905.1 Table 6-10 does not
     allow (one interface is always present; audit row 314) and upstream's minimum of 19 rejects, so the controller
     cancelled and sent a Renew every 40 s. 0005 amendment A2 records the fix: the port's agent lists a radio with
     no BSS as an interface itself (B), and the controller tolerates the short TLV from agents that do not (C, a
     compatibility tolerance, not a spec minimum).
  7. **Limits of the guarantees.** "Every valid M1 is answered" has one exception until brief 4: an M1 for a radio of
     the sender that is in `wsc_m2_sent` is still ignored (the S2 rule; D17's fresh-M1 rule replaces it). A stateless
     Tear Down creates no controller state, so only a refused device whose radio goes through the normal flow (it has
     a peer model, and names its own radio, or a new radio while under the radio cap) reaches `topo_synchronized`; the others
     get the Tear Down and nothing else. The upstream drop cited for I12 is the no-model case; the cap and
     other-agent cases are port rules (S2-06, `radio-cap-per-agent`).

### E4 (2026-12-03): D5, D6 and D17's fresh-M1 rule as implemented in `em-ctrl` (Stage 3 brief 4)

All of this applies only with the `em-rs:Config` section present; without it the controller behaves as before, except item 7
(the band), which is a parity fix for both modes.

1. **Selection (D5).** An admitted device gets `build_m2_in_list_order` over its device profile's rows for the M1's band.
   Tag `per-device-m2-selection`. **J1:** an M1 band other than 2.4, 5 or 6 GHz has no profile list, so the device gets
   one Tear Down M2 through the normal radio flow, as for a band its profile leaves empty.
2. **The record of the last M2 (D6).** Per radio, the controller keeps the SSIDs the last M2 carried and the enrollee
   nonce of the M1 it answered. **J2:** the record is replaced on every M2 the radio flow hands over, a Tear Down
   included (no SSIDs), so a refused device in the normal flow has a record; a stateless Tear Down (E3 item 3) records
   nothing. A move or an eviction removes the radio's record.
3. **Per-radio Topology check (D6).** The Response is still parsed against the whole `NetworkSSIDList` (an SSID outside
   it is a mismatch, as before). Then each reported radio must be one of the agent's radios ("unknown radio") and each
   SSID reported in the AP Operational BSS TLV (the BSS Configuration Report is not checked, as upstream,
   `ba4180b:src/em/config/em_configuration.cpp:2164-2167`), one trailing NUL stripped, must be in that radio's record ("SSID not sent to this radio"); no record
   allows no SSID. A configured BSS missing from the report is not a mismatch. **J5:** a reported radio with no BSS is
   not checked, so a radio that is not the agent's is a mismatch only when it reports a BSS (D6 says "an unknown RUID is
   a mismatch"; a radio refused with a stateless Tear Down at the radio cap is reported with no BSS, and a flagged
   mismatch stops both the Query and the 40 s cancel until the S3 mismatch path exists). Tag `topology-ssid-per-device`.
   **J6:** with the section, a mismatch is not latched. The Response is rejected (logged at warn) and the radios stay in
   `topo_sync_pending`, so the next proto tick sends a new Query, and a mismatch that persists ends in the 40 s cancel
   and Renew like any sync that does not complete. Upstream sets the agent's mismatch flag
   (`em_configuration.cpp:2477`) and runs its 10 s Query / 120 s mismatch path, which the port defers to S3
   (`ssid-mismatch-path-deferred`); the latch without that path stops both the Query and the 40 s cancel, so any
   mismatch would wedge the device. Without the section the flag is still set. Tag `topology-mismatch-not-latched`.
   **Limits of J6** (Codex round 3; both kept): (a) a Query goes out every second while the device's radios wait, as
   for a device that never answers; the 40 s cancel runs on the orchestrator's timer pass, which any event pass
   postpones by 250 ms (`ORCH_IDLE`, as before this brief), so steady unrelated traffic under 250 ms apart can delay
   the cancel, and a device that answers each Renew with a fresh M1 and the same mismatch starts a new episode each
   time; (b) any MID kept since the last M2 is eligible (D6), so an earlier conforming report that arrives after a
   later mismatching one still completes synchronization, as it would have cleared the latch before. (c) the controller's
   MID counter is 16 bits, skips zero and is shared, so a value repeats after 65,535 allocations (failed builds also
   use one, so fewer CMDUs may go out), and a Response delayed that long can match a reused MID
   kept for the same agent (Codex round 4; kept, as for any MID-matched exchange).
4. **Query MIDs (D6).** Per agent, the MIDs of the Topology Queries sent since its last M2. **J3:** at most 64, the
   oldest dropped when full. A Response whose MID is not in the set is ignored, logged at info, before parsing; its
   sender's peer model is still refreshed, as for any Response (D18 R3). Any M2 the radio flow hands over to the agent
   clears the set, a Tear Down included; a stateless Tear Down does not; an eviction removes it, and so does a move for
   the radio's old owner (its outstanding Queries covered the moved radio). Tag `topology-response-mid`. **Limit:** the
   Query is per device and goes out only when every radio of the device waits for it (upstream,
   `em_configuration.cpp:6881-6910`), so after an M2 to one radio while another is `topo_synchronized` no new Query is
   sent and the radio waits for the 40 s cancel and Renew. Before this brief a late Response to an earlier Query could
   still complete it; the cleared MID set now ignores that Response, so the 40 s cancel is newly required in that case.
   Until D17's Renew on every radio (brief 5), the agent re-runs only the first radio of the Renew's band, so two radios
   on one band may still not both synchronize; brief 5 re-runs all radios together.
5. **A fresh M1 supersedes (D17).** An owner's M1 for its radio in `wsc_m2_sent` is ignored only when the radio's
   record holds the same enrollee nonce (an identical retransmission). **J4:** with a different nonce, or with no
   record (defensive: every radio-flow hand-off records, and a move or eviction leaves `wsc_m2_sent`, so no tested
   path reaches it), it goes through the normal flow: gate and selection, the old `em_config` chain removed after the hand-off,
   mismatch flags cleared, a new record, the Query MIDs cleared. Upstream handles an M1 only in `wsc_m1_pending`
   (`ba4180b:src/em/config/em_configuration.cpp:6553-6556`). Tag `fresh-m1-supersedes`.
6. **E3 superseded in part.** E3 item 5's "Admitted devices still get the global list (`build_m2`) until brief 4" and
   E3 item 7's exception for an M1 in `wsc_m2_sent` no longer hold: with the section present every valid M1 is answered,
   except the owner's identical retransmission for its radio in `wsc_m2_sent`, and an M1 advertising no BSS capacity
   (`max_bss` 0), for which no M2, not even a Tear Down, can be built (logged, as before).
7. **The band follows every answered M1.** The radio's band is set from the M1 on every M1 answered through the radio
   flow (a stateless Tear Down changes no node), not only when the radio is created or moved, as upstream (`em_configuration.cpp:4742-4747`), so a Renew uses the band last answered.
   This also applies without the section. One exception, kept from node creation at HEAD: RF Bands 60 GHz (`0x04`) is
   stored as 60 GHz, where upstream's `translate_from_rfband_to_band` maps it to 6 GHz
   (`ba4180b:src/em/config/em_configuration.cpp:390-402`, `ba4180b:inc/em_base.h:153-157`), so a Renew after a 60 GHz M1
   carries 60 GHz. Tag `intentional-difference:rf-band-60-ghz-kept` (Codex round 4).
8. **Empty selection.** When no row qualifies, one Tear Down M2 is sent where upstream sends no M2
   (`em_configuration.cpp:4223-4226`), as for the admission gate (E3).

### E5 (2026-12-04): D17's agent change as implemented in `em-agent` (Stage 3 brief 5)

K1 to K4 and item 5 accepted by the user (2026-12-04).

All of this applies in both modes: the agent does not know whether the controller's file has the section.

1. **`cfg_renew` carries a list (D17).** `em_cmd::CfgRenew` is `{ radios: Vec<NodeKey> }`; its candidates are the listed
   radios that exist, in list order. Upstream names one radio (`ba4180b:src/orch/em_orch_agent.cpp:347-353`).
2. **A Renew covers every radio (D17).** The agent walks its radios in node order. **K1:** the Renew's SupportedFreqBand
   selects nothing; a Renew for a band the agent lacks, or with a band value the port does not know, still renews every
   radio (EasyMesh §7.1: "irrespective of the value"). HEAD and upstream ignored both. **K2:** a radio whose
   recorded controller is another AL MAC is skipped, as upstream (`ba4180b:src/agent/em_agent.cpp:2415-2433`). **K3:** a
   radio in a state upstream refuses (`autoconfig_renew_pending`, `wsc_m2_pending`, `wsc_m2_processed`) is skipped and
   logged; upstream drops the whole Renew when its band's radio is in such a state (`em_agent.cpp:2435-2447`). With no
   radio left the Renew is ignored. One `cfg_renew` lists the rest. The existing drops (a `cfg_renew` in progress, a
   recovery `dev_init` running) are unchanged. Tag `renew-all-radios`. **Limit (kept from HEAD):** radios still searching
   under the startup `dev_init` (`unconfigured`, `autoconfig_rsp_pending`) are not refused, as upstream; the `cfg_renew`
   stays queued until that `dev_init` is done with them and then onboards them again.
   E4 item 4's limit "until brief 5, the agent re-runs only the first radio of the Renew's band" no longer holds.
3. **Multi-radio timeout (D17).** When the shared `cfg_renew` passes 10 s, every listed radio that has not finished
   (not `owconfig_pending`, `wsc_m2_processed` or at least `topo_synchronized`) returns to `unconfigured` at the cancel,
   which clears its WSC session; finished radios are left alone. `reopen_search` then submits the one recovery
   `dev_init`, as before, which onboards every radio again, finished ones included. Upstream resets only the radio being
   iterated (`ba4180b:src/orch/em_orch_agent.cpp:64-71`); upstream's `cfg_renew` has one candidate. At HEAD the port
   reset that one radio too; with several candidates the others were marked finished and kept their WSC session until the
   recovery `dev_init` activated on a later pass. A late M2 was refused even then, because that
   `dev_init`'s submission already replaces every radio node with an `unconfigured` one; the change is that no session
   outlives the cancel. The per-radio 10 s M2 wait (0013 D5) can still fire first for one radio; the other radio's session
   then lives until the recovery `dev_init` starts, as before (Codex review 5). Tag `renew-timeout-all-radios`.
4. **Confirmation matches the current applies (D17).** Each accepted M2 gives the platform an apply with a `u64`
   identifier from one counter per agent process (starting at 1). `Confirmation` carries, per radio it reports, the
   identifier of the apply it reflects. **K4:** a confirmation counts only when, for every radio the agent has ever
   applied, it carries that radio's latest identifier; otherwise it is ignored (logged at info): it is not stored for the
   Topology Response and starts no `onewifi_cb`. A radio never applied puts no condition on it. Upstream's OneWifi callback
   has no identifier (`ba4180b:src/agent/em_agent.cpp:266-281`). Tag `confirmation-matches-applies`.
   **Limit:** a lost last confirmation leaves the radios in `owconfig_pending` with no `onewifi_cb`; as before this brief,
   the controller's 40 s `em_config` cancel and Renew recover it (a Renew is accepted in `owconfig_pending`). A platform
   adapter must list a radio whose apply was a Tear Down, or every later confirmation is ignored. An adapter must also take
   a radio's applies in order: if an older apply finished after a newer one, its confirmation is ignored but the radio would
   run the older BSSs while the agent reports the newer ones (Codex review 5 round 2; the fake platform applies at once).
5. **No Topology Response while a radio renews (D17).** `autoconfig_renew_pending` sorts above `onewifi_bssconfig_ind`, so
   upstream's Query gate lets it through (`ba4180b:src/em/config/em_configuration.cpp:6567-6592`); the answer would report the
   BSSs from before the Renew and set every radio to `topo_synchronized`, finishing the `cfg_renew` with no WSC. The agent
   ignores a Topology Query while any radio is in `autoconfig_renew_pending` (Codex review 5). Tag `query-waits-for-renew`.
6. **Limits kept (Codex review 5).** (a) The Renew's sender is checked by the AL MAC TLV only, not by the frame's source,
   as upstream (`em_agent.cpp:2408-2433`); a Renew now renews every radio, so a forged one reaches the whole AP. There is
   no sender authentication before DPP (Stage 7). The renewed M1 goes to the recorded controller; upstream sends it to the
   Renew's frame source (`ba4180b:src/em/config/em_configuration.cpp:6499-6504,6744-6748`). (b) A Renew queued behind the
   startup `dev_init` names radio keys only; a radio
   that meanwhile answers another controller's Response sends its renewed M1 to that controller. HEAD had this for one radio.
   (c) The controller still counts Renews per radio (D18, Stage 2); each Renew now renews every radio, so one episode can send
   up to five Renews per radio, the agent dropping those that arrive while its `cfg_renew` runs. Brief 6's per-device
   scheduler (D17) replaces the per-radio count. (d) Radios owned by two controllers can run two `cfg_renew`s with
   disjoint candidates; a confirmation that arrives while the first one's `onewifi_cb` runs starts no second one, so the
   other radio waits for that `onewifi_cb`'s timeout and the restart (as at HEAD).

### E6 (2026-12-04): D17's per-device retry and wake as implemented in `em-ctrl` (Stage 3 brief 6)

Items 1 to 4 apply in both modes (D18: "In Stage 3 the cancel path and admin wakes share one per-device scheduler"); item 5,
the admin path, needs the section. D17 leaves L1 to L4 open; the implementation takes the following (accepted by the user, 2026-12-04).

1. **One episode per device (D17, D18).** The per-radio count of Stage 2 (`renew_counts`) is replaced by one Renew retry
   episode per agent AL MAC (`crates/em-ctrl/src/wake.rs`). The 40 s cancel (both rules) and the cancel hook start the episode
   of the cancelled radio's owner; an admin wake starts the device's own. At the start every radio the controller knows for the
   device waits; the first Renew goes out at once. A second start in the same instant as a running episode's start does nothing (the cancel asks once per
   radio); a start at a later instant replaces a running episode with a fresh five (D17: "replaces a running one"). Once an
   episode has ended, any start begins a new one, also in the same instant: a new admin decision wakes again. E5 item 6(c)
   no longer holds: one episode sends at most five Renews per device. Tag `renew-retry-per-device` (upstream counts per radio,
   `m_renew_tx_cnt`, `ba4180b:src/em/config/em_configuration.cpp:850-939`).
2. **L1, the band.** A per-device Renew still carries one SupportedFreqBand TLV. Each Renew carries the band of the **first
   radio still waiting**, in node order. The port's agent ignores the band (E5 K1); an agent that renews by band, as upstream
   does, then gets each retry for a radio that has not answered. Five Renews stay five CMDUs (D17), not one per band. **Limit (Codex review 6):** on an agent that renews only the radio of
   the named band, a first waiting radio that never answers takes all five Renews, so a ready radio on another band gets none;
   a finished sibling first in node order (the 40 s cancel's rule (b)) can take them too; two radios on one band depend on the
   agent's choice among them. The port's agent is not affected (E5 K1). Rotating the band among waiting radios within the five
   is the fix if Stage 4 needs it.
3. **L2, cadence and end.** Retries go out 1 s after the previous Renew on the episode's own deadline (no longer the proto
   tick of a `misconfigured` radio), and only while the transport is registered, like the proto ticks. The first Renew of a
   start is sent at once when registered; a start while unregistered (the transport would drop the frame) sends nothing and
   its first Renew goes out on the first tick after registration, so all five reach the transport. One second after the fifth
   Renew the episode ends and logs at warn the radios that never answered; this give-up runs also while unregistered.
4. **L3, a fresh M1.** A radio stops waiting when an M1 for it from the device is answered through the radio flow (the M2,
   Tear Down included, is handed over) unless it carries both the CMDU message ID and the enrollee nonce of the radio's last
   M1 answered before the start. With the section, a delayed copy of that M1 reaching a `topo_synchronized` radio is answered
   (E4 item 5 checks the nonce only in `wsc_m2_sent`) but does not end the wake (Codex review 6 round 1); without the section
   nothing is recorded and any answered M1 counts. The MID is needed because upstream's agent generates its enrollee nonce
   once per radio object (`ba4180b:src/em/em.cpp:3231`) and reuses it in every M1
   (`ba4180b:src/em/config/em_configuration.cpp:3355-3360`), with a new MID each time (`:4293`); by nonce alone its renewed
   M1 would never count (Codex review 6 round 2). The pair is a heuristic: an upstream agent whose 16-bit MID counter went
   through a full cycle between two M1s of one radio repeats it, and that radio then stays waiting (its M2 is still sent;
   the episode only spends its remaining Renews on that radio's band). Only a per-exchange nonce would make it exact
   (Codex review 6 round 3; accepted). An ignored identical retransmission (E4 item 5), an M1 whose M2 cannot be built, a
   failed hand-off and a stateless Tear Down (E3 item 3) do not count. A move or an eviction removes the radio from the
   episode; an eviction removes the agent's episode; an emptied episode ends without a Renew.
5. **L4, the admin entry point.** `CtrlCore::apply_admission` applies a D15 transition and, when it returns `wake` and the
   device has radio nodes, starts the episode; without radio nodes it only logs "no radio nodes to wake" (its next M1 goes through the gate, E3). It
   returns `None` without the section. Approve, re-approve with another profile and revoke wake; an unchanged approve does
   not. Brief 7's admin requests call it, an approve only after its save (D16). Until brief 7 only tests call it.
6. **Limits.** (a) The band fallback (the first waiting radio with a band) is not reached: every radio node has a band from
   its M1 (D18 S2-03, E4 item 7); a mutation that ignores later radios survives the tests. The give-up's deadline while unregistered
   matters only for timing: without it the orchestrator's next 250 ms tick (`ORCH_IDLE`) would run the give-up up to 250 ms
   late, which no test pins. (b) D17's exit test (both radios of a torn-down AP reach `topo_synchronized` after one approve,
   also with the first Renew lost): the unit tests cover the controller up to both credential-bearing M2s after a lost first
   Renew and the end of the wake, not the following Topology exchange; the end-to-end run with a real agent is brief 8
   (Docker). (c) Only the last answered M1 before the start is remembered: a delayed copy of an older exchange still counts
   (Codex review 6 round 2; accepted, as 1905 does not deliver frames that late in practice). (d) E4 item 5 still treats an
   M1 in `wsc_m2_sent` with the recorded nonce as a retransmission, so an upstream agent's renewed M1 received while its radio is in
   `wsc_m2_sent` is dropped (a later M1, once the radio has left that state, or the 40 s cancel gives it another chance); left for the Stage 4 interop work (STATUS follow-up).

### E7 (2026-12-05): D16 as implemented in `em-cmd`, `em-db`, `em-ctrl` and `em-cli` (Stage 3 brief 7)

All items need the section. D16 leaves M1 to M12 open; the implementation takes the following (M1 to M11 accepted by the user,
2026-12-05; M12 decided by the user, 2026-12-05).

1. **M1, wire format** (`em-cmd::admin`). A request is one line `em-admin/1 <verb> [args]\n`: ASCII, single spaces, no
   `\r`, at most 512 octets with the newline. Verbs: `list [<state>]`, `show <mac>`, `approve <mac> <profile> [<name>]`,
   `reject <mac>`, `revoke <mac>`, `forget <mac>`, `profiles`. The reply's first line is `em-admin/1 ok <kind>` or
   `em-admin/1 err <code>`, then body lines (`device <mac> <state> <profile|-> <name|->`, `profile <name>`), then EOF; at
   most 64 KiB, and a larger reply becomes `err internal`. One request per connection.
2. **M2, device names.** A name travels percent-encoded (`%XX` for bytes outside 0x21 to 0x7E and for `%`; a lone `-` is
   `%2D` so it is not read as "none"). Decoded, it follows E2 I5 (at most 64 octets, no control characters). `em-cli`
   prints names with `escape_debug`.
3. **M3, what a save rewrites** (`em-db::splice_devices`). Only the value of `devices` inside `em-rs:Config` is replaced
   (stricter than D16, which allows replacing the whole section value); without that member it is appended as the
   section's last member. Every other byte, the BOM included, is kept. Entries are written in table order with lowercase
   MACs.
4. **M4, byte budget (D15).** While the spliced file is over the limit (4031 octets with `shared_with_upstream`, else
   64 KiB) the oldest AutoRejected entry, in file order, is dropped. The dropped MACs leave the controller's table only
   after the rename succeeds. With no AutoRejected entry left the request fails with `too-large`.
5. **M5, names on approve.** A name is stored only by an approve that changes the state or the profile. An unchanged
   approve replies `already-approved` and ignores `--name`; an approve without `--name` keeps the stored name.
6. **M6, section absent.** No socket is created. `em-cli` cannot tell "no section" from "not running", so on a missing or
   refused socket it names both causes.
7. **M7, one save at a time.** A mutating request while a save is in flight replies `busy` (D16 allows "wait or busy").
   `list`, `show` and `profiles` always answer. An approve waiting for its save is not shown by `list` until it is saved.
8. **M8, where the work runs.** The splice and the full-loader check run in the role actor (pure, at most 64 KiB); only the
   file write (`em-db::write_reset_file`) runs in `spawn_blocking`. The new and the expected bytes move into the write and
   back with its result, so nothing is copied.
9. **M9, reject, revoke and forget take effect at once.** They are applied in memory first (a revoke's wake goes out in
   the same pass), then saved. Forget only loosens a device to unknown, which the gate still treats as pending (E3). If
   the save cannot be prepared or written, the change stays in force, the reply is `save-failed-in-force`, and the save
   is retried.
10. **M10, retries.** A failed decision or internal save (Discovered to AutoRejected) is retried after 10 s, not in a
    loop. While a save is in flight the retry time is not a deadline (`AdminStore::retry_deadline`), so the loop does
    not spin during a slow write. A failed approve is not retried: it replies `save-failed` and stays unapplied.
11. **M11, changed on disk.** After `changed-on-disk` the controller latches until restart: approves reply
    `changed-on-disk`; reject, revoke and forget still apply in memory and reply `save-failed-in-force`; internal saves are
    dropped with a warning.
12. **M12, socket setup is fatal.** With the section present, failing to remove a stale socket, to bind, or to set mode
    0660 stops `em-ctrl` with exit code 1 (`ActorError::AdminSocket`), because a gate with no way to admit a device is a
    misconfiguration. A path that exists and is not a socket is never deleted. The default path is
    `/run/em-admin/admin.sock` (`em-ctrl --admin-socket`, `em-cli --socket`).
13. **Mechanism.** The workspace bans cloning a channel sender (0004), so one admin task (`em-ctrl/src/admin_io.rs`) owns
    the only sender of the loop's application channel. It accepts connections (at most 4, each read limited to 2 s and
    513 octets), checks the peer's UID (root or `admission.admin_uid`; otherwise `err forbidden` before reading), parses
    the line, forwards a typed request with a oneshot reply, runs the blocking write, and reports its result through the
    same sender. At stop it returns and drops the sender, which is the loop's stop signal as before.
14. **Limits.** (a) The socket file is not removed at exit; the next start removes it as stale. (b) If the blocking write
    task panics, the core's save stays in flight and mutating requests reply `busy` until restart (`write_reset_file`
    has no panicking path). (c) A reply write has no time limit; a client that never reads can hold one of the 4
    connections, and only an authorized client can get a reply large enough to fill the socket buffer. (d) The group of
    `/run/em-admin` (`admission.admin_group`, mode 2750) is set up by the init script or the Docker entrypoint, which
    brief 8 adds. (e) The actor drops admin input once its role is inactive; that filter is not reachable (the stop
    branch returns first and a fatal AL MAC change ends the loop before any input is served), so its mutation drill
    survives.
15. **Review fixes (Codex review of brief 7, round 1).** (a) An all-zero or multicast AL MAC is refused everywhere a
    device can enter the table: `decode_request` and `em-cli` reply or exit with a bad request, the admin core
    replies `bad-request`, and a Search carrying one is ignored by the gate (logged). The loader rejects such keys,
    so one stored entry would have made every later save fail. (b) An approve carries the device's effective name
    (the request's, else the stored one) through the save, so a capacity eviction during the write cannot drop the
    label. (c) In a `device` reply a profile named `-` travels as `%2D`; an empty stored label (valid in the file) is
    reported as no label and kept in the file. (d) When the pretty-printed `devices` value does not fit the budget,
    the splice tries a compact form before dropping AutoRejected entries. (e) `Spliced` has a redacted `Debug`.
    (f) The save refuses a reset path that is no longer a regular file (`WriteError::Read`) instead of blocking on
    a FIFO. (g) `em-ctrl` saves to the canonical reset-file path, so a symlinked `Reset.json` is written through
    the link. (h) A socket that still accepts connections is not removed as stale: setup fails with
    `AddrInUse` (fatal, M12); only a refused connection marks a socket stale, and any other probe error (for
    example permission denied) is fatal and keeps the path (round 2). (i) After an accept error the task pauses
    accepting for 100 ms. (j) A revoke that replies `save-failed-in-force` still makes `em-cli` print the rotate
    warning, since every revoke that takes effect needs it (round 2; no protocol change).
16. **More limits.** (f) A revoke cannot recall an M2 already handed to the transport: if the AL-SAP socket is
    backed up, an M2 built while the device was approved can still leave after the revoke. The revoke reply's
    rotate warning covers it, as for an M2 already delivered. (g) Two controllers started at the same instant
    can both see the socket as stale (the probe and the bind are not atomic). (h) The regular-file check before
    the save's read is best effort: a swap between the check and the open is not covered. (i) The temporary file
    name is fixed (`.<name>.em-rs-save`); saves to one path must come from one controller. (j) The save target
    is resolved once at startup: if a symlinked `Reset.json` is pointed at another file while `em-ctrl` runs,
    saves keep going to the old target, and the next start reads the new one without them (an external edit,
    as D16 treats them: best effort). (k) The stale-socket probe is a blocking connect with no time
    limit. If a live listener has stopped accepting and its backlog is full, a second `em-ctrl` waits in the probe
    indefinitely, and because the probe runs before the stop future is polled it does not react to SIGTERM until
    the connect returns. Needs a hung controller on the same path; a bounded probe is an open follow-up.

### E8 (2026-12-05): D11 Phase A Docker checks as implemented (Stage 3 brief 8)

`docker/run-phase-a.sh` runs the Phase A checks of D11 with the real binaries over the real `ieee1905-rs` daemon. It uses three
nodes: agent A (`02:42:c0:a8:65:02`, a 2.4 GHz and a 5 GHz radio), the controller, and agent B (`02:42:c0:a8:65:04`, a 2.4 GHz
radio with `max_bss` 5 and a 5 GHz radio). The reset file is `docker/Reset-phase-a.json`, with profiles `home` and `five`, a
discovery timeout of 60 s, `admin_uid` 1000 and `admin_group` `emadmin`. The run uses `HARNESS_MODE=s2a`, and node3 gets
`RELAY_HARNESS_MODE=s2a`. `run-s0`, `run-s1` and `run-s2` keep their own files and modes (D13).

The checks, labelled P1 to P11 in the script and in STATUS:

- **P1:** `/run/em-admin` is `2750 root emadmin` and the socket is `660 root emadmin`.
- **P2:** discovered devices are gated: every M2 is a Tear Down and no BSS is applied before approval.
- **P3:** approve A through `em-cli` with no controller restart.
- **P4:** the discovery timeout makes B AutoRejected, and that is saved.
- **P5:** reject.
- **P6:** a lost approval wake is recovered.
- **P7:** five BSSs on one radio cross fragmentation.
- **P8:** every SSID either agent applied is in its profile (closes S2-12).
- **P9:** revoke, with Tear Down and the rotation warning.
- **P10:** authorization by UID and group.
- **P11:** decisions survive a controller restart.

The script waits until each radio's latest applied SSIDs are the expected ones, and until the agent and the controller have
both logged `topo_synchronized` after that apply (the controller's line is compared by time, the agent's by line
number). A synchronization of the old configuration therefore cannot satisfy the wait (see item 11).

Items 1 to 12:

1. **A five-BSS radio.** The fake agent advertises a per-radio `max_bss` from an optional third field,
   `--radio <ruid>,<band>[,<max_bss>]`. The value runs from 1 to 15 and defaults to 4, as before. Fake BSSIDs take, in order,
   the high nibbles of the first octet other than the radio's own, so up to 15 BSSIDs per radio are distinct from each
   other and from the radio MAC for any RUID (`crates/em-agent/src/platform.rs`, `fake_bssid`). There is no new fixed cap.
   Limit, as before this erratum: two radios whose RUIDs differ only in that nibble can share BSSIDs or be given each
   other's MAC as a BSSID. The harness RUIDs differ in the last octet. `FakePlatform::with_radio_max_bss` does not check
   the 1 to 15 range; only `--radio` does.
2. **Checked by SSID.** M2 settings are encrypted on the wire, so a capture cannot show them. The agent's
   `platform applied a radio configuration` line gains `ssids=`: the applied SSIDs in order, each rendered with
   `escape_debug` and with `,` as `\x2c`. No passphrase is logged.
   - The fake platform does not apply a Tear Down M2, so P2 proves only that no BSS was applied before approval: every
     applied line before approval must read `bss=0 ssids=`. P8 also requires the number of SSIDs to equal `bss=`, so a
     BSS with an empty SSID cannot pass as a Tear Down.
   - That a Tear Down M2 carries an empty SSID and network key is pinned in `em-core`
     (`admission_tear_down_matches_empty_haul_order_selection`).
3. **The lost wake.** A `tc` drop on the controller's 1905 egress, held for under 4 s, removes the first Renews. No new
   controller switch is added. P6 proves the loss:
   - the 0x893a filter's own drop counter is above zero;
   - the controller logged at least one Renew to B before the removal started;
   - agent B logged no Renew handling (`renew accepted`, `refused` or `ignored`) before then;
   - B's first Renew handling comes no earlier than the first Renew the controller sent after the removal started.

   The logs cannot name which CMDU B handled, so an original Renew held back in the daemon for longer than the block
   would also pass; the checks rule out any Renew handled during the block.

   In the final runs the block lasted 1.8 s: 2 Renews were dropped, and the next one reached B 0.36 s after removal.
4. **The admin directory.** The Docker entrypoint stands in for the init script of D16:
   - It creates `/run/em-admin` as `root:$ADMIN_GROUP` (default `emadmin`) with mode 2750, and refuses to start unless
     `stat` shows exactly `2750 root <group>`.
   - It installs the Phase A file at mode 0600 (D13), and only when the file is absent. A fresh harness container gets the
     pristine file, and a restarted container keeps its saved decisions. The copy goes to a temporary file that is then
     renamed, so an interrupted first start cannot leave a truncated file behind. A failed install stops the container.
   - `admin_group` reaches the entrypoint as an environment variable, because the entrypoint does not parse JSON.
   - The image holds three test accounts: uid 1000 (the admin, in the group), uid 1001 (in the group, not the admin) and
     uid 1002 (outside the group).
5. **Save failures stay in unit tests.** "Save failures before and after rename" are covered by the brief 7 unit and binary
   tests. Root in a container bypasses directory permissions, so Docker cannot produce these failures without new privileges.
6. **The mismatch check (user, 2026-12-05).** "A mismatch that recovers on an M1 from a non-first radio" is not a Docker
   check. The fake agent cannot report a wrong SSID, and producing an M1 from one chosen radio would need test-only switches
   in the shipped binary. The S2-08 `em-ctrl` unit tests keep pinning the behaviour.
7. **The upstream reader (user, 2026-12-05).** Running the D3 fixture through upstream's `decode_config_reset` moves to
   Stage 4, which builds upstream in Docker for interop.
8. **The harness file is pinned.** `crates/em-db/tests/docker_fixture.rs` pins `docker/Reset-phase-a.json` as loadable
   (`load_config_str`) and under 4031 octets, so the harness file cannot drift from the loader.
9. **Defect found by P10, and fixed.**
   - E7's admin task checked the peer UID before reading, and closed the stream after writing `forbidden`. `em-cli` always
     sends its request line first, and an `AF_UNIX` close with unread data resets the peer. An unauthorized user therefore
     saw `Connection reset by peer` (exit 3) instead of `forbidden` (exit 1). The same reset could follow any error reply
     written before the whole input was read, such as `bad-request` for an over-long line.
   - The fix: a reply is written and the write side half-closed; then the unread input is discarded, up to 64 KiB within
     the 2 s read limit, and the stream is closed. The discarded bytes are never parsed, so unauthorized input is still not
     decoded.
   - The discard runs in its own set of at most 16 tasks, which does not count toward the 4-connection limit. Otherwise a
     group member that keeps its write side open could hold every slot for 2 s at a time. With 16 drains running, a stream
     is closed without a drain.
   - E7's unit test missed the defect because its unauthorized client sent no request. Three tests now cover it:
     `unauthorized_peer_with_a_request_gets_the_forbidden_reply`, `over_long_request_gets_the_bad_request_reply` and
     `lingering_peers_do_not_block_an_authorized_request`. Each fails when its part of the fix is removed.
10. **Fragmentation is a gate.** P7 requires the controller's daemon to log `CMDU fragment sent fragment=1` for B's AL MAC
    within 1 s of the controller's `m2s=5` line. The daemon log does not carry the MID, so another fragmented CMDU to B
    in the same second would also satisfy the gate. The five-M2 CMDU went out as fragments 0 to 2. P7 also requires the controller's `m2s=5`, and the
    agent's `bss=5` with all five SSIDs applied in list order.
11. **Found by the run, kept open: a Topology Query in the Renew gap.** `renew accepted` only submits the `cfg_renew`
    command (`crates/em-agent/src/s2.rs`). The radios enter `autoconfig_renew_pending` when the command activates, about one
    tick later.
    - A Topology Query that lands in that gap is answered with the pre-Renew BSSs. Both sides then log `topo_synchronized`
      for the old configuration, which E5 item 5 (`query-waits-for-renew`) means to prevent.
    - In the observed run the `cfg_renew` still ran, and A ended correctly configured about 1 s later. The controller's
      wake retry and the D6 MID rule bound the effect.
    - Closing the gap (ignore Queries from `renew accepted` until the command activates) is a Stage 3 follow-up for
      `em-agent`.
12. **Limits.**
    - P11 checks the decisions after a restart, not the agents. An agent synchronized before the restart keeps its
      networks, and the controller has no radio nodes to wake (the 0014 restart-gap follow-up).
    - The Docker accounts stand in for a real init script, and the image does not exercise a non-default `admin_group`.
    - P2 reads the logs up to markers taken before its checks run; an apply logged between those markers and the
      approval is checked only by P8, against the device's profile.
    - If the forced `tc` cleanup at the end of a failed run also fails, the script still reads logs before the EXIT trap
      retries; a stalled Docker daemon can delay that retry.
    - Codex review round 3 raised these limits and the wording of items 1, 3 and 10; they were documented, not fixed.

### E9 (2026-12-06): E8 item 11 corrected, a Renew queued behind `onewifi_cb` (Stage 3 brief 9)

E8 item 11 called the Query answered after `renew accepted` a gap in E5 item 5. It is not a defect: idle-candidate activation and
answering in `onewifi_bssconfig_ind` match upstream, and the outcome is correct.

1. **What happened.** Agent A's `onewifi_cb` from the Tear Down apply was still active on both radios, which waited in
   `onewifi_bssconfig_ind` for a Topology Query. The orchestrator activates a stage only when every candidate is idle
   (`crates/em-orch/src/lib.rs`, `activate`; `ba4180b:src/orch/em_orch.cpp:347-363`), so the `cfg_renew` the Renew submitted
   stayed pending.
2. **Why the answer is right.** The Query gate answers in `onewifi_bssconfig_ind`, as upstream's does
   (`ba4180b:src/em/config/em_configuration.cpp:6567-6592`); unlike upstream, the port ignores a Query in
   `autoconfig_renew_pending` (E5 item 5). The response reports the configuration applied at that moment.
   It finishes `onewifi_cb`. In the port, the Query's own event pass marks the `onewifi_cb` candidates finished, the next
   orchestrator pass ends the stage, and the one after activates `cfg_renew`: about 0.5 s in a quiet loop (250 ms passes),
   sooner if other events run passes. Upstream reaches the same order over its manager ticks (`em_orch.cpp:316-345` marks the
   candidates finished, `:516-572` ends the stage and activates the next). WSC then runs on every radio. E5 item 5 (`query-waits-for-renew`) covers a Query while the
   renew is active (`autoconfig_renew_pending`) and holds. Ignoring this Query instead would leave `onewifi_cb` to its 11 s timeout
   and a discovery restart.
3. **Parity scope.** Idle-candidate activation and answering in `onewifi_bssconfig_ind` match upstream. The scenario also
   involves recorded differences: the port's device-wide `onewifi_cb`, `renew-all-radios` (E5; upstream renews one radio of the
   Renew's band, `ba4180b:src/agent/em_agent.cpp:2435-2447`), and a fresh enrollee nonce per M1 (upstream reuses it,
   `ba4180b:src/em/em.cpp:3221-3232`; E6 item 6).
4. **Test.** `crates/em-agent/src/tests.rs`, `a_renew_queued_behind_onewifi_cb_runs_after_the_query_is_answered`, pins each step:
   - the Query answered with the applied SSIDs;
   - `onewifi_cb` ending, then `cfg_renew` activating;
   - fresh M1s (new MIDs and enrollee nonces);
   - the second WSC exchange completing.

   It carries no intentional-difference tag. The Phase A script already waits for the new configuration (E8).
5. E8 item 11 and its STATUS follow-up are closed by this erratum.
6. **Found by the review, kept open: a revoke during a busy renew can leave a credential BSS.** This dates from E6 and E7.
   - The agent refuses every Renew while its `cfg_renew` runs (`crates/em-agent/src/s2.rs`, `handle_renew`). The wake sends five
     Renews and then stops (`crates/em-ctrl/src/wake.rs`, `wake_tick`).
   - Revoke does not clear the per-radio record of the last M2 sent (`sent_m2`), and the D6 Topology check compares each radio
     with its own last M2 (`crates/em-ctrl/src/s2.rs`, `topology_radio_mismatch`).
   - Scenario: an approval renew applies credentials on one radio, and the device is revoked while that renew still runs. If
     every revoke Renew lands in the busy window, the radio that applied credentials keeps them. Its sibling's late M1 gets a
     Tear Down, and the Topology check accepts the mixed state.
   - The wake counts a radio as answered at the M2 hand-off, not when the agent applies it, and a delayed M1 first seen after
     the revoke can pass the freshness check (MID and nonce) even though it was sent before.
   - A fix needs a decision and has three parts:
     - **Detect:** clear or mark the device's `sent_m2` records on reject and revoke, so a reported credential BSS mismatches.
     - **Retry:** a mismatch on a device that is not approved starts a new Tear Down wake.
     - **Confirm:** removal counts only when a Topology Response shows no BSS on that radio.
   - Constraints for that design (Codex review of brief 9):
     - Invalidating the SSID expectation must keep the MID and nonce of the last answered M1, which `start_wake` uses as
       its freshness baseline.
     - Retry and confirm need a Topology Query tied to the revoke. The Query path today requires every radio in
       `topo_sync_pending`, and D6 accepts omitted radios. Confirmation needs an explicit zero-BSS entry for each radio.

     Recorded in STATUS.

     Partly addressed by E10 (detect, plus a deferred wake in place of retry); confirm stays open.

### E10 (2026-12-06): an admin wake waits for the device to settle, and a decision forgets the expected SSIDs (Stage 3 brief 10)

User decision (2026-12-06): fix E9 item 6 with a deferred admin wake and the "detect" part; "confirm" stays open. Admin
decisions and their wakes are port-only (D16, D17), so there is no upstream behaviour to keep.

1. **N1, detect.** Every admin decision that asks for a wake (`Step::Change { wake: true }`: approve, profile change, revoke)
   first empties the SSID list of each of the device's `sent_m2` records (`crates/em-ctrl/src/wake.rs`,
   `forget_expected_ssids`). The M1 MID and nonce stay, because `start_wake` uses them as the stale-M1 baseline (E6). Until a
   new M2 to a radio records its list, the D6 check rejects a Topology Response that still reports one of the old SSIDs
   (`SSID not sent to this radio`). The rejected Response leaves the radios in `topo_sync_pending`, so the existing recovery
   applies: the next Query, then the 40 s `em_config` cancel and its wake.
2. **N2, defer.** `apply_admission` starts the wake at once only when the device is settled: no running episode for it and no
   radio in `wsc_m1_pending`, `wsc_m2_sent` or `topo_sync_pending`. Otherwise it records a deferred wake
   (`CtrlCore::deferred_wakes`). The deferred wake starts, in the same call, at the end of `received` or `tick` when:
   - there is no running episode, and either no radio is in those states or the agent has answered since the deferral.
     An answer is a Topology Response that arrives while a radio of the agent is in `topo_sync_pending` (the handler
     ignores it otherwise), passes the Query-MID check and that `topology::parse_response` accepts
     (CMDU validation, Device Information and AP Operational BSS decoded, every SSID checked against the network list),
     whether or not D6 then accepts its SSIDs. Other TLV bodies are framed but not decoded. A Response with an error
     the parser detects does not count, nor does one with an SSID outside the network list: the parser stops at that
     SSID without checking the rest. Every M2 hand-off to the agent (the radio flow's and the stateless Tear Down) clears
     the answer, because the answer describes the configuration before that M2; or
   - `WAKE_DEFER_LIMIT` (25 s) has passed since the decision, whatever the state. The limit covers the agent's `cfg_renew`
     and `onewifi_cb` limits (each restarts after more than 10 s) with a margin.

   A later decision that asks for a wake (not `forget`) restarts the deferral with a new deadline and no answer, so a
   revoke never inherits an earlier decision's nearly expired deadline. An admin decision does not replace a running
   episode; it waits for it (this replaces the "a later start replaces the episode" rule of E6 for admin wakes). The
   exception is the time limit: there the deferred wake's `start_wake` replaces a running episode with a fresh five.
   `tick` starts deferred wakes both before `wake_tick` (so a replacement due now goes out instead of the old episode's
   retry, not as well) and after it (so a wake released by an episode that ends in this tick starts at once). The 40 s
   cancel's wake is not deferred. An eviction drops the deferred wake.
3. **Why the answered Response counts (a heuristic).** The port's agent answers a Topology Query only when its radios have
   passed the WSC exchange, from `onewifi_bssconfig_ind` on (upstream's gate, `em_configuration.cpp:6567-6592`, also admits
   `wsc_m2_processed`; the port also refuses `autoconfig_renew_pending`, E5 item 5), so its WSC renew is normally over.
   The one exception, a Renew queued behind `onewifi_cb` (E9), needs a Renew the agent accepted. That Renew came from an
   episode, which usually still runs and keeps the wake deferred. If the episode has already given up, the deferred
   wake's first Renews can be refused, but the queued renew itself re-runs WSC on every radio, and its M2s carry the
   current decision.
4. **The E9 scenario now.** Revoke while the approval renew runs: the wake is deferred. The sibling's late M1 gets a Tear Down.
   The agent then answers a Query with the credential BSS still on the first radio. D6 rejects it (N1), and the answer
   releases the deferred wake (N2). By the heuristic of item 3 the agent's renew is over, so it should accept the Renew, and
   both radios re-run WSC and get a Tear Down. The unit test shows the controller's side: the Renew goes out on the
   answer, and the M1s that follow get Tear Down M2s.
5. **Tests** (`crates/em-ctrl/src/s2_tests.rs`):
   - New:
     - `a_decision_forgets_the_expected_ssids_but_keeps_the_m1_baseline`
     - `after_a_revoke_a_response_still_showing_the_old_ssid_is_rejected`
     - `a_profile_change_forgets_the_old_profile_ssids`
     - `a_revoke_during_the_approval_wake_waits_for_it_and_the_answer` (the E9 sequence: the revoke arrives while the
       approval wake waits for the sibling's M1; the sibling's Tear Down ends that episode, and the D6-rejected answer
       then releases the wake)
     - `a_revoke_while_the_device_settles_waits_and_then_tears_down_every_radio` (the E9 scenario in the controller core; the
       agent is modelled by the test's M1s and Responses, so the agent's acceptance of the Renew and its apply are not shown
       here)
     - `a_deferred_wake_starts_once_the_device_synchronizes`
     - `a_deferred_wake_starts_at_the_time_limit` (the decision is off the 250 ms and 1 s tick grid, and the Renew must go out
       exactly at the limit, so the deadline must be scheduled by `next_deadline`)
     - `a_decision_on_a_settled_device_wakes_at_once`
     - `a_forgotten_device_evicted_while_deferred_leaves_no_deferred_wake`
     - `a_malformed_response_does_not_release_a_deferred_wake`
     - `an_answer_before_a_later_m2_does_not_release_the_wake`
     - `a_later_decision_restarts_the_deferral` (also clears a recorded answer while an older episode runs)
     - `a_stateless_tear_down_clears_the_answer`
     - `a_retry_due_at_the_deferral_limit_sends_one_renew`
   - `a_new_wake_replaces_a_running_one` became `a_decision_during_a_running_wake_waits_for_it`.
   - Existing admin-wake tests (`s2_tests.rs`, `actor.rs` `revoke_sends_its_renew_in_the_same_pass`, the `admin_tests.rs`
     radio fixture) now settle the device before the decision, keeping their intent.
6. **Limits kept, still open (the "confirm" part of E9 item 6):**
   - Removal is not confirmed by a Topology Response tied to the decision with an explicit zero-BSS entry for each radio.
     D6 still skips radios that report no BSS and accepts radios the Response omits.
   - The wake still counts a radio at the M2 hand-off. A lost Tear Down M2 is caught only if a later Response reports the old
     SSID (N1) or the 40 s cancel fires.
   - "Settled" is inferred from the controller's own radio states. A renew the agent started on its own is visible only
     through the M1 it sends.
   - At the time limit the wake starts even if the agent is still busy, and its Renews can be refused as before.
   - With no Query in progress (every radio `topo_synchronized` and no `em_config`), nothing checks for a leftover BSS
     until the next M2 exchange.
   - A wake, deferred or running, lives only in memory. A controller restart before a durable revoke's Renew goes out
     (now up to 25 s while deferred) loses it; the rejection is kept and applies at the device's next M1, but an idle agent
     keeps its BSS until then. This widens the restart gap of E7.
   - Docker P6 assumes B has settled before the `tc` drop is armed; if B were still settling, its approval wake would be
     deferred and P6's two-second window could fail. The runs recorded in STATUS passed.
   - A revoke followed by `forget` makes the device evictable again, and an eviction drops its deferred or running wake,
     as it already dropped running wakes before E10. The forgotten device's next M1 still gets a Tear Down, but an idle
     agent keeps its BSS until then.
   - Moving the device's last radio to another agent leaves the deferred wake with no radio, so it ends without a Renew,
     as a move already removed a radio from a running episode before E10.
   - A stateless Tear Down clears the answer but not the Query MIDs (they stay for D6, E4). A delayed Response to a Query
     sent before that Tear Down can set the answer again and release the wake early. If D6 rejects that Response, the
     radios stay in `topo_sync_pending` and the next Query or the 40 s cancel triggers a retry, as in the time-limit
     case. If D6 accepts it (for example zero-BSS or omitted entries), synchronization completes and nothing retries
     until the next M2 exchange.
   - No test runs the controller and agent cores together for this race; Docker P9 covers a revoke on a settled device.

### E11 (2026-12-09): the removal-confirm gap is an accepted limit, and Phase A is closed (Stage 3 close-out)

User decision (2026-12-09): the "confirm" part of E9 item 6, whose limits E10 item 6 lists, is accepted as a limit. It does not
get a Stage 3 brief. No code changes.

1. **The limit.** After a revoke, nothing confirms that the device removed its BSSs. No Topology Response tied to the decision
   has to show every radio with zero BSSs. A lost Tear Down M2, or one of the races in E10 item 6, can leave a revoked device's
   credentials on a radio. They stay until the radio's next M2 exchange, or until the 40 s `em_config` cancel if a Query is in
   progress. A controller restart can drop a pending wake (E10 item 6, E7). The rejection itself is durable, so the device's
   next M1 always gets a Tear Down.
2. **Why it is accepted.** The accepted risks already say that until DPP the gate stops accidents, not attackers. A device that
   keeps its credentials on purpose cannot be forced to drop them by any Topology check, because the agent writes its own
   Response. Confirmation would help only against lost frames and races. In the usual case the next M1 or the 40 s cancel
   already bounds those.
3. **Where it comes back.** Stage 5 (protected stores and restart recovery) decides whether a pending wake survives a restart.
   Stages 7 to 9 (DPP, 1905 keys, protected messaging) make the agent's reports trustworthy, so an explicit confirmation can be
   reconsidered there. The STATUS follow-up stays open until then.
4. **Phase A exit (plan Stage 3), with the evidence for each criterion.** The Docker results are those recorded in STATUS
   for briefs 8 to 10. They were not run again for this erratum.

   | Exit criterion | Evidence |
   |---|---|
   | A two-radio AP is discovered, approved and configured through `em-cli` with no restart | Docker P2, P3 |
   | The same after a lost first Renew | Docker P6 |
   | Reject, revoke and timeout work | Docker P5, P9, P4 |
   | Two agents get different SSIDs | Docker P8. The SSIDs are checked as each agent applied them, because M2 settings are encrypted on the wire (E8 item 2) |
   | A five-BSS radio crosses fragmentation | Docker P7 |
   | Save failures before and after the rename behave as D16 says | `em-db` `save/tests.rs`: `failures_before_rename_preserve_original_and_clean_up`, `directory_flush_failure_keeps_replacement`; `em-ctrl` `admin_tests.rs`: `approve_waits_for_rename_then_wakes_and_sets_name`, `rename_without_directory_flush_applies_approval` |
   | A file without the section behaves as today | Docker `run-s0`, `run-s1` and `run-s2` (with `--eviction`) on `docker/Reset.json`, which has no `em-rs:Config` |

   The other open follow-ups in STATUS from Stage 3 do not block the exit. They are recorded limits or later work, for example
   the unbounded stale-socket probe (E7 16(k)).

## Revision history

- Erratum E10 (2026-12-06): an admin decision's wake is deferred until the device settles, a current Topology Response
  arrives or 25 s pass, and the decision forgets the SSIDs each radio's last M2 carried (Stage 3 brief 10; E9 item 6 partly
  addressed, confirm open).
- Erratum E9 (2026-12-06): E8 item 11 corrected; a Renew queued behind `onewifi_cb` follows upstream's idle-candidate activation and its answer in
  `onewifi_bssconfig_ind` (Stage 3 brief 9);
  a revoke during a busy renew recorded as open (item 6).
- Erratum E8 (2026-12-05): D11 Phase A Docker checks as implemented (Stage 3 brief 8); items 6 and 7 decided by the user;
  the admin reply reset found by the run is fixed; Codex review rounds 1 and 2 fixes folded in.
- Erratum E7 (2026-12-05): D16 as implemented (Stage 3 brief 7); M1 to M11 accepted by the user, M12 decided by the user.

- Erratum E6 (2026-12-04): D17's per-device retry and wake as implemented in `em-ctrl` (Stage 3 brief 6); L1 to L4, accepted by the user.
- Erratum E5 (2026-12-04): D17's agent change as implemented in `em-agent` (Stage 3 brief 5); K1 to K4, items 5 and 6 from
  Codex review 5; K1 to K4 and item 5 accepted by the user.
- Erratum E4 (2026-12-03): D5, D6 and D17's fresh-M1 rule as implemented in `em-ctrl` (Stage 3 brief 4); J1 to J6.
- Erratum E3 (2026-12-03): D14 and D15 as implemented in `em-ctrl` (Stage 3 brief 3); I10 to I15, I15 decided by the
  user.
- Erratum E2 (2026-12-03): D3 and D4 as implemented in `em-db` (Stage 3 brief 1); interpretations I1 to I9 accepted by
  the user.
- Erratum E1 (2026-11-25): D18 as implemented in Stage 2.
- Accepted by the user (2026-11-22). Amendment pointers added to 0013 D2, D4, D6, D7; 0010 D1; 0002 D2.
- rev 8 (2026-11-22, round 2 of the pre-implementation review: plan reviewer 10 findings, Codex 17, none critical; this is the last review
  round for this design): section gating split (D18 and the agent change apply in both modes); PSK rule over enabled rows in the file's
  profiles; byte budget for AutoRejected; when approve, revoke and internal saves take effect, and a full-loader check before rename;
  external edits are best effort; Query MID set instead of one MID; M1 without a peer model answered with Tear Down; RUID fields must agree;
  confirmation per apply; retry stops when every radio answers (user decision); Stage 2 retry rules; remaining type-wide `em_config` paths;
  S2-R2-ADV-01 placed in D18; socket group and setgid; resolver publication; unicast Renew stated as nonconforming; fixture valid for
  upstream; diagram self-loops; 4031-octet wording. Not reviewed again.
- rev 7 (2026-11-22, pre-implementation review: plan reviewer 14 findings, Codex 22, none critical; user decisions 13 to 16): section
  presence is the legacy branch; Phase B includes D9 step 1 only and `base_mac` is optional; AutoRejected persisted and capped; complete
  transition table (re-approve, approve by MAC, no-ops); peer models of admitted devices protected; per-device wake with bounded retry and
  unicast Renew; a fresh M1 supersedes the old exchange; the Topology Response must match the outstanding Query's MID; multi-radio Renew
  timeout; admin socket ownership, actor scheduling, conflict check, byte-preserving splice, commit point and a hard size limit; 6 GHz
  effective authentication; the PSK-fronthaul rule; a five-BSS test radio; D18 for Stage 2 with the `em-orch` mechanism; a complete D3
  example. Not reviewed again.
- rev 6 (2026-11-22, user decisions): haul-type limit, already-local base MAC and slice order decided; prplMesh chosen; accepted risks recorded.
- rev 5 (2026-11-22, user decisions): admission gate (admin, pre-configured, or vendor-signed), the approval state machine with a 24-hour
  timeout, the `em-cli` admin interface, and a Renew that covers every radio. `unknown_devices` is removed. Not reviewed again.
- rev 4 (2026-11-22, user decision on open choice 1): no `init_config.json`. An optional `em-rs:Config` section in `Reset.json` holds the
  base MAC and device profiles, and profiles refer to existing rows by SSID. Checked that no reader rejects the key, and recorded upstream's
  4096-byte load buffer and the five-row limit. Not reviewed again.
- rev 3 (2026-11-22, user decision on open choice 4): the base MAC is read through a pluggable strategy named in the config. Version
  1 implements only `json_file`; NAND and other strategies are left for later decisions. Not reviewed again.
- rev 2 (2026-11-22, plan review: 1 critical, 2 high, 8 medium, 5 low; all addressed): a separate AL MAC needs the receive fix on
  every daemon (reproduced with mixed daemons), so Phase C is no longer controller-only; one resolved AL MAC per boot; harness
  migration; uniqueness claim corrected and the already-local case made a user choice; strict values and octet-based passphrases;
  Topology check against the SSIDs actually sent; Reset.json migration table; tags for the S2 prerequisites. Security section added
  from a wire capture and a search of later standards; the recommended unknown-device policy changed to Tear Down.
- rev 1 (2026-11-22): first draft, with the experiment showing the daemon needs more than an `--al-mac` option.
