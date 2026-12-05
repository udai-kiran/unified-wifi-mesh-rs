#!/bin/bash
# Runs the Phase A Docker exit checks (docs/0014 D11, D13, D15, D16 and D17) on three
# nodes with the real roles, em-cli and ieee1905-rs (HARNESS_MODE=s2a and
# RELAY_HARNESS_MODE=s2a for node3).
# P1 admin setup, P2 discovery and gating, P3 approve A, P4 discovery timeout,
# P5 reject B, P6 lost wake, P7 five BSSs, P8 per-device SSIDs (S2-12),
# P9 revoke A, P10 authorization, P11 persistence across a controller restart.
# KEEP=1 leaves the containers running after the report. The tc block is always removed.
# run-s0.sh, run-s1.sh and run-s2.sh remain separate gates (note 0014 D11 Phase A).
set -u

cd "$(dirname "$0")/.." || exit 2
COMPOSE=(docker compose -f docker/compose.yaml --profile relay)
export HARNESS_MODE=s2a
export RELAY_HARNESS_MODE=s2a

if [ "$#" -ne 0 ]; then
    echo "usage: docker/run-phase-a.sh" >&2
    exit 2
fi

NODE1=em-s0-node1
NODE2=em-s0-node2
NODE3=em-s0-node3
A_MAC=02:42:c0:a8:65:02
B_MAC=02:42:c0:a8:65:04
A_RADIOS=(02:00:00:00:01:01 02:00:00:00:01:02)
B_RADIOS=(02:00:00:00:03:01 02:00:00:00:03:02)
A_SSIDS=Home,Backhaul
B_24_SSIDS=Home,Backhaul,Guest,IoT,Setup
B_5_SSIDS=Guest
RESET_FILE=/nvram/phase-a/Reset.json
ADMIN_DIR=/run/em-admin
ADMIN_SOCKET=$ADMIN_DIR/admin.sock
AGENT_LOG=em-agent.log
CTRL_LOG=em-ctrl.log
DAEMON_LOG=ieee1905.log
LOG_DIR=/var/log/s0
IFACE=eth0
READY_WAIT_S=30
REGISTER_WAIT_S=60
ONBOARD_WAIT_S=60
DISCOVERY_LIMIT_S=105

# Log contracts:
# crates/em-ctrl/src/main.rs:71-72: reset file loaded (rows), admission gate (admission_gate).
# crates/em-ctrl/src/actor.rs:242,514 and crates/em-agent/src/actor.rs:208:
# registered (session, al_mac) and admin interface listening (socket, controller only).
# crates/em-ctrl/src/admission.rs:308: device discovered, pending approval (device).
# crates/em-ctrl/src/s2.rs:368,409-411,620,700: Tear Down (radio, agent, reason),
# M2 sent (radio, mid, m2s), topo_synchronized (radio), renew sent (agent).
# crates/em-ctrl/src/admin.rs:245 and crates/em-ctrl/src/wake.rs:168:
# rotate the device's passphrases after revoking approval (device), wake complete (agent).
# crates/em-agent/src/s2.rs:69,150: M2 accepted (radio, mid, bss), topo_synchronized (radio).
# crates/em-agent/src/platform.rs:173-184,221-225: applied (radio, bss, ssids, with ssids last).

LISTENING="admin interface listening socket=$ADMIN_SOCKET"
DISCOVERED="device discovered, pending approval"
TEAR_DOWN="M1 answered with Tear Down"
APPLIED="platform applied a radio configuration"
ROTATE_WARNING="warning: this device knew the network passphrases; rotate them"

declare -A CHECK_NAME=(
    [P1]="admin setup"
    [P2]="discovery and admission gate"
    [P3]="approve A with home"
    [P4]="B discovery timeout"
    [P5]="reject B"
    [P6]="recover from lost wake"
    [P7]="five BSSs across fragmentation"
    [P8]="per-device SSIDs"
    [P9]="revoke A"
    [P10]="admin authorization"
    [P11]="persistence across controller restart"
)
declare -A CHECK_EVIDENCE CHECK_FAILURES
failures=0

WORK=$(mktemp -d) || exit 2
SCAN=""
TC_ACTIVE=0

# clear_block [after epoch variable] [before epoch variable]: verify cleanup and time the delete.
# The EXIT trap retries cleanup on failure.
clear_block() {
    local qdiscs removing_at removed_at
    [ "$TC_ACTIVE" -eq 1 ] || return 0
    removing_at=$(now_epoch)
    timeout 5 docker exec "$NODE2" tc qdisc del dev "$IFACE" clsact >&2 || true
    removed_at=$(now_epoch)
    qdiscs=$(timeout 5 docker exec "$NODE2" tc qdisc show dev "$IFACE") || return 1
    if [[ $qdiscs == *"qdisc clsact "* ]]; then
        return 1
    fi
    TC_ACTIVE=0
    if [ "$#" -ne 0 ]; then
        printf -v "$1" '%s' "$removed_at"
    fi
    if [ "$#" -ge 2 ]; then
        printf -v "$2" '%s' "$removing_at"
    fi
}

force_clear_block() {
    # A failed qdisc delete can still allow both filters to be deleted individually.
    timeout 5 docker exec "$NODE2" tc filter del dev "$IFACE" egress protocol 0x893a prio 1 || true
    timeout 5 docker exec "$NODE2" tc filter del dev "$IFACE" egress protocol 0x88cc prio 2 || true
    clear_block
}

teardown() {
    local status=$?
    if ! clear_block && ! force_clear_block; then
        echo "ERROR: could not verify removal of the tc block on $NODE2" >&2
        status=1
    fi
    rm -rf "$WORK"
    if [ "${KEEP:-0}" = 1 ]; then
        echo "KEEP=1: containers left running (HARNESS_MODE=s2a docker compose -f docker/compose.yaml --profile relay down to remove)"
    else
        "${COMPOSE[@]}" down --timeout 5 >/dev/null 2>&1
    fi
    exit "$status"
}
trap teardown EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# note <check> <text>: evidence printed with the PASS line. flag <check> <text>: a failure reason.
note() { CHECK_EVIDENCE[$1]+="${CHECK_EVIDENCE[$1]:+; }$2"; }
flag() { CHECK_FAILURES[$1]+="${CHECK_FAILURES[$1]:+; }$2"; }

report_all() {
    local n
    for n in P{1..11}; do
        if [ -n "${CHECK_FAILURES[$n]:-}" ]; then
            echo "FAIL $n ${CHECK_NAME[$n]}: ${CHECK_FAILURES[$n]}"
            failures=$((failures + 1))
        elif [ -z "${CHECK_EVIDENCE[$n]:-}" ]; then
            echo "FAIL $n ${CHECK_NAME[$n]}: not run (an earlier step failed)"
            failures=$((failures + 1))
        else
            echo "PASS $n ${CHECK_NAME[$n]} (${CHECK_EVIDENCE[$n]})"
        fi
    done
}

# read_log <node> <file>: the file's content; the status is that of docker exec, so a failed read is
# never taken for an empty log. Every helper below passes that status on, and a check that asserts
# that something did not happen flags itself when the log could not be read.
read_log() { docker exec "$1" cat "$LOG_DIR/$2"; }
# snapshot <node> <file> <destination>: one read of a role log into a local file.
snapshot() { read_log "$1" "$2" >"$3"; }
total_lines() {
    local snap=$WORK/total.log
    snapshot "$1" "$2" "$snap" || return 1
    wc -l <"$snap"
}
now_epoch() { date +%s.%N; }
lines_in() { printf '%s\n' "$1" | grep -c .; }
first_of() { printf '%s\n' "$1" | head -n 1; }
# Floating point comparison: fgt a b is a > b.
fgt() { awk -v a="$1" -v b="$2" 'BEGIN { exit !(a > b) }'; }

# scan_snapshot <snapshot file> <fixed string> <lines to skip> <last line, 0 for the end>
# One output line per matching line after the skipped ones: "<epoch> <line number> <the log line>".
# The epoch is the line's own timestamp (tracing prints UTC), so times come from the logs, not from
# when this script looked. Fails if any step fails.
scan_snapshot() {
    local raw=$WORK/scan.raw times=$WORK/scan.times epochs=$WORK/scan.epochs
    awk -v skip="$3" -v last="$4" -v needle="$2" '
        NR > skip && (last == 0 || NR <= last) {
            gsub(/\033\[[0-9;]*m/, "")
            if (index($0, needle)) print NR, $0
        }
    ' "$1" >"$raw" || return 1
    awk '{ print $2 }' "$raw" >"$times" || return 1
    date -u -f "$times" +%s.%N >"$epochs" || return 1
    paste -d' ' "$epochs" "$raw"
}

# scan <node> <file> <fixed string> <lines to skip>
# scan_snapshot on a fresh read of the log; fails if the log cannot be read.
scan() {
    local snap=$WORK/scan.log
    snapshot "$1" "$2" "$snap" || return 1
    scan_snapshot "$snap" "$3" "$4" 0
}

# expect_none <check> <node> <file> <lines to skip> <last line, 0 for the end> <description> <needle>...
# Flags the check if any needle matches a line after the skipped ones (up to the last line). The log
# is read once and every needle is judged against that snapshot. A log that cannot be read, or a scan
# that fails, flags the check: the absence was not verified.
expect_none() {
    local check=$1 node=$2 file=$3 skip=$4 last=$5 description=$6 needle matches
    local snap=$WORK/none.log scope="after line $4"
    shift 6
    if [ "$last" -ne 0 ]; then
        scope="$scope up to line $last"
    fi
    if ! snapshot "$node" "$file" "$snap"; then
        flag "$check" "$description: could not read $file in $node, so the absence checks were not verified"
        return
    fi
    for needle in "$@"; do
        if ! matches=$(scan_snapshot "$snap" "$needle" "$skip" "$last"); then
            flag "$check" "$description: scanning $file in $node for '$needle' failed, so its absence was not verified"
        elif [ -n "$matches" ]; then
            flag "$check" "$description: '$needle' logged in $file $scope: $(first_of "$matches" | cut -d' ' -f3-)"
        fi
    done
}

epoch_of() { cut -d' ' -f1; }
line_of() { cut -d' ' -f2; }
# for_radio <scan output> <radio>: the lines of one radio (radio=<mac> is sometimes the last field).
for_radio() { printf '%s\n' "$1" | grep -E "radio=$2( |\$)"; }
# for_agent <scan output> <agent MAC>: the lines addressed to one agent.
for_agent() { printf '%s\n' "$1" | grep -E "agent=$2( |\$)"; }

# wait_scan <node> <file> <fixed string> <lines to skip> <min matches> <timeout s>
# Succeeds when at least <min matches> lines match; the matches are left in SCAN.
wait_scan() {
    local deadline=$((SECONDS + $6))
    while true; do
        if SCAN=$(scan "$1" "$2" "$3" "$4") && [ "$(lines_in "$SCAN")" -ge "$5" ]; then
            return 0
        fi
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 1
    done
}

dump_logs() {
    local node file
    for node in "$NODE1" "$NODE2" "$NODE3"; do
        for file in "$AGENT_LOG" "$CTRL_LOG" "$DAEMON_LOG" supervisor.log; do
            echo "--- $node $file (last 30 lines)"
            read_log "$node" "$file" 2>&1 | tail -n 30
        done
    done
}

finish() {
    if ! clear_block; then
        force_clear_block || true
        flag P6 "could not verify removal of the controller's tc block"
    fi
    if [ -n "${CHECK_EVIDENCE[P8]:-}" ]; then
        check_ssid_history "$NODE1" "$A_START" A
        check_ssid_history "$NODE3" "$B_START" B
    fi
    report_all
    if [ "$failures" -ne 0 ]; then
        if [ "${KEEP:-0}" != 1 ]; then
            dump_logs
        fi
        echo "$failures check(s) failed"
        exit 1
    fi
    echo "All checks passed"
    exit 0
}

# bail <check> <reason>: stop when the scenario cannot supply evidence for dependent checks.
bail() {
    flag "$1" "$2"
    echo "ABORT: $2"
    finish
}

# mark <check> <node> <log> <output variable>: assign in the caller so bail runs in the main shell.
mark() {
    local count
    count=$(total_lines "$2" "$3") || bail "$1" "could not mark $2/$3"
    printf -v "$4" '%s' "$count"
}

# Fresh containers have no role log until the supervisor launches the role (entrypoint.sh).
mark_initial() {
    local count
    count=$(docker exec "$2" sh -c 'if [ -e "$1" ]; then wc -l <"$1"; else echo 0; fi'         sh "$LOG_DIR/$3") || bail "$1" "could not mark initial $2/$3"
    printf -v "$4" '%s' "$count"
}

start_nodes() {
    local node deadline
    echo "Building and starting the harness (HARNESS_MODE=s2a)"
    "${COMPOSE[@]}" up --build -d --force-recreate || bail P1 "docker compose up failed"
    deadline=$((SECONDS + READY_WAIT_S))
    for node in "$NODE1" "$NODE2" "$NODE3"; do
        until docker exec "$node" test -e "$LOG_DIR/role.ready"; do
            [ "$SECONDS" -lt "$deadline" ] || bail P1 "$node did not write role.ready within ${READY_WAIT_S}s"
            sleep 1
        done
    done
    mark_initial P1 "$NODE2" "$CTRL_LOG" CTRL_START
    docker exec "$NODE2" role-ctl start --reset-file "$RESET_FILE" || bail P1 "could not start em-ctrl"
    CTRL_PID=$(docker exec "$NODE2" role-ctl pid) || bail P1 "could not read the initial em-ctrl PID"
    wait_scan "$NODE2" "$CTRL_LOG" "em_ctrl::actor: registered session=" "$CTRL_START" 1 "$REGISTER_WAIT_S" ||
        bail P1 "em-ctrl did not log registered within ${REGISTER_WAIT_S}s"
}

admin() { docker exec -u 1000 "$NODE2" em-cli devices "$@"; }

# Match whole columns in the table rendered by crates/em-cli/src/lib.rs:238-257.
has_device() {
    awk -v mac="$2" -v state="$3" -v profile="${4:-}" '
        $1 == mac && $2 == state && (profile == "" || $3 == profile) { found = 1 }
        END { exit !found }
    ' <<<"$1"
}

admin_change() {
    local check=$1 output status
    shift
    local -a exec_cmd=(docker exec)
    if [ "$check" = P6 ]; then
        exec_cmd=(wake_exec "$WAKE_FIRST_DEADLINE")
    fi
    output=$("${exec_cmd[@]}" -u 1000 "$NODE2" em-cli devices "$@" 2>&1)
    status=$?
    if [ "$status" -ne 0 ] || ! grep -Fxq done <<<"$output"; then
        bail "$check" "uid 1000 devices $* did not return done (exit $status): $output"
    fi
    if [ "$1" = revoke ] && ! grep -Fxq "$ROTATE_WARNING" <<<"$output"; then
        flag "$check" "the revoke reply lacked the passphrase rotation warning"
    fi
}

# Verify the same controller is serving at each stage before the intentional restart.
same_ctrl_pid() {
    local pid
    pid=$(docker exec "$NODE2" role-ctl pid) && [ "$pid" = "$CTRL_PID" ] ||
        bail "$1" "em-ctrl PID changed or is unavailable (expected $CTRL_PID, got ${pid:-none})"
}

# Parse one snapshot on the host. Arguments are triples of MAC, state, and profile (or -).
# crates/em-db/src/save.rs:193-203 spells the timeout state auto_rejected on disk.
reset_has() (
    set -o pipefail
    docker exec "$NODE2" cat "$RESET_FILE" | python3 -c '
import json
import sys

devices = json.load(sys.stdin)["em-rs:Config"]["devices"]
args = sys.argv[1:]
for mac, state, profile in zip(args[::3], args[1::3], args[2::3]):
    record = devices.get(mac, {})
    if record.get("state") != state:
        sys.exit(1)
    if profile != "-" and record.get("device_profile") != profile:
        sys.exit(1)
' "$@"
)

# wait_config_synchronized <check> <node> <agent marker> <ctrl marker> <deadline> <radio=ssids>...
# Use one snapshot per role per poll, so each synchronization is compared with the
# latest configuration event in the same snapshot.
wait_config_synchronized() {
    local check=$1 node=$2 agent_mark=$3 ctrl_mark=$4 deadline=$5
    shift 5
    local agent_snap=$WORK/sync-agent.log ctrl_snap=$WORK/sync-ctrl.log
    local config radio expected applied agent_sync m2_sent ctrl_sync apply_line apply_epoch m2_line sync_after_m2
    local agent_ready ctrl_ready missing conditions
    local -A latest_applied
    while true; do
        missing=""
        agent_ready=0
        ctrl_ready=0
        if snapshot "$node" "$AGENT_LOG" "$agent_snap" &&
            applied=$(scan_snapshot "$agent_snap" "$APPLIED" "$agent_mark" 0) &&
            agent_sync=$(scan_snapshot "$agent_snap" "topo_synchronized radio=" "$agent_mark" 0); then
            agent_ready=1
        fi
        if snapshot "$NODE2" "$CTRL_LOG" "$ctrl_snap" &&
            m2_sent=$(scan_snapshot "$ctrl_snap" "M2 sent radio=" "$ctrl_mark" 0) &&
            ctrl_sync=$(scan_snapshot "$ctrl_snap" "topo_synchronized radio=" "$ctrl_mark" 0); then
            ctrl_ready=1
        fi
        for config in "$@"; do
            radio=${config%%=*}
            expected=${config#*=}
            conditions=""
            apply_epoch=""
            if [ "$agent_ready" -eq 1 ]; then
                latest_applied[$radio]=$(for_radio "$applied" "$radio" | tail -n 1)
                apply_line=$(line_of <<<"${latest_applied[$radio]}")
                apply_epoch=$(epoch_of <<<"${latest_applied[$radio]}")
                [[ ${latest_applied[$radio]} == *" ssids=$expected" ]] || conditions+=" (a) expected ssids=$expected;"
                if [ -z "$apply_line" ] ||
                    ! for_radio "$agent_sync" "$radio" | awk -v line="$apply_line" '$2 > line { found = 1 } END { exit !found }'; then
                    conditions+=" (b) missing agent topo_synchronized after apply;"
                fi
            else
                conditions+=" (a)/(b) could not read or parse agent log;"
            fi
            if [ "$ctrl_ready" -eq 1 ]; then
                m2_line=$(for_radio "$m2_sent" "$radio" | tail -n 1 | line_of)
                if [ -z "$m2_line" ]; then
                    conditions+=" (c) missing controller M2 sent after marker;"
                else
                    sync_after_m2=$(for_radio "$ctrl_sync" "$radio" | awk -v line="$m2_line" '$2 > line')
                    if [ -z "$sync_after_m2" ]; then
                        conditions+=" (c) missing controller topo_synchronized after M2 sent at line $m2_line;"
                    elif [ -n "$apply_epoch" ] &&
                        ! awk -v apply="t$apply_epoch" '("t" $1) > apply { found = 1; exit } END { exit !found }' <<<"$sync_after_m2"; then
                        conditions+=" (c) controller topo_synchronized not after agent apply at $apply_epoch;"
                    fi
                fi
            else
                conditions+=" (c) could not read or parse controller log;"
            fi
            if [ -n "$conditions" ]; then
                missing+=" radio $radio:$conditions latest applied line: ${latest_applied[$radio]:-none};"
            fi
        done
        [ -n "$missing" ] || return 0
        [ "$SECONDS" -lt "$deadline" ] || bail "$check" "configuration synchronization deadline expired:$missing"
        sleep 1
    done
}

latest_apply() {
    local matches radio_lines
    matches=$(scan "$1" "$AGENT_LOG" "$APPLIED" "$2") || return 1
    radio_lines=$(for_radio "$matches" "$3") || return 1
    tail -n 1 <<<"$radio_lines"
}

expect_latest_ssids() {
    local line
    if ! line=$(latest_apply "$2" "$3" "$4"); then
        flag "$1" "no applied line for $4 in $2 after line $3"
    elif [[ $line != *" ssids=$5" ]]; then
        flag "$1" "radio $4 expected ssids=$5, got: $line"
    fi
}

# Require each radio to have applied a Tear Down. Read the full trailing ssids field,
# including spaces, so an empty field is distinguishable from a missing field.
wait_initial_applies() {
    local node=$1 marker=$2 deadline=$3 lines radio missing
    shift 3
    while true; do
        missing=""
        if lines=$(scan "$node" "$AGENT_LOG" "$APPLIED" "$marker"); then
            for radio in "$@"; do
                for_radio "$lines" "$radio" >/dev/null || missing+=" $radio"
            done
            [ -n "$missing" ] || return 0
        else
            missing=" could not read or parse agent log"
        fi
        [ "$SECONDS" -lt "$deadline" ] || bail P2 "$node initial applied lines deadline expired:$missing"
        sleep 1
    done
}

# Check all events between the recorded start and the pre-approval markers. The
# stateful path logs M2 then Tear Down immediately (s2.rs:409-411).
check_gated() {
    local node=$1 mac=$2 agent_start=$3 agent_end=$4 ctrl_end=$5 radio m2s tears applied radio_applied problem
    shift 5
    local ctrl_snap=$WORK/gate-ctrl.log agent_snap=$WORK/gate-agent.log
    snapshot "$NODE2" "$CTRL_LOG" "$ctrl_snap" &&
        snapshot "$node" "$AGENT_LOG" "$agent_snap" || bail P2 "could not read the gating logs for $node"
    m2s=$(scan_snapshot "$ctrl_snap" "M2 sent" "$CTRL_AGENTS" "$ctrl_end") &&
        tears=$(scan_snapshot "$ctrl_snap" "$TEAR_DOWN" "$CTRL_AGENTS" "$ctrl_end") &&
        applied=$(scan_snapshot "$agent_snap" "$APPLIED" "$agent_start" "$agent_end") ||
        bail P2 "could not scan the gating logs for $node"
    for radio in "$@"; do
        if ! for_radio "$tears" "$radio" | grep -E " agent=$mac( |$)" >/dev/null; then
            bail P2 "no Tear Down for $radio and $mac before approval"
        fi
        # Join by source line; a later Tear Down cannot cover an unpaired M2.
        if ! awk -v radio="$radio" -v mac="$mac" '
            $0 ~ (" radio=" radio "( |$)") {
                if ($0 ~ / M2 sent /) { m2[$2] = 1 }
                if ($0 ~ (" agent=" mac "( |$)") && $0 ~ / M1 answered with Tear Down /) {
                    paired[$2 - 1] = 1
                }
            }
            END { for (line in m2) if (!(line in paired)) exit 1 }
        ' <<<"$m2s"$'\n'"$tears"; then
            bail P2 "M2 sent without a matching Tear Down for $radio before approval"
        fi
        radio_applied=$(for_radio "$applied" "$radio") ||
            bail P2 "radio $radio had no applied evidence before approval"
        problem=$(awk '$0 !~ / bss=0 / || $0 !~ / ssids=$/ { print; exit }' <<<"$radio_applied")
        if [ -n "$problem" ]; then
            bail P2 "radio $radio applied a BSS before approval: $problem"
        fi
    done
}

# Bound the time spent on Docker calls while the drop is active.
wake_exec() {
    local deadline=$1 remaining
    shift
    remaining=$(awk -v end="$deadline" -v now="$(now_epoch)" '
        BEGIN { if (end <= now) exit 1; printf "%.3f", end - now }
    ') || return 124
    [ "$remaining" != 0.000 ] || return 124
    timeout "$remaining" docker exec "$@"
}

wait_first_renew() {
    local deadline=$1 lines snap=$WORK/first-renew.log
    while fgt "$deadline" "$(now_epoch)"; do
        if wake_exec "$deadline" "$NODE2" cat "$LOG_DIR/$CTRL_LOG" >"$snap" &&
            lines=$(scan_snapshot "$snap" "renew sent" "$CTRL_B_APPROVE" 0) &&
            for_agent "$lines" "$B_MAC" >/dev/null && fgt "$deadline" "$(now_epoch)"; then
            return 0
        fi
        sleep 0.1
    done
    return 1
}

lost_wake() {
    local started stats_deadline removing="" removed="" elapsed counters counter_status drops sync_deadline
    started=$(now_epoch)
    WAKE_FIRST_DEADLINE=$(awk -v t="$started" 'BEGIN { printf "%.3f", t + 2 }')
    stats_deadline=$(awk -v t="$started" 'BEGIN { printf "%.3f", t + 3.7 }')
    # Arm cleanup before setup so a signal or a partial install still removes the block.
    TC_ACTIVE=1
    wake_exec "$WAKE_FIRST_DEADLINE" "$NODE2" tc qdisc add dev "$IFACE" clsact ||
        bail P6 "could not install the clsact qdisc"
    if ! wake_exec "$WAKE_FIRST_DEADLINE" "$NODE2" tc filter add dev "$IFACE" egress protocol 0x893a prio 1 matchall action drop ||
        ! wake_exec "$WAKE_FIRST_DEADLINE" "$NODE2" tc filter add dev "$IFACE" egress protocol 0x88cc prio 2 matchall action drop; then
        bail P6 "could not install both controller egress drops"
    fi
    admin_change P6 approve "$B_MAC" --profile five
    wait_first_renew "$WAKE_FIRST_DEADLINE" ||
        bail P6 "did not see the first Renew for B within 2s of starting the block"
    sleep 1.5
    counters=$(wake_exec "$stats_deadline" "$NODE2" tc -s filter show dev "$IFACE" egress 2>&1)
    counter_status=$?
    clear_block removed removing || bail P6 "could not remove and verify removal of the controller egress drops"
    sync_deadline=$((SECONDS + ONBOARD_WAIT_S))
    elapsed=$(awk -v start="$started" -v end="$removed" 'BEGIN { printf "%.3f", end - start }')
    if ! fgt 4 "$elapsed"; then
        flag P6 "tc block took ${elapsed}s, expected under 4s"
    fi
    if [ "$counter_status" -eq 0 ]; then
        # tc prints the filter priority as pref. Only the 1905 filter has priority 1.
        drops=$(awk '
            /^filter / { is_1905 = / pref 1( |$)/ }
            is_1905 { for (i = 1; i < NF; i++) if ($i == "(dropped") sum += $(i+1) }
            END { print sum+0 }
        ' <<<"$counters")
        [ "$drops" -gt 0 ] || flag P6 "tc -s reported no dropped packets for 0x893a (prio 1)"
    else
        flag P6 "tc -s filter show failed (exit $counter_status): $counters"
        drops=unavailable
    fi

    # P7 uses the same post-approval configuration evidence for both radios.
    wait_config_synchronized P6 "$NODE3" "$B_APPROVE" "$CTRL_B_APPROVE" "$sync_deadline" \
        "${B_RADIOS[0]}=$B_24_SSIDS" "${B_RADIOS[1]}=$B_5_SSIDS"
    check_blocked_renews "$removing" "$removed"
    note P6 "both B radios synchronized; 0x893a drops=$drops; block=${elapsed}s; removed at $removed"
}

check_blocked_renews() {
    local removing=$1 removed=$2 renews renew_count retry_epoch="" handled early first_epoch gap
    if renews=$(scan "$NODE2" "$CTRL_LOG" "renew sent" "$CTRL_B_APPROVE"); then
        renews=$(for_agent "$renews" "$B_MAC")
        # Compare the fixed-width epochs as strings to preserve sub-microsecond ordering.
        renew_count=$(awk -v start="t$removing" 'NF && ("t" $1) < start { n++ } END { print n+0 }' <<<"$renews")
        retry_epoch=$(awk -v start="t$removing" 'NF && ("t" $1) >= start { print $1; exit }' <<<"$renews")
        [ "$renew_count" -gt 0 ] || flag P6 "no controller Renew to B before block removal started at $removing"
        note P6 "controller Renews to B before removal=$renew_count"
        if [ -n "$retry_epoch" ]; then
            note P6 "first controller Renew to B after removal started at $retry_epoch"
        fi
    else
        flag P6 "could not scan the controller log for Renews to B"
    fi

    if ! handled=$(scan "$NODE3" "$AGENT_LOG" "renew " "$B_APPROVE"); then
        flag P6 "could not scan B's log for Renew handling"
        return
    fi
    handled=$(awk '/renew accepted|renew refused|renew ignored/' <<<"$handled")
    if [ -z "$handled" ]; then
        flag P6 "no Renew handling by B after its approval marker (first handling=none, first Renew since removal started=${retry_epoch:-none})"
        return
    fi
    early=$(awk -v start="t$removing" '("t" $1) < start { print; exit }' <<<"$handled")
    if [ -n "$early" ]; then
        flag P6 "B handled a Renew before block removal started at $removing: $(cut -d' ' -f3- <<<"$early")"
    fi
    first_epoch=$(first_of "$handled" | epoch_of)
    if [ -z "$retry_epoch" ] || [[ t$first_epoch < t$retry_epoch ]]; then
        flag P6 "B's first Renew handling at $first_epoch did not follow a controller retry (first Renew since removal started=${retry_epoch:-none})"
    fi
    gap=$(awk -v handled="$first_epoch" -v end="$removed" 'BEGIN { printf "%+.6f", handled - end }')
    note P6 "first B Renew handling at $first_epoch (${gap}s relative to removal)"
}

# check_fragments <five-M2 epoch>: require fragment 1 to B within one second of the M2.
check_fragments() {
    local snap=$WORK/fragment.log fragments
    snapshot "$NODE2" "$DAEMON_LOG" "$snap" &&
        fragments=$(scan_snapshot "$snap" "CMDU fragment sent fragment=" "$DAEMON_CTRL_MARK" 0) || return 1
    awk -v m2_epoch="$1" -v mac="$B_MAC" '
        BEGIN { split(m2_epoch, m2, /[.]/) }
        $0 ~ ("[{[:space:]]mac=" mac "([[:space:]}]|$)") &&
            match($0, /CMDU fragment sent fragment=[0-9]+([[:space:]]|$)/) {
            split($1, ts, /[.]/)
            # Subtract seconds and nanoseconds separately to preserve the window boundary.
            offset_ns = (ts[1] - m2[1]) * 1000000000 + (ts[2] - m2[2])
            if (offset_ns < -1000000000 || offset_ns > 1000000000) next
            fragment = substr($0, RSTART, RLENGTH)
            sub(/^CMDU fragment sent fragment=/, "", fragment)
            fragment += 0
            if (!seen || fragment > highest) highest = fragment
            seen = 1
            if (fragment == 1 && !saw_one) {
                saw_one = 1
                one_offset = offset_ns / 1000000000
            }
        }
        END {
            printf "highest fragment=%s", (seen ? highest : "none")
            if (saw_one) printf "; fragment=1 offset from M2=%+.9fs", one_offset
            print ""
            exit !saw_one
        }
    ' <<<"$fragments"
}

check_ssid_history() {
    local node=$1 marker=$2 scope=$3 lines problem
    lines=$(scan "$node" "$AGENT_LOG" "$APPLIED" "$marker") || {
        flag P8 "could not read the applied history in $node"
        return
    }
    if ! problem=$(awk -v scope="$scope" -v radio24="${B_RADIOS[0]}" -v radio5="${B_RADIOS[1]}" \
        -v a="$A_SSIDS" -v b24="$B_24_SSIDS" -v b5="$B_5_SSIDS" '
        NF {
            found = 1
            start = index($0, " ssids=")
            if (!start) { print "missing ssids= field: " $0; bad = 1; exit }
            value = substr($0, start + 7)
            fields = substr($0, 1, start)
            if (!match(fields, / bss=[0-9]+ /)) { print "missing or invalid bss= field: " $0; bad = 1; exit }
            bss = substr(fields, RSTART + 5, RLENGTH - 6)
            count = (value == "" ? 0 : split(value, ssids, ","))
            if (count != bss + 0 || (count == 0 && bss != "0")) {
                print "SSID count does not match bss= field: " $0
                bad = 1
                exit
            }
            if (count == 0) next
            allowed = ""
            if (scope == "A") allowed = a
            else if ($0 ~ (" radio=" radio24 "( |$)")) allowed = b24
            else if ($0 ~ (" radio=" radio5 "( |$)")) allowed = b5
            for (i = 1; i <= count; i++) {
                if (ssids[i] == "" || !index("," allowed ",", "," ssids[i] ",")) {
                    print "unexpected SSID in " $0
                    bad = 1
                    exit
                }
            }
        }
        END {
            if (!found) print "no applied lines"
            exit (!found || bad)
        }
    ' <<<"$lines"); then
        flag P8 "$node applied history ($scope): $problem"
    fi
}

wait_cleared() {
    local deadline=$1 radio line missing
    while true; do
        missing=""
        for radio in "${A_RADIOS[@]}"; do
            if ! line=$(latest_apply "$NODE1" "$A_REVOKE" "$radio") || [[ $line != *" bss=0 "* ]]; then
                missing+=" $radio"
            fi
        done
        [ -n "$missing" ] || return 0
        if [ "$SECONDS" -ge "$deadline" ]; then
            flag P9 "no latest applied bss=0 for these radios within ${ONBOARD_WAIT_S}s:$missing"
            return
        fi
        sleep 1
    done
}

start_nodes

# P1
dir_stat=$(docker exec "$NODE2" stat -c '%a %U %G' "$ADMIN_DIR") || bail P1 "could not stat $ADMIN_DIR"
[[ $dir_stat == "2750 root emadmin" ]] || flag P1 "$ADMIN_DIR expected 2750 root emadmin, got $dir_stat"
wait_scan "$NODE2" "$CTRL_LOG" "$LISTENING" "$CTRL_START" 1 "$READY_WAIT_S" ||
    bail P1 "em-ctrl did not log admin interface listening within ${READY_WAIT_S}s"
socket_stat=$(docker exec "$NODE2" stat -c '%a %U %G %A' "$ADMIN_SOCKET") || bail P1 "could not stat $ADMIN_SOCKET"
[[ $socket_stat == "660 root emadmin srw-rw----" ]] || flag P1 "admin socket expected 660 root emadmin srw-rw----, got $socket_stat"
gate=$(scan "$NODE2" "$CTRL_LOG" "admission gate admission_gate=true" "$CTRL_START") &&
    [ -n "$gate" ] || bail P1 "em-ctrl did not log admission_gate=true"
note P1 "directory $dir_stat; socket $socket_stat; admission_gate=true"
same_ctrl_pid P1

# P2
mark P2 "$NODE2" "$CTRL_LOG" CTRL_AGENTS
mark_initial P2 "$NODE1" "$AGENT_LOG" A_START
mark_initial P2 "$NODE3" "$AGENT_LOG" B_START
docker exec "$NODE1" role-ctl start --radio "${A_RADIOS[0]},0" --radio "${A_RADIOS[1]},1" --profile 3 ||
    bail P2 "could not start A"
docker exec "$NODE3" role-ctl start --radio "${B_RADIOS[0]},0,5" --radio "${B_RADIOS[1]},1" --profile 3 ||
    bail P2 "could not start B"
wait_scan "$NODE1" "$AGENT_LOG" "em_agent::actor: registered session=" "$A_START" 1 "$REGISTER_WAIT_S" ||
    bail P2 "A did not register within ${REGISTER_WAIT_S}s"
wait_scan "$NODE3" "$AGENT_LOG" "em_agent::actor: registered session=" "$B_START" 1 "$REGISTER_WAIT_S" ||
    bail P2 "B did not register within ${REGISTER_WAIT_S}s"
wait_scan "$NODE2" "$CTRL_LOG" "$DISCOVERED device=$A_MAC" "$CTRL_AGENTS" 1 "$REGISTER_WAIT_S" ||
    bail P2 "A was not logged as discovered within ${REGISTER_WAIT_S}s"
wait_scan "$NODE2" "$CTRL_LOG" "$DISCOVERED device=$B_MAC" "$CTRL_AGENTS" 1 "$REGISTER_WAIT_S" ||
    bail P2 "B was not logged as discovered within ${REGISTER_WAIT_S}s"
b_discovered=$(first_of "$SCAN" | epoch_of)
discovery_deadline=$(awk -v t="$b_discovered" -v limit="$DISCOVERY_LIMIT_S" 'BEGIN { printf "%.3f", t + limit }')
output=$(admin list --state discovered) && has_device "$output" "$A_MAC" discovered &&
    has_device "$output" "$B_MAC" discovered || bail P2 "discovered list did not show both agents: $output"
gate_deadline=$((SECONDS + 35))
wait_initial_applies "$NODE1" "$A_START" "$gate_deadline" "${A_RADIOS[@]}"
wait_initial_applies "$NODE3" "$B_START" "$gate_deadline" "${B_RADIOS[@]}"
mark P2 "$NODE1" "$AGENT_LOG" A_APPROVE
mark P2 "$NODE3" "$AGENT_LOG" B_PRE_APPROVE
mark P2 "$NODE2" "$CTRL_LOG" CTRL_A_APPROVE
check_gated "$NODE1" "$A_MAC" "$A_START" "$A_APPROVE" "$CTRL_A_APPROVE" "${A_RADIOS[@]}"
check_gated "$NODE3" "$B_MAC" "$B_START" "$B_PRE_APPROVE" "$CTRL_A_APPROVE" "${B_RADIOS[@]}"
note P2 "both listed as discovered; all four radios tore down with empty SSIDs"
same_ctrl_pid P2

# P3
admin_change P3 approve "$A_MAC" --profile home
wait_config_synchronized P3 "$NODE1" "$A_APPROVE" "$CTRL_A_APPROVE" "$((SECONDS + ONBOARD_WAIT_S))" \
    "${A_RADIOS[0]}=$A_SSIDS" "${A_RADIOS[1]}=$A_SSIDS"
same_ctrl_pid P3
note P3 "uid 1000 returned done; both A radios synchronized with Home,Backhaul; PID $CTRL_PID"

# P4. The in-memory timeout can be visible before the asynchronous save completes.
while fgt "$discovery_deadline" "$(now_epoch)"; do
    if output=$(admin list --state auto-rejected) && has_device "$output" "$B_MAC" auto-rejected &&
        reset_has "$B_MAC" auto_rejected - && fgt "$discovery_deadline" "$(now_epoch)"; then
        note P4 "B listed as auto-rejected and saved as auto_rejected"
        break
    fi
    sleep 1
done
[ -n "${CHECK_EVIDENCE[P4]:-}" ] || bail P4 "B was not listed and saved as auto-rejected within 105s of discovery"
mode=$(docker exec "$NODE2" stat -c %a "$RESET_FILE") || bail P4 "could not stat Reset.json"
[ "$mode" = 600 ] || flag P4 "Reset.json mode $mode, expected 600"
note P4 "Reset.json mode $mode"
same_ctrl_pid P4

# P5
admin_change P5 reject "$B_MAC"
output=$(admin list --state rejected) && has_device "$output" "$B_MAC" rejected ||
    bail P5 "rejected list did not show B: $output"
reset_has "$B_MAC" rejected - || flag P5 "Reset.json did not record B as rejected"
note P5 "uid 1000 returned done; B listed as rejected"
same_ctrl_pid P5

# P6
mark P6 "$NODE3" "$AGENT_LOG" B_APPROVE
mark P6 "$NODE2" "$CTRL_LOG" CTRL_B_APPROVE
check_gated "$NODE3" "$B_MAC" "$B_START" "$B_APPROVE" "$CTRL_B_APPROVE" "${B_RADIOS[@]}"
if ! DAEMON_CTRL_MARK=$(total_lines "$NODE2" "$DAEMON_LOG"); then
    DAEMON_CTRL_MARK=""
fi
lost_wake
same_ctrl_pid P6

# P7
if ! m2=$(scan "$NODE2" "$CTRL_LOG" "M2 sent" "$CTRL_B_APPROVE") ||
    ! five_m2=$(for_radio "$m2" "${B_RADIOS[0]}" | grep -E ' m2s=5( |$)'); then
    flag P7 "controller did not log M2 sent with m2s=5 for ${B_RADIOS[0]}"
elif [ -z "$DAEMON_CTRL_MARK" ]; then
    flag P7 "could not mark $NODE2/$DAEMON_LOG before B approval"
else
    m2_epoch=$(first_of "$five_m2" | epoch_of)
    if ! fragments=$(check_fragments "$m2_epoch"); then
        flag P7 "no verified 'CMDU fragment sent fragment=1' to $B_MAC within 1s of M2 at $m2_epoch after line $DAEMON_CTRL_MARK in $NODE2/$DAEMON_LOG (${fragments:-fragment evidence unavailable})"
    else
        note P7 "B 2.4 GHz applied all five SSIDs; controller fragments sent to $B_MAC within 1s of M2 at $m2_epoch: $fragments"
    fi
fi
if ! accepted=$(scan "$NODE3" "$AGENT_LOG" "M2 accepted" "$B_APPROVE") ||
    ! for_radio "$accepted" "${B_RADIOS[0]}" | grep -E ' bss=5( |$)' >/dev/null; then
    flag P7 "B did not log M2 accepted with bss=5 for ${B_RADIOS[0]}"
fi
same_ctrl_pid P7

# P8. Recheck the full histories at the end of the scenario.
expect_latest_ssids P8 "$NODE3" "$B_APPROVE" "${B_RADIOS[1]}" "$B_5_SSIDS"
note P8 "applied SSIDs stayed within each radio's profile; B 5 GHz applied Guest"
same_ctrl_pid P8

# P9
mark P9 "$NODE1" "$AGENT_LOG" A_REVOKE
mark P9 "$NODE3" "$AGENT_LOG" B_REVOKE
mark P9 "$NODE2" "$CTRL_LOG" CTRL_REVOKE
revoke_deadline=$((SECONDS + ONBOARD_WAIT_S))
admin_change P9 revoke "$A_MAC"
wait_cleared "$revoke_deadline"
renews=$(scan "$NODE2" "$CTRL_LOG" "renew sent" "$CTRL_REVOKE") &&
    for_agent "$renews" "$A_MAC" >/dev/null || flag P9 "controller did not log a Renew for A after revocation"
output=$(admin show "$A_MAC") && has_device "$output" "$A_MAC" rejected ||
    flag P9 "devices show did not show A rejected: $output"
expect_none P9 "$NODE3" "$AGENT_LOG" "$B_REVOKE" 0 "B after A revocation" "$APPLIED"
note P9 "uid 1000 returned done and the rotation warning; A cleared both radios and is rejected; B unaffected"
same_ctrl_pid P9

# P10
output=$(docker exec -u 1001 "$NODE2" em-cli devices list 2>&1)
status=$?
if [ "$status" -ne 1 ] || ! grep -Fxq 'error: not authorized (root or admission.admin_uid only)' <<<"$output"; then
    flag P10 "uid 1001 expected exit 1 and the not-authorized error, got exit $status: $output"
fi
output=$(docker exec -u 1002 "$NODE2" em-cli devices list 2>&1)
status=$?
if [ "$status" -ne 3 ] || ! grep -Fq "em-cli: permission denied on $ADMIN_SOCKET:" <<<"$output"; then
    flag P10 "uid 1002 expected exit 3 and socket permission denied, got exit $status: $output"
fi
output=$(admin list 2>&1) || flag P10 "uid 1000 could not list devices (exit $?): $output"
note P10 "uid 1001 forbidden; uid 1002 cannot reach socket; uid 1000 allowed"
same_ctrl_pid P10
if [ -z "${CHECK_FAILURES[P9]:-}" ]; then
    expect_none P9 "$NODE3" "$AGENT_LOG" "$B_REVOKE" 0 "B after A revocation" "$APPLIED"
fi

# P11
mark P11 "$NODE2" "$CTRL_LOG" CTRL_RESTART
echo "INFO em-ctrl PID before P11: $CTRL_PID"
docker exec "$NODE2" role-ctl restart --reset-file "$RESET_FILE" || bail P11 "could not restart em-ctrl"
wait_scan "$NODE2" "$CTRL_LOG" "$LISTENING" "$CTRL_RESTART" 1 "$READY_WAIT_S" ||
    bail P11 "no new admin interface listening line within ${READY_WAIT_S}s"
new_pid=$(docker exec "$NODE2" role-ctl pid) || bail P11 "em-ctrl PID unavailable after restart"
echo "INFO em-ctrl PID after P11: $new_pid"
[ "$new_pid" != "$CTRL_PID" ] || flag P11 "expected a new em-ctrl PID, got $new_pid again"
output=$(admin list) && has_device "$output" "$A_MAC" rejected && has_device "$output" "$B_MAC" approved five ||
    flag P11 "devices list after restart did not show A rejected and B approved with five: $output"
mode=$(docker exec "$NODE2" stat -c %a "$RESET_FILE") || mode=unavailable
[ "$mode" = 600 ] || flag P11 "Reset.json mode $mode after restart, expected 600"
reset_has "$A_MAC" rejected - "$B_MAC" approved five ||
    flag P11 "Reset.json after restart did not contain both decisions and B's five profile"
note P11 "A rejected and B approved with five in list and mode-600 Reset.json"

finish
