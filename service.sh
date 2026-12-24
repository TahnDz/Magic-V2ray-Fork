#!/system/bin/sh
#
# Magic V2Ray — boot service and runtime control loop.
#
# Layout of this file:
#   1.  Paths, constants, logging
#   2.  Settings helpers
#   3.  Process tracking (/proc bind-mount liveness)
#   4.  Interface + policy-routing helpers
#   5.  Mobile IP hunter
#   6.  Monitors (network interface, latency, apps)  <- event-driven, bounded
#   7.  Routing rules  <- UNCHANGED in this pass, pending review
#   8.  Command loop
#   9.  Boot sequencer
#
# NOTE: section 7 (apply_routing_rules / clear_routing_rules) is intentionally
# carried over verbatim (apart from the Exclude Apps hooks: the XRAY_EXCLUDE_APP
# jump in each XRAY_MARK chain and the sync_exclude_apps call). The firewall/DNS/fail-safe fixes for it are staged as
# separate reviewed changes so a routing regression can never be confused with
# a lifecycle regression.

MODDIR=${0%/*}
BINDIR="$MODDIR/bin"
DATADIR="/data/adb/magic_v2ray"
STUB_DIR=/dev/sysctl_stubs
CONFIG_NAME=config.v2.json

# The service may be started more than once by a root manager after a module
# refresh. All instances share one FIFO and one policy-routing namespace; two
# readers split commands into fragments (for example `stop_onitr_ltecy`). Use
# an atomic directory lock and keep it while any service process remains.
SERVICE_LOCK_DIR="$DATADIR/service.lock"
SERVICE_LOCK_PID="$SERVICE_LOCK_DIR/pid"

# True only when a previous service.sh actually has a live control loop
# listening on $STUB_DIR/run/control.pipe.
existing_service_healthy() {
    local cpid
    [ -p "$STUB_DIR/run/control.pipe" ] || return 1
    cpid=$(cat "$STUB_DIR/run/control_loop.pid" 2>/dev/null)
    [ "$cpid" -gt 0 ] 2>/dev/null && [ -d "/proc/$cpid" ]
}

# Cleans orphaned service.sh monitors or a competing native xhuskydg_helper
# daemon left behind after flashing without a reboot. Uses one `ps -ef | awk`
# pass (~100 ms) instead of forking `tr` per /proc/<pid> (800+ forks = 20 s).
cleanup_stale_daemons() {
    local pids pid
    pids=$(ps -ef 2>/dev/null | awk -v self="$$" -v parent="${PPID:-0}" '
        $2 == self || $2 == parent || $2 == 1 { next }
        /\/data\/adb\/modules\/magic_v2ray\/service\.sh/ ||
        /xhuskydg_helper[[:space:]]+(service|logservice)/ ||
        /xray[[:space:]]+run[[:space:]]+-c/ { print $2 }
    ')
    for pid in $pids; do
        kill -9 "$pid" 2>/dev/null || true
    done
}

acquire_service_lock() {
    local attempt lpid
    mkdir -p "$DATADIR"
    chmod 700 "$DATADIR" 2>/dev/null
    for attempt in 1 2 3 4 5; do
        : "$attempt"
        if existing_service_healthy; then
            echo "magic_v2ray service already running" >&2
            return 1
        fi
        if mkdir "$SERVICE_LOCK_DIR" 2>/dev/null; then
            printf '%s\n' "$$" > "$SERVICE_LOCK_PID"
            cleanup_stale_daemons
            return 0
        fi

        # Another fresh service.sh may be mid-startup (takes ~1 s before
        # creating control.pipe): wait briefly if its PID is alive.
        lpid=$(cat "$SERVICE_LOCK_PID" 2>/dev/null)
        if [ "$lpid" -gt 0 ] 2>/dev/null && [ -d "/proc/$lpid" ]; then
            sleep 0.5
            continue
        fi

        # Lock holder is dead and control.pipe is gone -> stale lock.
        rm -rf "$SERVICE_LOCK_DIR" 2>/dev/null || sleep 0.1
    done
    # Last resort: force-claim if control.pipe is still not up
    if existing_service_healthy; then
        return 1
    fi
    cleanup_stale_daemons
    rm -rf "$SERVICE_LOCK_DIR" 2>/dev/null || true
    if mkdir "$SERVICE_LOCK_DIR" 2>/dev/null; then
        printf '%s\n' "$$" > "$SERVICE_LOCK_PID"
        return 0
    fi
    echo "could not acquire magic_v2ray service lock" >&2
    return 1
}

acquire_service_lock || exit 0

# ===========================================================================
# 1. Paths, constants, logging
# ===========================================================================

RUN_DIR="$STUB_DIR/run"
PROC_DIR="$STUB_DIR/proc"
LOG_DIR="$STUB_DIR/logs"

# Prepare working dir. Unmount any leftover from a previous run first —
# rm -rf on a live mountpoint silently leaves the mount in place.
umount -l "$STUB_DIR" 2>/dev/null
rm -rf "$STUB_DIR" 2>/dev/null
mkdir -p "$STUB_DIR"
if ! mount -t tmpfs -o "mode=0755,context=u:object_r:proc_net:s0" proc "$STUB_DIR"; then
    # Some kernels reject that SELinux context. /dev is already tmpfs, so a
    # plain directory still works; we only lose the private mount namespace.
    echo "warning: tmpfs mount failed, falling back to a plain directory"
fi
mkdir -p "$RUN_DIR" "$PROC_DIR" "$LOG_DIR"
chmod 700 "$RUN_DIR" "$PROC_DIR" "$LOG_DIR"

LOG_CTRL="$LOG_DIR/control.pipe"
XRAY_LOG="$LOG_DIR/input.pipe"
XRAY_LOG_FILE="$DATADIR/xray.log"
# Create the logservice input pipe first so the helper can start writing to it
"$MODDIR/bin/xhuskydg_helper" logservice create -c "$LOG_CTRL" -i "$XRAY_LOG" --daemonize

SERVICE_LOG="$DATADIR/service.log"
IP_HUNT_FILE="$DATADIR/ip_hunt.list"
# Comma-separated interface names whose outbound traffic skips Xray
# entirely. Plain file rather than a settings.base64 key — same pattern as
# IP_HUNT_FILE: existence means enabled, content is the interface list.
BYPASS_IFACE_FILE="$DATADIR/bypassIface.txt"
# Standalone passive network-trigger settings. The WebUI keeps this separate
# from the large settings blob so trigger choices survive older WebViews.
TRIGGER_FILE="$DATADIR/trigger.base64"
ENABLED_FLAG="$DATADIR/enabled"
# Runtime-only marker: the user still wants the engine enabled, but the
# selected network mode currently excludes the active interface.
NETWORK_PAUSED_FLAG="$RUN_DIR/network_paused"
TRIGGER_SUPPRESSED_FLAG="$RUN_DIR/trigger_suppressed"
# Trigger rules compiled by the WebUI, one per line, first match wins:
#   id|networkMode|subId|ssids|action|config|hash
# networkMode: 0 any network, 1 Wi-Fi/Ethernet, 2 mobile data.
# subId: "auto" or a subscription id (mode 2 only).
# ssids: "*" or comma-separated base64 SSIDs (mode 1 only).
# action: "start" runs the engine, "stop" keeps it off on that network.
# config: "-" = the Dashboard selection ($CONFIG_NAME), otherwise a file name
#         inside TRIGGER_CONFIG_DIR generated for that rule's own node.
# hash: opaque, only read back by the WebUI to skip unchanged rewrites.
TRIGGER_RULES_FILE="$DATADIR/trigger_rules.list"
TRIGGER_CONFIG_DIR="$DATADIR/trigger_configs"
# What the running engine was launched with: "rule|networkMode|config path".
# The rule is empty when the trigger is off (manual Start).
ENGINE_TARGET_FILE="$RUN_DIR/engine_target"
# Network/target readiness probe (see proxy_target_ready).
TARGET_READY_FILE="$RUN_DIR/target_ready"
TARGET_PROBE_FILE="$RUN_DIR/target_probe"
# Written by the trigger_info job for the WebUI's "current network" line.
TRIGGER_INFO_FILE="$RUN_DIR/trigger_info"
# Set once the boot sequencer has prepared /dev/net/tun. Until then the
# passive trigger must not start Xray on its own.
BOOT_DONE_FLAG="$RUN_DIR/boot_done"
# Exists while the passive trigger is on and not suppressed by a manual Stop.
# Maintained by the control loop so the interface monitor can test it without
# decoding settings on every route event.
TRIGGER_ARMED_FLAG="$RUN_DIR/trigger_armed"
# Last trigger decision acted on, and a pending one waiting to settle.
TRIGGER_DECISION_FILE="$RUN_DIR/trigger_decision"
TRIGGER_SETTLE_FILE="$RUN_DIR/trigger_settle"
TRIGGER_TIMER_FILE="$RUN_DIR/trigger_timer.pid"
# One `dumpsys connectivity` snapshot shared by every lookup of one evaluation
# (first line: epoch seconds it was taken).
CONN_DUMP_FILE="$RUN_DIR/connectivity.dump"
FAKEDNS_MAPS_FILE="$RUN_DIR/fakedns.maps"
MANUAL_START_FLAG="$RUN_DIR/manual_start"
RUNTIME_CONFIG_FILE="$RUN_DIR/runtime_config.json"
UPSTREAM_PREFIX_V4_FILE="$RUN_DIR/upstream_prefixes.v4"
UPSTREAM_PREFIX_V6_FILE="$RUN_DIR/upstream_prefixes.v6"

# Runtime state files (tmpfs; cleared on every boot)
PIDFILE="$RUN_DIR/xray.pid"
TIME_RES_FILE="$RUN_DIR/time_res"
ADDR_INFO_FILE="$RUN_DIR/addr_info"
LATENCY_HB_FILE="$RUN_DIR/latency.hb"
SYSCTL_BACKUP_FILE="$RUN_DIR/proxy_sysctl.bak"
PIPE_FILE="$RUN_DIR/control.pipe"
IFACE_EVENT_PIPE="$RUN_DIR/iface_events.pipe"
IFACE_MON_CHILD="$RUN_DIR/iface_monitor_child.pid"

# Exclude Apps (see "Exclude Apps" in section 6). EXCLUDE_LIST_FILE is written
# by the WebUI; the uid records and the event FIFO live in tmpfs.
APP_DATA_DIR="/data/data"
EXCLUDE_LIST_FILE="$DATADIR/excludelist.txt"
EXCLUDE_MAP_DIR="$RUN_DIR/exclude_uids"
APP_EVENT_PIPE="$RUN_DIR/app_events.pipe"
APPS_MON_CHILD="$RUN_DIR/apps_monitor_child.pid"

# IPv6 ULA decoy (see "IPv6 ULA decoy" in section 6). ULA_FLAG existing means
# the feature is active for this engine run (written by apply_routing_rules,
# removed by clear_routing_rules), so the interface monitor can test it with
# no forks. Its content is the prefix length to put on the address: 64 when
# hotspot clients may use the proxy (allowTether), 128 otherwise.
# ULA_IFACE_FILE remembers which interface currently carries the
# address; ULA_SUFFIX_FILE keeps the random xxxx:xxxx stable until reboot.
ULA_FLAG="$RUN_DIR/ula_enabled"
ULA_IFACE_FILE="$RUN_DIR/ula_iface"
ULA_SUFFIX_FILE="$RUN_DIR/ula_suffix"
# 2001:db8:6875:736b::/64 - The address is this prefix
# plus a random 32-bit suffix, e.g. 2001:db8:6875:736b::d6ba:7979.
ULA_PREFIX="2001:db8:6875:736b::"

# List of UIDs we want them to be routed into Xray-core
XRAY_UID_LIST="
0-2147483647
"

XRAY_UID_EXCLUDE_LIST="
1001
"

# Full RFC-reserved / non-globally-routable IPv4 & IPv6 ranges. This is the
# single source of truth for "LAN bypass" — every mangle chain and every
# policy-routing rule that needs to exclude private/special-use destinations
# loops over these two lists instead of hard-coding a handful of subnets.
#
# IPv4: dropped the extra /4 and /24 aliases for the Class-E range
# (255.0.0.0/4, 255.255.255.0/24) that the source list had alongside
# 240.0.0.0/4 — they're fully contained in it and would just be dead
# duplicate rules. 255.255.255.255/32 (limited broadcast) is kept since it
# is *not* covered by 240.0.0.0/4.
LAN_BYPASS_V4="
10.0.0.0/8
100.64.0.0/10
127.0.0.0/8
169.254.0.0/16
172.16.0.0/12
192.0.0.0/24
192.0.2.0/24
192.88.99.0/24
192.168.0.0/16
198.51.100.0/24
203.0.113.0/24
224.0.0.0/4
240.0.0.0/4
255.255.255.255/32
"

# NOTE: the Network tab's "Bypass LAN" list (setting "lanProxyCidrs") does not
# edit these lists. It only decides which entries the *bypass* rules consume:
# apply_routing_rules() builds LAN_SKIP_V4/LAN_SKIP_V6 from them (every entry
# except the ones the user unticked; loopback can never be removed) and uses
# those for the mangle RETURNs and the pref-5025 "to <cidr> lookup main"
# rules. The tether DNS DNAT and the pref-5030 "from <cidr>" rules keep using
# the full lists on purpose.
# lanProxyCidrs stores the UNticked CIDRs (space-separated), not the ticked
# ones, so an entry added to these lists later is bypassed by default instead
# of silently being proxied. The same CIDRs are mirrored in LAN_BYPASS_CIDRS
# (vars.js) for the UI - keep the two in sync.
#
# IPv6. ::ffff:0:0/96 (IPv4-mapped) is included for completeness but rarely
# appears on the wire — it mostly matters for local dual-stack sockets.
#
# FakeDNS pools must never be bypassed: the addresses Xray hands out for
# fake DNS answers have to enter the tun so Xray can map them back to a
# domain. Neither pool (198.19.0.0/16 and 2001:2::/48, see FAKEDNS_POOL_V4/V6
# in helper.js) overlaps any entry of these lists, so nothing has to be carved
# out and all ULA space is the single entry fc00::/7. If a pool in helper.js
# ever changes, check it against these lists again.
LAN_BYPASS_V6="
::1/128
::ffff:0:0/96
64:ff9b::/96
100::/64
2001::/32
2001:10::/28
2001:20::/28
2001:db8::/32
2002::/16
fc00::/7
fe80::/10
ff00::/8
"

# Loopback is never removable from the Bypass LAN list: xray's own inbounds
# (socks-test-in on 127.17.1.3, local DNS, ...) live there and must never be
# looped through the tun.
LAN_ALWAYS_SKIP_V4="127.0.0.0/8"
LAN_ALWAYS_SKIP_V6="::1/128"


grep_prop() {
    local regex="s/^$1=//p"
    shift
    local files="$*"
    [ -z "$files" ] && files="$MODDIR/module.prop"
    # dos2unix is not present on every toybox build; tr is.
    cat $files 2>/dev/null | tr -d '\r' | sed -n "$regex" | head -n 1
}

DEBUG=0
if [ "$(grep_prop debug)" = "1" ]; then
    DEBUG=1
fi

# Cap the service log so a long-lived boot cannot fill /data. Rotation happens
# once at startup; the log only grows on real events after the debouncing work
# below, so a single generation is plenty.
if [ -f "$SERVICE_LOG" ]; then
    log_size=$(stat -c '%s' "$SERVICE_LOG" 2>/dev/null || echo 0)
    if [ "$log_size" -gt 1048576 ]; then
        mv -f "$SERVICE_LOG" "$SERVICE_LOG.1" 2>/dev/null
    fi
fi

exec >> "$SERVICE_LOG" 2>&1
[ "$DEBUG" = "1" ] && set -x

# Hold one RDWR fd on the logservice input pipe. Opening a FIFO O_RDWR never
# blocks even with no reader, and every child (monitors, control loop) inherits
# fd 9, so log() works in any subshell. Each line is < PIPE_BUF => atomic write.
LOG_PIPE_FD_OK=0
if [ -p "$XRAY_LOG" ] && exec 9<>"$XRAY_LOG" 2>/dev/null; then
    LOG_PIPE_FD_OK=1
fi

# Format: yyyy/mm/dd hh:mm:ss.xxxxxx [service] message
# Written to service.log (stdout) and tee'd into the xray.log pipe.
log() {
    local ts line
    ts=$(date '+%Y/%m/%d %H:%M:%S.%N')
    # %N yields 9 digits -> trim to 6 (microseconds). Fall back to .000000
    # if this toybox build does not support %N.
    case "$ts" in
        *.[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]) ts=${ts%???} ;;
        *) ts="${ts%.*}.000000" ;;
    esac
    line="$ts [service] $*"
    echo "$line"
    [ "$LOG_PIPE_FD_OK" = "1" ] && echo "$line" >&9
}

log "=== service.sh starting (debug=$DEBUG) ==="

mkfifo "$PIPE_FILE" 2>/dev/null
chmod 600 "$PIPE_FILE" 2>/dev/null

# Tracked child PIDs. These were previously a single shared MONITOR_PID, which
# meant starting the latency monitor overwrote — and permanently orphaned —
# the network-interface monitor, silently disabling reconnect handling.
XRAY_PID=0
IFACE_MONITOR_PID=0
LATENCY_MONITOR_PID=0
APPS_MONITOR_PID=0

ip="/system/bin/ip"
iptables="/system/bin/iptables"
ip6tables="/system/bin/ip6tables"
iptables_restore="/system/bin/iptables-restore"
ip6tables_restore="/system/bin/ip6tables-restore"

RULE_PRIORITY=1000
FWMARK=255
# Xray runs as uid 0 (keeping CAP_NET_RAW/CAP_NET_ADMIN for Spoof SNI, decoy222
# and openxtun) with dedicated gid XRAY_GID so XRAY_MARK stamps EVERY socket it
# opens (including https+local:// DoHL, quic+local://, decoy222 TTL probes and
# raw spoof sockets) with FWMARK and routes them straight out the upstream nic.
XRAY_GID=9999

find_busybox() {
    local bb
    for bb in /data/adb/ksu/bin/busybox /data/adb/magisk/busybox /data/adb/ap/bin/busybox /system/bin/busybox; do
        [ -x "$bb" ] && { printf '%s
' "$bb"; return 0; }
    done
    command -v busybox 2>/dev/null
}
TUN_NAME="xraytun0"
TUN_ADDR="127.17.1.3"
TUN_PORT="808"

# Loopback pool for plaintext-VLESS tunnels (helper.js: applyPlainVlessLoopback).
# Xray listens on 127.18.<block>.<n>:80 with a dokodemo-door inbound per
# plaintext VLESS server. Must match PLAIN_POOL_PREFIX / PLAIN_POOL_PORT there.
PLAIN_POOL_NET="127.18.0.0/16"
PLAIN_POOL_PORT="80"

# Latency probe cadence and how long the backend keeps probing after the last
# UI heartbeat. See monitor_network_latency().
LATENCY_INTERVAL=2
LATENCY_HB_TIMEOUT=15
# Upper bound for the background readiness probe. The probe never blocks the
# control loop; when it gives up the engine starts anyway (fail open), since
# the selected network already has a usable default route.
TARGET_WAIT_TIMEOUT=4
# A network-driven trigger decision (start/stop/switch) must hold this long
# before it is acted on, so a Wi-Fi <-> mobile handover that flaps for a few
# seconds does not stop and rebuild the engine several times.
TRIGGER_SETTLE_SECONDS=1
# Max age of a cached connectivity dump. Every evaluation also drops the cache
# first, so this only bounds reuse inside one long job.
CONN_DUMP_TTL=2

# ===========================================================================
# 2. Settings helpers
# ===========================================================================

# Decode a JSON file written by writeFileB64(). The current format is plain
# JSON; older builds stored one or two encoded layers.
decode_json_file() {
    local json_file="$1" decoded
    [ -f "$json_file" ] || return 1
    decoded=$(cat "$json_file" 2>/dev/null) || return 1
    case "$decoded" in
        \{*) printf '%s\n' "$decoded"; return 0 ;;
    esac
    decoded=$(printf '%s' "$decoded" | base64 -d 2>/dev/null) || return 1
    case "$decoded" in
        \{*) printf '%s\n' "$decoded" ;;
        *) printf '%s' "$decoded" | base64 -d 2>/dev/null || return 1 ;;
    esac
}

# Kept as a named wrapper for older callers and the fixture tests.
decode_settings() {
    decode_json_file "$DATADIR/settings.base64"
}

# Reads one field out of the settings blob written by the UI. jq was a 2 MB
# dependency for this single lookup; sed does it adequately for flat scalars.
query_json_file() {
    local json_file="$1" key="$2"
    decode_json_file "$json_file" \
        | tr ',{}' '\n\n\n' \
        | sed -n "s/^[[:space:]]*\"$key\"[[:space:]]*:[[:space:]]*\"\{0,1\}\([^\"]*\)\"\{0,1\}[[:space:]]*$/\1/p" \
        | head -n 1
}

query_settings() {
    query_json_file "$DATADIR/settings.base64" "$1"
}

query_trigger_settings() {
    query_json_file "$TRIGGER_FILE" "$1"
}

# Legacy single-trigger fields. Builds before trigger rules stored one network
# mode / SIM pair; they are still honoured until the WebUI writes the rules.
legacy_trigger_mode() {
    local mode
    if [ -s "$TRIGGER_FILE" ]; then
        mode="$(query_trigger_settings networkMode 2>/dev/null)"
    else
        mode="$(query_settings networkMode 2>/dev/null)"
    fi
    case "$mode" in
        0|1|2) printf '%s\n' "$mode" ;;
        *) printf '0\n' ;;
    esac
}

legacy_trigger_sub_id() {
    local selected
    if [ -s "$TRIGGER_FILE" ]; then
        selected="$(query_trigger_settings mobileDataSubId 2>/dev/null)"
    else
        selected="$(query_settings mobileDataSubId 2>/dev/null)"
    fi
    case "$selected" in
        ''|auto|*[!0-9]*) printf 'auto\n' ;;
        *) printf '%s\n' "$selected" ;;
    esac
}

# Network mode used by apply_routing_rules(): the mode of the trigger rule the
# engine was launched for. Manual runs (trigger off) proxy every network.
effective_network_mode() {
    local mode=""
    network_trigger_enabled || { printf '0\n'; return 0; }
    if [ -s "$ENGINE_TARGET_FILE" ]; then
        mode=$(cut -d'|' -f2 < "$ENGINE_TARGET_FILE" 2>/dev/null)
    elif [ ! -s "$TRIGGER_RULES_FILE" ]; then
        mode=$(legacy_trigger_mode)
    fi
    case "$mode" in
        0|1|2) printf '%s\n' "$mode" ;;
        *) printf '0\n' ;;
    esac
}

# Cached by the control loop (TRIGGER_ON, see refresh_trigger_state): the
# answer only changes when the WebUI saves, and every save path goes through a
# control-loop command that refreshes it. Other processes decode the file.
network_trigger_enabled() {
    case "$TRIGGER_ON" in
        true) return 0 ;;
        false) return 1 ;;
    esac
    network_trigger_enabled_raw
}

# Re-reads the trigger switch in the control loop and publishes the armed
# state for the interface monitor.
refresh_trigger_state() {
    TRIGGER_ON=""
    if network_trigger_enabled_raw; then
        TRIGGER_ON=true
    else
        TRIGGER_ON=false
    fi
    if [ "$TRIGGER_ON" = true ]; then
        touch "$TRIGGER_ARMED_FLAG"
    else
        rm -f "$TRIGGER_ARMED_FLAG"
    fi
}

network_trigger_enabled_raw() {
    local enabled
    if [ -s "$TRIGGER_FILE" ]; then
        enabled="$(query_trigger_settings enabled 2>/dev/null)"
        [ "$enabled" = true ]
        return
    fi
    enabled="$(query_trigger_settings enabled 2>/dev/null)"
    [ "$enabled" = true ] && return 0
    # Legacy fallback for a setting written before trigger.base64 existed.
    [ "$(query_settings triggerEnabled 2>/dev/null)" = true ] && return 0
    case "$(query_settings networkMode 2>/dev/null)" in
        1|2) return 0 ;;
    esac
    return 1
}

# Boolean settings default to false when absent or unreadable (fail closed).
setting_is_true() {
    [ "$(query_settings "$1")" = "true" ]
}

# True when the key exists in the settings blob at all (query_settings cannot
# tell "absent" from "empty string").
setting_present() {
    decode_settings | grep -q "\"$1\"[[:space:]]*:"
}

# lan_skip_filter <all> <unticked> <always>
# Prints every CIDR of <all> that is NOT listed in <unticked>, space-separated.
# CIDRs listed in <always> are kept regardless. <unticked> comes from the
# settings file and is only ever compared as a plain string, never executed.
lan_skip_filter() {
    local all="$1" unticked="$2" always="$3" out="" c p drop
    for c in $all; do
        drop=0
        for p in $unticked; do
            if [ "$p" = "$c" ]; then drop=1; break; fi
        done
        for p in $always; do
            [ "$p" = "$c" ] && drop=0
        done
        [ "$drop" = 0 ] && out="$out $c"
    done
    echo $out
}

# ===========================================================================
# 3. Process tracking
# ===========================================================================
#
# Liveness is tracked by bind-mounting /proc/<pid> to a stable name. When the
# process dies the bind mount becomes an empty directory, so testing for
# .../exe is a reliable "is it still alive" check that survives PID reuse.

mount_proc_with_name() {
    local pid="$1"
    local name="$2"
    [ -d "/proc/$pid" ] || return 1

    # Always clear a previous mount first. The old code skipped mounting when
    # the directory already existed, so after any crash the new process was
    # never tracked: status read "crashed" forever, Start spawned untracked
    # duplicates, and Stop killed nothing.
    umount -l "$PROC_DIR/$name" 2>/dev/null
    # ${var:?} aborts instead of silently expanding to "/name" or "/" if
    # either half of the path were ever empty/unset.
    rm -rf "${PROC_DIR:?}/${name:?}" 2>/dev/null

    mkdir -p "$PROC_DIR/$name"
    if mount --bind "/proc/$pid" "$PROC_DIR/$name"; then
        log "tracking pid $pid as $name"
        return 0
    fi
    log "warning: could not bind-mount /proc/$pid for $name"
    return 1
}

umount_proc_with_name() {
    local name="$1"
    umount -l "$PROC_DIR/$name" 2>/dev/null
    # ${var:?} aborts instead of silently expanding to "/name" or "/" if
    # either half of the path were ever empty/unset.
    rm -rf "${PROC_DIR:?}/${name:?}" 2>/dev/null
}

is_proc_running() {
    local name="$1" pid exe cmdline
    [ -e "$PROC_DIR/$name/exe" ] && return 0
    [ "$name" = xray ] || return 1

    # Some Android kernels reject the /proc bind mount even for root. Fall
    # back to the pid file so network-mode reconciliation still sees the live
    # Xray process and can stop it when Wi-Fi replaces mobile data.
    pid="${XRAY_PID:-}"
    if [ "$pid" -le 0 ] 2>/dev/null || [ ! -d "/proc/$pid" ]; then
        pid=$(cat "$PIDFILE" 2>/dev/null)
    fi
    [ "$pid" -gt 0 ] 2>/dev/null || return 1
    [ -d "/proc/$pid" ] || return 1
    exe=$(readlink "/proc/$pid/exe" 2>/dev/null)
    case "$exe" in
        */xray|*/xray\ \(deleted\)) return 0 ;;
    esac
    cmdline=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null)
    case "$cmdline" in
        *"/magic_v2ray/bin/xray"*) return 0 ;;
    esac
    return 1
}

# Kills a tracked process and drops its /proc bind mount.
#
# Deliberately does NOT kill by process group: this script runs without job
# control, so background children share the parent's PGID and `kill -9 -PID`
# would either be a no-op or, worse, signal an unrelated group. Long-lived
# grandchildren (the `ip monitor` under the interface monitor) are tracked by
# their own pid file instead.
kill_tracked() {
    local pid="$1" name="$2"
    [ -z "$pid" ] && return 0
    [ "$pid" -gt 0 ] 2>/dev/null || return 0
    kill -9 "$pid" 2>/dev/null
    [ -n "$name" ] && umount_proc_with_name "$name"
    return 0
}

# ===========================================================================
# 4. Interface + policy-routing helpers
# ===========================================================================

# Looks up an interface's routing table id in Android's rt_tables.
#
# Rewritten: the previous version piped into `while`, so the loop ran in a
# subshell and its return value never reached the caller; it also emitted one
# line per match, and a duplicate rt_tables entry (which happens after
# interface churn) produced "23 45", making the subsequent `ip rule add`
# fail silently and leaving the fwmark rule uninstalled.
read_table_index() {
    local iface="$1" index name
    [ -z "$iface" ] && return 1
    [ -r /data/misc/net/rt_tables ] || return 1

    while read -r index name; do
        if [ "$name" = "$iface" ] && [ -n "$index" ]; then
            echo "$index"
            return 0
        fi
    done < /data/misc/net/rt_tables

    return 1
}

detect_auto_table() {
    # netd's default-network rule = which network has internet now. First match
    # wins (rules are priority-sorted). A full UID range is a system default;
    # skip narrower per-app UID ranges.
    $ip rule show 2>/dev/null \
        | grep "fwmark 0x0/0xffff iif lo" \
        | grep -E 'iif lo (lookup |uidrange 0-2147483647 lookup )' \
        | head -n 1 \
        | sed -n 's/.*lookup \([^ ]*\).*$/\1/p'
}

# Active (default-network) interface name, derived from detect_auto_table.
# netd names each network's routing table after its interface, so the table
# name from the rule is the interface name. If `ip` printed a bare number
# instead (name not resolved), map it back through rt_tables.
# `dumpsys connectivity` is expensive (system_server serialises the whole
# connectivity state); a single route event used to run it 4-6 times. Lookups
# share one snapshot instead. Callers that start a new evaluation drop it with
# invalidate_connectivity_cache so a handover is never judged on stale data.
connectivity_dump_file() {
    local now ts tmp
    now=$(date +%s)
    if [ -s "$CONN_DUMP_FILE" ] && read -r ts < "$CONN_DUMP_FILE" \
        && [ "$ts" -le "$now" ] 2>/dev/null \
        && [ $((now - ts)) -lt "$CONN_DUMP_TTL" ]; then
        printf '%s\n' "$CONN_DUMP_FILE"
        return 0
    fi
    tmp=$(mktemp "$CONN_DUMP_FILE.XXXXXX" 2>/dev/null) || tmp="$CONN_DUMP_FILE.tmp.$$"
    {
        printf '%s\n' "$now"
        /system/bin/dumpsys connectivity </dev/null 2>/dev/null
    } > "$tmp" && mv -f "$tmp" "$CONN_DUMP_FILE"
    rm -f "$tmp" 2>/dev/null
    printf '%s\n' "$CONN_DUMP_FILE"
}

invalidate_connectivity_cache() {
    rm -f "$CONN_DUMP_FILE"
}

get_active_network_id() {
    sed -n 's/^Active default network: \([0-9][0-9]*\)$/\1/p' \
        "$(connectivity_dump_file)" 2>/dev/null | head -n 1
}

get_connectivity_active_interface() {
    local net_id dump
    dump=$(connectivity_dump_file)
    net_id=$(sed -n 's/^Active default network: \([0-9][0-9]*\)$/\1/p' "$dump" 2>/dev/null \
        | head -n 1)
    [ -n "$net_id" ] || return 1

    awk -v id="$net_id" '
            index($0, "NetworkAgentInfo{network{" id "}") { capture=1 }
            capture {
                pos=index($0, "InterfaceName: ")
                if (pos) {
                    value=substr($0, pos + 15)
                    sub(/[[:space:]].*/, "", value)
                    print value
                    exit
                }
            }
            capture && /^  NetworkAgentInfo/ && index($0, "NetworkAgentInfo{network{" id "}") == 0 { exit }
        ' "$dump" 2>/dev/null \
        | head -n 1
}

get_active_interface() {
    local connectivity_iface tbl iface="" index name

    # Android's connectivity service is authoritative during handovers. The
    # kernel rule list may retain the previous network for a few seconds, and
    # `ip route get` can therefore report a stale cellular table while Wi-Fi is
    # already the validated default (or the reverse).
    connectivity_iface=$(get_connectivity_active_interface)
    case "$connectivity_iface" in
        *[!A-Za-z0-9_.-]*|'') ;;
        *)
            [ "$connectivity_iface" != "$TUN_NAME" ] && {
                echo "$connectivity_iface"
                return 0
            }
            ;;
    esac

    tbl=$(detect_auto_table)
    [ -n "$tbl" ] || return 1

    case "$tbl" in
        *[!0-9]*)
            iface="$tbl"
            ;;
        *)
            if [ -r /data/misc/net/rt_tables ]; then
                while read -r index name; do
                    if [ "$index" = "$tbl" ]; then
                        iface="$name"
                        break
                    fi
                done < /data/misc/net/rt_tables
            fi
            ;;
    esac

    [ -n "$iface" ] || return 1
    echo "$iface"
    return 0
}

# A routing table entry alone is not enough during Android's network handover:
# netd publishes the table before its default route and gateway are usable.
# Refuse to pin Xray until the table contains a real default route.
interface_has_usable_route() {
    local iface="$1" table
    table=$(read_table_index "$iface") || return 1
    $ip route show table "$table" 2>/dev/null \
        | grep -qE '(^|[[:space:]])default([[:space:]]|$)' && return 0
    $ip -6 route show table "$table" 2>/dev/null \
        | grep -qE '(^|[[:space:]])default([[:space:]]|$)'
}

remove_mark_rule() {
    while $ip    rule del fwmark $FWMARK priority $RULE_PRIORITY 2>/dev/null; do :; done
    while $ip -6 rule del fwmark $FWMARK priority $RULE_PRIORITY 2>/dev/null; do :; done
    # Clean any stale uidrange 9999-9999 rule left by upstream's native service
    while $ip    rule del uidrange 9999-9999 priority $RULE_PRIORITY 2>/dev/null; do :; done
    while $ip -6 rule del uidrange 9999-9999 priority $RULE_PRIORITY 2>/dev/null; do :; done
}

apply_mark_rule() {
    local iface="$1" iface_index
    [ -z "$iface" ] && return 1

    # Never point the mark rule at our own TUN — that would loop xray's
    # egress back into the tunnel.
    [ "$iface" = "$TUN_NAME" ] && { log "ignoring $TUN_NAME as active interface"; return 1; }

    if ! iface_index="$(read_table_index "$iface")"; then
        log "no routing table for interface $iface; mark rule not applied"
        return 1
    fi
    if ! interface_has_usable_route "$iface"; then
        log "interface $iface has no usable default route; mark rule not applied"
        return 1
    fi

    remove_mark_rule
    $ip    rule add fwmark $FWMARK table "$iface_index" priority $RULE_PRIORITY 2>/dev/null
    $ip -6 rule add fwmark $FWMARK table "$iface_index" priority $RULE_PRIORITY 2>/dev/null
    log "applied fwmark $FWMARK -> table $iface_index ($iface)"
    sync_upstream_subnets "$iface"
    return 0
}

# Extracts on-link prefixes of the upstream interface (e.g. carrier/Wi-Fi
# intranet subnets) and bypasses them via the XRAY_UPSTREAM chain + prefs
# 5026/5031. Cached in $RUN_DIR so unchanged events do no netfilter work.
upstream_onlink_prefixes() {
    local fam="$1" iface="$2"
    [ -n "$iface" ] || return 0
    if [ "$fam" = "4" ]; then
        $ip -o -4 route show dev "$iface" proto kernel scope link 2>/dev/null | awk '
            $1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+$/ && $1 !~ /^127\./ && $1 !~ /^0\./ { print $1 }
        ' | sort -u
    else
        # Global unicast only (2000::/3): skip link-local fe80:: and ULA decoy fc00::/7
        $ip -o -6 route show dev "$iface" proto kernel 2>/dev/null | awk '
            $1 ~ /^[23][0-9a-fA-F]*:[0-9a-fA-F:]+\/[0-9]+$/ { print $1 }
        ' | sort -u
    fi
}

sync_upstream_subnets() {
    local iface="$1"
    [ -n "$iface" ] || return 0
    local v6_on tether_on p4 p6 old4 old6 cidr
    v6_on=$(setting_is_true enableIPv6 && echo true || echo false)
    tether_on=$(setting_is_true allowTether && echo true || echo false)

    p4=$(upstream_onlink_prefixes 4 "$iface")
    old4=$(cat "$UPSTREAM_PREFIX_V4_FILE" 2>/dev/null || true)
    if [ "$p4" != "$old4" ]; then
        $iptables -t mangle -N XRAY_UPSTREAM 2>/dev/null
        $iptables -t mangle -F XRAY_UPSTREAM 2>/dev/null
        while $ip rule del pref 5026 2>/dev/null; do :; done
        while $ip rule del pref 5031 2>/dev/null; do :; done
        for cidr in $p4; do
            $iptables -t mangle -A XRAY_UPSTREAM -d "$cidr" -j ACCEPT
            $ip rule add to "$cidr" lookup main pref 5026 2>/dev/null
            if [ "$tether_on" = true ]; then
                $ip rule add from "$cidr" lookup 100 pref 5031 2>/dev/null
            fi
            log "upstream bypass: $cidr ($iface)"
        done
        printf '%s' "$p4" > "$UPSTREAM_PREFIX_V4_FILE"
    fi

    if [ "$v6_on" = true ]; then
        p6=$(upstream_onlink_prefixes 6 "$iface")
        old6=$(cat "$UPSTREAM_PREFIX_V6_FILE" 2>/dev/null || true)
        if [ "$p6" != "$old6" ]; then
            $ip6tables -t mangle -N XRAY_UPSTREAM 2>/dev/null
            $ip6tables -t mangle -F XRAY_UPSTREAM 2>/dev/null
            while $ip -6 rule del pref 5026 2>/dev/null; do :; done
            while $ip -6 rule del pref 5031 2>/dev/null; do :; done
            for cidr in $p6; do
                $ip6tables -t mangle -A XRAY_UPSTREAM -d "$cidr" -j ACCEPT
                $ip -6 rule add to "$cidr" lookup main pref 5026 2>/dev/null
                if [ "$tether_on" = true ]; then
                    $ip -6 rule add from "$cidr" lookup 100 pref 5031 2>/dev/null
                fi
                log "upstream bypass: $cidr ($iface)"
            done
            printf '%s' "$p6" > "$UPSTREAM_PREFIX_V6_FILE"
        fi
    fi
}

# Upstream interface = where Xray's own egress (fwmark $FWMARK) is pinned.
# Setting "upstreamIface" (Network tab): "auto"/absent follows the system's
# default network (get_active_interface); an interface name pins to that
# interface instead. Falls back to auto when the named interface has no
# routing table / does not exist right now, so a switched-off Wi-Fi never
# leaves Xray without a way out. The name only ever reaches `ip rule`
# after passing the charset check below.
UPSTREAM_WARNED=""
get_upstream_interface() {
    local want
    want="$(query_settings upstreamIface)"
    case "$want" in
        ''|auto) UPSTREAM_WARNED=""; get_active_interface; return $? ;;
        *[!A-Za-z0-9_.-]*)
            [ "$UPSTREAM_WARNED" = "$want" ] || log "upstream interface: invalid name, using auto" >&2
            UPSTREAM_WARNED="$want"
            get_active_interface; return $?
            ;;
    esac
    if [ "$want" != "$TUN_NAME" ] && [ -d "/sys/class/net/$want" ] \
        && interface_has_usable_route "$want"; then
        UPSTREAM_WARNED=""
        echo "$want"
        return 0
    fi
    # Log once per distinct name, not on every route event.
    [ "$UPSTREAM_WARNED" = "$want" ] || log "upstream interface $want unavailable, falling back to auto" >&2
    UPSTREAM_WARNED="$want"
    get_active_interface
}

# Re-pins the fwmark rule to the current upstream interface.
refresh_mark_rule() {
    local up
    # A stopped engine must not leave a fwmark rule behind. Applying it while
    # the modem is still bringing its table up can also interfere with netd's
    # mobile-data setup, so only the live Xray process may own this rule.
    if ! is_proc_running "xray"; then
        remove_mark_rule
        return 0
    fi
    if ! network_mode_allows_active; then
        remove_mark_rule
        return 0
    fi
    if up=$(get_upstream_interface); then
        apply_mark_rule "$up"
    else
        log "no upstream interface to apply"
        return 1
    fi
}

# ===========================================================================
# 5. Mobile IP hunter
# ===========================================================================

network_reset() {
    log "resetting the mobile data stack"
    # Airplane mode would kill every radio at once, breaking Wi-Fi and
    # Bluetooth too. Restarting just the telephony process targets the mobile
    # data stack cleanly. Matched on uid 1001 + exact cmdline so we do not
    # catch an unrelated process whose name merely contains com.android.phone.
    for pid_dir in /proc/[0-9]*; do
        [ -d "$pid_dir" ] || continue
        [ "$(stat -c '%u' "$pid_dir" 2>/dev/null)" = "1001" ] || continue
        local cmdline
        cmdline=$(tr '\0' ' ' < "$pid_dir/cmdline" 2>/dev/null)
        case "$cmdline" in
            com.android.phone|com.android.phone\ *)
                log "killing com.android.phone (pid ${pid_dir##*/})"
                kill -9 "${pid_dir##*/}" 2>/dev/null
                ;;
        esac
    done
}

is_mobile_data_iface() {
    case "$1" in
        rmnet*|v4-rmnet*|ccmni*|v4-ccmni*|pdp*|v4-pdp*|wwan*|v4-wwan*) return 0 ;;
        *) return 1 ;;
    esac
}

# Android's network agent includes the subscription id that owns each mobile
# interface. On Android 14-16, NetworkCapabilities (mSubId / SubscriptionIds)
# and LinkProperties (InterfaceName) can span multiple lines inside each
# NetworkAgentInfo block, so parse whole blocks and prefer the Active default
# network. Fall back to multi_sim_data_call / dumpsys isub if omitted.
mobile_iface_sub_id() {
    local iface="$1" dump sub
    [ -n "$iface" ] || return 1
    dump=$(connectivity_dump_file)
    sub=$(awk -v target="$iface" '
        function flush_block() {
            if (!in_block) return
            if (blk_iface == target && blk_sub != "") {
                if (active_id != "" && blk_id == active_id) {
                    best = blk_sub
                } else if (fallback == "") {
                    fallback = blk_sub
                }
            }
            in_block = 0; blk_id = ""; blk_iface = ""; blk_sub = ""
        }
        /^Active default network: [0-9]+$/ {
            active_id = $4
            next
        }
        /NetworkAgentInfo\{network\{[0-9]+\}/ {
            flush_block()
            in_block = 1
            tmp = $0
            sub(/.*NetworkAgentInfo\{network\{/, "", tmp)
            sub(/\}.*/, "", tmp)
            blk_id = tmp
        }
        in_block {
            if (blk_iface == "" && index($0, "InterfaceName: ")) {
                v = substr($0, index($0, "InterfaceName: ") + 15)
                sub(/[[:space:],}\]].*/, "", v)
                blk_iface = v
            }
            if (blk_sub == "" && match($0, /mSubId[[:space:]]*=[[:space:]]*[0-9]+/)) {
                v = substr($0, RSTART, RLENGTH)
                sub(/.*=[[:space:]]*/, "", v)
                if (v + 0 > 0) blk_sub = v
            }
            if (blk_sub == "" && match($0, /SubscriptionIds:[[:space:]]*[\[{][0-9]+/)) {
                v = substr($0, RSTART, RLENGTH)
                sub(/.*[\[{]/, "", v)
                if (v + 0 > 0) blk_sub = v
            }
        }
        END {
            flush_block()
            if (best != "") print best
            else if (fallback != "") print fallback
        }
    ' "$dump" 2>/dev/null | head -n 1)

    if [ -z "$sub" ]; then
        sub=$(/system/bin/settings get global multi_sim_data_call </dev/null 2>/dev/null | tr -d '\r\n ')
        case "$sub" in
            ''|0|*[!0-9]*) sub="" ;;
        esac
    fi
    if [ -z "$sub" ]; then
        sub=$(/system/bin/dumpsys isub </dev/null 2>/dev/null \
            | sed -n 's/.*[Dd]efaultDataSubId[[:space:]]*=[[:space:]]*\([0-9][0-9]*\).*/\1/p' \
            | head -n 1)
        case "$sub" in
            ''|0|*[!0-9]*) sub="" ;;
        esac
    fi
    [ -n "$sub" ] && printf '%s\n' "$sub"
}

# SSID of the Wi-Fi network behind $1. The connectivity dump carries it in the
# network's capabilities (Android 10+, possibly on a different line from
# InterfaceName); older builds expose it through the Wi-Fi service.
current_wifi_ssid() {
    local iface="$1" ssid dump
    dump=$(connectivity_dump_file)
    ssid=$(awk -v target="$iface" '
        function flush_block() {
            if (!in_block) return
            if (blk_iface == target && blk_ssid != "") {
                if (active_id != "" && blk_id == active_id) best = blk_ssid
                else if (fallback == "") fallback = blk_ssid
            }
            in_block = 0; blk_id = ""; blk_iface = ""; blk_ssid = ""
        }
        /^Active default network: [0-9]+$/ { active_id = $4; next }
        /NetworkAgentInfo\{network\{[0-9]+\}/ {
            flush_block()
            in_block = 1
            tmp = $0
            sub(/.*NetworkAgentInfo\{network\{/, "", tmp)
            sub(/\}.*/, "", tmp)
            blk_id = tmp
        }
        in_block {
            if (blk_iface == "" && index($0, "InterfaceName: ")) {
                v = substr($0, index($0, "InterfaceName: ") + 15)
                sub(/[[:space:],}\]].*/, "", v)
                blk_iface = v
            }
            if (blk_ssid == "" && index($0, "SSID: \"")) {
                v = substr($0, index($0, "SSID: \"") + 7)
                sub(/".*/, "", v)
                blk_ssid = v
            }
        }
        END {
            flush_block()
            if (best != "") print best
            else if (fallback != "") print fallback
        }
    ' "$dump" 2>/dev/null | head -n 1)
    if [ -z "$ssid" ]; then
        ssid=$(/system/bin/cmd wifi status </dev/null 2>/dev/null \
            | sed -n 's/.*connected to "\([^"]*\)".*/\1/p' \
            | head -n 1)
    fi
    if [ -z "$ssid" ]; then
        ssid=$(/system/bin/dumpsys wifi </dev/null 2>/dev/null \
            | sed -n 's/.*mWifiInfo SSID: "\([^"]*\)".*/\1/p' \
            | head -n 1)
    fi
    case "$ssid" in
        '<unknown ssid>') ssid="" ;;
    esac
    printf '%s\n' "$ssid"
}

# Rule lines from TRIGGER_RULES_FILE, or one synthesized rule from the legacy
# fields when the WebUI has not written rules yet.
trigger_rules_lines() {
    if [ -s "$TRIGGER_RULES_FILE" ]; then
        tr -d '\r' < "$TRIGGER_RULES_FILE"
        return 0
    fi
    printf 'legacy|%s|%s|*|start|-|\n' "$(legacy_trigger_mode)" "$(legacy_trigger_sub_id)"
}

# trigger_rule_matches <iface> <networkMode> <subId> <ssids>
trigger_rule_matches() {
    local iface="$1" mode="$2" sub="$3" ssids="$4" actual ssid enc
    case "$mode" in
        0) return 0 ;;
        1)
            is_mobile_data_iface "$iface" && return 1
            case "$ssids" in
                ''|'*') return 0 ;;
            esac
            ssid=$(current_wifi_ssid "$iface")
            [ -n "$ssid" ] || return 1
            enc=$(printf '%s' "$ssid" | base64 2>/dev/null | tr -d '\n\r ')
            case ",$ssids," in
                *",$enc,"*) return 0 ;;
            esac
            return 1
            ;;
        2)
            is_mobile_data_iface "$iface" || return 1
            case "$sub" in
                ''|auto) return 0 ;;
                *[!0-9]*) return 1 ;;
            esac
            actual=$(mobile_iface_sub_id "$iface")
            [ -n "$actual" ] && [ "$actual" = "$sub" ]
            ;;
        *) return 1 ;;
    esac
}

# Prints "id|networkMode|action|config" for the first rule matching <iface>.
trigger_match_for_iface() {
    local iface="$1" id mode sub ssids action cfg _hash
    [ -n "$iface" ] || return 1
    while IFS='|' read -r id mode sub ssids action cfg _hash; do
        case "$id" in
            ''|'#'*|*[!A-Za-z0-9_-]*) continue ;;
        esac
        if trigger_rule_matches "$iface" "$mode" "$sub" "$ssids"; then
            printf '%s|%s|%s|%s\n' "$id" "$mode" "${action:-start}" "${cfg:--}"
            return 0
        fi
    done <<EOF
$(trigger_rules_lines)
EOF
    return 1
}

# Config file for a rule's "config" field. A missing per-rule file (node
# deleted, generation failed) falls back to the Dashboard selection.
trigger_config_file() {
    local name="$1"
    case "$name" in
        ''|-) printf '%s\n' "$DATADIR/$CONFIG_NAME"; return 0 ;;
        .*|*[!A-Za-z0-9_.-]*) ;;
        *)
            if [ -s "$TRIGGER_CONFIG_DIR/$name" ]; then
                printf '%s\n' "$TRIGGER_CONFIG_DIR/$name"
                return 0
            fi
            ;;
    esac
    log "trigger config '$name' is missing; using the Dashboard selection" >&2
    printf '%s\n' "$DATADIR/$CONFIG_NAME"
}

# Whether the engine may run on <iface>. With the trigger on, the first
# matching rule decides (action "stop" or no match = not allowed); with the
# trigger off every network is allowed (manual Start/Stop).
# Dashboard Start (force_start) overrides passive trigger rules on the active
# interface until the network changes, Stop is pressed, or trigger rules are re-applied.
manual_start_active_for() {
    local iface="$1" saved
    [ -n "$iface" ] && [ -f "$MANUAL_START_FLAG" ] || return 1
    saved=$(cat "$MANUAL_START_FLAG" 2>/dev/null || true)
    [ "$saved" = "$iface" ]
}

network_mode_allows_interface() {
    local iface="$1" match _id _mode action _cfg
    [ -n "$iface" ] || return 1
    network_trigger_enabled || return 0
    manual_start_active_for "$iface" && return 0
    match=$(trigger_match_for_iface "$iface") || return 1
    IFS='|' read -r _id _mode action _cfg <<EOF
$match
EOF
    [ "$action" = start ]
}

network_mode_allows_active() {
    local active
    active=$(get_active_interface) || return 1
    interface_has_usable_route "$active" || return 1
    network_mode_allows_interface "$active"
}

# Decide what the engine should run right now. Sets ENGINE_RULE, ENGINE_MODE
# and ENGINE_CFG; returns 1 when nothing may run on the active network (no
# usable network, no matching rule, or a matching "stop" rule).
resolve_engine_target() {
    local active match rest action cfg
    ENGINE_RULE=""
    ENGINE_MODE=0
    ENGINE_CFG="$DATADIR/$CONFIG_NAME"
    ENGINE_FAIL_REASON=""
    active=$(get_active_interface) || { ENGINE_FAIL_REASON="no_active_iface"; return 1; }
    interface_has_usable_route "$active" || { ENGINE_FAIL_REASON="no_usable_route:$active"; return 1; }
    network_trigger_enabled || return 0
    manual_start_active_for "$active" && return 0
    match=$(trigger_match_for_iface "$active") || { ENGINE_FAIL_REASON="no_matching_rule:$active"; return 1; }
    # Use IFS='|' read (not ${match%%|*}) because Android mksh treats unquoted
    # '|' inside parameter-expansion patterns as an extended-glob alternation.
    IFS='|' read -r ENGINE_RULE ENGINE_MODE action cfg <<EOF
$match
EOF
    [ "$action" = start ] || { ENGINE_FAIL_REASON="stop_rule:$ENGINE_RULE"; return 1; }
    ENGINE_CFG=$(trigger_config_file "$cfg")
    return 0
}

engine_target_string() {
    printf '%s|%s|%s\n' "$ENGINE_RULE" "$ENGINE_MODE" "$ENGINE_CFG"
}

# Extract the proxy server address from a generated config: the first real
# remote "address" inside "outbounds" (DNS servers come earlier in the file
# and must not be mistaken for the proxy). Plain-VLESS entries use a loopback
# dokodemo-door hop, so local/TUN/fake-IP addresses are skipped.
proxy_target_from_config() {
    local cfg="${1:-$DATADIR/$CONFIG_NAME}"
    [ -s "$cfg" ] || return 1
    tr ',{}[]' '\n\n\n\n\n' < "$cfg" 2>/dev/null \
        | awk '
            /"outbounds"[[:space:]]*:/ { inside = 1 }
            inside && /"address"[[:space:]]*:[[:space:]]*"/ {
                v = $0
                sub(/.*"address"[[:space:]]*:[[:space:]]*"/, "", v)
                sub(/".*/, "", v)
                print v
            }' \
        | while read -r target; do
            case "$target" in
                ''|localhost|127.*|0.0.0.0|::|::1|198.18.*|198.19.*|fdfe:*|fc00:*|2001:db8:*) continue ;;
                *) echo "$target"; break ;;
            esac
        done
}

# Background readiness probe. Pings the proxy server until it answers; a
# server that drops ICMP (ping exit 1 = name resolved, packets sent, no echo)
# counts as reachable after a few tries, and after TARGET_WAIT_TIMEOUT the
# engine starts anyway. When done it records <key> as ready and asks the
# control loop to reconcile again.
probe_proxy_target() {
    local key="$1" target="$2" started now elapsed rc attempts=0 ping_bin=/system/bin/ping
    case "$target" in
        *:*) [ -x /system/bin/ping6 ] && ping_bin=/system/bin/ping6 ;;
    esac
    started=$(date +%s)
    while :; do
        "$ping_bin" -c 1 -W 1 -w 2 "$target" >/dev/null 2>&1
        rc=$?
        attempts=$((attempts + 1))
        if [ "$rc" -eq 0 ]; then
            log "proxy target reachable: $target"
            break
        fi
        if [ "$attempts" -ge 2 ]; then
            log "proxy target $target did not answer ping (rc=$rc); route is up, continuing"
            break
        fi
        now=$(date +%s)
        elapsed=$((now - started))
        if [ "$elapsed" -ge "$TARGET_WAIT_TIMEOUT" ]; then
            log "proxy target $target not confirmed after ${elapsed}s; starting anyway"
            break
        fi
        sleep 1
    done
    printf '%s\n' "$key" > "$TARGET_READY_FILE"
    rm -f "$TARGET_PROBE_FILE"
    [ -p "$PIPE_FILE" ] && timeout 5 sh -c "printf '%s\\n' network_sync > '$PIPE_FILE'" 2>/dev/null
    return 0
}

# Returns 0 when <config> may be launched on the active network now. The
# first start on a network spawns probe_proxy_target in the background and
# returns 1; the probe sends network_sync when it is done, so the control loop
# is never blocked (a blocked loop made Stop time out in the WebUI).
proxy_target_ready() {
    local cfg="$1" active key target pid probe_key
    active=$(get_active_interface) || return 1
    key="$active|$cfg"
    [ "$(cat "$TARGET_READY_FILE" 2>/dev/null)" = "$key" ] && return 0
    target=$(proxy_target_from_config "$cfg")
    if [ -z "$target" ]; then
        printf '%s\n' "$key" > "$TARGET_READY_FILE"
        return 0
    fi
    if [ -s "$TARGET_PROBE_FILE" ]; then
        pid=$(cut -d'|' -f1 < "$TARGET_PROBE_FILE" 2>/dev/null)
        probe_key=$(cut -d'|' -f2- < "$TARGET_PROBE_FILE" 2>/dev/null)
        if [ "$pid" -gt 0 ] 2>/dev/null && [ -d "/proc/$pid" ]; then
            [ "$probe_key" = "$key" ] && return 1
            kill "$pid" 2>/dev/null
        fi
    fi
    log "waiting up to ${TARGET_WAIT_TIMEOUT}s for proxy target $target on $active"
    probe_proxy_target "$key" "$target" </dev/null >/dev/null 2>&1 &
    printf '%s|%s\n' "$!" "$key" > "$TARGET_PROBE_FILE"
    return 1
}

cancel_target_probe() {
    local pid
    if [ -s "$TARGET_PROBE_FILE" ]; then
        pid=$(cut -d'|' -f1 < "$TARGET_PROBE_FILE" 2>/dev/null)
        [ "$pid" -gt 0 ] 2>/dev/null && kill "$pid" 2>/dev/null
    fi
    rm -f "$TARGET_PROBE_FILE"
}

# Ask the command loop to reconcile the engine from the parent shell. The
# interface monitor runs in a child, so sending a command avoids stale copies
# of XRAY_PID and keeps start/stop serialized with WebUI actions.
request_network_reconcile() {
    [ -p "$PIPE_FILE" ] || return 0
    local trigger_armed=false
    # The boot sequencer prepares /dev/net/tun first and then reconciles once.
    [ -f "$BOOT_DONE_FLAG" ] || return 0
    [ -f "$TRIGGER_ARMED_FLAG" ] && trigger_armed=true
    if ! is_proc_running "xray" && [ ! -f "$NETWORK_PAUSED_FLAG" ] \
        && [ "$trigger_armed" != true ]; then
        return 0
    fi
    timeout 2 sh -c "printf '%s\\n' network_sync > '$PIPE_FILE'" 2>/dev/null || true
}

# Snapshot for the WebUI: the active network and the rule that matches it.
write_trigger_info() {
    local active="" kind=none ssid="" sub="" usable=false match="" tmp
    if active=$(get_active_interface); then
        interface_has_usable_route "$active" && usable=true
        if is_mobile_data_iface "$active"; then
            kind=mobile
            sub=$(mobile_iface_sub_id "$active")
        else
            kind=wifi
            ssid=$(current_wifi_ssid "$active")
        fi
        if network_trigger_enabled; then
            match=$(trigger_match_for_iface "$active") || match=""
        fi
    else
        active=""
    fi
    tmp="$TRIGGER_INFO_FILE.tmp"
    {
        printf 'iface=%s\n' "$active"
        printf 'kind=%s\n' "$kind"
        printf 'usable=%s\n' "$usable"
        printf 'subid=%s\n' "$sub"
        printf 'ssid64=%s\n' "$(printf '%s' "$ssid" | base64 2>/dev/null | tr -d '\n\r ')"
        printf 'trigger=%s\n' "$(network_trigger_enabled && echo on || echo off)"
        printf 'suppressed=%s\n' "$([ -f "$TRIGGER_SUPPRESSED_FLAG" ] && echo true || echo false)"
        printf 'match=%s\n' "$match"
        printf 'engine=%s\n' "$(cat "$ENGINE_TARGET_FILE" 2>/dev/null)"
        printf 'pending=%s\n' "$([ -s "$TARGET_PROBE_FILE" ] && echo true || echo false)"
    } > "$tmp" && mv -f "$tmp" "$TRIGGER_INFO_FILE"
}

# Hunter state. Previously every mismatch fired another radio restart with no
# limit, so an unreachable prefix list produced an unbounded reconnect loop:
# constant telephony crashes, no mobile data, and severe battery drain.
IP_HUNT_ATTEMPTS=0
IP_HUNT_MAX_ATTEMPTS=10
IP_HUNT_NEXT_ALLOWED=0

ip_hunt_reset() {
    IP_HUNT_ATTEMPTS=0
    IP_HUNT_NEXT_ALLOWED=0
}

check_ip_hunter() {
    local iface="$1"
    is_mobile_data_iface "$iface" || return 0
    [ -f "$IP_HUNT_FILE" ] || return 0

    local prefixes current_ip target now
    prefixes="$(tr -d '\r' < "$IP_HUNT_FILE")"
    [ -z "$prefixes" ] && return 0

    current_ip="$($ip addr show "$iface" 2>/dev/null | sed -n 's/.*inet \([0-9.]*\).*/\1/p' | head -n 1)"
    [ -z "$current_ip" ] && return 0

    local IFS=";"
    for target in $prefixes; do
        [ -z "$target" ] && continue
        case "$target" in *.) ;; *) target="$target." ;; esac
        case "$current_ip." in
            "$target"*)
                log "IP hunter: matched $current_ip"
                ip_hunt_reset
                return 0
                ;;
        esac
    done
    unset IFS

    now=$(date +%s)
    if [ "$IP_HUNT_ATTEMPTS" -ge "$IP_HUNT_MAX_ATTEMPTS" ]; then
        log "IP hunter: giving up after $IP_HUNT_ATTEMPTS attempts (got $current_ip); disabling"
        rm -f "$IP_HUNT_FILE"
        ip_hunt_reset
        return 1
    fi
    if [ "$now" -lt "$IP_HUNT_NEXT_ALLOWED" ]; then
        log "IP hunter: backing off, next attempt in $((IP_HUNT_NEXT_ALLOWED - now))s"
        return 1
    fi

    IP_HUNT_ATTEMPTS=$((IP_HUNT_ATTEMPTS + 1))
    # 3, 6, 12, 24, 48 ... capped at 300s
    local backoff=$((3 * (1 << (IP_HUNT_ATTEMPTS - 1))))
    [ "$backoff" -gt 300 ] && backoff=300
    IP_HUNT_NEXT_ALLOWED=$((now + backoff))

    log "IP hunter: $current_ip does not match (attempt $IP_HUNT_ATTEMPTS/$IP_HUNT_MAX_ATTEMPTS), retry in ${backoff}s"
    network_reset &
    return 1
}

# ===========================================================================
# 6. Monitors
# ===========================================================================

# --- IPv6 ULA decoy ----------------------------------------------------------
#
# xraytun0 is not the default network, so Android judges IPv6 by the physical
# interface alone. When that interface only has IPv4, apps see "no IPv6" and
# never open IPv6 sockets, even though Xray could carry them. With the
# "enableIPv6ULA" setting on (and enableIPv6), a 2001:db8:6875:736b::xxxx:xxxx address
# is added to the active interface so apps consider IPv6 usable. No route goes
# into the main table: marked packets are re-routed into $TUN_NAME by
# XRAY_MARK, and Xray's own egress (fwmark $FWMARK) must keep falling back to
# IPv4 instead of trying a v6 path that goes nowhere.
#
# Prefix length: /64 when allowTether is on, /128 when it is off. Android's
# tethering only advertises (router advertisement) a /64 taken from the
# upstream interface, so /64 is what lets hotspot clients pick up
# 2001:db8:6875:736b::/64 as well; their traffic is then marked in
# HOTSPOT_PREROUTING and sent to the tun like the phone's own. With tethering
# off nothing should be advertised, so the address stays a /128.
#
# noprefixroute: no connected prefix route is created in the main table. That
# matters for /64: the prefix is on-link on the hotspot interface, not on the
# upstream one, so an on-link route here would send replies to clients the
# wrong way.
# nodad: the address is usable immediately instead of sitting in "tentative".
#
# Address alone is not enough: with no IPv6 route, `ip -6 route get <global>`
# falls through to Android's "32000: from all unreachable" rule and returns
# "unreachable", so apps still see IPv6 as unusable. We therefore also install
# a private policy-routing entry just before that catch-all:
#
#   pref 31998  fwmark $FWMARK unreachable   Xray's own egress keeps failing
#                                            fast and falls back to IPv4
#   pref 31999  lookup table 31999           default dev <iface> src <ULA>
#
# Marked app traffic never gets here (rule 1010 sends it into $TUN_NAME first).
# Only unmarked traffic (excluded apps, bypassIface) does.

ULA_TABLE=31999
ULA_RULE_PREF=31999
ULA_BLOCK_PREF=31998

# Idempotent: table 31999 holds `default dev <iface> src <ULA>` for the current
# interface, and the two rules above exist exactly once.
ula_route_apply() {
    local iface="$1" addr="$2" rules
    if ! $ip -6 route replace default dev "$iface" src "$addr" metric 1024 \
        table $ULA_TABLE 2>/dev/null; then
        log "ULA: route add failed on $iface"
        return 1
    fi

    rules="$($ip -6 rule show 2>/dev/null)"
    echo "$rules" | grep -q "^$ULA_BLOCK_PREF:" \
        || $ip -6 rule add fwmark $FWMARK unreachable pref $ULA_BLOCK_PREF 2>/dev/null
    echo "$rules" | grep -q "^$ULA_RULE_PREF:" \
        || $ip -6 rule add lookup $ULA_TABLE pref $ULA_RULE_PREF 2>/dev/null
    return 0
}

ula_route_remove() {
    while $ip -6 rule del pref $ULA_RULE_PREF 2>/dev/null; do :; done
    while $ip -6 rule del pref $ULA_BLOCK_PREF 2>/dev/null; do :; done
    $ip -6 route flush table $ULA_TABLE 2>/dev/null
}

ula_suffix() {
    local u hi lo
    if [ -s "$ULA_SUFFIX_FILE" ]; then
        cat "$ULA_SUFFIX_FILE"
        return 0
    fi
    u=$(tr -d '-' < /proc/sys/kernel/random/uuid 2>/dev/null)
    [ "${#u}" -ge 8 ] || return 1
    # printf %x drops leading zeros so the text matches what `ip addr show`
    # prints back (needed by the grep in ula_apply). A zero first group would
    # be compressed away by `ip`, so nudge it to 1.
    hi=$(printf '%x' "0x$(echo "$u" | cut -c1-4)")
    lo=$(printf '%x' "0x$(echo "$u" | cut -c5-8)")
    [ "$hi" = 0 ] && hi=1
    echo "$hi:$lo" | tee "$ULA_SUFFIX_FILE"
}

# Idempotent: makes sure the active interface carries the ULA address and
# that no other interface still does. Cheap no-op when the feature is off.
ula_apply() {
    local iface="$1" suffix addr old len
    [ -f "$ULA_FLAG" ] || return 0
    [ -n "$iface" ] || return 0
    [ "$iface" = "$TUN_NAME" ] && return 0

    suffix=$(ula_suffix) || { log "ULA: could not generate address"; return 1; }
    addr="$ULA_PREFIX$suffix"

    # Prefix length lives in the flag file (see apply_routing_rules); `read`
    # is a builtin, so this stays fork-free. Anything unexpected -> /128.
    len=""
    read -r len < "$ULA_FLAG" 2>/dev/null
    case "$len" in 64|128) ;; *) len=128 ;; esac

    old=$(cat "$ULA_IFACE_FILE" 2>/dev/null)
    if [ -n "$old" ] && [ "$old" != "$iface" ]; then
        ula_addr_del "$addr" "$old"
        log "ULA: removed $addr from $old"
    fi

    if $ip -6 addr show dev "$iface" 2>/dev/null | grep -qF "inet6 $addr/$len"; then
        echo "$iface" > "$ULA_IFACE_FILE"
        ula_route_apply "$iface" "$addr"
        return 0
    fi

    # Not there with the wanted length. It may exist with the other one (the
    # allowTether setting changed), and an address cannot be re-added with a
    # different prefix length, so drop both first.
    ula_addr_del "$addr" "$iface"

    if $ip -6 addr replace "$addr/$len" dev "$iface" nodad noprefixroute 2>/dev/null \
        || $ip -6 addr replace "$addr/$len" dev "$iface" 2>/dev/null; then
        # Fallback form (no noprefixroute support) makes the kernel add the
        # on-link prefix route to the main table; remove it, see header above.
        [ "$len" = 64 ] && $ip -6 route del "$ULA_PREFIX/64" dev "$iface" 2>/dev/null
        echo "$iface" > "$ULA_IFACE_FILE"
        log "ULA: added $addr/$len to $iface"
        ula_route_apply "$iface" "$addr"
        return 0
    fi
    log "ULA: failed to add $addr/$len to $iface"
    return 1
}

# Deletes the ULA address from an interface whichever prefix length it has.
ula_addr_del() {
    $ip -6 addr del "$1/64" dev "$2" 2>/dev/null
    $ip -6 addr del "$1/128" dev "$2" 2>/dev/null
}

# Removes the address and drops the flag. Used when the feature is switched
# off and when the engine stops.
ula_remove() {
    local old suffix
    old=$(cat "$ULA_IFACE_FILE" 2>/dev/null)
    if [ -n "$old" ]; then
        suffix=$(cat "$ULA_SUFFIX_FILE" 2>/dev/null)
        [ -n "$suffix" ] && ula_addr_del "$ULA_PREFIX$suffix" "$old"
        log "ULA: removed from $old"
    fi
    ula_route_remove
    rm -f "$ULA_FLAG" "$ULA_IFACE_FILE"
}

# --- Network interface monitor ---------------------------------------------
#
# Event-driven via `ip monitor route`. Two changes from the original:
#
#  * The event stream is read through a FIFO rather than a pipeline, so the
#    loop body runs in this shell and the `ip monitor` child's PID is known
#    and killable. Previously `kill` hit only the wrapping subshell and left
#    an orphaned `ip monitor` behind on every restart.
#
#  * Events are debounced. A single Wi-Fi/mobile handover emits dozens of
#    route messages, and each one used to fork `ip route get` + grep + awk.
#    We now drain the burst and act once it goes quiet.
# Identity of the current network for de-duplicating reconcile requests:
# Android assigns a new netId to every (re)connected network, so a different
# Wi-Fi, a SIM switch or a reconnect all change it, while the IPv6 RAs, DHCP
# renewals and our own rule edits that flood `ip monitor` do not.
network_signature() {
    local act="$1" up="$2" usable=0 sub=""
    [ -n "$act" ] && interface_has_usable_route "$act" && usable=1
    [ -n "$act" ] && is_mobile_data_iface "$act" && sub=$(mobile_iface_sub_id "$act")
    printf '%s|%s|%s|%s|%s\n' "$(get_active_network_id)" "$act" "$up" "$usable" "$sub"
}

monitor_net_interfaces() {
    local cur_act new_act cur_up new_up line drained cur_sig new_sig

    # The control loop's cached trigger switch would go stale in this child.
    TRIGGER_ON=""

    rm -f "$IFACE_EVENT_PIPE"
    mkfifo "$IFACE_EVENT_PIPE" 2>/dev/null || return 1

    $ip monitor route rule > "$IFACE_EVENT_PIPE" 2>/dev/null &
    echo $! > "$IFACE_MON_CHILD"

    # Two interfaces are tracked: the system's active one (ULA decoy, IP
    # hunter, address info) and the upstream one the fwmark rule points at.
    # They are the same unless "upstreamIface" pins a specific interface.
    invalidate_connectivity_cache
    cur_act=$(get_active_interface) || cur_act=""
    cur_up=$(get_upstream_interface) || cur_up=""
    cur_sig=$(network_signature "$cur_act" "$cur_up")
    if [ -n "$cur_act" ] || [ -n "$cur_up" ]; then
        log "initial active interface: ${cur_act:-none}, upstream: ${cur_up:-none}"
        # Do not install an upstream rule during boot just because an
        # interface/table exists. The modem may still be negotiating; only a
        # running Xray process is allowed to pin fwmark 255.
        if [ -n "$cur_up" ] && is_proc_running "xray"; then
            apply_mark_rule "$cur_up" || cur_up=""
        fi
        ula_apply "$cur_act"
    else
        log "no active interface at startup"
    fi
    request_network_reconcile

    while read -r line; do
        # Coalesce the burst: keep reading until the stream is quiet for 1s,
        # or until we have absorbed a reasonable number of messages.
        drained=0
        # shellcheck disable=SC3045
        # `read -t` is not in dash, which is what this repo's CI checks
        # against for stricter portability signal — but this script's actual
        # shebang target is /system/bin/sh, i.e. Android's mksh, which does
        # support -t. Losing the debounce entirely (see the block comment at
        # the top of monitor_net_interfaces) is worse than this dash gap.
        while [ "$drained" -lt 200 ] && read -r -t 1 line; do
            drained=$((drained + 1))
        done

        # One fresh connectivity snapshot per burst, shared by every lookup.
        invalidate_connectivity_cache
        new_act=$(get_active_interface) || new_act=""
        new_up=$(get_upstream_interface) || new_up=""
        new_sig=$(network_signature "$new_act" "$new_up")

        if [ "$new_act" = "$cur_act" ] && [ "$new_up" = "$cur_up" ]; then
            # Same interfaces, but netd/IpClient may have flushed addresses
            # during a reconnect: re-assert the ULA (no-op if present or if
            # the feature is off).
            ula_apply "$cur_act"
            # Only a real network change (new netId, default route gained or
            # lost) is worth a reconcile; plain route churn is not.
            if [ "$new_sig" != "$cur_sig" ]; then
                # Ignore transient empty netId flicker on the same interface/subId
                case "$new_sig" in
                    \|*)
                        if [ "$(printf '%s' "$new_sig" | cut -d'|' -f2-)" = "$(printf '%s' "$cur_sig" | cut -d'|' -f2-)" ]; then
                            continue
                        fi
                        ;;
                esac
                log "network signature changed: $cur_sig -> $new_sig"
                cur_sig="$new_sig"
                rm -f "$TARGET_READY_FILE" "$MANUAL_START_FLAG" "$TRIGGER_SUPPRESSED_FLAG"
                request_network_reconcile
            fi
            continue
        fi
        cur_sig="$new_sig"

        if [ -z "$new_act" ] && [ -z "$new_up" ]; then
            log "network interface disconnected"
            cur_act=""
            cur_up=""
            rm -f "$ADDR_INFO_FILE" "$TARGET_READY_FILE" "$MANUAL_START_FLAG" "$TRIGGER_SUPPRESSED_FLAG"
            request_network_reconcile
            continue
        fi

        # apply_mark_rule refuses an interface without a usable default
        # route; whether the network is allowed at all is decided by the
        # control loop (network_sync) right after this.
        if [ "$new_up" != "$cur_up" ]; then
            if [ -n "$new_up" ] && is_proc_running "xray"; then
                log "upstream interface changed: ${cur_up:-none} -> $new_up"
                if apply_mark_rule "$new_up"; then
                    cur_up="$new_up"
                fi
            else
                # Nothing to pin while Xray is stopped. Tracking the new value
                # anyway keeps every later event from being treated as a
                # change (which used to fire a reconcile per route event).
                cur_up="$new_up"
            fi
        fi

        if [ "$new_act" != "$cur_act" ]; then
            log "network interface changed: ${cur_act:-none} -> ${new_act:-none}"
            cur_act="$new_act"
            # A new network must prove it can reach the proxy again, and hands
            # control back to the passive trigger (clearing any prior Start/Stop
            # override from the previous network).
            rm -f "$TARGET_READY_FILE" "$MANUAL_START_FLAG" "$TRIGGER_SUPPRESSED_FLAG"
            ip_hunt_reset
            if [ -n "$new_act" ]; then
                ula_apply "$new_act"
                $ip addr show "$new_act" > "$ADDR_INFO_FILE" 2>/dev/null
                check_ip_hunter "$new_act"
            else
                rm -f "$ADDR_INFO_FILE"
            fi
        else
            ula_apply "$cur_act"
        fi
        request_network_reconcile
    done < "$IFACE_EVENT_PIPE"

    log "interface monitor exiting"
}

stop_iface_monitor() {
    if [ -f "$IFACE_MON_CHILD" ]; then
        local child
        child=$(cat "$IFACE_MON_CHILD" 2>/dev/null)
        [ -n "$child" ] && kill -9 "$child" 2>/dev/null
        rm -f "$IFACE_MON_CHILD"
    fi
    kill_tracked "$IFACE_MONITOR_PID" "monitor_net_interfaces"
    IFACE_MONITOR_PID=0
    rm -f "$IFACE_EVENT_PIPE"
}

# --- Exclude Apps ----------------------------------------------------------
#
# Apps listed in $EXCLUDE_LIST_FILE (one package name per line, written by the
# Exclude Apps tab) skip Xray when the "excludeApps" setting is true.
#
# Mechanism: a standalone mangle chain, XRAY_EXCLUDE_APP, holds one
# `-m owner --uid-owner <uid> -j ACCEPT` rule per excluded uid. XRAY_MARK
# jumps to it before anything is marked. ACCEPT rather than RETURN for the
# the chain is entered with a plain jump, so RETURN would only unwind into
# XRAY_MARK and the MARK rules below would still catch the uid.
#
# Lifecycle:
#   * Full start (apply_routing_rules -> sync_exclude_apps): the chain is
#     flushed and rebuilt from the list. The UI forces a full restart on every
#     change, so the list file never changes under a running monitor.
#   * monitor_apps (started right after, only while the feature is on) keeps
#     the chain correct between restarts as apps come and go. It watches
#     /data/data with inotifyd: <pkg> appears on install, disappears on
#     uninstall.
#
# Removal cannot stat() a directory that is already gone, so every rule is
# recorded in $EXCLUDE_MAP_DIR/<pkg> (contents: the uid). The record also
# keeps shared-uid packages honest: a uid's rule is only deleted once the
# last excluded package using it is gone, and a uid Android later hands to a
# different app is never left excluded by mistake.
#
# Only user 0 (/data/data) is covered.

ensure_exclude_app_chain() {
    $iptables  -t mangle -N XRAY_EXCLUDE_APP 2>/dev/null
    $ip6tables -t mangle -N XRAY_EXCLUDE_APP 2>/dev/null
    return 0
}

# Empties the chain and the uid records. Chain and records are always reset
# together so they cannot disagree.
reset_exclude_app_chain() {
    ensure_exclude_app_chain
    $iptables  -t mangle -F XRAY_EXCLUDE_APP 2>/dev/null
    $ip6tables -t mangle -F XRAY_EXCLUDE_APP 2>/dev/null
    rm -rf "${EXCLUDE_MAP_DIR:?}" 2>/dev/null
    mkdir -p "$EXCLUDE_MAP_DIR"
    return 0
}

# The list name ends up in a path under /data/data, so reject anything that
# is not a plain package name (no slashes, no leading dot, no "..").
valid_pkg_name() {
    case "$1" in
        ''|.*|*..*|*[!A-Za-z0-9_.]*) return 1 ;;
    esac
    return 0
}

# Cleaned list, one entry per line (CRs, comments and blank lines removed).
read_exclude_list() {
    [ -f "$EXCLUDE_LIST_FILE" ] || return 0
    tr -d '\r' < "$EXCLUDE_LIST_FILE" \
        | sed -e 's/#.*//' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' \
        | grep -v '^$'
}

exclude_list_has() {
    read_exclude_list | grep -qxF -- "$1"
}

# Owner uid of /data/data/<pkg>. installd creates the directory first and
# chowns it a moment later, so on install events retry until it is no longer
# root-owned.
get_app_uid() {
    local pkg="$1" tries="${2:-1}" uid n=0
    while :; do
        uid=$(stat -c '%u' "$APP_DATA_DIR/$pkg" 2>/dev/null)
        case "$uid" in *[!0-9]*) uid="" ;; esac
        if [ -n "$uid" ] && [ "$uid" -ge 1000 ]; then
            echo "$uid"
            return 0
        fi
        n=$((n + 1))
        [ "$n" -ge "$tries" ] && return 1
        sleep 0.2
    done
}

# True if another recorded package (not $1) already holds uid $2.
uid_held_by_other() {
    local pkg="$1" uid="$2" f
    for f in "$EXCLUDE_MAP_DIR"/*; do
        [ -f "$f" ] || continue
        [ "${f##*/}" = "$pkg" ] && continue
        [ "$(cat "$f" 2>/dev/null)" = "$uid" ] && return 0
    done
    return 1
}

exclude_uid_rule_add() {
    $iptables  -t mangle -A XRAY_EXCLUDE_APP -m owner --uid-owner "$1" -j ACCEPT
    $ip6tables -t mangle -A XRAY_EXCLUDE_APP -m owner --uid-owner "$1" -j ACCEPT
}

exclude_uid_rule_del() {
    $iptables  -t mangle -D XRAY_EXCLUDE_APP -m owner --uid-owner "$1" -j ACCEPT 2>/dev/null
    $ip6tables -t mangle -D XRAY_EXCLUDE_APP -m owner --uid-owner "$1" -j ACCEPT 2>/dev/null
}

# Adds $1's uid to the chain (idempotent). $2 = uid read attempts.
exclude_app_add() {
    local pkg="$1" tries="${2:-1}" uid old
    valid_pkg_name "$pkg" || return 1
    uid="$(get_app_uid "$pkg" "$tries")" || return 1

    old="$(cat "$EXCLUDE_MAP_DIR/$pkg" 2>/dev/null)"
    [ "$old" = "$uid" ] && return 0

    if [ -n "$old" ]; then
        # The package came back under a different uid without us seeing it go.
        rm -f "$EXCLUDE_MAP_DIR/$pkg"
        uid_held_by_other "$pkg" "$old" || exclude_uid_rule_del "$old"
    fi

    echo "$uid" > "$EXCLUDE_MAP_DIR/$pkg"
    # A shared uid already has its rule; adding it again would just duplicate.
    uid_held_by_other "$pkg" "$uid" || exclude_uid_rule_add "$uid"
    log "exclude apps: $pkg (uid $uid) excluded"
    return 0
}

# Drops $1's uid from the chain, using the record since the directory is gone.
exclude_app_remove() {
    local pkg="$1" uid
    valid_pkg_name "$pkg" || return 1
    [ -f "$EXCLUDE_MAP_DIR/$pkg" ] || return 0
    uid="$(cat "$EXCLUDE_MAP_DIR/$pkg" 2>/dev/null)"
    rm -f "$EXCLUDE_MAP_DIR/$pkg"
    if [ -n "$uid" ] && ! uid_held_by_other "$pkg" "$uid"; then
        exclude_uid_rule_del "$uid"
    fi
    log "exclude apps: $pkg (uid ${uid:-?}) no longer excluded"
    return 0
}

# Brings the chain in line with what is installed right now.
reconcile_exclude_apps() {
    local list pkg
    list="$(read_exclude_list)"
    [ -z "$list" ] && return 0
    while read -r pkg; do
        valid_pkg_name "$pkg" || continue
        if [ -d "$APP_DATA_DIR/$pkg" ]; then
            exclude_app_add "$pkg"
        else
            exclude_app_remove "$pkg"
        fi
    done <<EOF
$list
EOF
    return 0
}

# Full reset + rebuild. Called from apply_routing_rules() BEFORE XRAY_MARK is
# attached to OUTPUT, so excluded apps are never briefly proxied.
sync_exclude_apps() {
    reset_exclude_app_chain
    if ! setting_is_true excludeApps; then
        log "exclude apps: disabled"
        return 0
    fi
    reconcile_exclude_apps
    log "exclude apps: $(ls -1 "$EXCLUDE_MAP_DIR" 2>/dev/null | wc -l) app(s) in XRAY_EXCLUDE_APP"
    return 0
}

# Event-driven like monitor_net_interfaces: inotifyd writes to a FIFO and its
# pid is recorded, so stop_apps_monitor can kill it (a plain pipeline would
# orphan it). Events look like "n<TAB>/data/data<TAB>com.foo" (n = subfile
# created, d = subfile deleted); the package is taken from the last field.
monitor_apps() {
    local line events path name

    rm -f "$APP_EVENT_PIPE"
    mkfifo "$APP_EVENT_PIPE" 2>/dev/null || return 1

    inotifyd - "$APP_DATA_DIR:nd" > "$APP_EVENT_PIPE" 2>/dev/null &
    echo $! > "$APPS_MON_CHILD"

    # Opening the read end lets the backgrounded inotifyd get past its own
    # open of the FIFO. Keep it on fd 3 so the catch-up below can run first.
    exec 3< "$APP_EVENT_PIPE"

    # Anything installed/removed between sync_exclude_apps() and the watch
    # becoming active; events arriving meanwhile just queue in the FIFO.
    sleep 0.3
    reconcile_exclude_apps
    log "apps monitor: watching $APP_DATA_DIR"

    while read -r line <&3; do
        read -r events path name <<EOF
$line
EOF
        [ -z "$name" ] && name="${path##*/}"
        name="${name##*/}"
        valid_pkg_name "$name" || continue

        case "$events" in
            *n*)
                if exclude_list_has "$name"; then
                    exclude_app_add "$name" 15 \
                        || log "apps monitor: could not read uid of $name"
                fi
                ;;
            *d*)
                exclude_app_remove "$name"
                ;;
        esac
    done

    exec 3<&-
    log "apps monitor exiting"
}

stop_apps_monitor() {
    if [ -f "$APPS_MON_CHILD" ]; then
        local child
        child=$(cat "$APPS_MON_CHILD" 2>/dev/null)
        [ -n "$child" ] && kill -9 "$child" 2>/dev/null
        rm -f "$APPS_MON_CHILD"
    fi
    kill_tracked "$APPS_MONITOR_PID" "monitor_apps"
    APPS_MONITOR_PID=0
    rm -f "$APP_EVENT_PIPE"
}

# Only runs while Exclude apps is on. Changing that setting restarts the
# engine, which comes back through here, so no separate re-check is needed.
start_apps_monitor() {
    stop_apps_monitor
    if ! setting_is_true excludeApps; then
        log "apps monitor: Exclude apps is off, not started"
        return 0
    fi
    monitor_apps &
    APPS_MONITOR_PID=$!
    mount_proc_with_name "$APPS_MONITOR_PID" "monitor_apps"
    log "apps monitor running with pid $APPS_MONITOR_PID"
    return 0
}

# --- Latency monitor -------------------------------------------------------
#
# Bounded by a heartbeat the UI refreshes while its Latency tab is visible.
# The old loop ran `curl` once a second for as long as its state file existed,
# which meant closing the WebUI (rather than toggling the switch off) left a
# root process making a TLS connection every second until reboot.
#
# Wakeups: was 86400 probes/day if left on. Now 43200/day while actively
# watched, and zero within LATENCY_HB_TIMEOUT seconds of the UI going away.
monitor_network_latency() {
    local url="http://gstatic.com/generate_204"
    local time_res now last_hb age

    : > "$TIME_RES_FILE"
    date +%s > "$LATENCY_HB_FILE"
    $ip addr show "$(get_active_interface)" > "$ADDR_INFO_FILE" 2>/dev/null

    while [ -f "$TIME_RES_FILE" ]; do
        now=$(date +%s)
        last_hb=$(cat "$LATENCY_HB_FILE" 2>/dev/null)
        case "$last_hb" in
            ''|*[!0-9]*) last_hb="$now" ;;
        esac
        age=$((now - last_hb))
        if [ "$age" -gt "$LATENCY_HB_TIMEOUT" ]; then
            log "latency monitor: no UI heartbeat for ${age}s, stopping"
            break
        fi

        # Nothing listens on the test inbound while Xray is stopped (or the
        # trigger is waiting for its network): don't spawn curl for nothing.
        # Two requests on one connection: request 1 warms up the tunnel,
        # request 2 measures the real RTT over the keep-alive connection.
        if is_proc_running "xray"; then
            time_res=$("$BINDIR/curl" --socks5-hostname "${TUN_ADDR}:${TUN_PORT}" \
                -s -w "%{http_code} %{time_starttransfer}\n" --max-time 5 -o /dev/null "$url" "$url" 2>/dev/null \
                | awk 'NR==2 && $1+0>=200 && $1+0<400 { print $2 }')
        else
            time_res=""
        fi
        printf '%s' "$time_res" > "$TIME_RES_FILE.tmp" && mv -f "$TIME_RES_FILE.tmp" "$TIME_RES_FILE"
        sleep "$LATENCY_INTERVAL"
    done

    rm -f "$TIME_RES_FILE" "$TIME_RES_FILE.tmp" "$LATENCY_HB_FILE" "$LATENCY_HB_FILE.tmp"
    log "latency monitor exiting"
}

stop_latency_monitor() {
    kill_tracked "$LATENCY_MONITOR_PID" "monitor_network_latency"
    LATENCY_MONITOR_PID=0
    rm -f "$TIME_RES_FILE" "$LATENCY_HB_FILE"
}

# ===========================================================================
# 7. Routing rules
# ===========================================================================
#
# ---------------------------------------------------------------------------
# The firewall shape remains compatible with the existing module. Network
# sysctls are snapshotted before this section changes them and restored when
# the engine stops, so a proxy session cannot overwrite the device's baseline.
# ---------------------------------------------------------------------------

snapshot_network_sysctls() {
    [ -f "$SYSCTL_BACKUP_FILE" ] && return 0
    local path value
    {
        for path in \
            /proc/sys/net/ipv4/ip_forward \
            /proc/sys/net/ipv6/conf/all/forwarding \
            /proc/sys/net/ipv6/conf/default/forwarding \
            /proc/sys/net/ipv4/conf/all/rp_filter \
            /proc/sys/net/ipv4/conf/default/rp_filter; do
            [ -r "$path" ] || continue
            read -r value < "$path" 2>/dev/null || continue
            printf '%s %s\n' "$path" "$value"
        done
        for path in /proc/sys/net/ipv4/conf/*/rp_filter; do
            [ -r "$path" ] || continue
            case "$path" in
                */lo/rp_filter|*/"$TUN_NAME"/rp_filter) continue ;;
            esac
            read -r value < "$path" 2>/dev/null || continue
            printf '%s %s\n' "$path" "$value"
        done
    } > "$SYSCTL_BACKUP_FILE"
}

restore_network_sysctls() {
    [ -f "$SYSCTL_BACKUP_FILE" ] || return 0
    local path value
    while read -r path value; do
        case "$path" in
            /proc/sys/net/*) [ -w "$path" ] && echo "$value" > "$path" 2>/dev/null ;;
        esac
    done < "$SYSCTL_BACKUP_FILE"
    rm -f "$SYSCTL_BACKUP_FILE"
}

enable_forward() {
    echo "1" > "/proc/sys/net/ipv4/ip_forward"
    if [ "$1" = "true" ]; then
        echo "1" > "/proc/sys/net/ipv6/conf/all/forwarding"
        echo "1" > "/proc/sys/net/ipv6/conf/default/forwarding"
    else
        echo "0" > "/proc/sys/net/ipv6/conf/all/forwarding"
        echo "0" > "/proc/sys/net/ipv6/conf/default/forwarding"
    fi
}

lock_xraytun0() {
    if [ -e "/proc/sys/net/ipv4/conf/$TUN_NAME/rp_filter" ]; then
        echo "0" > "/proc/sys/net/ipv4/conf/$TUN_NAME/rp_filter"
    fi
}

# ---------------------------------------------------------------------------
# forward(): mirrors box-for-magisk's forward() helper. action is "-I" to add
# or "-D" to remove. Kept as one function so apply/clear never drift apart.
# ---------------------------------------------------------------------------
forward() {
    local action="$1"
    $iptables "$action" FORWARD -i "$TUN_NAME" -j ACCEPT
    $iptables "$action" FORWARD -o "$TUN_NAME" -j ACCEPT
    $ip6tables "$action" FORWARD -i "$TUN_NAME" -j ACCEPT
    $ip6tables "$action" FORWARD -o "$TUN_NAME" -j ACCEPT
} >/dev/null 2>&1

# ---------------------------------------------------------------------------
# loosen_rp_filter(): fixes wifi hotspot breaking on some Samsung One UI
# devices once xraytun0 becomes the default route.
#
# The kernel's effective reverse-path check is max(conf.all.rp_filter,
# conf.<iface>.rp_filter) - our boot-time older lock_sysctl only locks "all" and
# "default" to 0, but Samsung's netd sets the softAP interface's OWN
# rp_filter value independently (often after the interface is already up),
# so that per-interface value wins and hotspot client packets get dropped
# for asymmetric routing. Loosen (not disable - 2, "loose mode") every
# interface that already exists, and loosen "default" too so an AP
# interface brought up later still inherits it.
# ---------------------------------------------------------------------------
loosen_rp_filter() {
    echo 2 > /proc/sys/net/ipv4/conf/all/rp_filter 2>/dev/null
    echo 2 > /proc/sys/net/ipv4/conf/default/rp_filter 2>/dev/null
    for conf in /proc/sys/net/ipv4/conf/*/rp_filter; do
        case "$conf" in
            */lo/rp_filter|*/"$TUN_NAME"/rp_filter) continue ;;
        esac
        echo 2 > "$conf" 2>/dev/null
    done
}

# ---------------------------------------------------------------------------
# configure_tun_iface(): (re)assigns address/mtu/up/default-route on
# $TUN_NAME. Split out of apply_routing_rules() so it can also be called from
# restart_xray() — with openxtun, xraytun0 is a brand-new netdevice instance
# every time xray (re)starts (non-persistent TUN: dies with the process that
# holds its fd), so its address/UP-state/table-100 default route are gone
# too and must be redone even on a plain reload, not just a full start/stop.
# Deliberately touches only the interface itself, never iptables/ip-rule, so
# restart_xray's "leave routing rules untouched" contract still holds.
# ---------------------------------------------------------------------------
effective_tun_mtu() {
    local m
    m=$(query_settings mtu 2>/dev/null)
    case "$m" in
        ''|*[!0-9]*) m=1350 ;;
    esac
    if [ "$m" -lt 1280 ] || [ "$m" -gt 9000 ]; then
        m=1350
    fi
    printf '%s
' "$m"
}

configure_tun_iface() {
    local retry=0
    local max_retry=50
    while [ $retry -lt $max_retry ]; do
        if $ip link show "$TUN_NAME" >/dev/null 2>&1; then
            break
        fi
        sleep 0.1
        retry=$((retry + 1))
    done
    if [ $retry -eq $max_retry ]; then
        log "error: $TUN_NAME did not appear after ${max_retry} retries, abort"
        return 1
    fi

    # Recomputed here (not just inherited from apply_routing_rules' global)
    # because restart_xray() calls this directly without going through
    # apply_routing_rules first.
    ipv6_enabled="$(setting_is_true enableIPv6 && echo true || echo false)"

    lock_xraytun0
    local tun_mtu
    tun_mtu=$(effective_tun_mtu)
    # openxtun only does TUNSETIFF; set the real MTU from settings.mtu (default
    # 1350; hardcoded 8500 caused gVisor TUN packet drops/resets on mobile links).
    $ip link set dev $TUN_NAME mtu "$tun_mtu"
    $ip addr add 198.18.0.1/15 dev $TUN_NAME 2>/dev/null
    $ip link set dev $TUN_NAME up
    $ip route replace default dev $TUN_NAME table 100

    if [ "$ipv6_enabled" = true ]; then
        $ip -6 addr add fdfe:dcba:9876::1/64 dev $TUN_NAME 2>/dev/null
        $ip -6 addr add 2001:db8:7872:6179::1/64 dev $TUN_NAME 2>/dev/null # For VirtualAP IPv6 Routed mode
        $ip -6 route replace default dev $TUN_NAME table 100
    fi
    return 0
}

apply_routing_rules() {
    snapshot_network_sysctls
    ipv6_enabled="$(setting_is_true enableIPv6 && echo true || echo false)"
    echo "IPv6 enabled: $ipv6_enabled"

    network_mode="$(effective_network_mode)"
    [ -z "$network_mode" ] && network_mode=0
    echo "Network mode: $network_mode"

    allow_tether="$(setting_is_true allowTether && echo true || echo false)"
    echo "Allow tether from proxy: $allow_tether"

    # Bypass LAN (Network tab). lanProxyCidrs is the space-separated list of
    # CIDRs the user UNticked: those destinations are sent into Xray like any
    # other traffic instead of being skipped. Absent/empty = every entry of
    # LAN_BYPASS_V4/V6 is bypassed (the default). Loopback can never be removed
    # (LAN_ALWAYS_SKIP_*). What Xray then does with LAN traffic is decided by
    # its own routing rules (the stock config sends geoip:private /
    # geosite:private direct).
    #
    # Legacy: older versions had one includeLan switch. While the new key is
    # absent, includeLan=true keeps meaning "only loopback is skipped".
    if setting_present lanProxyCidrs; then
        lan_proxy_cidrs="$(query_settings lanProxyCidrs)"
    elif setting_is_true includeLan; then
        lan_proxy_cidrs="$LAN_BYPASS_V4 $LAN_BYPASS_V6"
    else
        lan_proxy_cidrs=""
    fi
    LAN_SKIP_V4="$(lan_skip_filter "$LAN_BYPASS_V4" "$lan_proxy_cidrs" "$LAN_ALWAYS_SKIP_V4")"
    LAN_SKIP_V6="$(lan_skip_filter "$LAN_BYPASS_V6" "$lan_proxy_cidrs" "$LAN_ALWAYS_SKIP_V6")"
    echo "Bypass LAN IPv4: ${LAN_SKIP_V4:-<none>}"
    echo "Bypass LAN IPv6: ${LAN_SKIP_V6:-<none>}"

    # bypassIface: comma-separated list of interface names whose outbound
    # traffic skips XRAY_MARK entirely (e.g. tailscale0, wt0) — useful for
    # VPN/mesh interfaces that must never be re-tunneled through the proxy.
    # Stored in BYPASS_IFACE_FILE rather than settings.base64 (see var
    # comment); existence of the file means the feature is enabled.
    bypass_iface_list=""
    if [ -f "$BYPASS_IFACE_FILE" ]; then
        raw_bypass_iface="$(tr -d '\r' < "$BYPASS_IFACE_FILE")"
        [ -z "$raw_bypass_iface" ] && raw_bypass_iface="tailscale0,wt0"
        bypass_iface_list="$(echo "$raw_bypass_iface" | tr ',' ' ')"
    fi
    echo "Bypass interfaces: ${bypass_iface_list:-<none>}"

    # IPv6 ULA decoy: only meaningful when IPv6 is routed through Xray at
    # all. Raising ULA_FLAG here (a full restart always passes through this
    # function when the setting changes) is what arms the interface monitor;
    # the current interface is handled right away instead of waiting for the
    # next route event.
    if [ "$ipv6_enabled" = true ] && setting_is_true enableIPv6ULA; then
        # The flag's content is the prefix length for ula_apply: /64 lets
        # Android advertise the prefix to hotspot clients, so only use it when
        # tethered clients are allowed through the proxy; otherwise /128.
        local ula_iface ula_len
        if [ "$allow_tether" = true ]; then ula_len=64; else ula_len=128; fi
        echo "IPv6 ULA decoy: on (/$ula_len)"
        echo "$ula_len" > "$ULA_FLAG"
        ula_iface="$(get_active_interface)" && ula_apply "$ula_iface"
    else
        ula_remove
    fi

    # Enable IP forward feature
    enable_forward "$ipv6_enabled"

    # Assign address/mtu/up/default-route on $TUN_NAME (both IPv4 and, if
    # enabled, IPv6 — see configure_tun_iface() above). Also re-run from
    # restart_xray() since openxtun recreates this interface from scratch
    # on every (re)start.
    if ! configure_tun_iface; then
        return 1
    fi

    # Rebuild XRAY_EXCLUDE_APP from the Exclude Apps list. Done now, before
    # XRAY_MARK is attached to OUTPUT below, so excluded apps are never
    # proxied even for a moment. monitor_apps keeps it current afterwards.
    sync_exclude_apps

    # Loosen rp_filter on the hotspot/AP interface (see loosen_rp_filter above)
    loosen_rp_filter

    # =========================================================================
    # IPv4 & IPv6 CONFIGURATION (batched via iptables-restore --noflush -w)
    # =========================================================================
    # Reset cached upstream prefixes so sync_upstream_subnets() repopulates the
    # freshly created XRAY_UPSTREAM chains right after this function returns.
    rm -f "$UPSTREAM_PREFIX_V4_FILE" "$UPSTREAM_PREFIX_V6_FILE"

    # IPv4 policy routing rules (batched in one ip -batch call)
    install_tun_blackhole
    {
        echo "rule add fwmark 1 table 100 priority 1010"
        echo "rule add iif lo goto 6000 pref 5000"
        echo "rule add iif $TUN_NAME lookup main suppress_prefixlength 0 pref 5010"
        echo "rule add iif $TUN_NAME goto 6000 pref 5020"
        for cidr in $LAN_SKIP_V4; do
            echo "rule add to $cidr lookup main pref 5025"
        done
        if [ "$allow_tether" = true ]; then
            for cidr in $LAN_BYPASS_V4; do
                echo "rule add from $cidr lookup 100 pref 5030"
            done
        fi
        echo "rule add nop pref 6000"
    } | $ip -batch - 2>/dev/null

    # IPv4 iptables (single atomic commit via iptables-restore --noflush -w)
    {
        echo "*mangle"
        echo ":XRAY_MARK - [0:0]"
        echo ":XRAY_UPSTREAM - [0:0]"
        echo ":HOTSPOT_PREROUTING - [0:0]"
        echo "-A XRAY_MARK -j XRAY_EXCLUDE_APP"
        echo "-A XRAY_MARK -m owner --gid-owner $XRAY_GID ! -d 127.0.0.0/8 -j MARK --set-xmark $FWMARK"
        echo "-A XRAY_MARK -m owner --gid-owner $XRAY_GID -j RETURN"
        echo "-A XRAY_MARK -m mark --mark $FWMARK -j RETURN"
        for bypass_if in $bypass_iface_list; do
            echo "-A XRAY_MARK -o $bypass_if -j RETURN"
        done
        if [ "$network_mode" = "2" ]; then
            for mobile_if in rmnet+ v4-rmnet+ ccmni+ v4-ccmni+ pdp+ wwan+; do
                for proto in udp tcp; do
                    echo "-A XRAY_MARK -o $mobile_if -p $proto --dport 53 ! -d $LAN_ALWAYS_SKIP_V4 -j MARK --set-xmark 1"
                    echo "-A XRAY_MARK -o $mobile_if -p $proto --dport 53 ! -d $LAN_ALWAYS_SKIP_V4 -j RETURN"
                done
            done
        elif [ "$network_mode" = "1" ]; then
            for mobile_if in rmnet+ v4-rmnet+ ccmni+ v4-ccmni+ pdp+ wwan+; do
                echo "-A XRAY_MARK -o $mobile_if -p udp --dport 53 -j RETURN"
                echo "-A XRAY_MARK -o $mobile_if -p tcp --dport 53 -j RETURN"
            done
            for proto in udp tcp; do
                echo "-A XRAY_MARK -p $proto --dport 53 ! -d $LAN_ALWAYS_SKIP_V4 -j MARK --set-xmark 1"
                echo "-A XRAY_MARK -p $proto --dport 53 ! -d $LAN_ALWAYS_SKIP_V4 -j RETURN"
            done
        else
            for proto in udp tcp; do
                echo "-A XRAY_MARK -p $proto --dport 53 ! -d $LAN_ALWAYS_SKIP_V4 -j MARK --set-xmark 1"
                echo "-A XRAY_MARK -p $proto --dport 53 ! -d $LAN_ALWAYS_SKIP_V4 -j RETURN"
            done
        fi
        for cidr in $LAN_SKIP_V4; do
            echo "-A XRAY_MARK -d $cidr -j RETURN"
        done
        echo "-A XRAY_MARK -j XRAY_UPSTREAM"
        for uid in $XRAY_UID_EXCLUDE_LIST; do
            echo "-A XRAY_MARK -m owner --uid-owner $uid -j RETURN"
        done
        if [ "$network_mode" = "1" ]; then
            echo "-A XRAY_MARK -o rmnet+ -j RETURN"
            echo "-A XRAY_MARK -o v4-rmnet+ -j RETURN"
            echo "-A XRAY_MARK -o ccmni+ -j RETURN"
            echo "-A XRAY_MARK -o v4-ccmni+ -j RETURN"
            echo "-A XRAY_MARK -o pdp+ -j RETURN"
            echo "-A XRAY_MARK -o wwan+ -j RETURN"
            for uid in $XRAY_UID_LIST; do
                echo "-A XRAY_MARK -m owner --uid-owner $uid -j MARK --set-xmark 1"
            done
        elif [ "$network_mode" = "2" ]; then
            for mobile_if in rmnet+ v4-rmnet+ ccmni+ v4-ccmni+ pdp+ wwan+; do
                for uid in $XRAY_UID_LIST; do
                    echo "-A XRAY_MARK -o $mobile_if -m owner --uid-owner $uid -j MARK --set-xmark 1"
                done
            done
            echo "-A XRAY_MARK -j RETURN"
        else
            for uid in $XRAY_UID_LIST; do
                echo "-A XRAY_MARK -m owner --uid-owner $uid -j MARK --set-xmark 1"
            done
        fi
        echo "-A OUTPUT -j XRAY_MARK"
        for cidr in $LAN_SKIP_V4; do
            echo "-A HOTSPOT_PREROUTING -d $cidr -j RETURN"
        done
        if [ "$allow_tether" = true ]; then
            echo "-A HOTSPOT_PREROUTING ! -i $TUN_NAME -p tcp -j MARK --set-xmark 1"
            echo "-A HOTSPOT_PREROUTING ! -i $TUN_NAME -p udp -j MARK --set-xmark 1"
            echo "-A HOTSPOT_PREROUTING ! -i $TUN_NAME -p icmp -j MARK --set-xmark 1"
        fi
        echo "-I PREROUTING 1 -j HOTSPOT_PREROUTING"
        echo "-I FORWARD 1 -o $TUN_NAME -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1350"
        echo "COMMIT"

        if [ "$allow_tether" = true ]; then
            echo "*nat"
            for cidr in $LAN_BYPASS_V4; do
                echo "-I PREROUTING 1 ! -i $TUN_NAME -d $cidr -p udp --dport 53 -j DNAT --to-destination 1.1.1.1"
                echo "-I PREROUTING 1 ! -i $TUN_NAME -d $cidr -p tcp --dport 53 -j DNAT --to-destination 1.1.1.1"
            done
            echo "COMMIT"
        fi

        echo "*filter"
        echo "-I FORWARD 1 -i $TUN_NAME -j ACCEPT"
        echo "-I FORWARD 1 -o $TUN_NAME -j ACCEPT"
        echo "-I OUTPUT 1 -p tcp --dport $TUN_PORT -d $TUN_ADDR -m owner --uid-owner 9999-2147483647 -j REJECT --reject-with tcp-reset"
        echo "-I OUTPUT 1 -p tcp --dport $PLAIN_POOL_PORT -d $PLAIN_POOL_NET -m owner --uid-owner 9999-2147483647 -j REJECT --reject-with tcp-reset"
        echo "COMMIT"
    } | "$iptables_restore" --noflush -w

    # =========================================================================
    # IPv6 CONFIGURATION
    # =========================================================================
    if [ "$ipv6_enabled" = true ]; then
        install_tun_blackhole
        {
            echo "rule add fwmark 1 table 100 priority 1010"
            for cidr in $LAN_SKIP_V6; do
                echo "rule add to $cidr lookup main pref 5025"
            done
            if [ "$allow_tether" = true ]; then
                for cidr in $LAN_BYPASS_V6; do
                    echo "rule add from $cidr lookup 100 pref 5030"
                done
            fi
        } | $ip -6 -batch - 2>/dev/null
        {
            echo "*mangle"
            echo ":XRAY_MARK - [0:0]"
            echo ":XRAY_UPSTREAM - [0:0]"
            echo ":HOTSPOT_PREROUTING - [0:0]"
            echo ":HOTSPOT_FORWARD - [0:0]"
            echo "-A XRAY_MARK -j XRAY_EXCLUDE_APP"
            echo "-A XRAY_MARK -m owner --gid-owner $XRAY_GID ! -d ::1/128 -j MARK --set-xmark $FWMARK"
            echo "-A XRAY_MARK -m owner --gid-owner $XRAY_GID -j RETURN"
            echo "-A XRAY_MARK -m mark --mark $FWMARK -j RETURN"
            for bypass_if in $bypass_iface_list; do
                echo "-A XRAY_MARK -o $bypass_if -j RETURN"
            done
            for proto in udp tcp; do
                echo "-A XRAY_MARK -p $proto --dport 53 ! -d $LAN_ALWAYS_SKIP_V6 -j MARK --set-xmark 1"
                echo "-A XRAY_MARK -p $proto --dport 53 ! -d $LAN_ALWAYS_SKIP_V6 -j RETURN"
            done
            for cidr in $LAN_SKIP_V6; do
                echo "-A XRAY_MARK -d $cidr -j RETURN"
            done
            echo "-A XRAY_MARK -j XRAY_UPSTREAM"
            for uid in $XRAY_UID_EXCLUDE_LIST; do
                echo "-A XRAY_MARK -m owner --uid-owner $uid -j RETURN"
            done
            if [ "$network_mode" = "1" ]; then
                echo "-A XRAY_MARK -o rmnet+ -j RETURN"
                echo "-A XRAY_MARK -o ccmni+ -j RETURN"
                echo "-A XRAY_MARK -o pdp+ -j RETURN"
                echo "-A XRAY_MARK -o wwan+ -j RETURN"
                for uid in $XRAY_UID_LIST; do
                    echo "-A XRAY_MARK -m owner --uid-owner $uid -j MARK --set-xmark 1"
                done
            elif [ "$network_mode" = "2" ]; then
                for mobile_if in rmnet+ v4-rmnet+ ccmni+ v4-ccmni+ pdp+ wwan+; do
                    for uid in $XRAY_UID_LIST; do
                        echo "-A XRAY_MARK -o $mobile_if -m owner --uid-owner $uid -j MARK --set-xmark 1"
                    done
                done
                echo "-A XRAY_MARK -j RETURN"
            else
                for uid in $XRAY_UID_LIST; do
                    echo "-A XRAY_MARK -m owner --uid-owner $uid -j MARK --set-xmark 1"
                done
            fi
            echo "-A OUTPUT -j XRAY_MARK"
            for cidr in $LAN_SKIP_V6; do
                echo "-A HOTSPOT_PREROUTING ! -i $TUN_NAME -d $cidr -j RETURN"
            done
            if [ "$allow_tether" = true ]; then
                echo "-A HOTSPOT_PREROUTING ! -i $TUN_NAME -j MARK --set-xmark 1"
            fi
            echo "-I PREROUTING 1 -j HOTSPOT_PREROUTING"
            echo "-A HOTSPOT_FORWARD -o $TUN_NAME -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1330"
            echo "-I FORWARD 1 -j HOTSPOT_FORWARD"
            echo "COMMIT"
            echo "*filter"
            echo "-I FORWARD 1 -i $TUN_NAME -j ACCEPT"
            echo "-I FORWARD 1 -o $TUN_NAME -j ACCEPT"
            echo "COMMIT"
        } | "$ip6tables_restore" --noflush -w
    else
        if [ "$network_mode" != "1" ] && [ "$network_mode" != "2" ]; then
            $ip -6 rule add fwmark 1 unreachable priority 1010
        fi
        {
            echo "*mangle"
            echo ":XRAY_MARK - [0:0]"
            echo ":HOTSPOT_PREROUTING - [0:0]"
            echo "-A XRAY_MARK -j XRAY_EXCLUDE_APP"
            echo "-A XRAY_MARK -m owner --gid-owner $XRAY_GID ! -d ::1/128 -j MARK --set-xmark $FWMARK"
            echo "-A XRAY_MARK -m owner --gid-owner $XRAY_GID -j RETURN"
            echo "-A XRAY_MARK -m mark --mark $FWMARK -j RETURN"
            for uid in $XRAY_UID_EXCLUDE_LIST; do
                echo "-A XRAY_MARK -m owner --uid-owner $uid -j RETURN"
            done
            if [ "$network_mode" = "1" ]; then
                echo "-A XRAY_MARK -o rmnet+ -j RETURN"
                echo "-A XRAY_MARK -o ccmni+ -j RETURN"
                echo "-A XRAY_MARK -o pdp+ -j RETURN"
                echo "-A XRAY_MARK -o wwan+ -j RETURN"
                echo "-A XRAY_MARK -j DROP"
            elif [ "$network_mode" = "2" ]; then
                echo "-A XRAY_MARK -o rmnet+ -j DROP"
                echo "-A XRAY_MARK -o ccmni+ -j DROP"
                echo "-A XRAY_MARK -o pdp+ -j DROP"
                echo "-A XRAY_MARK -o wwan+ -j DROP"
                echo "-A XRAY_MARK -j RETURN"
            else
                echo "-A XRAY_MARK -j DROP"
            fi
            echo "-A OUTPUT -j XRAY_MARK"
            echo "-A HOTSPOT_PREROUTING -j DROP"
            echo "-I PREROUTING 1 -j HOTSPOT_PREROUTING"
            echo "COMMIT"
            echo "*filter"
            echo "-I FORWARD 1 -i $TUN_NAME -j ACCEPT"
            echo "-I FORWARD 1 -o $TUN_NAME -j ACCEPT"
            echo ":HOTSPOT_FORWARD - [0:0]"
            echo "-A HOTSPOT_FORWARD -j REJECT --reject-with icmp6-no-route"
            echo "-I FORWARD 1 -j HOTSPOT_FORWARD"
            echo "COMMIT"
        } | "$ip6tables_restore" --noflush -w
    fi
}

# ---------------------------------------------------------------------------
# Fail-closed helpers
#
# install_tun_blackhole: keeps table 100 non-empty. While $TUN_NAME is alive its
# metric-0 default route wins; the instant the tun dies (reload, crash) the
# blackhole takes over, so fwmark-1 packets are dropped instead of falling
# through to `main` and leaking out directly.
#
# hold_traffic / release_traffic: temporary filter-table gate used by
# hard_restart, where the routing rules themselves are torn down. Only loopback
# and xray's own sockets (mark $FWMARK) pass while it is installed.
# ---------------------------------------------------------------------------
install_tun_blackhole() {
    $ip route replace blackhole default metric 4000 table 100 2>/dev/null
    $ip -6 route replace blackhole default metric 4000 table 100 2>/dev/null
}

hold_traffic() {
    local t
    for t in "$iptables" "$ip6tables"; do
        $t -N XRAY_HOLD 2>/dev/null
        $t -F XRAY_HOLD
        $t -A XRAY_HOLD -o lo -j RETURN
        $t -A XRAY_HOLD -m mark --mark $FWMARK -j RETURN
        $t -A XRAY_HOLD -j REJECT
        $t -C OUTPUT  -j XRAY_HOLD 2>/dev/null || $t -I OUTPUT  1 -j XRAY_HOLD
        $t -C FORWARD -j XRAY_HOLD 2>/dev/null || $t -I FORWARD 1 -j XRAY_HOLD
    done
}

release_traffic() {
    local t
    for t in "$iptables" "$ip6tables"; do
        while $t -D OUTPUT  -j XRAY_HOLD 2>/dev/null; do :; done
        while $t -D FORWARD -j XRAY_HOLD 2>/dev/null; do :; done
        $t -F XRAY_HOLD 2>/dev/null
        $t -X XRAY_HOLD 2>/dev/null
    done
}

clear_routing_rules() {
    # The mark rule belongs to Xray's live egress only. Leaving it installed
    # after stop/suspend can hijack netd's mobile-data setup on the next bring-up.
    remove_mark_rule

    # Batch-delete all our IPv4 iptables rules via iptables-restore --noflush -w
    # (only emitting deletes for rules/chains that actually exist so the commit
    # never aborts partway through and finishes in <100ms instead of 5s).
    {
        /system/bin/iptables-save -t mangle 2>/dev/null | awk '
            BEGIN { print "*mangle" }
            /^-A (OUTPUT|PREROUTING|FORWARD) / && (/ -j (XRAY_MARK|HOTSPOT_PREROUTING|HOTSPOT_FORWARD)$/ || / -o xraytun0 .*TCPMSS/) {
                sub(/^-A /, "-D "); print
            }
            /^:(XRAY_MARK|XRAY_UPSTREAM|HOTSPOT_PREROUTING|HOTSPOT_FORWARD) / {
                c = substr($1, 2); chains[c] = 1
            }
            END {
                for (c in chains) { print "-F " c }
                for (c in chains) { print "-X " c }
                print "COMMIT"
            }
        '
        /system/bin/iptables-save -t nat 2>/dev/null | awk '
            BEGIN { print "*nat" }
            /^-A PREROUTING / && /! -i xraytun0 / && /--dport 53 / && /--to-destination 1\.1\.1\.1/ {
                sub(/^-A /, "-D "); print
            }
            END { print "COMMIT" }
        '
        /system/bin/iptables-save -t filter 2>/dev/null | awk '
            BEGIN { print "*filter" }
            /^-A FORWARD / && (/ -i xraytun0 / || / -o xraytun0 /) && / -j ACCEPT$/ {
                sub(/^-A /, "-D "); print
            }
            /^-A OUTPUT / && (/ -d 127\.17\.1\.3\/32 / || / -d 127\.18\.0\.0\/16 /) && /--reject-with tcp-reset/ {
                sub(/^-A /, "-D "); print
            }
            END { print "COMMIT" }
        '
    } | "$iptables_restore" --noflush -w 2>/dev/null || true

    {
        /system/bin/ip6tables-save -t mangle 2>/dev/null | awk '
            BEGIN { print "*mangle" }
            /^-A (OUTPUT|PREROUTING|FORWARD) / && / -j (XRAY_MARK|HOTSPOT_PREROUTING|HOTSPOT_FORWARD)$/ {
                sub(/^-A /, "-D "); print
            }
            /^:(XRAY_MARK|XRAY_UPSTREAM|HOTSPOT_PREROUTING|HOTSPOT_FORWARD) / {
                c = substr($1, 2); chains[c] = 1
            }
            END {
                for (c in chains) { print "-F " c }
                for (c in chains) { print "-X " c }
                print "COMMIT"
            }
        '
        /system/bin/ip6tables-save -t filter 2>/dev/null | awk '
            BEGIN { print "*filter" }
            /^-A FORWARD / && (/ -i xraytun0 / || / -o xraytun0 / || / -j HOTSPOT_FORWARD$/) {
                sub(/^-A /, "-D "); print
            }
            /^:HOTSPOT_FORWARD / { has_hf = 1 }
            END {
                if (has_hf) { print "-F HOTSPOT_FORWARD"; print "-X HOTSPOT_FORWARD" }
                print "COMMIT"
            }
        '
    } | "$ip6tables_restore" --noflush -w 2>/dev/null || true

    # Batch-delete our policy routing rules (1 fork per family instead of 40+)
    $ip rule show 2>/dev/null | awk -F: '
        $1 ~ /^(1010|5000|5010|5020|5025|5026|5030|5031|6000)$/ { print "rule del pref " $1 }
    ' | $ip -batch - 2>/dev/null
    $ip -6 rule show 2>/dev/null | awk -F: '
        $1 ~ /^(1010|5025|5026|5030|5031)$/ { print "rule del pref " $1 }
    ' | $ip -6 -batch - 2>/dev/null
    rm -f "$UPSTREAM_PREFIX_V4_FILE" "$UPSTREAM_PREFIX_V6_FILE"

    # Drop the IPv6 ULA decoy address along with the rest of the rules.
    ula_remove

    # Drop the fail-closed fallback now that no rule references table 100.
    $ip route flush table 100 2>/dev/null
    $ip -6 route flush table 100 2>/dev/null

    # Down the TUN device
    $ip link set dev $TUN_NAME down
    restore_network_sysctls
}

# ===========================================================================
# 8. Command loop
# ===========================================================================

# Launches xray for ENGINE_CFG through openxtun and records what it runs.
# openxtun opens /dev/net/tun, ioctl(TUNSETIFF) into $TUN_NAME, sets
# XRAY_TUN_FD, then execvp's into xray (same pid — exec doesn't change it).
# xray's tun-in inbound reads that fd directly; the interface is
# non-persistent so it lives and dies with this process.
# Extracts the active network's first IPv4 DNS address from dumpsys connectivity
# (e.g. Viettel/Vinaphone carrier DNS or Wi-Fi router DNS). Essential on 0-balance
# cellular SIMs where 1.1.1.1/8.8.8.8 are blocked and only carrier DNS resolves
# zero-rated proxy domains such as www.speedtest.net.
active_interface_dns_v4() {
    local target="$1" dump dns
    dump=$(connectivity_dump_file)
    dns=$(awk -v target="$target" '
        function pick_v4(raw,   n, a, i) {
            gsub(/[[:space:]\/]/, "", raw)
            n = split(raw, a, ",")
            for (i = 1; i <= n; i++) {
                if (a[i] ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ && a[i] !~ /^127\./ && a[i] != "0.0.0.0") {
                    return a[i]
                }
            }
            return ""
        }
        function flush_block() {
            if (!in_block) return
            if (blk_dns != "") {
                if (active_id != "" && blk_id == active_id) best = blk_dns
                else if (target != "" && blk_iface == target && fallback == "") fallback = blk_dns
            }
            in_block = 0; blk_id = ""; blk_iface = ""; blk_dns = ""
        }
        /^Active default network: [0-9]+$/ { active_id = $4; next }
        /NetworkAgentInfo\{network\{[0-9]+\}/ {
            flush_block()
            in_block = 1
            tmp = $0
            sub(/.*NetworkAgentInfo\{network\{/, "", tmp)
            sub(/\}.*/, "", tmp)
            blk_id = tmp
        }
        in_block {
            if (blk_iface == "" && index($0, "InterfaceName: ")) {
                v = substr($0, index($0, "InterfaceName: ") + 15)
                sub(/[[:space:],}\]].*/, "", v)
                blk_iface = v
            }
            if (blk_dns == "" && index($0, "DnsAddresses: [")) {
                v = substr($0, index($0, "DnsAddresses: [") + 15)
                sub(/\].*/, "", v)
                blk_dns = pick_v4(v)
            }
        }
        END {
            flush_block()
            if (best != "") print best
            else if (fallback != "") print fallback
        }
    ' "$dump" 2>/dev/null | head -n 1)
    if [ -z "$dns" ]; then
        dns=$(/system/bin/getprop net.dns1 2>/dev/null | tr -d '\r\n ')
        case "$dns" in
            127.*|0.*|''|*[!0-9.]*) dns="" ;;
        esac
    fi
    [ -n "$dns" ] && printf '%s\n' "$dns"
}

# Writes $RUNTIME_CONFIG_FILE from $ENGINE_CFG with the active interface's live
# carrier/Wi-Fi DNS plugged into outbound-dns-1 ("localdns" or legacy "1.1.1.1").
prepare_runtime_config() {
    local active dns tun_mtu
    active=$(get_active_interface 2>/dev/null || true)
    dns=$(active_interface_dns_v4 "$active" 2>/dev/null || true)
    tun_mtu=$(effective_tun_mtu)
    [ -n "$dns" ] && log "runtime outbound DNS: $dns (${active:-auto}, tun_mtu=$tun_mtu)"
    awk -v dns="$dns" -v mtu="$tun_mtu" '
        /"id"[[:space:]]*:[[:space:]]*"outbound-dns-1"/ { in_ob1 = 1 }
        in_ob1 && dns != "" && /"address"[[:space:]]*:[[:space:]]*"(localdns|1\.1\.1\.1)"/ {
            sub(/"(localdns|1\.1\.1\.1)"/, "\"" dns "\"")
            in_ob1 = 0
        }
        /\}/ { in_ob1 = 0 }
        {
            if (dns != "") gsub(/"address"[[:space:]]*:[[:space:]]*"localdns"/, "\"address\": \"" dns "\"")
            gsub(/"mtu"[[:space:]]*:[[:space:]]*8500/, "\"mtu\": " mtu)
            print
        }
    ' "$ENGINE_CFG" > "$RUNTIME_CONFIG_FILE.tmp" \
        && chmod 600 "$RUNTIME_CONFIG_FILE.tmp" 2>/dev/null \
        && mv -f "$RUNTIME_CONFIG_FILE.tmp" "$RUNTIME_CONFIG_FILE"
}

launch_xray() {
    local bb cfg_path
    # Keep FakeDNS domain<->IP maps across Xray restarts (lives in tmpfs $RUN_DIR,
    # so it clears automatically on reboot).
    touch "$FAKEDNS_MAPS_FILE" 2>/dev/null && chmod 600 "$FAKEDNS_MAPS_FILE" 2>/dev/null
    if prepare_runtime_config; then
        cfg_path="$RUNTIME_CONFIG_FILE"
    else
        cfg_path="$ENGINE_CFG"
    fi
    bb=$(find_busybox)
    if [ -n "$bb" ] && "$bb" setuidgid "0:$XRAY_GID" true 2>/dev/null; then
        MV_FAKEDNS_MAPS_FD=8 "$bb" setuidgid "0:$XRAY_GID" \
            "$BINDIR/xhuskydg_helper" openxtun "$TUN_NAME" "$BINDIR/xray" run -c "$cfg_path" \
            </dev/null >"$XRAY_LOG" 2>&1 8<>"$FAKEDNS_MAPS_FILE" &
    else
        MV_FAKEDNS_MAPS_FD=8 "$BINDIR/xhuskydg_helper" openxtun "$TUN_NAME" "$BINDIR/xray" run -c "$cfg_path" \
            </dev/null >"$XRAY_LOG" 2>&1 8<>"$FAKEDNS_MAPS_FILE" &
    fi
    XRAY_PID=$!
    echo "$XRAY_PID" > "$PIDFILE"
    engine_target_string > "$ENGINE_TARGET_FILE"
}

# Puts the engine into the "wanted but waiting" state: the user (or the
# trigger) wants it on, the active network does not allow it right now.
pause_engine() {
    if is_proc_running "xray"; then
        stop_xray true
    else
        touch "$ENABLED_FLAG" "$NETWORK_PAUSED_FLAG"
        remove_mark_rule
    fi
}

start_xray() {
    local skip_probe="${1:-false}"
    if ! resolve_engine_target; then
        if is_proc_running "xray"; then
            log "active network is outside the trigger rules; pausing"
        else
            log "proxy paused: no usable network or no trigger rule allows the active network"
        fi
        pause_engine
        return 0
    fi
    if [ ! -s "$ENGINE_CFG" ]; then
        log "refusing to start: ${ENGINE_CFG##*/} missing or empty"
        return 1
    fi

    if is_proc_running "xray"; then
        if [ "$(cat "$ENGINE_TARGET_FILE" 2>/dev/null)" = "$(engine_target_string)" ]; then
            touch "$ENABLED_FLAG"
            rm -f "$NETWORK_PAUSED_FLAG"
            log "xray already running (pid $XRAY_PID)"
            return 0
        fi
        switch_engine_target
        return 0
    fi

    # Keep the user's intent across a Wi-Fi/mobile handover, but only launch
    # once the selected network can reach the proxy (see proxy_target_ready).
    : "$skip_probe"
    rm -f "$NETWORK_PAUSED_FLAG"

    "$MODDIR/bin/xhuskydg_helper" logservice flush -c "$LOG_CTRL"
    launch_xray
    if [ -n "$ENGINE_RULE" ]; then
        log "xray (via openxtun, tun=$TUN_NAME) started with pid $XRAY_PID for trigger rule $ENGINE_RULE (${ENGINE_CFG##*/})"
    else
        log "xray (via openxtun, tun=$TUN_NAME) started with pid $XRAY_PID"
    fi

    mount_proc_with_name "$XRAY_PID" "xray"
    apply_routing_rules
    # The upstream interface setting is saved together with the settings that
    # force a full restart, and the monitor only reacts to route events, so
    # re-pin the fwmark rule here.
    if ! refresh_mark_rule; then
        log "upstream route disappeared during start; pausing proxy"
        stop_xray true
        return 0
    fi
    start_apps_monitor
    touch "$ENABLED_FLAG"
    return 0
}

# The running engine no longer matches the rule chosen for the active network
# (ENGINE_* already resolved). Only the config differs: swap the xray process.
# The network mode differs too: the routing rules depend on it, so rebuild
# everything with non-xray traffic held.
switch_engine_target() {
    local running running_mode
    running=$(cat "$ENGINE_TARGET_FILE" 2>/dev/null)
    running_mode=$(printf '%s' "$running" | cut -d'|' -f2)
    log "trigger target changed: ${running:-none} -> $(engine_target_string)"
    if [ "$running_mode" = "$ENGINE_MODE" ]; then
        restart_xray
        return 0
    fi
    hold_traffic
    stop_xray true
    start_xray || log "trigger switch: start failed"
    release_traffic
}

stop_xray() {
    local preserve_enabled="${1:-false}"
    stop_apps_monitor
    clear_routing_rules 2>/dev/null

    # Kill by tracked PID, then fall back to the pid file. The fallback covers
    # the case where an earlier build lost track of the process and left it
    # running with the routing rules applied.
    if [ "$XRAY_PID" -gt 0 ] 2>/dev/null; then
        kill -9 "$XRAY_PID" 2>/dev/null
    fi
    if [ -f "$PIDFILE" ]; then
        local stale
        stale=$(cat "$PIDFILE" 2>/dev/null)
        if [ -n "$stale" ] && [ "$stale" != "$XRAY_PID" ]; then
            log "killing untracked xray pid $stale from pidfile"
            kill -9 "$stale" 2>/dev/null
        fi
        rm -f "$PIDFILE"
    fi
    XRAY_PID=0
    umount_proc_with_name "xray"
    rm -f "$ENGINE_TARGET_FILE"
    if [ "$preserve_enabled" = true ]; then
        touch "$ENABLED_FLAG" "$NETWORK_PAUSED_FLAG"
    else
        rm -f "$ENABLED_FLAG" "$NETWORK_PAUSED_FLAG"
        cancel_target_probe
    fi
    log "xray stopped"
    # Save output from the last run to the log file for later retrieval by the UI.
    "$MODDIR/bin/xhuskydg_helper" logservice read -c "$LOG_CTRL" -o "$XRAY_LOG_FILE"
    "$MODDIR/bin/xhuskydg_helper" logservice flush -c "$LOG_CTRL"
    return 0
}

# Swaps the running xray process for a fresh one reading the newly written
# config, WITHOUT touching iptables/policy routing. Used for "config changed
# while running" (new node selected, node edited, Xray-level routing rules
# edited, or a trigger rule switching to another node on the same kind of
# network) — none of those touch anything apply_routing_rules reads, so
# tearing the rules down and rebuilding them on every node switch was pure
# overhead and a brief window with no marking/forwarding rules at all.
# Advanced-settings saves that actually change those fields still go through
# the full stop+start path so the rules get rebuilt.
restart_xray() {
    if ! resolve_engine_target; then
        log "reload skipped: no usable network or no trigger rule allows the active network"
        pause_engine
        return 0
    fi
    if [ ! -s "$ENGINE_CFG" ]; then
        log "refusing to reload: ${ENGINE_CFG##*/} missing or empty"
        return 1
    fi
    # Nothing to swap: a reload must never launch xray without its routing
    # rules. Start it properly instead.
    if ! is_proc_running "xray"; then
        start_xray
        return $?
    fi
    # A different network mode needs the routing rules rebuilt.
    if [ "$(cut -d'|' -f2 < "$ENGINE_TARGET_FILE" 2>/dev/null)" != "$ENGINE_MODE" ]; then
        switch_engine_target
        return 0
    fi

    # Fail closed while the tun is gone (see install_tun_blackhole).
    install_tun_blackhole

    if [ "$XRAY_PID" -gt 0 ] 2>/dev/null; then
        kill -9 "$XRAY_PID" 2>/dev/null
    fi
    if [ -f "$PIDFILE" ]; then
        local stale
        stale=$(cat "$PIDFILE" 2>/dev/null)
        if [ -n "$stale" ] && [ "$stale" != "$XRAY_PID" ]; then
            log "killing untracked xray pid $stale from pidfile"
            kill -9 "$stale" 2>/dev/null
        fi
    fi
    umount_proc_with_name "xray"
    "$MODDIR/bin/xhuskydg_helper" logservice read -c "$LOG_CTRL" -o "$XRAY_LOG_FILE"
    "$MODDIR/bin/xhuskydg_helper" logservice flush -c "$LOG_CTRL"
    XRAY_PID=0

    # Must go through openxtun here too: a bare xray relaunch has no
    # XRAY_TUN_FD, so tun-in would come up with no fd at all. And because
    # $TUN_NAME is non-persistent, openxtun creates a brand-new netdevice
    # instance every time — the old one's address/UP-state/table-100 default
    # route died with the previous process, so configure_tun_iface() below
    # is required even though iptables/ip-rule state is intentionally left
    # untouched.
    launch_xray
    log "xray reloaded with pid $XRAY_PID (${ENGINE_CFG##*/}, tun=$TUN_NAME re-created, iptables/ip-rule left untouched)"

    mount_proc_with_name "$XRAY_PID" "xray"
    if ! configure_tun_iface; then
        return 1
    fi
    rm -f "$NETWORK_PAUSED_FLAG"
    touch "$ENABLED_FLAG"
    return 0
}

# Sends network_sync after <seconds>. At most one timer is pending.
schedule_network_sync() {
    local pid
    pid=$(cat "$TRIGGER_TIMER_FILE" 2>/dev/null)
    if [ "$pid" -gt 0 ] 2>/dev/null && [ -d "/proc/$pid" ]; then
        return 0
    fi
    (
        sleep "$1"
        rm -f "$TRIGGER_TIMER_FILE"
        [ -p "$PIPE_FILE" ] && timeout 5 sh -c "printf '%s\\n' network_sync > '$PIPE_FILE'"
    ) </dev/null >/dev/null 2>&1 &
    echo "$!" > "$TRIGGER_TIMER_FILE"
}

# trigger_decision_ready <desired>: 0 when <desired> may be acted on now.
# The decision already in force is always ready (acting on it is idempotent);
# a new one must be seen unchanged for TRIGGER_SETTLE_SECONDS first.
trigger_decision_ready() {
    local desired="$1" now since pending
    if [ "$(cat "$TRIGGER_DECISION_FILE" 2>/dev/null)" = "$desired" ]; then
        rm -f "$TRIGGER_SETTLE_FILE"
        return 0
    fi
    now=$(date +%s)
    if [ -s "$TRIGGER_SETTLE_FILE" ]; then
        since=$(cut -d'|' -f1 < "$TRIGGER_SETTLE_FILE" 2>/dev/null)
        pending=$(cut -d'|' -f2- < "$TRIGGER_SETTLE_FILE" 2>/dev/null)
        if [ "$pending" = "$desired" ] && [ "$since" -le "$now" ] 2>/dev/null \
            && [ $((now - since)) -ge "$TRIGGER_SETTLE_SECONDS" ]; then
            rm -f "$TRIGGER_SETTLE_FILE"
            printf '%s\n' "$desired" > "$TRIGGER_DECISION_FILE"
            return 0
        fi
        [ "$pending" = "$desired" ] || printf '%s|%s\n' "$now" "$desired" > "$TRIGGER_SETTLE_FILE"
    else
        printf '%s|%s\n' "$now" "$desired" > "$TRIGGER_SETTLE_FILE"
    fi
    schedule_network_sync "$TRIGGER_SETTLE_SECONDS"
    return 1
}

# Explicit commands (Start, settings save) act at once; remember what they
# chose so the next network_sync does not wait to settle on the same thing.
record_trigger_decision() {
    rm -f "$TRIGGER_SETTLE_FILE"
    if resolve_engine_target; then
        engine_target_string > "$TRIGGER_DECISION_FILE"
    else
        printf 'none\n' > "$TRIGGER_DECISION_FILE"
    fi
}

ensure_iface_monitor() {
    local force="${1:-false}"
    if [ "$force" != true ] && [ "$IFACE_MONITOR_PID" -gt 0 ] 2>/dev/null         && [ -d "/proc/$IFACE_MONITOR_PID" ]; then
        return 0
    fi
    stop_iface_monitor
    monitor_net_interfaces &
    IFACE_MONITOR_PID=$!
    mount_proc_with_name "$IFACE_MONITOR_PID" "monitor_net_interfaces"
    log "interface monitor running with pid $IFACE_MONITOR_PID"
}

do_job() {
    local content="$1" desired active_now
    case "$content" in
        wait|latency_heartbeat|start_monitor_latency|stop_monitor_latency) ;;
        *) invalidate_connectivity_cache ;;
    esac
    case "$content" in
        wait)
            return 0
            ;;
        ack:*)
            local ack_id="${content#ack:}"
            case "$ack_id" in
                ''|*[!0-9]*) ;;
                *)
                    if [ -p "$RUN_DIR/ack.$ack_id" ]; then
                        timeout 2 sh -c "printf 'ok\n' > '$RUN_DIR/ack.$ack_id'" 2>/dev/null || true
                    fi
                    ;;
            esac
            return 0
            ;;
        apply_cur_iface)
            log "re-applying mark rule"
            refresh_mark_rule
            return 0
            ;;
        network_sync)
            if network_trigger_enabled; then
                # A manual Stop suppresses the passive trigger until the user
                # explicitly starts it or saves the Trigger section again.
                [ -f "$TRIGGER_SUPPRESSED_FLAG" ] && return 0
                if resolve_engine_target; then
                    desired=$(engine_target_string)
                else
                    desired=none
                    case "$ENGINE_FAIL_REASON" in
                        no_usable_route:*)
                            log "trigger: waiting for default route ($ENGINE_FAIL_REASON); re-checking in 2s"
                            schedule_network_sync 2
                            ;;
                        no_active_iface)
                            if [ "$(cat "$TRIGGER_DECISION_FILE" 2>/dev/null)" != "none" ]; then
                                schedule_network_sync 2
                            fi
                            ;;
                        no_matching_rule:*)
                            active_now=${ENGINE_FAIL_REASON#no_matching_rule:}
                            if is_mobile_data_iface "$active_now"; then
                                log "trigger: mobile iface $active_now (subId=$(mobile_iface_sub_id "$active_now")) did not match any start rule"
                            fi
                            ;;
                    esac
                fi
                # Wait for a new decision to hold before stopping/rebuilding
                # anything (a timer re-runs network_sync when it has settled).
                trigger_decision_ready "$desired" || return 0
                if [ "$desired" != none ]; then
                    touch "$ENABLED_FLAG"
                    if ! is_proc_running "xray"; then
                        if [ -n "$ENGINE_RULE" ]; then
                            log "trigger rule $ENGINE_RULE matches the active network; starting engine"
                        else
                            log "manual start active; starting engine"
                        fi
                        start_xray
                    elif [ "$(cat "$ENGINE_TARGET_FILE" 2>/dev/null)" != "$(engine_target_string)" ]; then
                        switch_engine_target
                    else
                        rm -f "$NETWORK_PAUSED_FLAG"
                    fi
                else
                    if is_proc_running "xray"; then
                        log "no trigger rule starts the engine on the active network; stopping engine"
                        stop_xray false
                    else
                        rm -f "$ENABLED_FLAG" "$NETWORK_PAUSED_FLAG"
                        cancel_target_probe
                        remove_mark_rule
                    fi
                fi
            elif [ -f "$ENABLED_FLAG" ]; then
                if network_mode_allows_active; then
                    if is_proc_running "xray"; then
                        # The interface monitor already re-pins on an
                        # upstream change. Avoid deleting/re-adding the rule
                        # for every route event; that feedback loop can keep
                        # netd busy during a cellular handover.
                        if [ -f "$NETWORK_PAUSED_FLAG" ]; then
                            rm -f "$NETWORK_PAUSED_FLAG"
                            refresh_mark_rule
                        fi
                    else
                        log "network is usable again; resuming engine"
                        start_xray
                    fi
                elif is_proc_running "xray"; then
                    log "no usable network; pausing engine"
                    stop_xray true
                else
                    touch "$NETWORK_PAUSED_FLAG"
                    remove_mark_rule
                fi
            fi
            return 0
            ;;
        trigger_apply)
            # Trigger rules or the trigger switch were just saved: re-arm and
            # act on the active network right away (no settling for an
            # explicit user action).
            ensure_iface_monitor false
            rm -f "$TRIGGER_SUPPRESSED_FLAG" "$MANUAL_START_FLAG"
            refresh_trigger_state
            network_trigger_enabled || return 0
            record_trigger_decision
            do_job network_sync
            return 0
            ;;
        trigger_info)
            ensure_iface_monitor false
            refresh_trigger_state
            write_trigger_info
            return 0
            ;;
        start)
            rm -f "$TRIGGER_SUPPRESSED_FLAG"
            refresh_trigger_state
            record_trigger_decision
            start_xray
            return 0
            ;;
        force_start)
            # Dashboard Start: (re)start with the Dashboard's freshly written
            # config even when passive trigger rules don't match this network;
            # the next network change hands control back to the trigger.
            rm -f "$TRIGGER_SUPPRESSED_FLAG" "$MANUAL_START_FLAG"
            refresh_trigger_state
            if active_now=$(get_active_interface); then
                printf '%s
' "$active_now" > "$MANUAL_START_FLAG"
            fi
            record_trigger_decision
            touch "$ENABLED_FLAG"
            hold_traffic
            if is_proc_running "xray"; then
                stop_xray true
            else
                clear_routing_rules
            fi
            start_xray true || log "force_start: start failed"
            release_traffic
            return 0
            ;;
        stop)
            touch "$TRIGGER_SUPPRESSED_FLAG"
            refresh_trigger_state
            rm -f "$TRIGGER_DECISION_FILE" "$TRIGGER_SETTLE_FILE" "$MANUAL_START_FLAG"
            stop_xray
            return 0
            ;;
        arm_trigger)
            rm -f "$TRIGGER_SUPPRESSED_FLAG" "$TRIGGER_DECISION_FILE" "$TRIGGER_SETTLE_FILE" "$MANUAL_START_FLAG"
            refresh_trigger_state
            if network_trigger_enabled; then
                touch "$ENABLED_FLAG"
            fi
            return 0
            ;;
        disarm_trigger)
            # Turning the trigger off leaves the engine as it is: a running
            # engine keeps running as a manual session, a stopped one stays
            # stopped. Stop remains the explicit way to turn it off.
            rm -f "$TRIGGER_SUPPRESSED_FLAG" "$TRIGGER_DECISION_FILE" "$TRIGGER_SETTLE_FILE" "$MANUAL_START_FLAG"
            refresh_trigger_state
            if ! is_proc_running "xray"; then
                rm -f "$ENABLED_FLAG" "$NETWORK_PAUSED_FLAG"
                cancel_target_probe
            fi
            return 0
            ;;
        reload_config)
            restart_xray
            return 0
            ;;
        hard_restart)
            # Full stop+start (rules rebuilt) with all non-xray traffic held
            # for the whole window, so nothing leaks while rules are down.
            # Settings saves use this: a stopped engine stays stopped.
            local restart_enabled=false
            refresh_trigger_state
            [ -f "$ENABLED_FLAG" ] && restart_enabled=true
            is_proc_running "xray" && restart_enabled=true
            if network_trigger_enabled && [ ! -f "$TRIGGER_SUPPRESSED_FLAG" ]; then
                restart_enabled=true
            fi
            hold_traffic
            if [ "$restart_enabled" = true ]; then
                record_trigger_decision
                # Preserve the user's enabled intent if the current network
                # temporarily pauses the engine during a handover.
                stop_xray true
                start_xray || log "hard_restart: start failed"
            else
                stop_xray false
            fi
            release_traffic
            return 0
            ;;
        start_monitor)
            ensure_iface_monitor true
            return 0
            ;;
        stop_monitor)
            stop_iface_monitor
            log "interface monitor stopped"
            return 0
            ;;
        start_monitor_apps)
            start_apps_monitor
            return 0
            ;;
        stop_monitor_apps)
            stop_apps_monitor
            log "apps monitor stopped"
            return 0
            ;;
        start_monitor_latency)
            # Re-opening the Latency tab (or the WebUI resuming) used to kill
            # and respawn the probe every time. Keep a live one and just
            # refresh its heartbeat.
            if [ "$LATENCY_MONITOR_PID" -gt 0 ] 2>/dev/null \
                && [ -d "/proc/$LATENCY_MONITOR_PID" ] && [ -f "$TIME_RES_FILE" ]; then
                date +%s > "$LATENCY_HB_FILE.tmp" && mv -f "$LATENCY_HB_FILE.tmp" "$LATENCY_HB_FILE"
                return 0
            fi
            stop_latency_monitor
            monitor_network_latency &
            LATENCY_MONITOR_PID=$!
            mount_proc_with_name "$LATENCY_MONITOR_PID" "monitor_network_latency"
            log "latency monitor running with pid $LATENCY_MONITOR_PID"
            return 0
            ;;
        stop_monitor_latency)
            stop_latency_monitor
            log "latency monitor stopped"
            return 0
            ;;
        latency_heartbeat)
            # Refreshed by the UI while its Latency tab is open; the probe
            # loop exits on its own once these stop arriving.
            [ -f "$LATENCY_HB_FILE" ] && { date +%s > "$LATENCY_HB_FILE.tmp" && mv -f "$LATENCY_HB_FILE.tmp" "$LATENCY_HB_FILE"; }
            return 0
            ;;
        reset_mobile_network)
            local cur_iface
            if cur_iface=$(get_active_interface); then
                ip_hunt_reset
                check_ip_hunter "$cur_iface"
            fi
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

# Control loop. Keeps the FIFO open O_RDWR on fd 7 across iterations so
# concurrent writers (boot sequencer, interface monitor, proxy_control.sh)
# never lose buffered lines when a previous read closes the FIFO, while still
# blocking in kernel pipe_read with zero wakeups when idle.
{
exec 7<>"$PIPE_FILE"
touch "$RUN_DIR/control_ack"
refresh_trigger_state
while read -r line <&7; do
    if [ -n "$line" ]; then
        if ! do_job "$line"; then
            log "unknown command: $line"
        fi
    fi
done
} &
CONTROL_LOOP_PID=$!
echo "$CONTROL_LOOP_PID" > "$RUN_DIR/control_loop.pid"

# ===========================================================================
# 9. Boot sequencer
# ===========================================================================

{
# Wait for netd to publish the routing table map.
boot_wait=0
while [ ! -f /data/misc/net/rt_tables ] && [ "$boot_wait" -lt 300 ]; do
    sleep 1
    boot_wait=$((boot_wait + 1))
done
if [ ! -f /data/misc/net/rt_tables ]; then
    log "rt_tables never appeared after ${boot_wait}s; continuing anyway"
fi

ensure_exclude_app_chain
# Clear a stale gate if the loop died mid hard_restart on a previous run.
release_traffic

echo "start_monitor" > "$PIPE_FILE"

boot_wait=0
until [ "$(getprop sys.boot_completed)" = "1" ] || [ "$boot_wait" -ge 600 ]; do
    sleep 1
    boot_wait=$((boot_wait + 1))
done
sleep 5

if [ ! -e /dev/net/tun ]; then
    mkdir -p /dev/net
    mknod /dev/net/tun c 10 200
    # 0600: only root needs this. It used to be 0666, which is wider than
    # anything on the device requires.
    chmod 600 /dev/net/tun
fi

# $TUN_NAME is no longer a standalone boot-time service (that was
# hev-socks5-tunnel). It's now created by openxtun as part of start_xray /
# restart_xray, tied to xray's own process lifetime — see configure_tun_iface().

# Resume the previous session only if the user actually left the engine
# running. This used to key off the mere existence of $CONFIG_NAME, so a
# config that had been explicitly stopped still came back at boot.
touch "$BOOT_DONE_FLAG"
if network_trigger_enabled && [ ! -f "$TRIGGER_SUPPRESSED_FLAG" ]; then
    # The passive trigger owns the first start: it picks the rule (and the
    # config) for whatever network is active now.
    log "passive trigger armed; reconciling with the active network"
    echo "network_sync" > "$PIPE_FILE"
    echo "wait"         > "$PIPE_FILE"
elif [ -s "$DATADIR/$CONFIG_NAME" ] && [ -f "$ENABLED_FLAG" ] \
    && [ ! -f "$TRIGGER_SUPPRESSED_FLAG" ]; then
    log "restoring previous session"
    echo "start" > "$PIPE_FILE"
    echo "wait"  > "$PIPE_FILE"
fi

log "boot sequence complete"
} &
