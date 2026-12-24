#!/system/bin/sh
#
# Magic V2Ray — control front-end.
#
# Thin client that pushes commands into service.sh's control FIFO. Invoked by
# the WebUI (through the root exec bridge) and by action.sh.
#
# Contract with the WebUI: `status` prints exactly one word on stdout
# (running / crashed / stopped) and encodes the same in its exit code.
# Nothing else may write to stdout.

MODDIR=${0%/*}
DATADIR="/data/adb/magic_v2ray"
STUB_DIR=/dev/sysctl_stubs
RUN_DIR="$STUB_DIR/run"

XRAY_PROC="$STUB_DIR/proc/xray"
PIPE_FILE="$RUN_DIR/control.pipe"
CONTROL_LOOP_PID_FILE="$RUN_DIR/control_loop.pid"
LOG_FILE="$DATADIR/proxy_control.log"

# Diagnostics go to a log file on stderr's channel only.
#
# The previous form was `set -x >"$LOG_FILE" 2>&1`, where the redirection
# applied to the `set` builtin itself and was discarded — so nothing was ever
# logged, while xtrace stayed on for the whole script and sprayed the trace
# into the caller's stderr on every UI action. Note we must NOT redirect
# stdout here: the WebUI parses it.
exec 2>>"$LOG_FILE"
if [ "$(sed -n 's/^debug=//p' "$MODDIR/module.prop" 2>/dev/null | head -n 1)" = "1" ]; then
    set -x
fi

# --- FIFO plumbing ---------------------------------------------------------

# True if service.sh's control loop is alive and the FIFO exists. Without this
# check a write to the FIFO blocks forever waiting for a reader that will
# never come, and the WebUI's exec bridge has no timeout — the UI would sit on
# its loading overlay until the manager app was force-stopped.
control_loop_alive() {
    [ -p "$PIPE_FILE" ] || return 1
    local pid
    pid=$(cat "$CONTROL_LOOP_PID_FILE" 2>/dev/null)
    [ -n "$pid" ] || return 1
    [ -d "/proc/$pid" ] || return 1
    return 0
}

# If service.sh is not running (e.g. module flashed without a reboot, or
# killed by another build), start it on demand and wait up to 5 s for its FIFO.
ensure_service_running() {
    local tries=0 start_lock="$DATADIR/service_start.lock"
    control_loop_alive && return 0
    [ -r "$MODDIR/service.sh" ] || return 1
    # Only one caller spawns service.sh; concurrent callers just wait for its FIFO.
    if mkdir "$start_lock" 2>/dev/null; then
        nohup /system/bin/sh "$MODDIR/service.sh" </dev/null >/dev/null 2>&1 &
        while [ "$tries" -lt 40 ]; do
            sleep 0.25
            if control_loop_alive; then
                rmdir "$start_lock" 2>/dev/null || true
                return 0
            fi
            tries=$((tries + 1))
        done
        rmdir "$start_lock" 2>/dev/null || true
        return 1
    fi
    while [ "$tries" -lt 40 ]; do
        sleep 0.25
        control_loop_alive && return 0
        tries=$((tries + 1))
    done
    # Stale start lock if still not alive
    rmdir "$start_lock" 2>/dev/null || true
    control_loop_alive
}

# Sends one command. Bounded by `timeout` as a second line of defence in case
# the loop dies between the liveness check and the write.
send_cmd() {
    local cmd="$1"
    if ! control_loop_alive; then
        if ! ensure_service_running; then
            echo "service is not running; reboot to recover" >&2
            return 1
        fi
    fi
    if ! timeout 20 sh -c "echo '$cmd' > '$PIPE_FILE'"; then
        echo "timed out sending '$cmd' to the service" >&2
        return 1
    fi
    return 0
}

# Synchronous barrier using a per-call reply FIFO (`ack:$$`). Because
# service.sh keeps control.pipe open O_RDWR so concurrent commands are never
# dropped, an explicit ack guarantees the command before it has finished.
send_cmd_sync() {
    local ack_fifo="$RUN_DIR/ack.$$" rc=0
    send_cmd "$1" || return 1
    rm -f "$ack_fifo" 2>/dev/null
    if [ -f "$RUN_DIR/control_ack" ] && mkfifo "$ack_fifo" 2>/dev/null; then
        chmod 600 "$ack_fifo" 2>/dev/null
        if send_cmd "ack:$$"; then
            timeout 20 head -n 1 "$ack_fifo" >/dev/null 2>&1 || rc=1
        else
            rc=1
        fi
        rm -f "$ack_fifo" 2>/dev/null
        return "$rc"
    fi
    send_cmd "wait" || return 1
    return 0
}

# --- Commands --------------------------------------------------------------

get_status() {
    if [ -d "$XRAY_PROC" ]; then
        if [ -e "$XRAY_PROC/exe" ]; then
            echo "running"
            return 0
        fi
        # Some Android kernels reject the service's /proc bind mount even for
        # root. Fall back to the pid file so the UI cannot start duplicate
        # Xray processes while the real engine is already alive.
        if [ -f "$RUN_DIR/xray.pid" ]; then
            local pid cmdline
            pid=$(cat "$RUN_DIR/xray.pid" 2>/dev/null)
            if [ "$pid" -gt 0 ] 2>/dev/null && [ -d "/proc/$pid" ]; then
                cmdline=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null)
                case "$cmdline" in
                    *"/magic_v2ray/bin/xray"*)
                        echo "running"
                        return 0
                        ;;
                esac
            fi
        fi
        # Tracked but gone: the process crashed or exited unexpectedly and its
        # bind mount has not been torn down yet.
        echo "crashed"
        return 2
    fi
    echo "stopped"
    return 1
}

start_proxy() {
    if get_status >/dev/null; then
        echo "running"
        return 0
    fi
    if [ ! -s "$DATADIR/config.v2.json" ]; then
        echo "no config" >&2
        return 1
    fi
    send_cmd_sync "start" || return 1
    echo "started"
}

stop_proxy() {
    # NOTE: config.v2.json is deliberately NOT deleted here any more. Boot-time
    # resume now keys off the separate `enabled` marker that service.sh
    # manages, so stopping the engine no longer destroys the user's selected
    # node — which previously made "stop then start" impossible from
    # action.sh without reopening the WebUI.
    send_cmd_sync "stop" || return 1
    echo "stopped"
}

# Swaps the xray process for one reading the freshly-written config.v2.json
# without clearing/reapplying iptables rules. For node switches / node edits
# / Xray-level routing-rule edits while running, where nothing that
# apply_routing_rules reads has changed — full `restart` would tear the
# marking/forwarding rules down and rebuild them for no reason (and leave a
# short window with no rules at all). Requires xray to already be running;
# callers are expected to check `status` first.
reload_proxy() {
    send_cmd_sync "reload_config" || return 1
    echo "reloaded"
}

case "$1" in
    start)   start_proxy ;;
    stop)    stop_proxy ;;
    restart) send_cmd_sync "hard_restart" && echo "restarted" ;;
    # Dashboard Start: unlike `restart` (used by settings saves, which keeps a
    # stopped engine stopped) this always (re)starts the engine.
    force_start) send_cmd_sync "force_start" && echo "started" ;;
    arm_trigger) send_cmd_sync "arm_trigger" && echo "trigger armed" ;;
    disarm_trigger) send_cmd_sync "disarm_trigger" && echo "trigger disarmed" ;;
    # Re-evaluate the trigger rules against the active network now.
    trigger_sync) send_cmd_sync "network_sync" && echo "trigger synced" ;;
    # Rules were saved: re-arm and apply them to the active network now.
    trigger_apply) send_cmd_sync "trigger_apply" && echo "trigger applied" ;;
    # key=value snapshot of the active network and the matching rule.
    trigger_info)
        send_cmd_sync "trigger_info" || exit 1
        cat "$RUN_DIR/trigger_info" 2>/dev/null
        ;;
    reload)  reload_proxy ;;
    status)  get_status ;;
    reapply) send_cmd_sync "apply_cur_iface" ;;
    start_monitor)          send_cmd_sync "start_monitor" ;;
    stop_monitor)           send_cmd_sync "stop_monitor" ;;
    start_monitor_latency)  send_cmd_sync "start_monitor_latency" ;;
    stop_monitor_latency)   send_cmd_sync "stop_monitor_latency" ;;
    latency_heartbeat)      send_cmd "latency_heartbeat" ;;
    reset_mobile_network)   send_cmd_sync "reset_mobile_network" ;;
    *)
        echo "usage: $0 {start|force_start|stop|restart|reload|status|reapply|arm_trigger|disarm_trigger|trigger_sync|trigger_apply|trigger_info|start_monitor|stop_monitor|start_monitor_latency|stop_monitor_latency|latency_heartbeat|reset_mobile_network}" >&2
        exit 2
        ;;
esac
