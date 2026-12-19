#!/system/bin/sh
# Supervisor and UID-based policy router for running an edge sensor on rooted Android
# inside a Debian/Linux chroot without Docker.
#
# Routing model for dedicated UID (default: 2990):
#   pref 10499: control-plane hosts (HUB_HOSTS) -> wlan0 (optional, for cellular ISPs
#               that throttle or block direct TLS to the collector hub)
#   pref 10500: all other traffic from UID      -> active cellular table (ccmni*/rmnet*)
#   pref 10501: fallback IPv4/IPv6              -> unreachable (kill-switch against Wi-Fi leak)
#
# All probe cores are launched as a renamed binary (edge-core) under the unprivileged UID
# so existing system or monitoring processes on the phone cannot collide with it.

UID_S="${SENSOR_UID:-2990}"
ROOT="${CHROOT_DIR:-/data/linux-chroot}"
HUB_URLS="${HUB_URLS:-https://hub1.example.com,https://hub2.example.com}"
HUB_HOSTS="${HUB_HOSTS:-hub1.example.com hub2.example.com}"
SPLIT_CONTROL_VIA_WIFI="${SPLIT_CONTROL_VIA_WIFI:-1}"
LOG="/data/local/tmp/edge-sensor-keeper.log"
PIDFILE="/data/local/tmp/edge-sensor-keeper.pid"
RT="/data/misc/net/rt_tables"

pid=$(cat "$PIDFILE" 2>/dev/null)
if [ -n "$pid" ] && [ "$pid" != "$$" ] && tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | grep -q edge-sensor-keeper; then
    exit 0
fi
echo $$ > "$PIDFILE"

log() {
    echo "$(date '+%m-%d %H:%M:%S') $*" >> "$LOG"
    if [ "$(wc -l < "$LOG" 2>/dev/null || echo 0)" -gt 400 ]; then
        tail -150 "$LOG" > "$LOG.t" && mv "$LOG.t" "$LOG"
    fi
}

start_agent() {
    for m in proc dev sys; do
        mkdir -p "$ROOT/$m"
        grep -Fq " $ROOT/$m " /proc/mounts || mount --bind "/$m" "$ROOT/$m" 2>/dev/null
    done
    chroot "$ROOT" /usr/bin/env PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin /bin/sh -c "
        mkdir -p /var/log/edge-sensor /var/lib/edge-sensor
        chown $UID_S:$UID_S /var/log/edge-sensor /var/lib/edge-sensor
        touch /var/log/edge-sensor/agent.log
        chown $UID_S:$UID_S /var/log/edge-sensor/agent.log
        exec /usr/bin/setsid /usr/bin/setpriv --reuid=$UID_S --regid=$UID_S --groups=$UID_S,3003 \
          /usr/bin/env -i HOME=/var/lib/edge-sensor \
          PATH=/opt/edge-sensor/bin:/usr/local/bin:/usr/bin:/bin \
          PYTHONPATH=/opt/edge-sensor PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
          SENSOR_TOKEN_FILE=/etc/edge-sensor/token STATE_DIR=/var/lib/edge-sensor \
          HUB_URLS='$HUB_URLS' NETWORK_MODE=host \
          PORT_RANGE_START=29100 AGENT_VERSION=0.1.0 \
          XRAY_BIN=/opt/edge-sensor/bin/edge-core HYSTERIA_BIN=/opt/edge-sensor/bin/hysteria \
          /usr/bin/python3 -m sensor_agent.runner \
          >> /var/log/edge-sensor/agent.log 2>&1 < /dev/null
    " >> "$LOG" 2>&1 &
}

ctl_ips=""
ctl_wtbl=""
tick=0

sync_control_rules() {
    [ "$SPLIT_CONTROL_VIA_WIFI" = "1" ] || return 0
    WTBL=$(awk '$2=="wlan0" {print $1}' "$RT" 2>/dev/null | head -1)
    new=""
    for h in $HUB_HOSTS; do
        for a in $(chroot "$ROOT" /usr/bin/getent ahostsv4 "$h" 2>/dev/null | awk '{print $1}' | sort -u); do
            case " $new " in *" $a "*) ;; *) new="$new $a" ;; esac
        done
    done
    [ -z "$new" ] && new="$ctl_ips"
    if [ "$new|$WTBL" != "$ctl_ips|$ctl_wtbl" ]; then
        while ip rule del pref 10499 2>/dev/null; do :; done
        log "control via wlan0 table=${WTBL:-none}:${new:- none}"
        ctl_ips="$new"
        ctl_wtbl="$WTBL"
    fi
    if [ -n "$WTBL" ]; then
        for a in $ctl_ips; do
            ip rule show | grep -q "^10499:.*to $a uidrange $UID_S-$UID_S" \
                || ip rule add pref 10499 to "$a"/32 uidrange "$UID_S-$UID_S" lookup "$WTBL"
        done
    fi
}

cur_mi=""
cur_tbl=""
log "keeper start pid=$$"
while true; do
    if [ "$SPLIT_CONTROL_VIA_WIFI" = "1" ]; then
        if [ $((tick % 15)) -eq 0 ]; then
            sync_control_rules
        else
            WTBL=$(awk '$2=="wlan0" {print $1}' "$RT" 2>/dev/null | head -1)
            if [ "$WTBL" != "$ctl_wtbl" ] || { [ -n "$ctl_ips" ] && ! ip rule show | grep -q '^10499:'; }; then
                sync_control_rules
            fi
        fi
    fi
    tick=$((tick + 1))

    MI=""
    for i in $(ls /sys/class/net 2>/dev/null | grep -E '^ccmni|^rmnet'); do
        if ip -o -4 addr show "$i" 2>/dev/null | grep -q 'inet '; then
            MI="$i"
            break
        fi
    done
    TBL=""
    [ -n "$MI" ] && TBL=$(awk -v n="$MI" '$2==n {print $1}' "$RT" 2>/dev/null | head -1)

    # Kill-switch: if cellular disappears, probe traffic never leaks onto Wi-Fi.
    ip rule show | grep -q "^10501:.*uidrange $UID_S-$UID_S.*unreachable" \
        || ip rule add pref 10501 uidrange "$UID_S-$UID_S" unreachable
    ip -6 rule show | grep -q "^10501:.*uidrange $UID_S-$UID_S.*unreachable" \
        || ip -6 rule add pref 10501 uidrange "$UID_S-$UID_S" unreachable

    if [ "$MI/$TBL" != "$cur_mi/$cur_tbl" ]; then
        while ip rule del pref 10500 2>/dev/null; do :; done
        if [ -n "$cur_mi" ]; then
            while iptables -w -D OUTPUT -o "$cur_mi" -m owner --uid-owner "$UID_S" -j ACCEPT 2>/dev/null; do :; done
        fi
        log "mobile iface: '${cur_mi:-none}' -> '${MI:-none}' table=${TBL:-none}"
        cur_mi="$MI"
        cur_tbl="$TBL"
    fi
    if [ -n "$MI" ] && [ -n "$TBL" ]; then
        ip rule show | grep -q "^10500:.*uidrange $UID_S-$UID_S" \
            || ip rule add pref 10500 uidrange "$UID_S-$UID_S" lookup "$TBL"
        iptables -w -C OUTPUT -o "$MI" -m owner --uid-owner "$UID_S" -j ACCEPT 2>/dev/null \
            || iptables -w -I OUTPUT 1 -o "$MI" -m owner --uid-owner "$UID_S" -j ACCEPT
    fi

    if ! pgrep -f 'python3 -m sensor_agent.runner' >/dev/null 2>&1; then
        start_agent
        log "agent started (mobile=${MI:-none})"
    fi
    sleep 20
done
