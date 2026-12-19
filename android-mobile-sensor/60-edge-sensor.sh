#!/system/bin/sh
# Magisk /data/adb/service.d/ boot launcher for the cellular edge sensor.
(
    n=0
    while [ "$(getprop sys.boot_completed)" != "1" ] && [ "$n" -lt 45 ]; do
        sleep 2
        n=$((n + 1))
    done
    sleep 20
    nohup /system/bin/sh /data/adb/edge-sensor-keeper.sh </dev/null >/dev/null 2>&1 &
) &
