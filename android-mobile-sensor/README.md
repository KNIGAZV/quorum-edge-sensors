# Running an Edge Sensor on a Rooted Android Phone (Cellular ISP)

Old Android phones make cheap, reliable cellular monitoring probes when you need real measurements from a mobile carrier without buying LTE modems.

The hard part on Android is keeping **both** Wi-Fi (for SSH/ADB management and optional hub reporting) and cellular data active at the same time while guaranteeing that probes **never** leak onto Wi-Fi.

## How UID Policy Routing Works

Android's `netd` maintains separate routing tables for `wlan0` and the active cellular interface (`ccmni0`/`ccmni1` on MediaTek, `rmnet_data0` on Qualcomm) and stores their table IDs in `/data/misc/net/rt_tables`.

The sensor runs inside a standard Debian `arm64` chroot under a dedicated unprivileged UID (`2990`, plus Android's `inet` group `3003` so the kernel allows sockets). `sensor-keeper.sh` installs three `ip rule` entries ahead of Android's default `wlan0` rule:

```text
Packet from UID 2990 (sensor_agent + probe cores)
  |
  +-- [pref 10499] dst == hub control IPs?  --> lookup wlan0  (optional split-control)
  |
  +-- [pref 10500] any other IPv4 dst       --> lookup ccmni*/rmnet*  (strictly cellular)
  |
  +-- [pref 10501] fallback (IPv4 & IPv6)   --> unreachable  (kill-switch if cellular drops)
```

Why this matters:
1. **Zero Wi-Fi leaks:** if the SIM loses signal or toggles `ccmni0` -> `ccmni1`, traffic hits `pref 10501 unreachable` instead of silently falling back to home Wi-Fi and reporting false green metrics.
2. **Dynamic interface tracking:** cellular interfaces change index on reconnect. The keeper checks `/sys/class/net` every 20 seconds, updates `pref 10500` and the `iptables` UID allow-rule, and cleans up the old rule.
3. **Optional split control plane (`SPLIT_CONTROL_VIA_WIFI=1`):** if a mobile carrier blocks or throttles direct TLS to your collector hub, only the collector's resolved IPv4 addresses go over `wlan0` (`pref 10499`), while every probe target and tunnel relay stays pinned to cellular. Set `SPLIT_CONTROL_VIA_WIFI=0` to keep everything on cellular.
4. **No Android `PATH` bleed into chroot:** `start_agent` invokes `chroot` through `/usr/bin/env PATH=...` so Android's `/system/bin` path does not break Debian utilities inside the chroot.

## Setup Outline

1. Prepare a minimal Debian `arm64` chroot at `/data/linux-chroot` with `python3`, `setpriv`, `setsid`, and `getent` (standard `util-linux` + `libc-bin`). On the Android host side, `ip`, `iptables`, `pgrep`, `awk`, and `grep` are used (available in standard Android Toybox / Magisk environments).
2. Inside the chroot, create UID `2990` (`sensor`) and group `3003` (`inet`):
   ```sh
   echo 'sensor:x:2990:' >> /data/linux-chroot/etc/group
   echo 'inet:x:3003:sensor' >> /data/linux-chroot/etc/group
   echo 'sensor:x:2990:2990:Edge Sensor:/var/lib/edge-sensor:/usr/sbin/nologin' >> /data/linux-chroot/etc/passwd
   ```
3. Copy `agent/sensor_agent/` to `/data/linux-chroot/opt/edge-sensor/sensor_agent/` and optional `arm64` probe binaries (`edge-core`, `hysteria`) to `/data/linux-chroot/opt/edge-sensor/bin/`.
4. Place the sensor token at `/data/linux-chroot/etc/edge-sensor/token` (`chmod 600`, owner `2990:2990`).
5. Copy `sensor-keeper.sh` to `/data/adb/edge-sensor-keeper.sh` (`chmod 755`), edit `HUB_URLS`/`HUB_HOSTS`, and copy `60-edge-sensor.sh` to `/data/adb/service.d/60-edge-sensor.sh` (`chmod 755`).
6. Register the sensor on the hub with `--net-type mobile --daily-mb 250` to cap mobile data usage.
