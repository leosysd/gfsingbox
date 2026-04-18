# luci-app-gfsingbox-openwrt

A GUI.for.SingBox-inspired LuCI plugin for OpenWrt.

## Added in this build

- Keeps `/etc/sing-box/config.json` as the active entrypoint
- Supports one-click switching between:
  - `/etc/sing-box/config.tun.json`
  - `/etc/sing-box/config.tproxy.json`
- Detects whether the target file is really a `tun` or `tproxy` inbound config before switching
- Runs `sing-box check` before switching
- Restarts `sing-box` after switching
- Rolls back automatically if the new mode fails to start
- Saves editor changes to the active target file instead of overwriting the symlink

## Default runtime paths

- Active path: `/etc/sing-box/config.json`
- TUN path: `/etc/sing-box/config.tun.json`
- TPROXY path: `/etc/sing-box/config.tproxy.json`

## Build in OpenWrt SDK / Buildroot

Place this directory under your package feed, for example:

```sh
package/luci-app-gfsingbox-openwrt/
```

Then select the package:

```sh
make menuconfig
# LuCI -> Applications -> luci-app-gfsingbox-openwrt
```

Build it:

```sh
make package/luci-app-gfsingbox-openwrt/compile V=s
```


Version 0.2.16: simplified rule-set editor (tag/url/format/download_detour) based on the stable backend scripts.
