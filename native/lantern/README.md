# Lantern core

`app/src/main/jniLibs/<abi>/liblantern.so` is not a prebuilt download: it is
[`getlantern/radiance`](https://github.com/getlantern/radiance) compiled as a single child
process for this app. `tools/get-cores.sh android` builds it for arm64-v8a and
armeabi-v7a (x86/x86_64 ship without it and the UI reports Lantern unavailable there), so CI needs no extra step.

The build, in `get-cores.sh`:

- fetches radiance at the pinned commit `28bf3908999f76f5e8cfd8fd302c81e8c5677c37`
  (shallow, by SHA) and applies `netlink.patch`;
- copies `main.go` from this directory to `cmd/zedlantern/` in that checkout;
- builds with tags `novpn,with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_acme`
  for `GOOS=android`: arm64 tries `CGO_ENABLED=0` first and falls back to
  `CGO_ENABLED=1` with the NDK clang (`aarch64-linux-android24-clang`) if the pure-Go
  build fails; armv7 (`GOARCH=arm GOARM=7`) always uses the CGO path with
  `armv7a-linux-androideabi24-clang`, since android/arm requires external linking;
- ensures Go ≥ 1.27: a system `go` that new is used as-is, otherwise the pinned
  Go 1.27.5 tarball is downloaded into the cores cache and checksum-verified;
- on the CGO path, copies `libc++_shared.so` from the NDK sysroot
  (`sysroot/usr/lib/<triple>/`) next to `liblantern.so`, because the
  binary then carries a `DT_NEEDED` on it (`operator new`, `__cxa_*`) and that library
  is not on Android's default search path. `LanternController` sets
  `LD_LIBRARY_PATH` to `nativeLibraryDir` before exec'ing, which is how the loader
  finds it. The script logs which path (CGO on/off) produced the binary.

## Contract with `LanternController.kt`

The Kotlin side treats the binary like any other core:

| Flag | Meaning |
| --- | --- |
| `-socks 127.0.0.1:10920` | mixed SOCKS5/HTTP inbound (`RADIANCE_SOCKS_ADDRESS`); the port is picked free near `LocalPorts.LANTERN` |
| `-http`, `-sysdns`, `-localdns` | accepted for the upstream flag set; the `novpn` box owns HTTP and DNS |
| `-configdir <filesDir>/lantern` | radiance data, logs and settings (`RADIANCE_DATA_PATH`, `RADIANCE_LOG_PATH`) |
| `-server <tag>` | pin `ConnectVPN` to that one radiance server (a `tag` from `servers.json`, chosen in the profile's edit sheet); absent = `AutoSelectTag`. A pinned failure exits with an error naming the tag — no silent fallback to auto |
| `-control` | stdin is held open; EOF stops the process |

Stdout carries `[lantern] listening`, `[lantern] proxy ok`, `[lantern] error …` and
`[lantern] exit N`, plus radiance warnings. `listening` alone does not prove the tunnel
carries traffic, so `LanternController.awaitReady` also probes real traffic through the
SOCKS port (90 s budget: first run fetches config and the server list) before the TUN
is bridged onto it.

`cmd/zedlantern/main.go` drives the backend in-process (`NewLocalBackend` → `Start` →
`ConnectVPN` with `AutoSelectTag`, or the `-server` tag when the profile pins one)
rather than through `cmd/lantern`, which only builds
for desktop and does not expose a connect path on mobile. It seeds `device_id` in
`settings.json` because radiance's account API rejects requests without one and will
not generate one on Android.

## Why `netlink.patch`

`vpn/boxoptions.go` sets `route.auto_detect_interface` to `false`. Android's SELinux policy
denies `AF_NETLINK` to untrusted apps, and with the option enforced, sing-box turns that
denial into a fatal `create network monitor` error at box creation. With it off the interface
monitor is skipped. The cost is no automatic re-bind when the phone moves between Wi-Fi and
cellular; new sockets still follow the OS's routing.
