# Native DNS-tunnel cores (dnscore)

Process cores for the DNS-tunnel engines that the in-process `zeddns`
AAR does not cover. `dnstt` and `vaydns` stay on `zeddns`; these four
engines run as child processes, like `liblantern.so` and
`libwstunnel.so`. `tools/get-cores.sh android` builds them for arm64-v8a and
armeabi-v7a (x86/x86_64 ship without them and the app reports the
engine unavailable there), so CI needs no extra workflow step.

| Engine | Core in `jniLibs/<abi>/` | Upstream (pinned in `get-cores.sh`) | Licence |
| --- | --- | --- | --- |
| `soar` | `libsoar.so` | [getlantern/soar](https://github.com/getlantern/soar), wrapper in `soar/main.go` copied to `cmd/zedsoar/` | Apache-2.0 |
| `cottendns` | `libcottedns.so` | [WhiteDNS/CottenDNS](https://github.com/WhiteDNS/CottenDNS), wrapper in `cotten/main.go` copied to `cmd/zedcotten/` | MIT |
| `slipstream` | `libslipstream.so` (Go shim) + `libslipstream-client.so` (Rust client, unmodified) | [Mygod/slipstream-rust](https://github.com/Mygod/slipstream-rust) `slipstream-client`, shim in `slipstream/main.go` | Apache-2.0 |
| `noizdns` | `libnoizdns.so` | [anonvector/noizdns](https://github.com/anonvector/noizdns) (+ sibling [anonvector/dnstt](https://github.com/anonvector/dnstt) checkout its `go.mod` replaces to), wrapper in `noiz/main.go` copied to `cmd/zednoiz/` | AGPL-3.0 |

All upstream commits are pinned by full SHA in `tools/get-cores.sh`
and fetched shallow by SHA, like Lantern and wstunnel.

## Contract with `DnsTunnelController.kt`

Every core takes the same arguments and then serves SOCKS5 on
`--listen` until SIGTERM:

```
--domain <zone> --resolvers <addr,addr,...> --listen 127.0.0.1:<port>
--pubkey <engine key> --workdir <filesDir>/dnscore/<engine>
[--upstream-socks <host:port>]   # noizdns only
```

The controller passes the pool-picked resolvers when a DNS pool is
configured, otherwise the profile resolvers (with their transport
scheme, e.g. `tls://…`); each wrapper normalizes them to what its
engine speaks and drops entries it cannot use, failing loudly if none
remain. The controller waits for the SOCKS port to accept (up to
90 s — CottenDNS only opens it after its resolver scan and MTU tests)
and treats an early exit, with the core's last log lines, as the
start error. A missing core (other ABI, or a best-effort build that
was skipped) is reported as "engine unavailable", not a crash.

Per-engine key and semantics — these differ, and the profile's single
public-key field carries whichever the engine needs:

- **soar**: `--pubkey` is the server's Ed25519 public key in base64
  (`soar-server pubkey`) or hex. The wrapper adds the SOCKS5 listener
  itself over soar streams, so destinations are preserved; streams
  are TCP-only (UDP ASSOCIATE is refused) and the server decides
  which destination ports it dials (80/443 by default upstream).
  Resolver discovery is off: the app passes resolvers explicitly.
  The SOCKS port opens immediately; the tunnel handshake is lazy.
- **cottendns**: `--pubkey` is the shared `ENCRYPTION_KEY`, not a
  public key. The wrapper generates `client_config.toml` and
  `client_resolvers.txt` in the workdir (mode 0600; the key is in
  the TOML) and drives the upstream internal client; its SOCKS5 is
  the real thing, UDP included. Plain-UDP resolvers only in the
  generated config.
- **slipstream**: upstream has no SOCKS listener and no key. The
  client exposes a raw TCP port whose streams land on the server's
  fixed `--target-address`; the Go shim supervises
  `libslipstream-client.so` on a private loopback port and forwards
  `--listen` to it byte for byte. The app's SOCKS5 bytes therefore
  reach the server target unchanged, so **the slipstream server's
  target must be a SOCKS5 server**. `--pubkey` may hold the server
  certificate PEM, which the shim passes as `--cert` pinning; any
  other value is ignored with a log warning and the server identity
  is then unverified.
- **noizdns**: `--pubkey` is the 32-byte server key as 64 hex
  characters (base64 is converted). Noiz mode and stealth label
  splitting are always on. It is the only process core that can
  chain through an upstream SOCKS5 (`--upstream-socks`), which is
  what the cross-chain inner slot needs; the other three refuse to
  start as a cross-chain inner instead of silently bypassing the
  carrier.

## Build notes

- soar / CottenDNS / noizdns / the slipstream shim are Go, same
  `go_bin` helper as Lantern (Go ≥ 1.27, pinned tarball fallback):
  arm64 builds `CGO_ENABLED=0 GOOS=android GOARCH=arm64`; armv7 needs
  external linking, so it builds `CGO_ENABLED=1 GOARCH=arm GOARM=7`
  with the NDK's `armv7a-linux-androideabi24-clang`.
- slipstream-client is Rust: `cargo build -p slipstream-client
  --release --target aarch64-linux-android` (armv7:
  `armv7-linux-androideabi`, `ANDROID_ABI=armeabi-v7a`) `--features
  openssl-vendored,picoquic-minimal-build`, with the picoquic
  submodule initialized, the NDK clang as linker/CC, and
  `ANDROID_NDK_HOME`/`ANDROID_ABI`/`ANDROID_PLATFORM` set for the
  upstream `build.rs`/cmake picoquic build. If cargo/rustup or the
  NDK is missing the build fails loudly — a missing slipstream core
  must not slip into a release unnoticed. soar and CottenDNS are
  hard builds for the same reason.
- noizdns is best-effort: its upstream (and the sibling dnstt fork)
  has not always been fetchable, so a fetch/build failure logs a
  loud `::warning::`, removes any stale `libnoizdns.so`, and lets
  the rest of the build proceed; the app then reports NoizDNS
  unavailable. Everything else failing fails `get-cores.sh`.
- Each core is cached under `build/cores/dnscore/<engine>/<commit>`
  keyed by the wrapper source digest, like Lantern.
