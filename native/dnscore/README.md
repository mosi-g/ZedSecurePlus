# Native DNS-tunnel cores (dnscore)

Process cores for the DNS-tunnel engines that the in-process `zeddns`
AAR does not cover. `dnstt` stays on `zeddns`; this
engine runs as a child process, like `liblantern.so` and
`libwstunnel.so`. `tools/get-cores.sh android` builds them for arm64-v8a and
armeabi-v7a (x86/x86_64 ship without them and the app reports the
engine unavailable there), so CI needs no extra workflow step.

| Engine | Core in `jniLibs/<abi>/` | Upstream (pinned in `get-cores.sh`) | Licence |
| --- | --- | --- | --- |
| `cottendns` | `libcottedns.so` | [WhiteDNS/CottenDNS](https://github.com/WhiteDNS/CottenDNS), wrapper in `cotten/main.go` copied to `cmd/zedcotten/` | MIT |

All upstream commits are pinned by full SHA in `tools/get-cores.sh`
and fetched shallow by SHA, like Lantern and wstunnel.

## Contract with `DnsTunnelController.kt`

Every core takes the same arguments and then serves SOCKS5 on
`--listen` until SIGTERM:

```
--domain <zone> --resolvers <addr,addr,...> --listen 127.0.0.1:<port>
--pubkey <engine key> --workdir <filesDir>/dnscore/<engine>
```

The controller passes the pool-picked resolvers when a DNS pool is
configured, otherwise the profile resolvers (with their transport
scheme, e.g. `tls://…`); each wrapper normalizes them to what its
engine speaks and drops entries it cannot use, failing loudly if none
remain. The controller waits for the SOCKS port to accept (up to
90 s — CottenDNS only opens it after its resolver scan and MTU tests)
and treats an early exit, with the core's last log lines, as the
start error. A missing core (other ABI) is reported as "engine unavailable", not a crash.

Per-engine key and semantics — these differ, and the profile's single
public-key field carries whichever the engine needs:

- **cottendns**: `--pubkey` is the shared `ENCRYPTION_KEY`, not a
  public key. The wrapper generates `client_config.toml` and
  `client_resolvers.txt` in the workdir (mode 0600; the key is in
  the TOML) and drives the upstream internal client; its SOCKS5 is
  the real thing, UDP included. Plain-UDP resolvers only in the
  generated config.
Process cores cannot chain through an upstream SOCKS5, so they refuse
to start as a cross-chain inner.

## Build notes

- CottenDNS is Go, same
  `go_bin` helper as Lantern (Go ≥ 1.27, pinned tarball fallback):
  arm64 builds `CGO_ENABLED=0 GOOS=android GOARCH=arm64`; armv7 needs
  external linking, so it builds `CGO_ENABLED=1 GOARCH=arm GOARM=7`
  with the NDK's `armv7a-linux-androideabi24-clang`.
- It is a hard build: a failure fails `get-cores.sh`.
- Each core is cached under `build/cores/dnscore/<engine>/<commit>`
  keyed by the wrapper source digest, like Lantern.
