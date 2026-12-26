# Geph core

`app/src/main/jniLibs/<abi>/libgeph.so` is not a prebuilt download: it is
[`geph-official/geph5`](https://github.com/geph-official/geph5)'s `geph5-client`
binary (MPL-2.0) compiled from source for this app. `tools/get-cores.sh android`
builds it for arm64-v8a and armeabi-v7a (x86/x86_64 ship without it and the
UI reports Geph unavailable there), so CI needs no extra step.

The build, in `get-cores.sh` (`build_geph`, modelled on `build_rakhsh`):

- fetches geph5 at the pinned commit `36d4053f051e3a3d9f462e387f8d879ced88cb2a`
  (shallow, by SHA);
- builds `binaries/geph5-client` with cargo-ndk (`-t arm64-v8a -t armeabi-v7a
  --platform 24`,
  `--release --locked --features aws_lambda`); `aws_lambda` is one of the broker
  transports in the shipped config, so it is part of the cache key;
- takes the resulting `geph5-client` executable from the cargo target dir and
  installs it as `libgeph.so` (a binary crate has no cdylib for cargo-ndk's
  `-o jniLibs` copy to collect), like the other process cores.

No wrapper code lives here: the upstream binary is driven as-is through its own
config file and control protocol. The Kotlin side is `GephController.kt`
(process + control RPC) and `GephProfile.kt` / `GephConfigBuilder` (profile,
config JSON, reply parsing), written from scratch against the upstream
protocol described below.

## Contract with `GephController.kt`

The binary is exec'd as `libgeph.so --config <noBackupFilesDir>/geph/tunnel-config.json`.
The config is JSON (the core parses YAML-or-JSON into its `Config` struct,
which is `deny_unknown_fields` — the key set must match the pinned core
exactly). `GephConfigBuilder` emits:

| Key | Value |
| --- | --- |
| `socks5_listen` / `http_proxy_listen` | `127.0.0.1:10940` / `127.0.0.1:10941` (picked free near `LocalPorts.GEPH`); the TUN bridges onto the SOCKS port like Lantern |
| `pac_listen`, `control_listen` | `null` (no PAC; control is unix-socket only, never a TCP port other apps could reach) |
| `control_listen_unix` | `<noBackupFilesDir>/geph/tunnel.sock` |
| `exit_constraint` | `"auto"`, or `{"country":"US"}`, `{"country_city":["US","…"]}`, `{"hostname":"…"}` from the profile pin |
| `allow_direct` | profile flag, default `false` |
| `allow_lan` | `false` (strict full tunnel; upstream default would bypass LAN) |
| `cache` | `<noBackupFilesDir>/geph/cache-<sha256(secret)[:32]>.db`, keyed per credential so accounts never share auth tokens |
| `broker`, `tunneled_broker`, `broker_keys` | the public broker endpoints/keys from upstream `binaries/geph5-app/default-config.yaml` at the pinned commit — re-check that file whenever the pin moves |
| `credentials` | `{"secret": "…"}` — the account secret |
| `port_forward`, `spoof_dns`, `passthrough_china`, `dry_run`, `sess_metadata`, `task_limit` | `[]`, `false`, `false`, `false`, `{}`, `null` |

The config file is owner-only and deleted on stop; the secret is scrubbed from
every log line. A second, secret-less **query engine** (`dry_run: true`, no
proxy listeners, `query-config.json` / `query.sock` / `query-cache.db`) is
spawned temporarily for account registration, the exit list and secret
validation, mirroring upstream's own query/tunnel split.

Control is newline-delimited JSON-RPC 2.0 over the unix socket
(`{"jsonrpc":"2.0","method":…,"params":[…],"id":n}` per line). Methods used:
`conn_info` (`{state: Disconnected|Connecting|Connected, …}`), `net_status`
(exit list), `start_registration` / `poll_registration` (free-account
proof-of-work; progress + secret), `broker_rpc` (e.g.
`get_user_info_by_cred` with `[{"secret":…}]` to validate a secret), and
`stop` for graceful shutdown. `Result`-returning methods wrap their result as
`{"Ok": …}` / `{"Err": "…"}`; `GephController.controlRpc` unwraps both.
Closing stdin does **not** stop this core (unlike Lantern's wrapper).

Readiness is `conn_info == Connected` **plus** a real traffic probe through
the SOCKS port (`TunnelReadiness`), same as Lantern: a session existing does
not prove bytes flow.

Geph's config has no upstream-proxy setting, so a Geph profile only ever
dials **direct**: no Over Aether and never a chain inner. It can carry a
chain through its SOCKS port. The controller logs this at every start.

## Provenance

- Core: geph-official/geph5 `binaries/geph5-client`, MPL-2.0, pinned commit
  above, built unmodified. MPL-2.0 obligations are met by shipping the
  corresponding source reference (this file + the pin) and not modifying the
  covered files; if the core is ever patched, those files' source must be
  published.
- Broker endpoints/keys: public values copied from upstream's
  `default-config.yaml` at the pin (how every Geph client finds the broker).
- Kotlin integration: written from scratch for this app against the upstream
  config/control protocol; no third-party client code was copied.
