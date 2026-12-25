<p align="center">
  <img src="docs/assets/icon.png" width="104" alt="ZedSecurePlus">
</p>

<h1 align="center">ZedSecurePlus</h1>

<p align="center">Every way through, in one app — plus more.</p>

<p align="center"><b>ZedSecurePlus is a fork</b> of the original
<a href="https://github.com/CluvexStudio/ZedSecure">ZedSecure by CluvexStudio</a>,
maintained by <b>mosi</b> in
<a href="https://github.com/mosi-g/ZedSecurePlus">this repository</a>.
All credit for the original app, its engines integration and its design goes to the
ZedSecure authors; this fork adds the features listed under
<a href="#what-this-fork-changes">What this fork changes</a> and keeps the same
<a href="LICENSE">AGPL-3.0</a> licence.</p>

<p align="center">
  <a href="https://github.com/CluvexStudio/ZedSecure">Original ZedSecure</a> ·
  <a href="https://github.com/CluvexStudio/ZedSecure/releases/latest">Upstream releases</a> ·
  <a href="LICENSE">Licence (AGPL-3.0)</a> ·
  <a href="NOTICE">Third-party notices</a>
</p>

<p align="center"><b>English</b> · <a href="README.fa.md">فارسی</a> · <a href="README.ja.md">日本語</a></p>

## What is ZedSecurePlus?

ZedSecurePlus is a VPN and proxy client for Android (with the upstream desktop
codebase kept in tree) that ships with more than one engine. When one route is
blocked, the next one is already installed: Xray and sing-box for the usual
protocols, Psiphon, Tor and Lantern for when nothing else connects, DNS tunnels
for networks that let little more than DNS through, and WireGuard, AmneziaWG,
OpenConnect and IKEv2 for servers you already run. Free-account providers
(Windscribe, Proton VPN), a WhiteDNS/Soar panel account and the Rakhsh tunnel
can be added as accounts whose servers land in subscriptions automatically.
Engines can be chained through each other — including over Aether — and one tap
tests every server and moves the connection to the fastest one.

<p align="center">
  <img src="docs/assets/showcase.png" width="100%" alt="ZedSecure: home, servers and settings">
</p>

## Engines

| Engine | Carries |
|---|---|
| Xray | VLESS with Reality, Vision and XHTTP, VMess, Trojan, Shadowsocks, Hysteria2, WireGuard, AmneziaWG |
| sing-box | TUIC, Naive, AnyTLS, ShadowTLS, OpenVPN `.ovpn` files, and plain sing-box JSON |
| Aether | MASQUE / WireGuard over Cloudflare WARP, also usable as a carrier ("Over Aether") |
| Psiphon | Psiphon's own network; no server of yours needed |
| Lantern | Lantern's own network (radiance core), server list fetched by the core |
| Geph | Geph's own network (geph5 core), free account created in-app, direct only |
| Firefox VPN | Mozilla account, free 50 GB/month, TCP only (UDP blocked) |
| Tor | obfs4, Snowflake and Conjure bridges |
| DNS tunnels | DNSTT, VayDNS, MasterDNS, NoizDNS, Slipstream, Soar, CottenDNS and DoH, over UDP, TCP, DoT or DoH |
| Rakhsh | the Rakhsh tunnel (wss, quicv2, kcp, tcp routes) from mosi VPN |
| OpenConnect | Cisco AnyConnect and compatible gateways |
| IKEv2 | the IPsec client built into Android |
| SSH | on its own, or through any of the above |

## What this fork changes

Everything below was added or changed in this fork on top of upstream ZedSecure.
Each entry names where the idea or core came from; the full licence accounting is
in [Where each part comes from](#where-each-part-comes-from) and [NOTICE](NOTICE).

### Design

- **Noir only.** The Liquid Glass, Bento, Pixel and Old designs were removed from
  user access; Noir is the single design, with a clean light mode (warm paper,
  white cards) next to the dark mode, a System / Light / Dark selector in
  settings, and onboarding/entry screens in Noir. Saved settings from the old
  designs migrate to Noir automatically. The flag hero panel is theme-aware
  (light in light mode, with flag dots adjusted so light flags stay visible).
- **Accounts section** replaces the old FREE banner: Windscribe, Proton VPN,
  WhiteDNS, Rakhsh, Geph, Firefox VPN, VPN Gate and Amnezia Free live there,
  each with a "Check account" sheet that stays open, shows the account details
  and the Direct / Over Aether setting where the engine supports it, and has
  its own "fetch servers again" action.

### Psiphon

- **CDN auto mode**, modelled on the Shir o Khorshid app's CDN fronting: its own entry in the
  mode list (`auto / cdn-auto / cdn / direct`), no domain/IP box — every
  fronted-meek connection goes over built-in CDN edges (Fastly and Akamai) with
  safe SNI, and the core's internal CDN scan stays on. `cdn-auto` runs only the
  CDN protocols with tactics disabled and aggressive establishment, so it
  connects fast; if CDN is fully blocked it does not silently fall back — pick
  `auto` for that. Manual `cdn` mode now requires entering a domain or IP; an
  empty one cannot be saved.
- **Selectable worker count** for Psiphon auto testing:
  30 / 50 / 70 / 100 / 150 / 200 / 300, wired to the tunnel pool size.

### Lantern

- Lantern core (radiance) brought in from mosi's own svpn source, built in CI
  for arm64 only. It is a manual-tab entry: "Fetch servers" connects the core,
  reads its server list and adds the servers automatically — no waiting for a
  save button and no subscription link. Servers can be tested (TCP plus the
  real delay Lantern itself measured) and pinned, or left on Auto; a pinned
  server that fails reports an error instead of silently falling back. Row
  colours follow the app's Noir palette.

### Windscribe

- One login becomes a **subscription**: every server the account is allowed
  (a free account only gets the free servers) is installed as configs, so
  changing servers never needs another login. The session is saved and reused
  for refresh; the subscription update button fetches the servers again.
  Account details, traffic usage and Direct / Over Aether live in the account
  sheet. Only **WireGuard** and **OpenVPN over WS tunnel** are fetched now;
  the other protocol subscriptions from earlier builds are removed on the next
  refresh. The mechanism (login, captcha, server catalogue, credential fetch)
  was learned from the Mlm VPN app and reimplemented; no Mlm VPN code is in
  this repository. The WS-tunnel core itself is Windscribe's own open-source
  [wstunnel](https://github.com/Windscribe/wstunnel), built unmodified in CI.
- Captcha is rendered as a finer dot matrix (smaller, more dots) with a
  "new captcha" refresh button. There is deliberately **no "Continue with
  Google"**: Google will not issue a token with Windscribe's audience for this
  app's package/signature, and the web sign-up page stayed blank, so the
  section was removed instead of faking it.

### Proton VPN

- **One-tap free account**: a single button creates a Proton guest
  (credentialless) account the way the official Android app's guest mode does —
  mechanism learned from [usque-app](https://github.com/GeorgeXie2333/usque-app),
  code written for this app, nothing copied — and installs every server the
  account allows as WireGuard configs in a subscription. Refreshing from the
  subscription creates a fresh guest account and replaces the configs; logging
  in with your own account is still available. If Proton asks for a human
  check, its official verification page opens in the app for you to solve;
  nothing is auto-solved.

### Geph, Firefox VPN, VPN Gate, Amnezia Free

- **Geph**: the upstream `geph5-client` core (MPL-2.0, pinned commit
  `36d4053`, built unmodified in CI as `libgeph.so`, arm64 only — see
  `native/geph/README.md`). One tap registers a free account through the
  core's own proof-of-work; an existing account secret can be pasted and is
  validated with the broker before it is stored sealed. Exit pin is Auto or
  a country from the broker list. Geph has no upstream-proxy setting, so it
  dials **direct only** (no Over Aether, never a chain inner; it can carry
  a chain). The account-flow mechanism was modelled on Mlm VPN; no code was
  copied — the Kotlin integration is written here against upstream's
  config/control protocol.
- **Firefox VPN**: sign in with your own Mozilla account (the free
  IP Protection, 50 GB/month). The FxA/Guardian mechanism was studied and
  reimplemented here (Mozilla's client code is MPL-2.0; nothing is copied);
  there is deliberately **no automatic account creation** — sign-up opens
  Mozilla's official page. The password is stretched on-device and never
  stored; the session is sealed like Proton's. Data plane is a local SOCKS
  forwarder over TLS HTTP CONNECT, so it is **TCP only** and the routing
  front blocks UDP for it. Direct / Over Aether both work (control plane
  and edge ride the carrier).
- **VPN Gate**: volunteer-run OpenVPN relays from the public list, with the
  volunteer/logging warning shown before install, sort by score/ping/speed,
  a country filter, tick-to-pick or top-N install, and Direct / Over
  Aether. Relay configs are validated before install; refresh updates the
  relays you added.
- **Amnezia Free**: one AmneziaWG profile from Amnezia's free gateway
  (unofficial client; the mechanism was studied from the open-source
  amnezia-client, GPL-3.0, and reimplemented — no code copied), with
  captcha resume, expiry and refresh. The issued config is split-tunnel
  and its routes are kept verbatim. **Not usable yet**: the gateway RSA
  public key is injected into Amnezia's app at build time and is not
  published, and none is configured here, so the sheet says so plainly
  instead of pretending — no key was invented.

### DNS tunnels, WhiteDNS / Soar, DNS pool

- New DNS cores in the DNS section, following the profile types of
  [SlipNet](https://github.com/anonvector/SlipNet): **NoizDNS, VayDNS,
  Slipstream and DoH**, plus **Soar** and **CottenDNS** from the
  [WhiteDNS](https://github.com/WhiteDNS/WhiteDNS-Android) panel family
  (Soar / Cotten / MasterDNS are the panel's three engines). Link parsers for
  `slipnet://`, `soar://`, `cottendns://` and `masterdns://` are included.
- **WhiteDNS account**: paste the panel subscription link and its configs land
  in a subscription; refresh re-fetches them, and traffic/expiry limits from
  the panel are honoured.
- **DNS pool**: one shared pool of resolvers that every DNS core in the section
  uses, picking the fastest resolvers on each connect.

### Rakhsh

- The [Rakhsh](https://github.com/CluvexStudio/rakhsh) tunnel from mosi VPN as
  an account: paste/import the entry TOML (it is validated), and its four
  routes (wss, quicv2, kcp, tcp) become four profiles in one subscription,
  connected through Rakhsh's own JNI core.

### Over Aether, ping and flags

- **Over Aether is internal** to each tunnel/account (Windscribe, Proton,
  Psiphon, Tor): no chain config is shown in the list. Tapping it lists your
  Aether configs to pick from (default MASQUE + HTTP/3, created if none
  exists). Traffic genuinely goes through the Aether carrier — there is no
  silent fallback to a direct connection; if a config cannot be carried, that
  is an explicit error. (Stealth/WStunnel cores take no upstream proxy, so
  they stay direct and say so in the log.) WireGuard inside Aether uses
  MTU 1200 so data actually flows through the WARP tunnel.
- **Ping follows the route**: TCP and real-delay tests for Over Aether configs
  run through the Aether carrier, not directly. UDP servers (WireGuard) get a
  real probe instead of a TCP ping, concurrency is capped so the carrier is
  not choked, and the Over Aether probe timeout is 15 s. The ping carrier
  reuses the saved Aether identity/config instead of registering a fresh WARP
  identity every time (Android and desktop).
- **Flags and exit**: a known country flag is shown regardless of the
  "detect server location" setting (that setting now only controls the online
  lookup), the flag is derived from the server name when the exit lookup has
  not answered yet, geo lookup checks for poisoned DNS and tries several
  services, and the connected-state health check retries instead of leaving a
  stale "Timed out" banner and empty flag on a working connection.
- Subscription refresh for account subscriptions re-fetches servers with the
  saved session instead of failing; automatic background refresh stays off for
  them because each fetch registers fresh keys/certificates.

### Builds

- Debug builds are **arm64 only**, produced by the `debug-apk` workflow as an
  artifact, with a **fixed debug signing key** so each build installs over the
  previous one without losing logins. No release is published from this fork's
  debug workflow.

## Where each part comes from

The app code in this repository is the upstream ZedSecure codebase plus this
fork's own changes, all under AGPL-3.0. Third-party cores are **not** copied
into the app code: they are fetched from their own repositories at pinned
commits and built in CI as separate executables/libraries, exactly as
[NOTICE](NOTICE) describes. Where a feature was only *modelled* on another app,
the mechanism was studied and the code written here; that is stated explicitly.

| Part | Origin | Licence | How it is used here |
|---|---|---|---|
| ZedSecure app (base) | [CluvexStudio/ZedSecure](https://github.com/CluvexStudio/ZedSecure) | AGPL-3.0 | This fork; same licence, copyright notices kept |
| Aether + PattNG flow | [CluvexStudio/Aether](https://github.com/CluvexStudio/Aether), [patterniha/PattNG](https://github.com/patterniha/PattNG) | AGPL-3.0 / GPL-3.0 | Upstream binary unmodified, separate process (see NOTICE) |
| Psiphon CDN auto | Modelled on the Shir o Khorshid app | GPL-3.0 (that app) | Mechanism only; configuration written here, Psiphon core is upstream GPL-3.0 |
| Lantern core | [getlantern/radiance](https://github.com/getlantern/radiance), via mosi's svpn | GPL-3.0 | Built in CI at a pinned commit with our wrapper; separate executable |
| Windscribe account flow | Modelled on Mlm VPN | — | Mechanism only; login/catalogue code written here, no code copied |
| WS tunnel core | [Windscribe/wstunnel](https://github.com/Windscribe/wstunnel) | GPL-3.0 | Built unmodified in CI; separate executable |
| Proton guest account | Modelled on [GeorgeXie2333/usque-app](https://github.com/GeorgeXie2333/usque-app) | no licence file upstream | Mechanism only; code written here, nothing copied |
| SlipNet profile types | [anonvector/SlipNet](https://github.com/anonvector/SlipNet) | AGPL-3.0 | Profile/link formats and DNS-pool idea; cores below are their own projects |
| NoizDNS | [anonvector/noizdns](https://github.com/anonvector/noizdns) (+ anonvector/dnstt) | AGPL-3.0 | Built in CI at pinned commits with our wrapper; separate executable |
| VayDNS | [anonvector/vaydns](https://github.com/anonvector/vaydns) | CC0 1.0 | Engine behind the DNS-tunnel modes (see NOTICE) |
| Slipstream | [Mygod/slipstream-rust](https://github.com/Mygod/slipstream-rust) | Apache-2.0 | Unmodified client built in CI; separate executable |
| Soar | [getlantern/soar](https://github.com/getlantern/soar), panel: [WhiteDNS/Soar-Server](https://github.com/WhiteDNS/Soar-Server) | Apache-2.0 | Built in CI with our wrapper; separate executable |
| CottenDNS | [WhiteDNS/CottenDNS](https://github.com/WhiteDNS/CottenDNS) | MIT (MasterDnsVPN/StormDNS lineage) | Built in CI with our wrapper; separate executable |
| MasterDNS | [masterking32/MasterDnsVPN](https://github.com/masterking32/MasterDnsVPN) | MIT | Engine credited in NOTICE |
| WhiteDNS panel account | [WhiteDNS/WhiteDNS-Android](https://github.com/WhiteDNS/WhiteDNS-Android) | no licence file upstream | Subscription format studied; account code written here, nothing copied |
| Geph core | [geph-official/geph5](https://github.com/geph-official/geph5) `geph5-client`, pinned `36d4053f051e3a3d9f462e387f8d879ced88cb2a` | MPL-2.0 | Built unmodified in CI as `libgeph.so`; separate executable (see NOTICE and `native/geph/README.md`) |
| Geph account flow | Modelled on Mlm VPN | — | Mechanism only; registration/validation code written here against upstream's protocol, no code copied |
| Firefox VPN account flow | Mozilla FxA/Guardian mechanism (client code MPL-2.0) | MPL-2.0 (Mozilla's code) | Mechanism studied and reimplemented here; no Mozilla code copied, no automatic account creation |
| VPN Gate relay list | [VPN Gate](https://www.vpngate.net) public list | — (volunteer relays) | List fetched at runtime; relay configs validated here before install |
| Amnezia Free gateway flow | [amnezia-vpn/amnezia-client](https://github.com/amnezia-vpn/amnezia-client) mechanism | GPL-3.0 (that app) | Mechanism only; gateway client written here, no code copied; gateway public key is not published upstream and none is invented here |
| Rakhsh / shabdiz | [CluvexStudio/rakhsh](https://github.com/CluvexStudio/rakhsh), via mosi VPN | AGPL-3.0-only | Vendored sources in `native/`, licence files kept with them |
| Xray, sing-box, Psiphon, Tor, AmneziaWG, OpenConnect, hev-socks5-tunnel, zeptun, fonts, icons, resolver list, … | Upstream ZedSecure's engines | MPL-2.0 / GPL-3.0 / BSD / MIT / OFL … | Unchanged from upstream; full list in [NOTICE](NOTICE) |

### Licence compliance

- This fork is distributed under **AGPL-3.0**, the same licence as upstream
  ZedSecure; [LICENSE](LICENSE) and [COPYRIGHT](COPYRIGHT) are kept intact and
  this README is the prominent notice of modification.
- GPL-3.0 components (sing-box, sing-openvpn, Psiphon, radiance, wstunnel) keep
  their own licence; AGPL-3.0 §13 / GPL-3.0 §13 allow combining them with
  AGPL-3.0 code into one work.
- Every third-party core is built from its own repository at a pinned commit
  (see `tools/get-cores.sh` and `tools/cores.txt`), so the corresponding
  source for each binary is that pinned upstream source plus the wrapper code
  in `native/` in this repository. [NOTICE](NOTICE) names each component, its
  source and its licence.
- Apps that were only studied for their mechanism (Mlm VPN, usque-app,
  WhiteDNS-Android, Shir o Khorshid) contributed no copied code; where such a
  project has no licence file, nothing of theirs is redistributed here.
- Trademarks and service names (Windscribe, Proton VPN, Lantern, Psiphon, Tor,
  Geph, Firefox, Mozilla, VPN Gate, Amnezia)
  belong to their owners; this project is not affiliated with or endorsed by
  them. Account features use your own account/session on your device.

## Features (from upstream)

- Imports share links, subscriptions, Xray and sing-box JSON, `.ovpn`, Amnezia `vpn://` and QR codes
- Auto-select keeps the tunnel on the fastest server and fails over on its own
- Chains in both directions, for example Xray over Tor or Tor over Xray
- Per-app routing, a geoip/geosite rule editor, and SNI spoofing on rooted devices
- Vault: share a config as a `.zsx` file that connects without showing it, with an optional password and expiry date
- Speed test, MTU finder, DNS resolver scanner and a live log
- Material 3 Expressive, light and dark, in English, Persian, Russian and Chinese

## Download

Upstream ZedSecure releases (without this fork's additions) are on
[Google Play](https://play.google.com/store/apps/details?id=com.zedsecure.vpn)
and in the [original repository's releases](https://github.com/CluvexStudio/ZedSecure/releases/latest).
This fork currently publishes arm64 debug artifacts from its `debug-apk`
GitHub Actions workflow rather than releases.

## Building

```sh
./tools/get-cores.sh android     # or linux, linux-arm64, windows, windows-arm64, macos-arm64, macos-x86_64
./gradlew :app:assembleDebug     # debug APK (this fork builds arm64 in CI)
./gradlew :desktop:packageDeb    # or packageRpm, packageMsi, packageDmg
```

`tools/get-cores.sh` fetches/builds every engine at its pinned commit —
including Lantern (radiance), wstunnel, the DNS cores and Rakhsh — before
Gradle runs. Upstream engines are built in
[ZedSecure-Cores](https://github.com/CluvexStudio/ZedSecure-Cores);
[`tools/cores.txt`](tools/cores.txt) names the build each release takes.

## Credits

Original app: [ZedSecure by CluvexStudio](https://github.com/CluvexStudio/ZedSecure).
The DNSTT/VayDNS tunnel ideas and DNS-pool design come from
[SlipNet](https://github.com/anonvector/SlipNet) by anonvector (see NOTICE for
the zeddns history). ZedSecure also stands on
[Xray-core](https://github.com/XTLS/Xray-core),
[sing-box](https://github.com/SagerNet/sing-box),
[Psiphon](https://github.com/Psiphon-Labs/psiphon-tunnel-core),
[Tor](https://www.torproject.org/),
[MasterDnsVPN](https://github.com/masterking32/MasterDnsVPN),
[AmneziaWG](https://github.com/amnezia-vpn/amneziawg-go),
[OpenConnect](https://www.infradead.org/openconnect/),
[hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel) and
[zeptun](https://github.com/Noisemux/zeptun). Their licences are in
[NOTICE](NOTICE).

## License

[AGPL-3.0](LICENSE), same as upstream ZedSecure. The core also links sing-box,
Psiphon and sing-openvpn, which are GPL-3.0; section 13 of GPL-3.0 allows
combining them with AGPL-3.0 code, and each keeps its own licence. See
[NOTICE](NOTICE) for every third-party component and
[Where each part comes from](#where-each-part-comes-from) for this fork's
additions.
