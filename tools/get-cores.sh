#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARGET="${1:?android, ios, linux, linux-arm64, windows, windows-arm64, macos-arm64 or macos-x86_64}"
CACHE="${CORES_CACHE:-$ROOT/build/cores}"

# AAPT2 (Android SDK build-tools) links libicui18n.so.74; newer runner
# images no longer preinstall libicu74, so install it before Gradle runs.
if [ "$TARGET" = android ] && [ "$(uname -s)" = Linux ] && command -v apt-get >/dev/null 2>&1; then
  if ! ldconfig -p 2>/dev/null | grep -q 'libicui18n\.so\.74'; then
    SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO=sudo
    $SUDO apt-get update -qq
    $SUDO apt-get install -y -qq libicu74 || $SUDO apt-get install -y -qq libicu-dev
  fi
fi

digest() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | awk '{print $1}'
}

fetch() {
  local name=$1 asset=$2 repo tag dir base want
  read -r repo tag < <(awk -v n="$name" '$1 == n { print $2, $3 }' "$ROOT/tools/cores.txt")
  [ -n "${tag:-}" ] || { echo "$name is not in tools/cores.txt" >&2; exit 1; }
  dir="$CACHE/$repo/$tag"
  base="https://github.com/$repo/releases/download/$tag"
  mkdir -p "$dir"
  if [ ! -s "$dir/SHA256SUMS" ]; then
    curl -fsSL --retry 3 -o "$dir/SHA256SUMS" "$base/SHA256SUMS" ||
      curl -fsSL --retry 3 -o "$dir/SHA256SUMS" "$base/SHA256SUMS.txt"
  fi
  want=$(awk -v a="$asset" '$2 == a || $2 == "*" a { print $1 }' "$dir/SHA256SUMS")
  [ -n "$want" ] || { echo "$asset is not in $repo $tag" >&2; exit 1; }
  if [ ! -s "$dir/$asset" ] || [ "$(digest "$dir/$asset")" != "$want" ]; then
    curl -fsSL --retry 3 -o "$dir/$asset" "$base/$asset"
    [ "$(digest "$dir/$asset")" = "$want" ] || { echo "$asset from $repo $tag does not match its checksum" >&2; exit 1; }
  fi
  printf '%s\n' "$dir/$asset"
}

fetch_geo() {
  local asset=$1 repo tag dir base want
  read -r repo tag < <(awk '$1 == "geo" { print $2, $3 }' "$ROOT/tools/cores.txt")
  [ -n "${tag:-}" ] || { echo "geo is not in tools/cores.txt" >&2; exit 1; }
  dir="$CACHE/$repo/$tag"
  base="https://github.com/$repo/releases/download/$tag"
  mkdir -p "$dir"
  [ -s "$dir/$asset.sha256sum" ] || curl -fsSL --retry 3 -o "$dir/$asset.sha256sum" "$base/$asset.sha256sum"
  want=$(awk '{ print $1; exit }' "$dir/$asset.sha256sum")
  [ -n "$want" ] || { echo "$asset has no checksum in $repo $tag" >&2; exit 1; }
  if [ ! -s "$dir/$asset" ] || [ "$(digest "$dir/$asset")" != "$want" ]; then
    curl -fsSL --retry 3 -o "$dir/$asset" "$base/$asset"
    [ "$(digest "$dir/$asset")" = "$want" ] || { echo "$asset from $repo $tag does not match its checksum" >&2; exit 1; }
  fi
  printf '%s\n' "$dir/$asset"
}

pinned() {
  awk -v n="$1" '$1 == n { found = 1 } END { exit !found }' "$ROOT/tools/cores.txt"
}

extract() {
  if command -v unzip >/dev/null 2>&1; then
    unzip -q -o "$1" -d "$2"
  else
    "$(cygpath -S)/tar.exe" -xf "$1" -C "$2"
  fi
}

unpack() {
  local zip=$1 dest=$2
  rm -rf "$dest"
  mkdir -p "$dest"
  extract "$zip" "$dest"
}

tor_tree() {
  unpack "$1" "$2"
  cp "$ROOT/app/src/main/assets/tor/bridges_default.lst" "$2/"
  ( cd "$2" && find . -type f ! -name files.txt | sed 's#^\./##' | sort > files.txt )
}

pick() {
  local from=$1 name=$2 to=$3 src
  src=$(find "$from" -type f -name "$name" | head -1)
  [ -n "$src" ] || { echo "$name is missing from $from" >&2; exit 1; }
  cp "$src" "$to"
}

# The Aether core ships as the upstream release archive pinned in cores.txt
# (checksum-verified by fetch). Only the aether binary is taken: the pt/
# transports in the archive serve Aether's own Tor/Psiphon modes, which this
# app does not use -- chaining goes through the app's chain profiles.
fetch_aether() {
  local asset=$1 to=$2 archive dest
  archive=$(fetch aether "$asset")
  dest="$CACHE/aether-unpack"
  rm -rf "$dest"
  mkdir -p "$dest"
  case "$asset" in
    *.zip) extract "$archive" "$dest" ;;
    *) tar -xzf "$archive" -C "$dest" ;;
  esac
  if [ -f "$dest/aether.exe" ]; then
    cp "$dest/aether.exe" "$to"
  else
    pick "$dest" aether "$to"
  fi
  chmod +x "$to"
}

# --- Lantern (radiance) ---------------------------------------------------
# liblantern.so is built from source, not fetched: radiance at a pinned
# commit plus the wrapper in native/lantern (see native/lantern/README.md).
# arm64-v8a only; other ABIs ship without it and the app reports Lantern
# unavailable there. This runs inside the existing get-cores CI step, so no
# workflow change is needed.
LANTERN_COMMIT=28bf3908999f76f5e8cfd8fd302c81e8c5677c37
LANTERN_TAGS=novpn,with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_acme
GO_PINNED_VERSION=1.27.5

# Echoes a go binary >= 1.27 (radiance's floor): the system one when new
# enough, otherwise the pinned official tarball unpacked into the cache.
go_bin() {
  if command -v go >/dev/null 2>&1; then
    local v major rest minor
    v=$(go version | awk '{print $3}')
    v=${v#go}
    major=${v%%.*}
    rest=${v#*.}
    minor=${rest%%.*}
    minor=$(printf '%s' "$minor" | tr -cd '0-9')
    if [ "${major:-0}" -gt 1 ] || { [ "${major:-0}" -eq 1 ] && [ "${minor:-0}" -ge 27 ]; }; then
      command -v go
      return 0
    fi
    echo "lantern: system go $v is too old (radiance needs >= 1.27); using pinned Go $GO_PINNED_VERSION" >&2
  fi
  local os arch sha dir tarball
  case "$(uname -s)" in
    Linux) os=linux ;;
    Darwin) os=darwin ;;
    *) echo "lantern: unsupported build host $(uname -s)" >&2; return 1 ;;
  esac
  case "$(uname -m)" in
    x86_64|amd64) arch=amd64 ;;
    arm64|aarch64) arch=arm64 ;;
    *) echo "lantern: unsupported build arch $(uname -m)" >&2; return 1 ;;
  esac
  case "$os-$arch" in
    linux-amd64) sha=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91 ;;
    linux-arm64) sha=6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb ;;
    darwin-amd64) sha=bbb08a92a0f2be55a7223c6bd6856f2ef08943259fbb3544220d8087c974d636 ;;
    darwin-arm64) sha=fc3e42ad253316ca380b8c79650e5949a2070035240bcba14020400eef19d2b0 ;;
  esac
  dir="$CACHE/go$GO_PINNED_VERSION-$os-$arch"
  if [ ! -x "$dir/go/bin/go" ]; then
    tarball="$CACHE/go$GO_PINNED_VERSION.$os-$arch.tar.gz"
    mkdir -p "$CACHE"
    if [ ! -s "$tarball" ] || [ "$(digest "$tarball")" != "$sha" ]; then
      curl -fsSL --retry 3 -o "$tarball" "https://go.dev/dl/go$GO_PINNED_VERSION.$os-$arch.tar.gz"
    fi
    [ "$(digest "$tarball")" = "$sha" ] || { echo "lantern: Go tarball checksum mismatch" >&2; return 1; }
    rm -rf "$dir"
    mkdir -p "$dir"
    tar -xzf "$tarball" -C "$dir"
  fi
  printf '%s\n' "$dir/go/bin/go"
}

find_ndk() {
  local c sdk
  for c in "${ANDROID_NDK_HOME:-}" "${ANDROID_NDK_ROOT:-}"; do
    if [ -n "$c" ] && [ -d "$c/toolchains/llvm/prebuilt" ]; then
      printf '%s\n' "$c"
      return 0
    fi
  done
  for sdk in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" "$HOME/Android/Sdk" /usr/local/lib/android/sdk; do
    [ -n "$sdk" ] && [ -d "$sdk/ndk" ] || continue
    c=$(ls -d "$sdk"/ndk/* 2>/dev/null | sort -V | tail -1 || true)
    if [ -n "$c" ] && [ -d "$c/toolchains/llvm/prebuilt" ]; then
      printf '%s\n' "$c"
      return 0
    fi
  done
  return 1
}

build_lantern() {
  local jni=$1 dest="$1/arm64-v8a"
  mkdir -p "$dest"
  local abi
  for abi in armeabi-v7a x86 x86_64; do
    rm -f "$jni/$abi/liblantern.so"
  done
  local cached="$CACHE/lantern/$LANTERN_COMMIT"
  local key
  key="$(digest "$ROOT/native/lantern/main.go")-$(digest "$ROOT/native/lantern/netlink.patch")-$LANTERN_TAGS"
  if [ -s "$cached/liblantern.so" ] && [ -f "$cached/stamp" ] && [ "$(cat "$cached/stamp")" = "$key" ]; then
    cp "$cached/liblantern.so" "$dest/liblantern.so"
    if [ -s "$cached/libc++_shared.so" ]; then
      cp "$cached/libc++_shared.so" "$dest/libc++_shared.so"
    fi
    echo "lantern: reusing cached liblantern.so for radiance $LANTERN_COMMIT"
    return 0
  fi
  local go
  go=$(go_bin)
  echo "lantern: building radiance $LANTERN_COMMIT with $("$go" version)"
  local work="$CACHE/lantern/work" src="$CACHE/lantern/work/radiance"
  rm -rf "$work"
  mkdir -p "$src"
  git -C "$src" init -q
  git -C "$src" remote add origin https://github.com/getlantern/radiance.git
  git -C "$src" fetch -q --depth 1 origin "$LANTERN_COMMIT"
  git -C "$src" checkout -q --detach FETCH_HEAD
  git -C "$src" apply "$ROOT/native/lantern/netlink.patch"
  mkdir -p "$src/cmd/zedlantern"
  cp "$ROOT/native/lantern/main.go" "$src/cmd/zedlantern/main.go"
  mkdir -p "$cached"
  local out="$cached/liblantern.so"
  rm -f "$out" "$cached/libc++_shared.so"
  # Module sums in radiance's go.sum still verify downloads; GOSUMDB=off
  # only skips the checksum-database lookup, which some networks block.
  export GOPATH="$CACHE/lantern/gopath" GOCACHE="$CACHE/lantern/gocache"
  # The build's scratch can outgrow a small tmpfs /tmp.
  export GOTMPDIR="$CACHE/lantern/gotmp"
  mkdir -p "$GOTMPDIR"
  export GOTOOLCHAIN=local GOFLAGS=-mod=mod
  export GOPROXY="${GOPROXY:-https://proxy.golang.org,direct}" GOSUMDB="${GOSUMDB:-off}"
  echo "lantern: trying CGO_ENABLED=0 (pure Go)"
  if (cd "$src" && CGO_ENABLED=0 GOOS=android GOARCH=arm64 "$go" build \
        -tags "$LANTERN_TAGS" -ldflags="-s -w -checklinkname=0" \
        -o "$out" ./cmd/zedlantern); then
    echo "lantern: built with CGO_ENABLED=0; no libc++_shared.so needed"
  else
    echo "lantern: CGO_ENABLED=0 failed; falling back to CGO_ENABLED=1 with NDK clang" >&2
    local ndk
    ndk=$(find_ndk) || { echo "lantern: CGO build needs an Android NDK, none found (set ANDROID_NDK_HOME)" >&2; exit 1; }
    local prebuilt
    prebuilt=$(ls -d "$ndk"/toolchains/llvm/prebuilt/* | head -1)
    # API 24 is the app's minSdk.
    local cc="$prebuilt/bin/aarch64-linux-android24-clang"
    local cxx="$prebuilt/bin/aarch64-linux-android24-clang++"
    [ -x "$cc" ] || { echo "lantern: $cc is missing" >&2; exit 1; }
    (cd "$src" && CGO_ENABLED=1 GOOS=android GOARCH=arm64 CC="$cc" CXX="$cxx" "$go" build \
        -tags "$LANTERN_TAGS" -ldflags="-s -w -checklinkname=0" \
        -o "$out" ./cmd/zedlantern)
    local libcpp="$prebuilt/sysroot/usr/lib/aarch64-linux-android/libc++_shared.so"
    [ -s "$libcpp" ] || { echo "lantern: $libcpp is missing" >&2; exit 1; }
    cp "$libcpp" "$cached/libc++_shared.so"
    echo "lantern: built with CGO_ENABLED=1 via $cc; shipping libc++_shared.so beside it"
  fi
  chmod 644 "$out"
  cp "$out" "$dest/liblantern.so"
  if [ -s "$cached/libc++_shared.so" ]; then
    cp "$cached/libc++_shared.so" "$dest/libc++_shared.so"
  fi
  printf '%s' "$key" > "$cached/stamp"
  ls -lh "$dest/liblantern.so"
}

# --- WS tunnel (Windscribe wstunnel) -------------------------------------
# libwstunnel.so is built from source: Windscribe's open-source wstunnel
# proxy (GPL-3.0) at a pinned commit, the same core the official client
# ships for its WStunnel (type 1) and Stealth (type 2) protocols.
# arm64-v8a only, like Lantern; other ABIs ship without it and the app
# reports WS tunnel unavailable there.
WSTUNNEL_COMMIT=fb08ad73656a94c00247ae213506de751e46592f

build_wstunnel() {
  local jni=$1 dest="$1/arm64-v8a"
  mkdir -p "$dest"
  local abi
  for abi in armeabi-v7a x86 x86_64; do
    rm -f "$jni/$abi/libwstunnel.so"
  done
  local cached="$CACHE/wstunnel/$WSTUNNEL_COMMIT"
  if [ -s "$cached/libwstunnel.so" ]; then
    cp "$cached/libwstunnel.so" "$dest/libwstunnel.so"
    echo "wstunnel: reusing cached libwstunnel.so for $WSTUNNEL_COMMIT"
    return 0
  fi
  local go
  go=$(go_bin)
  echo "wstunnel: building Windscribe/wstunnel $WSTUNNEL_COMMIT with $("$go" version)"
  local work="$CACHE/wstunnel/work" src="$CACHE/wstunnel/work/wstunnel"
  rm -rf "$work"
  mkdir -p "$src"
  git -C "$src" init -q
  git -C "$src" remote add origin https://github.com/Windscribe/wstunnel.git
  git -C "$src" fetch -q --depth 1 origin "$WSTUNNEL_COMMIT"
  git -C "$src" checkout -q --detach FETCH_HEAD
  mkdir -p "$cached"
  local out="$cached/libwstunnel.so"
  rm -f "$out"
  export GOPATH="$CACHE/wstunnel/gopath" GOCACHE="$CACHE/wstunnel/gocache"
  export GOTMPDIR="$CACHE/wstunnel/gotmp"
  mkdir -p "$GOTMPDIR"
  export GOTOOLCHAIN=local GOFLAGS=-mod=mod
  export GOPROXY="${GOPROXY:-https://proxy.golang.org,direct}" GOSUMDB="${GOSUMDB:-off}"
  (cd "$src" && CGO_ENABLED=0 GOOS=android GOARCH=arm64 "$go" build \
        -ldflags="-s -w" -o "$out" .)
  chmod 644 "$out"
  cp "$out" "$dest/libwstunnel.so"
  ls -lh "$dest/libwstunnel.so"
}

case "$TARGET" in
  ios)
    dest="$ROOT/ios/Frameworks"
    mkdir -p "$dest"
    for fw in Zedcore Tor HevSocks5Tunnel Aether; do
      rm -rf "$dest/$fw.xcframework"
      extract "$(fetch ios "$fw.xcframework.zip")" "$dest"
    done
    ;;
  android)
    jni="$ROOT/app/src/main/jniLibs"
    mkdir -p "$ROOT/app/libs" "$jni"
    cp "$(fetch zedcore zedcore.aar)" "$ROOT/app/libs/zedcore.aar"
    for abi in arm64-v8a armeabi-v7a x86 x86_64; do
      mkdir -p "$jni/$abi"
      for core in tor snispoof hev zedscan openconnect; do
        extract "$(fetch "$core" "$core-android-$abi.zip")" "$jni/$abi"
      done
      # Upstream Aether has no 32-bit x86 Android build; that ABI simply
      # ships without the core and the UI reports it unavailable there.
      case "$abi" in
        arm64-v8a) fetch_aether aether-android-arm64.tar.gz "$jni/$abi/libaether.so" ;;
        armeabi-v7a) fetch_aether aether-android-armv7.tar.gz "$jni/$abi/libaether.so" ;;
        x86_64) fetch_aether aether-android-x86_64.tar.gz "$jni/$abi/libaether.so" ;;
        *) rm -f "$jni/$abi/libaether.so" ;;
      esac
    done
    unpack "$(fetch zeptun zeptun-android-jniLibs.zip)" "$CACHE/zeptun-android"
    cp -r "$CACHE/zeptun-android/jniLibs/." "$jni/"
    build_lantern "$jni"
    build_wstunnel "$jni"
    find "$jni" -name '*.so' -exec chmod +x {} +
    mkdir -p "$ROOT/app/geo"
    for dat in geoip.dat geosite.dat; do
      cp "$(fetch_geo "$dat")" "$ROOT/app/geo/$dat"
    done
    awk '$1 == "geo" { print $2 }' "$ROOT/tools/cores.txt" > "$ROOT/app/geo/geo.source"
    ;;
  linux|linux-x86_64|linux-arm64)
    if [ "$TARGET" = linux-arm64 ]; then a=-arm64; cronet=libcronet-linux-arm64.so; else a=; cronet=libcronet.so; fi
    bin="$ROOT/desktop/src/main/resources/bin/linux"
    mkdir -p "$bin"
    cp "$(fetch xray "xray-linux$a")" "$bin/xray"
    cp "$(fetch xray "$cronet")" "$bin/libcronet.so"
    cp "$(fetch zedscan "libzedscan-linux$a.so")" "$bin/libzedscan.so"
    cp "$(fetch hev "hev-linux$a")" "$bin/hev-socks5-tunnel"
    cp "$(fetch dns-tunnels "zeddns-linux$a")" "$bin/zeddns"
    cp "$(fetch dns-tunnels "masterdns-linux$a")" "$bin/masterdns"
    cp "$(fetch psiphon "psiphon-linux$a")" "$bin/psiphon"
    tor_tree "$(fetch tor "tor-linux$a.zip")" "$bin/tor"
    chmod +x "$bin/xray" "$bin/hev-socks5-tunnel" "$bin/zeddns" "$bin/masterdns" "$bin/psiphon"
    if [ "$TARGET" = linux-arm64 ]; then
      fetch_aether aether-linux-arm64.tar.gz "$bin/aether"
    else
      fetch_aether aether-linux-x86_64.tar.gz "$bin/aether"
    fi
    ;;
  windows|windows-x86_64|windows-arm64)
    bin="$ROOT/desktop/src/main/resources/bin/windows"
    mkdir -p "$bin"
    if [ "$TARGET" = windows-arm64 ]; then
      a=-arm64; cronet=libcronet-windows-arm64.dll
      rm -f "$bin/msys-2.0.dll"
      zeptun=zeptun-windows-arm64.zip; hev=hev-windows-arm64.zip; hev_files="hev-socks5-tunnel.exe"
    else
      a=; cronet=libcronet.dll
      zeptun=zeptun-windows-x86_64.zip; hev=hev-windows.zip; hev_files="hev-socks5-tunnel.exe msys-2.0.dll"
    fi
    cp "$(fetch xray "xray-windows$a.exe")" "$bin/xray.exe"
    cp "$(fetch xray "$cronet")" "$bin/libcronet.dll"
    cp "$(fetch zedscan "zedscan-windows$a.dll")" "$bin/zedscan.dll"
    unpack "$(fetch zeptun "$zeptun")" "$CACHE/zeptun-windows"
    for f in zeptun.exe wintun.dll wintun-LICENSE.txt; do pick "$CACHE/zeptun-windows" "$f" "$bin/$f"; done
    unpack "$(fetch hev "$hev")" "$CACHE/hev-windows"
    for f in $hev_files; do pick "$CACHE/hev-windows" "$f" "$bin/$f"; done
    cp "$(fetch dns-tunnels "zeddns-windows$a.exe")" "$bin/zeddns.exe"
    cp "$(fetch dns-tunnels "masterdns-windows$a.exe")" "$bin/masterdns.exe"
    cp "$(fetch psiphon "psiphon-windows$a.exe")" "$bin/psiphon.exe"
    unpack "$(fetch openconnect openconnect-windows.zip)" "$bin/openconnect"
    tor_tree "$(fetch tor tor-windows.zip)" "$bin/tor"
    if [ "$TARGET" = windows-arm64 ]; then
      rm -f "$bin/aether.exe"
    else
      fetch_aether aether-windows-x86_64.zip "$bin/aether.exe"
    fi
    ;;
  macos-arm64|macos-x86_64)
    arch=${TARGET#macos-}
    bin="$ROOT/desktop/src/main/resources/bin/macos"
    mkdir -p "$bin"
    cp "$(fetch xray "xray-macos-$arch")" "$bin/xray"
    cp "$(fetch zeptun zeptun-darwin-universal)" "$bin/zeptun"
    cp "$(fetch dns-tunnels "zeddns-macos-$arch")" "$bin/zeddns"
    cp "$(fetch dns-tunnels "masterdns-macos-$arch")" "$bin/masterdns"
    cp "$(fetch psiphon "psiphon-macos-$arch")" "$bin/psiphon"
    cp "$(fetch hev "hev-macos-$arch")" "$bin/hev-socks5-tunnel"
    cp "$(fetch zedscan "libzedscan-macos-$arch.dylib")" "$bin/libzedscan.dylib"
    tor_tree "$(fetch tor "tor-macos-$arch.zip")" "$bin/tor"
    chmod +x "$bin/xray" "$bin/zeptun" "$bin/zeddns" "$bin/masterdns" "$bin/psiphon" "$bin/hev-socks5-tunnel"
    fetch_aether "aether-macos-$arch.tar.gz" "$bin/aether"
    ;;
  *)
    echo "unknown target $TARGET" >&2
    exit 1
    ;;
esac
echo "cores for $TARGET are in place"
