#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARGET="${1:?android, ios, linux, linux-arm64, windows, windows-arm64, macos-arm64 or macos-x86_64}"
CACHE="${CORES_CACHE:-$ROOT/build/cores}"

# Compiler-environment hygiene. This script mixes host builds (cargo-ndk
# install, Go toolchains, build scripts, and any Python/maturin subprocess
# a core's build system spawns) with arm64/armv7 cross builds. Inherited
# CC/CFLAGS & friends leak across that boundary both ways: a cross CC makes
# host builds die on host flags (gcc/clang rejecting '-m64' for an aarch64
# target, e.g. maturin building pydantic-core), and host CFLAGS leak into
# cross compiles through the cc crate's generic-CFLAGS fallback. Every
# cross build below sets exactly the target-specific variables it needs
# inline, so drop the inherited ones up front. ANDROID_NDK_HOME/ROOT are
# kept: find_ndk() reads them.
unset CC CXX CFLAGS CXXFLAGS CPPFLAGS LDFLAGS AR RANLIB STRIP LD \
  TARGET_CC TARGET_CXX TARGET_AR TARGET_RANLIB HOST_CC HOST_CXX \
  RUSTFLAGS CARGO_BUILD_TARGET \
  CC_aarch64_linux_android CXX_aarch64_linux_android \
  CFLAGS_aarch64_linux_android CXXFLAGS_aarch64_linux_android \
  AR_aarch64_linux_android RANLIB_aarch64_linux_android \
  CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER \
  CC_armv7_linux_androideabi CXX_armv7_linux_androideabi \
  CFLAGS_armv7_linux_androideabi CXXFLAGS_armv7_linux_androideabi \
  AR_armv7_linux_androideabi RANLIB_armv7_linux_androideabi \
  CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER \
  RUST_ANDROID_GRADLE_CC RUST_ANDROID_GRADLE_AR \
  ANDROID_ABI ANDROID_PLATFORM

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

# Cores built from source ship for both ARM ABIs, so armeabi-v7a is as
# complete as arm64-v8a; x86/x86_64 still ship without them and the app
# reports those engines unavailable there.
CORE_ABIS="arm64-v8a armeabi-v7a"

# GOARCH for an Android ABI (armv7 also needs GOARM=7 at build time).
goarch_for_abi() {
  case "$1" in
    arm64-v8a) echo arm64 ;;
    armeabi-v7a) echo arm ;;
    *) echo "goarch_for_abi: unsupported ABI $1" >&2; return 1 ;;
  esac
}

# Per-ABI cache directory under a core's cache root. arm64-v8a keeps the
# legacy root layout so existing CI caches stay valid; other ABIs get a
# subdirectory, so a cached arm64 lib can never be served as armv7.
abi_cache_dir() {
  if [ "$2" = arm64-v8a ]; then echo "$1"; else echo "$1/$2"; fi
}

# Exports GOOS/GOARCH/GOARM/CGO_ENABLED (and CC/CXX when needed) for a Go
# Android build of one ABI. arm64 builds CGO-free as before; android/arm
# cannot: Go requires external (cgo) linking for android/arm PIEs
# ("android/arm requires external (cgo) linking, but cgo is not
# enabled"), so armv7 Go cores build with CGO_ENABLED=1 and the NDK's
# armv7a clang. That makes the NDK a hard requirement for armv7 Go cores
# (CI already installs it for the Rust cores).
setup_go_android() {
  local abi=$1
  GOARCH=$(goarch_for_abi "$abi") || return 1
  export GOOS=android GOARCH GOARM=7
  if [ "$abi" = armeabi-v7a ]; then
    local ndk prebuilt
    ndk=$(find_ndk) || { echo "go $abi build needs an Android NDK, none found (set ANDROID_NDK_HOME)" >&2; return 1; }
    prebuilt=$(ls -d "$ndk"/toolchains/llvm/prebuilt/* | head -1)
    CC="$prebuilt/bin/armv7a-linux-androideabi24-clang"
    CXX="$prebuilt/bin/armv7a-linux-androideabi24-clang++"
    [ -x "$CC" ] || { echo "go $abi build: $CC is missing" >&2; return 1; }
    CGO_ENABLED=1
    export CC CXX CGO_ENABLED
  else
    CGO_ENABLED=0
    export CGO_ENABLED
    unset CC CXX
  fi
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

fetch_geo_tag() {
  local repo=$1 tag=$2 asset=$3 dir base want
  dir="$CACHE/$repo/$tag"
  base="https://github.com/$repo/releases/download/$tag"
  mkdir -p "$dir"
  if [ ! -s "$dir/$asset.sha256sum" ]; then
    curl -fsSL --retry 3 -o "$dir/$asset.sha256sum" "$base/$asset.sha256sum" || return 1
  fi
  want=$(awk '{ print $1; exit }' "$dir/$asset.sha256sum")
  [ -n "$want" ] || { echo "$asset has no checksum in $repo $tag" >&2; return 1; }
  if [ ! -s "$dir/$asset" ] || [ "$(digest "$dir/$asset")" != "$want" ]; then
    curl -fsSL --retry 3 -o "$dir/$asset" "$base/$asset" || return 1
    [ "$(digest "$dir/$asset")" = "$want" ] ||
      { echo "$asset from $repo $tag does not match its checksum" >&2; return 1; }
  fi
  printf '%s\n' "$dir/$asset"
}

fetch_geo() {
  local asset=$1 repo tag latest
  read -r repo tag < <(awk '$1 == "geo" { print $2, $3 }' "$ROOT/tools/cores.txt")
  [ -n "${tag:-}" ] || { echo "geo is not in tools/cores.txt" >&2; exit 1; }
  if fetch_geo_tag "$repo" "$tag" "$asset"; then
    return 0
  fi
  # Upstream prunes old Iran-v2ray-rules releases, so a pinned tag can
  # vanish (404) and take CI down with it. Fall back once to the latest
  # release, still verifying the asset checksum; the resolved tag is
  # cached so geoip.dat and geosite.dat come from the same release.
  latest=""
  [ -s "$CACHE/geo-latest-tag" ] && latest=$(cat "$CACHE/geo-latest-tag")
  if [ -z "$latest" ]; then
    latest=$(curl -fsSL -H "Accept: application/vnd.github+json" \
      "https://api.github.com/repos/$repo/releases/latest" |
      sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -1) || latest=""
    if [ -n "$latest" ]; then
      mkdir -p "$CACHE"
      printf '%s' "$latest" > "$CACHE/geo-latest-tag"
    fi
  fi
  if [ -n "$latest" ] && [ "$latest" != "$tag" ]; then
    echo "::warning::pinned geo release $repo $tag is unavailable; retrying with latest $latest" >&2
    fetch_geo_tag "$repo" "$latest" "$asset" && return 0
  fi
  echo "$asset could not be fetched from $repo (pinned $tag, latest ${latest:-unknown})" >&2
  exit 1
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
# arm64-v8a + armeabi-v7a; x86/x86_64 ship without it and the app reports
# Lantern unavailable there. This runs inside the existing get-cores CI step, so no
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
  local jni=$1
  local abi
  for abi in x86 x86_64; do
    rm -f "$jni/$abi/liblantern.so"
  done
  local cached="$CACHE/lantern/$LANTERN_COMMIT"
  local key
  key="$(digest "$ROOT/native/lantern/main.go")-$(digest "$ROOT/native/lantern/netlink.patch")-$LANTERN_TAGS"
  local missing=""
  for abi in $CORE_ABIS; do
    local acached dest
    acached=$(abi_cache_dir "$cached" "$abi")
    dest="$jni/$abi"
    mkdir -p "$dest"
    if [ -s "$acached/liblantern.so" ] && [ -f "$acached/stamp" ] && [ "$(cat "$acached/stamp")" = "$key" ]; then
      cp "$acached/liblantern.so" "$dest/liblantern.so"
      if [ -s "$acached/libc++_shared.so" ]; then
        cp "$acached/libc++_shared.so" "$dest/libc++_shared.so"
      fi
      echo "lantern: reusing cached liblantern.so ($abi) for radiance $LANTERN_COMMIT"
    else
      missing="$missing $abi"
    fi
  done
  [ -n "$missing" ] || return 0
  local go
  go=$(go_bin)
  echo "lantern: building radiance $LANTERN_COMMIT for$missing with $("$go" version)"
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
  # Module sums in radiance's go.sum still verify downloads; GOSUMDB=off
  # only skips the checksum-database lookup, which some networks block.
  export GOPATH="$CACHE/lantern/gopath" GOCACHE="$CACHE/lantern/gocache"
  # The build's scratch can outgrow a small tmpfs /tmp.
  export GOTMPDIR="$CACHE/lantern/gotmp"
  mkdir -p "$GOTMPDIR"
  export GOTOOLCHAIN=local GOFLAGS=-mod=mod
  export GOPROXY="${GOPROXY:-https://proxy.golang.org,direct}" GOSUMDB="${GOSUMDB:-off}"
  for abi in $missing; do
    local acached dest goarch
    acached=$(abi_cache_dir "$cached" "$abi")
    dest="$jni/$abi"
    goarch=$(goarch_for_abi "$abi")
    mkdir -p "$acached"
    local out="$acached/liblantern.so"
    rm -f "$out" "$acached/libc++_shared.so"
    echo "lantern: trying CGO_ENABLED=0 (pure Go) for $abi"
    if [ "$abi" = arm64-v8a ] && (cd "$src" && CGO_ENABLED=0 GOOS=android GOARCH="$goarch" GOARM=7 "$go" build \
          -tags "$LANTERN_TAGS" -ldflags="-s -w -checklinkname=0" \
          -o "$out" ./cmd/zedlantern); then
      echo "lantern: built $abi with CGO_ENABLED=0; no libc++_shared.so needed"
    else
      echo "lantern: CGO_ENABLED=0 failed for $abi; falling back to CGO_ENABLED=1 with NDK clang" >&2
      local ndk
      ndk=$(find_ndk) || { echo "lantern: CGO build needs an Android NDK, none found (set ANDROID_NDK_HOME)" >&2; exit 1; }
      local prebuilt triple
      prebuilt=$(ls -d "$ndk"/toolchains/llvm/prebuilt/* | head -1)
      # API 24 is the app's minSdk.
      case "$abi" in
        arm64-v8a) triple=aarch64-linux-android ;;
        armeabi-v7a) triple=armv7a-linux-androideabi ;;
      esac
      local cc="$prebuilt/bin/${triple}24-clang"
      local cxx="$prebuilt/bin/${triple}24-clang++"
      [ -x "$cc" ] || { echo "lantern: $cc is missing" >&2; exit 1; }
      (cd "$src" && CGO_ENABLED=1 GOOS=android GOARCH="$goarch" GOARM=7 CC="$cc" CXX="$cxx" "$go" build \
          -tags "$LANTERN_TAGS" -ldflags="-s -w -checklinkname=0" \
          -o "$out" ./cmd/zedlantern)
      local libcpp_triple="$triple"
      [ "$abi" = armeabi-v7a ] && libcpp_triple=arm-linux-androideabi
      local libcpp="$prebuilt/sysroot/usr/lib/$libcpp_triple/libc++_shared.so"
      [ -s "$libcpp" ] || { echo "lantern: $libcpp is missing" >&2; exit 1; }
      cp "$libcpp" "$acached/libc++_shared.so"
      echo "lantern: built $abi with CGO_ENABLED=1 via $cc; shipping libc++_shared.so beside it"
    fi
    chmod 644 "$out"
    cp "$out" "$dest/liblantern.so"
    if [ -s "$acached/libc++_shared.so" ]; then
      cp "$acached/libc++_shared.so" "$dest/libc++_shared.so"
    fi
    printf '%s' "$key" > "$acached/stamp"
    ls -lh "$dest/liblantern.so"
  done
}

# --- WS tunnel (Windscribe wstunnel) -------------------------------------
# libwstunnel.so is built from source: Windscribe's open-source wstunnel
# proxy (GPL-3.0) at a pinned commit, the same core the official client
# ships for its WStunnel (type 1) and Stealth (type 2) protocols.
# arm64-v8a + armeabi-v7a, like Lantern; x86/x86_64 ship without it and
# the app reports WS tunnel unavailable there.
WSTUNNEL_COMMIT=fb08ad73656a94c00247ae213506de751e46592f

build_wstunnel() {
  local jni=$1
  local abi
  for abi in x86 x86_64; do
    rm -f "$jni/$abi/libwstunnel.so"
  done
  local cached="$CACHE/wstunnel/$WSTUNNEL_COMMIT"
  local missing=""
  for abi in $CORE_ABIS; do
    local acached dest
    acached=$(abi_cache_dir "$cached" "$abi")
    dest="$jni/$abi"
    mkdir -p "$dest"
    if [ -s "$acached/libwstunnel.so" ]; then
      cp "$acached/libwstunnel.so" "$dest/libwstunnel.so"
      echo "wstunnel: reusing cached libwstunnel.so ($abi) for $WSTUNNEL_COMMIT"
    else
      missing="$missing $abi"
    fi
  done
  [ -n "$missing" ] || return 0
  local go
  go=$(go_bin)
  echo "wstunnel: building Windscribe/wstunnel $WSTUNNEL_COMMIT for$missing with $("$go" version)"
  local work="$CACHE/wstunnel/work" src="$CACHE/wstunnel/work/wstunnel"
  rm -rf "$work"
  mkdir -p "$src"
  git -C "$src" init -q
  git -C "$src" remote add origin https://github.com/Windscribe/wstunnel.git
  git -C "$src" fetch -q --depth 1 origin "$WSTUNNEL_COMMIT"
  git -C "$src" checkout -q --detach FETCH_HEAD
  export GOPATH="$CACHE/wstunnel/gopath" GOCACHE="$CACHE/wstunnel/gocache"
  export GOTMPDIR="$CACHE/wstunnel/gotmp"
  mkdir -p "$GOTMPDIR"
  export GOTOOLCHAIN=local GOFLAGS=-mod=mod
  export GOPROXY="${GOPROXY:-https://proxy.golang.org,direct}" GOSUMDB="${GOSUMDB:-off}"
  for abi in $missing; do
    local acached dest goarch
    acached=$(abi_cache_dir "$cached" "$abi")
    dest="$jni/$abi"
    goarch=$(goarch_for_abi "$abi")
    mkdir -p "$acached"
    local out="$acached/libwstunnel.so"
    rm -f "$out"
    setup_go_android "$abi"
    (cd "$src" && "$go" build -ldflags="-s -w" -o "$out" .)
    chmod 644 "$out"
    cp "$out" "$dest/libwstunnel.so"
    ls -lh "$dest/libwstunnel.so"
  done
}

# --- Rakhsh (mosi VPN core) ----------------------------------------------
# librakhsh_jni.so is built from the vendored sources in native/rakhsh,
# native/rakhsh-jni and native/shabdiz (copied from mosi-vpn-android-v2)
# with cargo-ndk. arm64-v8a + armeabi-v7a, like Lantern; x86/x86_64 ship
# without it and the app reports the Rakhsh core unavailable there.
build_rakhsh() {
  local jni=$1
  local abi
  for abi in x86 x86_64; do
    rm -f "$jni/$abi/librakhsh_jni.so"
  done
  local cached="$CACHE/rakhsh"
  mkdir -p "$cached"
  local key
  key=$(find "$ROOT/native/rakhsh" "$ROOT/native/rakhsh-jni" "$ROOT/native/shabdiz" \
      \( -name '*.rs' -o -name 'Cargo.toml' -o -name 'Cargo.lock' \) -type f \
      | sort | xargs cat | if command -v sha256sum >/dev/null 2>&1; then sha256sum; else shasum -a 256; fi \
      | awk '{print $1}')
  # arm64-v8a keeps the legacy cache path; armeabi-v7a lives beside it.
  if [ -s "$cached/librakhsh_jni.so" ] && [ -s "$cached/armeabi-v7a/librakhsh_jni.so" ] \
      && [ -f "$cached/stamp" ] && [ "$(cat "$cached/stamp")" = "$key" ]; then
    for abi in $CORE_ABIS; do
      mkdir -p "$jni/$abi"
      cp "$(abi_cache_dir "$cached" "$abi")/librakhsh_jni.so" "$jni/$abi/librakhsh_jni.so"
    done
    echo "rakhsh: reusing cached librakhsh_jni.so (arm64-v8a + armeabi-v7a)"
    return 0
  fi
  command -v cargo >/dev/null 2>&1 || {
    echo "rakhsh: cargo is required to build librakhsh_jni.so (install Rust)" >&2
    exit 1
  }
  if command -v rustup >/dev/null 2>&1; then
    rustup target add aarch64-linux-android armv7-linux-androideabi >/dev/null 2>&1 || true
  fi
  if ! cargo ndk --version >/dev/null 2>&1; then
    echo "rakhsh: installing cargo-ndk 3.5.4"
    # cargo-ndk is a host tool: build it with a clean host environment so
    # no cross compiler/flags leak into its (or its build scripts') build.
    env -u CC -u CXX -u CFLAGS -u CXXFLAGS -u CPPFLAGS -u LDFLAGS \
      -u AR -u RANLIB -u TARGET_CC -u TARGET_CXX -u RUSTFLAGS \
      -u CARGO_BUILD_TARGET -u CC_aarch64_linux_android \
      -u CXX_aarch64_linux_android -u CFLAGS_aarch64_linux_android \
      -u CXXFLAGS_aarch64_linux_android -u AR_aarch64_linux_android \
      -u RANLIB_aarch64_linux_android \
      -u CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER \
      -u CC_armv7_linux_androideabi -u CXX_armv7_linux_androideabi \
      -u CFLAGS_armv7_linux_androideabi -u CXXFLAGS_armv7_linux_androideabi \
      -u AR_armv7_linux_androideabi -u RANLIB_armv7_linux_androideabi \
      -u CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER \
      HOST_CC=cc HOST_CXX=c++ \
      cargo install cargo-ndk --version 3.5.4 --locked
  fi
  local ndk
  ndk=$(find_ndk) || {
    echo "rakhsh: cargo-ndk needs an Android NDK, none found (set ANDROID_NDK_HOME)" >&2
    exit 1
  }
  echo "rakhsh: building librakhsh_jni.so (arm64-v8a + armeabi-v7a) with NDK $ndk"
  rm -rf "$cached/jniLibs"
  mkdir -p "$cached/jniLibs"
  (cd "$ROOT/native/rakhsh-jni" && \
    env -u CC -u CXX -u CFLAGS -u CXXFLAGS -u CPPFLAGS -u LDFLAGS \
      -u AR -u RANLIB -u TARGET_CC -u TARGET_CXX \
      HOST_CC=cc HOST_CXX=c++ \
    ANDROID_NDK_HOME="$ndk" CARGO_TARGET_DIR="$cached/target" \
    cargo ndk -t arm64-v8a -t armeabi-v7a --platform 24 -o "$cached/jniLibs" \
      build --release --locked)
  for abi in $CORE_ABIS; do
    local out="$cached/jniLibs/$abi/librakhsh_jni.so"
    [ -s "$out" ] || { echo "rakhsh: $out was not produced" >&2; exit 1; }
    local acached
    acached=$(abi_cache_dir "$cached" "$abi")
    mkdir -p "$acached" "$jni/$abi"
    cp "$out" "$acached/librakhsh_jni.so"
    chmod 644 "$acached/librakhsh_jni.so"
    cp "$acached/librakhsh_jni.so" "$jni/$abi/librakhsh_jni.so"
    ls -lh "$jni/$abi/librakhsh_jni.so"
  done
  printf '%s' "$key" > "$cached/stamp"
}

# --- Native DNS cores (dnscore) ------------------------------------------
# Process cores for the DNS-tunnel engines zeddns does not cover:
# soar, cottendns and slipstream are hard builds (a failure fails this
# script, so a release never silently loses a core); noizdns is
# best-effort with a loud warning because its upstream has not always
# been fetchable -- the app then reports NoizDNS unavailable. Wrappers
# and the argument contract live in native/dnscore/ (see its README).
# arm64-v8a + armeabi-v7a, like Lantern/wstunnel. All commits pinned by SHA.
SOAR_COMMIT=8e947a7733796954418fbc0027d6f81ea8ec71fb
COTTENDNS_COMMIT=ac8e86ed83a5006ab320468daaebe759d9574da6
SLIPSTREAM_COMMIT=7de506b222c83ae97a19a618e33fe26899af1bd5
NOIZDNS_COMMIT=f76c585093c7c31e9be6c10a1b425be033eb4938
# noizdns's go.mod replaces dnstt with a sibling ../dnstt checkout.
NOIZDNS_DNSTT_COMMIT=fcb87c37a1b36ef7cde08918deafd13fd5ebe6ff

fetch_pinned() {
  local repo=$1 commit=$2 dest=$3
  rm -rf "$dest"
  mkdir -p "$dest"
  git -C "$dest" init -q || return 1
  git -C "$dest" remote add origin "https://github.com/$repo.git" || return 1
  git -C "$dest" fetch -q --depth 1 origin "$commit" || return 1
  git -C "$dest" checkout -q --detach FETCH_HEAD || return 1
}

# build_go_dnscore <jni> <engine> <lib> <repo> <commit> <wrapper> <cmd>
# Copies the wrapper into the pinned checkout as cmd/<cmd>/main.go and
# builds it CGO-free for android arm64+armv7. Extra args, when present, are a
# sibling checkout: <repo> <commit> <dirname beside the main checkout>.
build_go_dnscore() {
  local jni=$1 engine=$2 lib=$3 repo=$4 commit=$5 wrapper=$6 cmd=$7
  local abi
  for abi in x86 x86_64; do
    rm -f "$jni/$abi/$lib"
  done
  local cached="$CACHE/dnscore/$engine/$commit"
  local key
  key="$(digest "$wrapper")"
  if [ $# -ge 10 ]; then key="$key-$9"; fi
  local missing=""
  for abi in $CORE_ABIS; do
    local acached dest
    acached=$(abi_cache_dir "$cached" "$abi")
    dest="$jni/$abi"
    mkdir -p "$dest"
    if [ -s "$acached/$lib" ] && [ -f "$acached/stamp" ] && [ "$(cat "$acached/stamp")" = "$key" ]; then
      cp "$acached/$lib" "$dest/$lib"
      echo "$engine: reusing cached $lib ($abi) for $repo $commit"
    else
      missing="$missing $abi"
    fi
  done
  [ -n "$missing" ] || return 0
  local go
  go=$(go_bin) || return 1
  echo "$engine: building $repo $commit for$missing with $("$go" version)"
  local work="$CACHE/dnscore/$engine/work" src="$CACHE/dnscore/$engine/work/src"
  fetch_pinned "$repo" "$commit" "$src" || return 1
  if [ $# -ge 10 ]; then
    fetch_pinned "$8" "$9" "$work/${10}" || return 1
  fi
  mkdir -p "$src/cmd/$cmd" || return 1
  cp "$wrapper" "$src/cmd/$cmd/main.go" || return 1
  export GOPATH="$CACHE/dnscore/$engine/gopath" GOCACHE="$CACHE/dnscore/$engine/gocache"
  export GOTMPDIR="$CACHE/dnscore/$engine/gotmp"
  mkdir -p "$GOTMPDIR" || return 1
  export GOTOOLCHAIN=local GOFLAGS=-mod=mod
  export GOPROXY="${GOPROXY:-https://proxy.golang.org,direct}" GOSUMDB="${GOSUMDB:-off}"
  for abi in $missing; do
    local acached dest goarch
    acached=$(abi_cache_dir "$cached" "$abi")
    dest="$jni/$abi"
    goarch=$(goarch_for_abi "$abi") || return 1
    mkdir -p "$acached" || return 1
    local out="$acached/$lib"
    rm -f "$out"
    setup_go_android "$abi" || return 1
    (cd "$src" && "$go" build -ldflags="-s -w" -o "$out" "./cmd/$cmd") || return 1
    [ -s "$out" ] || { echo "$engine: build produced no $lib ($abi)" >&2; return 1; }
    chmod 644 "$out"
    cp "$out" "$dest/$lib" || return 1
    printf '%s' "$key" > "$acached/stamp"
    ls -lh "$dest/$lib"
  done
}

# Slipstream ships two files: the Go shim (libslipstream.so, speaks the
# dnscore contract and forwards to the client) and the unmodified Rust
# client (libslipstream-client.so). Hard build: missing cargo/rustup,
# NDK, cmake or perl fails loudly instead of shipping without it.
build_slipstream() {
  local jni=$1
  local abi
  for abi in x86 x86_64; do
    rm -f "$jni/$abi/libslipstream.so" "$jni/$abi/libslipstream-client.so"
  done
  local cached="$CACHE/dnscore/slipstream/$SLIPSTREAM_COMMIT"
  local key
  # v2: picoquic cmake explicit OpenSSL library paths (see below); the
  # marker invalidates cores cached by the pre-fix build logic.
  # v3: per-ABI picoquic build tree (see the rm below); invalidates any
  # armv7 core cached from the mixed-ABI build.
  key="$(digest "$ROOT/native/dnscore/slipstream/main.go")-openssl-libs-v3"
  local missing=""
  for abi in $CORE_ABIS; do
    local acached dest
    acached=$(abi_cache_dir "$cached" "$abi")
    dest="$jni/$abi"
    mkdir -p "$dest"
    if [ -s "$acached/libslipstream.so" ] && [ -s "$acached/libslipstream-client.so" ] &&
       [ -f "$acached/stamp" ] && [ "$(cat "$acached/stamp")" = "$key" ]; then
      cp "$acached/libslipstream.so" "$acached/libslipstream-client.so" "$dest/"
      echo "slipstream: reusing cached cores ($abi) for Mygod/slipstream-rust $SLIPSTREAM_COMMIT"
    else
      missing="$missing $abi"
    fi
  done
  [ -n "$missing" ] || return 0
  local ndk
  ndk=$(find_ndk) || { echo "slipstream: needs an Android NDK, none found (set ANDROID_NDK_HOME)" >&2; return 1; }
  local tool
  for tool in cmake perl; do
    command -v "$tool" >/dev/null 2>&1 || {
      echo "slipstream: $tool is required (picoquic/openssl-vendored build) and missing" >&2
      return 1
    }
  done
  if ! command -v cargo >/dev/null 2>&1; then
    echo "slipstream: cargo missing; installing rustup (minimal, stable)"
    curl -fsSL --retry 3 https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable || return 1
    export PATH="$HOME/.cargo/bin:$PATH"
  fi
  command -v cargo >/dev/null 2>&1 || { echo "slipstream: cargo still missing after rustup install" >&2; return 1; }
  if command -v rustup >/dev/null 2>&1; then
    rustup target add aarch64-linux-android armv7-linux-androideabi || return 1
  fi
  local go
  go=$(go_bin) || return 1
  echo "slipstream: building Mygod/slipstream-rust $SLIPSTREAM_COMMIT with $(cargo --version)"
  local work="$CACHE/dnscore/slipstream/work" src="$CACHE/dnscore/slipstream/work/src"
  fetch_pinned Mygod/slipstream-rust "$SLIPSTREAM_COMMIT" "$src" || return 1
  # picoquic (+ picotls) is a submodule; the upstream build.rs drives
  # its cmake build for Android from ANDROID_NDK_HOME/ABI/PLATFORM.
  git -C "$src" submodule update --init --recursive vendor/picoquic || return 1
  # The Android CMake toolchain sets CMAKE_FIND_ROOT_PATH_MODE_LIBRARY=ONLY,
  # which re-roots FindOpenSSL's library search into the NDK sysroot: the
  # vendored OpenSSL headers (passed explicitly) are found, but libcrypto
  # under OPENSSL_ROOT_DIR is not, and picoquic configure dies with
  # "missing: OPENSSL_CRYPTO_LIBRARY". Explicit -D library paths are not
  # re-rooted, so teach the upstream script to derive them from
  # OPENSSL_ROOT_DIR (which slipstream-ffi's build.rs sets to the vendored
  # openssl-sys install) when they are not already set.
  python3 - "$src/scripts/build_picoquic.sh" <<'PYEOF' || return 1
import pathlib, sys
path = pathlib.Path(sys.argv[1])
text = path.read_text()
marker = "OPENSSL_CRYPTO_LIBRARY=${OPENSSL_ROOT_DIR}"
if marker in text:
    sys.exit(0)
anchor = 'cmake -S "${PICOQUIC_DIR}"'
if text.count(anchor) != 1:
    sys.exit("build_picoquic.sh: cmake anchor not found exactly once")
block = """# ZedSecurePlus: explicit OpenSSL library paths (Android find-root ONLY
# mode hides libcrypto under OPENSSL_ROOT_DIR from FindOpenSSL).
if [[ -n "${OPENSSL_ROOT_DIR:-}" && -z "${OPENSSL_CRYPTO_LIBRARY:-}" ]]; then
  for _ssl_libdir in lib lib64; do
    if [[ -f "${OPENSSL_ROOT_DIR}/${_ssl_libdir}/libcrypto.a" ]]; then
      CMAKE_ARGS+=("-DOPENSSL_CRYPTO_LIBRARY=${OPENSSL_ROOT_DIR}/${_ssl_libdir}/libcrypto.a")
      if [[ -f "${OPENSSL_ROOT_DIR}/${_ssl_libdir}/libssl.a" ]]; then
        CMAKE_ARGS+=("-DOPENSSL_SSL_LIBRARY=${OPENSSL_ROOT_DIR}/${_ssl_libdir}/libssl.a")
      fi
      break
    fi
  done
fi

"""
path.write_text(text.replace(anchor, block + anchor, 1))
PYEOF
  mkdir -p "$cached" || return 1
  local prebuilt ar
  prebuilt=$(ls -d "$ndk"/toolchains/llvm/prebuilt/* | head -1)
  ar="$prebuilt/bin/llvm-ar"
  export GOPATH="$CACHE/dnscore/slipstream/gopath" GOCACHE="$CACHE/dnscore/slipstream/gocache"
  export GOTMPDIR="$CACHE/dnscore/slipstream/gotmp"
  mkdir -p "$GOTMPDIR" || return 1
  export GOTOOLCHAIN=local
  for abi in $missing; do
    local acached dest goarch triple rust_target
    acached=$(abi_cache_dir "$cached" "$abi")
    dest="$jni/$abi"
    goarch=$(goarch_for_abi "$abi") || return 1
    case "$abi" in
      arm64-v8a) triple=aarch64-linux-android; rust_target=aarch64-linux-android ;;
      armeabi-v7a) triple=armv7a-linux-androideabi; rust_target=armv7-linux-androideabi ;;
    esac
    # API 24 is the app's minSdk.
    local cc="$prebuilt/bin/${triple}24-clang"
    local cxx="$prebuilt/bin/${triple}24-clang++"
    [ -x "$cc" ] || { echo "slipstream: $cc is missing" >&2; return 1; }
    mkdir -p "$acached" || return 1
    rm -f "$acached/libslipstream.so" "$acached/libslipstream-client.so"
    setup_go_android "$abi" || return 1
    (cd "$ROOT/native/dnscore/slipstream" && \
          "$go" build -ldflags="-s -w" -o "$acached/libslipstream.so" main.go) || return 1
    # Generic CC/CFLAGS stay unset (see the hygiene note at the top): the
    # cc crate falls back to them for the cross target, and host build
    # scripts/subprocesses must not inherit a cross compiler. HOST_CC/HOST_CXX
    # pin host compilations to the host toolchain explicitly. Each ABI gets
    # its own CARGO_TARGET_DIR, but that alone is not enough: slipstream-ffi's
    # build.rs builds picoquic into a fixed .picoquic-build tree inside the
    # source checkout (visible as -L .../src/.picoquic-build at link time),
    # shared across ABIs. The arm64 run populated it first and the armv7 run
    # reused its arm64 cmake cache/objects, so linking the armv7 client died
    # with "bbr.c.o is incompatible with armelf_linux_eabi" (CI 2026-12-26).
    # Remove the tree before every ABI so picoquic is configured and compiled
    # fresh for ANDROID_ABI each time.
    rm -rf "$src/.picoquic-build"
    local triple_env
    triple_env=$(echo "$rust_target" | tr '-' '_')
    env -u CC -u CXX -u CFLAGS -u CXXFLAGS -u CPPFLAGS -u LDFLAGS \
    -u AR -u RANLIB -u TARGET_CC -u TARGET_CXX \
    HOST_CC=cc HOST_CXX=c++ \
    ANDROID_NDK_HOME="$ndk" ANDROID_ABI="$abi" ANDROID_PLATFORM=android-24 \
    CMAKE_ANDROID_ARCH_ABI="$abi" \
    CMAKE_TOOLCHAIN_FILE="$ndk/build/cmake/android.toolchain.cmake" \
    "CC_${triple_env}=$cc" "CXX_${triple_env}=$cxx" \
    "AR_${triple_env}=$ar" "RANLIB_${triple_env}=$prebuilt/bin/llvm-ranlib" \
    "CARGO_TARGET_$(echo "$triple_env" | tr '[:lower:]' '[:upper:]')_LINKER=$cc" \
    RUST_ANDROID_GRADLE_CC="$cc" RUST_ANDROID_GRADLE_AR="$ar" \
    CARGO_TARGET_DIR="$work/target-$abi" \
      cargo build --manifest-path "$src/Cargo.toml" -p slipstream-client \
        --release --target "$rust_target" \
        --features openssl-vendored,picoquic-minimal-build || return 1
    local client="$work/target-$abi/$rust_target/release/slipstream-client"
    [ -s "$client" ] || { echo "slipstream: cargo produced no slipstream-client binary ($abi)" >&2; return 1; }
    cp "$client" "$acached/libslipstream-client.so" || return 1
    if [ -x "$prebuilt/bin/llvm-strip" ]; then
      "$prebuilt/bin/llvm-strip" "$acached/libslipstream-client.so" || true
    fi
    chmod 644 "$acached/libslipstream.so" "$acached/libslipstream-client.so"
    cp "$acached/libslipstream.so" "$acached/libslipstream-client.so" "$dest/" || return 1
    printf '%s' "$key" > "$acached/stamp"
    ls -lh "$dest/libslipstream.so" "$dest/libslipstream-client.so"
  done
}

# --- Geph (geph5-client) ---------------------------------------------------
# libgeph.so is the upstream geph5-client binary (geph-official/geph5,
# MPL-2.0) built from source at a pinned commit with cargo-ndk, like
# Rakhsh. arm64-v8a + armeabi-v7a; x86/x86_64 ship without it and the
# app reports Geph unavailable there. See native/geph/README.md.
GEPH_COMMIT=36d4053f051e3a3d9f462e387f8d879ced88cb2a

build_geph() {
  local jni=$1
  local abi
  for abi in x86 x86_64; do
    rm -f "$jni/$abi/libgeph.so"
  done
  local cached="$CACHE/geph/$GEPH_COMMIT"
  mkdir -p "$cached"
  # The feature set is part of the cache key: aws_lambda is one of the
  # broker transports in the shipped config, so a build without it
  # must never be reused for one with it.
  local key="aws_lambda"
  # arm64-v8a keeps the legacy cache path; armeabi-v7a lives beside it.
  if [ -s "$cached/libgeph.so" ] && [ -s "$cached/armeabi-v7a/libgeph.so" ] \
      && [ -f "$cached/stamp" ] && [ "$(cat "$cached/stamp")" = "$key" ]; then
    for abi in $CORE_ABIS; do
      mkdir -p "$jni/$abi"
      cp "$(abi_cache_dir "$cached" "$abi")/libgeph.so" "$jni/$abi/libgeph.so"
    done
    echo "geph: reusing cached libgeph.so (arm64-v8a + armeabi-v7a) for geph5 $GEPH_COMMIT"
    return 0
  fi
  command -v cargo >/dev/null 2>&1 || {
    echo "geph: cargo is required to build libgeph.so (install Rust)" >&2
    exit 1
  }
  if command -v rustup >/dev/null 2>&1; then
    rustup target add aarch64-linux-android armv7-linux-androideabi >/dev/null 2>&1 || true
  fi
  if ! cargo ndk --version >/dev/null 2>&1; then
    echo "geph: installing cargo-ndk 3.5.4"
    # Host tool, clean host environment (see build_rakhsh).
    env -u CC -u CXX -u CFLAGS -u CXXFLAGS -u CPPFLAGS -u LDFLAGS \
      -u AR -u RANLIB -u TARGET_CC -u TARGET_CXX -u RUSTFLAGS \
      -u CARGO_BUILD_TARGET -u CC_aarch64_linux_android \
      -u CXX_aarch64_linux_android -u CFLAGS_aarch64_linux_android \
      -u CXXFLAGS_aarch64_linux_android -u AR_aarch64_linux_android \
      -u RANLIB_aarch64_linux_android \
      -u CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER \
      -u CC_armv7_linux_androideabi -u CXX_armv7_linux_androideabi \
      -u CFLAGS_armv7_linux_androideabi -u CXXFLAGS_armv7_linux_androideabi \
      -u AR_armv7_linux_androideabi -u RANLIB_armv7_linux_androideabi \
      -u CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER \
      HOST_CC=cc HOST_CXX=c++ \
      cargo install cargo-ndk --version 3.5.4 --locked
  fi
  local ndk
  ndk=$(find_ndk) || {
    echo "geph: cargo-ndk needs an Android NDK, none found (set ANDROID_NDK_HOME)" >&2
    exit 1
  }
  echo "geph: building geph5-client $GEPH_COMMIT (arm64-v8a + armeabi-v7a) with NDK $ndk"
  local work="$CACHE/geph/work" src="$CACHE/geph/work/geph5"
  fetch_pinned geph-official/geph5 "$GEPH_COMMIT" "$src"
  rm -f "$cached/libgeph.so" "$cached/armeabi-v7a/libgeph.so"
  # geph5-client is a binary crate, so cargo-ndk's -o jniLibs copy
  # (which collects cdylibs) does not apply; build through cargo-ndk
  # for its linker/NDK environment and take the binary from the
  # target dir, renamed to libgeph.so like the other process cores.
  (cd "$src/binaries/geph5-client" && \
    env -u CC -u CXX -u CFLAGS -u CXXFLAGS -u CPPFLAGS -u LDFLAGS \
      -u AR -u RANLIB -u TARGET_CC -u TARGET_CXX \
      HOST_CC=cc HOST_CXX=c++ \
    ANDROID_NDK_HOME="$ndk" CARGO_TARGET_DIR="$work/target" \
    cargo ndk -t arm64-v8a -t armeabi-v7a --platform 24 \
      build --release --locked --features aws_lambda)
  local abi_target
  for abi in $CORE_ABIS; do
    case "$abi" in
      arm64-v8a) abi_target=aarch64-linux-android ;;
      armeabi-v7a) abi_target=armv7-linux-androideabi ;;
    esac
    local out="$work/target/$abi_target/release/geph5-client"
    [ -s "$out" ] || { echo "geph: cargo produced no geph5-client binary ($abi)" >&2; exit 1; }
    local acached
    acached=$(abi_cache_dir "$cached" "$abi")
    mkdir -p "$acached" "$jni/$abi"
    cp "$out" "$acached/libgeph.so"
    chmod 644 "$acached/libgeph.so"
    cp "$acached/libgeph.so" "$jni/$abi/libgeph.so"
    ls -lh "$jni/$abi/libgeph.so"
  done
  printf '%s' "$key" > "$cached/stamp"
}

build_dnscore() {
  local jni=$1
  build_go_dnscore "$jni" soar libsoar.so getlantern/soar "$SOAR_COMMIT" \
    "$ROOT/native/dnscore/soar/main.go" zedsoar
  build_go_dnscore "$jni" cottendns libcottedns.so WhiteDNS/CottenDNS "$COTTENDNS_COMMIT" \
    "$ROOT/native/dnscore/cotten/main.go" zedcotten
  build_slipstream "$jni"
  # Best-effort, deliberately last: a fetch/build failure here must not
  # take the whole cores build down, but it must never be silent --
  # the app reports NoizDNS unavailable when the core is absent.
  if ! build_go_dnscore "$jni" noizdns libnoizdns.so anonvector/noizdns "$NOIZDNS_COMMIT" \
      "$ROOT/native/dnscore/noiz/main.go" zednoiz \
      anonvector/dnstt "$NOIZDNS_DNSTT_COMMIT" dnstt; then
    echo "::warning::noizdns core could not be built (anonvector/noizdns $NOIZDNS_COMMIT);" >&2
    echo "::warning::shipping WITHOUT libnoizdns.so -- the app will report NoizDNS unavailable" >&2
    rm -f "$jni/arm64-v8a/libnoizdns.so" "$jni/armeabi-v7a/libnoizdns.so"
  fi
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
    build_dnscore "$jni"
    build_rakhsh "$jni"
    build_geph "$jni"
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
