#!/usr/bin/env bash
#
# Magic V2Ray — release packager.
#
# Produces one zip per CPU architecture instead of a single universal zip.
# The universal zip carried both arm64-v8a and x86_64 payloads (~118 MB) and
# then discarded one of them at install time, so every arm64 user downloaded
# ~45 MB of x86_64 binaries they could never run.
#
#   ./build.sh                    -> per-arch zips + a universal zip
#   ./build.sh arm64              -> just arm64-v8a
#   ./build.sh universal          -> just the combined zip
#   ./build.sh --update-xray      -> force re-download of xray even if cached
#   ./build.sh --update-helper     -> force re-download of xhuskydg_helper even if cached
#   ./build.sh arm64 --update-xray -> combine with a target
#
# The downloaded xray binary's version is cached in bin/<arch>/xray.version.
# On each run, fetch_xray re-downloads whenever that cache is missing, stale
# (doesn't match the Xray-core version parsed from module.prop), or
# --update-xray was passed.
#
# xhuskydg_helper is fetched the same way: one release zip holds both arches
# (<abi>/xhuskydg_helper inside), cached per-arch in bin/<arch>/xhuskydg_helper.version,
# and re-fetched with --update-helper.
#
set -euo pipefail

cd "$(dirname "$0")"
OUT="dist"
mkdir -p "$OUT"
rm -f "$OUT"/*.zip

VERSION=$(sed -n 's/^version=//p' module.prop | head -n 1 | tr ' /&' '_' | tr -d '\r')
MODID=$(sed -n 's/^id=//p' module.prop | head -n 1 | tr -d '\r')

# Xray-core version is embedded in module.prop's version string, e.g.
#   version=v1.10.1 & Xray-core@v26.7.28
XRAY_VERSION=$(sed -n 's/^version=//p' module.prop | head -n 1 | tr -d '\r' | sed -n 's/.*Xray-core@\(v[0-9.]*\).*/\1/p')
[[ -n "$XRAY_VERSION" ]] || { echo "could not parse Xray-core version from module.prop" >&2; exit 1; }

# Upstream fork of Xray-core with SNI spoofing (wrong-sequence, wrong-checksum,
# wrong-ack, wrong-md5, wrong-timestamp, low-ttl, decoy222), FakeDNS map
# persistence (MV_FAKEDNS_MAPS_FD) and DNS-over-TLS. Built with Go + Android NDK.
XRAY_FORK_REPO="https://github.com/vincentng295/Xray-core.git"
XRAY_FORK_COMMIT="4eda90ce68488fe9f17dbabbd9328a923d6c6c17"
PAGE_LDFLAG="-Wl,-z,max-page-size=16384"

# xhuskydg_helper ships one release zip covering both arches, laid out as
# <abi>/xhuskydg_helper (e.g. arm64-v8a/xhuskydg_helper, x86_64/xhuskydg_helper).
HELPER_VERSION="v1.5"
HELPER_URL="https://github.com/vincentng295/xhuskydg_helper/releases/download/${HELPER_VERSION}/build-release.zip"

find_ndk() {
    local d
    for d in "${ANDROID_NDK_HOME:-}" "${ANDROID_NDK_LATEST_HOME:-}" "${ANDROID_NDK_ROOT:-}" ./android-ndk-*; do
        [[ -n "$d" && -d "$d/toolchains/llvm/prebuilt" ]] && { echo "$d"; return; }
    done
    echo "Android NDK not found: set ANDROID_NDK_HOME" >&2
    exit 1
}

XRAY_SRC_TMP=""
ensure_xray_src() {
    if [[ -n "$XRAY_SRC_TMP" && -d "$XRAY_SRC_TMP" ]]; then
        return
    fi
    if [[ -n "${XRAY_SRC_DIR:-}" && -d "${XRAY_SRC_DIR}" ]]; then
        XRAY_SRC_TMP="$XRAY_SRC_DIR"
        return
    fi
    XRAY_SRC_TMP=$(mktemp -d)
    echo "==> fetching ${XRAY_FORK_REPO} @ ${XRAY_FORK_COMMIT:0:12}"
    git -C "$XRAY_SRC_TMP" init -q
    git -C "$XRAY_SRC_TMP" remote add origin "$XRAY_FORK_REPO"
    git -C "$XRAY_SRC_TMP" fetch -q --depth 1 origin "$XRAY_FORK_COMMIT"
    git -C "$XRAY_SRC_TMP" checkout -q FETCH_HEAD
}

# Builds bin/<arch>/xray from the pinned Xray-core fork (GOOS=android, cgo with NDK clang).
fetch_xray() {
    local arch="$1"
    local root="$PWD"
    local dest="bin/${arch}"
    local vfile="${dest}/xray.version"
    local stamp="${XRAY_VERSION}+${XRAY_FORK_COMMIT:0:12}"
    if [[ "$FORCE_UPDATE_XRAY" != "1" && -x "${dest}/xray" && -f "$vfile" && "$(cat "$vfile")" == "$stamp" ]]; then
        echo "==> bin/${arch}/xray already at ${stamp}, skipping build"
        return
    fi
    local goarch triple
    case "$arch" in
        arm64-v8a) goarch=arm64; triple="aarch64-linux-android31" ;;
        x86_64)    goarch=amd64; triple="x86_64-linux-android31" ;;
        *) echo "unknown arch: $1" >&2; exit 1 ;;
    esac
    local ndk tc cc; ndk=$(find_ndk)
    tc=$(echo "$ndk"/toolchains/llvm/prebuilt/*/bin | awk '{print $1}')
    cc="${tc}/${triple}-clang"
    [[ -x "$cc" ]] || { echo "missing ${cc}" >&2; exit 1; }
    ensure_xray_src
    echo "==> building bin/${arch}/xray (${stamp}, NDK: ${ndk})"
    mkdir -p "$dest"
    ( cd "$XRAY_SRC_TMP" &&       CGO_ENABLED=1 CC="$cc" GOOS=android GOARCH="$goarch"       go build -trimpath -buildvcs=false           -ldflags "-s -w -buildid= -checklinkname=0 -extldflags=${PAGE_LDFLAG}"           -o "${root}/${dest}/xray" ./main )
    chmod 0755 "${dest}/xray"
    echo -n "${stamp}" > "$vfile"
    echo "    built ${dest}/xray ($(du -h "${dest}/xray" | cut -f1))"
}

# Downloads and unpacks the xhuskydg_helper binary for one arch into
# bin/<arch>/xhuskydg_helper, skipping the fetch if already present at the
# current HELPER_VERSION. The upstream zip bundles both arches under
# <abi>/xhuskydg_helper, so we download it once per invocation (cached in
# HELPER_TMP) and just copy the relevant subfolder out for each arch.
HELPER_TMP=""
fetch_helper() {
    local arch="$1"
    local dest="bin/${arch}"
    local vfile="${dest}/xhuskydg_helper.version"
    if [[ "$FORCE_UPDATE_HELPER" != "1" && -x "${dest}/xhuskydg_helper" && -f "$vfile" && "$(cat "$vfile")" == "$HELPER_VERSION" ]]; then
        echo "==> bin/${arch}/xhuskydg_helper already at ${HELPER_VERSION}, skipping download"
        return
    fi
    if [[ -z "$HELPER_TMP" ]]; then
        HELPER_TMP=$(mktemp -d)
        echo "==> fetching ${HELPER_URL}"
        curl -fsSL -o "${HELPER_TMP}/build-release.zip" "$HELPER_URL"
        unzip -q -o "${HELPER_TMP}/build-release.zip" -d "$HELPER_TMP"
    fi
    need "${HELPER_TMP}/${arch}/xhuskydg_helper"
    mkdir -p "$dest"
    install -m 0755 "${HELPER_TMP}/${arch}/xhuskydg_helper" "${dest}/xhuskydg_helper"
    echo -n "${HELPER_VERSION}" > "$vfile"
    echo "    installed ${dest}/xhuskydg_helper (${HELPER_VERSION})"
}

# Files every build contains, regardless of architecture.
COMMON=(
    META-INF
    webroot
    bin/geoip.dat
    bin/geosite.dat
    customize.sh
    service.sh
    proxy_control.sh
    uninstall.sh
    action.sh
    module.prop
    LICENSE
)

need() {
    for f in "$@"; do
        [[ -e $f ]] || { echo "missing required path: $f" >&2; exit 1; }
    done
}

pack() {
    local arch="$1"; shift
    local zipname="$OUT/${MODID}-${VERSION}-${arch}.zip"
    echo "==> $zipname"
    need "${COMMON[@]}" "$@"
    # -r recurses into webroot/META-INF/bin/<arch>; -x drops our internal
    # version-cache marker (not part of the module payload).
    zip -q -r -X "$zipname" "${COMMON[@]}" "$@" -x '*/*.version'
    echo "    $(du -h "$zipname" | cut -f1)"
}

FORCE_UPDATE_XRAY=0
FORCE_UPDATE_HELPER=0
args=()
for a in "$@"; do
    case "$a" in
        --update-xray)     FORCE_UPDATE_XRAY=1 ;;
        --update-helper)   FORCE_UPDATE_HELPER=1 ;;
        *) args+=("$a") ;;
    esac
done

target="${args[0]:-all}"

case "$target" in
    arm64|all)     fetch_xray arm64-v8a; fetch_helper arm64-v8a; pack arm64-v8a bin/arm64-v8a ;;&
    x64|x86_64|all) fetch_xray x86_64;    fetch_helper x86_64;    pack x86_64    bin/x86_64 ;;&
    universal|all) fetch_xray arm64-v8a; fetch_xray x86_64; fetch_helper arm64-v8a; fetch_helper x86_64; pack universal bin/arm64-v8a bin/x86_64 ;;&
    arm64|x64|x86_64|universal|all) ;;
    *) echo "usage: $0 [arm64|x64|universal|all]" >&2; exit 2 ;;
esac

[[ -n "$HELPER_TMP" ]] && rm -rf "$HELPER_TMP"
[[ -n "$XRAY_SRC_TMP" && -z "${XRAY_SRC_DIR:-}" ]] && rm -rf "$XRAY_SRC_TMP"

echo
echo "Built into $OUT/:"
ls -la "$OUT"
echo
echo "This fork ships no update.json: users update from GitHub releases."