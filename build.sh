#!/usr/bin/env bash
set -euo pipefail

# Allow passing version, versionCode, xray version, build target, and geo rules source via args or env:
# Usage: ./build.sh [MOD_VERSION] [MOD_VERSION_CODE] [XRAY_VER] [BUILD_TARGET] [GEO_SOURCE] [BUILD_APK]
# BUILD_TARGET: all (default: universal + arm64-v8a + armeabi-v7a), universal, arm64-v8a, armeabi-v7a
# GEO_SOURCE:   chocolate4u (default), fdeghy, loyalsoldier
# BUILD_APK:    auto (default), true, false
MOD_VERSION="${1:-${MOD_VERSION:-v1.3.2}}"
MOD_VERSION_CODE="${2:-${MOD_VERSION_CODE:-}}"
XRAY_VER="${3:-${XRAY_VER:-v26.12.22}}"
BUILD_TARGET="${4:-${BUILD_TARGET:-all}}"
GEO_SOURCE="${5:-${GEO_SOURCE:-chocolate4u}}"
BUILD_APK="${6:-${BUILD_APK:-auto}}"

if [ -z "${MOD_VERSION_CODE}" ]; then
  if [[ "${MOD_VERSION}" =~ ^v?([0-9]+)\.([0-9]+)(\.([0-9]+))? ]]; then
    MAJOR="${BASH_REMATCH[1]}"
    MINOR="${BASH_REMATCH[2]}"
    PATCH="${BASH_REMATCH[4]:-0}"
    MOD_VERSION_CODE=$(( 10#$MAJOR * 100 + 10#$MINOR * 10 + 10#$PATCH ))
  else
    MOD_VERSION_CODE=$(grep -E '^versionCode=' module/module.prop 2>/dev/null | cut -d= -f2 || echo 120)
  fi
fi

case "${BUILD_TARGET}" in
  all)
    NEED_ARM=true
    NEED_ARM64=true
    PACKAGE_TARGETS=("universal" "arm64-v8a" "armeabi-v7a")
    ;;
  universal)
    NEED_ARM=true
    NEED_ARM64=true
    PACKAGE_TARGETS=("universal")
    ;;
  arm64|arm64-v8a)
    NEED_ARM=false
    NEED_ARM64=true
    PACKAGE_TARGETS=("arm64-v8a")
    ;;
  arm|armv7|armeabi-v7a)
    NEED_ARM=true
    NEED_ARM64=false
    PACKAGE_TARGETS=("armeabi-v7a")
    ;;
  *)
    echo "Unsupported BUILD_TARGET '${BUILD_TARGET}' (expected: all, universal, arm64-v8a, armeabi-v7a)" >&2
    exit 1
    ;;
esac

case "${GEO_SOURCE}" in
  chocolate4u|iran)
    GEO_SOURCE="chocolate4u"
    GEO_REPO="Chocolate4U/Iran-v2ray-rules"
    ;;
  fdeghy)
    GEO_SOURCE="fdeghy"
    GEO_REPO="FDeghy/Iran-v2ray-rules"
    ;;
  loyalsoldier|v2fly)
    GEO_SOURCE="loyalsoldier"
    GEO_REPO="Loyalsoldier/v2ray-rules-dat"
    ;;
  *)
    echo "Unsupported GEO_SOURCE '${GEO_SOURCE}' (expected: chocolate4u, fdeghy, loyalsoldier)" >&2
    exit 1
    ;;
esac

CACHE_DIR=".cache/downloads/${XRAY_VER}"
GEO_CACHE_DIR=".cache/downloads/geo/${GEO_SOURCE}"
COMMON_DIR="dist/common"

echo "Building Passwall Android version: ${MOD_VERSION} (versionCode: ${MOD_VERSION_CODE}, target: ${BUILD_TARGET}, geo: ${GEO_REPO}, author: Incognito-Coder)"

rm -rf dist tmp_dl
rm -f "passwall-android-${MOD_VERSION}-"*.zip "passwall-android-${MOD_VERSION}-"*.zip.sha256 "passwall-helper-${MOD_VERSION}.apk" "passwall-helper-${MOD_VERSION}.apk.sha256"
mkdir -p "$COMMON_DIR/bin" "$COMMON_DIR/config" "${CACHE_DIR}/arm" "${CACHE_DIR}/arm64" "${GEO_CACHE_DIR}" .cache/downloads

update_module_prop() {
  local prop_file="$1"
  sed -e "s/^version=.*/version=${MOD_VERSION}/" \
      -e "s/^versionCode=.*/versionCode=${MOD_VERSION_CODE}/" \
      -e "s/^author=.*/author=Incognito-Coder/" \
      "$prop_file" > "${prop_file}.tmp" && mv "${prop_file}.tmp" "$prop_file"
}

prepare_arch() {
  local arch_dir="$1"
  local goarch="$2"
  local goarm="$3"
  local xray_asset="$4"
  local out_arch_dir="dist/arch/${arch_dir}"

  mkdir -p "$out_arch_dir"

  # 1. Cross-compile static passwall-droid binary
  if [ -n "$goarm" ]; then
    GOOS=linux GOARCH="$goarch" GOARM="$goarm" CGO_ENABLED=0 \
      go build -ldflags="-s -w -X main.AppVersion=${MOD_VERSION} -X main.DefaultGeoSource=${GEO_SOURCE}" -o "$out_arch_dir/passwall-droid" .
  else
    GOOS=linux GOARCH="$goarch" CGO_ENABLED=0 \
      go build -ldflags="-s -w -X main.AppVersion=${MOD_VERSION} -X main.DefaultGeoSource=${GEO_SOURCE}" -o "$out_arch_dir/passwall-droid" .
  fi

  # 2. Download official Xray-core binary (with local caching)
  if [ ! -f "${CACHE_DIR}/${arch_dir}/xray" ]; then
    echo "Downloading Xray ${arch_dir} (${XRAY_VER})..."
    mkdir -p tmp_dl
    curl -fL "https://github.com/XTLS/Xray-core/releases/download/${XRAY_VER}/${xray_asset}" -o "tmp_dl/${arch_dir}.zip"
    unzip -jo "tmp_dl/${arch_dir}.zip" xray -d "${CACHE_DIR}/${arch_dir}"
    rm -f "tmp_dl/${arch_dir}.zip"
  fi
  cp "${CACHE_DIR}/${arch_dir}/xray" "$out_arch_dir/xray"
}

# Prepare architecture binaries as needed
if [ "$NEED_ARM" = true ]; then
  prepare_arch "arm" "arm" "7" "Xray-linux-arm32-v7a.zip"
fi
if [ "$NEED_ARM64" = true ]; then
  prepare_arch "arm64" "arm64" "" "Xray-android-arm64-v8a.zip"
fi
rm -rf tmp_dl

# 3. Download geoip.dat & geosite.dat rulesets for the selected GEO_SOURCE (with per-source caching)
if [ ! -f "${GEO_CACHE_DIR}/geoip.dat" ]; then
  echo "Downloading geoip.dat ruleset from ${GEO_REPO}..."
  curl -fL "https://github.com/${GEO_REPO}/releases/latest/download/geoip.dat" -o "${GEO_CACHE_DIR}/geoip.dat"
fi

if [ ! -f "${GEO_CACHE_DIR}/geosite.dat" ]; then
  echo "Downloading geosite.dat ruleset from ${GEO_REPO}..."
  curl -fL "https://github.com/${GEO_REPO}/releases/latest/download/geosite.dat" -o "${GEO_CACHE_DIR}/geosite.dat"
fi

# Single copy in bin/ alongside the xray binary to prevent duplicate asset inflation
cp "${GEO_CACHE_DIR}/geoip.dat" "$COMMON_DIR/bin/geoip.dat"
cp "${GEO_CACHE_DIR}/geosite.dat" "$COMMON_DIR/bin/geosite.dat"

# 4. Copy Magisk/KernelSU module scripts and base configuration into shared staging
cp -pR module/* "$COMMON_DIR/"
update_module_prop "$COMMON_DIR/module.prop"

# Also sync source module.prop if present
if [ -f "module/module.prop" ]; then
  update_module_prop "module/module.prop"
fi

write_sha256() {
  local target_file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${target_file}" > "${target_file}.sha256"
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "${target_file}" > "${target_file}.sha256"
  fi
}

# 5. Build and bundle Passwall Helper companion APK when Android SDK is available
APK_OUT_NAME="passwall-helper-${MOD_VERSION}.apk"
ANDROID_SDK_DIR="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
if [ -z "$ANDROID_SDK_DIR" ] && [ -d "$HOME/Library/Android/sdk" ]; then
  ANDROID_SDK_DIR="$HOME/Library/Android/sdk"
elif [ -z "$ANDROID_SDK_DIR" ] && [ -d "/usr/local/lib/android/sdk" ]; then
  ANDROID_SDK_DIR="/usr/local/lib/android/sdk"
fi
if [ "$BUILD_APK" != "false" ] && [ -x "android/gradlew" ] && [ -n "$ANDROID_SDK_DIR" ] && [ -d "$ANDROID_SDK_DIR" ]; then
  echo "Building Passwall Helper companion APK..."
  (cd android && ANDROID_HOME="$ANDROID_SDK_DIR" ANDROID_SDK_ROOT="$ANDROID_SDK_DIR" ./gradlew --no-daemon --console=plain -PmodVersion="${MOD_VERSION}" -PmodVersionCode="${MOD_VERSION_CODE}" assembleDebug)
  BUILT_APK="android/app/build/outputs/apk/debug/app-debug.apk"
  if [ ! -f "$BUILT_APK" ]; then
    echo "Expected companion APK at $BUILT_APK" >&2
    exit 1
  fi
  mkdir -p "$COMMON_DIR/helper"
  cp -f "$BUILT_APK" "$COMMON_DIR/helper/PasswallHelper.apk"
  cp -f "$BUILT_APK" "${APK_OUT_NAME}"
  write_sha256 "${APK_OUT_NAME}"
  echo "Built ${APK_OUT_NAME} and bundled PasswallHelper.apk inside module."
elif [ "$BUILD_APK" = "true" ]; then
  echo "BUILD_APK=true requested, but Android SDK or android/gradlew was not found." >&2
  exit 1
else
  echo "Skipping Passwall Helper APK build (BUILD_APK=${BUILD_APK}, ANDROID_SDK_DIR=${ANDROID_SDK_DIR:-unset})."
fi

package_target() {
  local target="$1"
  local stage_dir="dist/pkg-${target}"
  local zip_name="passwall-android-${MOD_VERSION}-${target}.zip"

  mkdir -p "$stage_dir"
  cp -pR "$COMMON_DIR/." "$stage_dir/"

  if [ "$target" = "universal" ] || [ "$target" = "armeabi-v7a" ]; then
    mkdir -p "$stage_dir/bin/arm"
    cp -pR dist/arch/arm/. "$stage_dir/bin/arm/"
  fi
  if [ "$target" = "universal" ] || [ "$target" = "arm64-v8a" ]; then
    mkdir -p "$stage_dir/bin/arm64"
    cp -pR dist/arch/arm64/. "$stage_dir/bin/arm64/"
  fi

  (cd "$stage_dir" && zip -r9 "../../${zip_name}" .)
  write_sha256 "${zip_name}"
  echo "Built ${zip_name} (Xray ${XRAY_VER}, version ${MOD_VERSION}, versionCode ${MOD_VERSION_CODE}) successfully."
}

for t in "${PACKAGE_TARGETS[@]}"; do
  package_target "$t"
done
