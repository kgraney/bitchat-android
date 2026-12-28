#!/usr/bin/env bash
# Build a production-minified release APK of bitchat-android, sign it for local
# testing, and install it over ADB with a single command.
#
# By default, signs the unsigned release APK with the local Android debug
# keystore (~/.android/debug.keystore) so production R8 shrinking, resource
# shrinking, and 16 KiB ELF alignment are tested without touching publishable
# release keys.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
APP_ID="com.bitchat.droid.core"
MAIN_ACTIVITY="com.bitchat.android.MainActivity"

SERIAL="${ANDROID_SERIAL:-}"
FORCE_UNIVERSAL=false
ABI_OVERRIDE=""
SKIP_BUILD=false
BUILD_ONLY=false
FRESH_INSTALL=false
LAUNCH_AFTER_INSTALL=false
CUSTOM_KEYSTORE="${RELEASE_KEYSTORE:-}"
CUSTOM_KEY_ALIAS="${RELEASE_KEY_ALIAS:-}"

usage() {
  cat <<'EOF'
Usage: ./tools/install-release.sh [options]

Builds the minified release APK (:app:assembleRelease), verifies 16 KiB zip
alignment, signs it for local testing, and installs it to an ADB device.

Options:
  -s, --serial <id>     Target ADB device serial (default: ANDROID_SERIAL or
                        the sole connected device)
  --universal           Install/build the universal APK instead of an ABI split
  --abi <abi>           Override target ABI (arm64-v8a, armeabi-v7a, x86_64,
                        x86, or universal)
  --no-build            Skip ./gradlew :app:assembleRelease and reuse existing
                        unsigned release APK
  --build-only          Build, sign, and verify the APK without running adb
  --fresh               Uninstall existing com.bitchat.droid.core before installing
                        (WARNING: clears local app data on the target device)
  --launch              Launch BitChat after installation
  --keystore <path>     Sign with a custom keystore instead of ~/.android/debug.keystore
  --alias <name>        Key alias for --keystore
  -h, --help            Show this help message

Environment variables (optional for --keystore / custom signing):
  ANDROID_SERIAL               Default target ADB serial
  ANDROID_SDK_ROOT             Android SDK path (falls back to ANDROID_HOME or local.properties)
  RELEASE_KEYSTORE             Custom keystore path (same as --keystore)
  RELEASE_KEY_ALIAS            Custom key alias (same as --alias)
  RELEASE_KEYSTORE_PASSWORD    Keystore password (avoids interactive prompt)
  RELEASE_KEY_PASSWORD         Key password (defaults to keystore password if unset)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -s|--serial)
      [[ $# -ge 2 ]] || { echo "error: $1 requires a device serial" >&2; exit 2; }
      SERIAL="$2"
      shift 2
      ;;
    --universal)
      FORCE_UNIVERSAL=true
      shift
      ;;
    --abi)
      [[ $# -ge 2 ]] || { echo "error: $1 requires an ABI value" >&2; exit 2; }
      ABI_OVERRIDE="$2"
      shift 2
      ;;
    --no-build)
      SKIP_BUILD=true
      shift
      ;;
    --build-only)
      BUILD_ONLY=true
      shift
      ;;
    --fresh)
      FRESH_INSTALL=true
      shift
      ;;
    --launch)
      LAUNCH_AFTER_INSTALL=true
      shift
      ;;
    --keystore)
      [[ $# -ge 2 ]] || { echo "error: $1 requires a keystore path" >&2; exit 2; }
      CUSTOM_KEYSTORE="$2"
      shift 2
      ;;
    --alias)
      [[ $# -ge 2 ]] || { echo "error: $1 requires a key alias" >&2; exit 2; }
      CUSTOM_KEY_ALIAS="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

resolve_sdk_root() {
  if [[ -n "${ANDROID_SDK_ROOT:-}" ]]; then
    printf '%s\n' "$ANDROID_SDK_ROOT"
    return
  fi
  if [[ -n "${ANDROID_HOME:-}" ]]; then
    printf '%s\n' "$ANDROID_HOME"
    return
  fi
  if [[ -f "$PROJECT_ROOT/local.properties" ]]; then
    local sdk_dir
    sdk_dir="$(
      sed -n 's/^[[:space:]]*sdk\.dir[[:space:]]*=[[:space:]]*//p' "$PROJECT_ROOT/local.properties" |
        head -1 |
        tr -d '\r' |
        sed 's/\\:/:/g; s/\\\\/\\/g'
    )"
    if [[ -n "$sdk_dir" ]]; then
      printf '%s\n' "$sdk_dir"
      return
    fi
  fi
}

find_build_tool() {
  local tool="$1"
  local sdk_root="$2"
  local pinned_version="${3:-}"

  if [[ -n "$sdk_root" && -n "$pinned_version" && -x "$sdk_root/build-tools/$pinned_version/$tool" ]]; then
    printf '%s\n' "$sdk_root/build-tools/$pinned_version/$tool"
    return
  fi
  if [[ -n "$sdk_root" && -d "$sdk_root/build-tools" ]]; then
    local latest
    latest="$(find "$sdk_root/build-tools" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -1)"
    if [[ -n "$latest" && -x "$latest/$tool" ]]; then
      printf '%s\n' "$latest/$tool"
      return
    fi
  fi
  if command -v "$tool" >/dev/null 2>&1; then
    command -v "$tool"
    return
  fi
  echo "error: could not find Android build tool '$tool' (set ANDROID_SDK_ROOT or install build-tools)" >&2
  exit 1
}

find_adb() {
  local sdk_root="$1"
  if command -v adb >/dev/null 2>&1; then
    command -v adb
    return
  fi
  if [[ -n "$sdk_root" && -x "$sdk_root/platform-tools/adb" ]]; then
    printf '%s\n' "$sdk_root/platform-tools/adb"
    return
  fi
  echo "error: adb not found on PATH or under Android SDK platform-tools" >&2
  exit 1
}

ensure_debug_keystore() {
  local keystore_path="$1"
  if [[ -f "$keystore_path" ]]; then
    return
  fi
  if ! command -v keytool >/dev/null 2>&1; then
    echo "error: $keystore_path does not exist and 'keytool' is not on PATH" >&2
    exit 1
  fi
  mkdir -p "$(dirname "$keystore_path")"
  echo "==> Creating local Android debug keystore at $keystore_path"
  keytool -genkeypair \
    -v \
    -keystore "$keystore_path" \
    -storepass android \
    -alias androiddebugkey \
    -keypass android \
    -keyalg RSA \
    -keysize 2048 \
    -validity 10000 \
    -dname "CN=Android Debug,O=Android,C=US" >/dev/null
}

PINNED_BUILD_TOOLS=""
if [[ -f "$PROJECT_ROOT/tools/reproducible-builds/TOOLCHAIN.env" ]]; then
  # shellcheck disable=SC1091
  source "$PROJECT_ROOT/tools/reproducible-builds/TOOLCHAIN.env"
  PINNED_BUILD_TOOLS="${ANDROID_BUILD_TOOLS_VERSION:-}"
fi

SDK_ROOT="$(resolve_sdk_root || true)"
APKSIGNER="$(find_build_tool apksigner "$SDK_ROOT" "$PINNED_BUILD_TOOLS")"
ZIPALIGN="$(find_build_tool zipalign "$SDK_ROOT" "$PINNED_BUILD_TOOLS")"

ADB=""
TARGET_ABI=""

if [[ "$BUILD_ONLY" == false ]]; then
  ADB="$(find_adb "$SDK_ROOT")"

  if [[ -z "$SERIAL" ]]; then
    mapfile -t connected_devices < <("$ADB" devices | awk 'NR > 1 && $2 == "device" { print $1 }')
    if [[ ${#connected_devices[@]} -eq 0 ]]; then
      echo "error: no online ADB device found. Connect a device or pass --build-only." >&2
      "$ADB" devices -l >&2 || true
      exit 1
    elif [[ ${#connected_devices[@]} -gt 1 ]]; then
      echo "error: multiple ADB devices connected; select one with -s <serial> or ANDROID_SERIAL:" >&2
      "$ADB" devices -l >&2
      exit 1
    fi
    SERIAL="${connected_devices[0]}"
  fi

  if [[ -n "$ABI_OVERRIDE" ]]; then
    TARGET_ABI="$ABI_OVERRIDE"
  elif [[ "$FORCE_UNIVERSAL" == true ]]; then
    TARGET_ABI="universal"
  else
    device_abi="$("$ADB" -s "$SERIAL" shell getprop ro.product.cpu.abi | tr -d '\r\n')"
    case "$device_abi" in
      arm64-v8a|x86_64|armeabi-v7a|x86)
        TARGET_ABI="$device_abi"
        ;;
      *)
        echo "==> Device ABI '$device_abi' not in split set; falling back to universal APK"
        TARGET_ABI="universal"
        ;;
    esac
  fi
else
  if [[ -n "$ABI_OVERRIDE" ]]; then
    TARGET_ABI="$ABI_OVERRIDE"
  elif [[ "$FORCE_UNIVERSAL" == true ]]; then
    TARGET_ABI="universal"
  else
    TARGET_ABI="arm64-v8a"
  fi
fi

case "$TARGET_ABI" in
  arm64-v8a|x86_64|armeabi-v7a|x86|universal) ;;
  *)
    echo "error: unsupported ABI '$TARGET_ABI' (expected arm64-v8a, armeabi-v7a, x86_64, x86, or universal)" >&2
    exit 2
    ;;
esac

if [[ "$SKIP_BUILD" == false ]]; then
  echo "==> Building minified release APKs (:app:assembleRelease)..."
  (
    cd "$PROJECT_ROOT"
    ./gradlew :app:assembleRelease
  )
fi

APK_DIR="$PROJECT_ROOT/app/build/outputs/apk/release"
UNSIGNED_APK="$APK_DIR/app-${TARGET_ABI}-release-unsigned.apk"
SIGNED_APK="$APK_DIR/app-${TARGET_ABI}-release-local-signed.apk"

if [[ ! -f "$UNSIGNED_APK" ]]; then
  echo "error: expected unsigned release APK not found: $UNSIGNED_APK" >&2
  exit 1
fi

TEMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TEMP_DIR"' EXIT

APK_TO_SIGN="$UNSIGNED_APK"
if ! "$ZIPALIGN" -c -P 16 4 "$UNSIGNED_APK" >/dev/null 2>&1; then
  echo "==> Zipaligning $UNSIGNED_APK for 16 KiB ELF alignment..."
  APK_TO_SIGN="$TEMP_DIR/aligned.apk"
  "$ZIPALIGN" -p -f -P 16 4 "$UNSIGNED_APK" "$APK_TO_SIGN"
  "$ZIPALIGN" -c -P 16 4 "$APK_TO_SIGN" >/dev/null
fi

SIGN_ARGS=(
  sign
  --min-sdk-version 26
  --v1-signing-enabled false
  --v2-signing-enabled true
  --v3-signing-enabled true
  --v4-signing-enabled false
  --out "$SIGNED_APK"
)

if [[ -n "$CUSTOM_KEYSTORE" ]]; then
  if [[ ! -f "$CUSTOM_KEYSTORE" ]]; then
    echo "error: custom keystore not found: $CUSTOM_KEYSTORE" >&2
    exit 1
  fi
  SIGN_ARGS+=(--ks "$CUSTOM_KEYSTORE")
  if [[ -n "$CUSTOM_KEY_ALIAS" ]]; then
    SIGN_ARGS+=(--ks-key-alias "$CUSTOM_KEY_ALIAS")
  fi
  if [[ -n "${RELEASE_KEYSTORE_PASSWORD:-}" ]]; then
    export RELEASE_KEYSTORE_PASSWORD
    SIGN_ARGS+=(--ks-pass env:RELEASE_KEYSTORE_PASSWORD)
    if [[ -n "${RELEASE_KEY_PASSWORD:-}" ]]; then
      export RELEASE_KEY_PASSWORD
      SIGN_ARGS+=(--key-pass env:RELEASE_KEY_PASSWORD)
    else
      SIGN_ARGS+=(--key-pass env:RELEASE_KEYSTORE_PASSWORD)
    fi
  fi
  echo "==> Signing $(basename "$UNSIGNED_APK") with custom keystore ($CUSTOM_KEYSTORE)..."
else
  DEBUG_KEYSTORE="${HOME}/.android/debug.keystore"
  ensure_debug_keystore "$DEBUG_KEYSTORE"
  export BITCHAT_LOCAL_DEBUG_PASS="android"
  SIGN_ARGS+=(
    --ks "$DEBUG_KEYSTORE"
    --ks-key-alias androiddebugkey
    --ks-pass env:BITCHAT_LOCAL_DEBUG_PASS
    --key-pass env:BITCHAT_LOCAL_DEBUG_PASS
  )
  echo "==> Signing $(basename "$UNSIGNED_APK") with local debug keystore for ADB testing..."
fi

"$APKSIGNER" "${SIGN_ARGS[@]}" "$APK_TO_SIGN"
"$APKSIGNER" verify "$SIGNED_APK" >/dev/null
if AAPT2="$(find_build_tool aapt2 "$SDK_ROOT" "$PINNED_BUILD_TOOLS" 2>/dev/null || true)" && [[ -n "$AAPT2" ]]; then
  detected_app_id="$("$AAPT2" dump packagename "$SIGNED_APK" 2>/dev/null | tr -d '\r\n' || true)"
  if [[ -n "$detected_app_id" ]]; then
    APP_ID="$detected_app_id"
  fi
fi
echo "==> Signed & verified ($APP_ID): $SIGNED_APK"

if [[ "$BUILD_ONLY" == true ]]; then
  exit 0
fi

if [[ "$FRESH_INSTALL" == true ]]; then
  echo "==> Uninstalling existing $APP_ID from $SERIAL..."
  "$ADB" -s "$SERIAL" uninstall "$APP_ID" >/dev/null 2>&1 || true
fi

echo "==> Installing $(basename "$SIGNED_APK") onto $SERIAL..."
install_output=""
if ! install_output="$("$ADB" -s "$SERIAL" install -r "$SIGNED_APK" 2>&1)"; then
  echo "$install_output" >&2
  if grep -q "INSTALL_FAILED_UPDATE_INCOMPATIBLE" <<<"$install_output"; then
    echo "" >&2
    echo "hint: $APP_ID is already installed on $SERIAL with a different signing certificate." >&2
    echo "      Re-run with --fresh to uninstall first (clears app data), or pass --keystore to match the existing signature." >&2
  fi
  exit 1
fi
echo "$install_output"

if [[ "$LAUNCH_AFTER_INSTALL" == true ]]; then
  echo "==> Launching $APP_ID/$MAIN_ACTIVITY on $SERIAL..."
  "$ADB" -s "$SERIAL" shell am start -n "$APP_ID/$MAIN_ACTIVITY"
fi

echo "==> Done."
