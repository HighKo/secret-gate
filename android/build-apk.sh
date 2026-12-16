#!/usr/bin/env bash
# Build the phone approver with the Android SDK and sign it with your own key.
set -euo pipefail

cd "$(dirname "$0")"
: "${ANDROID_HOME:?Set ANDROID_HOME to the Android SDK directory}"
: "${JAVA_HOME:?Set JAVA_HOME to a JDK (17 or later)}"
: "${APK_KEYSTORE:?Set APK_KEYSTORE to the signing keystore path}"
tools="$ANDROID_HOME/build-tools/${BUILD_TOOLS_VERSION:-36.0.0}"
platform="$ANDROID_HOME/platforms/android-${COMPILE_SDK:-35}/android.jar"
out="${1:-$PWD/build/secret-gate-approver.apk}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/classes" "$work/dex" "$work/assets" "$(dirname "$out")"

cp ../LICENSE "$work/assets/LICENSE.txt"
resources=()
if [[ -d res ]]; then
    "$tools/aapt2" compile --dir res -o "$work/resources.zip"
    resources+=("$work/resources.zip")
fi
"$tools/aapt2" link -I "$platform" -A "$work/assets" --manifest AndroidManifest.xml \
    --min-sdk-version 31 --target-sdk-version 35 -o "$work/package.apk" \
    ${resources[@]+"${resources[@]}"}
find src -name '*.java' -print > "$work/sources"
"$JAVA_HOME/bin/javac" --release 8 -classpath "$platform" -d "$work/classes" @"$work/sources"
"$JAVA_HOME/bin/jar" cf "$work/classes.jar" -C "$work/classes" .
"$tools/d8" --min-api 31 --lib "$platform" --output "$work/dex" "$work/classes.jar"
(cd "$work/dex" && zip -q "$work/package.apk" classes*.dex)
"$tools/zipalign" -f -P 16 4 "$work/package.apk" "$work/aligned.apk"
signing=(--ks "$APK_KEYSTORE")
if [[ -n "${APK_KEY_ALIAS:-}" ]]; then signing+=(--ks-key-alias "$APK_KEY_ALIAS"); fi
if [[ -n "${APK_KEYSTORE_PASSWORD:-}" ]]; then signing+=(--ks-pass env:APK_KEYSTORE_PASSWORD); fi
"$tools/apksigner" sign "${signing[@]}" --out "$out" "$work/aligned.apk"
"$tools/apksigner" verify --verbose --print-certs "$out"
