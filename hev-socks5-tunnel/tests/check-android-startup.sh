#!/usr/bin/env bash
# Run with an emulator serial and the matching ABI's JNI library (not libhevsockstun.so).
set -euo pipefail

if [[ $# != 2 || ! $1 =~ ^emulator-[0-9]+$ ]]; then
    printf 'Usage: bash %s emulator-PORT /path/to/libhev-socks5-tunnel.so\n' "$0" >&2
    exit 2
fi
serial=$1
library=$2
here=$(dirname "$(realpath "$0")")
sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}
android_jar=${ANDROID_JAR:-$sdk/platforms/android-37.0/android.jar}
build_tools=${ANDROID_BUILD_TOOLS:-$sdk/build-tools/37.0.0}
if [[ -n ${JAVA_HOME:-} ]]; then
    export PATH="$JAVA_HOME/bin:$PATH"
fi
[[ -f $library && -f $android_jar && -x $build_tools/d8 ]]
adb_cmd=("$sdk/platform-tools/adb" -s "$serial")
local_dir=$(mktemp -d)
remote_dir=
cleanup() {
    if [[ -n $remote_dir ]]; then
        "${adb_cmd[@]}" shell "rm -f '$remote_dir/classes.dex' '$remote_dir/libhev-socks5-tunnel.so' '$remote_dir/test.yml'; rmdir '$remote_dir'"
    fi
    rm -f "$local_dir/classes.dex" "$local_dir/com/v2ray/ang/service/TProxyService.class"
    service_dir=$local_dir/com/v2ray/ang/service
    if [[ -d $service_dir ]]; then
        rmdir "$service_dir" "$local_dir/com/v2ray/ang" "$local_dir/com/v2ray" "$local_dir/com"
    fi
    rmdir "$local_dir"
}
trap cleanup EXIT

javac --release 8 -cp "$android_jar" -d "$local_dir" "$here/TProxyService.java"
"$build_tools/d8" --min-api 26 --lib "$android_jar" --output "$local_dir" \
    "$local_dir/com/v2ray/ang/service/TProxyService.class"
remote_dir=$("${adb_cmd[@]}" shell 'mktemp -d /data/local/tmp/hev-startup.XXXXXXXX' | tr -d '\r')
if [[ ! $remote_dir =~ ^/data/local/tmp/hev-startup\.[a-zA-Z0-9]+$ ]]; then
    remote_dir=
    exit 1
fi
"${adb_cmd[@]}" push "$local_dir/classes.dex" "$remote_dir/classes.dex"
"${adb_cmd[@]}" push "$library" "$remote_dir/libhev-socks5-tunnel.so"
"${adb_cmd[@]}" shell "CLASSPATH='$remote_dir/classes.dex' timeout -s KILL 20 app_process /system/bin com.v2ray.ang.service.TProxyService '$remote_dir'"
