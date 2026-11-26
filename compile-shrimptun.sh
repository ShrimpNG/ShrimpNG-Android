#!/bin/bash
# Build the root-mode tun helper (shrimptun/shrimptun.c) into V2rayNG/app/libs/<abi>/libshrimptun.so
# for the ABIs the ryNet core is built for. Needs NDK_HOME (or ANDROID_NDK_HOME).
set -o errexit -o pipefail -o nounset

dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ndk="${NDK_HOME:-${ANDROID_NDK_HOME:-}}"
if [[ -z "$ndk" || ! -d "$ndk" ]]; then
  echo "Android NDK: set NDK_HOME" >&2
  exit 1
fi
bin="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
api=24

declare -A target=(
  [arm64-v8a]=aarch64-linux-android
  [armeabi-v7a]=armv7a-linux-androideabi
  [x86_64]=x86_64-linux-android
)

for abi in "${!target[@]}"; do
  out="$dir/V2rayNG/app/libs/$abi/libshrimptun.so"
  "$bin/${target[$abi]}$api-clang" -O2 -Wall -Wextra -Werror -fPIE -pie \
    -Wl,--build-id=none -Wl,-s \
    -o "$out" "$dir/shrimptun/shrimptun.c"
  echo "$abi: $(stat -c %s "$out") bytes"
done
