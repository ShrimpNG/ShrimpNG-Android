# third_party

## xray-core (local replace for AndroidLibXrayLite)

`AndroidLibXrayLite/go.mod` replaces `github.com/xtls/xray-core` with `./third_party/xray-core`.

Source used by the bundled AAR: upstream XTLS/Xray-core **v26.11.9**, plain files (no `.git`):

```bash
curl -L https://github.com/XTLS/Xray-core/archive/refs/tags/v26.11.9.tar.gz | tar -xz
rsync -a --delete Xray-core-26.11.9/ third_party/xray-core/
```

ShrimpNG patch: `FindProcess` / `RegisterAndroidProcessFinder` take two extra arguments: `domain`,
filled from `ctx.GetTargetDomain()`, so the connection journal can store sniffed hostnames instead of
PTR guesses; and `localPort`, from `ctx.GetLocalPort()`, the port the connection reached the inbound
on, which tells apart the per-app redirected connections of the root-mode firewall. Both are passed
in `app/router/condition.go` and the Lua `findProcess` helper in `app/router/lua.go`.
Every platform's `FindProcess` and the tests calling it carry the extra arguments.

Earlier ShrimpNG patches that upstream has since taken over, no longer carried:
- QUIC sniffer skipping zero padding after a packet (Firefox/neqo Initial datagrams). Upstream's
  rewritten sniffer handles it; our real Firefox 156 vectors for vk.com are kept in
  `common/protocol/quic/sniff_test.go` as a regression check.
- XHTTP path without a forced trailing `/` when `sessionIDPlacement` and `seqPlacement` are both off
  the path (upstream 1aabe7ea). Before it a file-like path (`…/1080p.mp4`) went out as
  `…/1080p.mp4/`, which an exact-match nginx/CDN location answers with 403.

Rebuild the AAR after changing the core (Fedora; Go 1.27.3 — the release's revoked-CA filtering
comes from that Go, and `GOTOOLCHAIN=go1.27.3` fetches it — and gomobile at the version pinned in `AndroidLibXrayLite/go.mod`, installed with
`go install golang.org/x/mobile/cmd/{gomobile,gobind}@<ver>`):

The AAR also carries the geo files the app falls back to (`AndroidLibXrayLite/assets/geosite.dat`,
`geoip.dat`, from Loyalsoldier/v2ray-rules-dat). Refresh them before a rebuild, so the fallback has
the codes the routing scenarios use (`TBANK-RU`, `WILDBERRIES`, `2GIS`, … — a copy from mid-2026
lacks them):

```bash
curl -fL -o AndroidLibXrayLite/assets/geosite.dat https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat
curl -fL -o AndroidLibXrayLite/assets/geoip.dat https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat
```

```bash
export ANDROID_HOME="$HOME/Android/Sdk"
export ANDROID_NDK_HOME="$HOME/Android/Sdk/ndk/29.0.14206865"
export JAVA_HOME="$HOME/.jdks/jdk-17.0.20.1+1"
export PATH="$JAVA_HOME/bin:$PATH" GOTOOLCHAIN=go1.27.3 GOFLAGS=-buildvcs=false
# gomobile only recognises platforms/android-NN, not sdkmanager's android-37.0
ln -sfn android-37.0 "$ANDROID_HOME/platforms/android-37"
cd AndroidLibXrayLite
gomobile bind -v -androidapi 24 -trimpath -ldflags='-s -w -buildid= -checklinkname=0' ./
cp libv2ray.aar ../V2rayNG/app/libs/
# keep jniLibs copies in sync
unzip -qo libv2ray.aar 'jni/*' -d /tmp/libv2ray_jni
for abi in arm64-v8a armeabi-v7a x86 x86_64; do
  cp -f "/tmp/libv2ray_jni/jni/$abi/libgojni.so" "../V2rayNG/app/libs/$abi/"
done
```

## rynet (the default core)

`librynet.so` in `V2rayNG/app/libs/<abi>/` is built from `third_party/rynet/core`: upstream
[yzewe/ryNet](https://github.com/yzewe/ryNet) at commit
`e1f270392839eb3222cac6dcf03587f2442531f1` (2026-11-25), plain files (no `.git`) plus three ShrimpNG
patches (below) — `core/`, `LICENSE` (GPL-3.0-or-later) and `README.md` only; the Android app and the
Qt desktop client of the upstream repository are not used:

```bash
git clone https://github.com/yzewe/ryNet && cd ryNet && git checkout e1f270392839eb3222cac6dcf03587f2442531f1
git archive HEAD core LICENSE README.md | tar -x -C ../third_party/rynet
```

The core has no version of its own (its crates say 0.1.0); `RynetCore.VERSION` names the upstream
release it follows plus the commit taken (`1.20.5+e1f2703`), shown in About. Bump it with the
sources.

ShrimpNG patch 1: the owner callback (`rv_core::engine::Owner`) takes a fourth argument, the host the
connection is routed by (its fake-DNS name or the sniffed SNI/Host, `None` when there is none), so
the connection journal can store hostnames on ryNet as it does on Xray. It is passed in
`Engine::process`/`process_when` (`rv-core/src/engine.rs`; for UDP the fake-DNS name), handed to
Java by `make_owner` in `rv-android/src/lib.rs` as a nullable `String` — the method is now
`ownerPackage(ZLjava/lang/String;ILjava/lang/String;ILjava/lang/String;)Ljava/lang/String;` — and
ignored by the desktop owners (`rv-desktop/src/owner*.rs`). The tests creating an `Owner` carry the
extra argument.

ShrimpNG patch 2: proxy-only mode. Started without a tun (`fd < 0`), upstream rv-android serves
`rv-desktop/src/proxy.rs`: SOCKS5 CONNECT and HTTP on one 127.0.0.1 port, no login, no UDP. Ours
serves `rv-android/src/local_proxy.rs` instead (a new file; the HTTP side and stream helpers follow
proxy.rs): SOCKS5 username/password (RFC 1929) and HTTP Basic when a login is set, SOCKS5 UDP
ASSOCIATE (one core session per destination through `Engine::udp_from`, for as long as the control
connection lives), and the listening address. `start()` in `rv-android/src/lib.rs` reads them from
the start options `proxyListen`, `proxyPort`, `proxyUser`, `proxyPass`, `proxyUdp`; `serve_proxy`
and the `#[path]` include of proxy.rs are gone from it. proxy.rs itself is untouched.

ShrimpNG patch 3: `rv-tun` and `rv-host` pass the UDP datagram to the engine's route lookup.
`rv-core/src/sniff.rs` reads a visible SNI from a client QUIC v1/v2 Initial; fake DNS names
still take precedence. UDP admission and session selection (including proxy-only sessions
without a tun cache entry) use this information for domain/protocol rules alongside the owner.
The sniffer does not reassemble fragmented handshakes or recover an ECH-hidden name.

`core/vendor/` is upstream's own patched copies of four crates (`rustls` — Go-style QUIC
ClientHello layout, `h2`, `quinn-proto`, `tokio`); the two `Cargo.toml.orig` in it are committed
with `git add -f`, since `*.orig` is ignored repo-wide.

The JNI symbols are `Java_dev_yzewe_rynet_core_Native_*`, so the Kotlin side lives at
`dev.yzewe.rynet.core.Native` (`V2rayNG/app/src/main/java/dev/yzewe/rynet/core/Native.kt`), and the
service passed to `Native.start` has the methods the core calls back by name
(`protect`, `onCoreExit`, `onServerFailing`, `onKeepAlive`, `ownerPackage` — `CoreVpnService`, and
`RynetHostService` for the root and proxy-only services).

Root mode on ryNet reads a tun of its own, which the app may not open itself: `libshrimptun.so`
(`shrimptun/shrimptun.c`, ours, an executable named like a library so that it is installed with the
app's native libraries) is run as root, creates the interface and passes its descriptor to the app
over an abstract unix socket (`root/RootTun.kt`). Build it with `NDK_HOME=... ./compile-shrimptun.sh`
(arm64-v8a, armeabi-v7a, x86_64, into `V2rayNG/app/libs/<abi>/`).

Build (Fedora; Rust stable with the `aarch64-linux-android`, `armv7-linux-androideabi` and
`x86_64-linux-android` targets, NDK 29.0.14206865). There is no 32-bit x86 build; the app falls
back to Xray where the library is missing. Upstream's script deletes every `.so` in the directory
it writes to, so it must not be pointed at `V2rayNG/app/libs` directly:

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
export ANDROID_NDK_HOME="$HOME/Android/Sdk/ndk/29.0.14206865"
OUT=$(mktemp -d)
bash third_party/rynet/core/build-android.sh "$OUT" arm64-v8a,armeabi-v7a,x86_64
for abi in arm64-v8a armeabi-v7a x86_64; do cp -f "$OUT/$abi/librynet.so" "V2rayNG/app/libs/$abi/"; done
```

With a nightly toolchain that has `rust-src` the script builds `std` itself (`-Zbuild-std`,
immediate-abort panics) for a smaller library; the committed one is the stable build. Where such a
nightly is installed, `RYNET_NIGHTLY=none` makes the script take the stable path.

## Service icons (Rules → Простые)

`V2rayNG/app/src/main/res/drawable/ic_svc_*.xml` are brand marks converted to vector drawables
(arc flags split out, Android's path parser rejects the compact SVG form):

- [Simple Icons](https://github.com/simple-icons/simple-icons) 16.38.1, CC0 1.0 — all but the
  four below.
- [Bootstrap Icons](https://github.com/twbs/icons) 1.13.2, MIT, Copyright (c) 2019-2024 The
  Bootstrap Authors — `ic_svc_openai`, `ic_svc_linkedin`, `ic_svc_xbox`, `ic_svc_nintendo`
  (Simple Icons dropped these brands).

The marks themselves belong to their owners and are used only to name the service.
