# Android trading app — static RE case study (genericized)

A worked example of applying this list's Android/native-binary tools ([File identification and
triage](../../README.md#file-identification-and-triage), [Native analysis](../../README.md#native-analysis),
[Android and managed code](../../README.md#android-and-managed-code)) to one real app, written up and then
generalized for publication here.

Target: a **fictional brokerage Android client**, `com.examplebroker.app.android`. The company name,
package id, hosts, certificate fingerprints, and file hashes below are placeholders, not any real
app's actual values — this file is a narrative write-up, not a reproducible fixture like
[`examples/resource-intake`](../resource-intake/README.md), and nothing here is checked by CI. The
architecture, TLS-posture pattern, and tool-mapping are preserved from the original analysis because
they generalize across broker-style apps built the same way (thin Java/Kotlin shell + native engine).

Method: **static analysis**, plus a genericized **dynamic-analysis toolkit** in
[`dynamic-toolkit/`](dynamic-toolkit/) (Frida scripts + a mitmproxy addon + a runbook) for the
follow-on phase described in §8. The scripts are syntax-checked, not run against a live app here —
see `dynamic-toolkit/runbook.md` §7 for exactly what was and wasn't executed.

---

## 1. Target and chain of custody

| Item | Value |
|---|---|
| Source | Official direct-download link from the vendor's own site |
| Local file | `case-re/examplebroker-release.apk` (~150 MB) |
| Fingerprints | Record your own: `sha256sum`, APK signing-block dump, signer cert hash and SPKI hash — placeholders are not reproducible evidence |
| APK signature | Signature Scheme v2, 1 signer, RSA-PKCS1-SHA256, plus a vendor-specific private signing block worth diffing across releases (it may key a tamper check) |
| Signing cert | Self-signed, long validity window, no CA constraints — a carry-over signing identity rather than an EV/Play-signed build |

Notes: a self-signed cert with decades of validity and no CA constraints is common for apps that predate Play App Signing; it is not itself a red flag, but it means you are trusting the vendor's own key continuity rather than a CA chain. An unknown private signing block in the APK Signing Block is vendor/CI-specific and worth diffing across releases — it may key a tamper check.

## 2. Fingerprint the ecosystem before picking a decompiler

```
→ ZIP container (APK / JAR / IPA / XAPK)
  Dalvik bytecode (multi-dex), Android binary manifest, resource table (resources.arsc)
```
- Thousands of resource entries, dozens of native libraries across two ABIs (`arm64-v8a`, `armeabi-v7a`) — no x86, no split APKs.
- Multi-dex, R8-optimised.
- A heavy third-party SDK mix is typical of this app category: speech/telephony SDKs, push/CDN SDKs from the vendor's region, logging/APM SDKs, a crash/anti-tamper SDK, analytics, Firebase, CAPTCHA, and region-specific keystores. Identify each by its native library and asset names before assuming what it does.

Confirming it is plain Java/Kotlin + heavy native here — not Flutter, React Native/Hermes, Unity
IL2CPP, or Xamarin — decides which tool branch below even applies; pointing a Java decompiler at a
Flutter or Hermes app shows only the thin shell around the real logic.

## 3. Architecture: thin Java shell + native engine(s)

The Java/Kotlin layer is mostly UI, SDK glue and wiring; the real client logic lives in one or more
native libraries reached through JNI/JNA, sometimes via a generated binding layer such as uniffi.

| Native lib (generic role) | Typical role in this app category |
|---|---|
| Trading/quote + transport engine | Core business logic and networking, often Rust compiled to a shared library and exposed to Java via a binding generator |
| UI/webview engine | An embedded UI runtime distinct from the system WebView (e.g. a bundled JS engine + custom renderer) |
| "security"/secret helper | A small library whose only job is returning key material to the Java layer |
| Anti-hook / rendering / third-party helpers | Supporting libraries for specific SDKs |

- Look for a thin Java class that does nothing but `System.loadLibrary(...)` and exposes one or two
  native methods — that is usually the handoff point into the real engine.
- A wide native-to-Java export surface (`create/destroy/load/frame/connectDevServer/allowsWebview/...`)
  on the UI-engine library is a sign of an embedded dev-server/debug channel; check whether it is
  reachable in production builds.
- A single Java class that only calls into a "security" library for a secret is worth tracing — it is
  usually the source of request-signing key material used by the network layer.

### 3.1 Native engine API surface (`nm -D` on the engine library)

Symbol-export enumeration on this kind of engine typically splits into two namespaces: **domain
objects** (trade/order/quote types and their methods) and **transport/IO** (an HTTP client, a WebSocket
client, session and app-lifecycle objects). The transport object's exported methods are the map of the
real network API — look specifically for a `set_credential`/`set_header`-style configuration surface
and, if present, an explicit **hijack/intercept** method: engines built for testability sometimes ship
a supported hook for outbound requests, which is the first thing to try for traffic study before
touching TLS at all. Decompiled or linked debug strings can leak internal source paths and internal
documentation URLs — treat anything that looks like an internal hostname or ticket link as sensitive,
even though it reached you only by being embedded in a public release build.

## 4. Network surface

**Hosts (own infrastructure)**: expect a family of subdomains across a handful of base domains — an
API host, a market-data/quote host, a websocket host, an order-connect host, a social/chat host, and
supporting hosts for assets, CDN, performance, ping, and event tracking — each possibly repeated across
a production domain and one or more staging/canary domains. An internal-only host prefix (e.g. a
`dev.`/`uat.`/`sit.` subdomain of the vendor's internal domain) is common and should be treated as
sensitive if you find one — it is not meant to be public.

**Header/auth constants**: look for an `Authorization`/alternate-cased-`Authorization` pair (a sign the
code has an internal case-normalization quirk), plus app-identity headers (client build, OS, UUID,
session id, stage) and API-key-style headers, including deliberately obfuscated header-name variants.

**Signed requests**: if the strings pool contains something like `x-api-signature` / `x-timestamp`
alongside an `app key` string and the network engine's own secret-retrieval call, treat sensitive
endpoints (balances, positions, orders) as request-signed with an app secret, not just bearer-token
authenticated.

## 5. TLS posture — the pattern to check for

Across this app category, check these four layers independently — each one can quietly override the
others:

1. **`res/xml/network_security_config`** — does it set `cleartextTrafficPermitted="true"` with system
   trust anchors only and no `pin-set`? If the manifest also sets `usesCleartextTraffic=true`,
   cleartext is permitted app-wide, not just for a specific domain.
2. **Bundled leaf certificates used as trust anchors** — some apps load a BKS/JKS keystore per
   environment and build their own `SSLSocketFactory` from it, pinning to the literal current server
   certificate rather than a CA. This is tighter than normal CA trust (a proxy CA is rejected outright)
   but brittle (the pin goes stale when the server cert rotates), so check whether the pin set is
   itself fetched from the server at runtime — if so, the "pin" is really a second credential, not an
   out-of-band secret. Also check for an escape hatch: a certificate-manager method that returns `null`
   (falling back to system trust) under some config flag, and a nested `X509TrustManager` whose
   `checkServerTrusted` is empty — a trust-all manager compiled into the app and toggled by config is a
   real finding worth flagging, wherever you see it.
3. **OkHttp `CertificatePinner`** — the classes can be present with no literal `sha256/<base64>` pin
   values anywhere in the string pool, meaning any pin set is either built at runtime from the
   bootstrapping certs above, or is dead code.
4. **Native pinning** — the native engine libraries can carry their own TLS stack (e.g. `rustls` with
   its own root-CA bundle) and their own pin-related strings, verified independently of the Java layer.

Also check for root/Frida/Xposed-detection strings (common paths like `/data/adb/magisk`,
`XposedBridge.jar`, `su` binaries) and anti-hook libraries — they tell you exactly which paths and
libraries the app probes, which is useful to know before a dynamic phase.

## 6. Permissions, data handling, hardening

- Check `allowBackup`, `fullBackupContent`, and `dataExtractionRules` — a broker app fully excluding
  cloud backup and device-transfer data is good practice and worth noting as such.
- Enumerate `uses-permission` entries — broker apps in this category commonly request location,
  camera, Bluetooth/Wi-Fi, foreground-service, notifications, screen-recording detection, and
  advertising-id permissions; note anything that looks broader than the app's stated purpose.
- Expect R8 class minification and resource-path obfuscation (short, meaningless resource file names)
  — resource *names* usually survive in `resources.arsc` even when paths don't.
- A hand-rolled crypto helper (e.g. AES/CBC/PKCS7 with the IV derived from the key itself) is a real
  finding if you find one — note the exact derivation, since IV-from-key defeats the point of a random
  IV.

## 7. Confidence and limits

Solid (byte-level evidence): file contents, hashes, DEX/ELF string and symbol inventories, manifest/
resources, network security config, bundled pin certificates (if any), signature scheme, exported
native API surface.
Inferred (read from decompiled code, not run): which certificate source is active per build, whether a
trust-all manager is actually selected at runtime, how a pin-refresh response is validated, the exact
request-signing algorithm.
Not attempted in the static phase: running the app, device/MITM interception, instrumentation,
dynamic endpoint discovery, server-side behaviour. Note whether any attestation (Play Integrity /
SafetyNet-style) strings are present — their absence is unusual for a regulated broker app and worth
confirming dynamically.

## 8. Plan (ordered), mapped to the list's tools

Static (reproducible from the APK alone):
1. Fingerprint the ecosystem first (§2 above) — plain JVM/Kotlin + heavy native, vs. Flutter/RN/
   Unity/Xamarin — before picking a decompiler.
2. `apktool d` for manifest/resources with names readable via `resources.arsc`; `Androguard` for
   programmatic ARSC/manifest queries.
3. `JADX` with a raised heap limit; on a large multi-dex APK, decompiling one class at a time
   (`--single-class <dotted.FQCN>`) is often the reliable path when whole-APK decompilation times out
   or OOMs.
4. `nm`/`strings`/`readelf` on the native libraries; a symbol inventory on the engine library is the
   map of its real API.
5. `python-cryptography`/`keytool`/`openssl` for keystores and cert fingerprints (BKS is not JKS —
   parse it with BouncyCastle or a short reader, not `keytool` directly).

Dynamic (needs a rooted device/emulator **you own**, with an account **you own**):
6. `Frida` first on the **Java** layer: the certificate-manager "return null" path, the keystore loader,
   the custom `X509TrustManager`, then `okhttp3.CertificatePinner.check`, then
   `javax.net.ssl.SSLContext.init` + `TrustManagerFactory` as a catch-all.
7. `Frida` on **native**: the UI engine's hook-apply/TLS-verify entry points, the trading engine's
   cert-verify entry point, the secret-retrieval call, and any inline-hooking libraries (they will be
   hooking you back).
8. Try the engine's own supported affordances before patching TLS at all — an exported
   intercept/hijack method and a get-cert method, plus any local dev-server/WebView debug channel.
9. Traffic capture with `mitmproxy`/httpcanary once 6/7 succeed; expect a WebSocket binary protocol plus
   REST for query/trade/portfolio; replay and diff to work out the request-signing scheme.
10. Root/Frida-evasion triage if the app aborts early — the detection strings from step 5 tell you
    exactly which paths and libraries it probes.

Steps 6–10 are implemented as runnable (genericized) scripts in
[`dynamic-toolkit/`](dynamic-toolkit/): `00-recon.js` (read-only discovery), `01-unpin-java.js`
(Java/runtime TLS access), `02-engine-uniffi.js` (native-engine binding hooks — often the highest-value
layer, since it needs no TLS patching at all), `03-native-probe.js` (native fallback), and
`04-mitm-addon.py` (HTTP + WebSocket recorder). `dynamic-toolkit/runbook.md` has the layer model, setup,
procedure and a troubleshooting decision table.

Tooling fit: this maps to entries in this list (`JADX`, `Apktool`, `Androguard`, `Frida`, `mitmproxy`,
`Ghidra`/`radare2`/`Binary Ninja` for native engines, `MobSF` for a baseline report, `frida-tools` +
unpinning scripts). `Blutter`/`reFlutter`/`hermes-dec`/`Il2CppDumper` would not apply to an app built
this way — they are for Flutter/React-Native/Unity apps specifically.

## 9. Artefacts (what you'd produce doing this yourself)

```
case-re/examplebroker-release.apk          target
case-re/pins/*.der + pins.tsv               bundled pin certs + fingerprints, if present
case-re/ex/AndroidManifest.decoded.xml      decoded manifest
case-re/ex/network_security_config.xml      TLS/cleartext policy
case-re/ex/data_extraction_rules.xml        backup/transfer policy
case-re/ex/lib/arm64-v8a/*.so + *-syms.txt  native libs + symbol inventories
case-re/dex-strings.txt                     unique DEX strings
case-re/dex/classes*.dex                    extracted multi-dex
case-re/src/*.java                          decompiled classes
case-re/entries.txt                         full zip listing

dynamic-toolkit/runbook.md                  dynamic-phase runbook: setup, procedure, decision table
dynamic-toolkit/00-recon.js                 read-only runtime discovery
dynamic-toolkit/01-unpin-java.js            Java/Runtime TLS access (add_ca | trust_all)
dynamic-toolkit/02-engine-uniffi.js         native-engine binding hooks -> cleartext traffic
dynamic-toolkit/03-native-probe.js          native fallback: init hooks, FFI argument decode, connect()
dynamic-toolkit/04-mitm-addon.py            mitmproxy HTTP+WebSocket recorder
```

Legal: analysing a client you obtained is fine; bypassing TLS or login protections of a **live**
account, or accessing accounts that are not yours, is not. Keep the dynamic phase to a device and an
account you own, and keep captured data local — and if your static pass turns up a real app's internal
hostnames, pinned certificate fingerprints, or signing-key material, treat that as sensitive and don't
publish it, even though it only reached you by being embedded in a public release build.
