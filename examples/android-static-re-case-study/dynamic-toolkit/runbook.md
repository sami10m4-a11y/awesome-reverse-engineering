# Dynamic analysis runbook — ExampleBroker Android (`com.examplebroker.app.android`)

Companion to `../README.md` (static phase). Target build analysed:
APK `examplebroker-online-release.apk`, SHA-256 `<redacted-sha256-see-static-case-study>`.

**Operate only on the app, a device and an account you own.** The dynamic phase below
inspects your own client's traffic; it is not a licence to defeat login or TLS protections of
someone else's account, and not for trading on anybody's behalf. Keep captures local.

---

## 0. The layer model (why four scripts, in this order)

The app is a thin Java/Kotlin shell over three Rust engines, and TLS happens in three places.
There is no single hook that covers it:

| # | Layer | What owns the traffic | Script | What you get |
|---|-------|----------------------|--------|--------------|
| 1 | Kotlin uniffi bindings | `uniffi.engine_uniffi.*` (REST, orders, WebSocket) | `02-engine-uniffi.js` | **Cleartext URLs, headers, bodies, responses and WS frames — no proxy, no cert patch** |
| 2 | Java HTTP / nsh webview | okhttp (`com.examplebroker.core.network.k`), `HttpURLConnection`, WebView | `01-unpin-java.js` | Trust overrides + proxy forcing + request logging on the Java side |
| 3 | Native TLS | `libengine_uniffi.so` (rustls), `libxbk.so` (rustls + bundled roots) | `03-native-probe.js` | FFI argument decode, `connect()` egress truth, TLS primitive hooks *if exported* |
| 4 | Wire | wherever traffic actually leaves | `04-mitm-addon.py` | Recorded HTTP + WebSocket flows with bodies on disk |

**Start with 1 and 4.** Layer 1 gives the engine's own view of the request (this is where the
`x-api-signature` / `x-timestamp` scheme is legible); layer 4 shows what actually crossed the
wire, including anything layer 1 never sees (SDK chatter, push, ads, Qiyu, APM). Only reach for
2 and 3 when the wire capture is empty or undecryptable.

---

## 1. Files

| File | Role | Local verification |
|------|------|--------------------|
| `00-recon.js` | Read-only discovery: loadable classes, method globs, loaded modules, engine export surface. Mutates nothing. | syntax-checked (`node --check`) |
| `01-unpin-java.js` | Java/Runtime TLS access. Default `mode=add_ca` (least invasive). `trust_all` opt-in. Proxy forcing, request logging, optional stealth. | syntax-checked; hook targets are exact DEX signatures |
| `02-engine-uniffi.js` | Hooks the Kotlin uniffi bindings → plaintext REST/orders/WS. | syntax-checked; every hooked signature pulled from `dex/classes9.dex` |
| `03-native-probe.js` | Native fallback: `RustEngineLib.initHosted`, uniffi RustBuffer argument decode (arm64 ABI table), `connect()` logging, `SSL_read/SSL_write` if exported. | syntax-checked; symbols confirmed with `nm -D` on the shipped `.so` |
| `04-mitm-addon.py` | mitmproxy addon: HTTP + WebSocket recorder (`index.jsonl`, `bodies/`, `websocket/`). | **executed and validated locally** — see §7 |

## 2. Host + device setup

```bash
# --- host
pip install mitmproxy                      # 12.3.1 was used here
mitmdump --version

# --- download frida-server matching your device ABI
# latest: 17.31.1 (2026-12-08)
curl -LO https://github.com/frida/frida/releases/download/17.31.1/frida-server-17.31.1-android-arm64.xz
unxz frida-server-17.31.1-android-arm64.xz
pip install frida-tools                    # provides frida, frida-ps

# --- device
adb shell getprop ro.product.cpu.abilist   # expect arm64-v8a,armeabi-v7a,armeabi
adb push frida-server-17.31.1-android-arm64 /data/local/tmp/frida-server
adb shell "su -c 'chmod 755 /data/local/tmp/frida-server'"
adb shell "su -c '/data/local/tmp/frida-server &'"
adb shell "su -c 'chmod 644 /data/local/tmp/mitmproxy-ca-cert.pem'"   # after the push below
adb push ~/.mitmproxy/mitmproxy-ca-cert.pem /data/local/tmp/           # used by 01-unpin-java.js add_ca mode

# --- install the analysed build (hash must match the findings doc)
adb install -r /path/to/examplebroker-online-release.apk   # not checked in here; your own extracted build
```

Rooted emulator (AVD with a writable system image) is the cheapest option. Note that the app's
own engines (`libebhook`, `libshadowhook`, `libbytehook`) also use inline hooks; hook conflicts
are possible, so **spawn** the app under Frida rather than attaching late.

### Proxy without touching the device's global settings

```bash
adb reverse tcp:8080 tcp:8080      # device 127.0.0.1:8080 -> host 8080
```
Then point the app at it. Two ways: (a) `adb shell settings put global http_proxy 127.0.0.1:8080`
(simple, system-wide, must be reset afterwards), or (b) let `01-unpin-java.js` force the proxy
inside the process (`config.forceProxy`, default on) — this also covers okhttp instances that
ignore the global setting.

Do **not** put the proxy CA in the user store for this target: the app trusts its own bundled
leaf certs (see §5 of the findings doc), so `add_ca` injects the proxy CA into the app's own
`TrustManager`/`KeyStore` instead.

## 3. Procedure

```bash
cd examples/android-static-re-case-study/dynamic-toolkit
# terminal A — wire recorder
export PATH="$HOME/.local/bin:$PATH"
mitmdump -s 04-mitm-addon.py --set lb_dir=lb-capture -p 8080

# terminal B — step 1: what is actually loaded (no changes to behaviour)
frida -U -f com.examplebroker.app.android -l 00-recon.js --runtime=v8 \
      -o recon.jsonl        # use -o / redirect to keep the JSONL

# step 2: plaintext at the engine binding layer (works with zero TLS patching)
frida -U -f com.examplebroker.app.android -l 02-engine-uniffi.js --runtime=v8

# step 3: only if the engine is silent or the wire is TLS-walled
frida -U -f com.examplebroker.app.android -l 01-unpin-java.js --runtime=v8
frida -U -f com.examplebroker.app.android -l 03-native-probe.js --runtime=v8
```

Then use the app normally for a few minutes: log in, open a watchlist, open a quote page, place
and cancel a paper order, open a chart, open the community tab. Each action exercises a
different engine object (`Watchlist`, `WsBinaryClient`, `Order`, `WsTextClient`).

`frida -l` can chain several scripts (`-l 00-recon.js -l 02-engine-uniffi.js`), which is useful
once you know the class names in *your* build are the same as the ones the static phase found.

### What good output looks like (layer 1)

```
[engine] HttpClient(baseUrl=https://api.examplebroker-api.com, sessionId=…, headers=…)
[http->] GET https://api.examplebroker-api.com/v1/quote/… option{accountChannel=…, headers={x-api-signature=…, x-timestamp=…}, …} body=
[http<-] GET … data={"code":0,"data":{…}} headers={…}
[ws-bin->] reqId=1 34B hex=0a0c0700… headers={…}
[order] submit(52B hex=0a10… ascii=…)
[session] get(token) = <redacted 300B>
```

### Turning hooks on/off

Each script's `CONFIG` is at the top. Useful switches:

* `02`: `logCredentials` (off), `logOrderPayloads` (on), `maxBody`.
* `01`: `mode` = `add_ca` | `trust_all`, `forceProxy`, `logSecrets`, `stealth`.
* `03`: `decodeRustBuffers` = `false` prints raw registers only — do that first on a non-arm64
  device, because the ABI table in `03` is written for **arm64-v8a (AAPCS64)**.

## 4. Troubleshooting decision table

| Symptom | Meaning | Action |
|---|---|---|
| Layer 1 prints `http->` lines | The engine is the transport — you already have cleartext | Read the headers; the REST + order + WS surface is yours. No unpinning needed. |
| Layer 1 silent, layer 4 shows TLS with cert errors | Java-side path (okhttp/nsh) is pinned | `01-unpin-java.js` `add_ca`, then `trust_all` |
| Layer 4 shows the connection but bodies are ciphertext / handshake fails and layer 1 is silent | Native rustls path with its own trust roots | Put the proxy CA in the **system** store *and* re-check `03` `connect()` logs; if the engine has pinned to its bundled leaf, use layer 1 hooks or 02's `hijack` |
| Layer 4 sees nothing at all, `03` shows `connect() -> <public IP>:443` | The app bypassed the proxy entirely (direct socket) | Force the proxy at the Java layer (`01` `forceProxy`); for the engine use layer 1/`02` (it is engine-internal, so a proxy is optional for data, mandatory only for wire-level fidelity) |
| App exits or misbehaves a second after spawn | Anti-debug/anti-Frida reaction to inline hooks | Retry with `01` `stealth=true`; spawn with `-f` and hook before `Application.onCreate`; as a last resort use frida-gadget inside a repackaged APK on your own device |
| WS frames missing but HTTP fine | Push feed is on the engine WS or the nsh engine | `02` WS hooks (`ws-bin->`/`ws-text->`, `ws<-`); if via WebView, use `01`'s WebView hooks / the nsh dev channel `ws://127.0.0.1:8790/ws` |
| `SSL_read/SSL_write` not found in `03` | Rust TLS is statically linked (expected) | Not a failure — layer 1 is the answer for the engine |
| Redirects/login loop after unpinning | App integrity check on its own cert path | Confirm with `01`'s logging of `certificate.b.a()` / `certificate.e.b()` and `libsecurity.getSecret`; if the app is reacting, stop and keep the capture read-only |

## 5. What each data path looks like on the wire (from the static phase)

* `https://api.examplebroker-api.com`, `api-gl`, `pre-api` — engine REST, gzip/JSON, signed with
  `x-api-signature` + `x-timestamp` (both strings exist in `libengine_uniffi.so`).
* `wss://ws.examplebroker-api.com/v1`, `ws-gl`, `ws-ack`, `quote-*` — engine WebSocket. Two flavours:
  `WsBinaryClient` (protobuf/msgpack: `sendRequest(reqId, payload, headers, timeout)`) and
  `WsTextClient` (JSON text: `sendMessage(String)`). `-ack` hosts are the same feeds routed
  through the other exchange for redundancy.
* `wss://order-connect[-gl].examplebroker-api.com` — order/trade events.
* `https://assets.examplebroker-api.com`, `performance-data`, `support.*` — static/CDN.
* `com.examplebroker.nsh.*` (`Net`, `WebBox`, `TestAgent`) — the in-app mini-app/webview engine,
  which has a **loopback dev channel** (`ws://127.0.0.1:8790/ws`, `ALLOWS_WEBVIEW` /
  `connectDevServer` in `libxbk.so`). Worth probing on your own device: it exists so the
  vendor can debug mini-apps, and it does not traverse the network.
* Third-party chatter to expect in layer 4: `apm.example-vendor.com` (ByteDance APM),
  `log.example-vendor.com`, `mclient.example-payvendor.com`, `api.example-socialvendor.com`, `api.example-social2vendor.com`,
  `www.recaptcha.net`, `analytics.example-attrib.com`, Firebase, Qiyu (`examplechat-sdk`).

## 6. Replay / signature work (after capture)

1. From layer 1, collect `(url, method, headers, body, response)` triples for one endpoint.
2. Identify which headers vary: `x-api-signature` should change when body or `x-timestamp`
   changes. Diff two captures of the same endpoint with different bodies.
3. Locate the signer with `frida-trace -U -f com.examplebroker.app.android -j '*!*sign*'` and
   by tracing `HttpClient.setHeader` (already logged by `02`).
4. `03` decodes the RustBuffer arguments of `httpclient_set_header` / `blocking_request`, so
   the inputs to the signer are visible even if the signer is inside Rust.
5. To replay, re-issue through the engine (`HttpClient.blockingRequest`) or through the
   `hijack` surface — not by fabricating requests from scratch.

## 7. Verification status (what was and was not executed here)

**Executed and validated on this machine (mitmproxy 12.3.1, Python 3.13, OpenSSL 4.0.3):**

* `04-mitm-addon.py` end-to-end against local origins: plain HTTP, HTTPS via CONNECT,
  WebSocket text + binary frames in both directions, all captured to `index.jsonl`,
  `bodies/*.txt|.bin` and `websocket/*.log` with per-frame timestamps.
* Redaction: `Authorization` / `X-Api-Signature` headers → `<redacted>`; JSON body keys
  `token`/`password`/`signature`/`secret` → `<redacted>`.
* Host filter: `lb_hosts=127.0.0.1` captured the local origin and skipped `example.com`;
  `lb_all` bypasses the filter.
* Binary bodies stored byte-exact as `.bin`, textual ones inline as `.txt`.

**Syntax-checked only (`node --check`), not executed:** `00-recon.js`, `01-unpin-java.js`,
`02-engine-uniffi.js`, `03-native-probe.js`. No `frida`, `frida-server`, `adb` or Android
device exists in this environment, so these scripts have never run against the app. Every hook
is individually wrapped: the script prints a `hooked(...)` / `skipped/failed(...)` summary at
startup instead of dying, so a build mismatch is visible rather than fatal.

**Hook targets are not guesses:** every class, method, overload and native symbol hooked by
`01`/`02`/`03` was read out of the APK — Class/method signatures from `dex/classes9.dex`
(androguard), native symbols from `nm -D` on the shipped `.so` files. If your build differs,
run `00-recon.js` first and adjust the `CONFIG`/hook tables.

## 8. Legal note

Analysing a client and its traffic on hardware and an account you control, for interoperability,
security research or personal tooling, is normal practice. Bypassing authentication or TLS
protections to reach **someone else's** account, or to place trades, is not — and a brokerage
client is a regulated system where that line also has criminal exposure. Keep captures local,
redact credentials before sharing, and delete the proxy CA from the device when you are done:

```bash
adb shell "su -c 'rm /data/local/tmp/mitmproxy-ca-cert.pem'"
adb shell settings delete global http_proxy
```
