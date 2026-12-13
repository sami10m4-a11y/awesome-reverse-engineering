/*
 * 03-native-probe.js — native-level fallback for the Rust engines.
 *
 * Use this only after 01/02 tell you something is missing. Two reasons it is second line:
 *   - the Rust FFI is a compiled Rust ABI, not JNI; argument decoding needs a per-function
 *     ABI table (below, written for arm64-v8a / AAPCS64) and can be wrong on other ABIs;
 *   - plaintext is already available at the Kotlin uniffi layer (02) with far less risk.
 *
 * What is safe and useful here:
 *   * see whether the engine even uses the proxy or connects directly (connect() logging);
 *   * log the RustBuffer arguments of the HTTP entry points (url/body/headers);
 *   * confirm which libraries export TLS primitives (SSL_read/SSL_write) and hook them if present.
 *
 * Every section prints what it did and what it could not find. Nothing throws.
 *
 * Run:
 *   frida -U -f com.examplebroker.app.android -l 03-native-probe.js --runtime=v8
 */

'use strict';

var CONFIG = {
  targetModules: ['libengine_uniffi.so', 'libxbk.so', 'libsecurity.so', 'libEncryptorP.so', 'libebhook.so'],
  decodeRustBuffers: true,   // set false to only print raw registers (DRY RUN)
  maxCallsPerSymbol: 60,
  maxString: 4096,
  logConnects: true,
  maxConnects: 400,
  hookSsl: true
};

function log(tag, msg) { console.log('[' + tag + '] ' + msg); send({ tag: tag, msg: String(msg) }); }

/* ---- Frida 16/17 tolerant lookups ---------------------------------------- */
function moduleByName(name) {
  if (typeof Process.findModuleByName === 'function') return Process.findModuleByName(name);
  var all = Process.enumerateModules();
  for (var i = 0; i < all.length; i++) if (all[i].name === name) return all[i];
  return null;
}
function findGlobalExport(name) {
  if (typeof Module.findGlobalExportByName === 'function') return Module.findGlobalExportByName(name);
  return Module.findExportByName(null, name);
}
function moduleExport(mod, name) {
  if (!mod) return null;
  if (typeof mod.findExportByName === 'function') return mod.findExportByName(name);
  return Module.findExportByName(mod.name, name);
}

/* ---- RustBuffer decoding ------------------------------------------------- */
/* uniffi RustBuffer is  { i32 capacity; i32 len; u8 *data }  == 16 bytes, align 8.
 * On AAPCS64 (arm64) a 16-byte aggregate is passed in two GPRs: the low register holds
 * capacity (low 32) | len (high 32), the high register holds the data pointer.          */
var MAX_SANE_RUSTBUFFER_LEN = 16 * 1024 * 1024; // a generous sanity cap (16 MiB), not a protocol limit
// `lo` is the raw register value (a NativePointer). NativePointer has no .toNumber(); shr(32)
// leaves only the high 32 bits in the low word, so .toUInt32() reads those out directly.
function rbLen(lo) { return lo.shr(32).toUInt32(); }
function rbFromRegs(lo, hi) {
  try {
    if (lo.isNull() && hi.isNull()) return null;
    var len = rbLen(lo);
    if (len === 0 || len > MAX_SANE_RUSTBUFFER_LEN) return null;
    var data = ptr(hi);
    if (data.isNull()) return null;
    return { len: len, data: data };
  } catch (e) { return null; }
}
function rbRead(lo, hi) {
  var rb = rbFromRegs(lo, hi);
  if (!rb) return '<empty/invalid>';
  var n = Math.min(rb.len, CONFIG.maxString);
  try {
    var s = rb.data.readUtf8String(n);
    if (s !== null) {
      // printable-ish? if not, fall back to hex
      if (/^[\x09\x0a\x0d\x20-\x7e]*$/.test(s)) return s.length > 300 ? s.slice(0, 300) + '…(' + rb.len + 'B)' : s;
    }
  } catch (e) { }
  try {
    var hex = '';
    var buf = rb.data.readByteArray(Math.min(rb.len, 64));
    new Uint8Array(buf).forEach(function (b) { hex += ('0' + b.toString(16)).slice(-2); });
    return '0x' + hex + (rb.len > 64 ? '…' : '') + ' (' + rb.len + 'B)';
  } catch (e2) { return '<unreadable ' + rb.len + 'B>'; }
}

/* Which argument registers carry which RustBuffer, per uniffi function.
 * Format: [lowReg, highReg] pairs, in call order (handle in x0 is implicit for methods). */
var RUSTBUFFER_ARGS = {
  'uniffi_engine_uniffi_fn_method_httpclient_set_url':            ['x1+x2 url'],
  'uniffi_engine_uniffi_fn_method_httpclient_set_header':         ['x1+x2 name', 'x3+x4 value'],
  'uniffi_engine_uniffi_fn_method_httpclient_set_credential':     ['x1+x2 user', 'x3+x4 password'],
  'uniffi_engine_uniffi_fn_method_httpclient_set_language':       ['x1+x2 lang'],
  'uniffi_engine_uniffi_fn_method_httpclient_get_cert':           ['x1+x2 host'],
  'uniffi_engine_uniffi_fn_method_httpclient_hijack':             ['x1+x2 method', 'x3+x4 url', 'x5+x6 body'],
  'uniffi_engine_uniffi_fn_method_httpclient_blocking_request':   ['x1+x2 method', 'x3+x4 url', 'x5+x6 body', 'x7+stack0 options'],
  'uniffi_engine_uniffi_fn_method_httpclient_get':                ['x1+x2 url', 'x3+x4 body', 'x5+x6 options'],
  'uniffi_engine_uniffi_fn_method_httpclient_post':               ['x1+x2 url', 'x3+x4 body', 'x5+x6 options'],
  'uniffi_engine_uniffi_fn_func_bare_request':                    ['x0+x1 method', 'x2+x3 url', 'x4+x5 body', 'x6+x7 options'],
  'uniffi_engine_uniffi_fn_func_init_engine':                     ['x0+x1 app_info', 'x2+x3 device', 'x4+x5 platform', 'x6+x7 beacon'],
  'uniffi_engine_uniffi_fn_func_set_config':                      ['x0+x1 app_config']
};
/* register spec -> [lowRegName, highRegName] ; stackN means [sp + N*8] */
function regPair(spec) {
  var spec0 = spec.split(/\s+/)[0];
  var parts = spec0.split('+');
  function pick(name) {
    var m = /^stack(\d+)$/.exec(name);
    if (m) return this.context.sp.add(parseInt(m[1], 10) * 8).readPointer();
    return this.context[name];
  }
  return { lo: pick.call(this, parts[0]), hi: pick.call(this, parts[1]), spec: spec };
}

/* ---- section: modules --------------------------------------------------- */
var counters = {};
function bump(name) { counters[name] = (counters[name] || 0) + 1; return counters[name]; }

function hookRustApi() {
  CONFIG.targetModules.forEach(function (modName) {
    var mod = moduleByName(modName);
    if (!mod) { log('mod', modName + ' not loaded (skip)'); return; }
    log('mod', modName + ' @ ' + mod.base + ' size=' + mod.size);
    Object.keys(RUSTBUFFER_ARGS).forEach(function (sym) {
      var addr = moduleExport(mod, sym);
      if (!addr) return;
      Interceptor.attach(addr, {
        onEnter: function () {
          var n = bump(sym);
          if (n > CONFIG.maxCallsPerSymbol) return;
          var desc = [];
          var self = this;
          RUSTBUFFER_ARGS[sym].forEach(function (spec) {
            var p = regPair.call(self, spec);
            desc.push(spec.split(/\s+/)[1] + '=' +
              (CONFIG.decodeRustBuffers ? rbRead(p.lo, p.hi) : 'raw(' + p.lo + ',' + p.hi + ')'));
          });
          log('rust', sym.replace('uniffi_engine_uniffi_fn_', '') + ' :: ' + desc.join(' | '));
        }
      });
      log('hook', '+ native ' + sym);
    });
  });
}

/* ---- section: JNI entry point of the engine ----------------------------- */
function hookJniInit() {
  var addr = findGlobalExport('Java_com_examplebroker_core_rust_RustEngineLib_initHosted');
  if (!addr) { log('jni', 'initHosted not found (engine not loaded yet?)'); return; }
  var f = new NativeFunction(addr, 'void', ['pointer', 'pointer', 'pointer']);
  Interceptor.replace(addr, new NativeCallback(function (env, clazz, ctx) {
    log('jni', 'RustEngineLib.initHosted(ctx) called — engine bootstrap begins');
    return f(env, clazz, ctx);
  }, 'void', ['pointer', 'pointer', 'pointer']));
  log('hook', '+ Java_..._initHosted');
}

/* ---- section: does the engine honour the proxy? ------------------------- */
function hookConnects() {
  if (!CONFIG.logConnects) return;
  var addr = findGlobalExport('connect');
  if (!addr) { log('net', 'libc connect() not found'); return; }
  var seen = {};
  var connectFn = new NativeFunction(addr, 'int', ['int', 'pointer', 'int']);
  Interceptor.replace(addr, new NativeCallback(function (fd, sockaddr, len) {
    try {
      var n = bump('connect');
      if (n <= CONFIG.maxConnects) {
        var family = sockaddr.readU16();
        var port = (sockaddr.add(2).readU8() << 8) | sockaddr.add(3).readU8();
        var dst = 'family=' + family;
        if (family === 2) {
          dst = [sockaddr.add(4).readU8(), sockaddr.add(5).readU8(), sockaddr.add(6).readU8(), sockaddr.add(7).readU8()].join('.');
        } else if (family === 10) {
          var parts = [];
          for (var i = 0; i < 8; i++) parts.push(sockaddr.add(8 + i * 2).readU16().toString(16));
          dst = parts.join(':');
        }
        var key = dst + ':' + port;
        if (!seen[key]) { seen[key] = 1; log('net', 'connect -> ' + dst + ':' + port); }
      }
    } catch (e) { }
    return connectFn(fd, sockaddr, len);
  }, 'int', ['int', 'pointer', 'int']));
  log('hook', '+ connect() logging (proves direct vs proxied egress)');
}

/* ---- section: TLS primitives, if the engines export any ----------------- */
function hookSsl() {
  if (!CONFIG.hookSsl) return;
  var names = ['SSL_write', 'SSL_read', 'SSL_write_ex', 'SSL_read_ex'];
  var found = 0;
  CONFIG.targetModules.forEach(function (modName) {
    var mod = moduleByName(modName);
    if (!mod) return;
    names.forEach(function (n) {
      var addr = moduleExport(mod, n);
      if (!addr) return;
      found++;
      try {
        var isEx = /_ex$/.test(n);
        var isWrite = /write/.test(n);
        var fn = new NativeFunction(addr, 'int', isEx ? ['pointer', 'pointer', 'pointer', 'pointer'] : ['pointer', 'pointer', 'int']);
        Interceptor.replace(addr, new NativeCallback(function (a1, a2, a3, a4) {
          try {
            var cnt = bump(n);
            if (cnt <= CONFIG.maxCallsPerSymbol) {
              if (isEx) {
                var pbuf = a2, plen = a3.readULong();
                log('tls', n + ' ' + (isWrite ? 'OUT' : 'IN') + ' ' + plen + 'B (SSL* ' + a1 + ')');
              } else {
                var n2 = a3;
                if (n2 > 0 && n2 < 65536) {
                  var buf = Memory.alloc(n2);
                  if (isWrite) log('tls', n + ' OUT ' + n2 + 'B: ' + a2.readUtf8String(Math.min(n2, 400)));
                  else log('tls', n + ' IN ' + n2 + 'B (read target; content is written by the callee)');
                }
              }
            }
          } catch (e) { }
          return fn(a1, a2, a3, a4);
        }, 'int', isEx ? ['pointer', 'pointer', 'pointer', 'pointer'] : ['pointer', 'pointer', 'int']));
        log('hook', '+ ' + modName + '!' + n);
      } catch (e) { log('tls', 'could not hook ' + modName + '!' + n + ': ' + e); }
    });
  });
  if (found === 0) {
    log('tls', 'no SSL_read/SSL_write exports found in ' + CONFIG.targetModules.join(', '));
    log('tls', 'expected: the Rust engines link TLS statically (rustls), so there is no exported');
    log('tls', 'primitive to hook. Use 02-engine-uniffi.js for plaintext instead, and/or put the');
    log('tls', 'proxy CA in the system store for the Java layers (see runbook step 3).');
  }
}

/* ---- section: rust <-> java async plumbing (visibility only) ------------ */
function hookFutures() {
  var mod = moduleByName('libengine_uniffi.so');
  if (!mod) return;
  var count = 0;
  mod.enumerateExports().forEach(function (e) {
    if (!/^ffi_engine_uniffi_rust_future_/.test(e.name)) return;
    if (count++ > 24) return;
    try {
      Interceptor.attach(e.address, { onEnter: function () { } });
    } catch (err) { }
  });
  log('futures', 'attached to ' + Math.min(count, 24) + ' ffi_engine_uniffi_rust_future_* exports (poll/complete plumbing; no payload decode)');
}

/* ---- run ----------------------------------------------------------------- */
setTimeout(function () {
  log('probe', 'starting native probe for: ' + CONFIG.targetModules.join(', '));
  hookJniInit();
  hookRustApi();
  hookConnects();
  hookSsl();
  hookFutures();
  log('probe', 'done attaching. counters: ' + JSON.stringify(counters));
}, 250);
