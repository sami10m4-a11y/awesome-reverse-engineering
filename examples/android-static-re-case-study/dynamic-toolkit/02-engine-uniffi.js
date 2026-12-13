/*
 * 02-engine-uniffi.js — plaintext view of libengine_uniffi.so traffic via its Kotlin bindings.
 *
 * This is the highest-value layer for this app: the engine owns REST + WebSocket traffic
 * and does its own TLS in Rust, but every call it makes from the app is expressed as an
 * unobfuscated uniffi method on `uniffi.engine_uniffi.*`. Hooking those gives URLs,
 * headers (including x-api-signature / x-timestamp), request bodies, responses and WS
 * frames in cleartext — with no proxy and no certificate patch involved.
 *
 * Verified signatures (from dex/classes9.dex, build 5.6.0):
 *   Engine_uniffiKt.bareRequest(Method, String url, String body, HttpRequestOption, Continuation)
 *   Engine_uniffiKt.initEngine(AppInfo, DeviceInfo, PlatformInfo, BeaconConfig)
 *   Engine_uniffiKt.setConfig(AppConfig) / initLogger(LogCallback, String) / engineVersion()
 *   HttpClient.<init>(HttpClientConfig, Binding, Session)
 *   HttpClient.blockingRequest(Method, String url, String body, HttpRequestOption) -> ApiResponse
 *   HttpClient.get$suspendImpl(HttpClient, String url, String body, HttpRequestOption, Continuation)
 *   HttpClient.post$suspendImpl / put$suspendImpl / delete$suspendImpl  (same shape)
 *   HttpClient.getCert$suspendImpl(HttpClient, String host, Continuation)
 *   HttpClient.hijack(Method, String url, String body) / setUrl / setHeader / setCredential /
 *   setLanguage / setClient / markPrimary / renew
 *   Session.get(String)->String / set(String,String) / remove(String)
 *   Order.submit(byte[], Continuation) / replace / withdraw
 *   WsTextClient.sendMessage(String, Continuation) / ping / readyState / reconnect / closeConn
 *   WsBinaryClient.sendRequest-iyaXS9w(int, byte[], Map, Duration, Continuation)
 *   App.mount(String,String) / mutate(String) / remount(String,List) / setHttp / setWsBinary /
 *   setWsText / userLoggedIn / userLoggedOut / refresh / unmount
 *
 * Run:
 *   frida -U -f com.examplebroker.app.android -l 02-engine-uniffi.js --runtime=v8
 */

'use strict';

var CONFIG = {
  maxBody: 2000,        // chars of body/response to print
  logCredentials: false, // passwords / tokens passed to setCredential / Session.set
  logOrderPayloads: true, // Order.submit/replace/withdraw byte[] (proto) preview + length
  logSensitiveHeaders: false // if false, redacts auth/session/signature header VALUES below
};
var SENSITIVE_HEADER_NAMES = /^(authorization|cookie|set-cookie|x-api-signature|x-auth-block|x-session-id)$/i;
// Note: x-timestamp is deliberately NOT redacted — §6 of the case study's replay/signature
// analysis needs it, and it is not itself a credential.
function redactHeaderValue(key, value) {
  if (CONFIG.logSensitiveHeaders) return value;
  return SENSITIVE_HEADER_NAMES.test(String(key)) ? '<redacted>' : value;
}

var hooked = [], missed = [];
function log(tag, msg) { console.log('[' + tag + '] ' + msg); send({ tag: tag, msg: String(msg) }); }
function hook(label, fn) {
  try { fn(); hooked.push(label); log('hook', '+ ' + label); }
  catch (e) { missed.push(label + ': ' + e); log('hook', '! ' + label + ' -> ' + e); }
}
function clip(s, n) { s = String(s); n = n || CONFIG.maxBody; return s.length > n ? s.slice(0, n) + '…(' + s.length + 'B)' : s; }
function mapStr(m) {
  if (m === null || m === undefined) return 'null';
  try {
    var out = [], it = m.entrySet().iterator();
    while (it.hasNext()) { var e = it.next(); var k = e.getKey(); out.push(k + '=' + redactHeaderValue(k, e.getValue())); }
    return '{' + out.join(', ') + '}';
  } catch (e) { return String(m); }
}
function optStr(opt) {
  if (opt === null || opt === undefined) return 'null';
  try {
    return 'option{accountChannel=' + opt.getAccountChannel() + ', headers=' + mapStr(opt.getHeaders()) +
           ', meta=' + mapStr(opt.getMeta()) + ', timeout=' + opt.getTimeout() + '}';
  } catch (e) { return String(opt); }
}
function methodStr(m) { try { return String(m); } catch (e) { return '?'; } }
function bytesPreview(b) {
  try {
    var n = b.length, hex = '', txt = '';
    for (var i = 0; i < Math.min(n, 64); i++) {
      var v = b[i] & 0xff;
      hex += ('0' + v.toString(16)).slice(-2);
      txt += (v >= 32 && v < 127) ? String.fromCharCode(v) : '.';
    }
    return n + 'B hex=' + hex + (n > 64 ? '…' : '') + ' ascii=' + txt;
  } catch (e) { return '<byte[] unreadable: ' + e + '>'; }
}

Java.perform(function () {
  log('init', 'uniffi engine binding hooks');

  /* ------------------------------------------------ HttpClient lifecycle & config */
  hook('HttpClient.<init> [log base url / headers / session]', function () {
    var HC = Java.use('uniffi.engine_uniffi.HttpClient');
    HC.$init.overload('uniffi.engine.HttpClientConfig', 'uniffi.engine_uniffi.Binding', 'uniffi.engine_uniffi.Session')
      .implementation = function (cfg, binding, session) {
        try {
          log('engine', 'HttpClient(baseUrl=' + cfg.getBaseUrl() + ', sessionId=' + cfg.getSessionId() +
                         ', headers=' + mapStr(cfg.getHeaders()) + ')');
        } catch (e) { log('engine', 'HttpClient(cfg unreadable: ' + e + ')'); }
        return this.$init(cfg, binding, session);
      };
  });

  hook('HttpClient mutators (setUrl/setHeader/setCredential/setLanguage/setClient/markPrimary/renew)', function () {
    var HC = Java.use('uniffi.engine_uniffi.HttpClient');
    HC.setUrl.overload('java.lang.String').implementation = function (u) { log('engine', 'setUrl(' + u + ')'); return this.setUrl(u); };
    HC.setHeader.overload('java.lang.String', 'java.lang.String').implementation = function (k, v) { log('engine', 'setHeader(' + k + ': ' + redactHeaderValue(k, v) + ')'); return this.setHeader(k, v); };
    HC.setLanguage.overload('java.lang.String').implementation = function (l) { log('engine', 'setLanguage(' + l + ')'); return this.setLanguage(l); };
    HC.markPrimary.overload().implementation = function () { log('engine', 'markPrimary()'); return this.markPrimary(); };
    HC.renew.overload().implementation = function () { log('engine', 'renew()'); return this.renew(); };
    HC.setClient.overload('java.util.Map', 'java.lang.String', 'java.util.List').implementation = function (m, s, l) {
      log('engine', 'setClient(map=' + mapStr(m) + ', str=' + s + ', list=' + l + ')');
      return this.setClient(m, s, l);
    };
    HC.setCredential.overload('java.lang.String', 'java.lang.String').implementation = function (u, p) {
      log('engine', 'setCredential(user=' + u + ', pass=' + (CONFIG.logCredentials ? p : '<redacted ' + String(p).length + 'B>') + ')');
      return this.setCredential(u, p);
    };
  });

  /* ------------------------------------------------ HTTP: the money hook */
  hook('HttpClient.blockingRequest [url/body/headers/response]', function () {
    var HC = Java.use('uniffi.engine_uniffi.HttpClient');
    HC.blockingRequest.overload('uniffi.engine_uniffi.Method', 'java.lang.String', 'java.lang.String', 'uniffi.engine_uniffi.HttpRequestOption')
      .implementation = function (method, url, body, opt) {
        log('http->', methodStr(method) + ' ' + url + ' ' + optStr(opt) + ' body=' + clip(body || ''));
        var resp = this.blockingRequest(method, url, body, opt);
        try {
          log('http<-', url + ' data=' + clip(resp.getData() || '') + ' headers=' + mapStr(resp.getHeaders()));
        } catch (e) { log('http<-', url + ' (response unreadable: ' + e + ')'); }
        return resp;
      };
  });

  hook('HttpClient.get/post/put/delete (suspend impls)', function () {
    var HC = Java.use('uniffi.engine_uniffi.HttpClient');
    var kinds = [
      ['get$suspendImpl', 'GET'], ['post$suspendImpl', 'POST'],
      ['put$suspendImpl', 'PUT'], ['delete$suspendImpl', 'DELETE']
    ];
    kinds.forEach(function (k) {
      try {
        HC[k[0]].overload('uniffi.engine_uniffi.HttpClient', 'java.lang.String', 'java.lang.String', 'uniffi.engine_uniffi.HttpRequestOption', 'kotlin.coroutines.Continuation')
          .implementation = function (self, url, body, opt, cont) {
            log('http->', k[1] + ' ' + url + ' ' + optStr(opt) + ' body=' + clip(body || ''));
            return this[k[0]](self, url, body, opt, cont);
          };
        log('hook', '+ HttpClient.' + k[0]);
      } catch (e) { log('hook', '! HttpClient.' + k[0] + ' -> ' + e); }
    });
  });

  hook('HttpClient.getCert [pinned cert fetch]', function () {
    var HC = Java.use('uniffi.engine_uniffi.HttpClient');
    HC.getCert$suspendImpl.overload('uniffi.engine_uniffi.HttpClient', 'java.lang.String', 'kotlin.coroutines.Continuation')
      .implementation = function (self, host, cont) {
        log('engine', 'getCert(host=' + host + ') — this is the app asking the engine for the cert/pin material for that host');
        return this.getCert$suspendImpl(self, host, cont);
      };
  });

  hook('HttpClient.hijack [app-controlled request override]', function () {
    var HC = Java.use('uniffi.engine_uniffi.HttpClient');
    HC.hijack.overload('uniffi.engine_uniffi.Method', 'java.lang.String', 'java.lang.String').implementation = function (method, url, body) {
      log('engine', 'hijack(' + methodStr(method) + ' ' + url + ' body=' + clip(body || '') + ')');
      return this.hijack(method, url, body);
    };
  });

  hook('Engine_uniffiKt.bareRequest [pre-engine / no-session requests]', function () {
    var K = Java.use('uniffi.engine_uniffi.Engine_uniffiKt');
    K.bareRequest.overload('uniffi.engine_uniffi.Method', 'java.lang.String', 'java.lang.String', 'uniffi.engine_uniffi.HttpRequestOption', 'kotlin.coroutines.Continuation')
      .implementation = function (method, url, body, opt, cont) {
        log('bare->', methodStr(method) + ' ' + url + ' ' + optStr(opt) + ' body=' + clip(body || ''));
        return this.bareRequest(method, url, body, opt, cont);
      };
  });

  /* ------------------------------------------------ engine bootstrap (what the app tells the server about itself) */
  hook('Engine_uniffiKt.initEngine / setConfig / initLogger / version', function () {
    var K = Java.use('uniffi.engine_uniffi.Engine_uniffiKt');
    K.initEngine.overload('uniffi.engine_uniffi.AppInfo', 'uniffi.engine.DeviceInfo', 'uniffi.engine.PlatformInfo', 'uniffi.engine.BeaconConfig')
      .implementation = function (appInfo, dev, plat, beacon) {
        log('engine', 'initEngine(AppInfo=' + appInfo + ', DeviceInfo=' + dev + ', PlatformInfo=' + plat + ', Beacon=' + beacon + ')');
        return this.initEngine(appInfo, dev, plat, beacon);
      };
    K.initLogger.overload('uniffi.engine_uniffi.LogCallback', 'java.lang.String').implementation = function (cb, level) {
      log('engine', 'initLogger(level=' + level + ')');
      return this.initLogger(cb, level);
    };
    K.setConfig.overload('uniffi.engine_uniffi.AppConfig').implementation = function (cfg) {
      log('engine', 'setConfig(' + cfg + ')');
      return this.setConfig(cfg);
    };
    K.engineVersion.overload().implementation = function () {
      var v = this.engineVersion();
      log('engine', 'engineVersion() = ' + v);
      return v;
    };
  });

  hook('Engine_uniffiKt lifecycle/beacon', function () {
    var K = Java.use('uniffi.engine_uniffi.Engine_uniffiKt');
    ['onIspChanged', 'onPause', 'onResume', 'rotateBeacon', 'saveBeacon'].forEach(function (m) {
      try { K[m].overload().implementation = function () { log('engine', m + '()'); return this[m](); }; log('hook', '+ ' + m); }
      catch (e) { log('hook', '! ' + m + ' -> ' + e); }
    });
    try {
      K.updateBeacon.overload('java.util.Map').implementation = function (m) { log('engine', 'updateBeacon(' + mapStr(m) + ')'); return this.updateBeacon(m); };
    } catch (e) { log('hook', '! updateBeacon -> ' + e); }
    try { // value-class parameter => mangled name in this build
      K['recordBeacon-0ky7B_Q'].overload('byte', 'java.lang.String').implementation = function (b, s) {
        log('engine', 'recordBeacon(' + b + ', ' + s + ')');
        return this['recordBeacon-0ky7B_Q'](b, s);
      };
    } catch (e) { log('hook', '! recordBeacon -> ' + e + ' (name may differ per build; find it with 00-recon.js)'); }
  });

  /* ------------------------------------------------ session / credentials */
  hook('Session.get/set/remove', function () {
    var S = Java.use('uniffi.engine_uniffi.Session');
    S.get.overload('java.lang.String').implementation = function (k) {
      var v = this.get(k);
      log('session', 'get(' + k + ') = ' + (CONFIG.logCredentials ? clip(v, 120) : '<redacted ' + String(v).length + 'B>'));
      return v;
    };
    S.set.overload('java.lang.String', 'java.lang.String').implementation = function (k, v) {
      log('session', 'set(' + k + ', ' + (CONFIG.logCredentials ? clip(v, 120) : '<redacted ' + String(v).length + 'B>') + ')');
      return this.set(k, v);
    };
    S.remove.overload('java.lang.String').implementation = function (k) { log('session', 'remove(' + k + ')'); return this.remove(k); };
  });

  /* ------------------------------------------------ orders (trading calls) */
  hook('Order.submit/replace/withdraw [payload preview]', function () {
    if (!CONFIG.logOrderPayloads) throw new Error('disabled by config');
    var O = Java.use('uniffi.engine_uniffi.Order');
    [['submit', 'submit'], ['replace', 'replace'], ['withdraw', 'withdraw']].forEach(function (p) {
      try {
        O[p[0]].overload('[B', 'kotlin.coroutines.Continuation').implementation = function (payload, cont) {
          log('order', p[1] + '(' + bytesPreview(payload) + ')');
          return this[p[0]](payload, cont);
        };
        log('hook', '+ Order.' + p[0]);
      } catch (e) { log('hook', '! Order.' + p[0] + ' -> ' + e); }
    });
  });

  /* ------------------------------------------------ websockets */
  hook('WsTextClient (quote/social text feed)', function () {
    var W = Java.use('uniffi.engine_uniffi.WsTextClient');
    W.sendMessage.overload('java.lang.String', 'kotlin.coroutines.Continuation').implementation = function (msg, cont) {
      log('ws-text->', clip(msg || ''));
      return this.sendMessage(msg, cont);
    };
    W.ping.overload('kotlin.coroutines.Continuation').implementation = function (cont) { log('ws-text', 'ping()'); return this.ping(cont); };
    W.readyState.overload().implementation = function () { var r = this.readyState(); log('ws-text', 'readyState=' + r); return r; };
    W.reconnect.overload().implementation = function () { log('ws-text', 'reconnect()'); return this.reconnect(); };
    W.closeConn.overload().implementation = function () { log('ws-text', 'closeConn()'); return this.closeConn(); };
  });

  hook('WsBinaryClient (quote push, protobuf/msgpack)', function () {
    var W = Java.use('uniffi.engine_uniffi.WsBinaryClient');
    try {
      W['sendRequest-iyaXS9w'].overload('int', '[B', 'java.util.Map', 'java.time.Duration', 'kotlin.coroutines.Continuation')
        .implementation = function (reqId, payload, headers, timeout, cont) {
          log('ws-bin->', 'reqId=' + reqId + ' ' + bytesPreview(payload) + ' headers=' + mapStr(headers));
          return this['sendRequest-iyaXS9w'](reqId, payload, headers, timeout, cont);
        };
      log('hook', '+ WsBinaryClient.sendRequest');
    } catch (e) { log('hook', '! WsBinaryClient.sendRequest -> ' + e); }
    W.ping.overload('kotlin.coroutines.Continuation').implementation = function (cont) { log('ws-bin', 'ping()'); return this.ping(cont); };
    W.readyState.overload().implementation = function () { var r = this.readyState(); log('ws-bin', 'readyState=' + r); return r; };
    W.reconnect.overload().implementation = function () { log('ws-bin', 'reconnect()'); return this.reconnect(); };
    W.closeConn.overload().implementation = function () { log('ws-bin', 'closeConn()'); return this.closeConn(); };
  });

  /* ------------------------------------------------ app / UI bridge */
  hook('App mount/mutate/remount/wiring', function () {
    var A = Java.use('uniffi.engine_uniffi.App');
    A.mount.overload('java.lang.String', 'java.lang.String').implementation = function (a, b) { log('app', 'mount(' + a + ', ' + clip(b, 300) + ')'); return this.mount(a, b); };
    A.mutate.overload('java.lang.String').implementation = function (a) { log('app', 'mutate(' + clip(a, 300) + ')'); return this.mutate(a); };
    A.remount.overload('java.lang.String', 'java.util.List').implementation = function (a, l) { log('app', 'remount(' + a + ', ' + l + ')'); return this.remount(a, l); };
    A.unmount.overload('java.lang.String').implementation = function (a) { log('app', 'unmount(' + a + ')'); return this.unmount(a); };
    A.setHttp.overload('uniffi.engine_uniffi.HttpClient').implementation = function (h) { log('app', 'setHttp()'); return this.setHttp(h); };
    A.setWsText.overload('uniffi.engine_uniffi.WsTextClient').implementation = function (h) { log('app', 'setWsText()'); return this.setWsText(h); };
    A.setWsBinary.overload('uniffi.engine_uniffi.WsBinaryClient').implementation = function (h) { log('app', 'setWsBinary()'); return this.setWsBinary(h); };
    A.userLoggedIn.overload().implementation = function () { log('app', 'userLoggedIn()'); return this.userLoggedIn(); };
    A.userLoggedOut.overload().implementation = function () { log('app', 'userLoggedOut()'); return this.userLoggedOut(); };
    A.refresh.overload().implementation = function () { log('app', 'refresh()'); return this.refresh(); };
  });

  /* ------------------------------------------------ pushed frames (WS callbacks) */
  hook('WebSocket push callbacks (onPush/onPushes/onState)', function () {
    // The push interfaces differ in argument shape per overload; try each candidate arity
    // against every class that declares the method, and keep the ones that resolve.
    ['onPush', 'onPushes', 'onState'].forEach(function (m) {
      var res;
      try { res = Java.enumerateMethods('*!' + m); } catch (e) { return; }
      res.forEach(function (entry) {
        entry.classes.forEach(function (c) {
          var C;
          try { C = Java.use(c.name); } catch (e) { return; }
          if (!C[m]) return;
          function attach(types, impl) {
            try { C[m].overload.apply(C[m], types).implementation = impl; log('hook', '+ ' + c.name + '.' + m + '(' + types.join(',') + ')'); return true; }
            catch (e) { return false; }
          }
          var done = attach(['[B', 'kotlin.coroutines.Continuation'], function (bytes, cont) {
            log('ws<-', c.name + '.' + m + ' ' + bytesPreview(bytes));
            return this[m](bytes, cont);
          });
          if (!done) done = attach(['java.lang.String', 'kotlin.coroutines.Continuation'], function (s, cont) {
            log('ws<-', c.name + '.' + m + ' ' + clip(s || ''));
            return this[m](s, cont);
          });
          if (!done) attach(['int', 'kotlin.coroutines.Continuation'], function (i, cont) {
            log('ws<-', c.name + '.' + m + ' state=' + i);
            return this[m](i, cont);
          });
        });
      });
    });
  });

  setTimeout(function () {
    log('summary', 'hooked(' + hooked.length + '): ' + hooked.join(' ; '));
    log('summary', 'skipped/failed(' + missed.length + '): ' + missed.join(' ; '));
  }, 1500);
});
