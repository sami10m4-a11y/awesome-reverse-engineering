/*
 * 01-unpin-java.js — Java/Runtime layer traffic access for the ExampleBroker Android app.
 *
 * Targets, in the order the app actually validates TLS (see findings doc §5):
 *   A) com.examplebroker.common.certificate.b.a()  -> SSLSocketFactory built from bundled
 *      per-environment BKS keystores (res/*.bks). Returning null reverts to system trust.
 *   B) com.examplebroker.common.certificate.e.b()  -> the runtime switch that enables the
 *      pinned-certificate feature at all.
 *   C) TrustManagerFactory / SSLContext        -> catches any other trust path:
 *      TrustManagerFactory.init(KeyStore) gets the proxy CA injected into whatever
 *      keystore the app is using (mode 'add_ca', keeps pinning semantics), and
 *      SSLContext.init(...) can wrap the trust managers (mode 'trust_all').
 *   D) okhttp3.CertificatePinner.check(...)    -> no-op + logs the pins it would enforce.
 *   E) HttpsURLConnection default factory      -> the nsh engine (com.examplebroker.nsh.Net)
 *      uses plain HttpURLConnection, so this is the path its TLS takes.
 *   F) WebViewClient.onReceivedSslError        -> WebView cert errors.
 * Plus: request logging for okhttp + nsh (method/url/headers) and an optional
 * Frida/Magisk/root hiding pack (off by default).
 *
 * Run:
 *   frida -U -f com.examplebroker.app.android -l 01-unpin-java.js --runtime=v8
 *   frida -U -f com.examplebroker.app.android -l 01-unpin-java.js -o lb-dyn/unpin.jsonl
 */

'use strict';

/* ------------------------------------------------------------------ config */
var CONFIG = {
  // 'add_ca'    : inject the proxy CA into every keystore the app trusts (default, least invasive)
  // 'trust_all' : replace trust managers with an accept-anything one, and neuter the app's pinning
  // any other   : both
  mode: 'add_ca',

  // mitmproxy CA in PEM form, pushed to the device, e.g.
  //   adb push ~/.mitmproxy/mitmproxy-ca-cert.pem /data/local/tmp/
  mitmCaPath: '/data/local/tmp/mitmproxy-ca-cert.pem',

  forceProxy: true,
  proxyHost: '127.0.0.1',
  proxyPort: 8080,

  logRequests: true,
  logHeaders: true,
  logSecrets: false,        // Security.getSecret(), Authorization values, x-api-signature
  stealth: false,           // hide frida/su/magisk from the app's own checks
  redactRe: /^(authorization|cookie|set-cookie|x-api-signature|x-auth-block|x-session-id)$/i
};

/* ------------------------------------------------------------------ helpers */
var hooked = [], missed = [], notes = [];
function log(tag, msg) { var l = '[' + tag + '] ' + msg; console.log(l); send({ tag: tag, msg: String(msg) }); }
function note(msg) { notes.push(msg); }
function hook(label, fn) {
  try { fn(); hooked.push(label); log('hook', '+ ' + label); }
  catch (e) { missed.push(label + ': ' + e); log('hook', '! ' + label + ' -> ' + e); }
}
function redacted(name, value) {
  if (CONFIG.logSecrets) return String(value);
  return CONFIG.redactRe.test(name) ? '<redacted ' + String(value).length + 'B>' : String(value);
}
function headersToStr(hm) {
  // hm is an OkHttp okhttp3.Headers, NOT a java.util.Map — it has no entrySet(); iterate by index.
  if (!hm || !CONFIG.logHeaders) return '';
  var out = [], n = hm.size();
  for (var i = 0; i < n; i++) { var k = hm.name(i); out.push(k + ': ' + redacted(k, hm.value(i))); }
  return ' {' + out.join(' | ') + '}';
}

Java.perform(function () {
  log('init', 'mode=' + CONFIG.mode + ' forceProxy=' + CONFIG.forceProxy + ' stealth=' + CONFIG.stealth);

  /* ------------------------------------------------ permissive trust managers */
  var X509TrustManager = Java.use('javax.net.ssl.X509TrustManager');
  var X509Certificate = Java.use('java.security.cert.X509Certificate');
  var SSLContext = Java.use('javax.net.ssl.SSLContext');
  var HttpsURLConnection = Java.use('javax.net.ssl.HttpsURLConnection');

  var TrustAllTM = Java.registerClass({
    name: 'lb.dyn.TrustAllTM',
    implements: [X509TrustManager],
    methods: {
      checkClientTrusted: function (chain, authType) { },
      checkServerTrusted: function (chain, authType) { },
      getAcceptedIssuers: function () { return Java.array('java.security.cert.X509Certificate', []); }
    }
  });

  // Wraps the app's real trust managers: delegate first, log-and-accept on failure.
  var WrapTM = Java.registerClass({
    name: 'lb.dyn.WrapTM',
    implements: [X509TrustManager],
    fields: { delegate: 'javax.net.ssl.X509TrustManager' },
    methods: {
      checkClientTrusted: function (chain, authType) {
        try { this.delegate.value.checkClientTrusted(chain, authType); return; } catch (e) { log('tls', 'client-trust rejected by original TM, accepting: ' + e); }
      },
      checkServerTrusted: function (chain, authType) {
        try { this.delegate.value.checkServerTrusted(chain, authType); return; }
        catch (e) {
          var cn = '';
          try { cn = chain[0].getSubjectX500Principal().getName(); } catch (e2) { }
          log('tls', 'server-trust rejected (' + cn + ') -> accepting. ' + e);
        }
      },
      getAcceptedIssuers: function () {
        try { return this.delegate.value.getAcceptedIssuers(); } catch (e) { return Java.array('java.security.cert.X509Certificate', []); }
      }
    }
  });

  function trustManagersFor() {
    var ctx = SSLContext.getInstance('TLS');
    ctx.init(null, [TrustAllTM.$new()], null);
    return ctx.getSocketFactory();
  }

  /* ------------------------------------------------ A) certificate.b.a() */
  hook('com.examplebroker.common.certificate.b.a', function () {
    var Cb = Java.use('com.examplebroker.common.certificate.b');
    Cb.a.overload().implementation = function () {
      var original = null;
      try { original = this.a(); } catch (e) { original = 'threw(' + e + ')'; }
      log('cert.b', 'a() original=' + (original === null ? 'null(system trust)' : String(original)));
      if (CONFIG.mode === 'add_ca') return original;    // keep app keystore, CA was injected in (C)
      return null;                                      // system trust (+ system CA store)
    };
  });

  /* ------------------------------------------------ B) certificate feature switch */
  hook('com.examplebroker.common.certificate.e', function () {
    var E = Java.use('com.examplebroker.common.certificate.e');
    E.b.overload().implementation = function () {
      var r = this.b();
      if (CONFIG.mode === 'add_ca') { log('cert.e', 'b() (pinning enabled) original=' + r + ' (left as-is; add_ca trusts via (C) instead)'); return r; }
      log('cert.e', 'b() (pinning enabled) original=' + r + ' -> false');
      return false;
    };
    E.a.overload('boolean').implementation = function (z) {
      if (CONFIG.mode === 'add_ca') { log('cert.e', 'a(' + z + ') left as-is (add_ca trusts via (C) instead)'); return this.a(z); }
      log('cert.e', 'a(' + z + ') -> a(false)');
      return this.a(false);
    };
  });

  /* ------------------------------------------------ C) keystore / SSLContext */
  // add_ca: append the proxy CA to every keystore used to build a TrustManagerFactory.
  hook('TrustManagerFactory.init(KeyStore) [+proxy CA]', function () {
    var TMF = Java.use('javax.net.ssl.TrustManagerFactory');
    var KeyStore = Java.use('java.security.KeyStore');
    var CertificateFactory = Java.use('java.security.cert.CertificateFactory');
    var FileInputStream = Java.use('java.io.FileInputStream');
    var mitmCert = null;
    try {
      var fis = FileInputStream.$new(CONFIG.mitmCaPath);
      mitmCert = CertificateFactory.getInstance('X.509').generateCertificate(fis);
      fis.close();
      log('ca', 'loaded proxy CA from ' + CONFIG.mitmCaPath + ' -> ' + mitmCert.getSubjectX500Principal().getName());
    } catch (e) { log('ca', 'could not load ' + CONFIG.mitmCaPath + ' (' + e + ') — push it with adb push'); }

    TMF.init.overload('java.security.KeyStore').implementation = function (ks) {
      if (mitmCert !== null) {
        try { ks.setCertificateEntry('lbdyn-mitm-ca', mitmCert); log('ca', 'injected proxy CA into keystore (size=' + ks.size() + ')'); }
        catch (e) { log('ca', 'setCertificateEntry failed: ' + e); }
      }
      return this.init(ks);
    };
  });

  // observe the app's own cert loading (bundled BKS -> KeyStore)
  hook('java.security.KeyStore.setCertificateEntry [log]', function () {
    var KS = Java.use('java.security.KeyStore');
    KS.setCertificateEntry.overload('java.lang.String', 'java.security.cert.Certificate').implementation = function (alias, cert) {
      try {
        var subj = Java.cast(cert, X509Certificate).getSubjectX500Principal().getName();
        log('keystore', 'entry alias=' + alias + ' cn=' + subj);
      } catch (e) { log('keystore', 'entry alias=' + alias); }
      return this.setCertificateEntry(alias, cert);
    };
  });

  // trust_all: wrap the managers handed to any SSLContext
  hook('javax.net.ssl.SSLContext.init(KeyManager[], TrustManager[], SecureRandom)', function () {
    SSLContext.init.overload('[Ljavax.net.ssl.KeyManager;', '[Ljavax.net.ssl.TrustManager;', 'java.security.SecureRandom')
      .implementation = function (kms, tms, sr) {
        log('ssl', 'SSLContext.init kms=' + (kms === null ? 'null' : kms.length) + ' tms=' + (tms === null ? 'null' : tms.length));
        if (CONFIG.mode !== 'add_ca' && tms !== null) {
          var replaced = [];
          for (var i = 0; i < tms.length; i++) {
            var tm = tms[i];
            if (tm === null) { replaced.push(null); continue; }
            try {
              var x = Java.cast(tm, X509TrustManager);
              var w = WrapTM.$new();
              w.delegate.value = x;
              replaced.push(w);
              log('ssl', 'wrapped trust manager #' + i + ' (' + tm.getClass().getName() + ')');
            } catch (e) { replaced.push(tm); }
          }
          tms = Java.array('javax.net.ssl.TrustManager', replaced);
        }
        return this.init(kms, tms, sr);
      };
  });

  /* ------------------------------------------------ D) okhttp pinning */
  hook('okhttp3.CertificatePinner [neuter + log pins]', function () {
    var CP = Java.use('okhttp3.CertificatePinner');
    try {
      var cp = CP.$new();   // empty pinner (no pins added)
      log('okhttp', 'empty CertificatePinner created');
    } catch (e) { log('okhttp', 'CP.$new failed: ' + e); }
    if (CONFIG.mode !== 'add_ca') {
      CP.check.overload('java.lang.String', 'java.util.List').implementation = function (host, pins) {
        log('okhttp', 'CertificatePinner.check(' + host + ') pins=' + pins + ' -> skipped');
      };
    } else {
      CP.check.overload('java.lang.String', 'java.util.List').implementation = function (host, pins) {
        log('okhttp', 'CertificatePinner.check(' + host + ') pins=' + pins);
        return this.check(host, pins);
      };
    }
    // record every pin set the app installs
    CP.$init.overload('java.util.Set').implementation = function (set) {
      log('okhttp', 'new CertificatePinner pins=' + set);
      return this.$init(set);
    };
    var Builder = Java.use('okhttp3.OkHttpClient$Builder');
    Builder.certificatePinner.overload('okhttp3.CertificatePinner').implementation = function (pinner) {
      log('okhttp', 'OkHttpClient.Builder.certificatePinner(' + pinner + ')');
      return this.certificatePinner(pinner);
    };
  });

  /* ------------------------------------------------ E) HttpsURLConnection (nsh engine) */
  hook('HttpsURLConnection default/instance SSL factory', function () {
    var permissive = null;
    function getPermissive() { if (permissive === null) permissive = trustManagersFor(); return permissive; }
    HttpsURLConnection.setDefaultSSLSocketFactory.overload('javax.net.ssl.SSLSocketFactory').implementation = function (f) {
      log('huc', 'setDefaultSSLSocketFactory(' + f + ')');
      if (CONFIG.mode === 'add_ca') return this.setDefaultSSLSocketFactory(f);
      return this.setDefaultSSLSocketFactory(getPermissive());
    };
    HttpsURLConnection.setSSLSocketFactory.overload('javax.net.ssl.SSLSocketFactory').implementation = function (f) {
      log('huc', 'setSSLSocketFactory(' + f + ')');
      if (CONFIG.mode === 'add_ca') return this.setSSLSocketFactory(f);
      return this.setSSLSocketFactory(getPermissive());
    };
  });

  /* ------------------------------------------------ F) WebView */
  hook('android.webkit.WebViewClient.onReceivedSslError [proceed]', function () {
    var WVC = Java.use('android.webkit.WebViewClient');
    var SslErrorHandler = Java.use('android.webkit.SslErrorHandler');
    WVC.onReceivedSslError.overload('android.webkit.WebView', 'android.webkit.SslErrorHandler', 'android.net.http.SslError')
      .implementation = function (view, handler, err) {
        if (CONFIG.mode === 'add_ca') {
          log('webview', 'onReceivedSslError: ' + (err ? err.toString() : '?') + ' -> original handling (add_ca should already be trusted via (C))');
          return this.onReceivedSslError(view, handler, err);
        }
        log('webview', 'onReceivedSslError: ' + (err ? err.toString() : '?') + ' -> proceed() [trust_all]');
        try { handler.proceed(); } catch (e) { log('webview', 'proceed failed: ' + e); }
      };
    SslErrorHandler.proceed.implementation = function () {
      log('webview', 'SslErrorHandler.proceed()');
      return this.proceed();
    };
  });

  /* ------------------------------------------------ proxy forcing */
  hook('proxy forcing (OkHttpClient.Builder.proxy + ProxySelector)', function () {
    if (!CONFIG.forceProxy) throw new Error('disabled by config');
    var Proxy = Java.use('java.net.Proxy');
    var InetSocketAddress = Java.use('java.net.InetSocketAddress');
    var ourProxy = null;
    function proxy() {
      if (ourProxy === null) ourProxy = Proxy.$new(Java.use('java.net.Proxy$Type').HTTP.value, InetSocketAddress.$new(CONFIG.proxyHost, CONFIG.proxyPort));
      return ourProxy;
    }
    var Builder = Java.use('okhttp3.OkHttpClient$Builder');
    Builder.proxy.overload('java.net.Proxy').implementation = function (p) {
      log('proxy', 'OkHttpClient.Builder.proxy(' + p + ') -> ' + CONFIG.proxyHost + ':' + CONFIG.proxyPort);
      return this.proxy(proxy());
    };
    var PS = Java.use('java.net.ProxySelector');
    PS.getDefault.implementation = function () {
      var d = this.getDefault();
      log('proxy', 'ProxySelector.getDefault()=' + d + ' -> overriding');
      return PS.of(InetSocketAddress.$new(CONFIG.proxyHost, CONFIG.proxyPort));
    };
  });

  /* ------------------------------------------------ request logging: okhttp */
  hook('okhttp request logging (newCall / RealCall)', function () {
    if (!CONFIG.logRequests) throw new Error('disabled by config');
    var OkHttpClient = Java.use('okhttp3.OkHttpClient');
    OkHttpClient.newCall.overload('okhttp3.Request').implementation = function (req) {
      try {
        log('http', req.method() + ' ' + req.url().toString() + headersToStr(req.headers()));
      } catch (e) { }
      return this.newCall(req);
    };
  });

  /* ------------------------------------------------ nsh engine traffic (HttpURLConnection) */
  hook('com.examplebroker.nsh.Net.run [request log]', function () {
    if (!CONFIG.logRequests) throw new Error('disabled by config');
    var Net = Java.use('com.examplebroker.nsh.Net');
    Net.run.overload('com.examplebroker.nsh.Net$Call', 'java.lang.String', 'java.lang.String', '[Ljava.lang.String;', '[B', 'boolean', 'boolean')
      .implementation = function (call, method, url, headerArr, body, stream, follow) {
        try {
          var hs = [];
          for (var i = 0; headerArr && i + 1 < headerArr.length; i += 2) hs.push(headerArr[i] + ': ' + redacted(headerArr[i], headerArr[i + 1]));
          log('nsh', method + ' ' + url + ' stream=' + stream + ' follow=' + follow +
              (body ? ' body=' + body.length + 'B' : '') + ' {' + hs.join(' | ') + '}');
        } catch (e) { }
        return this.run(call, method, url, headerArr, body, stream, follow);
      };
  });

  hook('com.examplebroker.nsh.Net native callbacks [response log]', function () {
    if (!CONFIG.logRequests) throw new Error('disabled by config');
    var Net = Java.use('com.examplebroker.nsh.Net');
    Net.nativeHead.implementation = function (key, code, url, redirected, headerArr) {
      try { log('nsh<-', code + ' ' + url + ' redirected=' + redirected); } catch (e) { }
      return this.nativeHead(key, code, url, redirected, headerArr);
    };
    Net.nativeData.implementation = function (key, bytes) {
      try {
        var n = bytes.length;
        if (n > 0 && CONFIG.logSecrets) log('nsh<-', 'body chunk ' + n + 'B');
      } catch (e) { }
      return this.nativeData(key, bytes);
    };
    Net.nativeFail.implementation = function (key, msg) {
      try { log('nsh<-', 'FAIL (cleartext/plain error, no cert detail): ' + msg); } catch (e) { }
      return this.nativeFail(key, msg);
    };
  });

  /* ------------------------------------------------ optional: app secrets */
  hook('com.examplebroker.libsecurity.Security.getSecret [log only]', function () {
    if (!CONFIG.logSecrets) throw new Error('disabled by config');
    var S = Java.use('com.examplebroker.libsecurity.Security');
    S.getSecret.implementation = function () {
      var r = this.getSecret();
      log('secret', 'getSecret() = ' + r);
      return r;
    };
  });

  /* ------------------------------------------------ optional: hide the debugger */
  hook('stealth pack (root/frida detection surfaces)', function () {
    if (!CONFIG.stealth) throw new Error('disabled by config');
    var needles = ['frida', 'magisk', 'xposed', 'supersu', '/su', 'substrate', 'riru'];
    var File = Java.use('java.io.File');
    File.exists.implementation = function () {
      var p = String(this.getAbsolutePath()).toLowerCase();
      for (var i = 0; i < needles.length; i++) if (p.indexOf(needles[i]) !== -1) { log('stealth', 'File.exists hidden: ' + p); return false; }
      return this.exists();
    };
    var Runtime = Java.use('java.lang.Runtime');
    Runtime.exec.overload('java.lang.String').implementation = function (cmd) {
      var c = String(cmd).toLowerCase();
      if (c.indexOf('su') === 0 || c.indexOf('/su') !== -1 || c.indexOf('which su') !== -1) { log('stealth', 'Runtime.exec blocked: ' + cmd); throw Java.use('java.io.IOException').$new('not found'); }
      return this.exec(cmd);
    };
  });

  /* ------------------------------------------------------------------ summary */
  setTimeout(function () {
    log('summary', 'hooked(' + hooked.length + '): ' + hooked.join(' ; '));
    log('summary', 'skipped/failed(' + missed.length + '): ' + missed.join(' ; '));
    if (notes.length) log('summary', 'notes: ' + notes.join(' ; '));
    log('summary', 'modes: add_ca = app pinning kept, proxy CA injected | trust_all = accept-anything');
  }, 1500);
});
