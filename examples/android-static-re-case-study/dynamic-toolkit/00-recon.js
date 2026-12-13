/*
 * 00-recon.js — runtime discovery for the ExampleBroker Android app.
 *
 * Why: jadx sees the classes of the APK you have; at runtime you want the classes
 * that are actually LOADED, plus their real (post-R8) names, plus which native
 * libraries are mapped. Names of app classes change between builds, so everything
 * in the other scripts is written to be discovered with this.
 *
 * Run (see runbook.md):
 *   frida -U -f com.examplebroker.app.android -l 00-recon.js \
 *         --runtime=v8 -o lb-dyn/recon.jsonl
 *
 * Nothing here modifies behaviour: it only reads and prints.
 */
'use strict';

var CONFIG = {
  classPatterns: [
    /^com\.examplebroker\./,
    /^global\.examplebroker\./,
    /^com\.examplebroker\.brand2/,
    /^uniffi\./,
    /^okhttp3\./,
    /^com\.examplechat-sdk\./
  ],
  methodGlobs: [
    'com.examplebroker.core.network.*!*',
    'com.examplebroker.common.certificate.*!*',
    'com.examplebroker.core.rust.*!*',
    'com.examplebroker.nsh.Net!*',
    'com.examplebroker.nsh.Native!*',
    'uniffi.engine_uniffi.HttpClient!*',
    'uniffi.engine_uniffi.Engine_uniffiKt!*',
    'okhttp3.CertificatePinner!*',
    // discovery by behaviour, not by name — these find minified trust managers:
    '*!checkServerTrusted',
    '*!checkClientTrusted',
    '*!onReceivedSslError',
    '*!setCertificatePinner'
  ],
  nativeFilters: [/engine/, /nsh/, /security/, /Encryptor/, /hook/]
};

function out(tag, msg) {
  var line = '[' + tag + '] ' + msg;
  console.log(line);
  send({ tag: tag, msg: String(msg) });
}

function section(t) { out('=====', t + ' ====='); }

function safe(fn, label) {
  try { return fn(); } catch (e) { out('ERR', label + ' -> ' + e); }
}

Java.perform(function () {
  section('process');
  safe(function () {
    var ActivityThread = Java.use('android.app.ActivityThread');
    var app = ActivityThread.currentApplication();
    var ctx = app.getApplicationContext();
    out('app', 'packageName=' + ctx.getPackageName());
    var pm = ctx.getPackageManager();
    var pi = pm.getPackageInfo(ctx.getPackageName(), 0);
    out('app', 'versionName=' + pi.versionName.value + ' versionCode=' + pi.getLongVersionCode());
    out('app', 'applicationClass=' + ctx.getApplicationContext().getClass().getName());
    out('app', 'dataDir=' + ctx.getApplicationInfo().dataDir);
    out('app', 'androidVersion=' + Java.use('android.os.Build$VERSION').RELEASE.value +
        ' sdk=' + Java.use('android.os.Build$VERSION').SDK_INT.value);
  }, 'process info');

  section('loaded classes matching patterns');
  safe(function () {
    var names = Java.enumerateLoadedClassesSync();
    var hits = names.filter(function (n) {
      return CONFIG.classPatterns.some(function (re) { return re.test(n); });
    });
    out('classes', 'total loaded=' + names.length + ' matching=' + hits.length);
    hits.sort();
    hits.forEach(function (n) { out('class', n); });
  }, 'enumerateLoadedClasses');

  section('methods of interest (glob discovery)');
  CONFIG.methodGlobs.forEach(function (glob) {
    safe(function () {
      var res = Java.enumerateMethods(glob);
      out('glob', glob + ' -> ' + res.length + ' class(es)');
      res.forEach(function (entry) {
        entry.classes.forEach(function (c) {
          out('methods', c.name + ' :: ' + c.methods.join(', '));
        });
      });
    }, 'enumerateMethods ' + glob);
  });

  section('uniffi engine bindings present');
  safe(function () {
    ['uniffi.engine_uniffi.HttpClient',
     'uniffi.engine_uniffi.HttpClientInterface',
     'uniffi.engine_uniffi.Engine_uniffiKt',
     'uniffi.engine_uniffi.App',
     'uniffi.engine_uniffi.Order',
     'uniffi.engine_uniffi.WsTextClient',
     'uniffi.engine_uniffi.WsBinaryClient',
     'uniffi.engine_uniffi.Session',
     'uniffi.engine_uniffi.IntegrityCheckingUniffiLib'
    ].forEach(function (n) {
      try {
        var C = Java.use(n);
        out('uniffi', 'present: ' + n);
      } catch (e) {
        out('uniffi', 'MISSING: ' + n);
      }
    });
  }, 'uniffi presence');

  section('native modules');
  safe(function () {
    Process.enumerateModules().forEach(function (m) {
      if (CONFIG.nativeFilters.some(function (re) { return re.test(m.name); })) {
        out('module', m.name + ' base=' + m.base + ' size=' + m.size + ' path=' + m.path);
      }
    });
  }, 'enumerateModules');

  section('exports of libengine_uniffi.so (targets for 03-native-probe.js)');
  safe(function () {
    var m = findModuleByName('libengine_uniffi.so');
    if (!m) { out('exports', 'libengine_uniffi.so not loaded'); return; }
    var exps = m.enumerateExports();
    out('exports', 'libengine_uniffi.so exports=' + exps.length);
    var want = /^uniffi_engine_uniffi_fn_(func_|constructor_|method_httpclient_|method_wstext|method_wsbinary)/;
    var java = /^Java_/;
    exps.forEach(function (e) {
      if (want.test(e.name) || java.test(e.name)) out('export', e.name + ' @ ' + e.address);
    });
  }, 'engine exports');

  section('JNI surface of libxbk.so');
  safe(function () {
    var m = findModuleByName('libxbk.so');
    if (!m) { out('exports', 'libxbk.so not loaded'); return; }
    var count = 0;
    m.enumerateExports().forEach(function (e) {
      if (/^Java_com_examplebroker_nsh_Native_/.test(e.name)) {
        count++;
        if (count <= 200) out('export', e.name);
      }
    });
    out('exports', 'libxbk.so Java_com_examplebroker_nsh_Native_* count=' + count);
  }, 'nsh JNI exports');

  section('done');
});

/* ---- helpers: Frida 16/17 tolerant export lookup ---- */
function findModuleByName(name) {
  if (typeof Process.findModuleByName === 'function') return Process.findModuleByName(name);
  var all = Process.enumerateModules();
  for (var i = 0; i < all.length; i++) if (all[i].name === name) return all[i];
  return null;
}
