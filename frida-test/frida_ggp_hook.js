'use strict';

/*
 * Runtime tracer for Free Fire libGGP.so + libthor_utils.so detection.
 *
 * Main goals:
 *  1. Log every GHBAAOMLKEI(op, sub, ...) call and its return buffer.
 *  2. Capture the real field-94 (0x67 / 0x10003) and field-108 GGRE (0xf8) output.
 *  3. Detect if/when libthor_utils.so is loaded at runtime.
 *  4. Log selected file opens that libGGP performs.
 *
 * Output goes to the Python runner (run_ggp_hook.py), which writes ggp_hook.log
 * on the host and saves raw return buffers into ggp_raw/.
 */

var installed = false;
var retCounter = 0;
var bifrostExCount = 0;
var MAX_HEX_BYTES = 8192;

function ts() {
  return new Date().toISOString();
}

function sendLog(type, data) {
  try {
    var o = { type: type, ts: ts() };
    if (data) {
      for (var k in data) o[k] = data[k];
    }
    send(o);
  } catch (e) {
    // ignore
  }
}

function toHex(u8, limit) {
  var n = Math.min(u8.length, limit || u8.length);
  var out = [];
  for (var i = 0; i < n; i++) {
    var h = u8[i].toString(16);
    out.push(h.length === 1 ? '0' + h : h);
  }
  return out.join('');
}

function toAscii(u8, limit) {
  var n = Math.min(u8.length, limit || u8.length);
  var s = '';
  for (var i = 0; i < n; i++) {
    var b = u8[i];
    s += (b >= 32 && b < 127) ? String.fromCharCode(b) : '.';
  }
  return s;
}

function readMem(p, n) {
  try {
    if (!p || p.isNull()) return null;
    var r = Process.findRangeByAddress(p);
    if (!r) return null;
    var off = p.sub(r.base).toUInt32();
    if (off >= r.size) return null;
    var avail = r.size - off;
    var len = Math.min(n, avail, 65536);
    if (len <= 0) return null;
    return new Uint8Array(p.readByteArray(len));
  } catch (e) {
    return null;
  }
}

function printableString(p, maxLen) {
  try {
    if (!p || p.isNull()) return null;
    var r = Process.findRangeByAddress(p);
    if (!r) return null;
    var u8 = readMem(p, Math.min(maxLen || 256, 512));
    if (!u8) return null;
    var out = '';
    var printable = 0;
    for (var i = 0; i < u8.length; i++) {
      var b = u8[i];
      if (b === 0) break;
      if (b >= 32 && b < 127) {
        out += String.fromCharCode(b);
        printable++;
      } else if (b === 9 || b === 10 || b === 13) {
        out += ' ';
      } else {
        return null;
      }
    }
    if (out.length >= 2 && printable / Math.max(1, out.length) > 0.85) return out;
    return null;
  } catch (e) {
    return null;
  }
}

function readU32(p, off) {
  try { return p.add(off).readU32(); } catch (e) { return null; }
}

function readU64Str(p, off) {
  try { return p.add(off).readU64().toString(); } catch (e) { return null; }
}

function looksLikePointer(p) {
  try {
    if (!p || p.isNull()) return false;
    if (p.compare(ptr('0x10000')) < 0) return false;
    return Process.findRangeByAddress(p) !== null;
  } catch (e) {
    return false;
  }
}

function dumpPointer(p, meta) {
  var maxLen = (meta && meta.op === 0xf8) ? MAX_HEX_BYTES : 1024;
  var u8 = readMem(p, maxLen);
  if (!u8) {
    return { kind: 'pointer_unreadable', ptr: p.toString() };
  }
  var asciiAll = toAscii(u8, 512);
  var out = {
    kind: 'pointer',
    ptr: p.toString(),
    len_read: u8.length,
    hex: toHex(u8, MAX_HEX_BYTES),
    ascii_preview: asciiAll,
    cstr_preview: printableString(p, 512),
    u32_0: readU32(p, 0),
    u32_4: readU32(p, 4),
    u32_8: readU32(p, 8),
    u32_12: readU32(p, 12),
    u64_0: readU64Str(p, 0),
    u64_8: readU64Str(p, 8)
  };
  var magics = ['GGRE', 'KqsH', 'bbSQ', 'E925', 'GGP'];
  for (var i = 0; i < magics.length; i++) {
    if (asciiAll.indexOf(magics[i]) >= 0) {
      out.magic = magics[i];
      break;
    }
  }
  return out;
}

function getInterestingModules() {
  try {
    var all = Process.enumerateModules();
    var out = [];
    for (var i = 0; i < all.length; i++) {
      var m = all[i];
      var s = (m.name || '') + ' ' + (m.path || '');
      if (/thor|libGGP|libanogs|libanort|crashlytics/i.test(s)) {
        out.push({
          name: m.name,
          base: m.base.toString(),
          size: m.size,
          path: m.path
        });
      }
    }
    return out;
  } catch (e) {
    return [];
  }
}

function findGlobalExport(name) {
  try {
    var a = Module.findExportByName(null, name);
    if (a) return a;
  } catch (e) {}
  try {
    var a2 = Module.getExportByName(null, name);
    if (a2) return a2;
  } catch (e) {}
  return null;
}

function findModuleExport(modName, expName) {
  try {
    var a = Module.findExportByName(modName, expName);
    if (a) return a;
  } catch (e) {}
  try {
    var a2 = Module.getExportByName(modName, expName);
    if (a2) return a2;
  } catch (e) {}
  try {
    var mod = Process.findModuleByName(modName);
    if (mod) {
      var ex = mod.enumerateExports();
      for (var i = 0; i < ex.length; i++) {
        if (ex[i].name === expName) return ex[i].address;
      }
    }
  } catch (e) {}
  return null;
}

function hookDlopen() {
  var names = ['dlopen', 'android_dlopen_ext'];
  for (var i = 0; i < names.length; i++) {
    (function(fn) {
      var addr = findGlobalExport(fn);
      if (!addr) {
        sendLog('hook_missing', { function: fn });
        return;
      }
      try {
        Interceptor.attach(addr, {
          onEnter: function(args) {
            var path = null;
            try {
              if (args[0] && !args[0].isNull()) path = args[0].readCString();
            } catch (e) {}
            sendLog('dlopen_call', { function: fn, path: path, raw: args[0].toString() });
          },
          onLeave: function(retval) {
            sendLog('dlopen_ret', { function: fn, ret: retval.toString() });
          }
        });
        sendLog('hook', { function: fn, address: addr.toString() });
      } catch (e) {
        sendLog('hook_error', { function: fn, error: e.message });
      }
    })(names[i]);
  }
}

function hookOpenFiltered() {
  var names = ['open', 'openat'];
  for (var i = 0; i < names.length; i++) {
    (function(fn) {
      var addr = findGlobalExport(fn);
      if (!addr) return;
      try {
        Interceptor.attach(addr, {
          onEnter: function(args) {
            try {
              var p = (fn === 'openat') ? args[1] : args[0];
              if (!p || p.isNull()) return;
              var path = p.readCString();
              if (path && /thor|libGGP|ggp|acg|\.dump|dump\/|proc\/self\/maps|proc\/self\/cmdline/i.test(path)) {
                sendLog('file_open', { function: fn, path: path });
              }
            } catch (e) {}
          }
        });
      } catch (e) {}
    })(names[i]);
  }
}

function hookBifrostException(name) {
  var addr = findModuleExport('libGGP.so', name);
  if (!addr) {
    sendLog('hook_missing', { function: name });
    return;
  }
  try {
    Interceptor.attach(addr, {
      onEnter: function(args) {
        if (bifrostExCount++ > 150) return;
        var o = {
          function: name,
          a0: args[0].toString(),
          a1: args[1].toString(),
          a2: args[2].toString(),
          a3: args[3].toString()
        };
        var s0 = printableString(args[0], 256);
        var s1 = printableString(args[1], 256);
        if (s0) o.s0 = s0;
        if (s1) o.s1 = s1;
        sendLog('bifrost_exception', o);
      }
    });
    sendLog('hook', { function: name, address: addr.toString() });
  } catch (e) {
    sendLog('hook_error', { function: name, error: e.message });
  }
}

function hookGGPFunctions() {
  if (installed) return true;
  var mod = Process.findModuleByName('libGGP.so');
  if (!mod) return false;
  installed = true;

  sendLog('module', {
    name: mod.name,
    base: mod.base.toString(),
    size: mod.size,
    path: mod.path
  });
  sendLog('modules', { list: getInterestingModules() });

  var ghb = findModuleExport('libGGP.so', 'GHBAAOMLKEI');
  if (!ghb) {
    sendLog('error', { message: 'GHBAAOMLKEI export not found in libGGP.so' });
  } else {
    try {
      Interceptor.attach(ghb, {
        onEnter: function(args) {
          var self = this;
          self.argsHex = [];
          for (var i = 0; i < 8; i++) {
            try { self.argsHex.push(args[i].toString()); }
            catch (e) { self.argsHex.push('?'); }
          }
          self.op = 0;
          self.sub = 0;
          try { self.op = args[0].toUInt32(); } catch (e) {}
          try { self.sub = args[1].toUInt32(); } catch (e) {}

          var strings = {};
          for (var j = 2; j < 8; j++) {
            try {
              var s = printableString(args[j], 256);
              if (s) strings['a' + j] = s;
            } catch (e) {}
          }
          var call = {
            op: self.op,
            sub: self.sub,
            args: self.argsHex,
            strings: strings
          };
          sendLog('ggp_call', call);
          if (self.op === 0xf8 || self.op === 0x67) {
            sendLog('modules_at_call', {
              op: self.op,
              sub: self.sub,
              list: getInterestingModules()
            });
          }
        },
        onLeave: function(retval) {
          var op = this.op || 0;
          var sub = this.sub || 0;
          var out = {
            op: op,
            sub: sub,
            ret: retval.toString(),
            seq: ++retCounter
          };
          try {
            if (!looksLikePointer(retval)) {
              out.kind = 'value';
              out.ret_u64 = retval.toString();
              sendLog('ggp_ret', out);
              return;
            }
            var d = dumpPointer(retval, { op: op, sub: sub });
            for (var k in d) out[k] = d[k];
            sendLog('ggp_ret', out);
          } catch (e) {
            out.kind = 'error';
            out.error = e.message;
            sendLog('ggp_ret', out);
          }
        }
      });
      sendLog('hook', { function: 'GHBAAOMLKEI', address: ghb.toString() });
    } catch (e) {
      sendLog('hook_error', { function: 'GHBAAOMLKEI', error: e.message });
    }
  }

  hookBifrostException('DNICBHNDCJL');
  hookBifrostException('JBPJKKEJPMM');

  sendLog('ready', {
    message: 'libGGP hooks installed',
    ghb: ghb ? ghb.toString() : null
  });
  return true;
}

sendLog('start', {
  frida: Frida.version,
  arch: Process.arch,
  platform: Process.platform,
  pid: Process.id
});

hookDlopen();
hookOpenFiltered();

var attempts = 0;
function tryHook() {
  attempts++;
  try {
    if (hookGGPFunctions()) return;
  } catch (e) {
    sendLog('hook_error', { step: 'hookGGPFunctions', error: e.message });
  }
  if (attempts <= 240) {
    if (attempts === 1 || attempts % 10 === 0) {
      sendLog('waiting', { attempt: attempts, message: 'libGGP.so not loaded yet' });
    }
    setTimeout(tryHook, 500);
  } else {
    sendLog('error', { message: 'libGGP.so not found after 120 seconds' });
  }
}
setTimeout(tryHook, 0);
