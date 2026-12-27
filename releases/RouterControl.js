// Variables used by Scriptable.
// These must be at the very top of the file. Do not edit.
// icon-color: teal; icon-glyph: wifi;
/* Pure-JS SHA-256 / MD5 / base64 for Scriptable.
   Scriptable (JavaScriptCore) exposes no built-in hash API, so these are
   embedded. SHA-256 output is UPPERCASE hex and MD5 is lowercase hex,
   matching the Android app (Crypto.sha256Upper / md5Lower) byte for byte,
   which the ZTE login variants and AD token depend on.
   Input is UTF-8 encoded first, exactly like Android's getBytes("UTF-8"). */

function rcUtf8Bytes(str) {
  var s = String(str === null || str === undefined ? '' : str);
  var out = [];
  for (var i = 0; i < s.length; i++) {
    var c = s.charCodeAt(i);
    if (c < 0x80) {
      out.push(c);
    } else if (c < 0x800) {
      out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
    } else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
      var c2 = s.charCodeAt(i + 1);
      if (c2 >= 0xdc00 && c2 <= 0xdfff) {
        var cp = 0x10000 + ((c - 0xd800) * 0x400) + (c2 - 0xdc00);
        out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f),
                 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
        i++;
      } else {
        out.push(0xef, 0xbf, 0xbd); /* replacement char, like UTF-8 encoders */
      }
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      out.push(0xef, 0xbf, 0xbd);
    } else {
      out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
    }
  }
  return out;
}

function rcHex(bytes, upper) {
  var digits = upper ? '0123456789ABCDEF' : '0123456789abcdef';
  var out = '';
  for (var i = 0; i < bytes.length; i++) {
    out += digits[(bytes[i] >> 4) & 0xf] + digits[bytes[i] & 0xf];
  }
  return out;
}

/* ---------------- SHA-256 ---------------- */
var RC_SHA256_K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
];

function rcSha256Bytes(input) {
  function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }
  var bytes = input.slice();
  var bitLenHi = Math.floor(input.length / 0x20000000);
  var bitLenLo = (input.length << 3) >>> 0;
  bytes.push(0x80);
  while (bytes.length % 64 !== 56) bytes.push(0);
  bytes.push((bitLenHi >>> 24) & 0xff, (bitLenHi >>> 16) & 0xff,
             (bitLenHi >>> 8) & 0xff, bitLenHi & 0xff,
             (bitLenLo >>> 24) & 0xff, (bitLenLo >>> 16) & 0xff,
             (bitLenLo >>> 8) & 0xff, bitLenLo & 0xff);
  var H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
           0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
  var w = new Array(64);
  for (var block = 0; block < bytes.length; block += 64) {
    var t;
    for (t = 0; t < 16; t++) {
      var j = block + t * 4;
      w[t] = ((bytes[j] << 24) | (bytes[j + 1] << 16) |
              (bytes[j + 2] << 8) | bytes[j + 3]) | 0;
    }
    for (t = 16; t < 64; t++) {
      var s0 = rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >>> 3);
      var s1 = rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >>> 10);
      w[t] = (w[t - 16] + s0 + w[t - 7] + s1) | 0;
    }
    var a = H[0], b = H[1], c = H[2], d = H[3];
    var e = H[4], f = H[5], g = H[6], h = H[7];
    for (t = 0; t < 64; t++) {
      var S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      var ch = (e & f) ^ (~e & g);
      var temp1 = (h + S1 + ch + RC_SHA256_K[t] + w[t]) | 0;
      var S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      var maj = (a & b) ^ (a & c) ^ (b & c);
      var temp2 = (S0 + maj) | 0;
      h = g; g = f; f = e; e = (d + temp1) | 0;
      d = c; c = b; b = a; a = (temp1 + temp2) | 0;
    }
    H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0;
    H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
    H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0;
    H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
  }
  var out = [];
  H.forEach(function (x) {
    out.push((x >>> 24) & 0xff, (x >>> 16) & 0xff, (x >>> 8) & 0xff, x & 0xff);
  });
  return out;
}

function rcSha256Upper(text) {
  return rcHex(rcSha256Bytes(rcUtf8Bytes(text)), true);
}

/* ---------------- MD5 ---------------- */
var RC_MD5_S = [
  7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
  5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
  4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
  6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
];
var RC_MD5_K = [];
for (var rcMd5I = 0; rcMd5I < 64; rcMd5I++) {
  RC_MD5_K.push(Math.floor(Math.abs(Math.sin(rcMd5I + 1)) * 4294967296) | 0);
}

function rcMd5Bytes(input) {
  function rotl(x, n) { return (x << n) | (x >>> (32 - n)); }
  var bytes = input.slice();
  var bitLenLo = (input.length << 3) >>> 0;
  var bitLenHi = Math.floor(input.length / 0x20000000) >>> 0;
  bytes.push(0x80);
  while (bytes.length % 64 !== 56) bytes.push(0);
  var i;
  for (i = 0; i < 4; i++) bytes.push((bitLenLo >>> (8 * i)) & 0xff);
  for (i = 0; i < 4; i++) bytes.push((bitLenHi >>> (8 * i)) & 0xff);
  var a0 = 0x67452301 | 0, b0 = 0xefcdab89 | 0, c0 = 0x98badcfe | 0, d0 = 0x10325476 | 0;
  var M = new Array(16);
  for (var block = 0; block < bytes.length; block += 64) {
    for (i = 0; i < 16; i++) {
      var j = block + i * 4;
      M[i] = (bytes[j] | (bytes[j + 1] << 8) | (bytes[j + 2] << 16) |
              (bytes[j + 3] << 24)) | 0;
    }
    var A = a0, B = b0, C = c0, D = d0;
    for (i = 0; i < 64; i++) {
      var F, g;
      if (i < 16) { F = (B & C) | (~B & D); g = i; }
      else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
      else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
      else { F = C ^ (B | ~D); g = (7 * i) % 16; }
      F = (F + A + RC_MD5_K[i] + M[g]) | 0;
      A = D; D = C; C = B;
      B = (B + rotl(F, RC_MD5_S[i])) | 0;
    }
    a0 = (a0 + A) | 0; b0 = (b0 + B) | 0; c0 = (c0 + C) | 0; d0 = (d0 + D) | 0;
  }
  var out = [];
  [a0, b0, c0, d0].forEach(function (x) {
    out.push(x & 0xff, (x >>> 8) & 0xff, (x >>> 16) & 0xff, (x >>> 24) & 0xff);
  });
  return out;
}

function rcMd5Lower(text) {
  return rcHex(rcMd5Bytes(rcUtf8Bytes(text)), false);
}

/* ---------------- base64 (UTF-8) ---------------- */
function rcBase64(text) {
  var bytes = rcUtf8Bytes(text);
  var chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  var out = '';
  for (var i = 0; i < bytes.length; i += 3) {
    var b0 = bytes[i];
    var b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
    var b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
    out += chars[b0 >> 2];
    out += chars[((b0 & 3) << 4) | (b1 >> 4)];
    out += i + 1 < bytes.length ? chars[((b1 & 15) << 2) | (b2 >> 6)] : '=';
    out += i + 2 < bytes.length ? chars[b2 & 63] : '=';
  }
  return out;
}

/* Router Control core helpers — pure functions, unit-tested with Node.
   No network, no storage, no password logging anywhere in here. */
(function (root) {
  'use strict';

  function num(v) {
    if (v === null || v === undefined || v === '') return null;
    var n = parseFloat(String(v).replace(/[^0-9.\-]/g, ''));
    return isNaN(n) ? null : n;
  }
  function str(v) { return (v === null || v === undefined) ? '' : String(v).trim(); }

  /* ZTE login password encodings (firmware variants).
     sha256 = uppercase-hex SHA-256 function, b64 = base64 function.
     variant 2: sha256(sha256(pw) + LD)   (most MC801A firmwares)
     variant 1: sha256(base64(pw))
     variant 0: base64(pw)                                        */
  function ztePassword(pw, ld, variant, sha256, b64) {
    if (variant === 2) return sha256(sha256(pw) + (ld || ''));
    if (variant === 1) return sha256(b64(pw));
    return b64(pw);
  }

  /* ZTE set-command AD token: md5(md5(wa_inner_version + cr_version) + RD) */
  function zteAdToken(waInner, crVersion, rd, md5) {
    return md5(md5(str(waInner) + str(crVersion)) + str(rd));
  }

  /* Huawei ONT login form body. Password is base64, as the router's own
     login page sends it. Token comes from /asp/GetRandCount.asp. */
  function huaweiLoginBody(username, pw, token, b64) {
    return 'UserName=' + encodeURIComponent(username) +
      '&PassWord=' + encodeURIComponent(b64(pw)) +
      '&Language=english&x.X_HW_Token=' + encodeURIComponent(str(token));
  }

  /* LTE band mask for BAND_SELECT: bit (band-1), hex string. */
  function lteBandMask(bands) {
    var mask = 0n;
    bands.forEach(function (b) { mask |= (1n << BigInt(b - 1)); });
    return '0x' + mask.toString(16);
  }
  /* NR5G band mask for WAN_PERFORM_NR5G_BAND_LOCK: bit (band-1), decimal. */
  function nrBandMask(bands) {
    var mask = 0n;
    bands.forEach(function (b) { mask |= (1n << BigInt(b - 1)); });
    return mask.toString(10);
  }

  function formatBytes(bytes) {
    var n = num(bytes);
    if (n === null) return null;
    if (n < 1024) return n.toFixed(0) + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
    if (n < 1024 * 1024 * 1024) return (n / 1048576).toFixed(1) + ' MB';
    return (n / 1073741824).toFixed(2) + ' GB';
  }
  /* realtime_*_thrpt on ZTE is bytes/second. */
  function formatMbps(bytesPerSec) {
    var n = num(bytesPerSec);
    if (n === null) return null;
    return (n * 8 / 1e6).toFixed(1);
  }

  function signalQuality(rsrp) {
    var n = num(rsrp);
    if (n === null) return { label: 'জানা নেই', cls: 'q-unknown' };
    if (n >= -80) return { label: 'খুব ভালো', cls: 'q-good' };
    if (n >= -90) return { label: 'ভালো', cls: 'q-good' };
    if (n >= -100) return { label: 'মাঝারি', cls: 'q-mid' };
    if (n >= -110) return { label: 'দুর্বল', cls: 'q-bad' };
    return { label: 'খুব দুর্বল', cls: 'q-bad' };
  }

  function networkLabel(t) {
    t = str(t).toUpperCase();
    if (!t) return null;
    if (t.indexOf('ENDC') >= 0 || t.indexOf('NR') >= 0 || t.indexOf('5G') >= 0) return '5G';
    if (t.indexOf('LTE') >= 0 || t.indexOf('4G') >= 0) return '4G LTE';
    if (t.indexOf('WCDMA') >= 0 || t.indexOf('HSPA') >= 0 || t.indexOf('3G') >= 0) return '3G';
    if (t.indexOf('GSM') >= 0 || t.indexOf('EDGE') >= 0 || t.indexOf('2G') >= 0) return '2G';
    if (t === 'NO_SERVICE' || t === 'LIMITED_SERVICE') return 'সিগন্যাল নেই';
    return str(t);
  }

  /* First non-empty value among alternative key spellings (firmwares
     differ: e.g. Z5g_SINR vs Z5g_snr, wan_apn vs m_profile_name). */
  function firstStr(d, keys) {
    for (var i = 0; i < keys.length; i++) {
      var v = str(d[keys[i]]);
      if (v) return v;
    }
    return '';
  }
  function firstNum(d, keys) {
    for (var i = 0; i < keys.length; i++) {
      if (str(d[keys[i]]) !== '') {
        var n = num(d[keys[i]]);
        if (n !== null) return n;
      }
    }
    return null;
  }
  /* Band label: "LTE BAND 3" stays, bare "3" -> "LTE BAND 3",
     NR "78"/"n78" -> "n78". */
  function bandLabel(raw, isNr) {
    var v = str(raw);
    if (!v) return null;
    if (isNr) {
      var m = v.match(/(\d+)/);
      return m ? 'n' + m[1] : v;
    }
    if (/^\d+$/.test(v)) return 'LTE BAND ' + v;
    return v;
  }
  /* lte_pci / cell_id are HEX strings on MC801A (Miononno code does
     parseInt(v,16)). Convert only when hex letters / 0x make it
     unambiguous; pure-digit values are kept as-is. */
  function hexOrDec(raw) {
    var v = str(raw);
    if (!v) return null;
    if (/^0x[0-9a-fA-F]+$/.test(v)) return String(parseInt(v, 16));
    if (/^[0-9a-fA-F]*[a-fA-F][0-9a-fA-F]*$/.test(v)) return String(parseInt(v, 16));
    return v;
  }
  function caLabel(raw) {
    var v = str(raw);
    if (!v) return null;
    if (/deactiv/i.test(v)) return 'CA বন্ধ';
    if (/activ/i.test(v)) return 'CA চালু';
    return v;
  }

  /* Normalize a merged ZTE goform JSON object into dashboard fields.
     Missing/empty fields stay null so the UI can say "পাওয়া যায়নি"
     instead of showing fake zeros. Alternative key spellings are
     checked for every field (firmware variation). */
  function parseZteDashboard(d) {
    d = d || {};
    var is5g = !!firstStr(d, ['Z5g_rsrp', 'nr5g_rsrp']) ||
               /ENDC|NR/i.test(str(d.network_type));
    var temp = null;
    var tempKeys = ['pm_sensor_mdm', 'pm_modem_5g', 'pm_sensor_5g',
                    'wifi_chip_temp', 'pm_sensor_ambient'];
    for (var i = 0; i < tempKeys.length; i++) {
      var t = num(d[tempKeys[i]]);
      if (t !== null && t > 0 && t <= 120) { temp = t; break; }
    }
    var online = /connected/i.test(str(d.ppp_status)) ||
                 /connected/i.test(str(d.wan_connect_status));
    var sessionDown = firstNum(d, ['realtime_rx_bytes', 'total_rx_bytes']);
    var sessionUp = firstNum(d, ['realtime_tx_bytes', 'total_tx_bytes']);
    var monthDown = firstNum(d, ['monthly_rx_bytes', 'month_rx_bytes']);
    var monthUp = firstNum(d, ['monthly_tx_bytes', 'month_tx_bytes']);
    var sta = firstNum(d, ['wifi_access_sta_num']);
    if (sta === null) {
      var s1 = num(d.wifi_chip1_ssid1_access_sta_num);
      var s2 = num(d.wifi_chip2_ssid1_access_sta_num);
      if (s1 !== null || s2 !== null) sta = (s1 || 0) + (s2 || 0);
    }
    var operator = firstStr(d, ['network_provider', 'network_provider_fullname',
                                'operator_name']);
    if (!operator) {
      var spn = str(d.spn_name_data);
      if (/^[A-Za-z][A-Za-z0-9 .\-]{1,30}$/.test(spn)) operator = spn;
    }
    return {
      networkType: networkLabel(d.network_type),
      operator: operator || null,
      signalBar: firstNum(d, ['signalbar', 'signal_bar']),
      rsrp: is5g ? firstNum(d, ['Z5g_rsrp', 'nr5g_rsrp', 'lte_rsrp', 'rsrp'])
                 : firstNum(d, ['lte_rsrp', 'rsrp', 'Z5g_rsrp', 'nr5g_rsrp']),
      rsrq: is5g ? firstNum(d, ['Z5g_rsrq', 'nr5g_rsrq', 'lte_rsrq', 'rsrq'])
                 : firstNum(d, ['lte_rsrq', 'rsrq', 'Z5g_rsrq', 'nr5g_rsrq']),
      sinr: is5g ? firstNum(d, ['Z5g_SINR', 'Z5g_snr', 'nr5g_sinr', 'lte_snr', 'lte_sinr', 'sinr'])
                 : firstNum(d, ['lte_snr', 'lte_sinr', 'sinr', 'Z5g_SINR', 'Z5g_snr']),
      band: bandLabel(firstStr(d, ['wan_active_band', 'lte_band']), false) ||
            bandLabel(firstStr(d, ['nr5g_action_band', 'ZCELLINFO_band']), true),
      ca: caLabel(d.wan_lte_ca),
      caPcell: firstStr(d, ['lte_ca_pcell_band']) || null,
      caScell: firstStr(d, ['lte_ca_scell_band']) || null,
      pci: hexOrDec(firstStr(d, ['lte_pci', 'nr5g_pci'])),
      earfcn: firstStr(d, ['wan_active_channel', 'lte_earfcn',
                           'nr5g_action_channel']) || null,
      cellId: hexOrDec(firstStr(d, ['cell_id', 'nr5g_cell_id', 'Z5g_CELL_ID'])),
      tempC: temp,
      wanIp: firstStr(d, ['wan_ipaddr', 'static_wan_ipaddr',
                          'ipv6_wan_ipaddr']) || null,
      online: online,
      dataOn: online,
      downMbps: formatMbps(firstNum(d, ['realtime_rx_thrpt',
                                         'realtime_rx_throughput'])),
      upMbps: formatMbps(firstNum(d, ['realtime_tx_thrpt',
                                       'realtime_tx_throughput'])),
      sessionBytes: (sessionDown !== null && sessionUp !== null)
        ? sessionDown + sessionUp : null,
      sessionDown: sessionDown,
      sessionUp: sessionUp,
      monthBytes: (monthDown !== null && monthUp !== null)
        ? monthDown + monthUp : null,
      monthDown: monthDown,
      monthUp: monthUp,
      apn: firstStr(d, ['wan_apn', 'APN_name', 'apn_name', 'm_profile_name',
                        'profile_name']) || null,
      bearer: firstStr(d, ['bearer_preference', 'BearerPreference',
                           'net_select_mode']) || null,
      opmsWanMode: firstStr(d, ['opms_wan_mode']) || null,
      opmsWanAutoMode: firstStr(d, ['opms_wan_auto_mode']) || null,
      pppoeStatus: firstStr(d, ['pppoe_status']) || null,
      dhcpWanStatus: firstStr(d, ['dhcp_wan_status']) || null,
      staticWanStatus: firstStr(d, ['static_wan_status']) || null,
      staNum: sta
    };
  }

  /* v1.4 tolerant device parser: array under many keys, top-level
     array, string-encoded JSON, packed "name;mac;ip;time|..." records,
     object maps, and hostname/ip/mac field-name variants. */
  var DEVICE_KEYS = ['lan_station_list','station_list','wifi_station_list',
    'wlan_station_list','wifi_sta_list','sta_list','dhcp_client_list',
    'dhcp_list','client_list','connected_device_list','lan_client_list',
    'devices','list','data'];
  function deviceFromObject(x) {
    if (!x || typeof x !== 'object') return null;
    var name = firstStr(x, ['hostname','host_name','name','device_name','client_name','HostName']);
    var ip = firstStr(x, ['ip_addr','ip','ipaddr','ipv4','address','IP','IpAddr']);
    var mac = firstStr(x, ['mac_addr','mac','macaddr','hwaddr','MAC','MacAddr']);
    if (!name && !ip && !mac) return null;
    var type = firstStr(x, ['connect_type','type','interface','ssid','band','link_type']);
    return { name: (name && name !== '--') ? name : null,
      ip: ip || null, mac: mac || null,
      connectSec: firstNum(x, ['connect_time','online_time','lease_time','duration','ConnectTime']),
      type: type || null };
  }
  function parsePackedDevices(text) {
    var out = [];
    str(text).split(/[|\n]/).forEach(function (rec) {
      var parts = rec.split(/[;,]/).map(function (v) { return v.trim(); }).filter(Boolean);
      if (parts.length < 2) return;
      var dev = { name: null, ip: null, mac: null, connectSec: null, type: null };
      parts.forEach(function (part) {
        if (/^(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$/.test(part)) dev.mac = part;
        else if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(part)) dev.ip = part;
        else if (/^\d+$/.test(part) && dev.connectSec === null) dev.connectSec = num(part);
        else if (!dev.name && part !== '--') dev.name = part;
      });
      if (dev.ip || dev.mac) out.push(dev);
    });
    return out;
  }
  function parseZteDevices(d) {
    if (!d) return [];
    if (typeof d === 'string') {
      var pj = parseJsonTolerant(d);
      if (pj.ok) return parseZteDevices(pj.data);
      return parsePackedDevices(d);
    }
    if (Array.isArray(d)) {
      var arr = d.map(deviceFromObject).filter(Boolean);
      if (arr.length) return arr;
      return d.reduce(function (acc, x) {
        return acc.concat(typeof x === 'string' ? parsePackedDevices(x) : []);
      }, []);
    }
    for (var i = 0; i < DEVICE_KEYS.length; i++) {
      var v = d[DEVICE_KEYS[i]];
      if (v === undefined || v === null || v === '') continue;
      var parsed = parseZteDevices(v);
      if (parsed.length) return parsed;
      if (Array.isArray(v)) return []; /* key present but empty: real answer */
    }
    /* object map {mac: {ip,...}} */
    var vals = Object.keys(d).map(function (k) { return d[k]; })
      .filter(function (v) { return v && typeof v === 'object'; });
    var mapped = vals.map(deviceFromObject).filter(Boolean);
    return mapped;
  }
  /* Read-only device strategies, tried in order until one yields rows.
     lan_station_list is the documented MC801A endpoint (zaage.it);
     the rest cover MF/MC-family firmware variants. */
  function deviceStrategies() {
    return [
      { label: 'lan_station_list', cmds: 'lan_station_list', single: true },
      { label: 'lan_station_list(multi)', cmds: 'lan_station_list', single: false },
      { label: 'station_list', cmds: 'station_list', single: true },
      { label: 'wifi_station_list', cmds: 'wifi_station_list', single: true },
      { label: 'wlan_station_list', cmds: 'wlan_station_list', single: true },
      { label: 'dhcp_client_list', cmds: 'dhcp_client_list', single: true },
      { label: 'connected_device_list', cmds: 'connected_device_list', single: true }
    ];
  }
  /* SAFE diagnostics: key names + counts only, never values. */
  function keySummary(data) {
    if (!data || typeof data !== 'object') return 'key নেই';
    var keys = Object.keys(data);
    if (!keys.length) return 'key নেই';
    return keys.slice(0, 24).map(function (k) {
      var v = data[k];
      return k + (Array.isArray(v) ? '[' + v.length + ']' : (str(v) ? '=ভরা' : '=খালি'));
    }).join(', ');
  }

  /* queryAccessPointInfo may carry the Wi-Fi password (base64 on some
     firmwares). Used only to prefill the local Wi-Fi QR; never logged. */
  function decodeWifiPassword(ap) {
    var raw = str(ap.Passphrase) || str(ap.Password) || str(ap.WPAPassphrase) ||
      str(ap.WpaPassphrase) || str(ap.KeyPassphrase);
    if (!raw) return '';
    if (/^[A-Za-z0-9+/=]+$/.test(raw) && raw.length % 4 === 0 && raw.length >= 8) {
      try {
        var decoded = (typeof atob !== 'undefined')
          ? decodeURIComponent(escape(atob(raw)))
          : Buffer.from(raw, 'base64').toString('utf8');
        if (decoded && /^[\x20-\x7E\u0980-\u09FF]+$/.test(decoded)) return decoded;
      } catch (e) { /* fall through to raw */ }
    }
    return raw;
  }
  function parseZteWifi(d) {
    var aps = [];
    if (d && Array.isArray(d.ResponseList)) {
      d.ResponseList.forEach(function (ap) {
        if (!str(ap.SSID)) return;
        aps.push({
          ssid: str(ap.SSID),
          band: str(ap.Band) === 'a' ? '5 GHz' : '2.4 GHz',
          chip: num(ap.ChipIndex),
          index: num(ap.AccessPointIndex),
          on: str(ap.AccessPointSwitchStatus) === '1',
          auth: str(ap.AuthMode) || null,
          wifiPassword: decodeWifiPassword(ap),
          stations: num(ap.CurrentStationNumber),
          channel: str(ap.Channel) || null,
          bandwidth: str(ap.BandWidth) || null,
          maxStations: num(ap.ApMaxStationNumber),
          hidden: str(ap.ApBroadcastDisabled) === '1',
          guest: num(ap.AccessPointIndex) > 0
        });
      });
      if (aps.length) return aps;
    }
    if (d && str(d.wifi_chip1_ssid1_ssid)) aps.push({
      ssid: str(d.wifi_chip1_ssid1_ssid), band: '2.4 GHz', chip: 0, index: 0,
      on: str(d.wifi_chip1_ssid1_switch_onoff) !== '0',
      auth: str(d.wifi_chip1_ssid1_auth_mode) || null, stations: num(d.wifi_chip1_ssid1_access_sta_num)
    });
    if (d && str(d.wifi_chip2_ssid1_ssid)) aps.push({
      ssid: str(d.wifi_chip2_ssid1_ssid), band: '5 GHz', chip: 1, index: 0,
      on: str(d.wifi_chip2_ssid1_switch_onoff) !== '0',
      auth: str(d.wifi_chip2_ssid1_auth_mode) || null, stations: num(d.wifi_chip2_ssid1_access_sta_num)
    });
    return aps;
  }

  /* Huawei pages are HTML with JS variable dumps; pull out what we safely can. */
  function stripHtml(html) {
    return str(html)
      .replace(/<script[\s\S]*?<\/script>/gi, ' ')
      .replace(/<style[\s\S]*?<\/style>/gi, ' ')
      .replace(/<[^>]+>/g, ' ')
      .replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&')
      .replace(/\s+/g, ' ').trim();
  }
  function parseHuaweiInfo(html) {
    var text = stripHtml(html);
    var ssids = [];
    var re = /SSID[^A-Za-z0-9]{0,12}([A-Za-z0-9_\-]{2,32})/g, m;
    while ((m = re.exec(text)) !== null && ssids.length < 4) {
      if (ssids.indexOf(m[1]) < 0 && !/^(Name|Hide|Enable|Index)$/i.test(m[1])) ssids.push(m[1]);
    }
    var ips = text.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
    var macs = text.match(/\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b/g) || [];
    var optical = null;
    var om = text.match(/(-?\d+(?:\.\d+)?)\s*dBm/);
    if (om) optical = om[1] + ' dBm';
    return { ssids: ssids, ips: ips.slice(0, 8), macs: macs.slice(0, 16),
             optical: optical, textSample: text.slice(0, 600) };
  }

  /* ---- v1.1: tolerant ZTE first-contact helpers ----
     Real-device failure: first goform GET returned a body JSON.parse
     rejected ("badjson") before any password was sent. These helpers make
     parsing tolerant and the attempt sequence explicit + testable. */

  /* Parse JSON tolerantly: strip BOM, ignore leading/trailing junk around
     the first {...} object (some firmwares prepend/append junk). Returns
     {ok:true,data} or {ok:false,data:{}}. Never throws. */
  function parseJsonTolerant(body) {
    var s = str(body).replace(/^\uFEFF/, '');
    if (!s) return { ok: false, data: {} };
    try { return { ok: true, data: JSON.parse(s) }; } catch (e) { /* try extract */ }
    var start = s.indexOf('{');
    var end = s.lastIndexOf('}');
    if (start >= 0 && end > start) {
      try { return { ok: true, data: JSON.parse(s.slice(start, end + 1)) }; }
      catch (e2) { /* fall through */ }
    }
    return { ok: false, data: {} };
  }

  /* Classify a response body for SAFE diagnostics (never log the body). */
  function bodyClass(body) {
    var s = str(body).replace(/^\uFEFF/, '');
    if (!s) return 'empty';
    var c = s.charAt(0);
    if (c === '<') return 'HTML';
    if (c === '{' || c === '[') return 'JSON';
    return 'text';
  }

  /* Browser-like AJAX headers the ZTE web UI itself sends (jQuery):
     Referer to the UI page, X-Requested-With, JSON Accept. */
  function zteAjaxHeaders(ip) {
    return {
      'Referer': 'http://' + ip + '/index.html',
      'X-Requested-With': 'XMLHttpRequest',
      'Accept': 'application/json, text/javascript, */*; q=0.01'
    };
  }

  /* Read-only first-contact GET attempts, in order. All are safe to repeat
     (no password, no lockout risk). Cache-buster like jQuery ajax. */
  function zteFirstContactAttempts(ts) {
    var base = '/goform/goform_get_cmd_process?isTest=false';
    var bust = '&_=' + ts;
    return [
      { label: 'LD', path: base + '&cmd=LD' + bust },
      { label: 'version+LD', path: base + '&multi_data=1&cmd=wa_inner_version,cr_version,RD,LD' + bust },
      { label: 'LD+SHA256-flag', path: base + '&multi_data=1&cmd=LD,WEB_ATTR_IF_SUPPORT_SHA256' + bust },
      { label: 'LD+flag+version', path: base + '&multi_data=1&cmd=LD,WEB_ATTR_IF_SUPPORT_SHA256,wa_inner_version,cr_version' + bust }
    ];
  }

  /* Which login variants to POST, in order, max 3 (lockout safety).
     Without an LD token only the LD-independent variants are tried. */
  function zteLoginPlan(support, hasLd) {
    support = str(support);
    if (!hasLd) return [1, 0];
    if (support === '2') return [2];
    if (support === '1') return [1];
    if (support === '0') return [0];
    return [2, 1, 0];
  }
  function zteVariantLabel(variant) {
    return variant === 2 ? 'SHA256+LD' : variant === 1 ? 'SHA256+base64' : 'base64';
  }

  /* One SAFE diagnostics line for a screenshot: status, content-type,
     body length + class, redirect path, cookie NAMES. Never the body,
     never tokens/passwords/hashes. resp: {status,error,body,meta,cookies} */
  function diagAttemptLine(label, resp) {
    resp = resp || {};
    var meta = resp.meta || {};
    if (resp.error) return label + ': ব্যর্থ (' + resp.error + ')';
    var parts = ['HTTP ' + (resp.status || 0)];
    if (meta.contentType) parts.push('type=' + meta.contentType);
    var len = (meta.bodyBytes !== undefined && meta.bodyBytes !== null)
      ? meta.bodyBytes : str(resp.body).length;
    parts.push('len=' + len);
    parts.push('body=' + bodyClass(resp.body));
    if (meta.framing) parts.push('frame=' + meta.framing);
    var redirects = meta.redirects || [];
    if (redirects.length) parts.push('redirect=' + redirects.join('>'));
    else if (meta.locationPath) parts.push('location=' + meta.locationPath);
    var cookies = resp.cookies || [];
    parts.push('cookie=' + (cookies.length ? cookies.join(',') : 'নেই'));
    return label + ': ' + parts.join(' ');
  }

  /* ---- v1.2: signal ring, sparklines, data limit, Wi-Fi QR, SMS ---- */

  /* Signal quality % for the ring: linear RSRP map, -120 dBm = 0%,
     -80 dBm = 100%, clamped. Documented in README. */
  function signalPercent(rsrp) {
    var n = num(rsrp);
    if (n === null) return null;
    return Math.max(0, Math.min(100, Math.round((n + 120) / 40 * 100)));
  }

  /* Rolling history for sparklines (in-memory only). Null/NaN ignored. */
  function pushHistory(arr, value, max) {
    var out = (arr || []).slice();
    var n = num(value);
    if (n !== null) out.push(n);
    max = max || 40;
    while (out.length > max) out.shift();
    return out;
  }
  /* SVG polyline points for values scaled into w x h (pad inside). */
  function sparklinePoints(values, w, h, pad) {
    var vals = (values || []).filter(function (v) { return num(v) !== null; })
      .map(function (v) { return num(v); });
    if (!vals.length) return '';
    pad = pad === undefined ? 2 : pad;
    var min = Math.min.apply(null, vals), max = Math.max.apply(null, vals);
    if (max === min) { max = min + 1; }
    var iw = Math.max(1, w - pad * 2), ih = Math.max(1, h - pad * 2);
    return vals.map(function (v, i) {
      var x = vals.length === 1 ? pad + iw / 2 : pad + iw * i / (vals.length - 1);
      var y = pad + ih * (1 - (v - min) / (max - min));
      return x.toFixed(1) + ',' + y.toFixed(1);
    }).join(' ');
  }

  /* Monthly data progress vs a user-set limit. No limit (null/0) ->
     pct null: UI shows usage only, never a fake limit. */
  function dataProgress(usedBytes, limitGB, alertPct) {
    var used = num(usedBytes);
    var limit = num(limitGB);
    var alert = num(alertPct);
    if (alert === null || alert <= 0 || alert > 100) alert = 80;
    var out = { usedBytes: used, limitGB: (limit && limit > 0) ? limit : null,
      alertPct: alert, pct: null, overLimit: false, alertReached: false };
    if (used !== null && out.limitGB) {
      out.pct = used / (out.limitGB * 1073741824) * 100;
      out.overLimit = out.pct >= 100;
      out.alertReached = out.pct >= alert;
    }
    return out;
  }

  /* Wi-Fi QR payload (ZXing format). Escape \ ; , : " in SSID/password.
     Generated locally only; the QR contains the Wi-Fi password. */
  function wifiQrEscape(s) {
    return str(s).replace(/([\\;,:"])/g, '\\$1');
  }
  function wifiQrPayload(ssid, password, auth) {
    ssid = str(ssid); password = password === null || password === undefined ? '' : String(password);
    auth = str(auth).toUpperCase();
    if (!password) auth = 'nopass';
    else if (auth.indexOf('WEP') >= 0) auth = 'WEP';
    else auth = 'WPA';
    var p = 'WIFI:T:' + auth + ';S:' + wifiQrEscape(ssid) + ';';
    if (auth !== 'nopass') p += 'P:' + wifiQrEscape(password) + ';';
    return p + ';';
  }

  /* ZTE SMS content is UTF-16BE hex (UCS2): 4 hex chars per code unit,
     e.g. "0048 0069" = "Hi", Bengali text uses 09xx units. Plain text
     (non-hex) is returned unchanged. */
  function decodeSmsContent(content) {
    var s = str(content);
    if (!s || s.length % 4 !== 0 || !/^[0-9A-Fa-f]+$/.test(s)) return s;
    var out = '', plausible = 0, units = s.length / 4;
    for (var i = 0; i < s.length; i += 4) {
      var code = parseInt(s.substr(i, 4), 16);
      if (code === 0) return s; /* NUL: not real SMS text */
      if (code >= 0x20 || code === 0x0A || code === 0x0D || code === 0x09) plausible++;
      out += String.fromCharCode(code);
    }
    return plausible === units ? out : s;
  }
  /* ZTE SMS date "YY,MM,DD,hh,mm,ss,+tz" -> "DD/MM/YYYY hh:mm". */
  function formatSmsDate(raw) {
    var m = str(raw).match(/^(\d{2}),(\d{2}),(\d{2}),(\d{2}),(\d{2}),(\d{2})/);
    if (!m) return str(raw) || null;
    return m[3] + '/' + m[2] + '/20' + m[1] + ' ' + m[4] + ':' + m[5];
  }
  /* Sortable numeric key from the raw ZTE date (0 when unparseable),
     so the app itself can put the newest SMS first even when the
     firmware ignores order_by and returns oldest-first. */
  function smsDateKey(raw) {
    var m = str(raw).match(/^(\d{2}),(\d{2}),(\d{2}),(\d{2}),(\d{2}),(\d{2})/);
    if (!m) return 0;
    return Number('20' + m[1] + m[2] + m[3] + m[4] + m[5] + m[6]);
  }
  /* v1.4 tolerant SMS parser: {messages:[...]}, {sms_data_total:[...]},
     top-level array, string JSON; field variants; tag/sms_class
     semantics differ per firmware so direction/read are best-effort.
     Returns null when no message-list shape is present, [] if empty. */
  function parseZteSms(data) {
    if (typeof data === 'string') {
      var pj = parseJsonTolerant(data);
      return pj.ok ? parseZteSms(pj.data) : null;
    }
    var list = null;
    if (Array.isArray(data)) list = data;
    else if (data) {
      var keys = ['messages','sms_data_total','sms_list','data','list'];
      for (var i = 0; i < keys.length; i++)
        if (Array.isArray(data[keys[i]])) { list = data[keys[i]]; break; }
    }
    if (!list) return null;
    return list.map(function (m) {
      m = m || {};
      var tag = str(m.tag), cls = str(m.sms_class);
      var rawDate = firstStr(m, ['date','time','sms_time']);
      return {
        id: firstStr(m, ['id','msg_id','index']) || null,
        number: firstStr(m, ['number','phone','sender','address','Number']) || null,
        text: decodeSmsContent(firstStr(m, ['content','text','body','message','MessageBody'])),
        date: formatSmsDate(rawDate),
        dateKey: smsDateKey(rawDate),
        /* tag 0/1 = unread/new on ZTE family (sources vary which),
           unless it is a sent message (sms_class 4, or class 2) */
        unread: (tag === '0' || tag === '1') && cls !== '4' && cls !== '2' ||
          str(m.read) === '0',
        sent: cls === '4' || cls === '2' && tag === '1' || str(m.type) === 'sent'
      };
    }).filter(function (m) { return m.text || m.number; });
  }
  /* SMS read plan (v1.9 fix). Root cause of "new SMS never appear":
     the old loader stopped at the FIRST variant that returned any
     messages (mem_store=1, tags=10, page 0 only) and never looked
     anywhere else, so a new SMS living in the other store (SIM vs
     device memory), under the other tag filter, or beyond the first
     page (firmware may cap data_per_page and/or ignore order_by,
     returning oldest-first) could never show up — Refresh repeated
     the exact same single query. Now every store/tag combination is
     queried, every page is walked until an empty or repeated page,
     and the results are merged, deduplicated and sorted newest
     first by the app itself. All read-only. */
  var SMS_PER_PAGE = 500;
  var SMS_MAX_PAGES = 25;
  function smsQueryPath(mem, tags, page, per) {
    return '/goform/goform_get_cmd_process?isTest=false&cmd=sms_data_total' +
      '&page=' + page + '&data_per_page=' + (per || SMS_PER_PAGE) +
      '&mem_store=' + mem + '&tags=' + tags +
      '&order_by=order+by+id+desc';
  }
  function smsFetchPlan() {
    return [
      { mem: 1, tags: 10 }, { mem: 2, tags: 10 }, { mem: 0, tags: 10 },
      { mem: 1, tags: 12 }, { mem: 2, tags: 12 }, { mem: 0, tags: 12 }
    ].map(function (q) {
      return { mem: q.mem, tags: q.tags,
        label: 'mem_store=' + q.mem + ' tags=' + q.tags,
        path: smsQueryPath(q.mem, q.tags, 0) };
    });
  }
  /* Kept for compatibility: first-page paths of the full plan. */
  function smsStrategies() { return smsFetchPlan(); }
  /* Identity of one page of results, to stop paging when a firmware
     ignores the page parameter and repeats page 0 forever. */
  function smsPageSignature(messages) {
    return (messages || []).map(function (m) {
      return str(m.id) + '|' + (m.dateKey || 0);
    }).join(',');
  }
  /* Merge message lists from every store/tag/page: drop duplicates
     (the same SMS is returned by several variants; ids can collide
     across stores, so identity is number+date+text, falling back to
     id when text is empty), then sort newest first. An unread copy
     wins over a read copy of the same message. */
  function mergeSmsMessages(lists) {
    var byKey = {}, out = [];
    (lists || []).forEach(function (list) {
      (list || []).forEach(function (m) {
        if (!m) return;
        var key = m.text
          ? 'c|' + str(m.number) + '|' + (m.dateKey || str(m.date)) + '|' + m.text
          : 'i|' + str(m.id) + '|' + str(m.number) + '|' + (m.dateKey || 0);
        if (byKey[key]) {
          if (m.unread && !byKey[key].unread) byKey[key].unread = true;
          return;
        }
        byKey[key] = m;
        out.push(m);
      });
    });
    out.sort(function (a, b) {
      if ((b.dateKey || 0) !== (a.dateKey || 0))
        return (b.dateKey || 0) - (a.dateKey || 0);
      return (Number(b.id) || 0) - (Number(a.id) || 0);
    });
    return out;
  }
  function parseSmsCapacity(d) {
    d = d || {};
    function n(k) { var v = num(d[k]); return v === null ? null : v; }
    return { nvTotal: n('sms_nv_total'), simTotal: n('sms_sim_total'),
      nvReceived: n('sms_nv_rev_total'), nvSent: n('sms_nv_send_total'),
      simReceived: n('sms_sim_rev_total'), simSent: n('sms_sim_send_total'),
      unread: firstNum(d, ['sms_unread_num','sms_dev_unread_num','sms_sim_unread_num']) };
  }
  /* SEND_SMS / DELETE_SMS / SET_MSG_READ: documented across the ZTE
     goform family (MF823/MF79U/UFI tools). Body = UTF-16BE hex. */
  function encodeSmsBody(text) {
    var out = '';
    var s = String(text || '');
    for (var i = 0; i < s.length; i++)
      out += ('0000' + s.charCodeAt(i).toString(16)).slice(-4).toUpperCase();
    return out;
  }
  function smsTimeString(date) {
    var d = date || new Date();
    var tz = -d.getTimezoneOffset() / 60;
    return (d.getFullYear() % 100) + ';' + (d.getMonth() + 1) + ';' + d.getDate() +
      ';' + d.getHours() + ';' + d.getMinutes() + ';' + d.getSeconds() + ';' +
      (tz >= 0 ? '+' : '') + tz;
  }
  function smsSendParams(number, text, date) {
    return { goformId: 'SEND_SMS', notCallback: 'true',
      Number: str(number), sms_time: smsTimeString(date),
      MessageBody: encodeSmsBody(text), ID: '-1', encode_type: 'UNICODE' };
  }
  function smsDeleteParams(id) {
    return { goformId: 'DELETE_SMS', msg_id: str(id), notCallback: 'true' };
  }
  function smsMarkReadParams(id) {
    return { goformId: 'SET_MSG_READ', msg_id: str(id), tag: '2', notCallback: 'true' };
  }
  function parsePhonebook(data) {
    var list = null;
    if (Array.isArray(data)) list = data;
    else if (data) {
      var keys = ['pbm_data_total','phonebook','contacts','data','list'];
      for (var i = 0; i < keys.length; i++)
        if (Array.isArray(data[keys[i]])) { list = data[keys[i]]; break; }
    }
    if (!list) return null;
    return list.map(function (c) {
      c = c || {};
      return { name: decodeSmsContent(firstStr(c, ['name','pbm_name','Name'])) || null,
        number: firstStr(c, ['number','pbm_number','phone','Number']) || null };
    }).filter(function (c) { return c.name || c.number; });
  }
  /* Cell lock (Miononno MC801A hack, documented): may need factory
     reset to remove on some firmwares — UI must warn + typed confirm. */
  function cellLockParams(pci, earfcn) {
    return { goformId: 'LTE_LOCK_CELL_SET',
      lte_pci_lock: str(pci), lte_earfcn_lock: str(earfcn) };
  }
  /* Normalize More-tab info fields (all read-only documented keys).
     Sensitive values (IMEI/IMSI/MSISDN) are returned for in-app
     display only; diagnostics must use keySummary(), never values. */
  function parseZteInfo(d) {
    d = d || {};
    function f(keys) { return firstStr(d, keys) || null; }
    return {
      firmware: f(['wa_inner_version','cr_version','wa_version']),
      webVersion: f(['web_version']), hardware: f(['hardware_version']),
      buildTime: f(['build_version_time']), imei: f(['imei']),
      imsi: f(['sim_imsi','imsi']), msisdn: f(['msisdn']),
      pinStatus: f(['pin_status']), simRoam: f(['simcard_roam']),
      operator: f(['network_provider','network_provider_fullname']),
      modemState: f(['modem_main_state']), wanIp: f(['wan_ipaddr','static_wan_ipaddr']),
      wanIpv6: f(['ipv6_wan_ipaddr']), pdpType: f(['pdp_type_ui','pdp_type']),
      wanMode: f(['opms_wan_mode']), apn: f(['wan_apn','m_profile_name','profile_name']),
      dnsMode: f(['dns_mode']), dns1: f(['prefer_dns_manual']),
      dns2: f(['standby_dns_manual']), roaming: f(['roam_setting_option']),
      dialMode: f(['dial_mode']), lanIp: f(['lan_ipaddr']),
      wlanMac: f(['wlan_mac_address']), localDomain: f(['LocalDomain']),
      dhcpStatus: f(['dhcp_wan_status','dhcp_status']),
      nightMode: f(['is_night_mode']), vpnStatus: f(['vpn_conn_status']),
      newVersion: f(['new_version_state']), upgradeState: f(['current_upgrade_state']),
      upgradeResult: f(['upgrade_result']), battery: f(['battery_vol_percent','battery_value']),
      smsUnread: firstNum(d, ['sms_unread_num']),
      dataLimitSwitch: f(['data_volume_limit_switch']),
      dataLimitSize: f(['data_volume_limit_size']),
      realtimeTime: firstNum(d, ['realtime_time']),
      monthlyTime: firstNum(d, ['monthly_time'])
    };
  }
  /* Local usage history: keep last 30 days {date, monthBytes}. */
  function mergeUsageHistory(history, dateStr, monthBytes) {
    var out = (history || []).filter(function (h) { return h && h.date !== dateStr; });
    if (num(monthBytes) !== null) out.push({ date: dateStr, bytes: num(monthBytes) });
    out.sort(function (a, b) { return a.date < b.date ? -1 : 1; });
    return out.slice(-30);
  }
  function formatDuration(sec) {
    var n = num(sec);
    if (n === null) return null;
    var d = Math.floor(n / 86400), h = Math.floor(n % 86400 / 3600),
        m = Math.floor(n % 3600 / 60);
    if (d) return d + ' দিন ' + h + ' ঘণ্টা';
    if (h) return h + ' ঘণ্টা ' + m + ' মিনিট';
    return m + ' মিনিট';
  }

  /* ---- QR encoder (byte mode, EC level M, versions 1-9) ----
     Self-contained, generated locally in the app; no external service.
     Payloads up to 180 bytes (plenty for SSID+password). Mask chosen by
     simplified penalty scoring. Returns {version,size,modules} where
     modules[row][col] is true for a dark module, or null if too long. */
  var QR_M = [ /* [dataCodewords, ecPerBlock, [[blocks,dataPerBlock],...]] */
    null,
    [16, 10, [[1, 16]]],
    [28, 16, [[1, 28]]],
    [44, 26, [[1, 44]]],
    [64, 18, [[2, 32]]],
    [86, 24, [[2, 43]]],
    [108, 16, [[4, 27]]],
    [124, 18, [[4, 31]]],
    [154, 22, [[2, 38], [2, 39]]],
    [182, 22, [[3, 36], [2, 37]]]
  ];
  var QR_ALIGN = [null, [], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34],
    [6, 22, 38], [6, 24, 42], [6, 26, 46]];
  var QR_REMAINDER = [0, 0, 7, 7, 7, 7, 7, 0, 0, 0];
  var gfExp = [], gfLog = [];
  (function () {
    var x = 1;
    for (var i = 0; i < 255; i++) {
      gfExp[i] = x; gfLog[x] = i;
      x <<= 1; if (x & 0x100) x ^= 0x11d;
    }
    for (var j = 255; j < 512; j++) gfExp[j] = gfExp[j - 255];
  })();
  function gfMul(a, b) { return (a === 0 || b === 0) ? 0 : gfExp[gfLog[a] + gfLog[b]]; }
  function rsRemainder(data, ecLen) {
    var gen = [1];
    for (var i = 0; i < ecLen; i++) {
      var next = new Array(gen.length + 1).fill(0);
      for (var j = 0; j < gen.length; j++) {
        next[j] ^= gfMul(gen[j], gfExp[i]);
        next[j + 1] ^= gen[j];
      }
      gen = next;
    }
    var rem = new Array(ecLen).fill(0);
    data.forEach(function (b) {
      var factor = b ^ rem.shift(); rem.push(0);
      for (var i = 0; i < ecLen; i++) rem[i] ^= gfMul(gen[ecLen - 1 - i] || 0, factor);
    });
    return rem;
  }
  function utf8Bytes(s) {
    var bytes = [];
    for (var i = 0; i < s.length; i++) {
      var c = s.codePointAt(i);
      if (c > 0xFFFF) i++;
      if (c < 0x80) bytes.push(c);
      else if (c < 0x800) bytes.push(0xC0 | (c >> 6), 0x80 | (c & 0x3F));
      else if (c < 0x10000) bytes.push(0xE0 | (c >> 12), 0x80 | ((c >> 6) & 0x3F), 0x80 | (c & 0x3F));
      else bytes.push(0xF0 | (c >> 18), 0x80 | ((c >> 12) & 0x3F), 0x80 | ((c >> 6) & 0x3F), 0x80 | (c & 0x3F));
    }
    return bytes;
  }
  function qrDataCodewords(bytes, version) {
    var dcTotal = QR_M[version][0];
    var bits = [];
    function push(val, len) { for (var i = len - 1; i >= 0; i--) bits.push((val >> i) & 1); }
    push(0x4, 4);                 /* byte mode */
    push(bytes.length, 8);        /* length (versions 1-9) */
    bytes.forEach(function (b) { push(b, 8); });
    var cap = dcTotal * 8;
    for (var i = 0; i < 4 && bits.length < cap; i++) bits.push(0);
    while (bits.length % 8) bits.push(0);
    var pads = [0xEC, 0x11], pi = 0, out = [];
    for (var j = 0; j < bits.length; j += 8) {
      var v = 0; for (var k = 0; k < 8; k++) v = (v << 1) | bits[j + k];
      out.push(v);
    }
    while (out.length < dcTotal) out.push(pads[pi++ % 2]);
    return out;
  }
  function qrFinalBits(bytes, version) {
    var spec = QR_M[version], data = qrDataCodewords(bytes, version);
    var blocks = [], pos = 0;
    spec[2].forEach(function (g) {
      for (var i = 0; i < g[0]; i++) {
        var block = data.slice(pos, pos + g[1]); pos += g[1];
        blocks.push({ data: block, ec: rsRemainder(block, spec[1]) });
      }
    });
    var out = [], maxLen = Math.max.apply(null, blocks.map(function (b) { return b.data.length; }));
    for (var i = 0; i < maxLen; i++)
      blocks.forEach(function (b) { if (i < b.data.length) out.push(b.data[i]); });
    for (var j = 0; j < spec[1]; j++)
      blocks.forEach(function (b) { out.push(b.ec[j]); });
    var bits = [];
    out.forEach(function (b) { for (var k = 7; k >= 0; k--) bits.push((b >> k) & 1); });
    for (var r = 0; r < QR_REMAINDER[version]; r++) bits.push(0);
    return bits;
  }
  function qrMaskBit(mask, r, c) {
    switch (mask) {
      case 0: return (r + c) % 2 === 0;
      case 1: return r % 2 === 0;
      case 2: return c % 3 === 0;
      case 3: return (r + c) % 3 === 0;
      case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
      case 5: return ((r * c) % 2 + (r * c) % 3) === 0;
      case 6: return (((r * c) % 2 + (r * c) % 3) % 2) === 0;
      default: return (((r + c) % 2 + (r * c) % 3) % 2) === 0;
    }
  }
  function qrBuildMatrix(version, bits, mask) {
    var size = 17 + version * 4;
    var mod = [], fn = [];
    for (var i = 0; i < size; i++) { mod.push(new Array(size).fill(false)); fn.push(new Array(size).fill(false)); }
    function set(r, c, v) { if (r >= 0 && r < size && c >= 0 && c < size) { mod[r][c] = !!v; fn[r][c] = true; } }
    function finder(r0, c0) {
      for (var dr = -1; dr <= 7; dr++) for (var dc = -1; dc <= 7; dc++) {
        var r = r0 + dr, c = c0 + dc;
        if (r < 0 || r >= size || c < 0 || c >= size) continue;
        var dark = (dr >= 0 && dr <= 6 && (dc === 0 || dc === 6)) ||
                   (dc >= 0 && dc <= 6 && (dr === 0 || dr === 6)) ||
                   (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4);
        set(r, c, dark);
      }
    }
    finder(0, 0); finder(0, size - 7); finder(size - 7, 0);
    for (var t = 8; t < size - 8; t++) { set(6, t, t % 2 === 0); set(t, 6, t % 2 === 0); }
    var centers = QR_ALIGN[version];
    centers.forEach(function (r) { centers.forEach(function (c) {
      if ((r === 6 && c === 6) || (r === 6 && c === size - 7) || (r === size - 7 && c === 6)) return;
      for (var dr = -2; dr <= 2; dr++) for (var dc = -2; dc <= 2; dc++)
        set(r + dr, c + dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1);
    }); });
    /* reserve format info areas */
    for (var f = 0; f < 9; f++) { if (!fn[8][f]) set(8, f, false); if (!fn[f][8]) set(f, 8, false); }
    for (var f2 = 0; f2 < 8; f2++) { set(8, size - 1 - f2, false); set(size - 1 - f2, 8, false); }
    set(size - 8, 8, true); /* dark module */
    if (version >= 7) {
      var vinfo = version, rem = version;
      for (var vi = 0; vi < 12; vi++) rem = (rem << 1) ^ (((rem >> 11) & 1) ? 0x1f25 : 0);
      var vbits = (version << 12) | (rem & 0xFFF);
      for (var b = 0; b < 18; b++) {
        var bit = ((vbits >> b) & 1) === 1;
        set(Math.floor(b / 3), size - 11 + (b % 3), bit);
        set(size - 11 + (b % 3), Math.floor(b / 3), bit);
      }
    }
    /* place data bits */
    var idx = 0, upward = true;
    for (var col = size - 1; col > 0; col -= 2) {
      if (col === 6) col--;
      for (var step = 0; step < size; step++) {
        var row = upward ? size - 1 - step : step;
        for (var dc2 = 0; dc2 < 2; dc2++) {
          var cc = col - dc2;
          if (fn[row][cc]) continue;
          var bit2 = idx < bits.length ? bits[idx++] === 1 : false;
          if (qrMaskBit(mask, row, cc)) bit2 = !bit2;
          mod[row][cc] = bit2;
        }
      }
      upward = !upward;
    }
    /* format info: EC level M indicator = 00 */
    var fdata = (0 << 3) | mask, frem = fdata;
    for (var fi = 0; fi < 10; fi++) frem = (frem << 1) ^ (((frem >> 9) & 1) ? 0x537 : 0);
    var fbits = ((fdata << 10) | (frem & 0x3FF)) ^ 0x5412;
    function fbit(i) { return ((fbits >> i) & 1) === 1; }
    var posA = [[8,0],[8,1],[8,2],[8,3],[8,4],[8,5],[8,7],[8,8],[7,8],[5,8],[4,8],[3,8],[2,8],[1,8],[0,8]];
    posA.forEach(function (p, i) { mod[p[0]][p[1]] = fbit(14 - i); });
    for (var s = 0; s < 8; s++) mod[8][size - 1 - s] = fbit(s);
    for (var s2 = 0; s2 < 7; s2++) mod[size - 7 + s2][8] = fbit(8 + s2);
    mod[size - 8][8] = true;
    return mod;
  }
  function qrPenalty(mod) {
    var size = mod.length, score = 0, dark = 0;
    function runScore(line) {
      var sc = 0, run = 1;
      for (var i = 1; i <= line.length; i++) {
        if (i < line.length && line[i] === line[i - 1]) run++;
        else { if (run >= 5) sc += 3 + (run - 5); run = 1; }
      }
      return sc;
    }
    for (var r = 0; r < size; r++) {
      score += runScore(mod[r]);
      var colLine = [];
      for (var c = 0; c < size; c++) {
        colLine.push(mod[c][r]);
        if (mod[r][c]) dark++;
        if (r + 1 < size && c + 1 < size &&
            mod[r][c] === mod[r + 1][c] && mod[r][c] === mod[r][c + 1] &&
            mod[r][c] === mod[r + 1][c + 1]) score += 3;
      }
      score += runScore(colLine);
    }
    var pct = dark * 100 / (size * size);
    score += Math.floor(Math.abs(pct - 50) / 5) * 10;
    return score;
  }
  function qrMatrix(text) {
    var bytes = utf8Bytes(String(text));
    var version = 0;
    for (var v = 1; v <= 9; v++) {
      if (4 + 8 + bytes.length * 8 <= QR_M[v][0] * 8) { version = v; break; }
    }
    if (!version) return null;
    var bits = qrFinalBits(bytes, version);
    var best = null, bestScore = Infinity;
    for (var mask = 0; mask < 8; mask++) {
      var mod = qrBuildMatrix(version, bits, mask);
      var score = qrPenalty(mod);
      if (score < bestScore) { bestScore = score; best = mod; }
    }
    return { version: version, size: best.length, modules: best };
  }

  /* ---- v1.3: small-batch dashboard fetching ----
     Real-device evidence (v1.1): two big multi_data batches returned
     only signalbar/network_type/network_provider/ppp_status; every
     other field came back empty, although his old app shows them all.
     The MC801A goform backend has internal limits on how many cmds
     can be combined (zaage.it write-up), and one unknown/unsupported
     cmd can poison a whole batch on some firmwares. So: fetch in
     SMALL related batches (2-5 cmds, like the router web UI groups),
     and any field that comes back empty in a batch is retried
     INDIVIDUALLY (read-only, safe). Fields that only work
     individually are remembered for the session and fetched that way
     afterwards; fields empty even individually are marked
     unsupported and re-probed at most once a minute (e.g. Z5g_*
     fields on a 4G connection) so polling stays light. Slow-changing
     batches (cell/WAN/monthly/temp/misc) are cached ~15 s. */
  var ZTE_DASH_BATCHES = [
    { label: 'status',  cmds: ['signalbar', 'network_type',
      'network_provider', 'ppp_status', 'wan_connect_status'] },
    { label: 'signal4g', signal: true, cmds: ['lte_rsrp', 'lte_rsrq', 'lte_snr',
      'lte_rssi'] },
    { label: 'signal5g', signal: true, cmds: ['Z5g_rsrp', 'Z5g_rsrq', 'Z5g_SINR',
      'Z5g_snr'] },
    { label: 'band', cmds: ['wan_active_band', 'nr5g_action_band',
      'wan_lte_ca', 'lte_ca_pcell_band', 'lte_ca_scell_band'] },
    { label: 'speed', cmds: ['realtime_rx_thrpt', 'realtime_tx_thrpt'] },
    { label: 'session', cmds: ['realtime_rx_bytes', 'realtime_tx_bytes',
      'realtime_time'] },
    { label: 'cell', slow: true, cmds: ['lte_pci', 'wan_active_channel',
      'cell_id', 'nr5g_pci', 'nr5g_action_channel'] },
    { label: 'wan', slow: true, cmds: ['wan_ipaddr', 'wan_apn', 'loginfo',
      'static_wan_ipaddr', 'network_provider_fullname'] },
    { label: 'monthly', slow: true, cmds: ['monthly_rx_bytes',
      'monthly_tx_bytes', 'monthly_time'] },
    { label: 'temp', slow: true, cmds: ['pm_sensor_mdm', 'pm_modem_5g',
      'wifi_chip_temp'] },
    { label: 'ports', slow: true, cmds: ['opms_wan_mode',
      'opms_wan_auto_mode', 'pppoe_status', 'dhcp_wan_status',
      'static_wan_status'] },
    { label: 'misc', slow: true, cmds: ['wifi_access_sta_num',
      'bearer_preference', 'wifi_chip1_ssid1_access_sta_num',
      'wifi_chip2_ssid1_access_sta_num'] }
  ];
  function zteFieldFilled(v) {
    if (v === null || v === undefined) return false;
    if (Array.isArray(v)) return v.length > 0;
    return str(v) !== '';
  }
  /* Fetch dashboard fields via getFn(cmdString, {single}) ->
     Promise<{error, data}>. prevState carries session learning +
     slow-batch cache between polls. now = Date.now(). forceSlow
     bypasses the slow cache (manual refresh). Returns
     {data, diag:[key-only lines], state, anyData, lastError}.
     Diag lines list KEY NAMES only (filled vs empty) — never values,
     so WAN IP / cell id / tokens can never leak into a screenshot. */
  async function fetchZteDashboard(getFn, prevState, now, forceSlow, batches) {
    var state = prevState || {};
    state.indiv = state.indiv || {};
    state.unsupported = state.unsupported || {};
    state.cache = state.cache || {};
    state.everFilled = state.everFilled || {};
    var data = {}, diag = [], lastError = '', anyData = false;
    var firstLoad = !state.everLoaded;
    var slowDue = forceSlow || firstLoad || !state.lastSlow ||
                  (now - state.lastSlow >= 15000);
    var probeDue = firstLoad || !state.lastProbe ||
                   (now - state.lastProbe >= 60000);
    var list = batches || ZTE_DASH_BATCHES;
    for (var bi = 0; bi < list.length; bi++) {
      var batch = list[bi];
      if (batch.slow && !slowDue && state.everLoaded) {
        batch.cmds.forEach(function (k) {
          if (state.cache[k] !== undefined) data[k] = state.cache[k];
        });
        diag.push(batch.label + ': cached');
        continue;
      }
      var batchFields = [], indivFields = [];
      batch.cmds.forEach(function (k) {
        if (state.indiv[k]) indivFields.push(k);
        else if (state.unsupported[k] && !probeDue) { /* skip */ }
        else batchFields.push(k);
      });
      var filled = [], empty = [];
      if (batchFields.length) {
        var r = await getFn(batchFields.join(','), { single: false });
        if (r.error) {
          lastError = r.error;
          empty = batchFields.slice();
          /* Router unreachable: stop fast instead of timing out on
             every batch + individual fallback. */
          if ((r.error === 'unreachable' || r.error === 'timeout' ||
               r.error === 'noapp') && !anyData) {
            diag.push(batch.label + ': ব্যর্থ (' + r.error + ')');
            return { data: data, diag: diag, state: state,
                     anyData: anyData, lastError: lastError };
          }
        } else {
          batchFields.forEach(function (k) {
            if (zteFieldFilled(r.data[k])) {
              data[k] = r.data[k]; filled.push(k);
              state.everFilled[k] = true;
              delete state.unsupported[k];
            } else empty.push(k);
          });
        }
      }
      /* Individual fallback: every field the batch left empty gets one
         single-cmd try (first load / probe cycle / batch error).
         Success -> remember as individual-only. Still empty ->
         unsupported until next probe cycle. */
      var needIndiv = indivFields.slice();
      /* v1.5: signal fields that come back empty are retried
         individually IMMEDIATELY (same poll), and any field that has
         worked before this session is always retried at once instead
         of waiting for the 60 s probe cycle. Never-worked fields on
         other batches keep the light probe cycle. */
      var retryNow = [], waitProbe = [];
      empty.forEach(function (k) {
        if (firstLoad || probeDue || lastError || batch.signal ||
            state.everFilled[k]) retryNow.push(k);
        else waitProbe.push(k);
      });
      needIndiv = needIndiv.concat(retryNow);
      empty = waitProbe;
      for (var ii = 0; ii < needIndiv.length; ii++) {
        var key = needIndiv[ii];
        var one = await getFn(key, { single: true });
        if (!one.error && zteFieldFilled(one.data[key])) {
          data[key] = one.data[key];
          filled.push(key + '(একা)');
          state.indiv[key] = true;
          state.everFilled[key] = true;
          delete state.unsupported[key];
        } else {
          if (one.error) lastError = one.error;
          empty.push(key);
          if (!state.indiv[key] && !state.everFilled[key]) state.unsupported[key] = true;
        }
      }
      batch.cmds.forEach(function (k) {
        if (data[k] !== undefined) state.cache[k] = data[k];
      });
      if (filled.length) anyData = true;
      diag.push(batch.label + ': ভরা ' +
        (filled.length ? filled.join(',') : 'নেই') +
        (empty.length ? ' | খালি ' + empty.join(',') : ''));
    }
    if (slowDue) state.lastSlow = now;
    if (probeDue) state.lastProbe = now;
    state.everLoaded = true;
    return { data: data, diag: diag, state: state,
             anyData: anyData, lastError: lastError };
  }
  /* Derive Mbps from session byte counters when realtime_*_thrpt is
     missing: (bytes delta / seconds) -> Mbps string, else null.
     Counter reset (reboot/reconnect) -> null, never negative. */
  function deriveMbps(prevBytes, prevTs, bytes, ts) {
    var pb = num(prevBytes), b = num(bytes);
    if (pb === null || b === null || !prevTs || !ts || ts <= prevTs) return null;
    if (b < pb) return null;
    return formatMbps((b - pb) * 1000 / (ts - prevTs));
  }


  /* ---- v1.5: never-blank last-good cache + fast speed engine ----
     Real-device evidence: sometimes a poll returns SINR/RSRP/RSRQ and
     throughput empty while everything else is fine, so Home showed
     "Signal জানা নেই / -- Mbps" although seconds earlier it had real
     values. Rule now: once a field has been received this session it
     NEVER goes blank again — the last good value stays, with a subtle
     stale note in the UI only when it is >30 s old. */
  var LAST_GOOD_FIELDS = ['networkType','operator','signalBar','rsrp',
    'rsrq','sinr','band','ca','caPcell','caScell','pci','earfcn',
    'cellId','tempC','wanIp','apn','staNum','monthBytes','monthDown',
    'monthUp','sessionBytes','downMbps','upMbps'];
  function applyLastGood(cache, d, now) {
    cache = cache || {};
    var out = {}, staleAge = {};
    Object.keys(d || {}).forEach(function (k) { out[k] = d[k]; });
    LAST_GOOD_FIELDS.forEach(function (k) {
      var v = out[k];
      var empty = (v === null || v === undefined || v === '');
      if (!empty) {
        cache[k] = { value: v, ts: now };
      } else if (cache[k]) {
        out[k] = cache[k].value;
        staleAge[k] = now - cache[k].ts;
      }
    });
    return { data: out, cache: cache, staleAge: staleAge };
  }
  /* Oldest stale age (ms) among the given fields, 0 if none stale. */
  function staleAgeFor(staleAge, fields) {
    var max = 0;
    (fields || []).forEach(function (k) {
      if (staleAge && staleAge[k] > max) max = staleAge[k];
    });
    return max;
  }

  /* Speed display: 1 decimal under 10 Mbps, integer at/above. */
  function formatSpeed(mbps) {
    var n = num(mbps);
    if (n === null) return null;
    if (n < 0) n = 0;
    return n < 10 ? n.toFixed(1) : String(Math.round(n));
  }
  /* One speed sample -> smoothed Mbps. sample:
     {rxBytes, txBytes, rxThrpt, txThrpt} (thrpt = bytes/sec realtime
     fields, bytes = session counters; any may be null).
     Counter-delta over the exact elapsed time is preferred when it is
     available and fresh (dt 0.3-2.5 s): it reflects what actually
     moved, so a download starting shows within 1-2 ticks even when
     realtime_*_thrpt is missing, stale, or stuck at 0. Realtime is
     the fallback (first sample, counter reset/wraparound, long gap).
     Light EMA (alpha 0.5) reacts fast without wild jitter; tiny
     values snap to a true 0.0. State is carried between samples. */
  function speedSample(prev, sample, now) {
    prev = prev || {};
    sample = sample || {};
    var dt = prev.ts ? (now - prev.ts) / 1000 : null;
    function counterMbps(prevBytes, bytes) {
      var pb = num(prevBytes), b = num(bytes);
      if (pb === null || b === null || dt === null) return null;
      /* v1.8: dt cap raised (Huawei page fetch can take a few seconds;
         a counter average over up to 6 s is still honest). */
      if (dt < 0.3 || dt > 6) return null;
      var delta = counterDelta(pb, b, sample.wrap32 ? 32 : 0);
      if (delta === null) return null; /* reset / new session */
      return delta * 8 / dt / 1e6;
    }
    function reconcile(counter, thrptBps) {
      var rt = num(thrptBps);
      var rtMbps = rt === null ? null : rt * 8 / 1e6;
      if (counter !== null) return { mbps: counter, source: 'counter' };
      if (rtMbps !== null) return { mbps: rtMbps, source: 'realtime' };
      return { mbps: null, source: 'none' };
    }
    function smooth(prevEma, raw) {
      if (raw === null) return prevEma === undefined ? null : prevEma;
      var ema = (prevEma === null || prevEma === undefined)
        ? raw : prevEma + 0.5 * (raw - prevEma);
      if (raw === 0 && ema < 0.1) ema = 0;
      return ema;
    }
    var down = reconcile(counterMbps(prev.rxBytes, sample.rxBytes),
                         sample.rxThrpt);
    var up = reconcile(counterMbps(prev.txBytes, sample.txBytes),
                       sample.txThrpt);
    var downEma = smooth(prev.downEma, down.mbps);
    var upEma = smooth(prev.upEma, up.mbps);
    return {
      downMbps: downEma, upMbps: upEma,
      downSource: down.source, upSource: up.source,
      state: {
        rxBytes: num(sample.rxBytes) !== null ? num(sample.rxBytes) : prev.rxBytes,
        txBytes: num(sample.txBytes) !== null ? num(sample.txBytes) : prev.txBytes,
        ts: now, downEma: downEma, upEma: upEma
      }
    };
  }
  /* 1 s speed poll cadence with failure backoff (never hammer). */
  function speedPollDelay(failures) {
    var f = Math.max(0, Math.floor(num(failures) || 0));
    return Math.min(8000, 1000 * Math.pow(2, f));
  }
  function shouldSpeedPoll(opts) {
    opts = opts || {};
    return !opts.hidden && !opts.demo && opts.model === 'zte' &&
      (opts.tab === 'home' || opts.tab === 'signal');
  }
  var SPEED_CMDS = 'realtime_rx_thrpt,realtime_tx_thrpt,' +
    'realtime_rx_bytes,realtime_tx_bytes';
  function parseSpeedSample(d) {
    d = d || {};
    return {
      rxThrpt: firstNum(d, ['realtime_rx_thrpt', 'realtime_rx_throughput']),
      txThrpt: firstNum(d, ['realtime_tx_thrpt', 'realtime_tx_throughput']),
      rxBytes: firstNum(d, ['realtime_rx_bytes', 'total_rx_bytes']),
      txBytes: firstNum(d, ['realtime_tx_bytes', 'total_tx_bytes'])
    };
  }


  /* ---------- Huawei DG8245W2 full support (v1.7) ----------
     DG8245W2 is a DSL/VDSL + GE-WAN dual-band gateway (Huawei DSL CPE
     family); some firmwares also expose ONT/optical pages. Its web UI
     serves .asp pages embedding JS constructor records, e.g.
       new stOpticInfo(domain,transOpticPower,revOpticPower,voltage,
                       temperature,bias)   (/html/status/opticinfo.asp)
     plus var assignments and label/value tables. Parsers below are
     tolerant across firmware variants; unknown shapes degrade to
     "পাওয়া যায়নি", never to invented values. */
  var HUAWEI_PAGES = [
    { key: 'device', paths: ['/index.asp', '/html/ssmp/deviceinfo/deviceinfo.asp', '/html/status/deviceinfo.asp', '/deviceinfo.asp'] },
    { key: 'wan', paths: ['/html/bbsp/wan/wan.asp', '/html/bbsp/waninfo/waninfo.asp', '/html/status/waninfo.asp', '/html/bbsp/waninfo/WanInfo.asp', '/html/status/wan.asp'] },
    { key: 'dsl', paths: ['/html/bbsp/dslinfo/dslinfo.asp', '/html/bbsp/xdslinfo/xdslinfo.asp', '/html/status/dslinfo.asp', '/html/bbsp/xdsl/xdsl.asp', '/html/bbsp/dsl/dsl.asp'] },
    { key: 'optical', paths: ['/html/status/opticinfo.asp', '/html/amp/opticinfo/opticinfo.asp', '/html/ssmp/opticinfo/opticinfo.asp'] },
    { key: 'wifi', paths: ['/html/amp/wlanbasic/WlanBasic.asp', '/html/amp/wlanbasic/wlanbasic.asp', '/html/bbsp/wlanbasic/wlanbasic.asp', '/html/wlan/wlanbasic.asp', '/html/bbsp/wlan/wlan.asp'] },
    { key: 'devices', paths: ['/html/bbsp/userdevinfo/userdevinfo.asp', '/html/status/userdevinfo.asp', '/html/bbsp/dhcpleaseinfo/dhcpleaseinfo.asp', '/html/bbsp/laninfo/userdevinfo.asp'] },
    { key: 'dhcp', paths: ['/html/bbsp/dhcpserver/dhcpserver.asp', '/html/bbsp/laninfo/laninfo.asp', '/html/bbsp/dhcp/dhcp.asp'] },
    { key: 'eth', paths: ['/html/bbsp/ethinfo/ethinfo.asp', '/html/status/ethinfo.asp', '/html/bbsp/eth/eth.asp'] },
    { key: 'traffic', paths: ['/html/bbsp/wanstat/wanstat.asp', '/html/status/traffic.asp', '/html/bbsp/statistics/statistics.asp', '/html/bbsp/wanstat/WanStat.asp'] }
  ];
  function hwSplitArgs(s) {
    var out = [], cur = '', q = null;
    for (var i = 0; i < s.length; i++) {
      var c = s.charAt(i);
      if (q) {
        if (c === '\\' && i + 1 < s.length) { cur += s.charAt(++i); continue; }
        if (c === q) { q = null; continue; }
        cur += c;
      } else if (c === '"' || c === "'") q = c;
      else if (c === ',') { out.push(cur.trim()); cur = ''; }
      else cur += c;
    }
    if (cur.trim() !== '' || out.length) out.push(cur.trim());
    return out;
  }
  function parseHuaweiPage(html) {
    var raw = str(html);
    var records = [], m;
    /* Balanced-paren scan: constructor args may contain nested () in
       quoted strings (firmware variants), which a [^)] regex truncates. */
    var re = /new\s+(st[A-Za-z0-9_]+)\s*\(/g;
    while ((m = re.exec(raw)) !== null) {
      var depth = 1, q = null, start = re.lastIndex, j = start;
      for (; j < raw.length && depth > 0; j++) {
        var c = raw.charAt(j);
        if (q) { if (c === '\\') j++; else if (c === q) q = null; }
        else if (c === '"' || c === "'") q = c;
        else if (c === '(') depth++;
        else if (c === ')') depth--;
      }
      if (depth === 0)
        records.push({ ctor: m[1], args: hwSplitArgs(raw.slice(start, j - 1)) });
      re.lastIndex = Math.max(re.lastIndex, j);
    }
    var vars = {};
    var vre = /(?:var\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|(-?\d+(?:\.\d+)?))\s*;/g;
    while ((m = vre.exec(raw)) !== null) {
      var v = m[2] !== undefined ? m[2] : (m[3] !== undefined ? m[3] : m[4]);
      if (!(m[1] in vars)) vars[m[1]] = v;
    }
    /* Embedded JSON pairs: "WanIP":"1.2.3.4", "RxPower":-17.3 */
    var jre = /"([A-Za-z][A-Za-z0-9_]*)"\s*:\s*(?:"([^"]*)"|(-?\d+(?:\.\d+)?))/g;
    while ((m = jre.exec(raw)) !== null) {
      var jv = m[2] !== undefined ? m[2] : m[3];
      if (!(m[1] in vars)) vars[m[1]] = jv;
    }
    /* XML-ish tags <RxPower>-20.1</RxPower> */
    var xre = /<([A-Za-z][A-Za-z0-9_]*)>([^<]{1,80})<\/\1>/g;
    while ((m = xre.exec(raw)) !== null) if (!(m[1] in vars)) vars[m[1]] = m[2].trim();
    var text = stripHtml(raw);
    var pairs = {};
    var pre = /([A-Za-z][A-Za-z0-9 ()\/\-]{2,40}?)\s*[:：]\s*([^\s][^:]{0,60}?)(?=\s{2,}|$)/g;
    /* label/value table cells in raw HTML */
    var tre = /<t[dh][^>]*>\s*([^<]{2,50}?)\s*<\/t[dh]>\s*<t[dh][^>]*>\s*([^<]{1,80}?)\s*<\/t[dh]>/gi;
    while ((m = tre.exec(raw)) !== null) {
      var k = m[1].replace(/\s+/g, ' ').trim();
      if (k && !(k in pairs)) pairs[k] = m[2].replace(/\s+/g, ' ').trim();
    }
    /* Table rows (cell arrays) for column-table pages such as
       Eth Port Information / user device list. */
    var rows = [], trRe = /<tr[^>]*>([\s\S]*?)<\/tr>/gi, trM;
    while ((trM = trRe.exec(raw)) !== null) {
      var cells = [], cellRe = /<t[dh][^>]*>([\s\S]*?)<\/t[dh]>/gi, cellM;
      while ((cellM = cellRe.exec(trM[1])) !== null)
        cells.push(stripHtml(cellM[1]));
      if (cells.length) rows.push(cells);
    }
    return { records: records, vars: vars, pairs: pairs, text: text,
             rows: rows };
  }
  function hwFind(pages, patterns) {
    /* search vars, then pairs, then record args joined, by key pattern */
    var i, j, k;
    for (i = 0; i < pages.length; i++) {
      var srcs = [pages[i].vars, pages[i].pairs];
      for (j = 0; j < srcs.length; j++)
        for (k in srcs[j])
          for (var p = 0; p < patterns.length; p++)
            if (patterns[p].test(k) && str(srcs[j][k]) && str(srcs[j][k]) !== '--')
              return str(srcs[j][k]);
    }
    return null;
  }
  function hwRecords(pages, ctorRe) {
    var out = [];
    pages.forEach(function (pg) {
      pg.records.forEach(function (r) { if (ctorRe.test(r.ctor)) out.push(r); });
    });
    return out;
  }
  function hwIpIn(args) {
    for (var i = 0; i < args.length; i++) {
      var m = str(args[i]).match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
      if (m && m[0] !== '0.0.0.0' && m[0] !== '255.255.255.0') return m[0];
    }
    return null;
  }
  function hwMacIn(args) {
    for (var i = 0; i < args.length; i++) {
      var m = str(args[i]).match(/\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/);
      if (m) return m[0].toUpperCase().replace(/-/g, ':');
    }
    return null;
  }
  function opticalHealth(rx) {
    var n = num(rx);
    if (n === null) return { label: 'জানা নেই', cls: 'q-unknown', pct: null };
    /* GPON reference window about -27..-3 dBm (Huawei optical page) */
    var pct = Math.max(0, Math.min(100, Math.round((n + 30) / 25 * 100)));
    if (n >= -8) return { label: 'খুব শক্তিশালী', cls: 'q-mid', pct: pct };
    if (n >= -22) return { label: 'ভালো', cls: 'q-good', pct: pct };
    if (n >= -25) return { label: 'মোটামুটি', cls: 'q-mid', pct: pct };
    if (n >= -27) return { label: 'দুর্বল', cls: 'q-bad', pct: pct };
    return { label: 'খুব দুর্বল — ISP-কে জানান', cls: 'q-bad', pct: pct };
  }
  function dslHealth(snrDb) {
    var n = num(snrDb);
    if (n === null) return { label: 'জানা নেই', cls: 'q-unknown', pct: null };
    var pct = Math.max(0, Math.min(100, Math.round(n / 30 * 100)));
    if (n >= 12) return { label: 'ভালো', cls: 'q-good', pct: pct };
    if (n >= 8) return { label: 'মোটামুটি', cls: 'q-mid', pct: pct };
    if (n >= 6) return { label: 'দুর্বল', cls: 'q-bad', pct: pct };
    return { label: 'খুব দুর্বল — লাইন দেখুন', cls: 'q-bad', pct: pct };
  }
  function parseHuaweiPages(pageMap) {
    var pages = [];
    Object.keys(pageMap || {}).forEach(function (k) {
      if (pageMap[k]) pages.push(parseHuaweiPage(pageMap[k]));
    });
    var info = { device: {}, optical: null, dsl: {}, wan: [], wifi: [],
      devices: [], dhcp: {}, eth: [], traffic: {}, keysFound: [] };
    info.device = {
      model: hwFind(pages, [/device\s*type/i, /product\s*class/i, /model/i]),
      description: hwFind(pages, [/description/i]),
      firmware: hwFind(pages, [/software\s*version/i, /firmware/i, /swversion/i]),
      hardware: hwFind(pages, [/hardware\s*version/i, /hwversion/i]),
      serial: hwFind(pages, [/ontsn/i, /serial/i]),
      mac: hwFind(pages, [/^mac/i, /mac\s*address/i]),
      uptime: hwFind(pages, [/up\s*time/i, /runtime/i]),
      cpu: hwFind(pages, [/cpu/i]),
      memory: hwFind(pages, [/memory/i]),
      ontStatus: hwFind(pages, [/registration\s*status/i, /ont\s*status/i, /pon\s*status/i]),
      systemTime: hwFind(pages, [/system\s*time/i])
    };
    var optRec = hwRecords(pages, /optic/i)[0];
    if (optRec && optRec.args.length >= 3) {
      info.optical = { tx: num(optRec.args[1]), rx: num(optRec.args[2]),
        voltage: num(optRec.args[3]), tempC: num(optRec.args[4]),
        bias: num(optRec.args[5]) };
    } else {
      var rx = hwFind(pages, [/rx.*power/i, /received.*power/i, /rev.*optic/i]);
      var tx = hwFind(pages, [/tx.*power/i, /trans.*power/i]);
      if (rx !== null || tx !== null)
        info.optical = { tx: num(tx), rx: num(rx), voltage: null,
          tempC: num(hwFind(pages, [/working\s*temperature/i, /temperature/i])), bias: null };
    }
    info.dsl = {
      status: hwFind(pages, [/dsl.*status/i, /line\s*status/i, /xdsl.*state/i]),
      mode: hwFind(pages, [/dsl.*mode/i, /xdsl.*mode/i, /modulation/i, /profile/i]),
      downRate: hwFind(pages, [/down.*(rate|speed|sync)/i, /actual.*down/i]),
      upRate: hwFind(pages, [/up.*(rate|speed|sync)/i, /actual.*up/i]),
      snrDown: num(hwFind(pages, [/snr.*down/i, /noise.*margin.*down/i, /^snr/i])),
      snrUp: num(hwFind(pages, [/snr.*up/i, /noise.*margin.*up/i])),
      attenDown: num(hwFind(pages, [/attenuation.*down/i, /line\s*attenuation/i])),
      attenUp: num(hwFind(pages, [/attenuation.*up/i]))
    };
    hwRecords(pages, /wan/i).forEach(function (r) {
      var joined = r.args.join(' ');
      var name = null;
      r.args.forEach(function (a) {
        if (!name && /(INTERNET|TR069|VOICE|IPTV|MANAGEMENT|_R_|_B_)/i.test(a) && a.length < 60) name = a;
      });
      var ip = hwIpIn(r.args);
      if (!name && !ip) return;
      info.wan.push({ name: name, ip: ip,
        status: /connected/i.test(joined) ? 'Connected'
          : /connecting/i.test(joined) ? 'Connecting'
          : /disconnected|offline/i.test(joined) ? 'Disconnected' : null,
        type: /pppoe/i.test(joined) ? 'PPPoE' : /ipoe|dhcp/i.test(joined) ? 'IPoE/DHCP'
          : /static/i.test(joined) ? 'Static' : null,
        vlan: (joined.match(/VID[_ ]?(\d+)/i) || [])[1] || null,
        port: (joined.match(/\bLAN\s*([1-4])\b/i)
          ? 'LAN' + joined.match(/\bLAN\s*([1-4])\b/i)[1]
          : (joined.match(/\beth\s*([0-3])\b/i)
            ? 'LAN' + (parseInt(joined.match(/\beth\s*([0-3])\b/i)[1], 10) + 1)
            : null)) });
    });
    if (!info.wan.length) {
      var wanIp = hwFind(pages, [/wan.*ip/i, /public\s*ip/i, /external\s*ip/i]);
      if (wanIp) info.wan.push({ name: 'WAN', ip: (wanIp.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/) || [])[0] || null,
        status: null, type: null, vlan: null });
    }
    info.wanGateway = hwFind(pages, [/gateway/i]);
    info.dns = [hwFind(pages, [/primary\s*dns/i, /dns\s*1/i, /^dns$/i]),
                hwFind(pages, [/secondary\s*dns/i, /dns\s*2/i])].filter(Boolean);
    hwRecords(pages, /wlan|ssid|accesspoint/i).forEach(function (r) {
      var ssid = null;
      r.args.forEach(function (a) {
        if (!ssid && /^[A-Za-z0-9][A-Za-z0-9 _\-]{1,31}$/.test(a) &&
            !/internetgatewaydevice/i.test(a) && !/^(true|false|enable|disable)$/i.test(a)) ssid = a;
      });
      if (!ssid || info.wifi.some(function (w) { return w.ssid === ssid; })) return;
      var joined = r.args.join(' ');
      info.wifi.push({ ssid: ssid,
        band: /5\s*G|11ac|802\.11a/i.test(joined) ? '5 GHz' : '2.4 GHz',
        auth: (joined.match(/WPA[23]?(?:PSK)?|WEP|OPEN/i) || [])[0] || null,
        channel: (joined.match(/channel[^0-9]{0,6}(\d{1,3})/i) || [])[1] || null,
        on: !/disable|\"0\"/i.test(joined), stations: null, wifiPassword: '' });
    });
    if (!info.wifi.length) {
      var legacy = parseHuaweiInfo(pages.map(function (p) { return p.text; }).join(' '));
      legacy.ssids.forEach(function (s) {
        info.wifi.push({ ssid: s, band: '', auth: null, channel: null,
          on: true, stations: null, wifiPassword: '' });
      });
    }
    var seenMac = {};
    pages.forEach(function (pg) {
      pg.records.forEach(function (r) {
        var mac = hwMacIn(r.args), ip = hwIpIn(r.args);
        if (!mac || !ip || seenMac[mac]) return;
        if (/optic|wan|wlan/i.test(r.ctor)) return;
        seenMac[mac] = 1;
        var name = null;
        r.args.forEach(function (a) {
          if (!name && /^[A-Za-z0-9][A-Za-z0-9 _\-\.]{1,40}$/.test(a) &&
              a !== ip && a.toUpperCase() !== mac &&
              !/internetgatewaydevice|ethernet|wireless|online|offline/i.test(a)) name = a;
        });
        var joined = r.args.join(' ');
        info.devices.push({ name: name, ip: ip, mac: mac, connectSec: null,
          type: /wlan|wifi|wireless|ssid/i.test(joined) ? 'Wi-Fi'
            : /eth|lan/i.test(joined) ? 'LAN cable' : null,
          online: !/offline/i.test(joined) });
      });
    });
    info.dhcp = {
      poolStart: hwFind(pages, [/start.*ip/i, /pool.*start/i, /min.*address/i]),
      poolEnd: hwFind(pages, [/end.*ip/i, /pool.*end/i, /max.*address/i]),
      lease: hwFind(pages, [/lease/i]),
      lanIp: hwFind(pages, [/lan.*ip/i, /ip\s*address.*lan/i]) || '192.168.1.1'
    };
    /* Eth Port Information (ethinfo.asp): per port Mode (Full/Half
       duplex), Speed (10/100/1000 Mbit/s), Link Up/Down, RX/TX bytes
       + packets. Down ports show '--' for mode/speed. */
    hwRecords(pages, /eth|lanport/i).forEach(function (r) {
      var joined = r.args.join(' ');
      var speedM = joined.match(/(10|100|1000)\s*(Mbit\/s|Mbps|M|Gbps)/i);
      var speed = speedM ? (speedM[1] === '1000' ? '1 Gbps' : speedM[1] + ' Mbps') : null;
      var duplex = /full/i.test(joined) ? 'Full Duplex'
        : /half/i.test(joined) ? 'Half Duplex' : null;
      var up = /\bup\b|connected/i.test(joined) && !/\bdown\b|disconnected/i.test(joined);
      /* Counter tail is RX bytes, RX packets, TX bytes, TX packets. */
      var tail = r.args.slice(-4).map(num);
      var hasTail = tail.length === 4 && tail.every(function (n) { return n !== null; }) &&
        /up|down/i.test(joined);
      var nums = r.args.map(num).filter(function (n) { return n !== null && n > 100000; });
      info.eth.push({ name: (joined.match(/LAN\s*\d|GE\s*\d|eth\d|port\s*\d/i) || ['LAN'])[0]
          .replace(/\s+/g, '').toUpperCase().replace(/^PORT/, 'LAN'),
        up: up, speed: up ? speed : null, duplex: up ? duplex : null,
        rxBytes: hasTail ? tail[0] : (nums.length ? nums[0] : null),
        rxPackets: hasTail ? tail[1] : null,
        txBytes: hasTail ? tail[2] : (nums.length > 1 ? nums[1] : null),
        txPackets: hasTail ? tail[3] : null,
        wan: /wan|internet|pppoe/i.test(joined) });
    });
    /* Column-table pages (no JS records): Eth Port Information,
       device list, WAN list, Wi-Fi list rendered as <tr> rows. */
    pages.forEach(function (pg) {
      parseEthPortTable(pg.rows).forEach(function (e) {
        if (!info.eth.some(function (x) { return x.name === e.name; }))
          info.eth.push(e);
      });
      (pg.rows || []).forEach(function (cells) {
        var joined = cells.join(' ');
        var macM = joined.match(/\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/);
        var ipM = joined.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
        if (macM && ipM && !seenMac[macM[0].toUpperCase()]) {
          var mac = macM[0].toUpperCase().replace(/-/g, ':');
          seenMac[mac] = 1;
          var name = cells.filter(function (c) {
            return /^[A-Za-z0-9][A-Za-z0-9 _\-\.]{1,40}$/.test(c) &&
              c !== ipM[0] && c.toUpperCase() !== mac &&
              !/host|name|mac|ip|interface|online|offline|ethernet|wireless/i.test(c);
          })[0] || null;
          info.devices.push({ name: name, ip: ipM[0], mac: mac,
            connectSec: null,
            type: /wlan|wifi|wireless|ssid/i.test(joined) ? 'Wi-Fi'
              : /eth|lan/i.test(joined) ? 'LAN cable' : null,
            online: !/offline/i.test(joined) });
        }
        if (!macM && ipM && /pppoe|ipoe|dhcp|internet|wan/i.test(joined) &&
            ipM[0] !== '0.0.0.0' &&
            !info.wan.some(function (w) { return w.ip === ipM[0]; })) {
          var portM = joined.match(/\bLAN\s*([1-4])\b/i);
          info.wan.push({ name: (joined.match(/[A-Za-z0-9_]*INTERNET[A-Za-z0-9_]*/i) || ['WAN'])[0],
            ip: ipM[0],
            status: /connected/i.test(joined) && !/disconnected/i.test(joined)
              ? 'Connected' : null,
            type: /pppoe/i.test(joined) ? 'PPPoE'
              : /ipoe|dhcp/i.test(joined) ? 'IPoE/DHCP' : null,
            vlan: (joined.match(/VID[_ ]?(\d+)/i) || [])[1] || null,
            port: portM ? 'LAN' + portM[1] : null });
        }
      });
    });
    /* Mark the PPPoE/WAN-bound LAN port for the 🌐 badge. */
    info.wan.forEach(function (w) {
      if (w.port) info.eth.forEach(function (e) {
        if (e.name === w.port) e.wan = true;
      });
    });
    var rxB = hwFind(pages, [/bytes\s*received/i, /rx\s*bytes/i, /total.*received/i, /down.*bytes/i, /receive.*bytes/i]);
    var txB = hwFind(pages, [/bytes\s*sent/i, /tx\s*bytes/i, /total.*sent/i, /up.*bytes/i, /send.*bytes/i]);
    info.traffic = { rxBytes: num(rxB), txBytes: num(txB) };
    if (info.traffic.rxBytes === null || info.traffic.txBytes === null) {
      /* stWanStat-style records: two large counters among the args */
      hwRecords(pages, /stat|traffic|counter/i).forEach(function (r) {
        var big = r.args.map(num).filter(function (n) { return n !== null && n > 100000; });
        if (big.length >= 2 && info.traffic.rxBytes === null) {
          info.traffic.rxBytes = Math.max(big[0], big[1]);
          info.traffic.txBytes = Math.min(big[0], big[1]);
        }
      });
    }
    pages.forEach(function (pg) {
      Object.keys(pg.vars).forEach(function (k) {
        if (info.keysFound.indexOf(k) < 0 && info.keysFound.length < 40) info.keysFound.push(k);
      });
      pg.records.forEach(function (r) {
        if (info.keysFound.indexOf(r.ctor) < 0 && info.keysFound.length < 40) info.keysFound.push(r.ctor);
      });
    });
    info.online = info.wan.some(function (w) { return w.status === 'Connected' || w.ip; }) ||
      /online/i.test(info.device.ontStatus || '') || pages.length > 0;
    return info;
  }
  /* v1.8-local: what did a Huawei page actually return? Safe for
     diagnostics: format + key/ctor NAMES only, never values. */
  function classifyHuaweiPage(body) {
    var raw = str(body);
    if (!raw.trim()) return 'empty';
    var hasData = /new\s+st[A-Za-z0-9_]+\s*\(/.test(raw);
    if (!hasData && /login\.asp|GetRandCount|UserName|PassWord|login\.cgi/i.test(raw))
      return 'login-page';
    if (hasData) return 'js-record';
    if (/^\s*[[{]/.test(raw) || /"[A-Za-z][A-Za-z0-9_]*"\s*:/.test(raw)) return 'json';
    if (/<\?xml|<[A-Za-z][A-Za-z0-9_]*>[^<]+<\//.test(raw) && !/<html/i.test(raw)) return 'xml';
    if (/<frameset|<frame\s/i.test(raw)) return 'html-shell';
    if (/<t[dh][^>]*>/i.test(raw)) return 'table';
    if (/<html/i.test(raw)) return 'html';
    return 'unknown';
  }
  function huaweiPageDiag(key, path, r) {
    r = r || {};
    if (r.error) return key + ' ' + path + ': ' + r.error;
    var body = str(r.body);
    var fmt = classifyHuaweiPage(body);
    var bytes = (r.meta && r.meta.bodyBytes) || body.length;
    var bucket = bytes === 0 ? '0B' : bytes < 1024 ? '<1KB'
      : bytes < 10240 ? '1-10KB' : bytes < 51200 ? '10-50KB' : '>50KB';
    var names = [];
    if (fmt === 'js-record' || fmt === 'json' || fmt === 'xml' || fmt === 'table') {
      var pg = parseHuaweiPage(body);
      pg.records.forEach(function (rec) {
        if (names.indexOf(rec.ctor) < 0 && names.length < 8) names.push(rec.ctor);
      });
      Object.keys(pg.vars).forEach(function (k) {
        if (names.indexOf(k) < 0 && names.length < 8) names.push(k);
      });
    }
    var redir = (r.meta && r.meta.redirects && r.meta.redirects.length)
      ? ' redirect:' + r.meta.redirects.join('>') : '';
    return key + ' ' + path + ': HTTP ' + (r.status || 0) + ' ' + bucket +
      ' format:' + fmt + (names.length ? ' keys:' + names.join(',') : '') + redir;
  }
  /* Honest Huawei hero state: no optical/DSL health and no WAN data
     means NO percentage — never a fake 100%. */
  function huaweiCardState(info, d) {
    info = info || {}; d = d || {};
    if (info.optical && info.optical.rx !== null && info.optical.rx !== undefined) {
      var oh = opticalHealth(info.optical.rx);
      return { pct: oh.pct, cls: oh.cls, quality: 'Fiber signal ' + oh.label, kind: 'optical' };
    }
    if ((info.dsl && (info.dsl.snrDown !== null && info.dsl.snrDown !== undefined)) ||
        (info.dsl && info.dsl.downRate)) {
      var dh = dslHealth(info.dsl.snrDown);
      return { pct: dh.pct, cls: dh.cls, quality: 'DSL line ' + dh.label, kind: 'dsl' };
    }
    var hasWan = !!(d.wanIp || (info.wan && info.wan.length) ||
      (info.devices && info.devices.length));
    if (hasWan)
      return { pct: null, cls: 'q-mid', quality: 'Internet চালু আছে', kind: 'wan' };
    return { pct: null, cls: 'q-unknown', quality: 'তথ্য পাওয়া যায়নি', kind: 'none' };
  }
  /* CSRF token embedded in Huawei config pages (input id/name onttoken). */
  function parseHuaweiToken(html) {
    var s = str(html), m;
    m = s.match(/onttoken[^>]*value\s*=\s*["']([^"']+)["']/i) ||
        s.match(/value\s*=\s*["']([^"']+)["'][^>]*onttoken/i) ||
        s.match(/getValue\(['"]onttoken['"]\)[^<]{0,40}?["']([A-Za-z0-9_\-]{8,})["']/i);
    return m ? m[1] : null;
  }
  /* Documented Huawei CPE reboot: POST set.cgi ResetBoard + token
     (community-documented from the router's own reset page JS). */
  function huaweiRebootRequest(token, requestFile) {
    return {
      path: '/html/ssmp/devmanage/set.cgi?x=' +
        'InternetGatewayDevice.X_HW_DEBUG.SMP.DM.ResetBoard' +
        '&RequestFile=' + (requestFile || 'html/ssmp/devmanage/devicereset.asp'),
      body: 'x.X_HW_Token=' + encodeURIComponent(str(token))
    };
  }
  var HUAWEI_REBOOT_PAGES = ['/html/ssmp/devmanage/devicereset.asp',
    '/html/ssmp/devmanage/cmccdevicereset.asp',
    '/html/management/reset.asp', '/html/ssmp/restart/restart.asp'];


  /* ---------- v1.8: Huawei data fix, ports, UPnP, Speed Test ---------- */

  /* Byte-counter delta with optional 32-bit wrap (UPnP counters).
     Reset (small drop) -> null; wrap only when previous was near the
     32-bit ceiling and the wrapped delta is plausible. */
  function counterDelta(prev, cur, wrapBits) {
    var pb = num(prev), b = num(cur);
    if (pb === null || b === null) return null;
    if (b >= pb) return b - pb;
    if (wrapBits === 32 && pb > 4294967296 - 500000000) {
      var d = (4294967296 - pb) + b;
      if (d >= 0 && d < 2000000000) return d;
    }
    return null;
  }
  function counterDeltaMbps(prev, cur, dtSec, wrapBits) {
    var d = counterDelta(prev, cur, wrapBits), dt = num(dtSec);
    if (d === null || !dt || dt <= 0) return null;
    return d * 8 / dt / 1e6;
  }

  /* Eth Port Information column table:
     Port | Mode | Speed | Link | RX Bytes | RX Packets | TX Bytes | TX Packets
     (header wording/order varies; data rows are matched by shape).
     Accepts raw HTML or pre-parsed rows from parseHuaweiPage. */
  function parseEthPortTable(input) {
    var rows = Array.isArray(input) ? input
      : (parseHuaweiPage(str(input)).rows || []);
    var out = [];
    rows.forEach(function (cells) {
      if (!cells || cells.length < 3) return;
      var joined = cells.join(' ');
      var nameM = joined.match(/\b(?:LAN|GE|Port|eth)\s*([1-4])\b/i);
      if (!nameM) return;
      if (/^port$/i.test(str(cells[0])) && /mode|speed|link/i.test(joined)) return;
      var linkM = joined.match(/\b(Up|Down|Connected|Disconnected)\b/i);
      if (!linkM && !/full|half/i.test(joined)) return;
      var up = /^(up|connected)$/i.test(linkM ? linkM[1] : '');
      var speedM = joined.match(/(10|100|1000)\s*(?:Mbit\/s|Mbps|M\b|Gbps)/i) ||
        joined.match(/\b(1000|100|10)\b/);
      var speed = null;
      if (up && speedM) speed = speedM[1] === '1000' ? '1 Gbps' : speedM[1] + ' Mbps';
      var duplex = !up ? null : /full/i.test(joined) ? 'Full Duplex'
        : /half/i.test(joined) ? 'Half Duplex' : null;
      var nums = cells.map(function (c) {
        var t = str(c).replace(/,/g, '');
        return /^\d+$/.test(t) ? num(t) : null;
      }).filter(function (n) { return n !== null; });
      /* Drop the port number / speed value from the counter tail. */
      var counters = nums.filter(function (n, i) {
        return !(i === 0 && n >= 1 && n <= 4);
      });
      if (counters.length > 4 && speedM &&
          counters[0] === num(speedM[1])) counters = counters.slice(1);
      var tail = counters.slice(-4);
      out.push({ name: 'LAN' + nameM[1], up: up, speed: speed,
        duplex: duplex,
        rxBytes: tail.length >= 1 ? tail[0] : null,
        rxPackets: tail.length >= 2 ? tail[1] : null,
        txBytes: tail.length >= 3 ? tail[2] : null,
        txPackets: tail.length >= 4 ? tail[3] : null,
        wan: /wan|internet|pppoe/i.test(joined) });
    });
    return out;
  }

  /* Is this response actually data (not a login page / HTML shell /
     menu frame)? v1.7 accepted the first HTTP 200, so a shell page
     shadowed every real fallback path. */
  function huaweiAcceptPage(body) {
    var fmt = classifyHuaweiPage(body);
    if (fmt === 'empty' || fmt === 'login-page' || fmt === 'html-shell' ||
        fmt === 'unknown') return false;
    var pg = parseHuaweiPage(body);
    if (pg.records.length) return true;
    if (parseEthPortTable(pg.rows).length) return true;
    var varKeys = Object.keys(pg.vars).filter(function (k) {
      return str(pg.vars[k]) !== '';
    });
    if ((fmt === 'json' || fmt === 'xml') && varKeys.length) return true;
    if (fmt === 'table' && Object.keys(pg.pairs).length >= 2) return true;
    /* Plain HTML only counts with real data markers + a value. */
    if (/(rx|tx)\s*power|wan\s*ip|eth\s*port|device\s*type|software\s*version|ssid|dsl\s*(status|mode)|bytes\s*(received|sent)/i.test(pg.text) &&
        /(-?\d+(\.\d+)?\s*dBm|\b(?:\d{1,3}\.){3}\d{1,3}\b)/.test(pg.text))
      return true;
    return false;
  }

  /* Discover real page paths from the router menu/index links.
     Only same-router .asp paths; login/logout/set/reset excluded. */
  function extractHuaweiLinks(html, basePath) {
    var raw = str(html), out = [], seen = {}, m;
    var re = /(?:href|src|action)\s*=\s*["']([^"']+)["']|["'](\/?html\/[A-Za-z0-9_\-\/]+\.asp)["']/gi;
    var baseDir = str(basePath).replace(/[^\/]*$/, '');
    while ((m = re.exec(raw)) !== null) {
      var href = str(m[1] || m[2]);
      if (!href || /^(javascript:|#|mailto:)/i.test(href)) continue;
      href = href.split('#')[0].split('?')[0];
      if (/:\/\//.test(href)) {
        var slash = href.indexOf('/', href.indexOf('://') + 3);
        href = slash >= 0 ? href.slice(slash) : '/';
      }
      if (!/\.asp$/i.test(href)) continue;
      if (href.charAt(0) !== '/') href = (baseDir || '/') + href;
      href = href.replace(/\/\.\//g, '/').replace(/\/[^\/]+\/\.\.\//g, '/');
      if (/login|logout|set\.cgi|reset|reboot/i.test(href)) continue;
      if (!seen[href]) { seen[href] = 1; out.push(href); }
    }
    return out;
  }
  var HUAWEI_LINK_HINTS = {
    device: /deviceinfo|devinfo|systeminfo/i,
    wan: /waninfo|wan\.asp|wanstat/i,
    dsl: /dslinfo|xdsl/i,
    optical: /optic/i,
    wifi: /wlanbasic|wlan\.asp|wifi/i,
    devices: /userdevinfo|dhcplease|userdevice/i,
    dhcp: /dhcpserver|laninfo/i,
    eth: /ethinfo|ethport|eth\.asp/i,
    traffic: /wanstat|traffic|statistics/i
  };
  function huaweiDiscoveredPaths(links, key) {
    var hint = HUAWEI_LINK_HINTS[key];
    if (!hint) return [];
    return (links || []).filter(function (p) { return hint.test(p); });
  }
  /* All/mostly login pages + no data = session expired. */
  function huaweiSessionExpired(formats) {
    if (!formats || !formats.length) return false;
    var login = formats.filter(function (f) { return f === 'login-page'; }).length;
    return login >= 2 && login >= Math.ceil(formats.length / 2);
  }

  /* UPnP WANCommonInterfaceConfig (backup speed source, no login).
     SOAP bodies + response parsers; native side does SSDP + HTTP and
     only ever talks to the user-entered router host. */
  function upnpSoapRequest(action) {
    var a = action === 'GetTotalBytesSent' ? 'GetTotalBytesSent'
      : 'GetTotalBytesReceived';
    return '<?xml version="1.0" encoding="utf-8"?>' +
      '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" ' +
      's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">' +
      '<s:Body><u:' + a + ' xmlns:u=' +
      '"urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1">' +
      '</u:' + a + '></s:Body></s:Envelope>';
  }
  function parseUpnpCounters(xml) {
    var s = str(xml);
    var rx = s.match(/NewTotalBytesReceived>\s*(\d+)/);
    var tx = s.match(/NewTotalBytesSent>\s*(\d+)/);
    return { rxBytes: rx ? num(rx[1]) : null,
             txBytes: tx ? num(tx[1]) : null };
  }
  function parseUpnpControlUrl(xml) {
    var s = str(xml);
    var blocks = s.match(/<service>[\s\S]*?<\/service>/gi) || [];
    for (var i = 0; i < blocks.length; i++) {
      if (/WANCommonInterfaceConfig/i.test(blocks[i])) {
        var m = blocks[i].match(/<controlURL>\s*([^<]+?)\s*<\/controlURL>/i);
        if (m) return m[1];
      }
    }
    return null;
  }

  /* ZTE MC801A port mode display (view-only: no documented reversible
     goform write was found, so the app must NOT fake a mode change).
     d = parseZteDashboard output (or raw-ish object). */
  function ztePortInfo(d) {
    d = d || {};
    var modeRaw = str(d.opmsWanMode).toLowerCase();
    var autoRaw = str(d.opmsWanAutoMode).toLowerCase();
    var pppoeOn = /connected/i.test(str(d.pppoeStatus)) &&
      !/disconnected/i.test(str(d.pppoeStatus));
    var dhcpOn = /connected/i.test(str(d.dhcpWanStatus)) &&
      !/disconnected/i.test(str(d.dhcpWanStatus));
    var staticOn = /connected/i.test(str(d.staticWanStatus)) &&
      !/disconnected/i.test(str(d.staticWanStatus));
    var cableActive = pppoeOn || dhcpOn || staticOn;
    var mode = 'unknown', modeLabel = 'জানা নেই';
    if (/bridge/.test(modeRaw)) { mode = 'bridge'; modeLabel = 'Bridge mode'; }
    else if (/pppoe|dhcp|static|cable|eth|wan/.test(modeRaw) && !/auto/.test(modeRaw)) {
      mode = 'cable'; modeLabel = 'Cable Broadband (Port 1 = WAN)';
    } else if (/wireless|lte|5g|mobile|sim|cellular/.test(modeRaw)) {
      mode = 'wireless'; modeLabel = 'Wireless Broadband (SIM internet)';
    } else if (/auto/.test(modeRaw) || /auto|1|true|enable/.test(autoRaw)) {
      if (cableActive) { mode = 'cable'; modeLabel = 'Auto — এখন Cable (Port 1 = WAN)'; }
      else { mode = 'wireless'; modeLabel = 'Auto — এখন Wireless (SIM internet)'; }
    } else if (cableActive) {
      mode = 'cable'; modeLabel = 'Cable Broadband (Port 1 = WAN)';
    }
    var wanKind = pppoeOn ? 'PPPoE' : dhcpOn ? 'DHCP' : staticOn ? 'Static IP' : null;
    var ports;
    if (mode === 'cable') {
      ports = [
        { name: 'Port 1 (LAN1)', role: 'WAN', badge: '🌐 WAN — Internet আসছে',
          connected: cableActive ? true : null,
          meta: wanKind ? ('Internet এই port দিয়ে আসছে (' + wanKind + ')')
                        : 'বাইরের internet এই port দিয়ে আসার কথা' },
        { name: 'Port 2 (LAN2)', role: 'LAN', badge: 'LAN — ঘরের device',
          connected: null, meta: 'PC / অন্য router লাগানো যাবে' }
      ];
    } else if (mode === 'bridge') {
      ports = [
        { name: 'Port 1 (LAN1)', role: 'Bridge', badge: '🌐 Bridge — সরাসরি IP',
          connected: null, meta: 'এই port-এর device সরাসরি বাইরের IP পায়' },
        { name: 'Port 2 (LAN2)', role: 'LAN', badge: 'LAN — শুধু router page',
          connected: null, meta: 'এই port/Wi-Fi-তে internet থাকবে না' }
      ];
    } else if (mode === 'wireless') {
      ports = [
        { name: 'Port 1 (LAN1)', role: 'LAN', badge: 'LAN — ঘরের device',
          connected: null, meta: 'Internet আসছে SIM থেকে' },
        { name: 'Port 2 (LAN2)', role: 'LAN', badge: 'LAN — ঘরের device',
          connected: null, meta: 'PC / অন্য router লাগানো যাবে' }
      ];
    } else {
      ports = [
        { name: 'Port 1 (LAN1)', role: null, badge: null, connected: null,
          meta: 'তথ্য পাওয়া যায়নি' },
        { name: 'Port 2 (LAN2)', role: null, badge: null, connected: null,
          meta: 'তথ্য পাওয়া যায়নি' }
      ];
    }
    return { mode: mode, modeLabel: modeLabel, ports: ports,
             cableActive: cableActive, wanKind: wanKind, writable: false };
  }

  /* Huawei port cards: DSL (if any) + LAN1-4 always shown; unknown
     ports are honest "তথ্য পাওয়া যায়নি", never invented Connected. */
  function huaweiPortCards(info) {
    info = info || {};
    var cards = [];
    if (info.dsl && (info.dsl.status || info.dsl.downRate || info.dsl.snrDown !== null && info.dsl.snrDown !== undefined)) {
      var dslUp = /up|showtime|connected|sync/i.test(str(info.dsl.status)) ||
        !!info.dsl.downRate;
      cards.push({ name: 'DSL / WAN port', up: dslUp,
        speed: info.dsl.downRate || null, duplex: null,
        meta: dslUp ? 'Line signal আছে' : 'Line signal নেই',
        wan: false });
    }
    var byName = {};
    (info.eth || []).forEach(function (e) { byName[e.name] = e; });
    var anyEth = (info.eth || []).length > 0;
    for (var i = 1; i <= 4; i++) {
      var e = byName['LAN' + i];
      if (e) {
        cards.push({ name: 'LAN' + i, up: !!e.up, speed: e.speed || null,
          duplex: e.duplex || null, wan: !!e.wan,
          meta: e.wan ? 'Internet এই port দিয়েই আসছে'
            : e.up ? 'Device লাগানো আছে' : 'কিছু লাগানো নেই' });
      } else {
        cards.push({ name: 'LAN' + i, up: null, speed: null, duplex: null,
          wan: false, meta: anyEth ? 'তথ্য পাওয়া যায়নি' : 'তথ্য পাওয়া যায়নি' });
      }
    }
    return cards;
  }

  /* ---- Speed Test (v1.8) ----
     Only speed-test traffic leaves the LAN: fixed public endpoints,
     no router password / personal data is ever sent. */
  var SPEED_SERVERS = [
    { id: 'cf-auto', name: 'Cloudflare — Auto (কাছের server)', kind: 'cloudflare',
      base: 'https://speed.cloudflare.com' },
    { id: 'cf-dhaka', name: 'Cloudflare — Dhaka (কাছের)', kind: 'cloudflare',
      base: 'https://speed.cloudflare.com' },
    { id: 'ls-bangalore', name: 'LibreSpeed — Bangalore, India', kind: 'librespeed',
      base: 'https://in1.backend.librespeed.org', dl: 'garbage.php',
      ul: 'empty.php', ping: 'empty.php' },
    { id: 'ls-singapore', name: 'LibreSpeed — Singapore', kind: 'librespeed',
      base: 'https://speedtest.dsgroupmedia.com', dl: 'backend/garbage.php',
      ul: 'backend/empty.php', ping: 'backend/empty.php' },
    { id: 'ls-frankfurt', name: 'LibreSpeed — Frankfurt, Germany', kind: 'librespeed',
      base: 'https://fra.speedtest.clouvider.net/backend', dl: 'garbage.php',
      ul: 'empty.php', ping: 'empty.php' }
  ];
  function speedTestPlan(mode) {
    /* Data caps: light ~30 MB total, full ~100 MB total. */
    if (mode === 'full')
      return { mode: 'full', capBytes: 100 * 1000 * 1000,
               downBytes: 65 * 1000 * 1000, upBytes: 35 * 1000 * 1000,
               connections: 6, warmupMs: 1200, minMs: 6000, maxMs: 15000 };
    return { mode: 'light', capBytes: 30 * 1000 * 1000,
             downBytes: 20 * 1000 * 1000, upBytes: 10 * 1000 * 1000,
             connections: 4, warmupMs: 1000, minMs: 4000, maxMs: 10000 };
  }
  function median(values) {
    var v = (values || []).filter(function (x) { return num(x) !== null; })
      .map(num).sort(function (a, b) { return a - b; });
    if (!v.length) return null;
    var mid = Math.floor(v.length / 2);
    return v.length % 2 ? v[mid] : (v[mid - 1] + v[mid]) / 2;
  }
  function mbpsFromBytes(bytes, seconds) {
    var b = num(bytes), s = num(seconds);
    if (b === null || !s || s <= 0) return null;
    return b * 8 / s / 1e6;
  }
  /* Cumulative samples [{t:ms, bytes}] -> Mbps with warmup excluded. */
  function speedFromSamples(samples, warmupMs) {
    var pts = (samples || []).filter(function (p) {
      return p && num(p.t) !== null && num(p.bytes) !== null;
    }).sort(function (a, b) { return a.t - b.t; });
    if (pts.length < 2) return null;
    var t0 = pts[0].t + (warmupMs || 0);
    var start = null, end = pts[pts.length - 1];
    for (var i = 0; i < pts.length; i++)
      if (pts[i].t >= t0) { start = pts[i]; break; }
    if (!start || end.t <= start.t) {
      start = pts[0];
      if (end.t <= start.t) return null;
    }
    return mbpsFromBytes(end.bytes - start.bytes, (end.t - start.t) / 1000);
  }
  /* Gauge: log-ish scale so 1..500 Mbps all move the needle visibly. */
  function gaugeFraction(mbps) {
    var n = num(mbps);
    if (n === null || n <= 0) return 0;
    return Math.max(0, Math.min(1, Math.log10(1 + n) / Math.log10(501)));
  }
  function speedVerdict(downMbps, pingMs) {
    var d = num(downMbps), p = num(pingMs);
    if (d === null) return { good: false, label: 'খারাপ ছিল' };
    var good = d >= 20 && (p === null || p <= 100);
    return { good: good, label: good ? 'ভালো ছিল' : 'খারাপ ছিল' };
  }
  function mergeSpeedHistory(list, entry, max) {
    var out = (list || []).filter(function (e) { return e && e.ts; });
    if (entry && entry.ts) out.unshift(entry);
    out.sort(function (a, b) { return b.ts - a.ts; });
    return out.slice(0, max || 30);
  }
  /* probeResults: {serverId: true|false}; dead servers are hidden.
     Cloudflare auto is always kept as the safe default fallback. */
  function filterSpeedServers(servers, probeResults) {
    probeResults = probeResults || {};
    return (servers || []).filter(function (s) {
      if (s.id === 'cf-auto') return true;
      return probeResults[s.id] !== false;
    });
  }

  /* ---------- GitHub update system (v1.6) ----------
     The ONLY non-router network traffic: fetching version.json and the
     update APK (base64 text) from Mojahid's own public GitHub repo.
     No user data, password or router info is ever sent. */
  var UPDATE_REPO_PREFIX = 'https://raw.githubusercontent.com/mojahidrobi21-ctrl/router-control/';
  var UPDATE_VERSION_URL = UPDATE_REPO_PREFIX + 'main/version.json';
  function isAllowedUpdateUrl(url) {
    return typeof url === 'string' && url.indexOf(UPDATE_REPO_PREFIX) === 0 &&
      url.indexOf('..') < 0 && /^[A-Za-z0-9_\-\.\/]+$/.test(url.slice(UPDATE_REPO_PREFIX.length));
  }
  function parseVersionJson(text) {
    var v; try { v = JSON.parse(text); } catch (e) { return null; }
    if (!v || typeof v !== 'object') return null;
    var a = v.android || {}, i = v.ios || {};
    return {
      android: {
        versionName: str(a.versionName), versionCode: num(a.versionCode),
        apkUrl: isAllowedUpdateUrl(a.apkUrl) ? a.apkUrl : null,
        notesBn: str(a.notesBn) || ''
      },
      ios: {
        version: str(i.version),
        scriptUrl: isAllowedUpdateUrl(i.scriptUrl) ? i.scriptUrl : null,
        notesBn: str(i.notesBn) || ''
      }
    };
  }
  function androidUpdateAvailable(info, currentCode) {
    return !!(info && info.android && info.android.apkUrl &&
      info.android.versionCode !== null &&
      info.android.versionCode > (currentCode || 0));
  }
  function compareVersions(a, b) {
    var pa = String(a || '').replace(/-ios$/, '').split('.').map(function (x) { return parseInt(x, 10) || 0; });
    var pb = String(b || '').replace(/-ios$/, '').split('.').map(function (x) { return parseInt(x, 10) || 0; });
    for (var k = 0; k < Math.max(pa.length, pb.length); k++) {
      var d = (pa[k] || 0) - (pb[k] || 0);
      if (d) return d > 0 ? 1 : -1;
    }
    return 0;
  }
  function iosUpdateAvailable(info, currentVersion) {
    return !!(info && info.ios && info.ios.scriptUrl && info.ios.version &&
      compareVersions(info.ios.version, currentVersion) > 0);
  }
  function updateCheckDue(lastCheckMs, nowMs) {
    return !lastCheckMs || (nowMs - lastCheckMs) >= 24 * 60 * 60 * 1000;
  }


  var api = {
    num: num, str: str, ztePassword: ztePassword, zteAdToken: zteAdToken,
    parseJsonTolerant: parseJsonTolerant, bodyClass: bodyClass,
    zteAjaxHeaders: zteAjaxHeaders, zteFirstContactAttempts: zteFirstContactAttempts,
    zteLoginPlan: zteLoginPlan, zteVariantLabel: zteVariantLabel,
    diagAttemptLine: diagAttemptLine,
    huaweiLoginBody: huaweiLoginBody, lteBandMask: lteBandMask,
    nrBandMask: nrBandMask, formatBytes: formatBytes, formatMbps: formatMbps,
    signalQuality: signalQuality, networkLabel: networkLabel,
    parseZteDashboard: parseZteDashboard, parseZteDevices: parseZteDevices,
    signalPercent: signalPercent, pushHistory: pushHistory,
    sparklinePoints: sparklinePoints, dataProgress: dataProgress,
    wifiQrPayload: wifiQrPayload, wifiQrEscape: wifiQrEscape,
    decodeSmsContent: decodeSmsContent, formatSmsDate: formatSmsDate,
    parseZteSms: parseZteSms, qrMatrix: qrMatrix,
    parseZteWifi: parseZteWifi, stripHtml: stripHtml, parseHuaweiInfo: parseHuaweiInfo,
    HUAWEI_PAGES: HUAWEI_PAGES, parseHuaweiPage: parseHuaweiPage,
    parseHuaweiPages: parseHuaweiPages, opticalHealth: opticalHealth,
    dslHealth: dslHealth, parseHuaweiToken: parseHuaweiToken,
    huaweiRebootRequest: huaweiRebootRequest, HUAWEI_REBOOT_PAGES: HUAWEI_REBOOT_PAGES,
    classifyHuaweiPage: classifyHuaweiPage, huaweiPageDiag: huaweiPageDiag,
    huaweiCardState: huaweiCardState, huaweiAcceptPage: huaweiAcceptPage,
    extractHuaweiLinks: extractHuaweiLinks,
    huaweiDiscoveredPaths: huaweiDiscoveredPaths,
    huaweiSessionExpired: huaweiSessionExpired,
    parseEthPortTable: parseEthPortTable,
    counterDelta: counterDelta, counterDeltaMbps: counterDeltaMbps,
    upnpSoapRequest: upnpSoapRequest, parseUpnpCounters: parseUpnpCounters,
    parseUpnpControlUrl: parseUpnpControlUrl,
    ztePortInfo: ztePortInfo, huaweiPortCards: huaweiPortCards,
    SPEED_SERVERS: SPEED_SERVERS, speedTestPlan: speedTestPlan,
    median: median, mbpsFromBytes: mbpsFromBytes,
    speedFromSamples: speedFromSamples, gaugeFraction: gaugeFraction,
    speedVerdict: speedVerdict, mergeSpeedHistory: mergeSpeedHistory,
    filterSpeedServers: filterSpeedServers,
    bandLabel: bandLabel, hexOrDec: hexOrDec, caLabel: caLabel,
    zteFieldFilled: zteFieldFilled, fetchZteDashboard: fetchZteDashboard,
    deviceStrategies: deviceStrategies, keySummary: keySummary,
    smsStrategies: smsStrategies, parseSmsCapacity: parseSmsCapacity,
    smsDateKey: smsDateKey, smsQueryPath: smsQueryPath,
    smsFetchPlan: smsFetchPlan, smsPageSignature: smsPageSignature,
    mergeSmsMessages: mergeSmsMessages,
    SMS_PER_PAGE: SMS_PER_PAGE, SMS_MAX_PAGES: SMS_MAX_PAGES,
    encodeSmsBody: encodeSmsBody, smsTimeString: smsTimeString,
    smsSendParams: smsSendParams, smsDeleteParams: smsDeleteParams,
    smsMarkReadParams: smsMarkReadParams, parsePhonebook: parsePhonebook,
    cellLockParams: cellLockParams, parseZteInfo: parseZteInfo,
    mergeUsageHistory: mergeUsageHistory, formatDuration: formatDuration,
    deriveMbps: deriveMbps, ZTE_DASH_BATCHES: ZTE_DASH_BATCHES,
    applyLastGood: applyLastGood, staleAgeFor: staleAgeFor,
    LAST_GOOD_FIELDS: LAST_GOOD_FIELDS, formatSpeed: formatSpeed,
    speedSample: speedSample, speedPollDelay: speedPollDelay,
    shouldSpeedPoll: shouldSpeedPoll, parseSpeedSample: parseSpeedSample,
    SPEED_CMDS: SPEED_CMDS,
    UPDATE_VERSION_URL: UPDATE_VERSION_URL,
    isAllowedUpdateUrl: isAllowedUpdateUrl, parseVersionJson: parseVersionJson,
    androidUpdateAvailable: androidUpdateAvailable,
    compareVersions: compareVersions, iosUpdateAvailable: iosUpdateAvailable,
    updateCheckDue: updateCheckDue
  };
  /* module.exports stripped for Scriptable build */
  root.RCCore = api;
})(typeof window !== 'undefined' ? window : globalThis);

/* =====================================================================
   Router Control for iPhone (Scriptable) — Mojahid
   ZTE MC801A dashboard/control directly from iPhone. No Android bridge,
   no server: this script talks to the router IP you enter, plus
   (v1.3) Mojahid's own GitHub repo for update checks only.
   No password or router info is ever sent to GitHub.
   Password is typed only inside this script and, only if you choose
   "মনে রাখুন", stored in the iOS Keychain. It is never logged or sent
   anywhere else. Huawei DG8245W2 supported since iOS v1.4
   (same endpoints/parsers as Android v1.7).
   iOS v1.6 mirrors Android v1.8: modern Home/Login design, Huawei
   data fix (shell/login-page rejection, menu-discovered paths, Eth
   Port counters, honest --% ring), Port cards for both routers, and
   a Speed Test screen (Cloudflare/LibreSpeed chunked measurement).
   UPnP backup speed is NOT possible in Scriptable (no SSDP/UDP), so
   Eth Port counters are the primary Huawei speed source.
   Docs: https://scriptable.app/docs/
   ===================================================================== */

var C = (typeof RCCore !== 'undefined') ? RCCore : null;
var RC_VERSION = '1.7-ios';
var SCRIPT_NAME = 'Router Control';

var state = {
  model: 'zte',
  ip: '192.168.0.1',
  username: 'admin',
  password: '',
  remember: false,
  cookies: {},          /* name -> value, session cookie jar */
  diag: [],
  dashboard: null,      /* parsed dashboard */
  dashboardRaw: {},
  devices: null,
  sms: null,
  smsCapacity: null,
  smsFetchedAt: 0,
  smsUnread: null,
  wifiAps: null,
  message: '',
  demo: false,
  loggedIn: false,
  dashboardFetchedAt: 0,
  liveFallback: false,
  liveScrollY: 0,
  huaweiInfo: null,
  hwLastFull: 0,
  hwBusy: false,
  hwLinks: null,
  hwGoodPaths: {},
  hwReloginDone: false,
  hwUpnpNoted: false,
  speedServersAlive: null,
  speedResult: null,
  wv: null
};
function modelLabel() {
  return state.model === 'huawei' ? 'Huawei DG8245W2' : 'ZTE MC801A';
}
function defaultIp(model) {
  return model === 'huawei' ? '192.168.1.1' : '192.168.0.1';
}

/* Live dashboard state (iOS v1.2). The loop runs only while the
   dashboard WebView is presented; it never logs in again. */
var live = {
  generation: 0, running: false, loopGeneration: 0,
  closed: true, busyAction: false,
  failures: 0, evalFailures: 0, tick: 0, inFlight: null,
  prevRx: null, prevTx: null, prevTs: 0,
  emaDown: null, emaUp: null, histDown: [], histUp: [],
  intervalMs: 1500, fallbackMs: 2500, ackMs: 1500
};
function liveIntervalMs() {
  var v = (typeof globalThis !== 'undefined' &&
    globalThis.__RC_LIVE_INTERVAL_MS) || live.intervalMs;
  return Math.max(20, Math.min(10000, v || 1500));
}
function liveFallbackMs() {
  var v = (typeof globalThis !== 'undefined' &&
    globalThis.__RC_LIVE_FALLBACK_MS) || live.fallbackMs;
  return Math.max(50, Math.min(60000, v || 2500));
}
function sleepMs(ms) {
  return new Promise(function (resolve) { setTimeout(resolve, ms); });
}

/* ---------- Keychain helpers (password only if user opted in) ---------- */
function kcGet(key) {
  try { return Keychain.contains(key) ? Keychain.get(key) : ''; }
  catch (e) { return ''; }
}
function kcSet(key, value) {
  try {
    if (value) Keychain.set(key, String(value));
    else if (Keychain.contains(key)) Keychain.remove(key);
  } catch (e) { /* keychain unavailable: continue without storing */ }
}
function diag(label, value) {
  /* Screenshot-safe diagnostics: labels/status/key-names only.
     NEVER pass passwords, hashes, tokens, cookie values or SMS content. */
  state.diag.push({ label: label, value: String(value === null || value === undefined ? '' : value) });
  if (state.diag.length > 80) state.diag.shift();
}

/* ---------- HTTP via Scriptable Request (local router only) ---------- */
function cookieHeader() {
  var parts = [];
  Object.keys(state.cookies).forEach(function (name) {
    if (state.cookies[name]) parts.push(name + '=' + state.cookies[name]);
  });
  return parts.join('; ');
}
function absorbCookies(response) {
  var names = [];
  try {
    var list = (response && response.cookies) || [];
    list.forEach(function (ck) {
      if (ck && ck.name) {
        if (ck.value) state.cookies[ck.name] = ck.value;
        else delete state.cookies[ck.name];
        names.push(ck.name);
      }
    });
  } catch (e) { /* ignore */ }
  return names;
}
function saveCookies() {
  kcSet('rc_cookies_' + state.model, JSON.stringify(state.cookies));
}
function loadCookies() {
  try {
    var raw = kcGet('rc_cookies_' + state.model);
    state.cookies = raw ? JSON.parse(raw) : {};
    if (!state.cookies || typeof state.cookies !== 'object') state.cookies = {};
  } catch (e) { state.cookies = {}; }
}

/* One HTTP request to the router. Returns {status, body, error, meta}
   in the same shape the Android core diagnostics helpers expect. */
async function httpReq(method, path, body, headers, opts) {
  var url = 'http://' + state.ip + path;
  var req = new Request(url);
  req.method = method;
  req.allowInsecureRequest = true; /* router page is plain http on LAN */
  req.timeoutInterval = (opts && opts.timeout) || 12;
  var h = {
    'User-Agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) ' +
      'AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1',
    'Accept-Language': 'en-US,en;q=0.9'
  };
  var ck = cookieHeader();
  if (ck) h['Cookie'] = ck;
  if (headers) Object.keys(headers).forEach(function (k) { h[k] = headers[k]; });
  if (body !== null && body !== undefined) {
    req.body = body;
    if (!h['Content-Type']) h['Content-Type'] = 'application/x-www-form-urlencoded; charset=UTF-8';
  }
  req.headers = h;
  try {
    var text = await req.loadString();
    var resp = req.response || {};
    var cookieNames = absorbCookies(resp);
    var respHeaders = resp.headers || {};
    var contentType = respHeaders['Content-Type'] || respHeaders['content-type'] || '';
    return {
      status: resp.statusCode || 0,
      body: text || '',
      error: '',
      meta: {
        contentType: contentType,
        cookieNames: cookieNames,
        finalUrl: resp.url || url,
        setCookieCount: cookieNames.length,
        bodyLen: (text || '').length
      }
    };
  } catch (e) {
    var msg = String((e && e.message) || e || '');
    var kind = /timed out|timeout/i.test(msg) ? 'timeout' : 'unreachable';
    return {
      status: 0, body: '', error: kind,
      meta: { contentType: '', cookieNames: [], finalUrl: url, setCookieCount: 0, bodyLen: 0 }
    };
  }
}

function netErrorText(err) {
  if (err === 'timeout') return 'Router সাড়া দিচ্ছে না (timeout)। iPhone router-এর Wi-Fi-তে আছে কিনা আর IP ঠিক আছে কিনা দেখুন।';
  return 'Router পাওয়া যাচ্ছে না। iPhone অবশ্যই ওই router-এর Wi-Fi-তে connect থাকতে হবে, IP ঠিক থাকতে হবে, আর প্রথমবার Local Network permission-এ Allow চাপতে হবে।';
}

/* ---------- ZTE goform helpers (same logic as Android v1.1+) ---------- */
async function zteGet(cmds, opts) {
  var path = '/goform/goform_get_cmd_process?isTest=false' +
    (opts && opts.single ? '' : '&multi_data=1') + '&cmd=' + cmds +
    '&_=' + Date.now();
  var r = await httpReq('GET', path, null, C.zteAjaxHeaders(state.ip),
    opts && opts.timeout ? { timeout: opts.timeout } : null);
  if (r.error) return { error: r.error, status: r.status, data: {}, raw: r };
  var parsed = C.parseJsonTolerant(r.body);
  if (!parsed.ok) return { error: 'badjson', status: r.status, data: {}, raw: r };
  return { error: '', status: r.status, data: parsed.data, raw: r };
}

async function zteFirstContact() {
  var merged = {};
  var home = await httpReq('GET', '/', null,
    { 'Accept': 'text/html,application/xhtml+xml,*/*;q=0.8' });
  diag('ZTE home page', C.diagAttemptLine('GET /', home).replace('GET /: ', ''));
  var attempts = C.zteFirstContactAttempts(Date.now());
  var lastError = home.error || '';
  for (var i = 0; i < attempts.length; i++) {
    var r = await httpReq('GET', attempts[i].path, null, C.zteAjaxHeaders(state.ip));
    diag('ZTE চেষ্টা ' + (i + 1) + ' (' + attempts[i].label + ')',
      C.diagAttemptLine(attempts[i].label, r).replace(attempts[i].label + ': ', ''));
    if (r.error) { lastError = r.error; continue; }
    var parsed = C.parseJsonTolerant(r.body);
    if (!parsed.ok) { lastError = 'badjson'; continue; }
    Object.assign(merged, parsed.data);
    lastError = '';
    if (C.str(merged.LD) && C.str(merged.WEB_ATTR_IF_SUPPORT_SHA256)) break;
    if (C.str(merged.LD) && i >= 2) break;
  }
  return { data: merged, error: C.str(merged.LD) ? '' : lastError };
}

/* Login: identical plan to confirmed Android v1.1. Max 3 POSTs per run. */
async function zteLogin(password) {
  var pre = await zteFirstContact();
  var support = C.str(pre.data.WEB_ATTR_IF_SUPPORT_SHA256);
  var ld = C.str(pre.data.LD);
  diag('LD token', ld ? 'পাওয়া গেছে' : 'পাওয়া যায়নি');
  diag('Login পদ্ধতি (firmware)', support || 'জানা নেই');
  if (!ld && (pre.error === 'unreachable' || pre.error === 'timeout')) {
    return { ok: false, error: netErrorText(pre.error) };
  }
  var variants = C.zteLoginPlan(support, !!ld);
  for (var i = 0; i < variants.length; i++) {
    var encoded = C.ztePassword(password, ld, variants[i], rcSha256Upper, rcBase64);
    var headers = C.zteAjaxHeaders(state.ip);
    headers['Origin'] = 'http://' + state.ip;
    var r = await httpReq('POST', '/goform/goform_set_cmd_process',
      'isTest=false&goformId=LOGIN&password=' + encodeURIComponent(encoded), headers);
    var label = 'Login চেষ্টা ' + (i + 1) + ' (' + C.zteVariantLabel(variants[i]) + ')';
    diag(label, C.diagAttemptLine(label, r).replace(label + ': ', ''));
    if (r.error) return { ok: false, error: netErrorText(r.error) };
    var parsed = C.parseJsonTolerant(r.body);
    var result = parsed.ok ? C.str(parsed.data.result) : '';
    diag('Login result code', result || '(খালি/JSON না)');
    if (result === '0') {
      var check = await zteGet('loginfo,network_type');
      diag('Login যাচাই', check.error
        ? ('তথ্য আনা যায়নি (' + check.error + '), তবু login সফল ধরা হলো')
        : ('loginfo=' + (C.str(check.data.loginfo) || '(খালি)')));
      state.loggedIn = true;
      saveCookies();
      return { ok: true };
    }
    if (i + 1 < variants.length && ld) {
      var again = await zteGet('LD');
      diag('নতুন LD', C.str(again.data.LD) ? 'পাওয়া গেছে' : 'পাওয়া যায়নি');
      if (C.str(again.data.LD)) ld = C.str(again.data.LD);
    }
  }
  return {
    ok: false,
    error: 'Login হয়নি। Password ভুল হতে পারে, অথবা browser/Android app-এ router-এর ' +
      'page খোলা থাকলে সেটা বন্ধ করে আবার চেষ্টা করুন (ZTE-তে একসাথে একটাই login থাকে)। ' +
      'বারবার ভুল password দিলে router কিছুক্ষণের জন্য login বন্ধ করে দিতে পারে।'
  };
}

/* Is the saved session cookie still valid? Read-only check. */
async function zteSessionValid() {
  if (!Object.keys(state.cookies).length) return false;
  var r = await zteGet('loginfo,network_type');
  if (r.error) return false;
  var loginfo = C.str(r.data.loginfo).toLowerCase();
  diag('আগের session', loginfo ? ('loginfo=' + loginfo) : 'loginfo খালি');
  return loginfo === 'ok' || loginfo === '1' || loginfo === 'true';
}

/* Write command with AD token (same as Android). Caller must confirm first. */
async function zteSet(params) {
  var tokenRes = await zteGet('wa_inner_version,cr_version,RD');
  if (tokenRes.error) return { ok: false, error: netErrorText(tokenRes.error) };
  var ad = C.zteAdToken(tokenRes.data.wa_inner_version,
    tokenRes.data.cr_version, tokenRes.data.RD, rcMd5Lower);
  if (!ad) return { ok: false, error: 'Router থেকে নিরাপত্তা token পাওয়া যায়নি। Refresh করে আবার চেষ্টা করুন।' };
  var parts = ['isTest=false', 'AD=' + encodeURIComponent(ad)];
  Object.keys(params).forEach(function (k) {
    parts.push(encodeURIComponent(k) + '=' + encodeURIComponent(params[k]));
  });
  var headers = C.zteAjaxHeaders(state.ip);
  headers['Origin'] = 'http://' + state.ip;
  var r = await httpReq('POST', '/goform/goform_set_cmd_process', parts.join('&'), headers);
  if (r.error) return { ok: false, error: netErrorText(r.error) };
  var parsed = C.parseJsonTolerant(r.body);
  var result = parsed.ok ? C.str(parsed.data.result) : '';
  diag('Command ' + params.goformId, 'result=' + (result || '(খালি)'));
  if (result === '0' || result.toLowerCase() === 'success') return { ok: true };
  return { ok: false, error: 'Router command নেয়নি (result=' + (result || 'খালি') + ')। Login আবার করে চেষ্টা করুন।' };
}

/* ---------- Dashboard / devices / SMS / Wi-Fi fetching ---------- */
async function fetchDashboard() {
  if (state.model === 'huawei') {
    var info = await fetchHuaweiPages(false);
    if (!info || !info.pagesGot) {
      return { ok: false, error: 'Huawei router থেকে তথ্য আনা যায়নি। ' +
        'Wi-Fi/IP ঠিক আছে কিনা দেখে Refresh চাপুন। ' +
        'More → সমস্যার তথ্য screenshot পাঠালে কারণ বোঝা যাবে।' };
    }
    pushHistory();
    return { ok: true };
  }
  /* Small batches (2-5 cmds) + individual fallback, exactly as Android
     v1.3: big multi_data batches returned empty fields on this firmware. */
  var res = await C.fetchZteDashboard(zteGet, state.dashFetchState || {},
    Date.now(), true);
  state.dashFetchState = res.state;
  (res.diag || []).forEach(function (line) { diag('Dashboard', line); });
  if (res.lastError && !res.anyData) {
    return { ok: false, error: netErrorText(res.lastError) };
  }
  state.dashboardRaw = res.data;
  state.dashboard = C.parseZteDashboard(res.data);
  state.dashboardFetchedAt = Date.now();
  applySpeedFallback();
  pushHistory();
  return { ok: true };
}

/* If throughput fields are empty, derive Mbps from session byte counters
   compared with the previous run (stored locally, counters only). */
function applySpeedFallback() {
  var d = state.dashboard;
  if (!d) return;
  var now = Date.now();
  var prev = null;
  try { prev = JSON.parse(kcGet('rc_traffic') || 'null'); } catch (e) { prev = null; }
  if ((d.downMbps === null || d.upMbps === null) && prev &&
      d.sessionDown !== null && d.sessionUp !== null &&
      prev.rx !== null && prev.tx !== null && now > prev.ts) {
    var secs = (now - prev.ts) / 1000;
    if (secs >= 2 && secs <= 3600 && d.sessionDown >= prev.rx && d.sessionUp >= prev.tx) {
      if (d.downMbps === null) d.downMbps = ((d.sessionDown - prev.rx) * 8 / secs / 1e6).toFixed(1);
      if (d.upMbps === null) d.upMbps = ((d.sessionUp - prev.tx) * 8 / secs / 1e6).toFixed(1);
    }
  }
  if (d.sessionDown !== null || d.sessionUp !== null) {
    kcSet('rc_traffic', JSON.stringify({ rx: d.sessionDown, tx: d.sessionUp, ts: now }));
  }
}

function pushHistory() {
  var d = state.dashboard;
  if (!d) return;
  var hist = [];
  try { hist = JSON.parse(kcGet('rc_history') || '[]'); } catch (e) { hist = []; }
  if (!Array.isArray(hist)) hist = [];
  hist.push({ ts: Date.now(), down: d.downMbps, up: d.upMbps, rsrp: d.rsrp });
  while (hist.length > 24) hist.shift();
  kcSet('rc_history', JSON.stringify(hist));
  state.history = hist;
}
function loadHistory() {
  try {
    var hist = JSON.parse(kcGet('rc_history') || '[]');
    state.history = Array.isArray(hist) ? hist : [];
  } catch (e) { state.history = []; }
}


/* ---------- LIVE dashboard updates (iOS v1.2) ----------
   Scriptable docs: WebView.evaluateJavaScript(js) evaluates in the
   web view and present() resolves when dismissed, so a native async
   loop can push DOM updates while the dashboard is on screen without
   reloading the page or logging in again. If evaluateJavaScript
   fails repeatedly on a real device, we fall back to re-loading the
   dashboard HTML every ~8 s (with a Bengali note) instead of going
   silently stale. */
function emaSpeed(prev, raw) {
  if (raw === null || raw === undefined || isNaN(raw)) return prev;
  if (prev === null || prev === undefined || isNaN(prev)) return raw;
  /* Light smoothing: reacts within one 2 s tick, ignores jitter. */
  return prev + 0.45 * (raw - prev);
}
/* Reconcile router realtime throughput (bytes/s) with the exact
   session-counter delta. Counter delta is the true average over the
   tick, so a download shows up even if realtime_*_thrpt is stale/0;
   a stale zero from either source never hides real traffic. */
function reconcileSpeed(thrptBytesPerSec, prevBytes, prevTs, bytes, ts) {
  var realtime = null, counter = null;
  if (thrptBytesPerSec !== null && thrptBytesPerSec !== undefined &&
      !isNaN(thrptBytesPerSec)) {
    realtime = Math.max(0, thrptBytesPerSec * 8 / 1e6);
  }
  if (prevBytes !== null && prevBytes !== undefined &&
      bytes !== null && bytes !== undefined && prevTs && ts > prevTs) {
    var secs = (ts - prevTs) / 1000;
    if (secs >= 0.4 && secs <= 30 && bytes >= prevBytes) {
      counter = (bytes - prevBytes) * 8 / secs / 1e6;
    }
  }
  if (realtime === null) return counter;
  if (counter === null) return realtime;
  if (realtime === 0 && counter > 0.05) return counter;
  if (counter === 0 && realtime > 0.2) return realtime;
  return 0.65 * counter + 0.35 * realtime;
}
function fmtMbps(v) {
  if (v === null || v === undefined || isNaN(v)) return null;
  return (Math.round(v * 10) / 10).toFixed(1);
}
function clockText(ts) {
  var d = new Date(ts || Date.now());
  function two(n) { return (n < 10 ? '0' : '') + n; }
  return two(d.getHours()) + ':' + two(d.getMinutes()) + ':' +
    two(d.getSeconds());
}
function seedLiveFromDashboard() {
  var d = state.dashboard || {};
  live.prevRx = (d.sessionDown === undefined ? null : d.sessionDown);
  live.prevTx = (d.sessionUp === undefined ? null : d.sessionUp);
  live.prevTs = state.dashboardFetchedAt || Date.now();
  live.emaDown = d.downMbps === null || d.downMbps === undefined
    ? null : parseFloat(d.downMbps);
  live.emaUp = d.upMbps === null || d.upMbps === undefined
    ? null : parseFloat(d.upMbps);
  if (isNaN(live.emaDown)) live.emaDown = null;
  if (isNaN(live.emaUp)) live.emaUp = null;
  var hist = state.history || [];
  live.histDown = hist.map(function (x) { return parseFloat(x.down); })
    .filter(function (v) { return !isNaN(v); }).slice(-29);
  live.histUp = hist.map(function (x) { return parseFloat(x.up); })
    .filter(function (v) { return !isNaN(v); }).slice(-29);
  live.failures = 0;
  live.evalFailures = 0;
  live.tick = 0;
}
/* One live tick: tiny sequential batches only (speed every tick,
   signal every tick, status/band/temp every 3rd, monthly every 15th).
   Merges into state.dashboard keeping last-good values — a field that
   comes back empty never blanks what is already on screen. */
/* Live fetch honouring what the dashboard fetch learned about this
   firmware: fields that only answer individually (e.g. lte_rsrp on
   Mojahid's MC801A) are asked alone, unsupported fields are skipped,
   and a field empty in a batch gets one individual try before being
   marked unsupported — same rules as fetchZteDashboard. */
async function liveGet(cmds) {
  var st = state.dashFetchState ||
    (state.dashFetchState = { indiv: {}, unsupported: {}, cache: {} });
  st.indiv = st.indiv || {};
  st.unsupported = st.unsupported || {};
  var data = {}, batchFields = [], indivFields = [];
  cmds.forEach(function (k) {
    if (st.indiv[k]) indivFields.push(k);
    else if (st.unsupported[k]) { /* skip: known empty on this firmware */ }
    else batchFields.push(k);
  });
  if (batchFields.length) {
    var r = await zteGet(batchFields.join(','), { timeout: 4 });
    if (r.error) return { error: r.error, data: data };
    batchFields.forEach(function (k) {
      if (C.str(r.data[k]) !== '') data[k] = r.data[k];
      else indivFields.push(k);
    });
  }
  for (var i = 0; i < indivFields.length; i++) {
    var key = indivFields[i];
    var one = await zteGet(key, { single: true, timeout: 4 });
    if (!one.error && C.str(one.data[key]) !== '') {
      data[key] = one.data[key];
      st.indiv[key] = true;
      delete st.unsupported[key];
    } else if (!st.indiv[key]) {
      st.unsupported[key] = true;
    }
  }
  return { error: '', data: data };
}
async function fetchLiveTick() {
  var now = Date.now();
  if (state.model === 'huawei') return fetchHuaweiLiveTick(now);
  var speed = await liveGet(['realtime_rx_thrpt', 'realtime_tx_thrpt',
    'realtime_rx_bytes', 'realtime_tx_bytes']);
  if (speed.error) return { ok: false, error: speed.error };
  var merged = {};
  Object.assign(merged, speed.data);
  live.tick++;
  if (live.tick % 3 === 1) {
    var sig = await liveGet(['lte_rsrp', 'lte_rsrq', 'lte_snr',
      'Z5g_rsrp', 'Z5g_SINR']);
    if (!sig.error) Object.assign(merged, sig.data);
  }
  if (live.tick % 3 === 1) {
    var st = await liveGet(['wan_active_band', 'pm_sensor_mdm',
      'ppp_status', 'network_type', 'network_provider']);
    if (!st.error) Object.assign(merged, st.data);
  }
  if (live.tick % 15 === 0) {
    var mo = await liveGet(['monthly_rx_bytes', 'monthly_tx_bytes']);
    if (!mo.error) Object.assign(merged, mo.data);
  }
  var anyFilled = Object.keys(merged).some(function (k) {
    return C.str(merged[k]) !== '';
  });
  if (!anyFilled) return { ok: false, error: 'empty' };
  var fresh = C.parseZteDashboard(merged);
  var d = state.dashboard || (state.dashboard = {});
  /* Speed first, using counters before prev is advanced. */
  var rawDown = reconcileSpeed(
    C.num(merged.realtime_rx_thrpt), live.prevRx, live.prevTs,
    fresh.sessionDown, now);
  var rawUp = reconcileSpeed(
    C.num(merged.realtime_tx_thrpt), live.prevTx, live.prevTs,
    fresh.sessionUp, now);
  if (fresh.sessionDown !== null && fresh.sessionDown !== undefined) {
    live.prevRx = fresh.sessionDown;
  }
  if (fresh.sessionUp !== null && fresh.sessionUp !== undefined) {
    live.prevTx = fresh.sessionUp;
  }
  live.prevTs = now;
  live.emaDown = emaSpeed(live.emaDown, rawDown);
  live.emaUp = emaSpeed(live.emaUp, rawUp);
  if (live.emaDown !== null) {
    live.histDown.push(live.emaDown);
    while (live.histDown.length > 30) live.histDown.shift();
  }
  if (live.emaUp !== null) {
    live.histUp.push(live.emaUp);
    while (live.histUp.length > 30) live.histUp.shift();
  }
  /* Last-good merge: only overwrite with real values. */
  ['operator', 'networkType', 'signalBar', 'rsrp', 'rsrq', 'sinr',
   'band', 'tempC', 'sessionDown', 'sessionUp', 'monthDown', 'monthUp'
  ].forEach(function (k) {
    if (fresh[k] !== null && fresh[k] !== undefined && fresh[k] !== '') {
      d[k] = fresh[k];
    }
  });
  if (merged.ppp_status !== undefined && C.str(merged.ppp_status) !== '') {
    d.online = fresh.online;
    d.dataOn = fresh.dataOn;
  }
  if (d.sessionDown !== null && d.sessionDown !== undefined &&
      d.sessionUp !== null && d.sessionUp !== undefined) {
    d.sessionBytes = d.sessionDown + d.sessionUp;
  }
  if (d.monthDown !== null && d.monthDown !== undefined &&
      d.monthUp !== null && d.monthUp !== undefined) {
    d.monthBytes = d.monthDown + d.monthUp;
  }
  if (live.emaDown !== null) d.downMbps = fmtMbps(live.emaDown);
  if (live.emaUp !== null) d.upMbps = fmtMbps(live.emaUp);
  state.dashboardFetchedAt = now;
  return { ok: true, payload: livePayload(now) };
}

/* Huawei live tick: traffic counters only, speed from exact delta.
   Optical/DSL health refreshes every 15th tick (~30 s). */
async function fetchHuaweiLiveTick(now) {
  var traffic = await fetchHuaweiTraffic();
  if (!traffic) return { ok: false, error: 'empty' };
  live.tick++;
  if (live.hwSource !== traffic.source) {
    /* Counter source changed: reset baseline, never mix counters. */
    live.hwSource = traffic.source;
    live.prevRx = traffic.rxBytes;
    live.prevTx = traffic.txBytes;
    live.prevTs = now;
    diag('Huawei speed উৎস', traffic.source +
      ' (Scriptable-এ UPnP/SSDP নেই, Eth counter-ই প্রধান)');
    var d0 = state.dashboard || (state.dashboard = {});
    if (traffic.rxBytes !== null) d0.sessionDown = traffic.rxBytes;
    if (traffic.txBytes !== null) d0.sessionUp = traffic.txBytes;
    state.dashboardFetchedAt = now;
    return { ok: true, payload: livePayload(now) };
  }
  var rawDown = reconcileSpeed(null, live.prevRx, live.prevTs,
    traffic.rxBytes, now);
  var rawUp = reconcileSpeed(null, live.prevTx, live.prevTs,
    traffic.txBytes, now);
  if (traffic.rxBytes !== null) live.prevRx = traffic.rxBytes;
  if (traffic.txBytes !== null) live.prevTx = traffic.txBytes;
  live.prevTs = now;
  live.emaDown = emaSpeed(live.emaDown, rawDown);
  live.emaUp = emaSpeed(live.emaUp, rawUp);
  if (live.emaDown !== null) {
    live.histDown.push(live.emaDown);
    while (live.histDown.length > 30) live.histDown.shift();
  }
  if (live.emaUp !== null) {
    live.histUp.push(live.emaUp);
    while (live.histUp.length > 30) live.histUp.shift();
  }
  var d = state.dashboard || (state.dashboard = {});
  if (traffic.rxBytes !== null) d.sessionDown = traffic.rxBytes;
  if (traffic.txBytes !== null) d.sessionUp = traffic.txBytes;
  if (d.sessionDown !== null && d.sessionDown !== undefined &&
      d.sessionUp !== null && d.sessionUp !== undefined) {
    d.sessionBytes = d.sessionDown + d.sessionUp;
  }
  if (live.emaDown !== null) d.downMbps = fmtMbps(live.emaDown);
  if (live.emaUp !== null) d.upMbps = fmtMbps(live.emaUp);
  if (live.tick % 15 === 0) {
    var info = await fetchHuaweiPages(true);
    if (info) {
      var fresh = huaweiDashData(info);
      fresh.downMbps = d.downMbps;
      fresh.upMbps = d.upMbps;
      state.dashboard = fresh;
    }
  }
  state.dashboardFetchedAt = now;
  return { ok: true, payload: livePayload(now) };
}
function livePayload(now) {
  var d = state.dashboard || {};
  if (state.model === 'huawei') return huaweiLivePayload(now, d);
  var pct = C.signalPercent(d.rsrp);
  var quality = C.signalQuality(d.rsrp);
  var circumference = 2 * Math.PI * 44;
  return {
    down: d.downMbps === null || d.downMbps === undefined
      ? null : String(d.downMbps),
    up: d.upMbps === null || d.upMbps === undefined
      ? null : String(d.upMbps),
    downPoints: C.sparklinePoints(live.histDown, 100, 34, 3),
    upPoints: C.sparklinePoints(live.histUp, 100, 34, 3),
    pct: pct === null ? null : pct + '%',
    ringDash: (pct === null ? 0 : circumference * pct / 100).toFixed(1) +
      ' ' + circumference.toFixed(1),
    operator: [d.networkType, d.operator].filter(Boolean).join(' · ') || null,
    netLine: [d.networkType, d.online ? '🟢 Online' : '🔴 Offline',
      quality.label].filter(Boolean).join(' • '),
    sinr: d.sinr === null || d.sinr === undefined ? null : 'SINR ' + d.sinr + ' dB',
    rsrp: d.rsrp === null || d.rsrp === undefined ? null : 'RSRP ' + d.rsrp + ' dBm',
    rsrq: d.rsrq === null || d.rsrq === undefined ? null : 'RSRQ ' + d.rsrq + ' dB',
    band: d.band || null,
    temp: d.tempC === null || d.tempC === undefined ? null : '🌡 ' + d.tempC + '°C',
    month: d.monthBytes === null || d.monthBytes === undefined
      ? null : C.formatBytes(d.monthBytes),
    session: d.sessionBytes === null || d.sessionBytes === undefined
      ? null : 'এবারের session: ' + C.formatBytes(d.sessionBytes) +
        (d.staNum !== null && d.staNum !== undefined
          ? ' • Wi-Fi device: ' + d.staNum + 'টি' : ''),
    dataPct: d.monthBytes
      ? Math.min(100, Math.round(d.monthBytes / (100 * 1073741824) * 100))
      : null,
    liveText: '● Live',
    liveTime: 'শেষ update: ' + clockText(now)
  };
}

function huaweiHealth(info, d) {
  info = info || {};
  d = d || {};
  var card = C.huaweiCardState(info, d);
  var chips;
  if (card.kind === 'optical') {
    chips = ['Rx ' + info.optical.rx.toFixed(2) + ' dBm',
      'Tx ' + (info.optical.tx === null || info.optical.tx === undefined
        ? 'পাওয়া যায়নি' : info.optical.tx.toFixed(2) + ' dBm'),
      'WAN IP ' + (d.wanIp || 'পাওয়া যায়নি'),
      d.wanType || 'WAN',
      info.optical.tempC === null || info.optical.tempC === undefined
        ? '🌡 —' : '🌡 ' + Math.round(info.optical.tempC) + '°C'];
  } else if (card.kind === 'dsl') {
    chips = ['⬇ ' + (info.dsl.downRate || 'পাওয়া যায়নি'),
      '⬆ ' + (info.dsl.upRate || 'পাওয়া যায়নি'),
      'SNR ' + (info.dsl.snrDown === null || info.dsl.snrDown === undefined
        ? 'পাওয়া যায়নি' : info.dsl.snrDown + ' dB'),
      info.dsl.mode || 'DSL',
      'WAN IP ' + (d.wanIp || 'পাওয়া যায়নি')];
  } else {
    /* Honest state: no optical/DSL health -> pct stays null (--%),
       never a fake 100%. */
    chips = ['WAN IP ' + (d.wanIp || 'পাওয়া যায়নি'),
      d.wanType || 'WAN ধরন জানা নেই',
      'Device ' + (info.devices && info.devices.length
        ? info.devices.length + 'টি' : 'পাওয়া যায়নি'),
      (info.device && info.device.firmware) || 'Firmware জানা নেই',
      '🌡 —'];
  }
  return { pct: card.pct, title: card.quality, kind: card.kind,
    chips: chips };
}
function huaweiLivePayload(now, d) {
  var health = huaweiHealth(state.huaweiInfo, d);
  var circumference = 2 * Math.PI * 44;
  return {
    down: d.downMbps === null || d.downMbps === undefined
      ? null : String(d.downMbps),
    up: d.upMbps === null || d.upMbps === undefined
      ? null : String(d.upMbps),
    downPoints: C.sparklinePoints(live.histDown, 100, 34, 3),
    upPoints: C.sparklinePoints(live.histUp, 100, 34, 3),
    pct: health.pct === null ? '--%' : health.pct + '%',
    ringDash: (health.pct === null ? 0
      : circumference * health.pct / 100).toFixed(1) + ' ' +
      circumference.toFixed(1),
    operator: [d.networkType, d.operator || 'Huawei DG8245W2']
      .filter(Boolean).join(' · '),
    netLine: [d.networkType, d.online ? '🟢 Online' : '🔴 Offline',
      health.title].filter(Boolean).join(' • '),
    sinr: health.chips[0], rsrp: health.chips[1], rsrq: health.chips[2],
    band: health.chips[3], temp: health.chips[4],
    month: d.sessionBytes === null || d.sessionBytes === undefined
      ? null : C.formatBytes(d.sessionBytes),
    session: 'Router চালু থেকে মোট (reboot হলে শূন্য থেকে শুরু)' +
      (d.staNum ? ' • Device: ' + d.staNum + 'টি' : ''),
    dataPct: null,
    liveText: '● Live',
    liveTime: 'শেষ update: ' + clockText(now)
  };
}
/* evaluateJavaScript with a hard acknowledgment timeout.
   ROOT CAUSE of stuck live speed on Mojahid's iPhone (v1.5): the
   loop awaited evaluateJavaScript with no timeout. On real
   Scriptable the promise can simply never resolve while the
   WebView is presented (community reports: second evaluate call
   never runs until the first completes), so the loop hung forever
   on tick 1, evalFailures never incremented, and the reload
   fallback never engaged — only manual Refresh moved the numbers.
   Now every push must ack (return true) within ackMs, otherwise we
   count it as failed and switch to the visible reload fallback. */
function liveAckMs() {
  var v = (typeof globalThis !== 'undefined' &&
    globalThis.__RC_LIVE_ACK_MS) || live.ackMs;
  return Math.max(20, Math.min(10000, v || 1500));
}
async function evalWithAck(wv, js) {
  var evalPromise;
  try { evalPromise = wv.evaluateJavaScript(js); }
  catch (e) { return { ok: false, error: 'eval-throw' }; }
  /* Abandoned (timed-out) promises must not surface as unhandled. */
  var guarded = Promise.resolve(evalPromise).then(
    function (v) { return { ok: v === true, value: v,
      error: v === true ? '' : 'no-ack' }; },
    function () { return { ok: false, error: 'eval-reject' }; });
  var timeout = sleepMs(liveAckMs()).then(function () {
    return { ok: false, error: 'ack-timeout' };
  });
  return Promise.race([guarded, timeout]);
}
function stopLive() {
  live.generation++;
  live.running = false;
}
async function runLiveLoop(wv, generation, reloadHtml) {
  /* A newer generation must never be blocked by an older loop that
     is still sleeping/fetching (that left the dashboard dead after
     navigating away and back). The older loop sees the generation
     mismatch and exits; this loop takes over. */
  if (live.running && live.loopGeneration === generation) return;
  live.running = true;
  live.loopGeneration = generation;
  seedLiveFromDashboard();
  diag('Live update', 'চালু (প্রতি ~১-২ সেকেন্ড, ack যাচাইসহ)');
  var first = true;
  while (!live.closed && generation === live.generation) {
    await sleepMs(first ? Math.min(700, liveIntervalMs()) : liveIntervalMs());
    first = false;
    if (live.closed || generation !== live.generation) break;
    if (live.busyAction || state.demo || !state.loggedIn) continue;
    var tickPromise = fetchLiveTick();
    live.inFlight = tickPromise;
    var res;
    try { res = await tickPromise; }
    catch (e) { res = { ok: false, error: 'unreachable' }; }
    if (live.inFlight === tickPromise) live.inFlight = null;
    if (live.closed || generation !== live.generation) break;
    if (!res.ok) {
      live.failures++;
      diag('Live update ব্যর্থ', live.failures + 'বার (' + res.error + ')');
      if (live.failures >= 5) {
        await evalWithAck(wv,
          'window.__rcLive?window.__rcLive(' + JSON.stringify({
            liveText: '● Live বন্ধ',
            liveTime: 'Router সাড়া দিচ্ছে না। Wi-Fi দেখে Refresh চাপুন।'
          }) + '):false;');
        break;
      }
      await sleepMs(liveIntervalMs() * Math.min(live.failures + 1, 5));
      continue;
    }
    live.failures = 0;
    var ack = await evalWithAck(wv,
      'window.__rcLive?window.__rcLive(' +
      JSON.stringify(res.payload) + '):false;');
    if (ack.ok) {
      live.evalFailures = 0;
    } else {
      live.evalFailures++;
      diag('Live DOM update ব্যর্থ',
        live.evalFailures + 'বার (' + ack.error + ')');
      if (live.evalFailures >= 2) {
        /* Fallback: evaluateJavaScript-while-presented does not work
           on this device — reload the dashboard HTML periodically
           instead, with a visible Bengali note. Still no re-login. */
        state.liveFallback = true;
        diag('Live update', 'fallback: page reload প্রতি ~২-৩ সেকেন্ড');
        while (!live.closed && generation === live.generation &&
               !live.busyAction) {
          await sleepMs(liveFallbackMs());
          if (live.closed || generation !== live.generation ||
              live.busyAction) break;
          var again = await fetchLiveTick();
          if (again.ok && reloadHtml) await reloadHtml(dashboardHtml());
        }
        break;
      }
    }
  }
  if (live.loopGeneration === generation) live.running = false;
  diag('Live update', 'বন্ধ');
}


/* ---------- Huawei DG8245W2 (iOS v1.5 = Android v1.8 data fix) ----------
   DSL/VDSL + GE-WAN gateway; some firmwares expose optical pages.
   Login: POST /asp/GetRandCount.asp then ONE POST /login.cgi with
   base64 password + token. Scriptable cannot guarantee the same
   socket, so cookies are captured from response.cookies and sent
   back manually; if the session does not stick we say so honestly
   (diagnostics page shows which step failed) and never retry-loop:
   Huawei locks login after repeated failures. */
function isHuaweiLoginPage(body) {
  return C.classifyHuaweiPage(body) === 'login-page';
}
function huaweiHeaders(path) {
  /* Per-page Referer: data pages are normally opened from the menu
     frame; the reboot POST uses its own page as Referer. */
  return { 'Referer': 'http://' + state.ip + (path || '/index.asp') };
}
/* Exactly ONE login POST per call — Huawei locks after failures.
   Manual login = 1 attempt per tap; session-expiry re-login = 1 total. */
async function huaweiLoginAttempt(password, silent) {
  var tok = await httpReq('POST', '/asp/GetRandCount.asp', '',
    { 'Referer': 'http://' + state.ip + '/' });
  diag('Huawei token ধাপ', C.diagAttemptLine('token', tok).replace('token: ', ''));
  if (tok.error) return { ok: false, error: netErrorText(tok.error) };
  var token = C.str(tok.body).replace(/^\uFEFF/, '').trim();
  if (!token || token.length > 200) {
    diag('Huawei token', 'পাওয়া যায়নি / অচেনা উত্তর');
    return { ok: false, error: 'Huawei router থেকে login token পাওয়া যায়নি। ' +
      'IP ঠিক আছে কিনা দেখুন — এই model-এ IP সাধারণত 192.168.1.1 বা ' +
      '192.168.100.1 হয়। More → সমস্যার তথ্য screenshot পাঠালে কারণ বোঝা যাবে।' };
  }
  diag('Huawei token', 'পাওয়া গেছে');
  var body = C.huaweiLoginBody(state.username || 'admin', password, token, rcBase64);
  var r = await httpReq('POST', '/login.cgi', body,
    { 'Cookie': 'Cookie=' + token, 'Referer': 'http://' + state.ip + '/' });
  diag('Huawei login ধাপ', C.diagAttemptLine('login', r).replace('login: ', ''));
  diag('Huawei session cookie',
    (r.meta.cookieNames || []).join(',') || '(কোনো cookie আসেনি)');
  if (r.error) return { ok: false, error: netErrorText(r.error) };
  var looksOk = (r.status === 200 || r.status === 302) &&
    !isHuaweiLoginPage(r.body) &&
    (r.meta.cookieNames || []).indexOf('Cookie') >= 0;
  if (!looksOk) {
    return { ok: false, error: 'Huawei login হয়নি। Username/password ভুল হতে পারে। ' +
      'বারবার চেষ্টা করবেন না — কয়েকবার ভুল হলে router কিছুক্ষণ login বন্ধ করে দেয়। ' +
      'একটু অপেক্ষা করে সঠিক password দিয়ে একবার চেষ্টা করুন।' };
  }
  /* Verify the session really sticks (menu shell is fine here; a
     login page means it did not stick). */
  var check = await httpReq('GET', '/index.asp', null, huaweiHeaders('/'));
  var sessionOk = !check.error && check.status === 200 &&
    !!check.body && !isHuaweiLoginPage(check.body);
  diag('Huawei session যাচাই', sessionOk ? 'কাজ করছে'
    : 'session আটকায়নি (HTTP ' + check.status + ')');
  if (!sessionOk) {
    return { ok: false, error: 'Huawei login-এর পর session আটকায়নি। ' +
      'বারবার চেষ্টা করবেন না — কয়েকবার ভুল হলে router login বন্ধ করে দেয়। ' +
      'More → সমস্যার তথ্য screenshot পাঠান, তাহলে পরের version-এ ঠিক করা যাবে।' };
  }
  state.loggedIn = true;
  state.hwLinks = null;
  state.hwGoodPaths = {};
  saveCookies();
  return { ok: true };
}
async function huaweiLogin(password) {
  var res = await huaweiLoginAttempt(password, false);
  if (res.ok) state.password = password; /* memory only, for 1 re-login */
  return res;
}
async function huaweiSessionValid() {
  if (!Object.keys(state.cookies).length) return false;
  var r = await httpReq('GET', '/index.asp', null,
    huaweiHeaders('/'), { timeout: 6 });
  var ok = !r.error && r.status === 200 && !!r.body &&
    !isHuaweiLoginPage(r.body);
  diag('Huawei আগের session', ok ? 'কাজ করছে' : 'শেষ/আটকায়নি');
  return ok;
}
function huaweiDashData(info) {
  var wan = info.wan.filter(function (w) { return w.ip; })[0] || info.wan[0] || {};
  var rx = info.traffic.rxBytes, tx = info.traffic.txBytes;
  if (rx === null || tx === null) {
    /* Fall back to Eth Port counters (WAN port first) for totals. */
    var ethWan = info.eth.filter(function (e) { return e.wan; })[0];
    var ethUp = ethWan || info.eth.filter(function (e) { return e.up; })[0];
    if (ethUp) { rx = ethUp.rxBytes; tx = ethUp.txBytes; }
  }
  var prev = state.dashboard || {};
  return {
    networkType: info.optical ? 'Fiber (ONT)'
      : (info.dsl.status || info.dsl.mode ? 'DSL/VDSL' : 'WAN (Ethernet)'),
    operator: info.device.model || 'Huawei DG8245W2',
    signalBar: null, rsrp: null, rsrq: null, sinr: null, band: null,
    ca: null, caPcell: null, caScell: null, pci: null, earfcn: null,
    cellId: null,
    tempC: info.optical ? info.optical.tempC : null,
    wanIp: wan.ip || null, wanType: wan.type || null,
    online: !!(wan.ip || wan.status === 'Connected' ||
      info.eth.some(function (e) { return e.up; })),
    dataOn: !!(wan.ip || wan.status === 'Connected'),
    downMbps: prev.downMbps === undefined ? null : prev.downMbps,
    upMbps: prev.upMbps === undefined ? null : prev.upMbps,
    sessionBytes: (rx !== null && tx !== null &&
      rx !== undefined && tx !== undefined) ? rx + tx : null,
    sessionDown: rx, sessionUp: tx,
    monthBytes: null, monthDown: null, monthUp: null,
    apn: wan.type || null, bearer: null,
    staNum: info.devices.length || null
  };
}
/* Discover real page paths from the router menu/index links. */
async function discoverHuaweiLinks() {
  if (state.hwLinks) return state.hwLinks;
  var seeds = ['/index.asp', '/html/index.asp', '/frame.asp',
               '/html/frame.asp', '/menu.asp'];
  var links = [];
  for (var i = 0; i < seeds.length; i++) {
    var r = await httpReq('GET', seeds[i], null, huaweiHeaders('/'),
      { timeout: 6 });
    diag('Huawei menu ' + seeds[i],
      C.huaweiPageDiag('menu', seeds[i], r)
        .replace('menu ' + seeds[i] + ': ', ''));
    if (r.error || r.status !== 200 || !r.body) continue;
    C.extractHuaweiLinks(r.body, seeds[i]).forEach(function (l) {
      if (links.indexOf(l) < 0) links.push(l);
    });
    if (links.length >= 5) break;
  }
  state.hwLinks = links;
  diag('Huawei menu link', links.length + 'টি page পাওয়া গেছে');
  return links;
}
function huaweiCandidates(key, links) {
  var grp = C.HUAWEI_PAGES.filter(function (g) { return g.key === key; })[0];
  var out = [];
  if (state.hwGoodPaths[key]) out.push(state.hwGoodPaths[key]);
  C.huaweiDiscoveredPaths(links || [], key)
    .concat(grp ? grp.paths : [])
    .forEach(function (path) { if (out.indexOf(path) < 0) out.push(path); });
  return out;
}
/* Try every candidate until one returns parseable data. HTML shell /
   login pages are rejected (v1.4 accepted the first HTTP 200, so a
   shell shadowed every real fallback path). */
async function fetchHuaweiGroup(key, links, formats) {
  var paths = huaweiCandidates(key, links);
  for (var i = 0; i < paths.length; i++) {
    var r = await httpReq('GET', paths[i], null,
      huaweiHeaders('/index.asp'), { timeout: 8 });
    diag('Huawei ' + key, C.huaweiPageDiag(key, paths[i], r)
      .replace(key + ' ' + paths[i] + ': ', paths[i] + ' '));
    if (r.error || r.status !== 200 || !r.body) continue;
    formats.push(C.classifyHuaweiPage(r.body));
    if (C.huaweiAcceptPage(r.body)) {
      state.hwGoodPaths[key] = paths[i];
      return r.body;
    }
    /* shell/login/html without data: keep trying fallbacks */
  }
  return null;
}
async function fetchHuaweiPages(force) {
  if (state.hwBusy) return state.huaweiInfo;
  if (!force && state.huaweiInfo && Date.now() - state.hwLastFull < 15000) {
    return state.huaweiInfo;
  }
  state.hwBusy = true;
  try {
    var links = await discoverHuaweiLinks();
    var pageMap = {}, got = 0, formats = [], g, body;
    for (g = 0; g < C.HUAWEI_PAGES.length; g++) {
      body = await fetchHuaweiGroup(C.HUAWEI_PAGES[g].key, links, formats);
      if (body) { pageMap[C.HUAWEI_PAGES[g].key] = body; got++; }
    }
    /* Session expiry: mostly login pages + no data -> ONE re-login
       with the password already entered this session, then one retry.
       hwReloginDone stops any loop. */
    if (got === 0 && C.huaweiSessionExpired(formats) &&
        state.password && !state.hwReloginDone) {
      state.hwReloginDone = true;
      diag('Huawei session', 'মেয়াদ শেষ মনে হচ্ছে — একবার আবার login চেষ্টা');
      var relogin = await huaweiLoginAttempt(state.password, true);
      diag('Huawei re-login', relogin.ok ? 'সফল' : 'হয়নি');
      if (relogin.ok) {
        links = await discoverHuaweiLinks();
        formats = [];
        for (g = 0; g < C.HUAWEI_PAGES.length; g++) {
          body = await fetchHuaweiGroup(C.HUAWEI_PAGES[g].key, links, formats);
          if (body) { pageMap[C.HUAWEI_PAGES[g].key] = body; got++; }
        }
      } else {
        state.message = 'Huawei session শেষ হয়ে গেছে। আবার login করুন।';
        state.messageError = true;
      }
    }
    if (got > 0) state.hwReloginDone = false;
    var info = C.parseHuaweiPages(pageMap);
    info.pagesGot = got;
    diag('Huawei তথ্য', 'page পাওয়া গেছে ' + got + 'টি, WAN ' +
      info.wan.length + 'টি, device ' + info.devices.length +
      'টি, Wi-Fi ' + info.wifi.length + 'টি, port ' + info.eth.length +
      'টি, key: ' + info.keysFound.slice(0, 20).join(','));
    if (!state.hwUpnpNoted) {
      state.hwUpnpNoted = true;
      diag('Huawei UPnP', 'Scriptable-এ SSDP/UDP নেই বলে UPnP backup ' +
        'iPhone-এ সম্ভব না — Eth Port counter দিয়েই live speed');
    }
    state.huaweiInfo = info;
    state.hwLastFull = Date.now();
    state.dashboard = huaweiDashData(info);
    state.dashboardFetchedAt = Date.now();
    state.devices = info.devices;
    state.wifiAps = info.wifi;
    return info;
  } finally { state.hwBusy = false; }
}
/* Live Huawei speed counters: Eth Port Information first (WAN port,
   else busiest up port), then WAN traffic counters. No UPnP in
   Scriptable (no SSDP/UDP) — noted honestly in diagnostics. */
async function fetchHuaweiTraffic() {
  var links = state.hwLinks || [];
  var ethPaths = huaweiCandidates('eth', links);
  for (var i = 0; i < ethPaths.length; i++) {
    var r = await httpReq('GET', ethPaths[i], null,
      huaweiHeaders('/index.asp'), { timeout: 4 });
    if (r.error || r.status !== 200 || !r.body ||
        !C.huaweiAcceptPage(r.body)) continue;
    var info = C.parseHuaweiPages({ eth: r.body });
    var wanPort = info.eth.filter(function (e) {
      return e.wan && e.up && e.rxBytes !== null;
    })[0];
    var upPorts = info.eth.filter(function (e) {
      return e.up && e.rxBytes !== null && e.txBytes !== null;
    });
    var pick = wanPort || (upPorts.length === 1 ? upPorts[0] : null);
    if (!pick && upPorts.length > 1) {
      /* No WAN badge: summing LAN ports would double-count; use the
         busiest port as the approximation source. */
      upPorts.sort(function (a, b) { return b.rxBytes - a.rxBytes; });
      pick = upPorts[0];
    }
    if (pick) {
      return { rxBytes: pick.rxBytes, txBytes: pick.txBytes,
        source: 'eth:' + pick.name };
    }
    break; /* page parsed but no counters: try traffic */
  }
  var trafficPaths = huaweiCandidates('traffic', links);
  for (var j = 0; j < trafficPaths.length; j++) {
    var tr = await httpReq('GET', trafficPaths[j], null,
      huaweiHeaders('/index.asp'), { timeout: 4 });
    if (tr.error || tr.status !== 200 || !tr.body ||
        !C.huaweiAcceptPage(tr.body)) continue;
    var tinfo = C.parseHuaweiPages({ traffic: tr.body });
    if (tinfo.traffic.rxBytes !== null && tinfo.traffic.txBytes !== null) {
      return { rxBytes: tinfo.traffic.rxBytes,
        txBytes: tinfo.traffic.txBytes, source: 'traffic' };
    }
    break;
  }
  return null;
}
async function huaweiReboot() {
  for (var i = 0; i < C.HUAWEI_REBOOT_PAGES.length; i++) {
    var page = C.HUAWEI_REBOOT_PAGES[i];
    var r = await httpReq('GET', page, null,
      huaweiHeaders('/index.asp'), { timeout: 8 });
    diag('Huawei reboot খোঁজা', C.huaweiPageDiag('reboot', page, r)
      .replace('reboot ' + page + ': ', page + ' '));
    if (r.error || r.status !== 200) continue;
    if (C.classifyHuaweiPage(r.body) === 'login-page') continue;
    var token = C.parseHuaweiToken(r.body);
    diag('Huawei reboot page', page + ' token ' + (token ? 'পাওয়া গেছে' : 'নেই'));
    if (!token) continue;
    var req = C.huaweiRebootRequest(token, page.replace(/^\//, ''));
    var pr = await httpReq('POST', req.path, req.body,
      { 'Referer': 'http://' + state.ip + page });
    diag('Huawei reboot', pr.error ? pr.error : ('HTTP ' + pr.status));
    if (pr.error) return { ok: false, error: netErrorText(pr.error) };
    state.cookies = {};
    kcSet('rc_cookies_huawei', '');
    state.loggedIn = false;
    return { ok: true };
  }
  return { ok: false, error: 'এই firmware-এ Reboot-এর নিরাপদ command ' +
    'পাওয়া যায়নি। Router-এর web page (System Tools → Reboot) থেকে করুন।' };
}

async function fetchDevices() {
  var strategies = C.deviceStrategies();
  for (var i = 0; i < strategies.length; i++) {
    var s = strategies[i];
    var r = await zteGet(s.cmds, { single: s.single });
    if (r.error) {
      diag('Devices ' + s.label, 'ব্যর্থ (' + r.error + ')');
      if (r.error === 'unreachable' || r.error === 'timeout') break;
      continue;
    }
    var devices = C.parseZteDevices(r.data);
    diag('Devices ' + s.label, devices.length + 'টি; key: ' + C.keySummary(r.data));
    if (devices.length) { state.devices = devices; return { ok: true }; }
  }
  /* Fallback: per-AP station counts so the page can at least show how
     many devices are connected, even if the list endpoint is empty. */
  var wifi = await fetchWifi();
  var total = null;
  if (wifi.ok && state.wifiAps && state.wifiAps.length) {
    total = 0;
    state.wifiAps.forEach(function (ap) {
      if (ap.stations !== null && ap.stations !== undefined) total += ap.stations;
    });
  }
  state.devices = [];
  state.deviceCountFallback = total;
  return { ok: true };
}

async function fetchSms() {
  var cap = await zteGet('sms_capacity_info', { single: true });
  if (!cap.error) {
    state.smsCapacity = C.parseSmsCapacity(cap.data);
    diag('SMS capacity', C.keySummary(cap.data));
  }
  var unread = await zteGet('sms_unread_num,sms_dev_unread_num,sms_sim_unread_num');
  var routerUnread = null;
  if (!unread.error) {
    routerUnread = C.parseSmsCapacity(unread.data).unread;
    if (!state.smsCapacity) state.smsCapacity = {};
    state.smsCapacity.unread = routerUnread;
  }
  /* v1.7 fix: query EVERY store/tag variant and walk EVERY page,
     then merge + sort newest first. The old loader stopped at the
     first variant with any messages, so new SMS in the other store
     / tag filter / later page never appeared, even on Refresh.
     Every request is a fresh router query (cache-buster). */
  var plan = C.smsFetchPlan();
  var lists = [], totalFetched = 0;
  for (var i = 0; i < plan.length; i++) {
    var seenPages = {}, planCount = 0, planPages = 0, planError = '';
    for (var page = 0; page < C.SMS_MAX_PAGES; page++) {
      var path = C.smsQueryPath(plan[i].mem, plan[i].tags, page) +
        '&_=' + Date.now() + '_' + i + '_' + page;
      var r = await httpReq('GET', path, null, C.zteAjaxHeaders(state.ip));
      if (r.error) { planError = r.error; break; }
      var parsed = C.parseJsonTolerant(r.body);
      if (!parsed.ok) break;
      var messages = C.parseZteSms(parsed.data);
      if (messages === null || !messages.length) break;
      var sig = C.smsPageSignature(messages);
      if (seenPages[sig]) break; /* firmware repeats page 0 */
      seenPages[sig] = true;
      lists.push(messages);
      planCount += messages.length;
      planPages++;
      totalFetched += messages.length;
    }
    diag('SMS ' + plan[i].label,
      planError ? 'ব্যর্থ (' + planError + ')'
        : planCount + 'টি (' + planPages + ' page)');
    if (planError === 'unreachable' || planError === 'timeout') break;
  }
  state.sms = C.mergeSmsMessages(lists);
  var listUnread = state.sms.filter(function (m) { return m.unread; }).length;
  state.smsUnread = routerUnread === null ? listUnread
    : Math.max(routerUnread, listUnread);
  state.smsFetchedAt = Date.now();
  diag('SMS মোট', state.sms.length + 'টি (আনা ' + totalFetched +
    'টি, নতুন/না-পড়া ' + state.smsUnread + 'টি)');
  return { ok: true };
}

async function fetchWifi() {
  var path = '/goform/goform_get_cmd_process?isTest=false&cmd=queryAccessPointInfo&_=' + Date.now();
  var r = await httpReq('GET', path, null, C.zteAjaxHeaders(state.ip));
  if (!r.error) {
    var parsed = C.parseJsonTolerant(r.body);
    if (parsed.ok) {
      var aps = C.parseZteWifi(parsed.data);
      diag('Wi-Fi queryAccessPointInfo', aps.length + 'টি AP; key: ' + C.keySummary(parsed.data));
      if (aps.length) { state.wifiAps = aps; return { ok: true }; }
    } else {
      diag('Wi-Fi queryAccessPointInfo', 'JSON না');
    }
  } else {
    diag('Wi-Fi queryAccessPointInfo', 'ব্যর্থ (' + r.error + ')');
  }
  var merged = {};
  var batches = [
    'wifi_chip1_ssid1_ssid,wifi_chip1_ssid1_auth_mode,wifi_chip1_ssid1_switch_onoff,wifi_chip1_ssid1_access_sta_num',
    'wifi_chip2_ssid1_ssid,wifi_chip2_ssid1_auth_mode,wifi_chip2_ssid1_switch_onoff,wifi_chip2_ssid1_access_sta_num'
  ];
  for (var i = 0; i < batches.length; i++) {
    var b = await zteGet(batches[i]);
    if (!b.error) Object.assign(merged, b.data);
  }
  state.wifiAps = C.parseZteWifi(merged);
  diag('Wi-Fi fallback', state.wifiAps.length + 'টি AP');
  return { ok: true };
}

/* ---------- HTML rendering (WebView) ---------- */
function esc(v) {
  return String(v === null || v === undefined ? '' : v)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
function actionUrl(action, extra) {
  var url = 'scriptable:///run?scriptName=' + encodeURIComponent(SCRIPT_NAME) +
    '&action=' + encodeURIComponent(action);
  if (extra) {
    Object.keys(extra).forEach(function (k) {
      url += '&' + encodeURIComponent(k) + '=' + encodeURIComponent(extra[k]);
    });
  }
  return url;
}
function val(v, suffix) {
  if (v === null || v === undefined || v === '') return 'পাওয়া যায়নি';
  return esc(v) + (suffix || '');
}
function numVal(v, suffix) {
  if (v === null || v === undefined || isNaN(v)) return 'পাওয়া যায়নি';
  return esc(v) + (suffix || '');
}

/* iPhone layout: Scriptable presents the WebView full-screen UNDER the
   iOS status bar / Dynamic Island, with its own floating X (top-left) and
   share (top-right) buttons overlaid roughly 55–113pt from the top
   (seen on Mojahid's real iPhone photo, 2026-12-14). .topspacer reserves
   that whole zone on every page so title/Refresh/pills start below the
   chrome buttons and never overlap them. */
var RC_CSS =
  '*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}' +
  'html,body{overflow-x:hidden;max-width:100%}' +
  'body{margin:0;font-family:-apple-system,Helvetica,Arial,sans-serif;' +
  '-webkit-text-size-adjust:100%;background:#0b1020;color:#eef2ff;' +
  'background-image:radial-gradient(700px 420px at 15% -5%,rgba(20,184,166,.28),transparent 60%),' +
  'radial-gradient(700px 460px at 90% 0%,rgba(124,58,237,.30),transparent 60%),' +
  'radial-gradient(600px 500px at 50% 110%,rgba(37,99,235,.20),transparent 60%);' +
  'padding:0 calc(14px + env(safe-area-inset-right,0px)) ' +
  'calc(96px + env(safe-area-inset-bottom,0px)) ' +
  'calc(14px + env(safe-area-inset-left,0px))}' +
  '.topspacer{height:max(118px,calc(env(safe-area-inset-top,0px) + 66px))}' +
  'a{color:inherit;text-decoration:none}' +
  '.head{display:flex;justify-content:space-between;align-items:center;' +
  'gap:10px;margin:0 0 12px}.head>div{min-width:0}' +
  '.head h1{font-size:21px;margin:0;white-space:nowrap}' +
  '.head .sub{color:#9fb0d8;font-size:12px;margin-top:2px;line-height:1.4}' +
  '.refresh{flex:0 0 auto;display:inline-flex;align-items:center;' +
  'justify-content:center;min-height:44px;background:#1b2547;' +
  'border:1px solid #2c3a6b;border-radius:999px;' +
  'padding:10px 15px;font-size:14px;font-weight:700}' +
  '.pills{display:flex;gap:8px;margin-bottom:12px}' +
  '.pill{flex:1 1 0;min-width:0;display:flex;align-items:center;' +
  'justify-content:center;min-height:44px;text-align:center;' +
  'white-space:nowrap;padding:10px 6px;border-radius:999px;' +
  'background:#141c38;border:1px solid #26325e;color:#aebadd;font-size:13px;font-weight:700}' +
  '.pill.sel{background:linear-gradient(90deg,#6366f1,#a855f7);color:#fff;border-color:transparent;box-shadow:0 6px 16px rgba(139,92,246,.4)}' +
  '.livebar{display:flex;align-items:center;gap:8px;margin:0 0 12px;' +
  'font-size:13px;font-weight:700;color:#5eead4}' +
  '.livebar .lt{color:#9fb0d8;font-weight:600;font-size:12px}' +
  '.msg{background:#123524;border:1px solid #1f7a4d;color:#b7f4d2;border-radius:14px;' +
  'padding:10px 12px;margin-bottom:12px;font-size:14px;line-height:1.5}' +
  '.msg.err{background:#3a1620;border-color:#8a2b3d;color:#ffc9d2}' +
  '.signal{background:linear-gradient(135deg,#0f766e 0%,#059669 45%,#22c55e 100%);' +
  'border-radius:26px;padding:18px;color:#fff;position:relative;overflow:hidden;' +
  'box-shadow:0 14px 34px rgba(16,185,129,.30)}' +
  '.signal::after{content:"";position:absolute;width:230px;height:230px;border-radius:50%;' +
  'background:radial-gradient(circle,rgba(255,255,255,.28),transparent 65%);top:-110px;right:-60px}' +
  '.hero-top{display:flex;gap:12px;align-items:center;position:relative;z-index:1}' +
  '.kicker{font-size:12px;font-weight:600;opacity:.88}' +
  '.siginfo .quality{font-size:13px;opacity:.92;margin:2px 0 8px}' +
  '.hero-extra{margin-top:11px;font-size:12px;opacity:.92;position:relative;z-index:1}' +
  '.ring{position:relative;width:104px;height:104px;flex:0 0 104px}' +
  '.ring svg{transform:rotate(-90deg);width:100%;height:100%;display:block}' +
  '.ring .pct{position:absolute;inset:0;display:flex;flex-direction:column;' +
  'align-items:center;justify-content:center;font-weight:800}' +
  '.ring .pct b{font-size:26px;line-height:1}.ring .pct span{font-size:11px;opacity:.85}' +
  '.siginfo{flex:1;min-width:0}.siginfo .op{font-size:18px;font-weight:800}' +
  '.siginfo .net{font-size:13px;opacity:.9;margin:2px 0 8px}' +
  '.chips{display:flex;flex-wrap:wrap;gap:6px}' +
  '.chip{background:rgba(255,255,255,.16);border:1px solid rgba(255,255,255,.25);' +
  'border-radius:14px;padding:6px 10px;font-size:12px;font-weight:700;backdrop-filter:blur(6px)}' +
  '.chip small{display:block;font-size:9px;letter-spacing:.6px;opacity:.85;font-weight:800}' +
  '.grid{display:flex;gap:11px;margin-top:12px}.card{flex:1;background:rgba(255,255,255,.06);' +
  'border:1px solid rgba(255,255,255,.12);border-radius:20px;padding:14px;min-width:0;backdrop-filter:blur(8px)}' +
  '.card .label{color:#93a5d4;font-size:12px;font-weight:700}' +
  '.card .big{font-size:24px;font-weight:800;margin:3px 0}' +
  '.card .unit{font-size:12px;color:#93a5d4;font-weight:700}' +
  '.spark{width:100%;height:34px;margin-top:6px}' +
  '.section{margin-top:16px}.section h2{font-size:16px;margin:0 0 9px}' +
  '.actions{display:flex;gap:8px}' +
  '.qa{flex:1 1 0;min-width:0;min-height:76px;display:flex;' +
  'flex-direction:column;align-items:center;justify-content:center;' +
  'text-align:center;background:rgba(255,255,255,.06);' +
  'border:1px solid rgba(255,255,255,.12);border-radius:18px;padding:10px 3px;font-size:12px;font-weight:700;line-height:1.35}' +
  '.qa .ic{display:flex;align-items:center;justify-content:center;width:42px;height:42px;' +
  'border-radius:14px;font-size:20px;margin-bottom:6px;color:#fff}' +
  '.qa small{color:#93a5d4;font-weight:600;font-size:11px}' +
  '.t-green{background:linear-gradient(135deg,#059669,#4ade80)}' +
  '.t-orange{background:linear-gradient(135deg,#ea580c,#f59e0b)}' +
  '.t-blue{background:linear-gradient(135deg,#2563eb,#38bdf8)}' +
  '.t-pink{background:linear-gradient(135deg,#db2777,#a855f7)}' +
  '.qa.danger{border-color:#6b2436}.qa.on{border-color:#1f7a4d;background:#0f2c1e}' +
  '.rows{background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.12);border-radius:20px;overflow:hidden;backdrop-filter:blur(8px)}' +
  '.row{display:flex;justify-content:space-between;gap:12px;padding:11px 13px;' +
  'border-bottom:1px solid #1c2850;font-size:14px}.row:last-child{border-bottom:0}' +
  '.row .k{color:#93a5d4}.row .v{font-weight:700;text-align:right;word-break:break-all}' +
  '.bar{height:10px;background:#1b2547;border-radius:999px;overflow:hidden;margin-top:8px}' +
  '.bar i{display:block;height:100%;background:linear-gradient(90deg,#0ea5a4,#22c55e)}' +
  '.item{background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.12);border-radius:16px;backdrop-filter:blur(8px);' +
  'padding:12px 13px;margin-bottom:9px;min-height:44px}' +
  '.item .t{font-weight:800;font-size:15px}.item .s{color:#93a5d4;font-size:12px;margin-top:3px;line-height:1.5}' +
  '.item .body{font-size:14px;line-height:1.6;margin-top:7px;white-space:pre-wrap;word-break:break-word}' +
  '.empty{text-align:center;color:#93a5d4;padding:28px 16px;line-height:1.7;font-size:14px}' +
  '.tabs{position:fixed;left:0;right:0;bottom:0;display:flex;' +
  'background:rgba(10,15,32,.96);border-top:1px solid #22305c;' +
  'padding:6px calc(6px + env(safe-area-inset-right,0px)) ' +
  'calc(6px + env(safe-area-inset-bottom,0px)) ' +
  'calc(6px + env(safe-area-inset-left,0px))}' +
  '.tab{flex:1 1 0;min-width:0;min-height:48px;display:flex;' +
  'flex-direction:column;align-items:center;justify-content:center;' +
  'text-align:center;color:#8fa1cf;font-size:11px;font-weight:700;padding:5px 0}' +
  '.tab .ic{display:block;font-size:19px;margin-bottom:2px}' +
  '.tab.sel{color:#fff}.tab.sel .ic{background:linear-gradient(90deg,#6366f1,#a855f7);border-radius:999px;padding:2px 12px}' +
  '.qrbox{background:#fff;border-radius:18px;padding:14px;max-width:280px;margin:12px auto}' +
  '.qrbox svg{width:100%;height:auto;display:block}' +
  '.center{text-align:center}.muted{color:#93a5d4;font-size:13px;line-height:1.6}' +
  '.warn{background:#33270d;border:1px solid #8a6d1f;color:#ffe1a1;border-radius:14px;' +
  'padding:10px 12px;font-size:13px;line-height:1.6;margin:10px 0}' +
  '.diag{font-size:12px;line-height:1.7;word-break:break-word}' +
  '.foot{text-align:center;color:#5f6f9d;font-size:11px;margin-top:18px;line-height:1.6}' +

  '.port-list{display:flex;flex-direction:column;gap:8px;margin-top:4px}' +
  '.port{display:flex;align-items:center;gap:11px;border:1px solid rgba(255,255,255,.12);' +
  'border-radius:16px;padding:11px 12px;background:rgba(255,255,255,.05)}' +
  '.port.wan{border:1.5px solid #22c55e;background:rgba(34,197,94,.10)}' +
  '.port .p-icon{width:40px;height:40px;border-radius:13px;flex:none;display:flex;' +
  'align-items:center;justify-content:center;font-size:19px;background:rgba(128,145,190,.18)}' +
  '.port.on .p-icon{background:linear-gradient(135deg,#059669,#4ade80)}' +
  '.port .p-main{flex:1;min-width:0}' +
  '.port .p-name{font-size:14px;font-weight:800;display:flex;align-items:center;gap:7px;flex-wrap:wrap}' +
  '.wan-badge{font-size:10px;font-weight:800;color:#052e16;background:linear-gradient(90deg,#4ade80,#a3e635);padding:2px 8px;border-radius:999px}' +
  '.lan-badge{font-size:10px;font-weight:800;color:#dbeafe;background:linear-gradient(90deg,#2563eb,#38bdf8);padding:2px 8px;border-radius:999px}' +
  '.port .p-meta{font-size:12px;color:#93a5d4;margin-top:2px;line-height:1.45}' +
  '.port .p-state{text-align:right;flex:none}' +
  '.port .p-state .st{font-size:12px;font-weight:800;color:#8fa1cf}' +
  '.port.on .p-state .st{color:#22c55e}' +
  '.port .p-state .sp{font-size:11px;color:#93a5d4;margin-top:3px;max-width:100px;line-height:1.4}' +
  '.mode-opt{display:flex;gap:10px;align-items:center;width:100%;text-align:left;' +
  'border:1px solid rgba(255,255,255,.14);border-radius:14px;padding:11px 12px;margin-top:8px;' +
  'background:rgba(255,255,255,.04);color:#eef2ff;font-size:13px;min-height:48px}' +
  '.mode-opt.sel{border-color:#22c55e;background:rgba(34,197,94,.10)}' +
  '.mode-opt small{display:block;color:#93a5d4;margin-top:2px;line-height:1.45;font-weight:600}' +
  '.mode-opt .now{margin-left:auto;flex:none;font-size:10px;font-weight:800;color:#052e16;' +
  'background:linear-gradient(90deg,#4ade80,#a3e635);padding:2px 8px;border-radius:999px}' +
  '.login{padding:10px 2px 20px;text-align:center}' +
  '.login .logo{width:76px;height:76px;margin:0 auto 14px;border-radius:24px;display:flex;' +
  'align-items:center;justify-content:center;font-size:38px;color:#fff;' +
  'background:linear-gradient(135deg,#0d9488,#22c55e 55%,#6366f1);box-shadow:0 16px 36px rgba(34,197,94,.35)}' +
  '.login h2{margin:0;font-size:27px;font-weight:800}' +
  '.login .tag{color:#93a5d4;font-size:13px;margin:6px 0 20px;line-height:1.5}' +
  '.login-card{text-align:left;background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.12);' +
  'border-radius:24px;padding:18px;backdrop-filter:blur(8px)}' +
  '.field{margin-bottom:14px}.field label{display:block;font-size:12px;font-weight:800;color:#93a5d4;margin-bottom:6px}' +
  '.field input{width:100%;min-height:50px;border-radius:14px;border:1px solid rgba(255,255,255,.16);' +
  'background:rgba(10,15,32,.55);color:#fff;font-size:16px;padding:12px 14px;outline:none}' +
  '.remember{display:flex;gap:9px;align-items:center;font-size:13px;color:#c3cfe8;margin:4px 0 16px;min-height:44px}' +
  '.remember input{width:20px;height:20px;flex:none}' +
  '.connect{display:flex;align-items:center;justify-content:center;width:100%;min-height:56px;' +
  'border:0;border-radius:16px;color:#fff;font-size:17px;font-weight:800;cursor:pointer;' +
  'background:linear-gradient(90deg,#0d9488,#22c55e);box-shadow:0 12px 26px rgba(34,197,94,.35)}' +
  '.demo-btn{display:flex;align-items:center;justify-content:center;width:100%;min-height:50px;margin-top:10px;' +
  'border-radius:16px;border:1px solid rgba(255,255,255,.18);background:rgba(255,255,255,.05);' +
  'color:#eef2ff;font-size:15px;font-weight:700}' +
  '.login .note{font-size:12px;color:#93a5d4;line-height:1.6;margin:16px 6px 0}' +
  '.login .dev{font-size:12px;color:#93a5d4;margin-top:14px}.login .dev b{color:#eef2ff}' +
  '.gauge-card{margin-top:12px;text-align:center;padding:18px 15px 14px;position:relative;overflow:hidden}' +
  '.gauge{position:relative;width:250px;max-width:100%;margin:2px auto 0}' +
  '.gauge svg{width:100%;display:block;overflow:visible}' +
  '.gauge .g-track{stroke:rgba(128,145,190,.25)}' +
  '.gauge .g-arc{stroke:url(#ggrad);stroke-linecap:round;transition:stroke-dashoffset .18s linear}' +
  '.gauge .g-needle{stroke:#fbbf24;stroke-linecap:round;transition:transform .18s linear;transform-origin:125px 118px}' +
  '.gauge .g-val{position:absolute;left:0;right:0;bottom:2px;text-align:center}' +
  '.gauge .g-val b{font-size:44px;font-weight:800;letter-spacing:-1px;line-height:1}' +
  '.gauge .g-val span{display:block;font-size:12px;color:#93a5d4;font-weight:700;margin-top:3px}' +
  '.st-phase{font-size:14px;font-weight:700;color:#5eead4;margin:8px 0 12px;min-height:20px}' +
  '.st-results{display:flex;gap:9px;margin-bottom:14px}' +
  '.st-res{flex:1;background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.12);border-radius:16px;padding:11px 4px}' +
  '.st-res.active{border-color:#2dd4bf}' +
  '.st-res small{display:block;font-size:10px;font-weight:800;letter-spacing:.5px;color:#93a5d4}' +
  '.st-res b{font-size:21px}.st-res i{font-style:normal;font-size:11px;color:#93a5d4}' +
  '.bigbtn{display:flex;align-items:center;justify-content:center;width:100%;min-height:56px;border-radius:16px;' +
  'color:#fff;font-size:17px;font-weight:800;background:linear-gradient(90deg,#0d9488,#22c55e);' +
  'box-shadow:0 12px 26px rgba(34,197,94,.35)}' +
  '.seg{display:flex;gap:8px;margin:10px 0}.seg a{flex:1;display:flex;align-items:center;justify-content:center;' +
  'min-height:48px;border-radius:14px;border:1px solid rgba(255,255,255,.14);background:rgba(255,255,255,.05);' +
  'font-weight:800;font-size:13px;text-align:center;padding:6px}' +
  '.seg a.sel{background:linear-gradient(90deg,#6366f1,#a855f7);color:#fff;border-color:transparent}' +
  '.server-list{display:flex;flex-direction:column;gap:8px}' +
  '.server-opt{display:flex;align-items:center;gap:10px;min-height:50px;border:1px solid rgba(255,255,255,.14);' +
  'border-radius:14px;padding:10px 12px;background:rgba(255,255,255,.04);font-weight:700;font-size:14px}' +
  '.server-opt.sel{border-color:#22c55e;background:rgba(34,197,94,.10)}' +
  '.server-opt .now{margin-left:auto;flex:none;font-size:10px;font-weight:800;color:#052e16;' +
  'background:linear-gradient(90deg,#4ade80,#a3e635);padding:2px 8px;border-radius:999px}' +
  '.hist-graph{display:flex;align-items:flex-end;gap:8px;height:78px;margin-top:10px}' +
  '.hist-graph .col{flex:1;display:flex;flex-direction:column;align-items:center;justify-content:flex-end;height:100%}' +
  '.hist-graph .col i{display:block;width:100%;max-width:34px;border-radius:7px 7px 3px 3px;' +
  'background:linear-gradient(180deg,#2dd4bf,#059669)}' +
  '.hist-graph .col.low i{background:linear-gradient(180deg,#fbbf24,#ea580c)}' +
  '.hist-graph .col span{font-size:10px;color:#93a5d4;margin-top:5px}' +
  '.hist-row{display:flex;align-items:center;gap:10px;border:1px solid rgba(255,255,255,.12);' +
  'border-radius:15px;padding:10px 12px;background:rgba(255,255,255,.05);margin-top:8px}' +
  '.hist-row .h-main{flex:1;min-width:0}.hist-row .h-when{font-size:13px;font-weight:800}' +
  '.hist-row .h-meta{font-size:11px;color:#93a5d4;margin-top:2px;line-height:1.5}' +
  '.hist-row .h-speed{text-align:right;flex:none}.hist-row .h-speed b{font-size:15px;display:block}' +
  '.good-badge{display:inline-block;font-size:10px;font-weight:800;color:#052e16;padding:2px 9px;border-radius:999px;' +
  'background:linear-gradient(90deg,#4ade80,#a3e635);white-space:nowrap;margin-top:3px}' +
  '.bad-badge{display:inline-block;font-size:10px;font-weight:800;color:#431407;padding:2px 9px;border-radius:999px;' +
  'background:linear-gradient(90deg,#fbbf24,#fb923c);white-space:nowrap;margin-top:3px}' +
  '@media (max-width:380px){.head h1{font-size:19px}' +
  '.refresh{padding:10px 12px;font-size:13px}.pill{font-size:12px}' +
  '.signal{padding:13px;gap:10px}' +
  '.ring{width:88px;height:88px;flex-basis:88px}' +
  '.ring .pct b{font-size:22px}.chip{font-size:11px;padding:4px 7px}' +
  '.card .big{font-size:21px}.qa{font-size:11px}}';

function pageShell(title, activeTab, content) {
  var tabs = [
    ['home', '⌂', 'Home'], ['speed', '🚀', 'Speed'],
    ['signal', '📶', 'Signal'], ['devices', '▦', 'Devices'],
    ['sms', '✉', 'SMS'], ['more', '•••', 'More']
  ];
  var tabHtml = tabs.map(function (t) {
    return '<a class="tab' + (t[0] === activeTab ? ' sel' : '') + '" href="' +
      actionUrl(t[0]) + '"><span class="ic">' + t[1] + '</span>' + t[2] + '</a>';
  }).join('');
  return '<!DOCTYPE html><html lang="bn"><head><meta charset="utf-8">' +
    '<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">' +
    '<title>' + esc(title) + '</title><style>' + RC_CSS + '</style></head><body>' +
    '<div class="topspacer" aria-hidden="true"></div>' +
    content +
    '<div class="foot">Router Control iOS v' + RC_VERSION + ' • তৈরি: Mujahid<br>' +
    'Password শুধু এই iPhone-এ থাকে, কোথাও পাঠানো হয় না।</div>' +
    '<nav class="tabs">' + tabHtml + '</nav></body></html>';
}

function headerHtml(subtitle) {
  return '<div class="head"><div><h1>Router Control</h1>' +
    '<div class="sub">' + esc(subtitle) + '</div></div>' +
    '<a class="refresh" href="' + actionUrl('refresh') + '">↻ Refresh</a></div>' +
    '<div class="pills">' +
    '<a class="pill' + (state.model === 'zte' ? ' sel' : '') + '" href="' +
      actionUrl('switch', { model: 'zte' }) + '">ZTE MC801A</a>' +
    '<a class="pill' + (state.model === 'huawei' ? ' sel' : '') + '" href="' +
      actionUrl('switch', { model: 'huawei' }) + '">Huawei DG8245W2</a></div>' +
    (state.message ? '<div class="msg' + (state.messageError ? ' err' : '') + '">' +
      esc(state.message) + '</div>' : '') +
    (state.demo ? '<div class="warn"><b>Demo mode:</b> এগুলো নমুনা তথ্য, আসল router-এর না। ' +
      'আসল তথ্যের জন্য <a href="' + actionUrl('settings') +
      '"><b>এখানে চাপ দিয়ে login করুন</b></a>।</div>' : '');
}

function sparklineSvg(values, color, id) {
  var nums = (values || []).filter(function (v) {
    return v !== null && v !== undefined && !isNaN(parseFloat(v));
  }).map(function (v) { return parseFloat(v); });
  var points = nums.length >= 2 ? C.sparklinePoints(nums, 100, 34, 3)
    : '0,28 100,28';
  return '<svg class="spark" viewBox="0 0 100 34" preserveAspectRatio="none">' +
    '<polyline' + (id ? ' id="' + id + '"' : '') + ' points="' + points +
    '" fill="none" stroke="' + color +
    '" stroke-width="2.5" stroke-linejoin="round" stroke-linecap="round"/></svg>';
}
/* Page-side live updater: native loop calls window.__rcLive(payload)
   via evaluateJavaScript. Only text/attributes change — no reload,
   scroll position and taps are preserved. Returns false if the
   dashboard DOM is not present (so native side can fall back). */
var RC_LIVE_JS =
  '<script>var __rcLastLive=Date.now(),__rcWatchFired=false;' +
  'setInterval(function(){' +
  'if(!__rcWatchFired&&Date.now()-__rcLastLive>7000){' +
  '__rcWatchFired=true;' +
  'location.href="scriptable:///run?scriptName=' +
  encodeURIComponent(SCRIPT_NAME) +
  '&action=live-watchdog&scroll="+Math.round(window.scrollY||0);}' +
  '},1000);' +
  'window.__rcLive=function(p){__rcLastLive=Date.now();' +
  'function set(id,v){if(v===null||v===undefined)return true;' +
  'var e=document.getElementById(id);if(!e)return false;' +
  'var sm=e.querySelector?e.querySelector("small"):null;' +
  'if(sm){e.textContent="";e.appendChild(sm);' +
  'e.appendChild(document.createTextNode(v));}else e.textContent=v;' +
  'return true;}' +
  'var ok=true;' +
  'ok=set("rc-down",p.down)&&ok;ok=set("rc-up",p.up)&&ok;' +
  'ok=set("rc-pct",p.pct)&&ok;ok=set("rc-op",p.operator)&&ok;' +
  'ok=set("rc-net",p.netLine)&&ok;' +
  'ok=set("rc-sinr",p.sinr)&&ok;ok=set("rc-rsrp",p.rsrp)&&ok;' +
  'ok=set("rc-rsrq",p.rsrq)&&ok;ok=set("rc-band",p.band)&&ok;' +
  'ok=set("rc-temp",p.temp)&&ok;ok=set("rc-month",p.month)&&ok;' +
  'ok=set("rc-session",p.session)&&ok;' +
  'ok=set("rc-livetext",p.liveText)&&ok;' +
  'ok=set("rc-livetime",p.liveTime)&&ok;' +
  'var r=document.getElementById("rc-ring");' +
  'if(r&&p.ringDash)r.setAttribute("stroke-dasharray",p.ringDash);' +
  'var sd=document.getElementById("rc-spark-down");' +
  'if(sd&&p.downPoints)sd.setAttribute("points",p.downPoints);' +
  'var su=document.getElementById("rc-spark-up");' +
  'if(su&&p.upPoints)su.setAttribute("points",p.upPoints);' +
  'var bar=document.getElementById("rc-databar");' +
  'if(bar&&p.dataPct!==null&&p.dataPct!==undefined)' +
  'bar.style.width=p.dataPct+"%";' +
  'return ok;};</' + 'script>';


/* ---------- Modern Home pieces (demo design, iOS v1.5) ---------- */
function heroHtml(o) {
  var circumference = 2 * Math.PI * 44;
  var filled = o.pct === null || o.pct === undefined
    ? 0 : circumference * o.pct / 100;
  var chips = (o.chips || []).map(function (c) {
    return '<span class="chip"' + (c.id ? ' id="' + c.id + '"' : '') + '>' +
      (c.label ? '<small>' + esc(c.label) + '</small>' : '') +
      esc(c.value) + '</span>';
  }).join('');
  return '<div class="signal"><div class="hero-top"><div class="siginfo">' +
    '<div class="kicker" id="rc-op">' + esc(o.kicker) + '</div>' +
    '<div class="op">' + esc(o.title) + '</div>' +
    '<div class="quality" id="rc-net">' + esc(o.quality) + '</div>' +
    '<div class="chips">' + chips + '</div></div>' +
    '<div class="ring"><svg width="104" height="104" viewBox="0 0 104 104">' +
    '<circle cx="52" cy="52" r="44" fill="none" stroke="rgba(255,255,255,.25)" stroke-width="9"/>' +
    '<circle id="rc-ring" cx="52" cy="52" r="44" fill="none" stroke="#a7f3d0" stroke-width="9" ' +
    'stroke-linecap="round" stroke-dasharray="' + filled.toFixed(1) + ' ' +
    circumference.toFixed(1) + '"/></svg>' +
    '<div class="pct"><b id="rc-pct">' +
    (o.pct === null || o.pct === undefined ? (o.pctText || '--%')
      : o.pct + '%') + '</b>' +
    '<span>' + esc(o.ringLabel || 'Signal') + '</span></div></div></div>' +
    (o.extra ? '<div class="hero-extra">' + o.extra + '</div>' : '') +
    '</div>';
}
function speedCardsHtml(d, hist) {
  return '<div class="grid">' +
    '<div class="card"><div class="label">⬇ Download</div>' +
    '<div class="big"><span id="rc-down">' +
    (d.downMbps === null || d.downMbps === undefined
      ? '—' : esc(d.downMbps)) + '</span> <span class="unit">Mbps</span></div>' +
    sparklineSvg(hist.map(function (x) { return x.down; }), '#22d3ee',
      'rc-spark-down') + '</div>' +
    '<div class="card"><div class="label">⬆ Upload</div>' +
    '<div class="big"><span id="rc-up">' +
    (d.upMbps === null || d.upMbps === undefined
      ? '—' : esc(d.upMbps)) + '</span> <span class="unit">Mbps</span></div>' +
    sparklineSvg(hist.map(function (x) { return x.up; }), '#f472b6',
      'rc-spark-up') + '</div></div>';
}
function qaHtml(items) {
  return '<div class="section"><h2>Quick actions</h2><div class="actions">' +
    items.map(function (it) {
      return '<a class="qa" href="' + it.href + '">' +
        '<span class="ic ' + it.tile + '">' + it.icon + '</span>' +
        esc(it.title) +
        (it.sub ? '<small>' + esc(it.sub) + '</small>' : '') + '</a>';
    }).join('') + '</div></div>';
}
function speedBannerHtml() {
  return '<div class="section"><a class="item" style="display:block" href="' +
    actionUrl('speed') + '"><div class="t">🚀 Speed Test</div>' +
    '<div class="s">Internet-এর আসল speed মাপুন — server বেছে, আগের হিসাবসহ</div></a></div>';
}
function portRowHtml(c) {
  var stateText = c.up === true ? '● Connected'
    : c.up === false ? '● খালি' : '● জানা নেই';
  var sp = [c.speed, c.duplex].filter(Boolean).join(' · ');
  return '<div class="port' + (c.up ? ' on' : '') + (c.wan ? ' wan' : '') + '">' +
    '<span class="p-icon">🔌</span><div class="p-main">' +
    '<div class="p-name">' + esc(c.name) +
    (c.badge ? ' <span class="' + (c.wan ? 'wan-badge' : 'lan-badge') + '">' +
      esc(c.badge) + '</span>' : '') + '</div>' +
    '<div class="p-meta">' + esc(c.meta || '') + '</div></div>' +
    '<div class="p-state"><div class="st">' + stateText + '</div>' +
    (sp ? '<div class="sp">' + esc(sp) + '</div>' : '') + '</div></div>';
}
/* Port cards: Huawei DSL+LAN1-4 / ZTE Port1-2 with WAN/LAN badges.
   ZTE mode is view-only (no documented reversible goform write), so
   the mode options only explain — they never fake a change. */
function portCardsHtml() {
  if (state.model === 'huawei' && !state.demo) {
    var cards = C.huaweiPortCards(state.huaweiInfo || {});
    var rows = cards.map(function (c) {
      return portRowHtml({ name: c.name, up: c.up, wan: c.wan,
        badge: c.wan ? '🌐 Internet (PPPoE)' : null,
        meta: c.meta, speed: c.speed, duplex: c.duplex });
    }).join('');
    return '<div class="section"><h2>🔌 Port অবস্থা</h2>' +
      '<p class="muted">কোন port-এ কী লাগানো আছে · Huawei DG8245W2</p>' +
      '<div class="port-list">' + rows + '</div>' +
      '<p class="muted">🌐 চিহ্ন দেওয়া port দিয়েই Internet (PPPoE) আসছে। ' +
      '<b>সাবধান:</b> কোন port Internet-এর জন্য বেছে নেওয়া আছে তা বদলাতে হলে ' +
      'router-এর website থেকে করুন — ভুল port বাছলে internet বন্ধ হয়ে যাবে।</p></div>';
  }
  var info = C.ztePortInfo(state.dashboard || {});
  var zrows = info.ports.map(function (port) {
    return portRowHtml({ name: port.name, up: port.connected,
      wan: port.role === 'WAN' || port.role === 'Bridge',
      badge: port.badge, meta: port.meta, speed: null, duplex: null });
  }).join('');
  var opts = [
    { mode: 'cable', title: 'Port 1 = WAN · Port 2 = LAN',
      sub: 'Cable Broadband — বাইরের internet Port 1 দিয়ে আসবে' },
    { mode: 'wireless', title: 'দুই port-ই LAN',
      sub: 'Wireless Broadband — internet আসবে SIM থেকে, দুই port-এই PC/router লাগানো যাবে' },
    { mode: 'bridge', title: 'Bridge mode',
      sub: 'বেছে নেওয়া port-এর device সরাসরি বাইরের IP পাবে, অন্য port/Wi-Fi-তে internet থাকবে না' }
  ];
  var optsHtml = opts.map(function (o) {
    var sel = info.mode === o.mode;
    return '<a class="mode-opt' + (sel ? ' sel' : '') + '" href="' +
      actionUrl('port-mode-note') + '"><span>' +
      (sel ? '◉' : '○') + '</span><span><b>' + esc(o.title) + '</b>' +
      '<small>' + esc(o.sub) + '</small></span>' +
      (sel ? '<span class="now">এখন এটা</span>' : '') + '</a>';
  }).join('');
  return '<div class="section"><h2>🔌 Port অবস্থা (ZTE-র ২টা port)</h2>' +
    '<p class="muted">কোন port WAN, কোনটা LAN · এখন: ' +
    esc(info.modeLabel) + '</p>' +
    '<div class="port-list">' + zrows + '</div>' +
    '<div class="section"><h2>⚙️ Port mode</h2>' +
    '<p class="muted">এখন কোন mode আছে তা এখানে দেখা যাচ্ছে। বদলানো app থেকে ' +
    'যাবে না (নিরাপদ command যাচাই করা যায়নি) — router-এর website (browser-এ ' +
    esc(state.ip || '192.168.0.1') + ') থেকে বদলান।</p>' + optsHtml +
    '<div class="warn"><b>⚠️ সাবধান:</b> mode বদলালে router <b>restart</b> হবে, ' +
    'আর ভুল mode বাছলে internet বন্ধ হয়ে যেতে পারে, এমনকি app দিয়ে router-এ ' +
    'ঢোকাও আটকে যেতে পারে। তখন অন্য port / Wi-Fi দিয়ে ঢুকে আগের mode ' +
    'ফিরিয়ে আনতে হবে।</div></div></div>';
}

function liveScrollScript() {
  var y = parseInt(state.liveScrollY, 10) || 0;
  return y > 0
    ? '<script>window.scrollTo(0,' + y + ');</' + 'script>' : '';
}
function dashboardHtml() {
  if (state.model === 'huawei' && !state.demo) return huaweiDashboardHtml();
  var d = state.dashboard || {};
  var pct = C.signalPercent(d.rsrp);
  var quality = C.signalQuality(d.rsrp);
  var hist = state.history || [];
  var monthText = d.monthBytes !== null && d.monthBytes !== undefined
    ? C.formatBytes(d.monthBytes) : null;
  var sessionText = d.sessionBytes !== null && d.sessionBytes !== undefined
    ? C.formatBytes(d.sessionBytes) : null;
  var dataPct = 0;
  if (d.monthBytes) {
    /* Visual scale only (no limit set on iOS): 100 GB full bar. */
    dataPct = Math.min(100, Math.round(d.monthBytes / (100 * 1073741824) * 100));
  }
  var html = headerHtml(state.demo ? 'Demo • ZTE MC801A' :
    'ZTE MC801A • ' + state.ip);
  if (!state.demo) {
    html += '<div class="livebar" data-rc-live="1">' +
      '<span id="rc-livetext">● Live</span>' +
      '<span class="lt" id="rc-livetime">প্রতি ~১-২ সেকেন্ডে speed/signal ' +
      'নিজে নিজে update হবে</span></div>' +
      (state.liveFallback
        ? '<div class="warn">এই iPhone-এ সরাসরি live update হচ্ছে না, ' +
          'তাই প্রতি ~২-৩ সেকেন্ডে page-টা নতুন করে আসবে। ' +
          'Refresh চাপলেও সঙ্গে সঙ্গে update হবে।</div>'
        : '');
  }
  html += heroHtml({
    kicker: (d.networkType || 'ZTE MC801A') + ' · ' + (d.operator || '—'),
    title: 'Signal ' + quality.label,
    quality: (d.online ? '🟢 Online' : '🔴 Offline') +
      (d.band ? ' · ' + d.band : '') +
      (d.tempC !== null && d.tempC !== undefined
        ? ' · 🌡 ' + d.tempC + '°C' : ''),
    pct: pct, pctText: '—', ringLabel: 'Signal',
    chips: [
      { id: 'rc-sinr', label: 'SINR', value: numVal(d.sinr, ' dB') },
      { id: 'rc-rsrp', label: 'RSRP', value: numVal(d.rsrp, ' dBm') },
      { id: 'rc-rsrq', label: 'RSRQ', value: numVal(d.rsrq, ' dB') },
      { id: 'rc-band', label: 'BAND', value: val(d.band) },
      { id: 'rc-temp', label: 'তাপমাত্রা',
        value: d.tempC !== null && d.tempC !== undefined
          ? d.tempC + '°C' : '—' }
    ],
    extra: 'Wi-Fi device: <b>' +
      (d.staNum !== null && d.staNum !== undefined ? esc(d.staNum) + 'টি'
        : 'পাওয়া যায়নি') + '</b> · এই session: ' +
      (sessionText ? esc(sessionText) : 'পাওয়া যায়নি')
  });
  html += speedCardsHtml(d, hist);
  html += qaHtml([
    { href: actionUrl(d.dataOn ? 'data-off' : 'data-on'), tile: 't-green',
      icon: '📶', title: 'Mobile data',
      sub: d.dataOn ? 'চালু আছে' : 'বন্ধ আছে' },
    { href: actionUrl('reboot'), tile: 't-orange', icon: '↻',
      title: 'Reboot' },
    { href: actionUrl('wifi'), tile: 't-blue', icon: '▦',
      title: 'Wi-Fi QR' },
    { href: actionUrl('preset'), tile: 't-pink', icon: '⚙',
      title: 'Preset', sub: 'Speed / band' }
  ]);
  html += portCardsHtml();
  html += speedBannerHtml();
  html += '<div class="section"><h2>Data ব্যবহার</h2><div class="card">' +
    '<div class="label">এই মাসে মোট</div>' +
    '<div class="big" id="rc-month">' + (monthText ? esc(monthText) : 'পাওয়া যায়নি') + '</div>' +
    '<div class="bar"><i id="rc-databar" style="width:' + dataPct + '%"></i></div>' +
    '<div class="muted" id="rc-session" style="margin-top:8px">এবারের session: ' +
    (sessionText ? esc(sessionText) : 'পাওয়া যায়নি') +
    (d.staNum !== null && d.staNum !== undefined
      ? ' • Wi-Fi device: ' + esc(d.staNum) + 'টি' : '') + '</div>' +
    '</div></div>';
  html += '<div class="section"><h2>Router তথ্য</h2><div class="rows">' +
    rowHtml('Operator', val(d.operator)) +
    rowHtml('Network', val(d.networkType)) +
    rowHtml('Band', val(d.band)) +
    rowHtml('Carrier Aggregation', val(d.ca)) +
    rowHtml('APN', val(d.apn)) +
    rowHtml('WAN IP', val(d.wanIp)) +
    rowHtml('তাপমাত্রা', d.tempC === null || d.tempC === undefined
      ? 'পাওয়া যায়নি' : esc(d.tempC) + '°C') +
    '</div></div>';
  return pageShell('Router Control', 'home', html + RC_LIVE_JS +
    liveScrollScript());
}

function rowHtml(k, vHtml) {
  return '<div class="row"><span class="k">' + esc(k) +
    '</span><span class="v">' + vHtml + '</span></div>';
}

function signalHtml() {
  var d = state.dashboard || {};
  var pct = C.signalPercent(d.rsrp);
  var quality = C.signalQuality(d.rsrp);
  if (state.model === 'huawei' && !state.demo) return huaweiSignalHtml();
  var html = headerHtml('Signal বিস্তারিত • ZTE MC801A');
  html += '<div class="rows">' +
    rowHtml('Signal quality', (pct === null ? 'পাওয়া যায়নি' : pct + '%') +
      ' (' + esc(quality.label) + ')') +
    rowHtml('RSRP', numVal(d.rsrp, ' dBm')) +
    rowHtml('RSRQ', numVal(d.rsrq, ' dB')) +
    rowHtml('SINR', numVal(d.sinr, ' dB')) +
    rowHtml('Signal bar', d.signalBar === null || d.signalBar === undefined
      ? 'পাওয়া যায়নি' : esc(d.signalBar) + ' / 5') +
    rowHtml('Network', val(d.networkType)) +
    rowHtml('Band', val(d.band)) +
    rowHtml('CA', val(d.ca)) +
    rowHtml('CA PCell / SCell', val(d.caPcell) + ' / ' + val(d.caScell)) +
    rowHtml('PCI', val(d.pci)) +
    rowHtml('EARFCN / Channel', val(d.earfcn)) +
    rowHtml('Cell ID', val(d.cellId)) +
    rowHtml('Network mode (bearer)', val(d.bearer)) +
    rowHtml('তাপমাত্রা', d.tempC === null || d.tempC === undefined
      ? 'পাওয়া যায়নি' : esc(d.tempC) + '°C') +
    '</div>' +
    '<p class="muted">RSRP -80 dBm-এর কাছাকাছি হলে খুব ভালো, -110 বা তার কম হলে দুর্বল। ' +
    'Router জানালার কাছে/উঁচু জায়গায় রাখলে signal ভালো হতে পারে।</p>';
  return pageShell('Signal', 'signal', html);
}

function devicesHtml() {
  var html = headerHtml('Connected devices • ' + modelLabel());
  var devices = state.devices || [];
  if (!devices.length) {
    html += '<div class="empty">কোনো device-এর তালিকা পাওয়া যায়নি।' +
      (state.deviceCountFallback !== null &&
       state.deviceCountFallback !== undefined
        ? '<br>তবে router বলছে এখন <b>' + esc(state.deviceCountFallback) +
          'টি</b> device Wi-Fi-তে connect আছে।'
        : '') +
      '<br><br>Refresh চাপ দিয়ে আবার দেখুন। তালিকা না এলে More → সমস্যার তথ্য ' +
      'screenshot পাঠালে কারণ বোঝা যাবে।</div>';
  } else {
    html += '<p class="muted">মোট ' + devices.length + 'টি device</p>';
    devices.forEach(function (dev, i) {
      html += '<div class="item"><div class="t">' +
        esc(dev.name || ('Device ' + (i + 1))) + '</div><div class="s">' +
        (dev.ip ? 'IP: ' + esc(dev.ip) + '<br>' : '') +
        (dev.mac ? 'MAC: ' + esc(dev.mac) + '<br>' : '') +
        (dev.type ? 'ধরন: ' + esc(dev.type) + '<br>' : '') +
        (dev.connectSec !== null && dev.connectSec !== undefined
          ? 'Connect আছে: ' + esc(C.formatDuration(dev.connectSec) || dev.connectSec)
          : '') +
        '</div></div>';
    });
  }
  return pageShell('Devices', 'devices', html);
}

function smsHtml() {
  if (state.model === 'huawei' && !state.demo) {
    return pageShell('SMS', 'sms', headerHtml('SMS • Huawei DG8245W2') +
      '<div class="empty" style="font-size:15px"><b>এই router-এ SMS নেই</b><br><br>' +
      'Huawei DG8245W2 fiber/DSL router, এতে SIM থাকে না, তাই SMS-ও থাকে না।<br>' +
      'SMS দেখতে ZTE MC801A-তে যান (উপরের ZTE button)।</div>');
  }
  var html = headerHtml('SMS • ZTE MC801A');
  var cap = state.smsCapacity || {};
  var capParts = [];
  var smsCount = (state.sms || []).length;
  capParts.push('মোট SMS: ' + smsCount + 'টি');
  var unreadShown = state.smsUnread !== null && state.smsUnread !== undefined
    ? state.smsUnread : cap.unread;
  if (unreadShown !== null && unreadShown !== undefined && unreadShown > 0)
    capParts.push('নতুন/না-পড়া: ' + unreadShown + 'টি');
  if (state.smsFetchedAt) {
    var ft = new Date(state.smsFetchedAt);
    capParts.push('শেষ আনা: ' + ('0' + ft.getHours()).slice(-2) + ':' +
      ('0' + ft.getMinutes()).slice(-2) + ':' +
      ('0' + ft.getSeconds()).slice(-2));
  }
  if (cap.nvTotal !== null && cap.nvTotal !== undefined) capParts.push('Router-এ মোট: ' + cap.nvTotal + 'টি');
  if (cap.simTotal !== null && cap.simTotal !== undefined) capParts.push('SIM-এ মোট: ' + cap.simTotal + 'টি');
  if (capParts.length) html += '<p class="muted">' + esc(capParts.join(' • ')) + '</p>';
  var messages = state.sms || [];
  if (!messages.length) {
    html += '<div class="empty">এই router-এ SMS পাওয়া যায়নি।<br><br>' +
      'Router-এর নিজের page-এ SMS দেখা গেলে Refresh চাপুন। তবু না এলে ' +
      'More → সমস্যার তথ্য screenshot পাঠান (তাতে SMS-এর লেখা/নম্বর থাকে না)।</div>';
  } else {
    messages.forEach(function (m) {
      html += '<div class="item"><div class="t">' +
        esc(m.number || 'অজানা নম্বর') +
        (m.unread ? ' • 🔵 নতুন' : '') + (m.sent ? ' • পাঠানো' : '') +
        '</div><div class="s">' + esc(m.date || '') + '</div>' +
        '<div class="body">' + esc(m.text || '') + '</div></div>';
    });
  }
  html += '<p class="muted">iPhone version-এ SMS শুধু পড়া যায়। SMS পাঠানো/মুছা Android app-এ আছে।</p>';
  return pageShell('SMS', 'sms', html);
}

function qrSvg(payload) {
  var qr = C.qrMatrix(payload);
  if (!qr) return null;
  var quiet = 2, total = qr.size + quiet * 2, rects = '';
  for (var r = 0; r < qr.size; r++) {
    var runStart = -1;
    for (var c = 0; c <= qr.size; c++) {
      var dark = c < qr.size && qr.modules[r][c];
      if (dark && runStart < 0) runStart = c;
      if (!dark && runStart >= 0) {
        rects += '<rect x="' + (runStart + quiet) + '" y="' + (r + quiet) +
          '" width="' + (c - runStart) + '" height="1"/>';
        runStart = -1;
      }
    }
  }
  return '<div class="qrbox"><svg viewBox="0 0 ' + total + ' ' + total +
    '" role="img" aria-label="Wi-Fi QR code"><rect width="' + total +
    '" height="' + total + '" fill="#fff"/><g fill="#000">' + rects +
    '</g></svg></div>';
}

function wifiHtml() {
  var html = headerHtml('Wi-Fi তথ্য ও QR • ' + modelLabel());
  var aps = state.wifiAps || [];
  if (!aps.length) {
    html += '<div class="empty">Wi-Fi তথ্য পাওয়া যায়নি।<br><br>' +
      'নিচের বোতামে নিজে Wi-Fi নাম ও password লিখে QR বানাতে পারবেন।</div>';
  } else {
    aps.forEach(function (ap) {
      html += '<div class="item"><div class="t">' + esc(ap.ssid) + '</div>' +
        '<div class="s">' + esc(ap.band || '') + ' • ' +
        (ap.on ? '🟢 চালু' : '🔴 বন্ধ') +
        (ap.auth ? ' • ' + esc(ap.auth) : '') +
        (ap.channel ? ' • Channel ' + esc(ap.channel) : '') +
        (ap.stations !== null && ap.stations !== undefined
          ? ' • Device: ' + esc(ap.stations) + 'টি' : '') +
        (ap.hidden ? ' • লুকানো (hidden)' : '') +
        (ap.guest ? ' • Guest' : '') + '</div></div>';
    });
    var first = aps.filter(function (ap) { return ap.wifiPassword; })[0] || aps[0];
    if (first && first.wifiPassword) {
      var svg = qrSvg(C.wifiQrPayload(first.ssid, first.wifiPassword, first.auth || 'WPA'));
      if (svg) {
        html += '<div class="section"><h2>Wi-Fi QR — ' + esc(first.ssid) + '</h2>' +
          svg + '<p class="muted center">Camera দিয়ে scan করলেই Wi-Fi-তে connect হওয়া যাবে।</p>' +
          '<div class="warn"><b>সাবধান:</b> QR-এর ভিতরে Wi-Fi password থাকে। ' +
          'যাকে বিশ্বাস করেন শুধু তাকেই দেখান।</div></div>';
      }
    } else {
      html += '<p class="muted">Router Wi-Fi password দেয়নি, তাই QR বানাতে ' +
        'নিচে নিজে password লিখুন।</p>';
    }
  }
  html += '<div class="actions" style="margin-top:12px">' +
    '<a class="qa" href="' + actionUrl('qr-prompt') +
    '"><span class="ic">✎</span>নিজে লিখে QR বানান</a></div>';
  return pageShell('Wi-Fi', 'more', html);
}

function qrResultHtml(ssid, password) {
  var html = headerHtml('Wi-Fi QR');
  var svg = qrSvg(C.wifiQrPayload(ssid, password, 'WPA'));
  if (!svg) {
    html += '<div class="empty">নাম/password অনেক লম্বা, QR বানানো গেল না।</div>';
  } else {
    html += '<div class="section"><h2 class="center">' + esc(ssid) + '</h2>' + svg +
      '<p class="muted center">Camera দিয়ে scan করলেই Wi-Fi-তে connect হওয়া যাবে।</p>' +
      '<div class="warn"><b>সাবধান:</b> QR-এর ভিতরে Wi-Fi password থাকে। ' +
      'যাকে বিশ্বাস করেন শুধু তাকেই দেখান।</div></div>';
  }
  return pageShell('Wi-Fi QR', 'more', html);
}

var PRESETS = [
  { kind: 'auto', title: 'Auto (সব band)', desc: 'সবচেয়ে নিরাপদ। সমস্যা হলে এটাই ফেরত আনার উপায়।' },
  { kind: '5gfirst', title: '5G আগে (Auto)', desc: '5G পেলে 5G, না পেলে 4G।' },
  { kind: '4gonly', title: 'শুধু 4G', desc: '5G বন্ধ থাকবে, শুধু LTE চলবে।' },
  { kind: '5gonly', title: 'শুধু 5G', desc: '5G signal না থাকলে internet বন্ধ হয়ে যাবে।' },
  { kind: 'b3', title: 'Band 3 lock', desc: 'শুধু LTE Band 3। Robi-তে অনেক জায়গায় ভালো।' },
  { kind: 'b13', title: 'Band 1 + 3 lock', desc: 'LTE Band 1 আর 3।' },
  { kind: 'b378', title: 'Band 3 + 7 + 28 lock', desc: 'LTE Band 3, 7 আর 28।' },
  { kind: 'n78', title: 'n78 lock (5G)', desc: 'শুধু 5G n78 band।' }
];

function presetHtml() {
  if (state.model === 'huawei' && !state.demo) {
    return pageShell('Preset', 'more', headerHtml('Preset • Huawei DG8245W2') +
      '<div class="empty" style="font-size:15px"><b>Huawei-তে Preset/Band lock নেই</b><br><br>' +
      'Band lock শুধু mobile network (ZTE)-এর জন্য। Huawei fiber/DSL router-এ ' +
      'এই option থাকে না। Mobile data বন্ধ/চালুও Huawei-তে app থেকে করা যায় না — ' +
      'internet বন্ধ করতে router-এর web page ব্যবহার করুন।</div>');
  }
  var html = headerHtml('Preset / Band • ZTE MC801A');
  html += '<div class="warn"><b>সাবধান:</b> Band lock করলে ওই band-এ signal না থাকলে ' +
    'internet বন্ধ হয়ে যেতে পারে। তখন <b>Auto (সব band)</b> preset চাপলেই আগের মতো হয়ে যাবে। ' +
    'প্রতিবার confirm চাওয়া হবে, নিজে নিজে কিছু হবে না।</div>';
  PRESETS.forEach(function (p) {
    html += '<a class="item" style="display:block" href="' +
      actionUrl('preset-apply', { kind: p.kind }) + '">' +
      '<div class="t">' + esc(p.title) + '</div>' +
      '<div class="s">' + esc(p.desc) + '</div></a>';
  });
  return pageShell('Preset', 'more', html);
}

function moreHtml() {
  if (state.model === 'huawei' && !state.demo) return huaweiMoreHtml();
  var html = headerHtml('আরো • ZTE MC801A');
  var items = [
    ['speed', '🚀', 'Speed Test', 'Internet-এর আসল speed মাপুন, আগের হিসাবসহ'],
    ['wifi', '▦', 'Wi-Fi তথ্য ও QR', 'Wi-Fi নাম, channel, QR code'],
    ['preset', '⚙', 'Preset / Band lock', 'Auto, 4G only, Band 3 lock ইত্যাদি'],
    ['signal', '📶', 'Signal বিস্তারিত', 'RSRP, SINR, PCI, Cell ID'],
    ['diag', '🩺', 'সমস্যার তথ্য', 'সমস্যা হলে এই page-এর screenshot পাঠান। Password/SMS থাকে না।'],
    ['settings', '🔑', 'আবার login / IP বদলান', 'Router IP বা password বদলাতে'],
    ['logout', '⏻', 'Logout (password মুছুন)', 'iPhone থেকে মনে-রাখা password ও session মুছে যাবে'],
    ['update-check', '⬆', 'Update আছে কিনা দেখুন', 'নতুন version থাকলে এখান থেকে update হবে'],
    ['demo', '▶', 'Demo দেখুন', 'আসল router ছাড়া design দেখুন']
  ];
  items.forEach(function (it) {
    html += '<a class="item" style="display:block" href="' + actionUrl(it[0]) + '">' +
      '<div class="t">' + it[1] + ' ' + esc(it[2]) + '</div>' +
      '<div class="s">' + esc(it[3]) + '</div></a>';
  });
  html += '<p class="muted">Huawei DG8245W2 দেখতে উপরের Huawei button চাপুন।</p>';
  return pageShell('More', 'more', html);
}

function huaweiDashboardHtml() {
  var d = state.dashboard || {};
  var info = state.huaweiInfo || {};
  var health = huaweiHealth(info, d);
  var hist = state.history || [];
  var html = headerHtml('Huawei DG8245W2 • ' + state.ip);
  html += '<div class="livebar" data-rc-live="1">' +
    '<span id="rc-livetext">● Live</span>' +
    '<span class="lt" id="rc-livetime">প্রতি ~১-২ সেকেন্ডে speed নিজে নিজে update হবে</span></div>' +
    (state.liveFallback
      ? '<div class="warn">এই iPhone-এ সরাসরি live update হচ্ছে না, ' +
        'তাই প্রতি ~২-৩ সেকেন্ডে page-টা নতুন করে আসবে।</div>' : '');
  html += heroHtml({
    kicker: (d.networkType || 'Huawei DG8245W2') + ' · ' +
      (d.operator || 'Huawei DG8245W2'),
    title: health.kind === 'none' ? 'তথ্য পাওয়া যায়নি' : 'Internet চালু আছে',
    quality: (d.online ? '🟢 Online' : '🔴 Offline') + ' · ' + health.title,
    pct: health.pct, pctText: '--%',
    ringLabel: health.kind === 'optical' ? 'Fiber signal'
      : health.kind === 'dsl' ? 'DSL signal' : 'Internet',
    chips: [
      { id: 'rc-sinr', value: health.chips[0] },
      { id: 'rc-rsrp', value: health.chips[1] },
      { id: 'rc-rsrq', value: health.chips[2] },
      { id: 'rc-band', value: health.chips[3] },
      { id: 'rc-temp', value: health.chips[4] }
    ],
    extra: 'Connected device: <b>' +
      (info.devices && info.devices.length ? info.devices.length + 'টি'
        : 'পাওয়া যায়নি') + '</b>' +
      (info.device && info.device.uptime
        ? ' · Router চলছে: ' + esc(info.device.uptime) : '')
  });
  html += speedCardsHtml(d, hist);
  html += qaHtml([
    { href: actionUrl('devices'), tile: 't-green', icon: '🌐',
      title: 'Internet', sub: d.online ? 'চালু আছে' : 'তথ্য নেই' },
    { href: actionUrl('reboot'), tile: 't-orange', icon: '↻',
      title: 'Reboot' },
    { href: actionUrl('wifi'), tile: 't-blue', icon: '▦',
      title: 'Wi-Fi QR' },
    { href: actionUrl('devices'), tile: 't-pink', icon: '📱',
      title: 'Devices',
      sub: info.devices && info.devices.length
        ? info.devices.length + 'টি connect' : 'তালিকা দেখুন' }
  ]);
  html += portCardsHtml();
  html += speedBannerHtml();
  html += '<div class="section"><h2>Data ব্যবহার</h2><div class="card">' +
    '<div class="label">Router চালু থেকে মোট</div>' +
    '<div class="big" id="rc-month">' +
    (d.sessionBytes === null || d.sessionBytes === undefined
      ? 'পাওয়া যায়নি' : esc(C.formatBytes(d.sessionBytes))) + '</div>' +
    '<div class="muted" id="rc-session" style="margin-top:8px">' +
    'এটা মাসের হিসাব না — reboot হলে শূন্য থেকে শুরু হয়।' +
    (d.staNum ? ' • Device: ' + esc(d.staNum) + 'টি' : '') + '</div>' +
    '</div></div>';
  html += '<div class="section"><h2>Router তথ্য</h2><div class="rows">' +
    rowHtml('Model', val((info.device && info.device.model) || 'Huawei DG8245W2')) +
    rowHtml('ধরন', val(d.networkType)) +
    rowHtml('WAN IP', val(d.wanIp)) +
    rowHtml('WAN ধরন', val(d.wanType)) +
    rowHtml('Firmware', val(info.device && info.device.firmware)) +
    rowHtml('Uptime', val(info.device && info.device.uptime)) +
    '</div></div>';
  return pageShell('Router Control', 'home', html + RC_LIVE_JS +
    liveScrollScript());
}

function huaweiSignalHtml() {
  var info = state.huaweiInfo || {};
  var d = state.dashboard || {};
  var health = huaweiHealth(info, d);
  var html = headerHtml('Signal বিস্তারিত • Huawei DG8245W2');
  var rows = [rowHtml('অবস্থা', esc(health.title) +
    (health.pct === null ? '' : ' (' + health.pct + '%)'))];
  if (info.optical) {
    rows.push(rowHtml('Fiber Rx power', info.optical.rx === null
      ? 'পাওয়া যায়নি' : info.optical.rx.toFixed(2) + ' dBm'));
    rows.push(rowHtml('Fiber Tx power', info.optical.tx === null
      ? 'পাওয়া যায়নি' : info.optical.tx.toFixed(2) + ' dBm'));
    rows.push(rowHtml('Voltage', numVal(info.optical.voltage, ' V')));
    rows.push(rowHtml('তাপমাত্রা', info.optical.tempC === null
      ? 'পাওয়া যায়নি' : Math.round(info.optical.tempC) + '°C'));
    rows.push(rowHtml('PON/ONT অবস্থা', val(info.device && info.device.ontStatus)));
  }
  if (info.dsl && (info.dsl.downRate || info.dsl.snrDown !== null)) {
    rows.push(rowHtml('DSL অবস্থা', val(info.dsl.status)));
    rows.push(rowHtml('DSL mode/profile', val(info.dsl.mode)));
    rows.push(rowHtml('Download sync', val(info.dsl.downRate)));
    rows.push(rowHtml('Upload sync', val(info.dsl.upRate)));
    rows.push(rowHtml('SNR down/up', numVal(info.dsl.snrDown, ' dB') +
      ' / ' + numVal(info.dsl.snrUp, ' dB')));
    rows.push(rowHtml('Attenuation down', numVal(info.dsl.attenDown, ' dB')));
  }
  rows.push(rowHtml('WAN IP', val(d.wanIp)));
  rows.push(rowHtml('WAN ধরন', val(d.wanType)));
  html += '<div class="rows">' + rows.join('') + '</div>' +
    '<p class="muted">Fiber Rx power -22 থেকে -8 dBm-এর মধ্যে থাকলে ভালো। ' +
    '-27-এর নিচে গেলে ISP-কে জানান, fiber লাইনে সমস্যা হতে পারে। ' +
    'DSL SNR 12 dB-এর উপরে ভালো, 6-এর নিচে লাইন দুর্বল।</p>';
  return pageShell('Signal', 'signal', html);
}

function huaweiMoreHtml() {
  var info = state.huaweiInfo || {};
  var dev = info.device || {};
  var html = headerHtml('আরো • Huawei DG8245W2');
  html += '<div class="section"><h2>Router তথ্য</h2><div class="rows">' +
    rowHtml('Model', val(dev.model || 'Huawei DG8245W2')) +
    rowHtml('বিবরণ', val(dev.description)) +
    rowHtml('Firmware', val(dev.firmware)) +
    rowHtml('Hardware', val(dev.hardware)) +
    rowHtml('Serial', val(dev.serial)) +
    rowHtml('MAC', val(dev.mac)) +
    rowHtml('Uptime', val(dev.uptime)) +
    rowHtml('CPU ব্যবহার', val(dev.cpu)) +
    rowHtml('Memory ব্যবহার', val(dev.memory)) +
    rowHtml('PON/ONT অবস্থা', val(dev.ontStatus)) +
    rowHtml('Router-এর সময়', val(dev.systemTime)) +
    '</div><p class="muted">Serial/MAC শুধু এই app-এর ভিতরেই দেখা যায়, ' +
    'diagnostics-এ যায় না।</p></div>';
  var wanRows = [];
  (info.wan || []).forEach(function (w, i) {
    wanRows.push(rowHtml('WAN ' + (i + 1), val(w.name || 'WAN')));
    wanRows.push(rowHtml('অবস্থা', val(w.status)));
    wanRows.push(rowHtml('WAN IP', val(w.ip)));
    wanRows.push(rowHtml('ধরন', val(w.type)));
    wanRows.push(rowHtml('VLAN', val(w.vlan)));
  });
  wanRows.push(rowHtml('Gateway', val(info.wanGateway)));
  wanRows.push(rowHtml('DNS', val((info.dns || []).join(', ') || null)));
  if (info.optical) {
    var h = C.opticalHealth(info.optical.rx);
    wanRows.push(rowHtml('Fiber Rx power', info.optical.rx === null
      ? 'পাওয়া যায়নি' : info.optical.rx.toFixed(2) + ' dBm (' + h.label + ')'));
    wanRows.push(rowHtml('Fiber Tx power', info.optical.tx === null
      ? 'পাওয়া যায়নি' : info.optical.tx.toFixed(2) + ' dBm'));
  }
  html += '<div class="section"><h2>Internet (WAN)</h2><div class="rows">' +
    wanRows.join('') + '</div>' +
    '<p class="muted">WAN/PPPoE setting app থেকে বদলানো যাবে না — ভুল হলে ' +
    'internet বন্ধ হয়ে যাবে। Router-এর web page থেকে করুন।</p></div>';
  var lanRows = [
    rowHtml('LAN IP', val(info.dhcp && info.dhcp.lanIp)),
    rowHtml('DHCP pool শুরু', val(info.dhcp && info.dhcp.poolStart)),
    rowHtml('DHCP pool শেষ', val(info.dhcp && info.dhcp.poolEnd)),
    rowHtml('Lease সময়', val(info.dhcp && info.dhcp.lease)),
    rowHtml('Connected device', info.devices && info.devices.length
      ? info.devices.length + 'টি' : 'পাওয়া যায়নি')
  ];
  (info.eth || []).forEach(function (e) {
    lanRows.push(rowHtml('LAN port ' + e.name,
      (e.up ? 'Connected' : 'খালি') + (e.speed ? ' • ' + e.speed : '')));
  });
  html += '<div class="section"><h2>LAN / DHCP</h2><div class="rows">' +
    lanRows.join('') + '</div></div>';
  html += '<div class="section"><h2>Data ব্যবহার</h2><div class="rows">' +
    rowHtml('মোট download (চালু থেকে)',
      val(C.formatBytes(info.traffic && info.traffic.rxBytes))) +
    rowHtml('মোট upload (চালু থেকে)',
      val(C.formatBytes(info.traffic && info.traffic.txBytes))) +
    '</div><p class="muted">মাসের হিসাব না — reboot হলে শূন্য থেকে শুরু।</p></div>';
  var items = [
    ['speed', '🚀', 'Speed Test', 'Internet-এর আসল speed মাপুন, আগের হিসাবসহ'],
    ['wifi', '▦', 'Wi-Fi তথ্য ও QR', 'Wi-Fi নাম, channel, QR code'],
    ['devices', '▦', 'Connected devices', 'কে কে connect আছে'],
    ['reboot', '↻', 'Reboot', 'Router আবার চালু করুন (confirm চাইবে)'],
    ['diag', '🩺', 'সমস্যার তথ্য', 'সমস্যা হলে এই page-এর screenshot পাঠান। Password থাকে না।'],
    ['settings', '🔑', 'আবার login / IP বদলান', 'Router IP, username বা password বদলাতে'],
    ['logout', '⏻', 'Logout (password মুছুন)', 'iPhone থেকে মনে-রাখা password ও session মুছে যাবে']
  ];
  html += '<div class="section"><h2>কাজ</h2>';
  items.forEach(function (it) {
    html += '<a class="item" style="display:block" href="' + actionUrl(it[0]) + '">' +
      '<div class="t">' + it[1] + ' ' + esc(it[2]) + '</div>' +
      '<div class="s">' + esc(it[3]) + '</div></a>';
  });
  html += '</div><p class="muted">Admin password বদলানো, config backup, factory reset — ' +
    'router-এর web page (System Tools) থেকে করুন। Factory reset করলে ISP-র setting ' +
    'মুছে internet বন্ধ হয়ে যেতে পারে, সাবধান!</p>';
  return pageShell('More', 'more', html);
}

function diagHtml() {
  var html = headerHtml('সমস্যার তথ্য');
  html += '<p class="muted">সমস্যা হলে এই page-এর screenshot পাঠান। এখানে password, ' +
    'SMS-এর লেখা/নম্বর বা গোপন token নেই — শুধু কোন তথ্য এসেছে/আসেনি তা আছে।</p>' +
    '<div class="rows diag">';
  if (!state.diag.length) {
    html += '<div class="row"><span class="k">তথ্য</span><span class="v">এখনো কিছু নেই</span></div>';
  }
  state.diag.forEach(function (d) {
    html += '<div class="row"><span class="k">' + esc(d.label) +
      '</span><span class="v">' + esc(d.value) + '</span></div>';
  });
  html += '</div>';
  return pageShell('সমস্যার তথ্য', 'more', html);
}

function errorHtml(message) {
  var html = headerHtml('সমস্যা হয়েছে');
  html += '<div class="msg err">' + esc(message) + '</div>' +
    '<div class="actions">' +
    '<a class="qa" href="' + actionUrl('refresh') + '"><span class="ic">↻</span>আবার চেষ্টা</a>' +
    '<a class="qa" href="' + actionUrl('settings') + '"><span class="ic">🔑</span>Login তথ্য বদলান</a>' +
    '<a class="qa" href="' + actionUrl('diag') + '"><span class="ic">🩺</span>সমস্যার তথ্য</a>' +
    '<a class="qa" href="' + actionUrl('demo') + '"><span class="ic">▶</span>Demo</a>' +
    '</div>' +
    '<p class="muted">মনে রাখুন: iPhone-কে router-এর Wi-Fi-তে থাকতে হবে। ' +
    'প্রথমবার <b>Local Network</b> permission চাইলে <b>Allow</b> চাপুন। ' +
    'ভুলে Don\'t Allow চেপে থাকলে: iPhone Settings → Privacy &amp; Security → ' +
    'Local Network → Scriptable চালু করুন।</p>';
  return pageShell('সমস্যা', 'home', html);
}


/* ---------- Login screen (demo design) ----------
   HTML form inside the WebView; tapping Connect navigates to a
   scriptable:// action URL which presentHtml intercepts in the same
   run, so the password never leaves this iPhone and is never logged
   or put in diagnostics. Alert prompt remains as a fallback link. */
function loginHtml() {
  var hw = state.model === 'huawei';
  var ip = kcGet('rc_ip_' + state.model) || state.ip ||
    defaultIp(state.model);
  var username = hw ? (kcGet('rc_user_huawei') || 'admin') : 'admin';
  var remember = !!kcGet('rc_pw_' + state.model);
  var html = '<div class="login"><div class="logo">📶</div>' +
    '<h2>Router Control</h2>' +
    '<p class="tag">আপনার দুই router এক app-এই<br>' +
    'ZTE MC801A · Huawei DG8245W2</p>';
  if (state.message) {
    html += '<div class="msg' + (state.messageError ? ' err' : '') + '">' +
      esc(state.message) + '</div>';
  }
  html += '<div class="login-card">' +
    '<div class="pills">' +
    '<a class="pill' + (!hw ? ' sel' : '') + '" href="' +
      actionUrl('login-page', { model: 'zte' }) + '">● ZTE MC801A</a>' +
    '<a class="pill' + (hw ? ' sel' : '') + '" href="' +
      actionUrl('login-page', { model: 'huawei' }) + '">● Huawei DG8245W2</a>' +
    '</div>' +
    (hw ? '<div class="field"><label for="rc-user">Username</label>' +
      '<input id="rc-user" type="text" autocomplete="off" value="' +
      esc(username) + '"></div>' : '') +
    '<div class="field"><label for="rc-ip">Router IP</label>' +
    '<input id="rc-ip" type="text" inputmode="decimal" autocomplete="off" value="' +
    esc(ip) + '"></div>' +
    '<div class="field"><label for="rc-pw">Password</label>' +
    '<input id="rc-pw" type="password" autocomplete="off" ' +
    'placeholder="Router-এর password দিন"></div>' +
    '<label class="remember"><input id="rc-remember" type="checkbox"' +
    (remember ? ' checked' : '') +
    '> Password মনে রাখুন (শুধু এই iPhone-এই থাকবে)</label>' +
    '<button type="button" class="connect" id="rc-connect">Connect করুন →</button>' +
    '<a class="demo-btn" href="' + actionUrl('demo') +
    '">Password ছাড়া Demo দেখুন</a>' +
    '<a class="demo-btn" href="' + actionUrl('login-alert') +
    '">সমস্যা হলে পুরনো login box ব্যবহার করুন</a>' +
    '</div>' +
    '<p class="note">🔒 Password শুধু আপনার iPhone-এই থাকে, কোথাও পাঠানো হয় না।<br>' +
    'iPhone router-এর Wi-Fi-তে রাখুন। প্রথমবার Local Network permission ' +
    'চাইলে Allow চাপুন।' +
    (hw ? '<br>Huawei-তে বারবার ভুল password দিলে login বন্ধ হয়ে যায় — ' +
      'সঠিক password একবারেই দিন।'
      : '<br>Browser/Android app-এ router page খোলা থাকলে বন্ধ করুন ' +
        '(একসাথে একটাই login থাকে)।') +
    '</p><p class="dev">Developer: <b>Mujahid</b></p></div>';
  var js = '<script>document.getElementById("rc-connect").onclick=function(){' +
    'var ip=document.getElementById("rc-ip").value.trim();' +
    'var pw=document.getElementById("rc-pw").value;' +
    'var userEl=document.getElementById("rc-user");' +
    'var rem=document.getElementById("rc-remember").checked?"1":"0";' +
    'var url="scriptable:///run?scriptName=' +
    encodeURIComponent(SCRIPT_NAME) +
    '&action=login-submit&model=' + state.model + '"' +
    '+"&ip="+encodeURIComponent(ip)' +
    '+"&password="+encodeURIComponent(pw)' +
    '+"&username="+encodeURIComponent(userEl?userEl.value:"admin")' +
    '+"&remember="+rem;' +
    'window.location.href=url;};</' + 'script>';
  return pageShell('Login', 'home', html + js);
}

/* ---------- Speed Test (iOS v1.5 = Android v1.8) ----------
   Cloudflare default + LibreSpeed servers probed live (dead hidden).
   Scriptable Request has no streaming progress, so measurement is
   chunked: parallel workers, each doing sequential chunk requests,
   timed at chunk completion; warmup excluded via core
   speedFromSamples. Caps: light ~30 MB / full ~100 MB with Bengali
   warning + confirm. Only speed-test traffic leaves the LAN — no
   router password or personal data is ever sent. History stays on
   this iPhone (Keychain). */
function speedServerById(id) {
  return C.SPEED_SERVERS.filter(function (x) { return x.id === id; })[0] ||
    C.SPEED_SERVERS[0];
}
function speedUrls(server, bytes) {
  if (server.kind === 'cloudflare') {
    return { ping: server.base + '/__down?bytes=0',
             down: server.base + '/__down?bytes=' + bytes,
             up: server.base + '/__up' };
  }
  var ck = Math.max(1, Math.ceil(bytes / 1000000));
  return { ping: server.base + '/' + server.ping,
           down: server.base + '/' + server.dl + '?ckSize=' + ck,
           up: server.base + '/' + server.ul };
}
function speedPlan(mode) {
  /* Test-only shrink hook (mocked servers); never set on a device. */
  var override = (typeof globalThis !== 'undefined' &&
    globalThis.__RC_SPEED_PLAN) || null;
  if (override) return override;
  return C.speedTestPlan(mode);
}
async function speedHttp(method, url, body, timeoutSec) {
  var req = new Request(url);
  req.method = method;
  req.timeoutInterval = timeoutSec || 20;
  req.headers = { 'User-Agent': 'RouterControl-iOS-SpeedTest',
    'Cache-Control': 'no-store' };
  if (body !== null && body !== undefined) {
    req.body = body;
    req.headers['Content-Type'] = 'application/octet-stream';
  }
  /* load() (Data), not loadString(): speed payloads are binary
     garbage; we count requested chunk bytes, never decode them. */
  var data = await req.load();
  var status = (req.response && req.response.statusCode) || 0;
  return { status: status, body: '', bytes: data ? data.length : 0 };
}
async function probeSpeedServers() {
  if (state.speedServersAlive) return state.speedServersAlive;
  var results = {};
  await Promise.all(C.SPEED_SERVERS.map(async function (server) {
    if (server.id === 'cf-dhaka') return; /* shares Cloudflare result */
    try {
      var urls = speedUrls(server, 0);
      var r = await speedHttp('GET',
        urls.ping + (urls.ping.indexOf('?') >= 0 ? '&' : '?') +
        'r=' + Date.now(), null, 5);
      results[server.id] = r.status >= 200 && r.status < 400;
    } catch (e) { results[server.id] = false; }
  }));
  results['cf-dhaka'] = results['cf-auto'];
  var alive = C.filterSpeedServers(C.SPEED_SERVERS, results);
  state.speedServersAlive = alive;
  diag('Speed server probe', C.SPEED_SERVERS.map(function (x) {
    return x.id + '=' + (results[x.id] ? 'চালু' : 'বন্ধ');
  }).join(', '));
  return alive;
}
async function measurePing(server) {
  var urls = speedUrls(server, 0), times = [];
  for (var i = 0; i < 5; i++) {
    var t0 = Date.now();
    try {
      var r = await speedHttp('GET',
        urls.ping + (urls.ping.indexOf('?') >= 0 ? '&' : '?') +
        'r=' + Date.now() + i, null, 5);
      if (r.status >= 200 && r.status < 400) times.push(Date.now() - t0);
    } catch (e) { /* failed ping sample skipped */ }
  }
  return C.median(times);
}
function speedPushGauge(phase, mbps, ping, down, up) {
  if (!state.wv) return;
  var frac = C.gaugeFraction(mbps || 0);
  var payload = {
    phase: phase,
    big: mbps === null || mbps === undefined ? '0.0'
      : (mbps < 10 ? mbps.toFixed(1) : String(Math.round(mbps))),
    arcOffset: Math.round(314.2 * (1 - frac) * 10) / 10,
    needleDeg: Math.round(frac * 1800) / 10,
    ping: ping === null || ping === undefined ? null : String(Math.round(ping)),
    down: down === null || down === undefined ? null
      : (down < 10 ? down.toFixed(1) : String(Math.round(down))),
    up: up === null || up === undefined ? null
      : (up < 10 ? up.toFixed(1) : String(Math.round(up)))
  };
  try {
    var p = state.wv.evaluateJavaScript(
      'window.__rcSpeed&&window.__rcSpeed(' + JSON.stringify(payload) + ');');
    if (p && p.catch) p.catch(function () {});
  } catch (e) { /* final result page still shows the numbers */ }
}
async function runSpeedPhase(server, plan, dir, phaseLabel, ping, downSoFar) {
  var total = dir === 'down' ? plan.downBytes : plan.upBytes;
  var conns = Math.min(plan.connections || 4, 4);
  var perConn = Math.ceil(total / conns);
  var chunk = dir === 'down' ? 1000000 : 262144;
  var movedBy = [];
  for (var i = 0; i < conns; i++) movedBy.push(0);
  var samples = [{ t: Date.now(), bytes: 0 }];
  var started = Date.now();
  var stopped = false;
  function movedTotal() {
    return movedBy.reduce(function (a, b) { return a + b; }, 0);
  }
  function note() {
    var moved = movedTotal();
    samples.push({ t: Date.now(), bytes: moved });
    var live = C.speedFromSamples(samples, Math.min(plan.warmupMs,
      (Date.now() - started) / 2));
    if (live !== null) {
      speedPushGauge(phaseLabel, live, ping,
        dir === 'down' ? live : downSoFar,
        dir === 'up' ? live : null);
    }
    if ((Date.now() - started >= plan.minMs && moved >= total * 0.35) ||
        Date.now() - started >= plan.maxMs || moved >= total) {
      stopped = true;
    }
  }
  async function worker(idx) {
    var moved = 0;
    while (moved < perConn && !stopped) {
      var n = Math.min(chunk, perConn - moved);
      var urls = speedUrls(server, n);
      try {
        var r;
        if (dir === 'down') {
          r = await speedHttp('GET', urls.down + '&r=' + Date.now() + idx,
            null, 30);
        } else {
          r = await speedHttp('POST', urls.up, new Array(n + 1).join('x'), 30);
        }
        if (r.status < 200 || r.status >= 400) break;
      } catch (e) { break; }
      moved += n;
      movedBy[idx] = moved;
      note();
    }
  }
  var workers = [];
  for (var w = 0; w < conns; w++) workers.push(worker(w));
  await Promise.all(workers);
  var moved = movedTotal();
  samples.push({ t: Date.now(), bytes: moved });
  var mbps = C.speedFromSamples(samples, plan.warmupMs);
  if (mbps === null || !isFinite(mbps)) {
    mbps = C.mbpsFromBytes(moved, (Date.now() - started) / 1000);
  }
  if (!moved) mbps = null;
  return { mbps: mbps, bytes: moved };
}
function loadSpeedHistory() {
  try {
    var hist = JSON.parse(kcGet('rc_speed_history') || '[]');
    return Array.isArray(hist) ? hist : [];
  } catch (e) { return []; }
}
async function runSpeedTest(serverId, mode) {
  var server = speedServerById(serverId);
  var plan = speedPlan(mode);
  var capMb = Math.round(plan.capBytes / 1000000);
  var ok = await confirmAlert('Speed Test শুরু করবেন?',
    'Server: ' + server.name + '\n' +
    'প্রায় ' + capMb + ' MB data খরচ হতে পারে। Robi SIM-এর internet হলে ' +
    'data কাটবে — বাসার Wi-Fi / fiber-এ করাই ভালো।' +
    (state.demo ? '\n\nDemo mode হলেও এটা আসল test — আসল data খরচ হবে।' : ''),
    'হ্যাঁ, শুরু করুন');
  if (!ok) return null;
  kcSet('rc_speed_server', server.id);
  kcSet('rc_speed_mode', plan.mode);
  speedPushGauge('Ping মাপা হচ্ছে…', 0, null, null, null);
  var ping = await measurePing(server);
  speedPushGauge('⬇ Download মাপা হচ্ছে…', 0, ping, null, null);
  var down = await runSpeedPhase(server, plan, 'down',
    '⬇ Download মাপা হচ্ছে…', ping, null);
  speedPushGauge('⬆ Upload মাপা হচ্ছে…', down.mbps || 0, ping,
    down.mbps, null);
  var up = await runSpeedPhase(server, plan, 'up',
    '⬆ Upload মাপা হচ্ছে…', ping, down.mbps);
  if (down.mbps === null && up.mbps === null) {
    speedPushGauge('Test হয়নি — internet আছে কিনা দেখুন', 0, ping, null, null);
    state.message = 'Speed Test হয়নি। Internet connection দেখে আবার চেষ্টা করুন।';
    state.messageError = true;
    return null;
  }
  var verdict = C.speedVerdict(down.mbps, ping);
  var entry = { ts: Date.now(), server: server.name, serverId: server.id,
    ping: ping === null ? null : Math.round(ping),
    down: down.mbps === null ? null : Math.round(down.mbps * 10) / 10,
    up: up.mbps === null ? null : Math.round(up.mbps * 10) / 10,
    mode: plan.mode };
  kcSet('rc_speed_history',
    JSON.stringify(C.mergeSpeedHistory(loadSpeedHistory(), entry, 30)));
  state.speedResult = entry;
  diag('Speed test', server.id + ' ping=' + entry.ping +
    ' down=' + entry.down + ' up=' + entry.up);
  speedPushGauge('শেষ! Download ' + entry.down + ' Mbps — ' +
    verdict.label, up.mbps || down.mbps || 0, ping, down.mbps, up.mbps);
  state.message = 'Speed Test শেষ: ⬇ ' + entry.down + ' Mbps, ⬆ ' +
    entry.up + ' Mbps, Ping ' + entry.ping + ' ms — ' + verdict.label;
  state.messageError = false;
  return entry;
}
function speedHistoryHtml() {
  var hist = loadSpeedHistory();
  if (!hist.length) {
    return '<p class="muted">এখনো কোনো test করা হয়নি। উপরের Start ' +
      'চাপলেই প্রথম হিসাব এখানে থাকবে।</p>';
  }
  var recent = hist.slice(0, 7).slice().reverse();
  var maxDown = Math.max.apply(null,
    recent.map(function (e) { return e.down || 0; }).concat([1]));
  var graph = '<div class="hist-graph">' + recent.map(function (e) {
    var h = Math.max(4, Math.round((e.down || 0) / maxDown * 52));
    var good = C.speedVerdict(e.down, e.ping).good;
    var when = new Date(e.ts);
    var label = when.getHours() + ':' +
      (when.getMinutes() < 10 ? '0' : '') + when.getMinutes();
    return '<div class="col' + (good ? '' : ' low') + '"><i style="height:' +
      h + 'px"></i><span>' + esc(label) + '</span></div>';
  }).join('') + '</div>';
  var list = hist.slice(0, 10).map(function (e) {
    var verdict = C.speedVerdict(e.down, e.ping);
    var when = new Date(e.ts);
    var whenText = when.getDate() + '/' + (when.getMonth() + 1) + ' ' +
      when.getHours() + ':' +
      (when.getMinutes() < 10 ? '0' : '') + when.getMinutes();
    return '<div class="hist-row"><div class="h-main">' +
      '<div class="h-when">' + esc(whenText) + '</div>' +
      '<div class="h-meta">' + esc(e.server || '') + ' · Ping ' +
      (e.ping === null || e.ping === undefined ? '--' : e.ping) +
      ' ms · ⬆ ' +
      (e.up === null || e.up === undefined ? '--' : e.up) +
      ' Mbps</div></div>' +
      '<div class="h-speed"><b>⬇ ' +
      (e.down === null || e.down === undefined ? '--' : e.down) +
      ' Mbps</b><span class="' +
      (verdict.good ? 'good-badge' : 'bad-badge') + '">' +
      verdict.label + '</span></div></div>';
  }).join('');
  return graph + list;
}
async function speedHtml(serverId, mode) {
  var alive = await probeSpeedServers();
  var selected = speedServerById(serverId || kcGet('rc_speed_server') ||
    'cf-auto');
  if (!alive.some(function (x) { return x.id === selected.id; })) {
    selected = alive[0] || C.SPEED_SERVERS[0];
  }
  mode = mode === 'full' || mode === 'light' ? mode
    : (kcGet('rc_speed_mode') === 'full' ? 'full' : 'light');
  var plan = C.speedTestPlan(mode);
  var res = state.speedResult;
  var html = headerHtml('Speed Test • ' + modelLabel());
  html += '<div class="section"><h2>🌍 Server বেছে নিন</h2>' +
    '<div class="server-list">' + alive.map(function (server) {
      var sel = server.id === selected.id;
      return '<a class="server-opt' + (sel ? ' sel' : '') + '" href="' +
        actionUrl('speed', { server: server.id, mode: mode }) + '">' +
        (sel ? '◉' : '○') + ' ' + esc(server.name) +
        (sel ? '<span class="now">বেছে নেওয়া</span>' : '') + '</a>';
    }).join('') + '</div>' +
    '<p class="muted">বন্ধ server নিজে নিজে বাদ যায়। Cloudflare-ই ' +
    'সাধারণত সবচেয়ে কাছের ও ঠিকঠাক।</p></div>';
  html += '<div class="seg">' +
    '<a class="' + (mode === 'light' ? 'sel' : '') + '" href="' +
      actionUrl('speed', { server: selected.id, mode: 'light' }) +
      '">হালকা test<br>~30 MB data</a>' +
    '<a class="' + (mode === 'full' ? 'sel' : '') + '" href="' +
      actionUrl('speed', { server: selected.id, mode: 'full' }) +
      '">পুরো test<br>~100 MB data</a></div>';
  var gaugeMbps = res ? (res.down || 0) : 0;
  var frac = C.gaugeFraction(gaugeMbps);
  html += '<div class="card gauge-card"><div class="gauge">' +
    '<svg viewBox="0 0 250 140"><defs>' +
    '<linearGradient id="ggrad" x1="0" y1="0" x2="1" y2="0">' +
    '<stop offset="0" stop-color="#0d9488"/>' +
    '<stop offset=".55" stop-color="#22c55e"/>' +
    '<stop offset="1" stop-color="#a3e635"/></linearGradient></defs>' +
    '<path class="g-track" d="M25 118 A100 100 0 0 1 225 118" fill="none" ' +
    'stroke-width="15" stroke-linecap="round"/>' +
    '<path class="g-arc" id="st-arc" d="M25 118 A100 100 0 0 1 225 118" ' +
    'fill="none" stroke-width="15" stroke-dasharray="314.2" ' +
    'stroke-dashoffset="' + (314.2 * (1 - frac)).toFixed(1) + '"/>' +
    '<line class="g-needle" id="st-needle" x1="125" y1="118" x2="48" ' +
    'y2="118" stroke-width="4" style="transform:rotate(' +
    (frac * 180).toFixed(1) + 'deg)"/>' +
    '<circle cx="125" cy="118" r="8" fill="#fbbf24"/></svg>' +
    '<div class="g-val"><b id="st-big">' +
    (gaugeMbps < 10 ? gaugeMbps.toFixed(1) : Math.round(gaugeMbps)) +
    '</b><span>Mbps</span></div></div>' +
    '<div class="st-phase" id="st-phase">' +
    (res ? 'শেষ test: ⬇ ' + res.down + ' Mbps — ' +
      C.speedVerdict(res.down, res.ping).label
      : 'Start চাপলেই test শুরু হবে') + '</div>' +
    '<div class="st-results">' +
    '<div class="st-res"><small>PING</small><b><span id="st-ping">' +
      (res && res.ping !== null ? res.ping : '--') + '</span> <i>ms</i></b></div>' +
    '<div class="st-res"><small>⬇ DOWNLOAD</small><b><span id="st-dl">' +
      (res && res.down !== null ? res.down : '--') + '</span> <i>Mbps</i></b></div>' +
    '<div class="st-res"><small>⬆ UPLOAD</small><b><span id="st-ul">' +
      (res && res.up !== null ? res.up : '--') + '</span> <i>Mbps</i></b></div>' +
    '</div>' +
    '<a class="bigbtn" href="' +
      actionUrl('speed-run', { server: selected.id, mode: mode }) +
      '">▶ Speed Test শুরু করুন</a>' +
    '<div class="warn">⚠️ <b>সাবধান:</b> এই test-এ প্রায় <b>' +
    Math.round(plan.capBytes / 1000000) + ' MB data</b> খরচ হতে পারে। ' +
    'Robi SIM-এর internet হলে data কাটবে — বাসার Wi-Fi / fiber-এ করাই ভালো। ' +
    'শুরু করার আগে আবার জিজ্ঞেস করা হবে।</div></div>';
  html += '<div class="section"><h2>📈 আগের test-এর হিসাব</h2>' +
    '<p class="muted">কখন speed ভালো ছিল, কখন খারাপ — সময়সহ মনে থাকবে। ' +
    'হিসাব শুধু এই iPhone-এই থাকে।</p>' + speedHistoryHtml() + '</div>';
  var js = '<script>window.__rcSpeed=function(p){' +
    'function set(id,v){if(v===null||v===undefined)return;' +
    'var e=document.getElementById(id);if(e)e.textContent=v;}' +
    'set("st-phase",p.phase);set("st-big",p.big);' +
    'set("st-ping",p.ping);set("st-dl",p.down);set("st-ul",p.up);' +
    'var arc=document.getElementById("st-arc");' +
    'if(arc)arc.style.strokeDashoffset=p.arcOffset;' +
    'var needle=document.getElementById("st-needle");' +
    'if(needle)needle.style.transform="rotate("+p.needleDeg+"deg)";' +
    '};</' + 'script>';
  return pageShell('Speed Test', 'speed', html + js);
}

/* ---------- Alerts (native iOS) ---------- */
async function showAlert(title, message, actions) {
  var alert = new Alert();
  alert.title = title;
  alert.message = message;
  (actions || ['ঠিক আছে']).forEach(function (a) { alert.addAction(a); });
  alert.addCancelAction('বন্ধ করুন');
  return await alert.presentAlert();
}
async function confirmAlert(title, message, okLabel) {
  var alert = new Alert();
  alert.title = title;
  alert.message = message;
  alert.addDestructiveAction(okLabel || 'হ্যাঁ, করুন');
  alert.addCancelAction('না, থাক');
  var idx = await alert.presentAlert();
  return idx === 0;
}

/* Login prompt. Returns {ip, username, password, remember} |
   {demo:true} | null */
async function promptLogin() {
  var hw = state.model === 'huawei';
  var alert = new Alert();
  alert.title = modelLabel() + ' Login';
  alert.message =
    'iPhone router-এর Wi-Fi-তে আছে তো?\n' +
    'প্রথমবার Local Network permission চাইলে Allow চাপুন।\n' +
    (hw
      ? 'Huawei-তে বারবার ভুল password দিলে login বন্ধ হয়ে যায়, ' +
        'তাই সঠিক password একবারেই দিন।\n'
      : 'Browser/Android app-এ router page খোলা থাকলে বন্ধ করুন ' +
        '(একসাথে একটাই login থাকে)।\n') +
    'Password শুধু এই iPhone-এই থাকবে।';
  if (hw) alert.addTextField('Username', state.username || 'admin');
  alert.addTextField('Router IP', state.ip || defaultIp(state.model));
  alert.addSecureTextField('Router password', '');
  alert.addAction('Login (password মনে রাখুন)');
  alert.addAction('Login (মনে রাখবেন না)');
  if (!hw) alert.addAction('Demo দেখুন');
  alert.addCancelAction('বন্ধ করুন');
  var idx = await alert.presentAlert();
  if (!hw && idx === 2) return { demo: true };
  if (idx !== 0 && idx !== 1) return null;
  var base = hw ? 1 : 0;
  return {
    username: hw ? String(alert.textFieldValue(0) || 'admin').trim() : 'admin',
    ip: String(alert.textFieldValue(base) || '').trim(),
    password: String(alert.textFieldValue(base + 1) || ''),
    remember: idx === 0
  };
}

function demoData() {
  state.demo = true;
  state.model = 'zte';
  state.dashboard = {
    networkType: '4G LTE', operator: 'Robi', signalBar: 4,
    rsrp: -88, rsrq: -11, sinr: 14, band: 'LTE BAND 3', ca: 'CA চালু',
    caPcell: '3', caScell: '1', pci: '245', earfcn: '1650', cellId: '1234567',
    tempC: 37, wanIp: '10.20.30.40', online: true, dataOn: true,
    downMbps: '18.4', upMbps: '6.2',
    sessionBytes: 734003200, sessionDown: 629145600, sessionUp: 104857600,
    monthBytes: 18253611008, monthDown: 16106127360, monthUp: 2147483648,
    apn: 'internet', bearer: 'WL_AND_5G', staNum: 5,
    opmsWanMode: 'cable', opmsWanAutoMode: null,
    pppoeStatus: 'connected', dhcpWanStatus: null, staticWanStatus: null
  };
  state.history = [
    { down: 4, up: 1 }, { down: 9, up: 3 }, { down: 14, up: 5 },
    { down: 11, up: 4 }, { down: 18.4, up: 6.2 }
  ];
  state.devices = [
    { name: 'Mojahid-iPhone', ip: '192.168.0.101', mac: 'AA:BB:CC:DD:EE:01', type: '5 GHz', connectSec: 7200 },
    { name: 'Android-Phone', ip: '192.168.0.102', mac: 'AA:BB:CC:DD:EE:02', type: '2.4 GHz', connectSec: 3600 }
  ];
  state.sms = [
    { number: 'Robi', text: 'Demo SMS: আপনার প্যাকেজের মেয়াদ শেষ হতে চলেছে।', date: '14/12/2026 10:30', unread: true, sent: false }
  ];
  state.smsCapacity = { unread: 1, nvTotal: 12, simTotal: 3 };
  state.wifiAps = [
    { ssid: 'Mojahid WiFi', band: '5 GHz', on: true, auth: 'WPA2PSK', channel: '36', stations: 3, wifiPassword: 'demo1234' },
    { ssid: 'Mojahid WiFi-2.4G', band: '2.4 GHz', on: true, auth: 'WPA2PSK', channel: '6', stations: 2, wifiPassword: 'demo1234' }
  ];
}

/* Silent login: saved session cookie first, then saved password
   (exactly one login attempt). Never prompts. */
async function trySilentLogin() {
  var model = state.model;
  state.ip = kcGet('rc_ip_' + model) || state.ip || defaultIp(model);
  if (model === 'huawei') {
    state.username = kcGet('rc_user_huawei') || state.username || 'admin';
  }
  loadCookies();
  var savedPw = kcGet('rc_pw_' + model);
  var sessionValid = model === 'huawei' ? huaweiSessionValid : zteSessionValid;
  var doLogin = model === 'huawei' ? huaweiLogin : zteLogin;
  if (await sessionValid()) {
    state.loggedIn = true;
    if (savedPw) { state.password = savedPw; state.remember = true; }
    return true;
  }
  if (savedPw) {
    state.password = savedPw;
    state.remember = true;
    diag('Session', 'আগের session শেষ, নতুন login হচ্ছে');
    var res = await doLogin(savedPw);
    if (res.ok) return true;
    state.message = res.error;
    state.messageError = true;
    return false;
  }
  return false;
}
/* Login with credentials typed on the login screen / alert.
   Exactly one login attempt per tap (Huawei lock rule). */
async function loginWithInput(input) {
  var model = state.model;
  if (!/^[0-9a-zA-Z.\-]+$/.test(input.ip || '')) {
    state.message = 'Router IP ঠিকমতো লিখুন, যেমন ' + defaultIp(model);
    state.messageError = true;
    return false;
  }
  if (!input.password) {
    state.message = 'Password দিন।';
    state.messageError = true;
    return false;
  }
  state.ip = input.ip;
  state.username = input.username || 'admin';
  state.password = input.password;
  state.remember = !!input.remember;
  state.cookies = {};
  state.huaweiInfo = null;
  state.hwLastFull = 0;
  state.hwLinks = null;
  state.hwGoodPaths = {};
  state.hwReloginDone = false;
  diag('Router', modelLabel());
  diag('IP', state.ip);
  diag('App version', RC_VERSION);
  var doLogin = model === 'huawei' ? huaweiLogin : zteLogin;
  var loginRes = await doLogin(input.password);
  if (!loginRes.ok) {
    state.message = loginRes.error;
    state.messageError = true;
    return false;
  }
  kcSet('rc_ip_' + model, state.ip);
  kcSet('rc_model', model);
  if (model === 'huawei') kcSet('rc_user_huawei', state.username);
  if (input.remember) kcSet('rc_pw_' + model, input.password);
  else kcSet('rc_pw_' + model, '');
  state.message = input.remember
    ? 'Login হয়েছে। Password iPhone-এর Keychain-এ মনে রাখা হয়েছে।'
    : 'Login হয়েছে। Password মনে রাখা হয়নি।';
  state.messageError = false;
  return true;
}
/* Kept for widget (silent) and the alert-login fallback. */
async function ensureLogin(forcePrompt, silent) {
  if (!forcePrompt || silent) return trySilentLogin();
  var input = await promptLogin();
  if (!input) return false;
  if (input.demo) { demoData(); return true; }
  return loginWithInput(input);
}

async function applyPreset(kind) {
  var preset = null;
  PRESETS.forEach(function (p) { if (p.kind === kind) preset = p; });
  if (!preset) return { ok: false, error: 'Preset পাওয়া যায়নি।' };
  var ok = await confirmAlert(preset.title + '?',
    preset.desc + '\n\nভুল band lock হলে internet বন্ধ হতে পারে। ' +
    'তখন Preset থেকে Auto (সব band) চাপলেই ঠিক হয়ে যাবে।\n\nনিশ্চিত তো?',
    'হ্যাঁ, চালু করুন');
  if (!ok) return { ok: false, cancelled: true };
  var steps = [];
  if (kind === 'auto') {
    steps.push({ goformId: 'SET_BEARER_PREFERENCE', BearerPreference: 'WL_AND_5G' });
    steps.push({ goformId: 'BAND_SELECT', is_gw_band: '0', gw_band_mask: '0',
      is_lte_band: '1', lte_band_mask: C.lteBandMask([1, 2, 3, 4, 5, 7, 8, 12, 13, 17, 18, 19, 20, 25, 26, 28, 32, 34, 38, 39, 40, 41, 42, 43, 46, 48, 66]) });
    steps.push({ goformId: 'WAN_PERFORM_NR5G_BAND_LOCK',
      nr5g_band_mask: C.nrBandMask([1, 3, 5, 7, 8, 20, 28, 38, 40, 41, 50, 51, 66, 70, 77, 78, 79]) });
  } else if (kind === '5gfirst') {
    steps.push({ goformId: 'SET_BEARER_PREFERENCE', BearerPreference: 'WL_AND_5G' });
  } else if (kind === '4gonly') {
    steps.push({ goformId: 'SET_BEARER_PREFERENCE', BearerPreference: 'Only_LTE' });
  } else if (kind === '5gonly') {
    steps.push({ goformId: 'SET_BEARER_PREFERENCE', BearerPreference: 'Only_5G' });
  } else if (kind === 'b3') {
    steps.push({ goformId: 'BAND_SELECT', is_gw_band: '0', gw_band_mask: '0',
      is_lte_band: '1', lte_band_mask: C.lteBandMask([3]) });
  } else if (kind === 'b13') {
    steps.push({ goformId: 'BAND_SELECT', is_gw_band: '0', gw_band_mask: '0',
      is_lte_band: '1', lte_band_mask: C.lteBandMask([1, 3]) });
  } else if (kind === 'b378') {
    steps.push({ goformId: 'BAND_SELECT', is_gw_band: '0', gw_band_mask: '0',
      is_lte_band: '1', lte_band_mask: C.lteBandMask([3, 7, 28]) });
  } else if (kind === 'n78') {
    steps.push({ goformId: 'WAN_PERFORM_NR5G_BAND_LOCK',
      nr5g_band_mask: C.nrBandMask([78]) });
  }
  for (var i = 0; i < steps.length; i++) {
    var r = await zteSet(steps[i]);
    if (!r.ok) return r;
  }
  return { ok: true, message: preset.title + ' চালু হয়েছে। Network ফিরতে কিছুক্ষণ লাগতে পারে।' };
}

/* Handle one action, return HTML to show. */
async function handleAction(action, params) {
  params = params || {};
  state.message = '';
  state.messageError = false;

  if (action === 'demo') {
    demoData();
    return dashboardHtml();
  }
  if (action === 'login-page') {
    if (params.model === 'huawei' || params.model === 'zte') {
      state.model = params.model;
      state.demo = false;
      kcSet('rc_model', state.model);
    }
    return loginHtml();
  }
  if (action === 'login-submit') {
    if (params.model === 'huawei' || params.model === 'zte') {
      state.model = params.model;
    }
    state.demo = false;
    state.loggedIn = false;
    var loginOk = await loginWithInput({
      ip: params.ip || '', username: params.username || 'admin',
      password: params.password || '',
      remember: params.remember === '1' || params.remember === 'true'
    });
    if (!loginOk) return loginHtml();
    loadHistory();
    var dl0 = await fetchDashboard();
    return dl0.ok ? dashboardHtml() : errorHtml(dl0.error);
  }
  if (action === 'login-alert') {
    var alertOk = await ensureLogin(true, false);
    if (!alertOk) {
      if (!state.message) state.message = 'Login করা হয়নি।';
      state.messageError = true;
      return loginHtml();
    }
    if (state.demo) return dashboardHtml();
    loadHistory();
    var dl1 = await fetchDashboard();
    return dl1.ok ? dashboardHtml() : errorHtml(dl1.error);
  }
  if (action === 'settings') return loginHtml();
  if (action === 'diag' && !state.loggedIn && !state.demo) {
    return diagHtml();
  }
  if (action === 'speed') {
    return speedHtml(params.server, params.mode);
  }
  if (action === 'speed-run') {
    await runSpeedTest(params.server, params.mode);
    return speedHtml(params.server, params.mode);
  }
  if (action === 'update-check') {
    await checkForUpdate(true);
    if (state.demo) return moreHtml();
    if (state.loggedIn || await trySilentLogin()) {
      loadHistory();
      return moreHtml();
    }
    return loginHtml();
  }
  if (action === 'switch' &&
      (params.model === 'huawei' || params.model === 'zte')) {
    if (params.model !== state.model || state.demo) {
      state.model = params.model;
      state.demo = false;
      state.loggedIn = false;
      state.dashboard = null;
      state.devices = null;
      state.wifiAps = null;
      state.huaweiInfo = null;
      state.hwLastFull = 0;
      kcSet('rc_model', state.model);
    }
    action = 'home';
  }
  if (action === 'logout') {
    var sure = await confirmAlert('Logout করবেন?',
      'iPhone থেকে মনে-রাখা password ও session মুছে যাবে। ' +
      'আবার ব্যবহার করতে password আবার লিখতে হবে।', 'হ্যাঁ, মুছুন');
    if (sure) {
      kcSet('rc_pw_' + state.model, '');
      kcSet('rc_cookies_' + state.model, '');
      state.cookies = {};
      state.password = '';
      state.loggedIn = false;
      state.demo = false;
      state.message = 'Logout হয়েছে। Password মুছে গেছে।';
      state.messageError = false;
      return loginHtml();
    }
    if (state.demo) return dashboardHtml();
    var dl = await fetchDashboard();
    return dl.ok ? dashboardHtml() : errorHtml(dl.error);
  }

  if (state.demo && action !== 'settings' && action !== 'refresh') {
    /* Demo stays demo for read-only pages; writes ask for real login. */
    if (action === 'home' || action === 'signal') return action === 'signal' ? signalHtml() : dashboardHtml();
    if (action === 'devices') return devicesHtml();
    if (action === 'sms') return smsHtml();
    if (action === 'wifi') return wifiHtml();
    if (action === 'preset') return presetHtml();
    if (action === 'more') {
    if (state.model === 'huawei') await fetchHuaweiPages(true);
    return moreHtml();
  }
    if (action === 'diag') return diagHtml();
    if (action === 'port-mode-note') {
      state.message = 'Mode বদলানো app থেকে যাবে না — router-এর website ' +
        'থেকে সাবধানে বদলান। উপরের সতর্কবার্তা পড়ুন।';
      state.messageError = true;
      return dashboardHtml();
    }
  }
  if (action === 'refresh') state.demo = false;
  if (action === 'live-watchdog') {
    /* Page-side watchdog: no live push acked for >7 s, so the page
       itself asked for a reload. This self-heals even if the native
       loop is hung inside evaluateJavaScript. */
    state.liveFallback = true;
    state.liveScrollY = parseInt(params.scroll, 10) || 0;
    diag('Live watchdog', 'page নিজে reload চেয়েছে (scroll ' +
      state.liveScrollY + ')');
  }

  var logged = state.loggedIn || await trySilentLogin();
  if (!logged) return loginHtml();
  loadHistory();
  if (action === 'port-mode-note') {
    state.message = 'Mode বদলানো app থেকে যাবে না — router-এর website ' +
      'থেকে সাবধানে বদলান। উপরের সতর্কবার্তা পড়ুন।';
    state.messageError = true;
    var dpm = await fetchDashboard();
    return dpm.ok ? dashboardHtml() : errorHtml(dpm.error);
  }

  if (state.model === 'huawei' &&
      (action === 'data-on' || action === 'data-off' ||
       action === 'preset-apply')) {
    state.message = 'Huawei fiber/DSL router-এ Mobile data/Preset ' +
      'app থেকে করা যায় না।';
    state.messageError = true;
    var dhw = await fetchDashboard();
    return dhw.ok ? dashboardHtml() : errorHtml(dhw.error);
  }

  if (action === 'data-on' || action === 'data-off') {
    var turnOn = action === 'data-on';
    var okData = await confirmAlert(
      turnOn ? 'Mobile data চালু করবেন?' : 'Mobile data বন্ধ করবেন?',
      turnOn ? 'Internet আবার চালু হবে।'
        : 'Wi-Fi থাকবে, কিন্তু internet বন্ধ হয়ে যাবে। ' +
          'আবার চালু করতে এই app থেকেই Mobile data চাপতে হবে।',
      turnOn ? 'হ্যাঁ, চালু করুন' : 'হ্যাঁ, বন্ধ করুন');
    if (okData) {
      var rd = await zteSet({ goformId: turnOn ? 'CONNECT_NETWORK' : 'DISCONNECT_NETWORK' });
      state.message = rd.ok
        ? (turnOn ? 'Mobile data চালু করা হয়েছে।' : 'Mobile data বন্ধ করা হয়েছে।')
        : rd.error;
      state.messageError = !rd.ok;
    }
    var dd = await fetchDashboard();
    return dd.ok ? dashboardHtml() : errorHtml(dd.error);
  }

  if (action === 'reboot') {
    var okReboot = await confirmAlert('Router reboot করবেন?',
      'Router বন্ধ হয়ে আবার চালু হবে। ১-২ মিনিট internet থাকবে না, ' +
      'সব device disconnect হয়ে আবার connect হবে।', 'হ্যাঁ, reboot করুন');
    if (!okReboot) {
      var db0 = await fetchDashboard();
      return db0.ok ? dashboardHtml() : errorHtml(db0.error);
    }
    var rr = state.model === 'huawei'
      ? await huaweiReboot()
      : await zteSet({ goformId: 'REBOOT_DEVICE' });
    if (!rr.ok) {
      state.message = rr.error;
      state.messageError = true;
      var db1 = await fetchDashboard();
      return db1.ok ? dashboardHtml() : errorHtml(rr.error);
    }
    state.cookies = {};
    kcSet('rc_cookies_' + state.model, '');
    state.loggedIn = false;
    return pageShell('Reboot', 'home', headerHtml(modelLabel()) +
      '<div class="empty" style="font-size:16px"><b>Reboot শুরু হয়েছে</b><br><br>' +
      '১-২ মিনিট অপেক্ষা করুন, তারপর Refresh চাপুন।<br><br>' +
      '<a href="' + actionUrl('refresh') + '"><b>↻ Refresh</b></a></div>');
  }

  if (action === 'preset-apply') {
    var rp = await applyPreset(params.kind || '');
    if (rp.ok) { state.message = rp.message; state.messageError = false; }
    else if (!rp.cancelled) { state.message = rp.error; state.messageError = true; }
    var dp = await fetchDashboard();
    return dp.ok ? dashboardHtml() : errorHtml(dp.error);
  }

  if (action === 'qr-prompt') {
    var alert = new Alert();
    alert.title = 'Wi-Fi QR বানান';
    alert.message = 'Wi-Fi নাম ও password লিখুন। এটা কোথাও পাঠানো হবে না, ' +
      'শুধু এই iPhone-এ QR বানানো হবে।';
    alert.addTextField('Wi-Fi নাম (SSID)', '');
    alert.addSecureTextField('Wi-Fi password', '');
    alert.addAction('QR বানান');
    alert.addCancelAction('বন্ধ করুন');
    var idx = await alert.presentAlert();
    if (idx !== 0) return wifiHtml();
    var ssid = String(alert.textFieldValue(0) || '').trim();
    var wifiPw = String(alert.textFieldValue(1) || '');
    if (!ssid) {
      state.message = 'Wi-Fi নাম লিখুন।';
      state.messageError = true;
      return wifiHtml();
    }
    return qrResultHtml(ssid, wifiPw);
  }

  if (action === 'devices') {
    if (state.model === 'huawei') await fetchHuaweiPages(true);
    else await fetchDevices();
    return devicesHtml();
  }
  if (action === 'sms') {
    if (state.model !== 'huawei') await fetchSms();
    return smsHtml();
  }
  if (action === 'wifi') {
    if (state.model === 'huawei') await fetchHuaweiPages(true);
    else await fetchWifi();
    return wifiHtml();
  }
  if (action === 'preset') return presetHtml();
  if (action === 'more') return moreHtml();
  if (action === 'diag') return diagHtml();
  if (action === 'signal') {
    var ds = await fetchDashboard();
    return ds.ok ? signalHtml() : errorHtml(ds.error);
  }
  /* home / refresh / settings / switch zte */
  var dh = await fetchDashboard();
  return dh.ok ? dashboardHtml() : errorHtml(dh.error);
}

/* Parse scriptable:// action URLs tapped inside the WebView so the
   same run/session is reused. If interception is unavailable on the
   device, the link simply re-runs this script with args.queryParameters. */
function parseActionUrl(url) {
  var m = String(url || '').match(/[?&]action=([^&]+)/);
  if (!m) return null;
  var params = {};
  String(url).split('?')[1] && String(url).split('?')[1].split('&').forEach(function (pair) {
    var kv = pair.split('=');
    if (kv.length >= 2) {
      try { params[decodeURIComponent(kv[0])] = decodeURIComponent(kv.slice(1).join('=')); }
      catch (e) { params[kv[0]] = kv.slice(1).join('='); }
    }
  });
  return { action: params.action || decodeURIComponent(m[1]), params: params };
}

async function presentHtml(html) {
  var wv = new WebView();
  state.wv = wv;
  live.closed = false;
  live.busyAction = false;
  function maybeStartLive(pageHtml) {
    /* Live loop only on the real (non-demo) dashboard page. */
    if (!state.demo && state.loggedIn &&
        pageHtml.indexOf('data-rc-live="1"') >= 0) {
      var generation = ++live.generation;
      runLiveLoop(wv, generation, function (nextHtml) {
        return wv.loadHTML(nextHtml);
      }).catch(function () { /* loop errors are handled inside */ });
    }
  }
  wv.shouldAllowRequest = function (request) {
    var url = request && request.url ? String(request.url) : '';
    if (url.indexOf('scriptable://') === 0) {
      var parsed = parseActionUrl(url);
      if (parsed) {
        /* Pause live updates while an action (reboot/toggle/preset/
           navigation) runs, so requests never overlap a write. */
        stopLive();
        live.busyAction = true;
        var settle = live.inFlight
          ? Promise.race([live.inFlight.catch(function () {}),
              sleepMs(5000)])
          : Promise.resolve();
        settle.then(function () {
          return handleAction(parsed.action, parsed.params);
        }).then(function (nextHtml) {
          live.busyAction = false;
          return wv.loadHTML(nextHtml).then(function () {
            maybeStartLive(nextHtml);
          });
        }).catch(function (e) {
          live.busyAction = false;
          var errHtml = errorHtml('সমস্যা হয়েছে: ' +
            String((e && e.message) || e));
          return wv.loadHTML(errHtml);
        });
        return false;
      }
    }
    return true;
  };
  await wv.loadHTML(html);
  var presentPromise = wv.present(true);
  maybeStartLive(html);
  try {
    await presentPromise;
  } finally {
    /* WebView dismissed: stop the loop cleanly, no more requests. */
    live.closed = true;
    stopLive();
  }
}

/* Home-screen widget: read-only summary, never prompts. */
async function runWidget() {
  var widget = new ListWidget();
  widget.backgroundColor = new Color('#0b1020');
  var title = widget.addText('Router Control');
  title.textColor = new Color('#ffffff');
  title.font = Font.boldSystemFont(16);
  widget.addSpacer(6);
  var logged = false;
  try { logged = await ensureLogin(false, true); } catch (e) { logged = false; }
  if (logged && !state.demo) {
    var res = await fetchDashboard();
    if (res.ok && state.dashboard) {
      var d = state.dashboard;
      var pct = C.signalPercent(d.rsrp);
      var line1 = widget.addText((d.operator || modelLabel()) + ' • ' +
        (d.networkType || '') + ' • ' +
        (state.model === 'huawei'
          ? huaweiHealth(state.huaweiInfo, d).title
          : (pct === null ? '—' : pct + '%')));
      line1.textColor = new Color('#2dd4bf');
      line1.font = Font.semiboldSystemFont(14);
      var line2 = widget.addText('⬇ ' + (d.downMbps || '—') +
        ' Mbps   ⬆ ' + (d.upMbps || '—') + ' Mbps');
      line2.textColor = new Color('#eef2ff');
      line2.font = Font.systemFont(13);
      var line3 = widget.addText(d.online ? '🟢 Online' : '🔴 Offline');
      line3.textColor = new Color('#9fb0d8');
      line3.font = Font.systemFont(12);
    } else {
      var err = widget.addText('Router পাওয়া যাচ্ছে না');
      err.textColor = new Color('#ffc9d2');
    }
  } else {
    var hint = widget.addText('খুলতে tap করুন, তারপর login করুন');
    hint.textColor = new Color('#9fb0d8');
    hint.font = Font.systemFont(13);
  }
  Script.setWidget(widget);
}


/* ---------- GitHub self-update (iOS v1.3) ----------
   Once a day, silently: fetch version.json from Mojahid's public
   repo. If a newer iOS script exists, ask in Bengali, then download
   it, back up the current script file, and overwrite it in the
   Scriptable folder. Offline/any failure = silent, app continues. */
async function httpsGetText(url) {
  var req = new Request(url);
  req.method = 'GET';
  req.timeoutInterval = 15;
  req.headers = { 'User-Agent': 'RouterControl-iOS-Update' };
  var text = await req.loadString();
  var status = (req.response && req.response.statusCode) || 0;
  if (status && status !== 200) throw new Error('http ' + status);
  return text || '';
}
function ownScriptPaths(fm) {
  var name = SCRIPT_NAME;
  try { if (typeof Script !== 'undefined' && Script.name) name = Script.name() || name; }
  catch (e) {}
  var dirs = [];
  try { dirs.push(fm.documentsDirectory()); } catch (e) {}
  return dirs.map(function (d) { return fm.joinPath(d, name + '.js'); });
}
function applyIosUpdate(newScript, fm) {
  /* Pure-ish core, unit-tested with a mocked FileManager.
     Returns {ok, path, backupPath} or {ok:false, error}. */
  if (!newScript || newScript.indexOf('Variables used by Scriptable') < 0 ||
      newScript.indexOf('Router Control') < 0) {
    return { ok: false, error: 'badscript' };
  }
  var candidates = ownScriptPaths(fm);
  var path = null;
  for (var i = 0; i < candidates.length; i++) {
    if (fm.fileExists(candidates[i])) { path = candidates[i]; break; }
  }
  if (!path) return { ok: false, error: 'notfound' };
  var backupPath = path.replace(/\.js$/, '') + '-backup.js';
  try {
    var current = fm.readString(path);
    if (current) fm.writeString(backupPath, current);
    fm.writeString(path, newScript);
  } catch (e) {
    return { ok: false, error: 'write' };
  }
  return { ok: true, path: path, backupPath: backupPath };
}
async function checkForUpdate(manual) {
  try {
    if (!C || !C.UPDATE_VERSION_URL) return { ok: false };
    var last = parseInt(kcGet('rc_last_update_check') || '0', 10) || 0;
    if (!manual && !C.updateCheckDue(last, Date.now())) return { ok: false, skipped: true };
    var text = await httpsGetText(C.UPDATE_VERSION_URL);
    kcSet('rc_last_update_check', String(Date.now()));
    var info = C.parseVersionJson(text);
    if (!info || !C.iosUpdateAvailable(info, RC_VERSION)) {
      if (manual) await showAlert('Update', 'আপনার app-ই সর্বশেষ version (iOS v' + RC_VERSION + ')। ✅');
      return { ok: true, available: false };
    }
    var idx = await showAlert('নতুন update এসেছে! 🎉',
      'Router Control iOS v' + info.ios.version + '\n' + (info.ios.notesBn || '') +
      '\n\nUpdate করলে script-টা নতুন হয়ে যাবে, password সেভ থাকবে।' +
      '\nUpdate-এর পর app আবার চালাতে হবে।',
      ['Update করুন']);
    if (idx !== 0) return { ok: true, available: true, declined: true };
    var script = await httpsGetText(info.ios.scriptUrl);
    var fm = null;
    try { fm = FileManager.iCloud(); } catch (e) {}
    var res = fm ? applyIosUpdate(script, fm) : { ok: false, error: 'nofm' };
    if (!res.ok) {
      try { fm = FileManager.local(); res = applyIosUpdate(script, fm); }
      catch (e) { /* keep first error */ }
    }
    if (res.ok) {
      await showAlert('Update হয়ে গেছে! ✅',
        'এখন এই page বন্ধ করে Router Control আবার চালান।\n' +
        'আগের version backup হিসেবে সেভ আছে (Router Control-backup)।');
      return { ok: true, available: true, updated: true };
    }
    await showAlert('নিজে নিজে update হয়নি',
      'চিন্তা নেই। এই link থেকে নতুন file download করে Files থেকে Share → Scriptable বেছে নিলেই update হয়ে যাবে:\n' +
      info.ios.scriptUrl);
    return { ok: false, available: true, error: res.error };
  } catch (e) {
    if (manual) {
      try { await showAlert('Update check হয়নি', 'Internet আছে কিনা দেখে আবার চেষ্টা করুন।'); }
      catch (e2) {}
    }
    return { ok: false, error: 'silent' }; /* offline: never block the app */
  }
}

async function main() {
  loadHistory();
  var params = {};
  try { params = (typeof args !== 'undefined' && args.queryParameters) || {}; }
  catch (e) { params = {}; }
  var action = params.action || 'home';
  var savedModel = kcGet('rc_model');
  if (savedModel === 'huawei' || savedModel === 'zte') state.model = savedModel;
  if (params.model === 'huawei' || params.model === 'zte') {
    state.model = params.model;
  }
  diag('Router', modelLabel());
  diag('App version', RC_VERSION);
  diag('Action', action);
  if (typeof config !== 'undefined' && config.runsInWidget) {
    await runWidget();
    Script.complete();
    return;
  }
  if (action === 'home') await checkForUpdate(false);
  var html;
  try {
    html = await handleAction(action, params);
  } catch (e) {
    html = errorHtml('সমস্যা হয়েছে: ' + String((e && e.message) || e) +
      '। আবার চেষ্টা করুন।');
  }
  await presentHtml(html);
  Script.complete();
}

/* Exposed for Node unit tests only; harmless in Scriptable. */
if (typeof globalThis !== 'undefined') {
  globalThis.__RC = {
    sha256Upper: rcSha256Upper, md5Lower: rcMd5Lower, base64: rcBase64,
    core: C, state: state, handleAction: handleAction,
    dashboardHtml: dashboardHtml, devicesHtml: devicesHtml,
    smsHtml: smsHtml, wifiHtml: wifiHtml, presetHtml: presetHtml,
    parseActionUrl: parseActionUrl, actionUrl: actionUrl,
    zteLogin: zteLogin, huaweiLogin: huaweiLogin,
    fetchHuaweiPages: fetchHuaweiPages, huaweiReboot: huaweiReboot,
    huaweiDashboardHtml: huaweiDashboardHtml,
    huaweiMoreHtml: huaweiMoreHtml, huaweiHealth: huaweiHealth,
    fetchDashboard: fetchDashboard,
    fetchDevices: fetchDevices, fetchSms: fetchSms, fetchWifi: fetchWifi,
    demoData: demoData, live: live, stopLive: stopLive,
    fetchLiveTick: fetchLiveTick, reconcileSpeed: reconcileSpeed,
    emaSpeed: emaSpeed, livePayload: livePayload,
    seedLiveFromDashboard: seedLiveFromDashboard,
    checkForUpdate: checkForUpdate, applyIosUpdate: applyIosUpdate,
    loginHtml: loginHtml, speedHtml: speedHtml,
    runSpeedTest: runSpeedTest, probeSpeedServers: probeSpeedServers,
    loadSpeedHistory: loadSpeedHistory, portCardsHtml: portCardsHtml,
    loginWithInput: loginWithInput, trySilentLogin: trySilentLogin,
    ownScriptPaths: ownScriptPaths,
    presentHtml: presentHtml
  };
}

if (typeof Request !== 'undefined' && typeof Alert !== 'undefined' &&
    typeof WebView !== 'undefined' && typeof Keychain !== 'undefined') {
  globalThis.__rcMainPromise = main();
}

