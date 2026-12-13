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
      return {
        id: firstStr(m, ['id','msg_id','index']) || null,
        number: firstStr(m, ['number','phone','sender','address','Number']) || null,
        text: decodeSmsContent(firstStr(m, ['content','text','body','message','MessageBody'])),
        date: formatSmsDate(firstStr(m, ['date','time','sms_time'])),
        unread: tag === '0' || tag === '1' && cls === '1' || str(m.read) === '0',
        sent: cls === '4' || cls === '2' && tag === '1' || str(m.type) === 'sent'
      };
    }).filter(function (m) { return m.text || m.number; });
  }
  /* SMS read strategies: capacity first (sms_capacity_info, MC801A
     documented) tells which store holds messages; then try both
     stores (mem_store 1=device/NV on some, SIM on others — sources
     disagree, so try 1,2,0) and tag variants. All read-only. */
  function smsStrategies() {
    var base = '/goform/goform_get_cmd_process?isTest=false&cmd=sms_data_total&page=0';
    function mk(mem, tags, per) {
      return { label: 'mem_store=' + mem + ' tags=' + tags,
        path: base + '&data_per_page=' + per + '&mem_store=' + mem +
          '&tags=' + tags + '&order_by=order+by+id+desc' };
    }
    return [mk(1,10,500), mk(2,10,500), mk(0,10,500),
            mk(1,12,500), mk(2,12,500), mk(1,10,50)];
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
      if (dt < 0.3 || dt > 2.5) return null;
      if (b < pb) return null; /* reset / wraparound / new session */
      return (b - pb) * 8 / dt / 1e6;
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
    bandLabel: bandLabel, hexOrDec: hexOrDec, caLabel: caLabel,
    zteFieldFilled: zteFieldFilled, fetchZteDashboard: fetchZteDashboard,
    deviceStrategies: deviceStrategies, keySummary: keySummary,
    smsStrategies: smsStrategies, parseSmsCapacity: parseSmsCapacity,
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
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.RCCore = api;
})(typeof window !== 'undefined' ? window : globalThis);
