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
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.RCCore = api;
})(typeof window !== 'undefined' ? window : globalThis);
