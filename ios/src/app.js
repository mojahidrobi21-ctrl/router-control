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
   Docs: https://scriptable.app/docs/
   ===================================================================== */

var C = (typeof RCCore !== 'undefined') ? RCCore : null;
var RC_VERSION = '1.4-ios';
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
  wifiAps: null,
  message: '',
  demo: false,
  loggedIn: false,
  dashboardFetchedAt: 0,
  liveFallback: false,
  huaweiInfo: null,
  hwLastFull: 0,
  hwBusy: false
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
  generation: 0, running: false, closed: true, busyAction: false,
  failures: 0, evalFailures: 0, tick: 0, inFlight: null,
  prevRx: null, prevTx: null, prevTs: 0,
  emaDown: null, emaUp: null, histDown: [], histUp: [],
  intervalMs: 2000, fallbackMs: 8000
};
function liveIntervalMs() {
  var v = (typeof globalThis !== 'undefined' &&
    globalThis.__RC_LIVE_INTERVAL_MS) || live.intervalMs;
  return Math.max(20, Math.min(10000, v || 2000));
}
function liveFallbackMs() {
  var v = (typeof globalThis !== 'undefined' &&
    globalThis.__RC_LIVE_FALLBACK_MS) || live.fallbackMs;
  return Math.max(50, Math.min(60000, v || 8000));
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
  var sig = await liveGet(['lte_rsrp', 'lte_rsrq', 'lte_snr',
    'Z5g_rsrp', 'Z5g_SINR']);
  if (!sig.error) Object.assign(merged, sig.data);
  live.tick++;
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
    operator: d.operator || null,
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
  if (info && info.optical && info.optical.rx !== null) {
    var h = C.opticalHealth(info.optical.rx);
    return { pct: h.pct, title: 'Fiber signal ' + h.label,
      chips: ['Rx ' + info.optical.rx.toFixed(2) + ' dBm',
        'Tx ' + (info.optical.tx === null ? 'পাওয়া যায়নি'
          : info.optical.tx.toFixed(2) + ' dBm'),
        'WAN IP ' + (d.wanIp || 'পাওয়া যায়নি'),
        d.wanType || 'WAN',
        info.optical.tempC === null ? '🌡 —'
          : '🌡 ' + Math.round(info.optical.tempC) + '°C'] };
  }
  if (info && (info.dsl.snrDown !== null || info.dsl.downRate)) {
    var dh = C.dslHealth(info.dsl.snrDown);
    return { pct: dh.pct, title: 'DSL line ' + dh.label,
      chips: ['⬇ ' + (info.dsl.downRate || 'পাওয়া যায়নি'),
        '⬆ ' + (info.dsl.upRate || 'পাওয়া যায়নি'),
        'SNR ' + (info.dsl.snrDown === null ? 'পাওয়া যায়নি'
          : info.dsl.snrDown + ' dB'),
        info.dsl.mode || 'DSL',
        'WAN IP ' + (d.wanIp || 'পাওয়া যায়নি')] };
  }
  return { pct: d.online ? 100 : null,
    title: d.online ? 'Internet চালু আছে' : 'তথ্য আনা যায়নি',
    chips: ['WAN IP ' + (d.wanIp || 'পাওয়া যায়নি'),
      d.wanType || 'WAN ধরন জানা নেই',
      'Device ' + (info && info.devices.length ? info.devices.length + 'টি'
        : 'পাওয়া যায়নি'),
      (info && info.device.firmware) || 'Firmware জানা নেই',
      '🌡 —'] };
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
    pct: health.pct === null ? null : health.pct + '%',
    ringDash: (health.pct === null ? 0
      : circumference * health.pct / 100).toFixed(1) + ' ' +
      circumference.toFixed(1),
    operator: d.operator || 'Huawei DG8245W2',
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
function stopLive() {
  live.generation++;
  live.running = false;
}
async function runLiveLoop(wv, generation, reloadHtml) {
  if (live.running) return;
  live.running = true;
  seedLiveFromDashboard();
  diag('Live update', 'চালু (প্রতি ~২ সেকেন্ড)');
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
        try {
          await wv.evaluateJavaScript(
            'window.__rcLive&&window.__rcLive(' + JSON.stringify({
              liveText: '● Live বন্ধ',
              liveTime: 'Router সাড়া দিচ্ছে না। Wi-Fi দেখে Refresh চাপুন।'
            }) + ');');
        } catch (e) { /* page may be gone */ }
        break;
      }
      await sleepMs(liveIntervalMs() * Math.min(live.failures + 1, 5));
      continue;
    }
    live.failures = 0;
    try {
      var applied = await wv.evaluateJavaScript(
        'window.__rcLive?window.__rcLive(' +
        JSON.stringify(res.payload) + '):false;');
      if (applied === false) throw new Error('live-dom-missing');
      live.evalFailures = 0;
    } catch (e) {
      live.evalFailures++;
      diag('Live DOM update ব্যর্থ', live.evalFailures + 'বার');
      if (live.evalFailures >= 2) {
        /* Fallback: evaluateJavaScript-while-presented does not work
           on this device — reload the dashboard HTML periodically
           instead, with a visible Bengali note. Still no re-login. */
        state.liveFallback = true;
        diag('Live update', 'fallback: page reload প্রতি ~৮ সেকেন্ড');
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
  if (generation === live.generation) live.running = false;
  diag('Live update', 'বন্ধ');
}


/* ---------- Huawei DG8245W2 (iOS v1.4, Android v1.7 logic) ----------
   DSL/VDSL + GE-WAN gateway; some firmwares expose optical pages.
   Login: POST /asp/GetRandCount.asp then ONE POST /login.cgi with
   base64 password + token. Scriptable cannot guarantee the same
   socket, so cookies are captured from response.cookies and sent
   back manually; if the session does not stick we say so honestly
   (diagnostics page shows which step failed) and never retry-loop:
   Huawei locks login after repeated failures. */
function isHuaweiLoginPage(body) {
  return /login\.asp|UserName|PassWord/i.test(String(body || '').slice(0, 3000)) &&
    !/st[A-Z]|Device Type|Optical|WAN/i.test(String(body || ''));
}
async function huaweiLogin(password) {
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
    ((r.meta.cookieNames || []).indexOf('Cookie') >= 0 || r.body.length > 0);
  if (looksOk) {
    /* Verify the session really sticks on a following request. */
    var check = await httpReq('GET', C.HUAWEI_PAGES[0].paths[0], null,
      { 'Referer': 'http://' + state.ip + '/' });
    var sessionOk = !check.error && check.status === 200 &&
      check.body && !isHuaweiLoginPage(check.body);
    diag('Huawei session যাচাই', sessionOk ? 'কাজ করছে'
      : 'session আটকায়নি (HTTP ' + check.status + ')');
    if (sessionOk) {
      state.loggedIn = true;
      saveCookies();
      return { ok: true };
    }
    return { ok: false, error: 'Huawei login-এর পর session আটকায়নি। ' +
      'iPhone থেকে এই router-এর login পদ্ধতি firmware-এ আলাদা হতে পারে। ' +
      'বারবার চেষ্টা করবেন না — কয়েকবার ভুল হলে router login বন্ধ করে দেয়। ' +
      'More → সমস্যার তথ্য screenshot পাঠান, তাহলে পরের version-এ ঠিক করা যাবে। ' +
      'আপাতত Android app দিয়ে Huawei ব্যবহার করুন।' };
  }
  return { ok: false, error: 'Huawei login হয়নি। Username/password ভুল হতে পারে। ' +
    'বারবার চেষ্টা করবেন না — কয়েকবার ভুল হলে router কিছুক্ষণ login বন্ধ করে দেয়। ' +
    'একটু অপেক্ষা করে সঠিক password দিয়ে একবার চেষ্টা করুন।' };
}
async function huaweiSessionValid() {
  if (!Object.keys(state.cookies).length) return false;
  var r = await httpReq('GET', C.HUAWEI_PAGES[0].paths[0], null,
    { 'Referer': 'http://' + state.ip + '/' }, { timeout: 6 });
  var ok = !r.error && r.status === 200 && r.body && !isHuaweiLoginPage(r.body);
  diag('Huawei আগের session', ok ? 'কাজ করছে' : 'শেষ/আটকায়নি');
  return ok;
}
function huaweiDashData(info) {
  var wan = info.wan.filter(function (w) { return w.ip; })[0] || info.wan[0] || {};
  var rx = info.traffic.rxBytes, tx = info.traffic.txBytes;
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
    online: !!info.online, dataOn: !!info.online,
    downMbps: prev.downMbps === undefined ? null : prev.downMbps,
    upMbps: prev.upMbps === undefined ? null : prev.upMbps,
    sessionBytes: (rx !== null && tx !== null) ? rx + tx : null,
    sessionDown: rx, sessionUp: tx,
    monthBytes: null, monthDown: null, monthUp: null,
    apn: wan.type || null, bearer: null,
    staNum: info.devices.length || null
  };
}
async function fetchHuaweiPages(force) {
  if (state.hwBusy) return state.huaweiInfo;
  if (!force && state.huaweiInfo && Date.now() - state.hwLastFull < 15000) {
    return state.huaweiInfo;
  }
  state.hwBusy = true;
  try {
    var pageMap = {}, got = 0;
    for (var g = 0; g < C.HUAWEI_PAGES.length; g++) {
      var grp = C.HUAWEI_PAGES[g];
      for (var i = 0; i < grp.paths.length; i++) {
        var r = await httpReq('GET', grp.paths[i], null,
          { 'Referer': 'http://' + state.ip + '/' }, { timeout: 8 });
        var isLogin = isHuaweiLoginPage(r.body);
        diag('Huawei ' + grp.key,
          r.error ? r.error : ('HTTP ' + r.status + (isLogin ? ' (login page)' : '')));
        if (!r.error && r.status === 200 && r.body && !isLogin) {
          pageMap[grp.key] = r.body; got++; break;
        }
        if (r.error === 'unreachable' || r.error === 'timeout') break;
      }
    }
    var info = C.parseHuaweiPages(pageMap);
    info.pagesGot = got;
    diag('Huawei তথ্য', 'page ' + got + 'টি, WAN ' + info.wan.length +
      'টি, device ' + info.devices.length + 'টি, Wi-Fi ' + info.wifi.length +
      'টি; key: ' + info.keysFound.slice(0, 20).join(','));
    state.huaweiInfo = info;
    state.hwLastFull = Date.now();
    state.dashboard = huaweiDashData(info);
    state.dashboardFetchedAt = Date.now();
    state.devices = info.devices;
    state.wifiAps = info.wifi;
    return info;
  } finally { state.hwBusy = false; }
}
async function fetchHuaweiTraffic() {
  var groups = C.HUAWEI_PAGES.filter(function (g) {
    return g.key === 'traffic' || g.key === 'wan';
  });
  for (var g = 0; g < groups.length; g++) {
    for (var i = 0; i < groups[g].paths.length; i++) {
      var r = await httpReq('GET', groups[g].paths[i], null,
        { 'Referer': 'http://' + state.ip + '/' }, { timeout: 4 });
      if (r.error || r.status !== 200 || !r.body || isHuaweiLoginPage(r.body)) continue;
      var info = C.parseHuaweiPages({ traffic: r.body });
      if (info.traffic.rxBytes !== null || info.traffic.txBytes !== null) {
        return info.traffic;
      }
    }
  }
  return null;
}
async function huaweiReboot() {
  for (var i = 0; i < C.HUAWEI_REBOOT_PAGES.length; i++) {
    var page = C.HUAWEI_REBOOT_PAGES[i];
    var r = await httpReq('GET', page, null,
      { 'Referer': 'http://' + state.ip + '/' }, { timeout: 8 });
    if (r.error || r.status !== 200) continue;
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
  if (!unread.error) {
    if (!state.smsCapacity) state.smsCapacity = {};
    state.smsCapacity.unread = C.parseSmsCapacity(unread.data).unread;
  }
  var strategies = C.smsStrategies();
  for (var i = 0; i < strategies.length; i++) {
    var path = strategies[i].path + '&_=' + Date.now();
    var r = await httpReq('GET', path, null, C.zteAjaxHeaders(state.ip));
    if (r.error) {
      diag('SMS ' + strategies[i].label, 'ব্যর্থ (' + r.error + ')');
      if (r.error === 'unreachable' || r.error === 'timeout') break;
      continue;
    }
    var parsed = C.parseJsonTolerant(r.body);
    if (!parsed.ok) { diag('SMS ' + strategies[i].label, 'JSON না'); continue; }
    var messages = C.parseZteSms(parsed.data) || [];
    diag('SMS ' + strategies[i].label,
      messages.length + 'টি; key: ' + C.keySummary(parsed.data));
    if (messages.length) { state.sms = messages; return { ok: true }; }
  }
  state.sms = [];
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
  '.pill.sel{background:linear-gradient(90deg,#0ea5a4,#22c55e);color:#04150f;border-color:transparent}' +
  '.livebar{display:flex;align-items:center;gap:8px;margin:0 0 12px;' +
  'font-size:13px;font-weight:700;color:#5eead4}' +
  '.livebar .lt{color:#9fb0d8;font-weight:600;font-size:12px}' +
  '.msg{background:#123524;border:1px solid #1f7a4d;color:#b7f4d2;border-radius:14px;' +
  'padding:10px 12px;margin-bottom:12px;font-size:14px;line-height:1.5}' +
  '.msg.err{background:#3a1620;border-color:#8a2b3d;color:#ffc9d2}' +
  '.signal{background:linear-gradient(135deg,#064e4a,#0a7a68 55%,#0ea5a4);' +
  'border-radius:22px;padding:15px;display:flex;gap:12px;align-items:center;' +
  'box-shadow:0 10px 30px rgba(14,165,164,.25)}' +
  '.ring{position:relative;width:104px;height:104px;flex:0 0 104px}' +
  '.ring svg{transform:rotate(-90deg);width:100%;height:100%;display:block}' +
  '.ring .pct{position:absolute;inset:0;display:flex;flex-direction:column;' +
  'align-items:center;justify-content:center;font-weight:800}' +
  '.ring .pct b{font-size:26px;line-height:1}.ring .pct span{font-size:11px;opacity:.85}' +
  '.siginfo{flex:1;min-width:0}.siginfo .op{font-size:18px;font-weight:800}' +
  '.siginfo .net{font-size:13px;opacity:.9;margin:2px 0 8px}' +
  '.chips{display:flex;flex-wrap:wrap;gap:6px}' +
  '.chip{background:rgba(255,255,255,.16);border:1px solid rgba(255,255,255,.25);' +
  'border-radius:999px;padding:4px 9px;font-size:12px;font-weight:700}' +
  '.grid{display:flex;gap:10px;margin-top:12px}.card{flex:1;background:#121a33;' +
  'border:1px solid #22305c;border-radius:18px;padding:13px;min-width:0}' +
  '.card .label{color:#93a5d4;font-size:12px;font-weight:700}' +
  '.card .big{font-size:24px;font-weight:800;margin:3px 0}' +
  '.card .unit{font-size:12px;color:#93a5d4;font-weight:700}' +
  '.spark{width:100%;height:34px;margin-top:6px}' +
  '.section{margin-top:16px}.section h2{font-size:16px;margin:0 0 9px}' +
  '.actions{display:flex;gap:8px}' +
  '.qa{flex:1 1 0;min-width:0;min-height:68px;display:flex;' +
  'flex-direction:column;align-items:center;justify-content:center;' +
  'text-align:center;background:#121a33;' +
  'border:1px solid #22305c;border-radius:16px;padding:10px 3px;font-size:12px;font-weight:700;line-height:1.35}' +
  '.qa .ic{display:block;font-size:21px;margin-bottom:5px}' +
  '.qa.danger{border-color:#6b2436}.qa.on{border-color:#1f7a4d;background:#0f2c1e}' +
  '.rows{background:#121a33;border:1px solid #22305c;border-radius:18px;overflow:hidden}' +
  '.row{display:flex;justify-content:space-between;gap:12px;padding:11px 13px;' +
  'border-bottom:1px solid #1c2850;font-size:14px}.row:last-child{border-bottom:0}' +
  '.row .k{color:#93a5d4}.row .v{font-weight:700;text-align:right;word-break:break-all}' +
  '.bar{height:10px;background:#1b2547;border-radius:999px;overflow:hidden;margin-top:8px}' +
  '.bar i{display:block;height:100%;background:linear-gradient(90deg,#0ea5a4,#22c55e)}' +
  '.item{background:#121a33;border:1px solid #22305c;border-radius:16px;' +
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
  '.tab.sel{color:#2dd4bf}' +
  '.qrbox{background:#fff;border-radius:18px;padding:14px;max-width:280px;margin:12px auto}' +
  '.qrbox svg{width:100%;height:auto;display:block}' +
  '.center{text-align:center}.muted{color:#93a5d4;font-size:13px;line-height:1.6}' +
  '.warn{background:#33270d;border:1px solid #8a6d1f;color:#ffe1a1;border-radius:14px;' +
  'padding:10px 12px;font-size:13px;line-height:1.6;margin:10px 0}' +
  '.diag{font-size:12px;line-height:1.7;word-break:break-word}' +
  '.foot{text-align:center;color:#5f6f9d;font-size:11px;margin-top:18px;line-height:1.6}' +
  '@media (max-width:380px){.head h1{font-size:19px}' +
  '.refresh{padding:10px 12px;font-size:13px}.pill{font-size:12px}' +
  '.signal{padding:13px;gap:10px}' +
  '.ring{width:88px;height:88px;flex-basis:88px}' +
  '.ring .pct b{font-size:22px}.chip{font-size:11px;padding:4px 7px}' +
  '.card .big{font-size:21px}.qa{font-size:11px}}';

function pageShell(title, activeTab, content) {
  var tabs = [
    ['home', '⌂', 'Home'], ['signal', '📶', 'Signal'],
    ['devices', '▦', 'Devices'], ['sms', '✉', 'SMS'], ['more', '•••', 'More']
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
  '<script>window.__rcLive=function(p){' +
  'function set(id,v){if(v===null||v===undefined)return true;' +
  'var e=document.getElementById(id);if(!e)return false;' +
  'e.textContent=v;return true;}' +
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

function dashboardHtml() {
  if (state.model === 'huawei' && !state.demo) return huaweiDashboardHtml();
  var d = state.dashboard || {};
  var pct = C.signalPercent(d.rsrp);
  var quality = C.signalQuality(d.rsrp);
  var circumference = 2 * Math.PI * 44;
  var filled = pct === null ? 0 : circumference * pct / 100;
  var hist = state.history || [];
  var monthText = d.monthBytes !== null && d.monthBytes !== undefined
    ? C.formatBytes(d.monthBytes) : null;
  var sessionText = d.sessionBytes !== null && d.sessionBytes !== undefined
    ? C.formatBytes(d.sessionBytes) : null;
  var dataPct = 0;
  if (d.monthBytes) {
    /* Visual scale only (no limit set on iOS v1): 100 GB full bar. */
    dataPct = Math.min(100, Math.round(d.monthBytes / (100 * 1073741824) * 100));
  }
  var html = headerHtml(state.demo ? 'Demo • ZTE MC801A' :
    'ZTE MC801A • ' + state.ip);
  if (!state.demo) {
    html += '<div class="livebar" data-rc-live="1">' +
      '<span id="rc-livetext">● Live</span>' +
      '<span class="lt" id="rc-livetime">প্রতি ~২ সেকেন্ডে speed/signal ' +
      'নিজে নিজে update হবে</span></div>' +
      (state.liveFallback
        ? '<div class="warn">এই iPhone-এ সরাসরি live update হচ্ছে না, ' +
          'তাই প্রতি ~৮ সেকেন্ডে page-টা নতুন করে আসবে। ' +
          'Refresh চাপলেও সঙ্গে সঙ্গে update হবে।</div>'
        : '');
  }
  html += '<div class="signal"><div class="ring">' +
    '<svg width="104" height="104" viewBox="0 0 104 104">' +
    '<circle cx="52" cy="52" r="44" fill="none" stroke="rgba(255,255,255,.25)" stroke-width="9"/>' +
    '<circle id="rc-ring" cx="52" cy="52" r="44" fill="none" stroke="#a7f3d0" stroke-width="9" ' +
    'stroke-linecap="round" stroke-dasharray="' + filled.toFixed(1) + ' ' +
    circumference.toFixed(1) + '"/></svg>' +
    '<div class="pct"><b id="rc-pct">' + (pct === null ? '—' : pct + '%') + '</b>' +
    '<span>Signal</span></div></div>' +
    '<div class="siginfo"><div class="op" id="rc-op">' + val(d.operator) + '</div>' +
    '<div class="net" id="rc-net">' + val(d.networkType) + ' • ' +
    (d.online ? '🟢 Online' : '🔴 Offline') + ' • ' + esc(quality.label) + '</div>' +
    '<div class="chips">' +
    '<span class="chip" id="rc-sinr">SINR ' + numVal(d.sinr, ' dB') + '</span>' +
    '<span class="chip" id="rc-rsrp">RSRP ' + numVal(d.rsrp, ' dBm') + '</span>' +
    '<span class="chip" id="rc-rsrq">RSRQ ' + numVal(d.rsrq, ' dB') + '</span>' +
    '<span class="chip" id="rc-band">' + val(d.band) + '</span>' +
    '<span class="chip" id="rc-temp">' +
    (d.tempC !== null && d.tempC !== undefined
      ? '🌡 ' + esc(d.tempC) + '°C' : '🌡 —') + '</span>' +
    '</div></div></div>';

  html += '<div class="grid">' +
    '<div class="card"><div class="label">⬇ Download</div>' +
    '<div class="big"><span id="rc-down">' +
    (d.downMbps === null || d.downMbps === undefined
      ? '—' : esc(d.downMbps)) + '</span> <span class="unit">Mbps</span></div>' +
    sparklineSvg(hist.map(function (x) { return x.down; }), '#2dd4bf',
      'rc-spark-down') + '</div>' +
    '<div class="card"><div class="label">⬆ Upload</div>' +
    '<div class="big"><span id="rc-up">' +
    (d.upMbps === null || d.upMbps === undefined
      ? '—' : esc(d.upMbps)) + '</span> <span class="unit">Mbps</span></div>' +
    sparklineSvg(hist.map(function (x) { return x.up; }), '#f59e0b',
      'rc-spark-up') + '</div></div>';

  html += '<div class="section"><h2>Quick actions</h2><div class="actions">' +
    '<a class="qa' + (d.dataOn ? ' on' : '') + '" href="' +
      actionUrl(d.dataOn ? 'data-off' : 'data-on') +
      '"><span class="ic">📶</span>Mobile data<br>' +
      (d.dataOn ? 'চালু আছে' : 'বন্ধ আছে') + '</a>' +
    '<a class="qa danger" href="' + actionUrl('reboot') +
      '"><span class="ic">↻</span>Reboot</a>' +
    '<a class="qa" href="' + actionUrl('wifi') +
      '"><span class="ic">▦</span>Wi-Fi QR</a>' +
    '<a class="qa" href="' + actionUrl('preset') +
      '"><span class="ic">⚙</span>Preset</a>' +
    '</div></div>';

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
  return pageShell('Router Control', 'home', html + RC_LIVE_JS);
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
  if (cap.unread !== null && cap.unread !== undefined) capParts.push('না-পড়া: ' + cap.unread + 'টি');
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
    ['wifi', '▦', 'Wi-Fi তথ্য ও QR', 'Wi-Fi নাম, channel, QR code'],
    ['preset', '⚙', 'Preset / Band lock', 'Auto, 4G only, Band 3 lock ইত্যাদি'],
    ['signal', '📶', 'Signal বিস্তারিত', 'RSRP, SINR, PCI, Cell ID'],
    ['diag', '🩺', 'সমস্যার তথ্য', 'সমস্যা হলে এই page-এর screenshot পাঠান। Password/SMS থাকে না।'],
    ['settings', '🔑', 'আবার login / IP বদলান', 'Router IP বা password বদলাতে'],
    ['logout', '⏻', 'Logout (password মুছুন)', 'iPhone থেকে মনে-রাখা password ও session মুছে যাবে'],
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
  var circumference = 2 * Math.PI * 44;
  var filled = health.pct === null ? 0 : circumference * health.pct / 100;
  var hist = state.history || [];
  var html = headerHtml('Huawei DG8245W2 • ' + state.ip);
  html += '<div class="livebar" data-rc-live="1">' +
    '<span id="rc-livetext">● Live</span>' +
    '<span class="lt" id="rc-livetime">প্রতি ~২ সেকেন্ডে speed নিজে নিজে update হবে</span></div>' +
    (state.liveFallback
      ? '<div class="warn">এই iPhone-এ সরাসরি live update হচ্ছে না, ' +
        'তাই প্রতি ~৮ সেকেন্ডে page-টা নতুন করে আসবে।</div>' : '');
  html += '<div class="signal"><div class="ring">' +
    '<svg width="104" height="104" viewBox="0 0 104 104">' +
    '<circle cx="52" cy="52" r="44" fill="none" stroke="rgba(255,255,255,.25)" stroke-width="9"/>' +
    '<circle id="rc-ring" cx="52" cy="52" r="44" fill="none" stroke="#a7f3d0" stroke-width="9" ' +
    'stroke-linecap="round" stroke-dasharray="' + filled.toFixed(1) + ' ' +
    circumference.toFixed(1) + '"/></svg>' +
    '<div class="pct"><b id="rc-pct">' +
    (health.pct === null ? '—' : health.pct + '%') + '</b>' +
    '<span>Signal</span></div></div>' +
    '<div class="siginfo"><div class="op" id="rc-op">' + val(d.operator) + '</div>' +
    '<div class="net" id="rc-net">' + val(d.networkType) + ' • ' +
    (d.online ? '🟢 Online' : '🔴 Offline') + ' • ' + esc(health.title) + '</div>' +
    '<div class="chips">' +
    '<span class="chip" id="rc-sinr">' + esc(health.chips[0]) + '</span>' +
    '<span class="chip" id="rc-rsrp">' + esc(health.chips[1]) + '</span>' +
    '<span class="chip" id="rc-rsrq">' + esc(health.chips[2]) + '</span>' +
    '<span class="chip" id="rc-band">' + esc(health.chips[3]) + '</span>' +
    '<span class="chip" id="rc-temp">' + esc(health.chips[4]) + '</span>' +
    '</div></div></div>';
  html += '<div class="grid">' +
    '<div class="card"><div class="label">⬇ Download</div>' +
    '<div class="big"><span id="rc-down">' +
    (d.downMbps === null || d.downMbps === undefined ? '—' : esc(d.downMbps)) +
    '</span> <span class="unit">Mbps</span></div>' +
    sparklineSvg(hist.map(function (x) { return x.down; }), '#2dd4bf',
      'rc-spark-down') + '</div>' +
    '<div class="card"><div class="label">⬆ Upload</div>' +
    '<div class="big"><span id="rc-up">' +
    (d.upMbps === null || d.upMbps === undefined ? '—' : esc(d.upMbps)) +
    '</span> <span class="unit">Mbps</span></div>' +
    sparklineSvg(hist.map(function (x) { return x.up; }), '#f59e0b',
      'rc-spark-up') + '</div></div>';
  html += '<div class="section"><h2>Quick actions</h2><div class="actions">' +
    '<a class="qa" href="' + actionUrl('devices') +
    '"><span class="ic">▦</span>Devices<br>' +
    (info.devices && info.devices.length ? info.devices.length + 'টি connect' : 'তালিকা দেখুন') + '</a>' +
    '<a class="qa danger" href="' + actionUrl('reboot') +
    '"><span class="ic">↻</span>Reboot</a>' +
    '<a class="qa" href="' + actionUrl('wifi') +
    '"><span class="ic">▦</span>Wi-Fi QR</a>' +
    '<a class="qa" href="' + actionUrl('more') +
    '"><span class="ic">⚙</span>আরো তথ্য</a>' +
    '</div></div>';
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
  return pageShell('Router Control', 'home', html + RC_LIVE_JS);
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
    apn: 'internet', bearer: 'WL_AND_5G', staNum: 5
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

/* Ensure we have credentials + a valid session for state.model.
   Returns true/false. silent=true: Keychain only, never prompt. */
async function ensureLogin(forcePrompt, silent) {
  var model = state.model;
  state.ip = kcGet('rc_ip_' + model) || defaultIp(model);
  if (model === 'huawei') {
    state.username = kcGet('rc_user_huawei') || 'admin';
  }
  loadCookies();
  var savedPw = kcGet('rc_pw_' + model);
  var sessionValid = model === 'huawei' ? huaweiSessionValid : zteSessionValid;
  var doLogin = model === 'huawei' ? huaweiLogin : zteLogin;
  if (!forcePrompt && savedPw) {
    state.password = savedPw;
    state.remember = true;
    if (await sessionValid()) { state.loggedIn = true; return true; }
    diag('Session', 'আগের session শেষ, নতুন login হচ্ছে');
    var res = await doLogin(savedPw);
    if (res.ok) return true;
    state.message = res.error;
    state.messageError = true;
    return false;
  }
  if (!forcePrompt && await sessionValid()) {
    state.loggedIn = true;
    return true;
  }
  if (silent) return false;
  var input = await promptLogin();
  if (!input) return false;
  if (input.demo) { demoData(); return true; }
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
  state.remember = input.remember;
  state.cookies = {};
  state.huaweiInfo = null;
  state.hwLastFull = 0;
  diag('Router', modelLabel());
  diag('IP', state.ip);
  diag('App version', RC_VERSION);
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
    }
    var again = await ensureLogin(true, false);
    if (!again) return errorHtml(state.message || 'Login করা হয়নি।');
    if (state.demo) return dashboardHtml();
    var dl = await fetchDashboard();
    return dl.ok ? dashboardHtml() : errorHtml(dl.error);
  }

  var forcePrompt = action === 'settings';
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
  }
  if (action === 'refresh') state.demo = false;

  var logged = await ensureLogin(forcePrompt, false);
  if (!logged) return errorHtml(state.message || 'Login করা হয়নি।');
  if (state.demo) return dashboardHtml();
  loadHistory();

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
    ownScriptPaths: ownScriptPaths,
    presentHtml: presentHtml
  };
}

if (typeof Request !== 'undefined' && typeof Alert !== 'undefined' &&
    typeof WebView !== 'undefined' && typeof Keychain !== 'undefined') {
  globalThis.__rcMainPromise = main();
}
