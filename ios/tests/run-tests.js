#!/usr/bin/env node
/* Node tests: mocked Scriptable globals + simulated ZTE MC801A.
   No real iPhone/router is involved. */
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const crypto = require('crypto');
const assert = require('assert');

const scriptSrc = fs.readFileSync(
  path.join(__dirname, '../RouterControl.js'), 'utf8');

let passed = 0;
function ok(name, cond) {
  assert(cond, name);
  passed++;
  console.log('ok -', name);
}

/* ---------- simulated router ---------- */
const PASSWORD = 'test-password-123';
const LD = 'aabbccddeeff00112233';
function sha256Upper(s) {
  return crypto.createHash('sha256').update(s, 'utf8').digest('hex').toUpperCase();
}
const EXPECTED_LOGIN = sha256Upper(sha256Upper(PASSWORD) + LD);

function makeRouter() {
  const log = [];
  let loggedIn = false;
  const fields = {
    signalbar: '4', network_type: 'LTE', network_provider: 'robi',
    ppp_status: 'ppp_connected', wan_connect_status: 'connected',
    lte_rsrp: '-88', lte_rsrq: '-11', lte_snr: '14', lte_rssi: '-65',
    wan_active_band: 'LTE BAND 3', wan_lte_ca: 'ca_activated',
    lte_ca_pcell_band: '3', lte_ca_scell_band: '1',
    realtime_rx_thrpt: '2300000', realtime_tx_thrpt: '775000',
    realtime_rx_bytes: '629145600', realtime_tx_bytes: '104857600',
    realtime_time: '7200', lte_pci: '245', wan_active_channel: '1650',
    cell_id: '1234567', wan_ipaddr: '10.20.30.40', wan_apn: 'internet',
    loginfo: 'ok', monthly_rx_bytes: '16106127360',
    monthly_tx_bytes: '2147483648', monthly_time: '864000',
    pm_sensor_mdm: '37', wifi_access_sta_num: '2',
    bearer_preference: 'WL_AND_5G',
    wifi_chip1_ssid1_access_sta_num: '1', wifi_chip2_ssid1_access_sta_num: '1',
    wa_inner_version: 'MC801A_1.0', cr_version: '1.0', RD: 'rd-token-xyz'
  };
  function handle(method, url, body) {
    log.push({ method, url, body: body || '' });
    const u = new URL(url);
    if (u.pathname === '/') {
      return { status: 200, body: '<html>ZTE</html>', cookies: [{ name: 'sess', value: 's1' }] };
    }
    /* ---- simulated Huawei DG8245W2 (192.168.1.1) ---- */
    if (u.host === '192.168.1.1') {
      const hwPages = {
        '/html/ssmp/deviceinfo/deviceinfo.asp':
          '<html><script>var DeviceType="DG8245W2";' +
          'var SoftwareVersion="V5R021C00S050";' +
          'var HardwareVersion="VER.A";</script>' +
          '<table><tr><td>Serial Number</td><td>HWTC12345678</td></tr>' +
          '<tr><td>Uptime</td><td>3 days 04:12:33</td></tr></table></html>',
        '/html/bbsp/wan/wan.asp':
          '<html><script>new stWanInfo("InternetGatewayDevice.WANDevice.1",' +
          '"INTERNET_R_VID_100","Connected","PPPoE","203.0.113.5","LAN1");</script>' +
          '<table><tr><td>Primary DNS</td><td>8.8.8.8</td></tr></table></html>',
        '/html/status/opticinfo.asp':
          '<html><script>new stOpticInfo("InternetGatewayDevice.X_HW_Optic",' +
          '"2.50","-19.50","3.30","41","12");</script>Optical</html>',
        '/html/amp/wlanbasic/WlanBasic.asp':
          '<html><script>new stWlanInfo("InternetGatewayDevice.LANDevice.1",' +
          '"Mojahid-Huawei-5G","WPA2PSK","channel 36","5G");</script></html>',
        '/html/bbsp/userdevinfo/userdevinfo.asp':
          '<html><script>new stUserDevInfo("InternetGatewayDevice.LANDevice.1",' +
          '"Mojahid-iPhone","192.168.1.101","AA:BB:CC:DD:EE:09","Wireless");' +
          '</script></html>',
        '/html/bbsp/dhcpserver/dhcpserver.asp':
          '<html><table><tr><td>LAN IP Address</td><td>192.168.1.1</td></tr>' +
          '<tr><td>Start IP Address</td><td>192.168.1.100</td></tr>' +
          '<tr><td>End IP Address</td><td>192.168.1.200</td></tr></table></html>',
        '/html/ssmp/devmanage/devicereset.asp':
          '<html><input type="hidden" name="onttoken" value="hw-token-123456"></html>'
      };
      if (u.pathname === '/asp/GetRandCount.asp') {
        return { status: 200, body: 'rand-token-abc',
          cookies: [{ name: 'Cookie', value: 'rand-token-abc' }] };
      }
      if (u.pathname === '/login.cgi') {
        const params = new URLSearchParams(body || '');
        const okLogin = params.get('UserName') === 'admin' &&
          params.get('PassWord') ===
            Buffer.from(PASSWORD, 'utf8').toString('base64');
        if (okLogin) {
          router.hwLoggedIn = true;
          return { status: 200, body: '<html>main page</html>',
            cookies: [{ name: 'Cookie', value: 'hw-session-1' }] };
        }
        return { status: 200,
          body: '<html>login.asp UserName PassWord</html>', cookies: [] };
      }
      if (u.pathname.includes('set.cgi')) {
        assert((body || '').includes('hw-token-123456'), 'reboot token sent');
        router.hwRebooted = true;
        return { status: 200, body: '<html>ok</html>', cookies: [] };
      }
      if (u.pathname === '/html/bbsp/wanstat/wanstat.asp') {
        if (!router.hwLoggedIn) {
          return { status: 200, body: '<html>login.asp UserName</html>', cookies: [] };
        }
        return { status: 200, cookies: [], body:
          '<html><table><tr><td>Bytes Received</td><td>' +
          router.hwRx + '</td></tr><tr><td>Bytes Sent</td><td>' +
          router.hwTx + '</td></tr></table></html>' };
      }
      if (!router.hwLoggedIn) {
        return { status: 200, body: '<html>login.asp UserName PassWord</html>',
          cookies: [] };
      }
      if (u.pathname === '/index.asp') {
        /* HTML shell + menu links (v1.8 shell-rejection regression:
           this page must NOT be accepted as data). */
        return { status: 200, cookies: [], body:
          '<html><frameset><frame src="/html/menu.asp"></frameset>' +
          '<a href="/html/ssmp/deviceinfo/deviceinfo.asp">Device</a>' +
          '<a href="/html/bbsp/wan/wan.asp">WAN</a>' +
          '<a href="/html/status/opticinfo.asp">Optical</a>' +
          '<a href="/html/amp/wlanbasic/WlanBasic.asp">WLAN</a>' +
          '<a href="/html/bbsp/userdevinfo/userdevinfo.asp">Users</a>' +
          '<a href="/html/bbsp/dhcpserver/dhcpserver.asp">DHCP</a>' +
          '<a href="/html/bbsp/ethinfo/ethinfo.asp">Eth Port</a>' +
          '<a href="/html/bbsp/wanstat/wanstat.asp">Traffic</a></html>' };
      }
      if (u.pathname === '/html/bbsp/ethinfo/ethinfo.asp') {
        return { status: 200, cookies: [], body:
          '<html><table>' +
          '<tr><th>Port</th><th>Mode</th><th>Speed</th><th>Link</th>' +
          '<th>RX Bytes</th><th>RX Packets</th><th>TX Bytes</th>' +
          '<th>TX Packets</th></tr>' +
          '<tr><td>LAN1</td><td>Full Duplex</td><td>1000 Mbit/s</td>' +
          '<td>Up</td><td>' + router.hwEthRx + '</td><td>900000</td>' +
          '<td>' + router.hwEthTx + '</td><td>300000</td></tr>' +
          '<tr><td>LAN2</td><td>Full Duplex</td><td>100 Mbit/s</td>' +
          '<td>Up</td><td>5000000</td><td>4000</td><td>2000000</td>' +
          '<td>2000</td></tr>' +
          '<tr><td>LAN3</td><td>--</td><td>--</td><td>Down</td>' +
          '<td>0</td><td>0</td><td>0</td><td>0</td></tr>' +
          '<tr><td>LAN4</td><td>--</td><td>--</td><td>Down</td>' +
          '<td>0</td><td>0</td><td>0</td><td>0</td></tr>' +
          '</table></html>' };
      }
      if (hwPages[u.pathname]) {
        return { status: 200, body: hwPages[u.pathname], cookies: [] };
      }
      return { status: 404, body: 'not found', cookies: [] };
    }
    if (u.pathname.endsWith('goform_get_cmd_process')) {
      const cmd = u.searchParams.get('cmd') || '';
      if (cmd === 'LD' || cmd.includes('LD')) {
        const out = { LD };
        if (cmd.includes('WEB_ATTR_IF_SUPPORT_SHA256')) out.WEB_ATTR_IF_SUPPORT_SHA256 = '2';
        if (cmd.includes('wa_inner_version')) { out.wa_inner_version = fields.wa_inner_version; out.cr_version = fields.cr_version; }
        if (cmd.includes('RD')) out.RD = fields.RD;
        return { status: 200, body: JSON.stringify(out), cookies: [] };
      }
      if (cmd === 'lan_station_list') {
        return { status: 200, cookies: [], body: JSON.stringify({
          lan_station_list: [
            { hostname: 'Mojahid-iPhone', ip_addr: '192.168.0.101', mac_addr: 'AA:BB:CC:DD:EE:01', connect_time: '7200' },
            { hostname: 'Android-Phone', ip_addr: '192.168.0.102', mac_addr: 'AA:BB:CC:DD:EE:02', connect_time: '3600' }
          ] }) };
      }
      if (cmd === 'sms_capacity_info') {
        return { status: 200, cookies: [], body: JSON.stringify({
          sms_nv_total: '12', sms_sim_total: '3', sms_unread_num: '1' }) };
      }
      if (cmd.includes('sms_unread_num')) {
        return { status: 200, cookies: [], body: JSON.stringify({ sms_unread_num: '1' }) };
      }
      if (cmd === 'sms_data_total') {
        /* UCS2 hex for "হ্যালো Robi" */
        const text = 'হ্যালো Robi';
        let hex = '';
        for (let i = 0; i < text.length; i++) {
          hex += text.charCodeAt(i).toString(16).padStart(4, '0').toUpperCase();
        }
        return { status: 200, cookies: [], body: JSON.stringify({
          messages: [{ id: '1', number: 'Robi', content: hex,
            date: '26,12,14,10,30,00,+6', tag: '1', sms_class: '1' }] }) };
      }
      if (cmd === 'queryAccessPointInfo') {
        return { status: 200, cookies: [], body: JSON.stringify({
          ResponseList: [{
            SSID: 'Mojahid WiFi', Band: 'a', ChipIndex: '1', AccessPointIndex: '0',
            AccessPointSwitchStatus: '1', AuthMode: 'WPA2PSK', Channel: '36',
            CurrentStationNumber: '2',
            Passphrase: Buffer.from('wifi-secret-9', 'utf8').toString('base64')
          }] }) };
      }
      /* dashboard batches: simulate firmware quirk — lte_rsrp empty in
         multi batch, filled when asked individually. */
      const cmds = cmd.split(',');
      const single = !u.searchParams.get('multi_data');
      const out = {};
      cmds.forEach((c) => {
        if (c === 'lte_rsrp' && !single) out[c] = '';
        else if (fields[c] !== undefined) out[c] = fields[c];
        else out[c] = '';
      });
      if (!loggedIn && cmd.includes('loginfo')) out.loginfo = '';
      return { status: 200, body: JSON.stringify(out), cookies: [] };
    }
    if (u.pathname.endsWith('goform_set_cmd_process')) {
      const params = new URLSearchParams(body || '');
      const id = params.get('goformId');
      if (id === 'LOGIN') {
        if (params.get('password') === EXPECTED_LOGIN) {
          loggedIn = true;
          return { status: 200, body: '{"result":"0"}',
            cookies: [{ name: 'auth', value: 'session-xyz' }] };
        }
        return { status: 200, body: '{"result":"3"}', cookies: [] };
      }
      /* verify AD token */
      const md5 = (s) => crypto.createHash('md5').update(s, 'utf8').digest('hex');
      const expectedAd = md5(md5(fields.wa_inner_version + fields.cr_version) + fields.RD);
      assert.strictEqual(params.get('AD'), expectedAd, 'AD token for ' + id);
      return { status: 200, body: '{"result":"0"}', cookies: [] };
    }
    return { status: 404, body: 'not found', cookies: [] };
  }
  const router = { handle, log, fields, isLoggedIn: () => loggedIn,
    hwLoggedIn: false, hwRebooted: false,
    hwRx: 1073741824, hwTx: 268435456,
    hwEthRx: 2000000000, hwEthTx: 500000000, speedLog: [] };
  return router;
}

/* ---------- mocked Scriptable environment ---------- */
function makeEnv(router, opts) {
  opts = opts || {};
  const store = new Map(Object.entries(opts.keychain || {}));
  const alerts = [];
  const alertQueue = (opts.alertAnswers || []).slice();
  const webViews = [];
  class MockAlert {
    constructor() { this.fields = []; this.actions = []; alerts.push(this); }
    addTextField(ph, text) { this.fields.push({ ph, text: text || '' }); }
    addSecureTextField(ph, text) { this.fields.push({ ph, text: text || '', secure: true }); }
    addAction(t) { this.actions.push(t); }
    addDestructiveAction(t) { this.actions.push(t); }
    addCancelAction(t) { this.cancel = t; }
    textFieldValue(i) {
      const answer = this._answer || {};
      if (answer.fields && answer.fields[i] !== undefined) return answer.fields[i];
      return this.fields[i] ? this.fields[i].text : '';
    }
    async presentAlert() {
      const answer = alertQueue.shift() || { index: -1 };
      this._answer = answer;
      return answer.index;
    }
  }
  class MockRequest {
    constructor(url) { this.url = url; this.headers = {}; }
    async load() {
      const text = await this.loadString();
      return { length: text.length };
    }
    async loadString() {
      if (this.url.startsWith('https://raw.githubusercontent.com/mojahidrobi21-ctrl/router-control/')) {
        const files = opts.githubFiles || {};
        if (files[this.url] !== undefined) {
          this.response = { statusCode: 200, url: this.url, cookies: [], headers: {} };
          return files[this.url];
        }
        this.response = { statusCode: 404, url: this.url, cookies: [], headers: {} };
        return 'not found';
      }
      if (/speed\.cloudflare\.com|librespeed\.org|dsgroupmedia\.com|clouvider\.net/.test(this.url)) {
        router.speedLog.push({ method: this.method || 'GET', url: this.url,
          bodyLen: (this.body || '').length });
        if (this.url.includes('clouvider')) throw new Error('unreachable');
        await new Promise((r) => setTimeout(r, 5));
        this.response = { statusCode: 200, url: this.url, cookies: [],
          headers: {} };
        const bytes = parseInt(new URL(this.url).searchParams.get('bytes') || '0', 10);
        return 'x'.repeat(Math.min(bytes, 1000));
      }
      assert(this.allowInsecureRequest === true, 'allowInsecureRequest set');
      if (router.failLive && this.url.includes('realtime_rx_thrpt')) {
        throw new Error('The request timed out.');
      }
      assert(this.url.startsWith('http://192.168.0.1') ||
        this.url.startsWith('http://192.168.1.1'),
        'only router IP contacted: ' + this.url);
      const r = router.handle(this.method || 'GET', this.url, this.body);
      this.response = {
        statusCode: r.status, url: this.url, cookies: r.cookies || [],
        headers: { 'Content-Type': 'application/json' }
      };
      return r.body;
    }
  }
  class MockWebView {
    constructor() {
      webViews.push(this);
      this.evalCalls = [];
      this.loadCount = 0;
    }
    async loadHTML(html) { this.html = html; this.loadCount++; }
    async evaluateJavaScript(js) {
      this.evalCalls.push(js);
      if (opts.evalHangs) return new Promise(() => {}); /* never resolves: real-device hang */
      if (opts.evalFails) throw new Error('evaluateJavaScript failed');
      /* Simulate the page-side __rcLive returning true. */
      return true;
    }
    async present() {
      this.presented = true;
      if (opts.holdPresent) {
        await new Promise((resolve) => { this._close = resolve; });
      }
    }
    close() { if (this._close) this._close(); }
  }
  const sandbox = {
    console, setTimeout, clearTimeout, URL, URLSearchParams,
    Request: MockRequest, Alert: MockAlert, WebView: MockWebView,
    Keychain: {
      contains: (k) => store.has(k),
      get: (k) => { if (!store.has(k)) throw new Error('no key'); return store.get(k); },
      set: (k, v) => store.set(k, String(v)),
      remove: (k) => store.delete(k)
    },
    args: { queryParameters: opts.query || {} },
    config: { runsInWidget: !!opts.widget, runsInApp: !opts.widget },
    Script: { name: () => 'Router Control', complete() {}, setWidget(w) { sandbox._widget = w; } },
    ListWidget: class {
      addText(t) { (this.texts = this.texts || []).push(t); return {}; }
      addSpacer() {}
    },
    Color: class { constructor(c) { this.c = c; } },
    Font: { boldSystemFont: () => ({}), semiboldSystemFont: () => ({}), systemFont: () => ({}) },
    FileManager: (() => {
      const files = opts.files || {};
      const fm = {
        documentsDirectory: () => '/docs',
        joinPath: (a, b) => a.replace(/\/$/, '') + '/' + b,
        fileExists: (path) => Object.prototype.hasOwnProperty.call(files, path),
        readString: (path) => files[path] || '',
        writeString: (path, text) => { files[path] = String(text); },
        _files: files
      };
      return { iCloud: () => fm, local: () => fm, _fm: fm };
    })()
  };
  if (opts.speedPlan) sandbox.__RC_SPEED_PLAN = opts.speedPlan;
  sandbox.__RC_LIVE_INTERVAL_MS = opts.liveIntervalMs || 2000;
  sandbox.__RC_LIVE_FALLBACK_MS = opts.liveFallbackMs || 8000;
  sandbox.__RC_LIVE_ACK_MS = opts.liveAckMs || 1500;
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(scriptSrc, sandbox, { filename: 'RouterControl.js' });
  return { sandbox, store, alerts, webViews };
}

(async () => {
  /* hash vectors (no main run needed: use a demo env) */
  {
    const router = makeRouter();
    const env = makeEnv(router, { query: { action: 'demo' } });
    await env.sandbox.__rcMainPromise;
    const RC = env.sandbox.__RC;
    ok('sha256("") upper', RC.sha256Upper('') ===
      'E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855');
    ok('sha256("abc") upper', RC.sha256Upper('abc') ===
      'BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD');
    ok('sha256 Bengali matches Node crypto',
      RC.sha256Upper('মোজাহিদ') === sha256Upper('মোজাহিদ'));
    ok('md5("") lower', RC.md5Lower('') === 'd41d8cd98f00b204e9800998ecf8427e');
    ok('md5("abc") lower', RC.md5Lower('abc') === '900150983cd24fb0d6963f7d28e17f72');
    ok('md5 Bengali matches Node crypto', RC.md5Lower('হ্যালো') ===
      crypto.createHash('md5').update('হ্যালো', 'utf8').digest('hex'));
    ok('base64 Bengali matches Buffer', RC.base64('মোজাহিদ123') ===
      Buffer.from('মোজাহিদ123', 'utf8').toString('base64'));
    ok('ZTE variant2 password encoding',
      RC.core.ztePassword(PASSWORD, LD, 2, RC.sha256Upper, RC.base64) === EXPECTED_LOGIN);
    const html = env.webViews[0].html;
    ok('demo dashboard renders ring/operator/Bengali',
      html.includes('Robi') && html.includes('Demo mode') && html.includes('%'));
    ok('demo makes no router requests', router.log.length === 0);
    ok('action URLs use scriptable scheme',
      html.includes('scriptable:///run?scriptName=Router%20Control'));
    /* iPhone safe-area: header must clear status bar/Dynamic Island and
       Scriptable's floating X/share buttons on every page */
    ok('viewport-fit=cover present',
      html.includes('viewport-fit=cover'));
    ok('top spacer div present before header',
      html.includes('<div class="topspacer"') &&
      html.indexOf('topspacer') < html.indexOf('<div class="head">'));
    ok('top spacer clears Scriptable chrome (>=118px / safe-area+66px)',
      html.includes('.topspacer{height:max(118px,' +
        'calc(env(safe-area-inset-top,0px) + 66px))}'));
    ok('bottom safe-area padding for tab bar + body',
      html.includes('env(safe-area-inset-bottom,0px)'));
    ok('touch targets >=44pt (refresh/pills/tabs)',
      html.includes('.refresh{') && html.includes('min-height:44px') &&
      html.includes('.tab{') && html.includes('min-height:48px'));
    ok('no horizontal scroll guard',
      html.includes('overflow-x:hidden'));
    ok('version label iOS v1.7', html.includes('Router Control iOS v1.7-ios'));
  }

  /* full login + dashboard */
  {
    const router = makeRouter();
    const env = makeEnv(router, {
      query: { action: 'login-submit', model: 'zte', ip: '192.168.0.1', password: PASSWORD, remember: '1' }
    });
    await env.sandbox.__rcMainPromise;
    const html = env.webViews[0].html;
    const loginPosts = router.log.filter(
      (r) => r.method === 'POST' && r.body.includes('goformId=LOGIN'));
    ok('exactly 1 login POST (variant 2 known)', loginPosts.length === 1);
    ok('dashboard shows operator robi', /robi/i.test(html));
    ok('dashboard shows RSRP -88 via individual fallback', html.includes('-88'));
    ok('dashboard shows SINR/RSRQ/band/temp',
      html.includes('14') && html.includes('-11') &&
      html.includes('LTE BAND 3') && html.includes('37'));
    ok('dashboard shows download Mbps 18.4', html.includes('18.4'));
    ok('dashboard shows monthly data', html.includes('GB'));
    ok('password remembered in Keychain (opt-in)',
      env.store.get('rc_pw_zte') === PASSWORD);
    ok('session cookie saved', (env.store.get('rc_cookies_zte') || '').includes('auth'));
    ok('password not in HTML', !html.includes(PASSWORD));
    ok('small batches only (<=5 cmds)',
      router.log.filter((r) => r.url.includes('multi_data=1')).every((r) => {
        const cmd = new URL(r.url).searchParams.get('cmd') || '';
        return cmd.split(',').length <= 5;
      }));

    /* devices / sms / wifi via handleAction in same session */
    const RC = env.sandbox.__RC;
    const devHtml = await RC.handleAction('devices', {});
    ok('devices list parsed', devHtml.includes('Mojahid-iPhone') &&
      devHtml.includes('192.168.0.101'));
    const smsHtml = await RC.handleAction('sms', {});
    ok('SMS UCS2 Bengali decoded', smsHtml.includes('হ্যালো Robi'));
    ok('SMS capacity shown', smsHtml.includes('না-পড়া'));
    ok('SMS total + last-fetch time shown (v1.7 fix)',
      smsHtml.includes('মোট SMS: 1টি') && smsHtml.includes('শেষ আনা:'));
    ok('SMS deduped across stores/tags (mock repeats same SMS)',
      (smsHtml.match(/হ্যালো Robi/g) || []).length === 1);
    const wifiHtml = await RC.handleAction('wifi', {});
    ok('Wi-Fi SSID + QR svg rendered',
      wifiHtml.includes('Mojahid WiFi') && wifiHtml.includes('<svg'));
    ok('Wi-Fi password not printed as text', !wifiHtml.includes('wifi-secret-9'));
    const sigHtml = await RC.handleAction('signal', {});
    ok('signal page PCI/cell', sigHtml.includes('245') && sigHtml.includes('1234567'));
    const diagHtml = await RC.handleAction('diag', {});
    ok('diagnostics contain no password/SMS text',
      !diagHtml.includes(PASSWORD) && !diagHtml.includes('হ্যালো'));
    ok('top spacer on devices/sms/signal/wifi/diag pages',
      [devHtml, smsHtml, wifiHtml, sigHtml, diagHtml].every(
        (h) => h.includes('<div class="topspacer"') &&
          h.includes('env(safe-area-inset-top,0px)')));
  }

  /* wrong password: max 3 POSTs, error page, nothing stored */
  {
    const router = makeRouter();
    const env = makeEnv(router, {
      query: { action: 'login-submit', model: 'zte', ip: '192.168.0.1', password: 'wrong-pw', remember: '0' }
    });
    await env.sandbox.__rcMainPromise;
    const loginPosts = router.log.filter(
      (r) => r.method === 'POST' && r.body.includes('goformId=LOGIN'));
    ok('wrong password: login POSTs <= 3', loginPosts.length >= 1 && loginPosts.length <= 3);
    ok('wrong password not stored', !env.store.has('rc_pw_zte'));
    ok('error page in Bengali', env.webViews[0].html.includes('Login হয়নি'));
  }

  /* reboot action with saved session + confirm */
  {
    const router = makeRouter();
    /* pre-login the simulated router via a first run */
    const env1 = makeEnv(router, {
      query: { action: 'login-submit', model: 'zte', ip: '192.168.0.1', password: PASSWORD, remember: '1' }
    });
    await env1.sandbox.__rcMainPromise;
    const saved = Object.fromEntries(env1.store);
    const env2 = makeEnv(router, {
      keychain: saved,
      query: { action: 'reboot' },
      alertAnswers: [{ index: 0 }] /* confirm reboot */
    });
    await env2.sandbox.__rcMainPromise;
    ok('reboot POST sent after confirm',
      router.log.some((r) => r.body.includes('REBOOT_DEVICE')));
    ok('reboot page shown', env2.webViews[0].html.includes('Reboot শুরু হয়েছে'));
    const loginPosts = router.log.filter(
      (r) => r.method === 'POST' && r.body.includes('goformId=LOGIN'));
    ok('saved session reused, no extra login POST', loginPosts.length === 1);
  }

  /* preset apply (band 3) with confirm + AD token verified in router */
  {
    const router = makeRouter();
    const env = makeEnv(router, {
      query: { action: 'login-submit', model: 'zte', ip: '192.168.0.1',
        password: PASSWORD, remember: '1' },
      alertAnswers: [{ index: 0 }] /* confirm preset */
    });
    await env.sandbox.__rcMainPromise;
    const RC = env.sandbox.__RC;
    const html = await RC.handleAction('preset-apply', { kind: 'b3' });
    ok('band lock POST with mask', router.log.some(
      (r) => r.body.includes('BAND_SELECT') && r.body.includes('lte_band_mask')));
    ok('preset success message', html.includes('Band 3 lock চালু হয়েছে'));
  }

  /* Huawei DG8245W2 full flow (v1.4): login, dashboard, pages, reboot */
  {
    const router = makeRouter();
    const env = makeEnv(router, {
      query: { action: 'login-submit', model: 'huawei', username: 'admin',
        ip: '192.168.1.1', password: PASSWORD, remember: '1' }
    });
    await env.sandbox.__rcMainPromise;
    const html = env.webViews[0].html;
    const hwLogins = router.log.filter((r) => r.url.includes('/login.cgi'));
    ok('Huawei exactly 1 login POST', hwLogins.length === 1);
    ok('Huawei token step first', router.log.some(
      (r) => r.url.includes('/asp/GetRandCount.asp')));
    ok('Huawei dashboard fiber health + Rx', html.includes('Fiber') &&
      html.includes('-19.50') && html.includes('ভালো'));
    ok('Huawei dashboard WAN IP + live ids', html.includes('203.0.113.5') &&
      html.includes('data-rc-live="1"') && html.includes('id="rc-down"'));
    ok('Huawei port cards LAN1 + PPPoE badge (shell rejected, eth parsed)',
      html.includes('LAN1') && html.includes('🌐 Internet (PPPoE)') &&
      html.includes('1 Gbps') && html.includes('Full Duplex') &&
      html.includes('LAN4'));
    ok('Huawei password in Keychain opt-in',
      env.store.get('rc_pw_huawei') === PASSWORD);
    ok('Huawei password not in HTML', !html.includes(PASSWORD));
    ok('top spacer on Huawei dashboard',
      html.includes('<div class="topspacer"'));
    const RC = env.sandbox.__RC;
    const devHtml = await RC.handleAction('devices', {});
    ok('Huawei devices parsed', devHtml.includes('Mojahid-iPhone') &&
      devHtml.includes('192.168.1.101'));
    const smsHtml = await RC.handleAction('sms', {});
    ok('Huawei SMS honest note (no SIM)', smsHtml.includes('SMS নেই'));
    const wifiHtml = await RC.handleAction('wifi', {});
    ok('Huawei Wi-Fi SSID shown', wifiHtml.includes('Mojahid-Huawei-5G'));
    const moreHtml = await RC.handleAction('more', {});
    ok('Huawei More: firmware/WAN/DHCP', moreHtml.includes('V5R021C00S050') &&
      moreHtml.includes('203.0.113.5') && moreHtml.includes('192.168.1.100'));
    const sigHtml = await RC.handleAction('signal', {});
    ok('Huawei signal page optical', sigHtml.includes('Rx power') &&
      sigHtml.includes('-19.50'));
    const presetHtml = await RC.handleAction('preset', {});
    ok('Huawei preset disabled with note', presetHtml.includes('Band lock নেই'));
    const diagHtml = await RC.handleAction('diag', {});
    ok('Huawei diagnostics: per-page format/key names, no password/serial',
      diagHtml.includes('Huawei তথ্য') && diagHtml.includes('format:') &&
      diagHtml.includes('UPnP') && !diagHtml.includes(PASSWORD) &&
      !diagHtml.includes('HWTC12345678'));
    /* live tick: counters move -> speed from delta */
    RC.state.dashboard.downMbps = null;
    RC.seedLiveFromDashboard();
    const tick0 = await RC.fetchLiveTick(); /* eth source baseline */
    ok('Huawei live eth source baseline tick', tick0.ok);
    router.hwEthRx += 2500000;
    router.hwEthTx += 625000;
    await new Promise((r) => setTimeout(r, 1100));
    const tick = await RC.fetchLiveTick();
    ok('Huawei live speed from Eth counter delta', tick.ok &&
      parseFloat(tick.payload.down) > 5 && tick.payload.pct !== null);
    /* reboot with confirm + onttoken, saved session reused */
    const env2 = makeEnv(router, {
      keychain: Object.fromEntries(env.store),
      query: { action: 'reboot' },
      alertAnswers: [{ index: 0 }]
    });
    await env2.sandbox.__rcMainPromise;
    ok('Huawei reboot POST with token', router.hwRebooted === true);
    ok('Huawei reboot page shown',
      env2.webViews[0].html.includes('Reboot শুরু হয়েছে'));
    const hwLogins2 = router.log.filter((r) => r.url.includes('/login.cgi'));
    ok('Huawei saved session reused, still 1 login POST',
      hwLogins2.length === 1);
    /* session expiry: all pages login-page -> exactly ONE re-login */
    router.hwLoggedIn = false;
    RC.state.hwLinks = null;
    const info2 = await RC.fetchHuaweiPages(true);
    const hwLogins3 = router.log.filter((r) => r.url.includes('/login.cgi'));
    ok('Huawei session expiry: single re-login, data back',
      hwLogins3.length === 2 && info2.pagesGot > 0 &&
      info2.wan.length > 0);
  }

  /* Huawei wrong password: exactly 1 attempt, Bengali error, no retry */
  {
    const router = makeRouter();
    const env = makeEnv(router, {
      query: { action: 'login-submit', model: 'huawei', username: 'admin',
        ip: '192.168.1.1', password: 'wrong', remember: '0' }
    });
    await env.sandbox.__rcMainPromise;
    const hwLogins = router.log.filter((r) => r.url.includes('/login.cgi'));
    ok('Huawei wrong pw: exactly 1 login POST', hwLogins.length === 1);
    ok('Huawei wrong pw Bengali error + lock warning',
      env.webViews[0].html.includes('Huawei login হয়নি') &&
      env.webViews[0].html.includes('login বন্ধ'));
    ok('Huawei wrong pw not stored', !env.store.has('rc_pw_huawei'));
  }

  /* widget mode with saved credentials */
  {
    const router = makeRouter();
    const env1 = makeEnv(router, {
      query: { action: 'login-submit', model: 'zte', ip: '192.168.0.1', password: PASSWORD, remember: '1' }
    });
    await env1.sandbox.__rcMainPromise;
    const env2 = makeEnv(router, {
      keychain: Object.fromEntries(env1.store), widget: true
    });
    await env2.sandbox.__rcMainPromise;
    ok('widget set with summary',
      !!env2.sandbox._widget &&
      (env2.sandbox._widget.texts || []).join(' ').includes('Online'));
  }


  /* ---------- v1.2 LIVE loop ---------- */
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  async function waitFor(cond, label, timeoutMs) {
    const start = Date.now();
    while (!cond()) {
      if (Date.now() - start > (timeoutMs || 4000)) {
        throw new Error('waitFor timeout: ' + label);
      }
      await sleep(10);
    }
  }
  function livePayloads(wv) {
    return wv.evalCalls.map((js) => {
      const m = js.match(/__rcLive\((\{.*\})\)/);
      return m ? JSON.parse(m[1]) : null;
    }).filter(Boolean);
  }

  /* speed reconciliation + EMA units (via demo env exports) */
  {
    const router = makeRouter();
    const env = makeEnv(router, { query: { action: 'demo' } });
    await env.sandbox.__rcMainPromise;
    const RC = env.sandbox.__RC;
    /* stale realtime 0, counters moved 2.5 MB in 2 s -> 10 Mbps */
    ok('reconcile: counter delta beats stale realtime 0',
      Math.abs(RC.reconcileSpeed(0, 1000000, 1000, 3500000, 3000) - 10) < 0.01);
    /* counter frozen, realtime says 1.25 MB/s -> 10 Mbps */
    ok('reconcile: realtime beats frozen counter',
      Math.abs(RC.reconcileSpeed(1250000, 1000000, 1000, 1000000, 3000) - 10) < 0.01);
    /* both present: weighted toward counter average */
    const both = RC.reconcileSpeed(1250000, 0, 0, 2500000, 2000);
    ok('reconcile: both sources weighted', both > 9 && both < 11);
    ok('reconcile: counter reset -> realtime only',
      RC.reconcileSpeed(1250000, 5000000, 1000, 100, 3000) === 10);
    ok('reconcile: nothing -> null',
      RC.reconcileSpeed(null, null, 0, null, 1000) === null);
    ok('EMA first value passes through', RC.emaSpeed(null, 10) === 10);
    ok('EMA smooths toward raw', Math.abs(RC.emaSpeed(0, 10) - 4.5) < 0.01);
    ok('EMA keeps last on missing raw', RC.emaSpeed(7, null) === 7);
  }

  /* live loop pushes DOM updates, reacts to download, stops on close */
  {
    const router = makeRouter();
    const env = makeEnv(router, {
      query: { action: 'login-submit', model: 'zte', ip: '192.168.0.1', password: PASSWORD, remember: '1' },
      holdPresent: true, liveIntervalMs: 40
    });
    const mainDone = env.sandbox.__rcMainPromise;
    await waitFor(() => env.webViews[0] &&
      env.webViews[0].evalCalls.length >= 2, 'first live updates');
    const wv = env.webViews[0];
    ok('dashboard has Live indicator + DOM ids',
      wv.html.includes('data-rc-live="1"') &&
      wv.html.includes('id="rc-livetext"') &&
      wv.html.includes('id="rc-down"') &&
      wv.html.includes('id="rc-spark-down"') &&
      wv.html.includes('window.__rcLive'));
    ok('topspacer still present (v1.1 fix kept)',
      wv.html.includes('<div class="topspacer"'));
    let payloads = livePayloads(wv);
    ok('live payload has speed/signal/time',
      payloads.length >= 2 && payloads[0].down !== null &&
      /RSRP -88/.test(payloads[0].rsrp) &&
      /শেষ update:/.test(payloads[0].liveTime) &&
      payloads[0].liveText.includes('Live'));
    const loginPostsBefore = router.log.filter(
      (r) => r.method === 'POST' && r.body.includes('goformId=LOGIN')).length;
    /* simulate a download starting: counters jump, thrpt rises */
    router.fields.realtime_rx_thrpt = '6250000'; /* 50 Mbps */
    router.fields.realtime_rx_bytes = String(
      parseInt(router.fields.realtime_rx_bytes, 10) + 25000000);
    router.fields.lte_rsrp = '-95';
    const before = wv.evalCalls.length;
    await waitFor(() => wv.evalCalls.length >= before + 3,
      'live updates after download starts');
    payloads = livePayloads(wv);
    const last = payloads[payloads.length - 1];
    ok('live speed rises during download (EMA, >20 Mbps)',
      parseFloat(last.down) > 20);
    ok('live signal updates (RSRP -95)', /RSRP -95/.test(last.rsrp));
    ok('live sparkline points pushed', !!last.downPoints);
    const loginPostsAfter = router.log.filter(
      (r) => r.method === 'POST' && r.body.includes('goformId=LOGIN')).length;
    ok('live loop never re-logs in', loginPostsBefore === loginPostsAfter);
    /* close the WebView: loop must stop making requests */
    wv.close();
    await mainDone;
    const reqCount = router.log.length;
    await sleep(200);
    ok('live loop stops when WebView closes',
      router.log.length === reqCount);
  }

  /* last-good never blanks: signal fields go empty, values stay */
  {
    const router = makeRouter();
    const env = makeEnv(router, {
      query: { action: 'login-submit', model: 'zte', ip: '192.168.0.1', password: PASSWORD, remember: '1' },
      holdPresent: true, liveIntervalMs: 40
    });
    const mainDone = env.sandbox.__rcMainPromise;
    await waitFor(() => env.webViews[0] &&
      env.webViews[0].evalCalls.length >= 1, 'first live update');
    router.fields.lte_rsrp = '';
    router.fields.lte_snr = '';
    const wv = env.webViews[0];
    const before = wv.evalCalls.length;
    await waitFor(() => wv.evalCalls.length >= before + 2,
      'updates with empty signal fields');
    const payloads = livePayloads(wv);
    const last = payloads[payloads.length - 1];
    ok('empty fields never blank last-good signal',
      /RSRP -88/.test(last.rsrp) && last.down !== null);
    wv.close();
    await mainDone;
  }

  /* evaluateJavaScript failure -> reload fallback with Bengali note */
  {
    const router = makeRouter();
    const env = makeEnv(router, {
      query: { action: 'login-submit', model: 'zte', ip: '192.168.0.1', password: PASSWORD, remember: '1' },
      holdPresent: true, liveIntervalMs: 30, liveFallbackMs: 60,
      evalFails: true
    });
    const mainDone = env.sandbox.__rcMainPromise;
    await waitFor(() => env.webViews[0] && env.webViews[0].loadCount >= 3,
      'fallback reloads dashboard');
    ok('fallback reloads page with Bengali note',
      env.webViews[0].html.includes('সরাসরি live update হচ্ছে না'));
    env.webViews[0].close();
    await mainDone;
  }

  /* evaluateJavaScript HANGS (never resolves, Mojahid's real iPhone):
     ack timeout must engage the visible reload fallback, not stick */
  {
    const router = makeRouter();
    const env = makeEnv(router, {
      query: { action: 'login-submit', model: 'zte', ip: '192.168.0.1', password: PASSWORD, remember: '1' },
      holdPresent: true, liveIntervalMs: 30, liveFallbackMs: 60,
      liveAckMs: 50, evalHangs: true
    });
    const mainDone = env.sandbox.__rcMainPromise;
    await waitFor(() => env.webViews[0] && env.webViews[0].loadCount >= 3,
      'ack-timeout fallback reloads dashboard');
    ok('hung evaluateJavaScript -> ack timeout -> reload fallback',
      env.webViews[0].html.includes('সরাসরি live update হচ্ছে না'));
    ok('dashboard carries page-side live watchdog',
      env.webViews[0].html.includes('live-watchdog') &&
      env.webViews[0].html.includes('__rcLastLive'));
    const loadsBefore = env.webViews[0].loadCount;
    await sleep(300);
    ok('fallback keeps reloading (speed visibly moves)',
      env.webViews[0].loadCount > loadsBefore);
    env.webViews[0].close();
    await mainDone;
  }

  /* repeated router failures: loop stops, Bengali Refresh message */
  {
    const router = makeRouter();
    const env = makeEnv(router, {
      query: { action: 'login-submit', model: 'zte', ip: '192.168.0.1', password: PASSWORD, remember: '1' },
      holdPresent: true, liveIntervalMs: 25
    });
    const mainDone = env.sandbox.__rcMainPromise;
    await waitFor(() => env.webViews[0] &&
      env.webViews[0].evalCalls.length >= 1, 'live before failure');
    router.failLive = true;
    const wv = env.webViews[0];
    await waitFor(() => livePayloads(wv).some(
      (pl) => /Live বন্ধ/.test(pl.liveText || '')), 'live stops with message', 6000);
    ok('failure message tells user to Refresh in Bengali',
      livePayloads(wv).some((pl) => /Refresh/.test(pl.liveTime || '')));
    const reqCount = router.log.length;
    await sleep(250);
    ok('no more requests after live stops', router.log.length === reqCount);
    wv.close();
    await mainDone;
  }


  /* navigation pauses live, returning to dashboard restarts it */
  {
    const router = makeRouter();
    const env = makeEnv(router, {
      query: { action: 'login-submit', model: 'zte', ip: '192.168.0.1', password: PASSWORD, remember: '1' },
      holdPresent: true, liveIntervalMs: 40
    });
    const mainDone = env.sandbox.__rcMainPromise;
    await waitFor(() => env.webViews[0] &&
      env.webViews[0].evalCalls.length >= 1, 'live before navigation');
    const wv = env.webViews[0];
    const allowed = wv.shouldAllowRequest({
      url: 'scriptable:///run?scriptName=Router%20Control&action=devices' });
    ok('action URL intercepted (not navigated)', allowed === false);
    await waitFor(() => wv.html.includes('Connected devices'),
      'devices page after tap');
    const evalsAtDevices = wv.evalCalls.length;
    const reqsAtDevices = router.log.length;
    await sleep(180);
    ok('live paused off-dashboard (no live requests/evals)',
      wv.evalCalls.length === evalsAtDevices &&
      router.log.length === reqsAtDevices);
    wv.shouldAllowRequest({
      url: 'scriptable:///run?scriptName=Router%20Control&action=home' });
    await waitFor(() => wv.evalCalls.length > evalsAtDevices,
      'live restarts back on dashboard');
    ok('live restarts on dashboard return', true);
    wv.close();
    await mainDone;
  }


  /* v1.3 GitHub self-update: backup + overwrite own script */
  {
    const router = makeRouter();
    const versionUrl = 'https://raw.githubusercontent.com/mojahidrobi21-ctrl/router-control/main/version.json';
    const scriptUrl = 'https://raw.githubusercontent.com/mojahidrobi21-ctrl/router-control/main/releases/RouterControl.js';
    const newScript = '// Variables used by Scriptable.\n// Router Control new version\n';
    const files = { '/docs/Router Control.js': 'OLD SCRIPT' };
    const env = makeEnv(router, {
      query: { action: 'demo' },
      alertAnswers: [{ index: 0 }, { index: 0 }],
      files,
      githubFiles: {
        [versionUrl]: JSON.stringify({
          android: { versionName: '1.6', versionCode: 7, apkUrl: 'https://raw.githubusercontent.com/mojahidrobi21-ctrl/router-control/main/releases/RouterControl-v1.6.apk.b64', notesBn: '' },
          ios: { version: '9.9', scriptUrl, notesBn: 'নতুন feature' }
        }),
        [scriptUrl]: newScript
      }
    });
    await env.sandbox.__rcMainPromise;
    const res = await env.sandbox.__RC.checkForUpdate(true);
    ok('ios update applied', res.ok && res.updated === true);
    ok('ios script overwritten', files['/docs/Router Control.js'] === newScript);
    ok('ios backup saved', files['/docs/Router Control-backup.js'] === 'OLD SCRIPT');
    const bad = env.sandbox.__RC.applyIosUpdate('not a script',
      env.sandbox.FileManager.iCloud());
    ok('ios bad script rejected', bad.ok === false);
    ok('ios script untouched after bad update',
      files['/docs/Router Control.js'] === newScript);
  }


  /* ---------- v1.5: login screen, Huawei fix, ports, speed ---------- */
  {
    const router = makeRouter();
    const env = makeEnv(router, { query: { action: 'home' } });
    await env.sandbox.__rcMainPromise;
    const html = env.webViews[0].html;
    ok('no-login shows modern login screen (pills/Connect/Developer)',
      html.includes('Connect করুন') && html.includes('ZTE MC801A') &&
      html.includes('Huawei DG8245W2') &&
      html.includes('Developer: <b>Mujahid</b>') &&
      html.includes('Password মনে রাখুন'));
    ok('login screen topspacer preserved',
      html.includes('<div class="topspacer"'));
    ok('login screen makes no login POST',
      !router.log.some((r) => r.method === 'POST'));
    const RC = env.sandbox.__RC;
    const C = RC.core;
    /* shell / login rejection + link discovery */
    const shell = '<html><frameset><frame src="/html/menu.asp"></frameset>' +
      '<a href="/html/bbsp/ethinfo/ethinfo.asp">Eth</a>' +
      '<a href="/html/bbsp/wan/wan.asp">WAN</a></html>';
    ok('html shell classified + rejected',
      C.classifyHuaweiPage(shell) === 'html-shell' &&
      C.huaweiAcceptPage(shell) === false);
    ok('login page classified + rejected',
      C.classifyHuaweiPage('<html>login.asp UserName PassWord</html>') ===
        'login-page' &&
      C.huaweiAcceptPage('<html>login.asp UserName PassWord</html>') === false);
    const links = C.extractHuaweiLinks(shell, '/index.asp');
    ok('menu links discovered + hinted paths',
      links.includes('/html/bbsp/ethinfo/ethinfo.asp') &&
      C.huaweiDiscoveredPaths(links, 'eth')
        .includes('/html/bbsp/ethinfo/ethinfo.asp') &&
      C.huaweiDiscoveredPaths(links, 'wan')
        .includes('/html/bbsp/wan/wan.asp'));
    ok('session-expired detector',
      C.huaweiSessionExpired(['login-page', 'login-page', 'html-shell']) &&
      !C.huaweiSessionExpired(['js-record', 'table']));
    /* Eth Port column-table parser */
    const eth = C.parseEthPortTable(
      '<table><tr><th>Port</th><th>Mode</th><th>Speed</th><th>Link</th>' +
      '<th>RX Bytes</th><th>RX Packets</th><th>TX Bytes</th>' +
      '<th>TX Packets</th></tr>' +
      '<tr><td>LAN1</td><td>Full Duplex</td><td>1000 Mbit/s</td>' +
      '<td>Up</td><td>2000000000</td><td>900000</td>' +
      '<td>500000000</td><td>300000</td></tr>' +
      '<tr><td>LAN3</td><td>--</td><td>--</td><td>Down</td>' +
      '<td>0</td><td>0</td><td>0</td><td>0</td></tr></table>');
    ok('eth table parser: LAN1 up 1Gbps counters, LAN3 down',
      eth.length === 2 && eth[0].name === 'LAN1' && eth[0].up === true &&
      eth[0].speed === '1 Gbps' && eth[0].duplex === 'Full Duplex' &&
      eth[0].rxBytes === 2000000000 && eth[0].txBytes === 500000000 &&
      eth[1].up === false && eth[1].speed === null);
    ok('eth table page accepted as data',
      C.huaweiAcceptPage('<html><table><tr><td>LAN1</td><td>Up</td>' +
        '<td>1000 Mbit/s</td></tr></table></html>') === true);
    /* honest ring: never fake 100% */
    const none = C.huaweiCardState(
      { optical: null, dsl: {}, wan: [], devices: [] }, {});
    const wanOnly = C.huaweiCardState(
      { optical: null, dsl: {}, wan: [{ ip: '203.0.113.5' }],
        devices: [] }, { wanIp: '203.0.113.5' });
    ok('honest ring: no data -> pct null, WAN-only -> pct null',
      none.pct === null && wanOnly.pct === null &&
      /Internet/.test(wanOnly.quality));
    RC.state.model = 'huawei';
    RC.state.demo = false;
    RC.state.huaweiInfo = { optical: null, dsl: {}, wan: [], devices: [],
      wifi: [], eth: [], device: {}, traffic: {} };
    RC.state.dashboard = { networkType: 'WAN (Ethernet)',
      operator: 'Huawei DG8245W2', online: false, wanIp: null,
      downMbps: null, upMbps: null, sessionBytes: null };
    const hwHtml = RC.huaweiDashboardHtml();
    ok('honest ring in HTML: --% and no fake 100%',
      hwHtml.includes('id="rc-pct">--%') && !hwHtml.includes('id="rc-pct">100%'));
    ok('Huawei port cards always LAN1-4 honest unknown',
      hwHtml.includes('LAN1') && hwHtml.includes('LAN4') &&
      hwHtml.includes('জানা নেই'));
    /* ZTE port mode display (view-only) */
    const cable = C.ztePortInfo({ opmsWanMode: 'cable',
      pppoeStatus: 'connected' });
    const wireless = C.ztePortInfo({ opmsWanMode: 'wireless' });
    const bridge = C.ztePortInfo({ opmsWanMode: 'bridge' });
    const unknown = C.ztePortInfo({});
    ok('zte port modes cable/wireless/bridge/unknown, never writable',
      cable.mode === 'cable' && cable.ports[0].role === 'WAN' &&
      cable.writable === false &&
      wireless.mode === 'wireless' &&
      wireless.ports.every((x) => x.role === 'LAN') &&
      bridge.mode === 'bridge' && unknown.mode === 'unknown');
    const hwCards = C.huaweiPortCards({
      dsl: { status: 'Up', downRate: '50 Mbps', snrDown: 12 },
      eth: [{ name: 'LAN1', up: true, speed: '1 Gbps',
        duplex: 'Full Duplex', wan: true }] });
    ok('huawei port cards DSL + LAN1-4 with WAN flag',
      hwCards.length === 5 && hwCards[0].name === 'DSL / WAN port' &&
      hwCards[1].wan === true && hwCards[4].up === null);
    /* speed-test math */
    ok('speed median + mbps + warmup-excluded samples',
      C.median([10, 30, 20]) === 20 &&
      Math.abs(C.mbpsFromBytes(1250000, 1) - 10) < 0.01 &&
      Math.abs(C.speedFromSamples(
        [{ t: 0, bytes: 0 }, { t: 1000, bytes: 100000 },
         { t: 3000, bytes: 2600000 }], 1000) - 10) < 0.01);
    ok('speed gauge/verdict/history/server filter',
      C.gaugeFraction(0) === 0 && C.gaugeFraction(500) > 0.99 &&
      C.speedVerdict(50, 20).label === 'ভালো ছিল' &&
      C.speedVerdict(5, 200).label === 'খারাপ ছিল' &&
      C.mergeSpeedHistory([{ ts: 1 }], { ts: 2 }, 30)[0].ts === 2 &&
      C.filterSpeedServers(C.SPEED_SERVERS,
        { 'ls-frankfurt': false })
        .every((x) => x.id !== 'ls-frankfurt'));
    ok('speed caps light ~30MB full ~100MB',
      C.speedTestPlan('light').capBytes === 30000000 &&
      C.speedTestPlan('full').capBytes === 100000000);
  }

  /* speed test screen + mocked run + history persistence */
  {
    const router = makeRouter();
    const env = makeEnv(router, {
      query: { action: 'demo' },
      alertAnswers: [{ index: 0 }], /* confirm data warning */
      speedPlan: { mode: 'light', capBytes: 3000000,
        downBytes: 2000000, upBytes: 1000000, connections: 2,
        warmupMs: 0, minMs: 0, maxMs: 10000 }
    });
    await env.sandbox.__rcMainPromise;
    const RC = env.sandbox.__RC;
    const demoHtml = env.webViews[0].html;
    ok('demo home: hero/port cards/mode note/speed banner',
      demoHtml.includes('Port 1 (LAN1)') &&
      demoHtml.includes('🌐 WAN') &&
      demoHtml.includes('এখন এটা') &&
      demoHtml.includes('বদলানো app থেকে') &&
      demoHtml.includes('Speed Test'));
    const speedHtml = await RC.handleAction('speed', {});
    ok('speed screen: gauge/servers, dead Frankfurt hidden',
      speedHtml.includes('id="st-arc"') &&
      speedHtml.includes('Cloudflare — Auto') &&
      speedHtml.includes('LibreSpeed — Bangalore') &&
      !speedHtml.includes('Frankfurt') &&
      speedHtml.includes('30 MB'));
    const runHtml = await RC.handleAction('speed-run',
      { server: 'cf-auto', mode: 'light' });
    const hist = JSON.parse(env.store.get('rc_speed_history') || '[]');
    ok('speed run mocked: history saved with ping/down/up/server',
      hist.length === 1 && hist[0].serverId === 'cf-auto' &&
      hist[0].down > 0 && hist[0].up > 0 && hist[0].ping !== null);
    ok('speed history graph + ভালো/খারাপ badge rendered',
      runHtml.includes('hist-graph') &&
      (runHtml.includes('ভালো ছিল') || runHtml.includes('খারাপ ছিল')));
    ok('speed traffic only to speed hosts, no password sent',
      router.speedLog.length > 0 &&
      router.speedLog.every((r) =>
        !r.url.includes(PASSWORD)) &&
      !runHtml.includes(PASSWORD));
  }

  /* bundle integrity */
  {
    const bundle = JSON.parse(fs.readFileSync(path.join(
      __dirname, '../../your_files/router-control-ios/RouterControl.scriptable'), 'utf8'));
    ok('.scriptable bundle name/icon/script',
      bundle.name === 'Router Control' && bundle.icon.glyph === 'wifi' &&
      bundle.script === scriptSrc);
    ok('script header at very top',
      scriptSrc.startsWith('// Variables used by Scriptable.'));
    const urls = scriptSrc.match(/https?:\/\/[^\s'")]+/g) || [];
    ok('external URLs only docs + own GitHub repo: ' + JSON.stringify(urls),
      urls.every((u) => u.includes('scriptable.app') ||
        u.startsWith('https://raw.githubusercontent.com/mojahidrobi21-ctrl/router-control/') ||
        /speed\.cloudflare\.com|librespeed\.org|dsgroupmedia\.com|clouvider\.net/.test(u) ||
        u.startsWith('http://schemas.xmlsoap.org/'))); /* UPnP SOAP namespace id, never fetched */
    ok('no console.log of password (no console.log at all)',
      !/console\.log/.test(scriptSrc));
  }

  console.log('\nAll ' + passed + ' tests passed.');
})().catch((e) => { console.error(e); process.exit(1); });
