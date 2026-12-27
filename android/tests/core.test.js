/* Node tests for assets/core.js — run: node tests/core.test.js */
'use strict';
const assert = require('assert');
const crypto = require('crypto');
const C = require('../assets/core.js');

const sha256 = t => crypto.createHash('sha256').update(t, 'utf8').digest('hex').toUpperCase();
const md5 = t => crypto.createHash('md5').update(t, 'utf8').digest('hex');
const b64 = t => Buffer.from(t, 'utf8').toString('base64');

// ZTE login variants
assert.strictEqual(C.ztePassword('secret', 'LDTOKEN', 2, sha256, b64),
  sha256(sha256('secret') + 'LDTOKEN'));
assert.strictEqual(C.ztePassword('secret', 'LDTOKEN', 1, sha256, b64),
  sha256(b64('secret')));
assert.strictEqual(C.ztePassword('secret', 'LDTOKEN', 0, sha256, b64), b64('secret'));
// known vector: sha256("abc") uppercase
assert.strictEqual(sha256('abc'),
  'BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD');

// ZTE AD token
assert.strictEqual(C.zteAdToken('MC801AV1.0.0B16', '', 'RD123', md5),
  md5(md5('MC801AV1.0.0B16') + 'RD123'));

// Huawei login body: password base64, token present, no plaintext password
const body = C.huaweiLoginBody('admin', 'p@ss word', 'tok123', b64);
assert.ok(body.includes('UserName=admin'));
assert.ok(body.includes('PassWord=' + encodeURIComponent(b64('p@ss word'))));
assert.ok(body.includes('x.X_HW_Token=tok123'));
assert.ok(!body.includes('p@ss'));

// Band masks
assert.strictEqual(C.lteBandMask([1, 3]), '0x5');          // bits 0 and 2
assert.strictEqual(C.lteBandMask([3]), '0x4');
assert.strictEqual(C.nrBandMask([78]), (1n << 77n).toString());
assert.strictEqual(C.nrBandMask([1, 3]), '5');

// Formatting
assert.strictEqual(C.formatBytes(1073741824), '1.00 GB');
assert.strictEqual(C.formatBytes(''), null);
assert.strictEqual(C.formatMbps(1250000), '10.0');          // bytes/s -> Mbps
assert.strictEqual(C.formatMbps(''), null);

// Signal quality
assert.strictEqual(C.signalQuality(-75).label, 'খুব ভালো');
assert.strictEqual(C.signalQuality(-107).label, 'দুর্বল');
assert.strictEqual(C.signalQuality('').label, 'জানা নেই');

// Dashboard parsing with a realistic ZTE fixture (values invented for test)
const d = C.parseZteDashboard({
  signalbar: '3', network_type: 'LTE', network_provider: 'TestTel',
  lte_rsrp: '-97', lte_rsrq: '-11', lte_snr: '8.5', wan_active_band: 'LTE BAND 3',
  wan_lte_ca: 'ca_deactivated', lte_pci: '42', wan_active_channel: '1300',
  cell_id: '999', wan_ipaddr: '10.1.2.3', ppp_status: 'ipv4_connected',
  realtime_rx_thrpt: '2500000', realtime_tx_thrpt: '625000',
  realtime_rx_bytes: '1073741824', realtime_tx_bytes: '107374182',
  monthly_rx_bytes: '10737418240', monthly_tx_bytes: '1073741824',
  wifi_chip_temp: '41', wan_apn: 'internet', wifi_access_sta_num: '2'
});
assert.strictEqual(d.networkType, '4G LTE');
assert.strictEqual(d.rsrp, -97);
assert.strictEqual(d.sinr, 8.5);
assert.strictEqual(d.downMbps, '20.0');
assert.strictEqual(d.online, true);
assert.strictEqual(d.tempC, 41);
assert.strictEqual(d.monthBytes, 10737418240 + 1073741824);

// Missing fields stay null (UI shows "পাওয়া যায়নি", not fake zeros)
const empty = C.parseZteDashboard({});
assert.strictEqual(empty.rsrp, null);
assert.strictEqual(empty.downMbps, null);
assert.strictEqual(empty.monthBytes, null);
assert.strictEqual(empty.online, false);

// 5G fields preferred when present
const d5 = C.parseZteDashboard({ network_type: 'ENDC', Z5g_rsrp: '-90',
  Z5g_SINR: '15.0', lte_rsrp: '-105', lte_snr: '3' });
assert.strictEqual(d5.networkType, '5G');
assert.strictEqual(d5.rsrp, -90);
assert.strictEqual(d5.sinr, 15);

// Devices + Wi-Fi parsing
const devs = C.parseZteDevices({ lan_station_list: [
  { hostname: 'Phone', ip_addr: '192.168.0.10', mac_addr: 'AA:BB:CC:DD:EE:FF', connect_time: '3600' },
  { hostname: '--', ip_addr: '192.168.0.11', mac_addr: 'AA:BB:CC:DD:EE:00', connect_time: '' }
]});
assert.strictEqual(devs[0].name, 'Phone');
assert.strictEqual(devs[1].name, null);
const aps = C.parseZteWifi({ ResponseList: [
  { SSID: 'Home', Band: 'b', ChipIndex: '0', AccessPointIndex: '0',
    AccessPointSwitchStatus: '1', AuthMode: 'WPA2PSK', CurrentStationNumber: '2' },
  { SSID: '', Band: 'b', ChipIndex: '0', AccessPointIndex: '1' }
]});
assert.strictEqual(aps.length, 1);
assert.strictEqual(aps[0].band, '2.4 GHz');

// Huawei HTML scraping
const hw = C.parseHuaweiInfo('<html><body>SSID: HomeFiber IP 192.168.1.5 ' +
  'MAC AA:BB:CC:DD:EE:FF Optical -21.5 dBm</body></html>');
assert.ok(hw.ssids.includes('HomeFiber'));
assert.ok(hw.ips.includes('192.168.1.5'));
assert.ok(hw.macs.includes('AA:BB:CC:DD:EE:FF'));
assert.strictEqual(hw.optical, '-21.5 dBm');

console.log('core.test.js: ALL TESTS PASSED');

/* ---- v1.1 tolerant parsing / first-contact / diagnostics ---- */
// BOM + junk around JSON (the v1.0 "badjson" class of failure)
assert.deepStrictEqual(C.parseJsonTolerant('\uFEFF{"LD":"abc"}').data, { LD: 'abc' });
assert.strictEqual(C.parseJsonTolerant('while(1);{"LD":"abc"};').ok, true);
assert.strictEqual(C.parseJsonTolerant('<html>login</html>').ok, false);
assert.strictEqual(C.parseJsonTolerant('').ok, false);
assert.strictEqual(C.parseJsonTolerant('{"result":"0"}').data.result, '0');

assert.strictEqual(C.bodyClass(''), 'empty');
assert.strictEqual(C.bodyClass('  <html>'), 'HTML');
assert.strictEqual(C.bodyClass('{"a":1}'), 'JSON');
assert.strictEqual(C.bodyClass('TOKEN123'), 'text');

const hdrs = C.zteAjaxHeaders('192.168.0.1');
assert.strictEqual(hdrs.Referer, 'http://192.168.0.1/index.html');
assert.strictEqual(hdrs['X-Requested-With'], 'XMLHttpRequest');
assert.ok(hdrs.Accept.includes('application/json'));

const attempts = C.zteFirstContactAttempts(12345);
assert.strictEqual(attempts.length, 4);
assert.ok(attempts[0].path.includes('cmd=LD&_='));           // LD alone first
assert.ok(!attempts[0].path.includes('multi_data'));
assert.ok(attempts[1].path.includes('wa_inner_version,cr_version,RD,LD'));
assert.ok(attempts[2].path.includes('WEB_ATTR_IF_SUPPORT_SHA256'));
attempts.forEach(a => assert.ok(a.path.includes('_=12345'))); // cache-buster

assert.deepStrictEqual(C.zteLoginPlan('2', true), [2]);
assert.deepStrictEqual(C.zteLoginPlan('1', true), [1]);
assert.deepStrictEqual(C.zteLoginPlan('0', true), [0]);
assert.deepStrictEqual(C.zteLoginPlan('', true), [2, 1, 0]);
assert.deepStrictEqual(C.zteLoginPlan('2', false), [1, 0]); // no LD: LD-free only
assert.deepStrictEqual(C.zteLoginPlan('', false), [1, 0]);

// Diagnostics line: useful facts, never body/token/password content
const diagLine = C.diagAttemptLine('LD', {
  status: 200, error: '', body: '{"LD":"SECRETTOKEN"}',
  meta: { contentType: 'text/html', bodyBytes: 18, framing: 'ambiguous',
          redirects: ['/index.html'], locationPath: '' },
  cookies: ['zte_cookie']
});
assert.ok(diagLine.includes('HTTP 200'));
assert.ok(diagLine.includes('type=text/html'));
assert.ok(diagLine.includes('len=18'));
assert.ok(diagLine.includes('body=JSON'));
assert.ok(diagLine.includes('redirect=/index.html'));
assert.ok(diagLine.includes('cookie=zte_cookie'));
assert.ok(!diagLine.includes('SECRETTOKEN'));
assert.ok(C.diagAttemptLine('LD', { error: 'timeout' }).includes('timeout'));
console.log('core.test.js v1.1 additions: PASSED');

/* ---- v1.2 signal ring / sparkline / data limit / QR / SMS ---- */
// Signal %: -120 dBm = 0%, -80 dBm = 100%, clamped
assert.strictEqual(C.signalPercent(-120), 0);
assert.strictEqual(C.signalPercent(-80), 100);
assert.strictEqual(C.signalPercent(-100), 50);
assert.strictEqual(C.signalPercent(-70), 100);
assert.strictEqual(C.signalPercent(-130), 0);
assert.strictEqual(C.signalPercent(''), null);
assert.strictEqual(C.signalQuality(-95).label, 'মাঝারি');

// Rolling history caps at 40, ignores nulls
let hist = [];
for (let i = 0; i < 50; i++) hist = C.pushHistory(hist, i, 40);
assert.strictEqual(hist.length, 40);
assert.strictEqual(hist[0], 10);
assert.deepStrictEqual(C.pushHistory([1, 2], null), [1, 2]);
assert.deepStrictEqual(C.pushHistory([], '3.5'), [3.5]);

// Sparkline points: scaled, flat line safe, empty safe
assert.strictEqual(C.sparklinePoints([], 140, 34), '');
const pts = C.sparklinePoints([0, 10], 140, 34, 2).split(' ');
assert.strictEqual(pts[0], '2.0,32.0');
assert.strictEqual(pts[1], '138.0,2.0');
assert.ok(C.sparklinePoints([5, 5, 5], 140, 34).split(' ').length === 3);

// Data progress: no fake limit, alert + over-limit flags
const noLimit = C.dataProgress(50 * 1073741824, '', '80');
assert.strictEqual(noLimit.pct, null);
assert.strictEqual(noLimit.limitGB, null);
const half = C.dataProgress(50 * 1073741824, '100', '80');
assert.strictEqual(Math.round(half.pct), 50);
assert.strictEqual(half.alertReached, false);
const alerting = C.dataProgress(85 * 1073741824, '100', '80');
assert.strictEqual(alerting.alertReached, true);
assert.strictEqual(alerting.overLimit, false);
const over = C.dataProgress(120 * 1073741824, '100', '80');
assert.strictEqual(over.overLimit, true);
assert.strictEqual(C.dataProgress(null, '100', 'bad').alertPct, 80);

// Wi-Fi QR payload escaping (ZXing format)
assert.strictEqual(C.wifiQrPayload('Home', 'secret123', 'WPA2PSK'),
  'WIFI:T:WPA;S:Home;P:secret123;;');
assert.strictEqual(C.wifiQrPayload('My;WiFi', 'p:ss,word"\\', 'WPA'),
  'WIFI:T:WPA;S:My\\;WiFi;P:p\\:ss\\,word\\"\\\\;;');
assert.strictEqual(C.wifiQrPayload('OpenNet', '', 'WPA'), 'WIFI:T:nopass;S:OpenNet;;');
assert.strictEqual(C.wifiQrPayload('Old', 'abcde', 'WEP'), 'WIFI:T:WEP;S:Old;P:abcde;;');

// QR matrix structure: finder patterns, size, version growth, too-long null
const qr1 = C.qrMatrix('HELLO');
assert.strictEqual(qr1.version, 1);
assert.strictEqual(qr1.size, 21);
assert.strictEqual(qr1.modules[0][0], true);          // finder corner
assert.strictEqual(qr1.modules[0][7], false);         // separator
assert.strictEqual(qr1.modules[3][3], true);          // finder center
assert.strictEqual(qr1.modules[qr1.size - 8][8], true); // dark module
const qrWifi = C.qrMatrix(C.wifiQrPayload('Demo-WiFi', 'demo1234', 'WPA'));
assert.ok(qrWifi.version >= 2 && qrWifi.size === 17 + qrWifi.version * 4);
assert.strictEqual(C.qrMatrix('x'.repeat(500)), null);
const qrBn = C.qrMatrix(C.wifiQrPayload('আমার WiFi', 'password123', 'WPA'));
assert.ok(qrBn && qrBn.size >= 25);

// SMS UCS2 hex decode: ASCII, Bengali, newline, plain text passthrough
assert.strictEqual(C.decodeSmsContent('00480069'), 'Hi');
assert.strictEqual(C.decodeSmsContent('09B809BE09B209BE09AE'), 'সালাম');
assert.strictEqual(C.decodeSmsContent('0041000A0042'), 'A\nB');
assert.strictEqual(C.decodeSmsContent('plain text'), 'plain text');
assert.strictEqual(C.decodeSmsContent(''), '');
assert.strictEqual(C.formatSmsDate('26,12,14,04,30,05,+6'), '14/12/2026 04:30');
assert.strictEqual(C.formatSmsDate('garbage'), 'garbage');

const sms = C.parseZteSms({ messages: [
  { id: '47', number: 'Robi', content: '00480069', tag: '0', date: '26,12,14,04,30,05,+6' },
  { id: '46', number: '12345', content: '09B809BE09B209BE09AE', tag: '2', date: '26,12,13,18,05,00,+6' }
]});
assert.strictEqual(sms.length, 2);
assert.strictEqual(sms[0].text, 'Hi');
assert.strictEqual(sms[0].unread, true);
assert.strictEqual(sms[0].date, '14/12/2026 04:30');
assert.strictEqual(sms[1].text, 'সালাম');
assert.strictEqual(sms[1].unread, false);
assert.strictEqual(C.parseZteSms({}), null);            // unsupported firmware
assert.deepStrictEqual(C.parseZteSms({ messages: [] }), []); // empty inbox

// Wi-Fi password from queryAccessPointInfo (base64 on some firmwares)
const apsPw = C.parseZteWifi({ ResponseList: [
  { SSID: 'Home', Band: 'b', ChipIndex: '0', AccessPointIndex: '0',
    AccessPointSwitchStatus: '1', AuthMode: 'WPA2PSK',
    Passphrase: Buffer.from('secret123', 'utf8').toString('base64') }
]});
assert.strictEqual(apsPw[0].wifiPassword, 'secret123');
console.log('core.test.js v1.2 additions: PASSED');

/* ---- v1.3 small-batch dashboard fetching + parser variants ---- */
(async () => {
  // Batch definitions stay small (<=5 cmds) so one bad cmd can't
  // poison everything (the v1.1 real-device failure mode).
  assert.ok(C.ZTE_DASH_BATCHES.length >= 8);
  C.ZTE_DASH_BATCHES.forEach(b => assert.ok(b.cmds.length <= 5, b.label));

  // Simulated Mojahid firmware: big batches return only the first
  // status fields; signal/traffic fields only answer individually.
  const calls = [];
  const indivOnly = { lte_rsrp: '-107', lte_rsrq: '-9', lte_snr: '10.6',
    wan_active_band: 'LTE BAND 3', realtime_rx_thrpt: '0',
    realtime_tx_thrpt: '125000', monthly_rx_bytes: '1000',
    monthly_tx_bytes: '200', pm_sensor_mdm: '37', wan_ipaddr: '10.0.0.2',
    cell_id: '1A2B', lte_pci: '9F' };
  const getFn = async (cmds, opts) => {
    calls.push({ cmds, single: !!(opts && opts.single) });
    if (opts && opts.single) {
      const d = {}; if (indivOnly[cmds]) d[cmds] = indivOnly[cmds];
      else d[cmds] = '';
      return { error: '', data: d };
    }
    const d = {};
    cmds.split(',').forEach(k => {
      d[k] = ({ signalbar: '3', network_type: 'LTE',
        network_provider: 'robi', ppp_status: 'ipv4_connected',
        wan_connect_status: 'pdp_connected' })[k] || '';
    });
    return { error: '', data: d };
  };
  const r1 = await C.fetchZteDashboard(getFn, null, 100000, false);
  assert.strictEqual(r1.data.lte_rsrp, '-107');       // via individual fallback
  assert.strictEqual(r1.data.realtime_rx_thrpt, '0'); // zero is filled, not empty
  assert.strictEqual(r1.state.indiv.lte_rsrp, true);  // learned individual-only
  assert.strictEqual(r1.state.unsupported.Z5g_rsrp, true); // 4G: no 5G fields
  const parsed1 = C.parseZteDashboard(r1.data);
  assert.strictEqual(parsed1.rsrp, -107);
  assert.strictEqual(parsed1.sinr, 10.6);
  assert.strictEqual(parsed1.downMbps, '0.0');        // real zero, not --
  assert.strictEqual(parsed1.pci, '159');             // hex 9F -> 159
  assert.strictEqual(parsed1.cellId, '6699');         // hex 1A2B -> 6699
  // Diagnostics: key names only, never values (no WAN IP / cell id leak)
  const diagText = r1.diag.join('\n');
  assert.ok(diagText.includes('lte_rsrp'));
  assert.ok(!diagText.includes('10.0.0.2'));
  assert.ok(!diagText.includes('1A2B'));

  // Second poll soon after: learned fields fetched individually,
  // unsupported skipped, slow batches cached (far fewer requests).
  calls.length = 0;
  const r2 = await C.fetchZteDashboard(getFn, r1.state, 104000, false);
  assert.strictEqual(r2.data.lte_rsrp, '-107');
  assert.ok(!calls.some(c => c.cmds.includes('Z5g_rsrp')),
    'unsupported 5G fields not re-probed every poll');
  assert.ok(r2.diag.some(l => l.includes('cached')), 'slow batches cached');

  // Batch error (badjson) -> individual fallback still recovers fields.
  const errGet = async (cmds, opts) => {
    if (opts && opts.single) {
      const d = {}; d[cmds] = cmds === 'lte_rsrp' ? '-99' : '';
      return { error: '', data: d };
    }
    return { error: 'badjson', data: {} };
  };
  const r3 = await C.fetchZteDashboard(errGet, null, 200000, false,
    [{ label: 'signal4g', cmds: ['lte_rsrp', 'lte_rsrq'] }]);
  assert.strictEqual(r3.data.lte_rsrp, '-99');

  // Unreachable router: stops fast, does not try every batch.
  let unreachCalls = 0;
  const unreachGet = async () => { unreachCalls++; return { error: 'unreachable', data: {} }; };
  const r4 = await C.fetchZteDashboard(unreachGet, null, 300000, false);
  assert.strictEqual(r4.anyData, false);
  assert.strictEqual(r4.lastError, 'unreachable');
  assert.strictEqual(unreachCalls, 1);

  // Parser variants: alternative keys, units, bare band number, CA label
  const alt = C.parseZteDashboard({
    network_type: 'LTE', network_provider_fullname: 'Robi Axiata',
    lte_rsrp: '-107 dBm', lte_rsrq: '-9 dB', Z5g_snr: '10.6',
    lte_band: '3', wan_lte_ca: 'ca_activated', lte_pci: '42',
    pm_modem_5g: '41', wifi_chip_temp: '',
    realtime_rx_bytes: '2,000,000', realtime_tx_bytes: '500000',
    m_profile_name: 'internet'
  });
  assert.strictEqual(alt.operator, 'Robi Axiata');
  assert.strictEqual(alt.rsrp, -107);
  assert.strictEqual(alt.sinr, 10.6);
  assert.strictEqual(alt.band, 'LTE BAND 3');
  assert.strictEqual(alt.ca, 'CA চালু');
  assert.strictEqual(alt.pci, '42');                  // digits kept as-is
  assert.strictEqual(alt.tempC, 41);
  assert.strictEqual(alt.sessionBytes, 2500000);
  assert.strictEqual(alt.apn, 'internet');
  assert.strictEqual(C.bandLabel('78', true), 'n78');
  assert.strictEqual(C.bandLabel('n78', true), 'n78');
  assert.strictEqual(C.hexOrDec('0x10'), '16');
  assert.strictEqual(C.zteFieldFilled('0'), true);
  assert.strictEqual(C.zteFieldFilled(''), false);
  assert.strictEqual(C.zteFieldFilled([]), false);

  // Derived speed from session counters; counter reset -> null
  assert.strictEqual(C.deriveMbps(0, 1000, 1250000, 2000), '10.0');
  assert.strictEqual(C.deriveMbps(5000, 1000, 100, 2000), null);
  assert.strictEqual(C.deriveMbps(null, 1000, 100, 2000), null);

  console.log('core.test.js v1.3 additions: PASSED');
  // v1.7 Huawei DG8245W2 parsers
  const hwInfo = C.parseHuaweiPages({
    device: '<script>var OntSN = "HWTC12345678";</script>' +
      '<table><tr><td>Device Type</td><td>DG8245W2</td></tr>' +
      '<tr><td>Software Version</td><td>V100R019C10</td></tr>' +
      '<tr><td>Hardware Version</td><td>10A</td></tr>' +
      '<tr><td>ONT Registration Status</td><td>ONLINE</td></tr>' +
      '<tr><td>CPU Usage</td><td>23%</td></tr></table>',
    optical: 'var opticInfos = new Array(new stOpticInfo(' +
      '"InternetGatewayDevice.X_HW_DEBUG.AMP.Optic","2.08","-19.50","3300","43","11"),null);',
    wan: 'var w = new Array(new stWanInfo("InternetGatewayDevice.WANDevice.1",' +
      '"1_INTERNET_R_VID_100","Connected","203.0.113.7","PPPoE"),null);' +
      '<table><tr><td>Gateway</td><td>203.0.113.1</td></tr>' +
      '<tr><td>Primary DNS</td><td>8.8.8.8</td></tr></table>',
    devices: 'var u = new Array(new stUserDevInfo("InternetGatewayDevice.LANDevice.1.Hosts.Host.1",' +
      '"Mojahid-Phone","192.168.1.5","AA:BB:CC:DD:EE:01","WLAN","Online"),null);',
    wifi: 'var a = new Array(new stWlanInfo("InternetGatewayDevice.LANDevice.1.WLANConfiguration.1",' +
      '"HomeWiFi-5G","WPA2PSK","36","5G"),null);',
    traffic: '<table><tr><td>Bytes Received</td><td>1073741824</td></tr>' +
      '<tr><td>Bytes Sent</td><td>268435456</td></tr></table>',
    dsl: '<table><tr><td>DSL Status</td><td>Showtime</td></tr>' +
      '<tr><td>Downstream Rate</td><td>79999 Kbps</td></tr>' +
      '<tr><td>SNR Margin Down</td><td>14.5</td></tr></table>'
  });
  assert.strictEqual(hwInfo.device.model, 'DG8245W2');
  assert.strictEqual(hwInfo.device.firmware, 'V100R019C10');
  assert.strictEqual(hwInfo.device.serial, 'HWTC12345678');
  assert.strictEqual(hwInfo.optical.rx, -19.5);
  assert.strictEqual(hwInfo.optical.tx, 2.08);
  assert.strictEqual(hwInfo.optical.tempC, 43);
  assert.strictEqual(hwInfo.wan[0].ip, '203.0.113.7');
  assert.strictEqual(hwInfo.wan[0].status, 'Connected');
  assert.strictEqual(hwInfo.wan[0].type, 'PPPoE');
  assert.strictEqual(hwInfo.wan[0].vlan, '100');
  assert.strictEqual(hwInfo.devices.length, 1);
  assert.strictEqual(hwInfo.devices[0].name, 'Mojahid-Phone');
  assert.strictEqual(hwInfo.devices[0].type, 'Wi-Fi');
  assert.strictEqual(hwInfo.wifi[0].ssid, 'HomeWiFi-5G');
  assert.strictEqual(hwInfo.traffic.rxBytes, 1073741824);
  assert.strictEqual(hwInfo.dsl.snrDown, 14.5);
  assert.strictEqual(hwInfo.online, true);
  assert.strictEqual(C.opticalHealth(-19).label, 'ভালো');
  assert.strictEqual(C.opticalHealth(-26).cls, 'q-bad');
  assert.ok(C.opticalHealth(-28).label.indexOf('ISP') >= 0);
  assert.strictEqual(C.opticalHealth(null).pct, null);
  assert.strictEqual(C.dslHealth(14).label, 'ভালো');
  assert.strictEqual(C.dslHealth(5).cls, 'q-bad');
  // XML fixture
  const xmlInfo = C.parseHuaweiPages({ optical:
    '<Optic><RxPower>-21.3</RxPower><TxPower>1.9</TxPower></Optic>' });
  assert.strictEqual(xmlInfo.optical.rx, -21.3);
  // token + reboot builder (no password anywhere)
  const tok = C.parseHuaweiToken('<input type="hidden" id="onttoken" value="abc123token">');
  assert.strictEqual(tok, 'abc123token');
  const reboot = C.huaweiRebootRequest(tok, 'html/ssmp/devmanage/devicereset.asp');
  assert.ok(reboot.path.indexOf('ResetBoard') >= 0);
  assert.strictEqual(reboot.body, 'x.X_HW_Token=abc123token');
  assert.strictEqual(C.parseHuaweiToken('<html>no token</html>'), null);
  // speed from Huawei counters via shared engine
  let st = { rxBytes: 1000000, txBytes: 500000, ts: 1000, downEma: null, upEma: null };
  const spd = C.speedSample(st, { rxThrpt: null, txThrpt: null,
    rxBytes: 2250000, txBytes: 625000 }, 2000);
  assert.ok(spd.downMbps > 9 && spd.downMbps < 11, 'down ~10Mbps: ' + spd.downMbps);
  console.log('core.test.js v1.7 Huawei additions: PASSED');

  // v1.8-local: page classification + safe diagnostics + honest ring
  assert.strictEqual(C.classifyHuaweiPage(''), 'empty');
  assert.strictEqual(C.classifyHuaweiPage('<html><form>PassWord login.asp</form>'), 'login-page');
  assert.strictEqual(C.classifyHuaweiPage('var a=new stWanInfo("x");'), 'js-record');
  assert.strictEqual(C.classifyHuaweiPage('{"WanIP":"1.2.3.4"}'), 'json');
  assert.strictEqual(C.classifyHuaweiPage('<Optic><RxPower>-20</RxPower></Optic>'), 'xml');
  assert.strictEqual(C.classifyHuaweiPage('<html><frameset><frame></frameset>'), 'html-shell');
  const diagLine = C.huaweiPageDiag('wan', '/html/bbsp/wan/wan.asp',
    { status: 200, body: 'var a=new stWanInfo("INTERNET","103.9.9.9");', meta: { bodyBytes: 44 } });
  assert.ok(diagLine.indexOf('format:js-record') >= 0 && diagLine.indexOf('stWanInfo') >= 0);
  assert.ok(diagLine.indexOf('103.9.9.9') < 0, 'diagnostics must not contain values');
  // nested parens in quoted ctor args + embedded JSON pairs
  const nested = C.parseHuaweiPages({ wan:
    'var a=new stWanInfo("INTERNET (main)","PPPoE","103.1.2.3"); var j={"WanIP":"103.4.5.6"};' });
  assert.strictEqual(nested.wan[0].ip, '103.1.2.3');
  assert.strictEqual(nested.wan[0].type, 'PPPoE');
  // honest ring: no data -> no fake 100%
  assert.strictEqual(C.huaweiCardState({}, {}).pct, null);
  assert.strictEqual(C.huaweiCardState({}, {}).quality, 'তথ্য পাওয়া যায়নি');
  assert.strictEqual(C.huaweiCardState({ wan: [{ ip: '1.2.3.4' }] }, {}).pct, null);
  assert.ok(C.huaweiCardState({ optical: { rx: -17 } }, {}).pct > 0);
  console.log('core.test.js v1.8-local Huawei diag/honest-ring: PASSED');
  const ethInfo = C.parseHuaweiPages({ eth:
    'var a=new stEthInfo("LAN1","Full-duplex","1000 Mbit/s","Up","408164289","1872295","5748931004","4754511");' +
    'var b=new stEthInfo("LAN3","--","--","Down","0","0","0","0");' });
  assert.strictEqual(ethInfo.eth[0].up, true);
  assert.strictEqual(ethInfo.eth[0].speed, '1 Gbps');
  assert.strictEqual(ethInfo.eth[0].duplex, 'Full Duplex');
  assert.strictEqual(ethInfo.eth[1].up, false);
  assert.strictEqual(ethInfo.eth[1].speed, null);
  console.log('core.test.js v1.8-local eth port: PASSED');
})().catch(e => { console.error(e); process.exit(1); });

/* ---- v1.4: devices / SMS / info parsers + command builders ---- */
(function () {
  // Device shapes
  let d = C.parseZteDevices({ lan_station_list: [
    { hostname: 'Phone', mac_addr: 'AA:BB:CC:DD:EE:01', ip_addr: '192.168.0.10', connect_time: '3600' }] });
  assert.strictEqual(d.length, 1); assert.strictEqual(d[0].name, 'Phone');
  assert.strictEqual(d[0].connectSec, 3600);
  d = C.parseZteDevices({ station_list: [{ host_name: 'TV', ip: '192.168.0.11', mac: 'AA:BB:CC:DD:EE:02', type: 'Wi-Fi' }] });
  assert.strictEqual(d[0].name, 'TV'); assert.strictEqual(d[0].type, 'Wi-Fi');
  d = C.parseZteDevices([{ device_name: 'Laptop', ipv4: '192.168.0.12', hwaddr: 'AA:BB:CC:DD:EE:03' }]);
  assert.strictEqual(d[0].ip, '192.168.0.12');
  d = C.parseZteDevices({ lan_station_list: JSON.stringify([{ hostname: '--', ip_addr: '192.168.0.13', mac_addr: 'AA:BB:CC:DD:EE:04' }]) });
  assert.strictEqual(d[0].name, null); assert.strictEqual(d[0].ip, '192.168.0.13');
  d = C.parseZteDevices({ dhcp_client_list: 'Phone;AA:BB:CC:DD:EE:05;192.168.0.14;600|TV,AA:BB:CC:DD:EE:06,192.168.0.15,300' });
  assert.strictEqual(d.length, 2); assert.strictEqual(d[1].name, 'TV');
  assert.deepStrictEqual(C.parseZteDevices({ lan_station_list: [] }), []);
  assert.deepStrictEqual(C.parseZteDevices({}), []);
  assert.ok(C.deviceStrategies().length >= 6);
  // keySummary never contains values
  const ks = C.keySummary({ imei: '123456789012345', lan_station_list: [1, 2], empty: '' });
  assert.ok(ks.indexOf('123456789012345') < 0);
  assert.ok(ks.indexOf('lan_station_list[2]') >= 0);

  // SMS shapes + decoding (UTF-16BE hex incl. Bengali, plain text)
  let m = C.parseZteSms({ messages: [{ id: '7', number: '12345', content: '00480069', tag: '0', date: '26,12,14,04,30,00,+6' }] });
  assert.strictEqual(m[0].text, 'Hi'); assert.strictEqual(m[0].unread, true);
  assert.strictEqual(m[0].date, '14/12/2026 04:30');
  m = C.parseZteSms({ sms_data_total: [{ id: '8', phone: '018', text: 'plain text', sms_class: '4' }] });
  assert.strictEqual(m[0].text, 'plain text'); assert.strictEqual(m[0].sent, true);
  m = C.parseZteSms([{ id: '9', sender: 'Robi', body: '09B8 09CD 09AF'.replace(/ /g, ''), tag: '2' }]);
  assert.strictEqual(m[0].text.length, 3); assert.strictEqual(m[0].unread, false);
  assert.strictEqual(C.parseZteSms({ result: '0' }), null);
  assert.deepStrictEqual(C.parseZteSms({ messages: [] }), []);
  assert.ok(C.smsStrategies().some(s => s.path.indexOf('mem_store=2') > 0));
  assert.ok(C.smsStrategies().every(s => s.path.indexOf('sms_data_total') > 0));
  const cap = C.parseSmsCapacity({ sms_nv_rev_total: '3', sms_sim_rev_total: '1', sms_unread_num: '2' });
  assert.strictEqual(cap.nvReceived, 3); assert.strictEqual(cap.unread, 2);

  // SMS command builders
  assert.strictEqual(C.encodeSmsBody('Hi'), '00480069');
  const send = C.smsSendParams('01800000000', 'Hi', new Date(2026, 11, 14, 4, 30, 5));
  assert.strictEqual(send.goformId, 'SEND_SMS');
  assert.strictEqual(send.MessageBody, '00480069');
  assert.ok(/^26;12;14;4;30;5;/.test(send.sms_time));
  assert.strictEqual(C.smsDeleteParams('7').goformId, 'DELETE_SMS');
  assert.strictEqual(C.smsMarkReadParams('7').goformId, 'SET_MSG_READ');
  assert.strictEqual(C.cellLockParams('116', '3350').goformId, 'LTE_LOCK_CELL_SET');

  // Phonebook + info + history + duration
  const pb = C.parsePhonebook({ pbm_data_total: [{ name: '0041006C0069', number: '018' }] });
  assert.strictEqual(pb[0].name, 'Ali');
  const info = C.parseZteInfo({ wa_inner_version: 'FW1', imei: '123', lan_ipaddr: '192.168.0.1',
    wan_apn: 'internet', is_night_mode: '0', sms_unread_num: '2', realtime_time: '7200' });
  assert.strictEqual(info.firmware, 'FW1'); assert.strictEqual(info.apn, 'internet');
  assert.strictEqual(info.smsUnread, 2);
  let hist = C.mergeUsageHistory([], '2026-12-14', 1073741824);
  hist = C.mergeUsageHistory(hist, '2026-12-14', 2147483648);
  assert.strictEqual(hist.length, 1); assert.strictEqual(hist[0].bytes, 2147483648);
  assert.strictEqual(C.formatDuration(90000), '1 দিন 1 ঘণ্টা');
  console.log('core.test.js v1.4 additions: PASSED');
})();

/* ---- v1.5: never-blank, fast speed, signal immediate retry ---- */
(async () => {
  // last-good: filled once -> never blank again; stale age tracked
  let lg = C.applyLastGood({}, { rsrp: -107, sinr: 9.6, downMbps: 5 }, 100000);
  assert.strictEqual(lg.data.rsrp, -107);
  lg = C.applyLastGood(lg.cache, { rsrp: null, sinr: null, downMbps: null }, 104000);
  assert.strictEqual(lg.data.rsrp, -107);
  assert.strictEqual(lg.data.sinr, 9.6);
  assert.strictEqual(lg.data.downMbps, 5);
  assert.strictEqual(lg.staleAge.rsrp, 4000);
  assert.strictEqual(C.staleAgeFor(lg.staleAge, ['rsrp', 'sinr']), 4000);
  // never received -> stays null (UI may say পাওয়া যায়নি)
  const lg2 = C.applyLastGood({}, { rsrp: null }, 1000);
  assert.strictEqual(lg2.data.rsrp, null);
  // fresh value replaces cache and clears stale
  lg = C.applyLastGood(lg.cache, { rsrp: -100, sinr: 11, downMbps: 7 }, 140000);
  assert.strictEqual(lg.data.rsrp, -100);
  assert.strictEqual(lg.staleAge.rsrp, undefined);
  // real zero speed is a value, not blank
  lg = C.applyLastGood(lg.cache, { downMbps: 0 }, 141000);
  assert.strictEqual(lg.data.downMbps, 0);

  // formatSpeed
  assert.strictEqual(C.formatSpeed(0), '0.0');
  assert.strictEqual(C.formatSpeed(0.24), '0.2');
  assert.strictEqual(C.formatSpeed(9.96), '10.0');
  assert.strictEqual(C.formatSpeed(23.4), '23');
  assert.strictEqual(C.formatSpeed(null), null);
  assert.strictEqual(C.formatSpeed('7.5'), '7.5');

  // speedSample: counter-delta preferred, exact elapsed time
  let sp = C.speedSample(null,
    { rxBytes: 1000000, txBytes: 500000, rxThrpt: 0, txThrpt: 0 }, 10000);
  assert.strictEqual(sp.downMbps, 0); // first sample: realtime 0
  sp = C.speedSample(sp.state,
    { rxBytes: 1000000 + 2500000, txBytes: 500000 + 125000,
      rxThrpt: 0, txThrpt: 0 }, 11000); // 1s later, realtime stuck 0
  assert.strictEqual(sp.downSource, 'counter');
  assert.ok(Math.abs(sp.downMbps - 10) < 0.01, 'EMA halfway to 20 Mbps: ' + sp.downMbps);
  sp = C.speedSample(sp.state,
    { rxBytes: 3500000 + 2500000, txBytes: 625000 + 125000,
      rxThrpt: null, txThrpt: null }, 12000);
  assert.ok(Math.abs(sp.downMbps - 15) < 0.01, 'EMA converges: ' + sp.downMbps);
  // download stops: counters flat -> decays to true 0.0
  let rx = 6000000;
  for (let i = 0; i < 8; i++) {
    sp = C.speedSample(sp.state,
      { rxBytes: rx, txBytes: 750000, rxThrpt: 0, txThrpt: 0 }, 13000 + i * 1000);
  }
  assert.strictEqual(sp.downMbps, 0);
  // counter reset -> realtime fallback, never negative
  sp = C.speedSample(sp.state,
    { rxBytes: 1000, txBytes: 1000, rxThrpt: 1250000, txThrpt: 0 }, 22000);
  assert.strictEqual(sp.downSource, 'realtime');
  assert.ok(sp.downMbps > 0);
  // long gap -> counter ignored
  const sp2 = C.speedSample({ rxBytes: 0, txBytes: 0, ts: 0, downEma: 5, upEma: 1 },
    { rxBytes: 999999999, txBytes: 0, rxThrpt: null, txThrpt: null }, 60000);
  assert.strictEqual(sp2.downMbps, 5); // kept last EMA, no spike
  // nothing at all -> null (never received)
  const sp3 = C.speedSample(null, {}, 1000);
  assert.strictEqual(sp3.downMbps, null);

  // poll scheduling logic
  assert.strictEqual(C.speedPollDelay(0), 1000);
  assert.strictEqual(C.speedPollDelay(1), 2000);
  assert.strictEqual(C.speedPollDelay(2), 4000);
  assert.strictEqual(C.speedPollDelay(9), 8000);
  assert.ok(C.shouldSpeedPoll({ model: 'zte', tab: 'home' }));
  assert.ok(C.shouldSpeedPoll({ model: 'zte', tab: 'signal' }));
  assert.ok(!C.shouldSpeedPoll({ model: 'zte', tab: 'sms' }));
  assert.ok(!C.shouldSpeedPoll({ model: 'zte', tab: 'home', hidden: true }));
  assert.ok(!C.shouldSpeedPoll({ model: 'huawei', tab: 'home' }));
  assert.ok(!C.shouldSpeedPoll({ model: 'zte', tab: 'home', demo: true }));
  const smp = C.parseSpeedSample({ realtime_rx_thrpt: '125000',
    realtime_rx_bytes: '999', realtime_tx_bytes: '111' });
  assert.strictEqual(smp.rxThrpt, 125000);
  assert.strictEqual(smp.rxBytes, 999);
  assert.strictEqual(smp.txThrpt, null);

  // signal immediate retry: batch returns lte_rsrp empty on a later
  // poll (not first load, not probe cycle) -> individual retry same poll
  const calls = [];
  const getFn = async (cmds, opts) => {
    calls.push(cmds + (opts && opts.single ? '|single' : ''));
    const data = {};
    cmds.split(',').forEach(k => { data[k] = '1'; });
    if (cmds.indexOf(',') >= 0) { data.lte_rsrp = ''; data.lte_snr = ''; }
    if (cmds === 'lte_rsrp') data.lte_rsrp = '-107';
    if (cmds === 'lte_snr') data.lte_snr = '9.6';
    return { error: '', data };
  };
  const prev = { everLoaded: true, lastSlow: 100000, lastProbe: 100000,
    indiv: {}, unsupported: { Z5g_rsrp: true, Z5g_rsrq: true,
      Z5g_SINR: true, Z5g_snr: true }, cache: {}, everFilled: {} };
  const r = await C.fetchZteDashboard(getFn, prev, 104000, false);
  assert.strictEqual(r.data.lte_rsrp, '-107');
  assert.strictEqual(r.data.lte_snr, '9.6');
  assert.ok(calls.indexOf('lte_rsrp|single') >= 0);
  assert.ok(calls.indexOf('lte_snr|single') >= 0);
  // unsupported 5G fields were NOT re-probed this poll
  assert.ok(!calls.some(c => c.indexOf('Z5g_rsrp|single') >= 0));
  console.log('core.test.js v1.5 additions: PASSED');
  // v1.6 GitHub update: allowlist, version.json parse, compare, due-check
  const good = 'https://raw.githubusercontent.com/mojahidrobi21-ctrl/router-control/main/releases/RouterControl-v1.7.apk.b64';
  assert.strictEqual(C.isAllowedUpdateUrl(good), true);
  assert.strictEqual(C.isAllowedUpdateUrl('https://evil.example.com/x.apk'), false);
  assert.strictEqual(C.isAllowedUpdateUrl('https://raw.githubusercontent.com/other/router-control/main/x'), false);
  assert.strictEqual(C.isAllowedUpdateUrl('https://raw.githubusercontent.com/mojahidrobi21-ctrl/router-control/../secret'), false);
  assert.strictEqual(C.isAllowedUpdateUrl('http://raw.githubusercontent.com/mojahidrobi21-ctrl/router-control/main/x'), false);
  const info = C.parseVersionJson(JSON.stringify({
    android: { versionName: '1.7', versionCode: 8, apkUrl: good, notesBn: 'নতুন' },
    ios: { version: '1.4', scriptUrl: 'https://raw.githubusercontent.com/mojahidrobi21-ctrl/router-control/main/releases/RouterControl.js', notesBn: 'নতুন' }
  }));
  assert.strictEqual(C.androidUpdateAvailable(info, 7), true);
  assert.strictEqual(C.androidUpdateAvailable(info, 8), false);
  assert.strictEqual(C.iosUpdateAvailable(info, '1.3-ios'), true);
  assert.strictEqual(C.iosUpdateAvailable(info, '1.4-ios'), false);
  assert.strictEqual(C.compareVersions('1.10', '1.9'), 1);
  assert.strictEqual(C.parseVersionJson('not json'), null);
  const evil = C.parseVersionJson(JSON.stringify({
    android: { versionName: '9.9', versionCode: 99, apkUrl: 'https://evil.example.com/x.apk' },
    ios: { version: '9.9', scriptUrl: 'https://evil.example.com/x.js' }
  }));
  assert.strictEqual(C.androidUpdateAvailable(evil, 7), false);
  assert.strictEqual(C.iosUpdateAvailable(evil, '1.3-ios'), false);
  assert.strictEqual(C.updateCheckDue(0, 1000), true);
  assert.strictEqual(C.updateCheckDue(1000, 1000 + 3600000), false);
  assert.strictEqual(C.updateCheckDue(1000, 1000 + 25 * 3600000), true);
  console.log('core.test.js v1.6 update additions: PASSED');

  // v1.7 Huawei DG8245W2 parsers
  const hwInfo = C.parseHuaweiPages({
    device: '<script>var OntSN = "HWTC12345678";</script>' +
      '<table><tr><td>Device Type</td><td>DG8245W2</td></tr>' +
      '<tr><td>Software Version</td><td>V100R019C10</td></tr>' +
      '<tr><td>Hardware Version</td><td>10A</td></tr>' +
      '<tr><td>ONT Registration Status</td><td>ONLINE</td></tr>' +
      '<tr><td>CPU Usage</td><td>23%</td></tr></table>',
    optical: 'var opticInfos = new Array(new stOpticInfo(' +
      '"InternetGatewayDevice.X_HW_DEBUG.AMP.Optic","2.08","-19.50","3300","43","11"),null);',
    wan: 'var w = new Array(new stWanInfo("InternetGatewayDevice.WANDevice.1",' +
      '"1_INTERNET_R_VID_100","Connected","203.0.113.7","PPPoE"),null);' +
      '<table><tr><td>Gateway</td><td>203.0.113.1</td></tr>' +
      '<tr><td>Primary DNS</td><td>8.8.8.8</td></tr></table>',
    devices: 'var u = new Array(new stUserDevInfo("InternetGatewayDevice.LANDevice.1.Hosts.Host.1",' +
      '"Mojahid-Phone","192.168.1.5","AA:BB:CC:DD:EE:01","WLAN","Online"),null);',
    wifi: 'var a = new Array(new stWlanInfo("InternetGatewayDevice.LANDevice.1.WLANConfiguration.1",' +
      '"HomeWiFi-5G","WPA2PSK","36","5G"),null);',
    traffic: '<table><tr><td>Bytes Received</td><td>1073741824</td></tr>' +
      '<tr><td>Bytes Sent</td><td>268435456</td></tr></table>',
    dsl: '<table><tr><td>DSL Status</td><td>Showtime</td></tr>' +
      '<tr><td>Downstream Rate</td><td>79999 Kbps</td></tr>' +
      '<tr><td>SNR Margin Down</td><td>14.5</td></tr></table>'
  });
  assert.strictEqual(hwInfo.device.model, 'DG8245W2');
  assert.strictEqual(hwInfo.device.firmware, 'V100R019C10');
  assert.strictEqual(hwInfo.device.serial, 'HWTC12345678');
  assert.strictEqual(hwInfo.optical.rx, -19.5);
  assert.strictEqual(hwInfo.optical.tx, 2.08);
  assert.strictEqual(hwInfo.optical.tempC, 43);
  assert.strictEqual(hwInfo.wan[0].ip, '203.0.113.7');
  assert.strictEqual(hwInfo.wan[0].status, 'Connected');
  assert.strictEqual(hwInfo.wan[0].type, 'PPPoE');
  assert.strictEqual(hwInfo.wan[0].vlan, '100');
  assert.strictEqual(hwInfo.devices.length, 1);
  assert.strictEqual(hwInfo.devices[0].name, 'Mojahid-Phone');
  assert.strictEqual(hwInfo.devices[0].type, 'Wi-Fi');
  assert.strictEqual(hwInfo.wifi[0].ssid, 'HomeWiFi-5G');
  assert.strictEqual(hwInfo.traffic.rxBytes, 1073741824);
  assert.strictEqual(hwInfo.dsl.snrDown, 14.5);
  assert.strictEqual(hwInfo.online, true);
  assert.strictEqual(C.opticalHealth(-19).label, 'ভালো');
  assert.strictEqual(C.opticalHealth(-26).cls, 'q-bad');
  assert.ok(C.opticalHealth(-28).label.indexOf('ISP') >= 0);
  assert.strictEqual(C.opticalHealth(null).pct, null);
  assert.strictEqual(C.dslHealth(14).label, 'ভালো');
  assert.strictEqual(C.dslHealth(5).cls, 'q-bad');
  // XML fixture
  const xmlInfo = C.parseHuaweiPages({ optical:
    '<Optic><RxPower>-21.3</RxPower><TxPower>1.9</TxPower></Optic>' });
  assert.strictEqual(xmlInfo.optical.rx, -21.3);
  // token + reboot builder (no password anywhere)
  const tok = C.parseHuaweiToken('<input type="hidden" id="onttoken" value="abc123token">');
  assert.strictEqual(tok, 'abc123token');
  const reboot = C.huaweiRebootRequest(tok, 'html/ssmp/devmanage/devicereset.asp');
  assert.ok(reboot.path.indexOf('ResetBoard') >= 0);
  assert.strictEqual(reboot.body, 'x.X_HW_Token=abc123token');
  assert.strictEqual(C.parseHuaweiToken('<html>no token</html>'), null);
  // speed from Huawei counters via shared engine
  let st = { rxBytes: 1000000, txBytes: 500000, ts: 1000, downEma: null, upEma: null };
  const spd = C.speedSample(st, { rxThrpt: null, txThrpt: null,
    rxBytes: 2250000, txBytes: 625000 }, 2000);
  assert.ok(spd.downMbps > 9 && spd.downMbps < 11, 'down ~10Mbps: ' + spd.downMbps);
  console.log('core.test.js v1.7 Huawei additions: PASSED');

  // v1.8-local: page classification + safe diagnostics + honest ring
  assert.strictEqual(C.classifyHuaweiPage(''), 'empty');
  assert.strictEqual(C.classifyHuaweiPage('<html><form>PassWord login.asp</form>'), 'login-page');
  assert.strictEqual(C.classifyHuaweiPage('var a=new stWanInfo("x");'), 'js-record');
  assert.strictEqual(C.classifyHuaweiPage('{"WanIP":"1.2.3.4"}'), 'json');
  assert.strictEqual(C.classifyHuaweiPage('<Optic><RxPower>-20</RxPower></Optic>'), 'xml');
  assert.strictEqual(C.classifyHuaweiPage('<html><frameset><frame></frameset>'), 'html-shell');
  const diagLine = C.huaweiPageDiag('wan', '/html/bbsp/wan/wan.asp',
    { status: 200, body: 'var a=new stWanInfo("INTERNET","103.9.9.9");', meta: { bodyBytes: 44 } });
  assert.ok(diagLine.indexOf('format:js-record') >= 0 && diagLine.indexOf('stWanInfo') >= 0);
  assert.ok(diagLine.indexOf('103.9.9.9') < 0, 'diagnostics must not contain values');
  // nested parens in quoted ctor args + embedded JSON pairs
  const nested = C.parseHuaweiPages({ wan:
    'var a=new stWanInfo("INTERNET (main)","PPPoE","103.1.2.3"); var j={"WanIP":"103.4.5.6"};' });
  assert.strictEqual(nested.wan[0].ip, '103.1.2.3');
  assert.strictEqual(nested.wan[0].type, 'PPPoE');
  // honest ring: no data -> no fake 100%
  assert.strictEqual(C.huaweiCardState({}, {}).pct, null);
  assert.strictEqual(C.huaweiCardState({}, {}).quality, 'তথ্য পাওয়া যায়নি');
  assert.strictEqual(C.huaweiCardState({ wan: [{ ip: '1.2.3.4' }] }, {}).pct, null);
  assert.ok(C.huaweiCardState({ optical: { rx: -17 } }, {}).pct > 0);
  console.log('core.test.js v1.8-local Huawei diag/honest-ring: PASSED');
  const ethInfo = C.parseHuaweiPages({ eth:
    'var a=new stEthInfo("LAN1","Full-duplex","1000 Mbit/s","Up","408164289","1872295","5748931004","4754511");' +
    'var b=new stEthInfo("LAN3","--","--","Down","0","0","0","0");' });
  assert.strictEqual(ethInfo.eth[0].up, true);
  assert.strictEqual(ethInfo.eth[0].speed, '1 Gbps');
  assert.strictEqual(ethInfo.eth[0].duplex, 'Full Duplex');
  assert.strictEqual(ethInfo.eth[1].up, false);
  assert.strictEqual(ethInfo.eth[1].speed, null);
  console.log('core.test.js v1.8-local eth port: PASSED');
})().catch(e => { console.error(e); process.exit(1); });

// ---- v1.8 additions ----
(function () {
  // shell/login rejection: first HTTP 200 must not shadow fallbacks
  assert.strictEqual(C.huaweiAcceptPage(
    '<html><frameset><frame src="/html/menu.asp"></frameset></html>'), false);
  assert.strictEqual(C.huaweiAcceptPage(
    '<html><form action="login.asp">UserName PassWord</form></html>'), false);
  assert.strictEqual(C.huaweiAcceptPage(
    '<html><body>Welcome menu Home Status Advanced</body></html>'), false);
  assert.strictEqual(C.huaweiAcceptPage(''), false);
  assert.strictEqual(C.huaweiAcceptPage(
    'var a=new stWanInfo("INTERNET","PPPoE","103.1.2.3");'), true);
  assert.strictEqual(C.huaweiAcceptPage(
    '<table><tr><td>Port 1</td><td>Full-duplex</td><td>1000 Mbit/s</td>' +
    '<td>Up</td><td>1000</td><td>10</td><td>2000</td><td>20</td></tr></table>'), true);
  assert.strictEqual(C.classifyHuaweiPage(
    '<html><frameset><frame></frameset><td>x</td></html>'), 'html-shell');
  // menu link discovery
  const links = C.extractHuaweiLinks(
    '<a href="/html/bbsp/ethinfo/ethinfo.asp">Eth</a>' +
    '<a href="../wan/waninfo.asp">WAN</a>' +
    '<a href="/login.asp">login</a><a href="javascript:void(0)">x</a>' +
    'var u="/html/amp/wlanbasic/WlanBasic.asp";', '/html/menu.asp');
  assert.ok(links.includes('/html/bbsp/ethinfo/ethinfo.asp'));
  assert.ok(links.includes('/wan/waninfo.asp'));
  assert.ok(!links.some(l => /login/.test(l)));
  assert.deepStrictEqual(C.huaweiDiscoveredPaths(links, 'eth'),
    ['/html/bbsp/ethinfo/ethinfo.asp']);
  assert.strictEqual(C.huaweiSessionExpired(
    ['login-page', 'login-page', 'html-shell']), true);
  assert.strictEqual(C.huaweiSessionExpired(['js-record', 'login-page']), false);
  // eth column table: bytes/packets in the right slots
  const eth = C.parseEthPortTable(
    '<table><tr><th>Port</th><th>Mode</th><th>Speed</th><th>Link</th>' +
    '<th>RX Bytes</th><th>RX Packets</th><th>TX Bytes</th><th>TX Packets</th></tr>' +
    '<tr><td>Port 2</td><td>Full-duplex</td><td>100 Mbit/s</td><td>Up</td>' +
    '<td>408,164,289</td><td>1,872,295</td><td>5,748,931,004</td><td>4,754,511</td></tr>' +
    '<tr><td>Port 3</td><td>Half-duplex</td><td>10 Mbit/s</td><td>Up</td>' +
    '<td>5000</td><td>50</td><td>6000</td><td>60</td></tr>' +
    '<tr><td>Port 4</td><td>--</td><td>--</td><td>Down</td>' +
    '<td>0</td><td>0</td><td>0</td><td>0</td></tr></table>');
  assert.strictEqual(eth.length, 3);
  assert.strictEqual(eth[0].name, 'LAN2');
  assert.strictEqual(eth[0].speed, '100 Mbps');
  assert.strictEqual(eth[0].duplex, 'Full Duplex');
  assert.strictEqual(eth[0].rxBytes, 408164289);
  assert.strictEqual(eth[0].rxPackets, 1872295);
  assert.strictEqual(eth[0].txBytes, 5748931004);
  assert.strictEqual(eth[0].txPackets, 4754511);
  assert.strictEqual(eth[1].duplex, 'Half Duplex');
  assert.strictEqual(eth[2].up, false);
  assert.strictEqual(eth[2].speed, null);
  // eth record counters positional (rxB,rxP,txB,txP) + WAN badge from binding
  const hwPorts = C.parseHuaweiPages({
    wan: 'var w=new stWanInfo("INTERNET_R_VID_100","PPPoE","103.1.2.3","LAN1","Connected");',
    eth: 'var a=new stEthInfo("LAN1","Full-duplex","1000 Mbit/s","Up","408164289","1872295","5748931004","4754511");'
  });
  assert.strictEqual(hwPorts.eth[0].txBytes, 5748931004);
  assert.strictEqual(hwPorts.eth[0].wan, true);
  const cards = C.huaweiPortCards(hwPorts);
  assert.strictEqual(cards.length, 4);
  assert.strictEqual(cards[0].wan, true);
  assert.strictEqual(cards[1].up, null); // unknown, never invented
  // UPnP SOAP parser + control URL + 32-bit wrap
  assert.ok(C.upnpSoapRequest('GetTotalBytesReceived')
    .includes('WANCommonInterfaceConfig:1'));
  const up = C.parseUpnpCounters(
    '<u:GetTotalBytesReceivedResponse><NewTotalBytesReceived>4294967000' +
    '</NewTotalBytesReceived></u:GetTotalBytesReceivedResponse>');
  assert.strictEqual(up.rxBytes, 4294967000);
  assert.strictEqual(C.parseUpnpControlUrl(
    '<service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>' +
    '<controlURL>/upnp/ip</controlURL></service>' +
    '<service><serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType>' +
    '<controlURL>/upnp/common</controlURL></service>'), '/upnp/common');
  assert.strictEqual(C.counterDelta(4294967000, 1000, 32), 1296);
  assert.strictEqual(C.counterDelta(5000, 1000, 32), null); // reset, not wrap
  assert.ok(Math.abs(C.counterDeltaMbps(0, 1250000, 1, 0) - 10) < 0.01);
  // speed dt cap raised: 4s counter gap still yields a rate
  const slow = C.speedSample(
    { rxBytes: 0, txBytes: 0, ts: 1000, downEma: null, upEma: null },
    { rxThrpt: null, txThrpt: null, rxBytes: 5000000, txBytes: 0 }, 5000);
  assert.ok(slow.downMbps > 9 && slow.downMbps < 11);
  // ZTE port mode display (view-only)
  const cable = C.ztePortInfo({ opmsWanMode: 'PPPOE', pppoeStatus: 'connected' });
  assert.strictEqual(cable.mode, 'cable');
  assert.strictEqual(cable.ports[0].role, 'WAN');
  assert.strictEqual(cable.ports[0].connected, true);
  assert.strictEqual(cable.ports[1].role, 'LAN');
  assert.strictEqual(cable.writable, false);
  const wireless = C.ztePortInfo({ opmsWanMode: 'AUTO', opmsWanAutoMode: '1',
    pppoeStatus: 'disconnected', dhcpWanStatus: 'disconnected' });
  assert.strictEqual(wireless.mode, 'wireless');
  assert.ok(wireless.ports.every(p => p.role === 'LAN'));
  const bridge = C.ztePortInfo({ opmsWanMode: 'BRIDGE' });
  assert.strictEqual(bridge.mode, 'bridge');
  assert.strictEqual(C.ztePortInfo({}).mode, 'unknown');
  const dash = C.parseZteDashboard({ opms_wan_mode: 'PPPOE',
    pppoe_status: 'connected', wan_ipaddr: '103.1.2.3' });
  assert.strictEqual(dash.opmsWanMode, 'PPPOE');
  assert.ok(C.ZTE_DASH_BATCHES.some(b => b.cmds.includes('opms_wan_mode')));
  // speed test math / history / probe filtering (mocked network values)
  assert.strictEqual(C.median([10, 30, 20, 100, 12]), 20);
  assert.strictEqual(C.median([]), null);
  assert.ok(Math.abs(C.mbpsFromBytes(12500000, 10) - 10) < 0.01);
  const samples = [ { t: 0, bytes: 0 }, { t: 1000, bytes: 100000 },
    { t: 2000, bytes: 1350000 }, { t: 3000, bytes: 2600000 } ];
  const mbps = C.speedFromSamples(samples, 1000); // warmup excluded
  assert.ok(mbps > 9.5 && mbps < 10.5, 'warmup-excluded mbps ' + mbps);
  assert.strictEqual(C.speedTestPlan('light').capBytes, 30000000);
  assert.strictEqual(C.speedTestPlan('full').capBytes, 100000000);
  assert.ok(C.speedTestPlan('light').connections >= 4);
  assert.ok(C.speedTestPlan('full').connections <= 6);
  assert.strictEqual(C.gaugeFraction(0), 0);
  assert.ok(C.gaugeFraction(50) > 0.5 && C.gaugeFraction(50) < 1);
  assert.strictEqual(C.speedVerdict(48.6, 18).label, 'ভালো ছিল');
  assert.strictEqual(C.speedVerdict(9.8, 64).label, 'খারাপ ছিল');
  let hist = C.mergeSpeedHistory([], { ts: 1000, down: 10 }, 30);
  hist = C.mergeSpeedHistory(hist, { ts: 2000, down: 20 }, 30);
  assert.strictEqual(hist[0].ts, 2000);
  assert.strictEqual(hist.length, 2);
  const alive = C.filterSpeedServers(C.SPEED_SERVERS,
    { 'cf-auto': true, 'cf-dhaka': true, 'ls-bangalore': false,
      'ls-singapore': true, 'ls-frankfurt': false });
  assert.deepStrictEqual(alive.map(s => s.id),
    ['cf-auto', 'cf-dhaka', 'ls-singapore']);
  assert.strictEqual(C.SPEED_SERVERS[0].kind, 'cloudflare');
  console.log('core.test.js v1.8 additions: PASSED');
})();

/* ---- v1.9 SMS fix: new SMS must appear (all stores/pages, newest first) ---- */
(() => {
  const assert = require('assert');
  const C = require('../assets/core.js');
  const msg = (id, number, text, date, tag) => ({ id, number, text, date, tag: tag || '2' });
  // plan covers both stores + both tag filters, page walk parameters
  const plan = C.smsFetchPlan();
  assert.strictEqual(plan.length, 6);
  assert.ok(plan.some(q => q.mem === 1 && q.tags === 10));
  assert.ok(plan.some(q => q.mem === 2 && q.tags === 10));
  assert.ok(C.smsQueryPath(2, 10, 3).includes('page=3'));
  assert.ok(C.smsQueryPath(2, 10, 3).includes('mem_store=2'));
  assert.ok(C.smsQueryPath(2, 10, 3).includes('order_by=order+by+id+desc'));
  // simulated firmware: mem_store=1 page0 = oldest only (order_by ignored,
  // per-page capped), page1 = newer; mem_store=2 holds the newest unread.
  const store1p0 = C.parseZteSms({ messages: [
    msg('1', 'Robi', 'old one', '26,12,01,09,00,00,+6'),
    msg('2', 'Robi', 'old two', '26,12,02,09,00,00,+6')] });
  const store1p1 = C.parseZteSms({ messages: [
    msg('3', 'Robi', 'newer', '26,12,20,09,00,00,+6')] });
  const store2 = C.parseZteSms({ messages: [
    msg('1', '01800000000', 'brand new unread', '26,12,27,18,00,00,+6', '1')] });
  const dupOfStore1 = C.parseZteSms({ messages: [
    msg('1', 'Robi', 'old one', '26,12,01,09,00,00,+6')] });
  const merged = C.mergeSmsMessages([store1p0, store1p1, store2, dupOfStore1]);
  assert.strictEqual(merged.length, 4); // duplicate dropped, id collision kept
  assert.strictEqual(merged[0].text, 'brand new unread'); // newest on top
  assert.strictEqual(merged[0].unread, true);
  assert.strictEqual(merged[3].text, 'old one');
  // unread copy wins over read copy of same message
  const m2 = C.mergeSmsMessages([
    C.parseZteSms({ messages: [msg('5', 'Robi', 'same', '26,12,27,10,00,00,+6', '2')] }),
    C.parseZteSms({ messages: [msg('5', 'Robi', 'same', '26,12,27,10,00,00,+6', '1')] })]);
  assert.strictEqual(m2.length, 1);
  assert.strictEqual(m2[0].unread, true);
  // page-repeat detection (firmware ignoring page param)
  assert.strictEqual(C.smsPageSignature(store1p0), C.smsPageSignature(store1p0.slice()));
  assert.notStrictEqual(C.smsPageSignature(store1p0), C.smsPageSignature(store1p1));
  assert.strictEqual(C.smsDateKey('26,12,27,18,00,00,+6'), 20261227180000);
  assert.strictEqual(C.smsDateKey('garbage'), 0);
  console.log('core.test.js v1.9 SMS additions: PASSED');
})();
