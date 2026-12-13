# Router Control

Android app to log into and control Mojahid's routers from his phone.
Rebuilt from scratch (2026-12-14) replacing his old app.

- **ZTE MC801A** (5G CPE, Robi SIM) — full control
- **Huawei DG8245W2** (ONT/router) — best-effort read-only status

Package `com.mojahid.routercontrol`, versionName 1.8 (versionCode 9), minSdk 24.
APK: `~/workspace/your_files/router-control/RouterControl-v1.8.apk`
(v1.1/v1.2 kept separately — Mojahid confirmed 2026-12-14 that v1.1 ZTE
login works on his real MC801A; v1.2/v1.3 preserve that login flow.)
Same signing key as v1.0–v1.4, so v1.5 installs over them.

## Design / UX

- Dark navy theme with colorful gradient cards, matching his old app
  (red signal card, blue/purple download, pink/orange upload, orange data card).
- Simple Bengali labels + common English terms (Download, Upload, Wi-Fi, Reboot).
- Compact layout matching his old app's proportions (v1.1: he said v1.0
  looked too big) — smaller cards/fonts/padding, still clearly readable,
  high contrast. Light theme toggle (🌓 in top bar).
- **Demo mode** ("Demo দেখুন" on login screen): full UI with sample data,
  clearly banner-marked on every screen, write actions disabled.
- About credits developer as **Mujahid** (his preferred spelling in apps).

## Architecture

WebView UI (`assets/index.html` + `assets/core.js`, pure helpers unit-tested)
with a native Java bridge (`MainActivity.Bridge`):

- `RouterHttp.java` — minimal HTTP/1.1 client on a raw socket. Bypasses
  WebView CORS/mixed-content limits, keeps one keep-alive socket + cookie jar
  per router. Same-socket reuse matters for Huawei: its login token can be
  bound to the TCP connection that fetched it.
- The app talks **only** to the router IP the user types. No analytics,
  no external servers, no update check in v1.x.
- Password is entered only in the app, never logged, never in diagnostics.
  Optional "remember password" stores AES-GCM ciphertext with an
  Android Keystore key; plaintext is stored nowhere.
- Last router model + IP + username + theme are remembered (SharedPreferences).

Build (no Gradle, same proven approach as Telegram Drive):
`android/build-apk.sh` → aapt2 + javac + d8 + zipalign + apksigner.
Uses `~/workspace/android-tools/` (JDK 17, SDK 34). Debug keystore is
generated on first build (`android/debug.keystore`) — keep it, future
updates must be signed with the same key to install over older versions.

Tests: `tests/run-tests.sh` (Node tests for `core.js`; JVM tests for the
HTTP parser/request builder + hash vectors). Note: this sandbox blocks raw
TCP, so the Java tests feed fixture HTTP responses through the real parser
instead of a live mock server.

## ZTE MC801A API notes (goform)

Endpoints: `/goform/goform_get_cmd_process` (GET, `cmd=a,b,c&multi_data=1`),
`/goform/goform_set_cmd_process` (POST form). `Referer: http://<ip>/` sent.

Login (`goformId=LOGIN`): firmware variants auto-detected via
`WEB_ATTR_IF_SUPPORT_SHA256` + `LD` token:
- `2`: `sha256(sha256(pw) + LD)` (uppercase hex) — most MC801A firmwares
- `1`: `sha256(base64(pw))`
- `0`: `base64(pw)`

If the flag is absent, variants are tried in that order (max 3 attempts,
fresh LD each time, then stop). Only one login session exists at a time —
user is warned to close the router web page in any browser first.

Set commands need `AD = md5(md5(wa_inner_version + cr_version) + RD)`.
Used: `CONNECT_NETWORK` / `DISCONNECT_NETWORK` (mobile data),
`REBOOT_DEVICE`, `SET_BEARER_PREFERENCE` (`WL_AND_5G`/`Only_LTE`/`Only_5G`),
`BAND_SELECT` (`lte_band_mask` hex, bit = band-1),
`WAN_PERFORM_NR5G_BAND_LOCK` (`nr5g_band_mask` decimal, bit = band-1),
`SET_WIFI_SSID1_SETTINGS` (best-effort Wi-Fi rename/password, verified by
re-reading; may not apply on every firmware — UI says so if it fails).

Dashboard fields: `signalbar, network_type, network_provider, lte_rsrp,
lte_rsrq, lte_snr, Z5g_rsrp, Z5g_rsrq, Z5g_SINR, wan_active_band,
nr5g_action_band, wan_lte_ca, lte_ca_*_band, lte_pci, wan_active_channel,
cell_id, wan_ipaddr, ppp_status, wan_connect_status, realtime_*_thrpt`
(bytes/s → Mbps), `realtime_*_bytes` (session), `monthly_*_bytes`,
`wifi_chip_temp`/`pm_sensor_mdm`, `wan_apn`, `wifi_access_sta_num`.
Polling every 2 s on Home tab only, paused when app hidden.
Missing fields render as "পাওয়া যায়নি", never fake zeros.

Devices: `lan_station_list`. Wi-Fi: `queryAccessPointInfo`
(fallback `wifi_chip{1,2}_ssid1_*` fields).

Sources: zaage.it MC801A API write-up; Miononno ZTE hack (band/bearer/reboot
command names); python-zte-mc801a.

## Huawei DG8245W2 notes (best effort, read-only)

Login: `POST /asp/GetRandCount.asp` → token, then on the **same socket**
`POST /login.cgi` with `UserName`, `PassWord=base64(pw)`, `Language=english`,
`x.X_HW_Token`, header `Cookie: Cookie=body:Language:english:id=-1`.
**Exactly one attempt per tap** — these ONTs lock login after repeated
failures. Default IP suggestion 192.168.1.1 (some units use 192.168.100.1),
username default `admin`, both editable.

After login, status pages are fetched best-effort and scraped:
`/html/bbsp/wan/wan.asp`, `/html/amp/wlanbasic/WlanBasic.asp`,
`/html/ssmp/deviceinfo/deviceinfo.asp`, `/html/amp/opticinfo/opticinfo.asp`
(SSIDs, IPs, MACs, optical dBm). Firmware/ISP variation is expected.
Reboot and settings writes are **disabled with an in-app explanation** —
no verified endpoint for this family was found in public sources, and a
wrong write could break his fiber connection.
On failure, a "সমস্যার তথ্য" diagnostics view shows step/HTTP status/model/IP
(password and tokens never included) for him to screenshot.

## What is tested vs needs on-device test

Tested here: APK builds + signs (apksigner v2 verify, aapt badging),
JS syntax, Node unit tests (login encodings, AD token, band masks,
dashboard/device/Wi-Fi parsing, Huawei body + HTML scraping),
JVM tests (HTTP response parser incl. chunked/cookies, request-head
builder incl. Huawei cookie override, hash vectors), grep confirms no
password logging and no external URLs.

NOT tested (no real router available): actual ZTE login/dashboard/writes
on his firmware, Huawei login/status pages on his unit, Keystore remember
on his phone, UI rendering screenshot (headless Chrome blocked in sandbox;
CSS is phone-width responsive with wrapping, but a visual check on his
phone via Demo mode is the real test).


## v1.1 fix (2026-12-14, from Mojahid's real-device test)

His first ZTE login failed at first contact: diagnostics said
`ZTE প্রথম যোগাযোগ: ব্যর্থ (badjson)` at 192.168.0.1 — before any password
was sent — while the same correct password still worked in his old app.
He also said the UI looked too big. v1.1 addresses every plausible cause:

- **Native HTTP (`RouterHttp.java`)**: browser-like User-Agent/Accept;
  GET redirects followed same-host only (max 2 hops, cross-host refused);
  body reading fixed for responses with neither Content-Length nor
  chunked encoding (v1.0 returned an empty body there → `badjson`) —
  read to close, or with a 1.5 s idle timeout if the router keeps the
  socket open, then drop the socket (cookies kept); HTTP/1.0 semantics;
  gzip/deflate decoding if sent (never advertised); charset handling;
  204/304/HEAD no-body. Huawei same-socket token+login preserved
  (POSTs never retried/redirected).
- **ZTE first contact**: `GET /` first like a browser (session cookie),
  then read-only goform attempts in order — `cmd=LD` alone,
  `wa_inner_version,cr_version,RD,LD`, `LD,WEB_ATTR_IF_SUPPORT_SHA256`,
  original combination — all with jQuery-style headers
  (`Referer: http://<ip>/index.html`, `X-Requested-With: XMLHttpRequest`,
  JSON Accept) and a cache-buster. Stops once LD + SHA256 flag are known.
- **Tolerant JSON parsing** (`core.js parseJsonTolerant`): BOM stripped,
  first `{...}` extracted from surrounding junk. Used everywhere ZTE
  JSON is read (login, dashboard, set commands, Wi-Fi).
- **Login POSTs stay ≤3 per tap** (lockout safety); without an LD token
  only LD-independent variants (SHA256+base64, then base64) are tried.
  `result==0` counts as success even if the verify fetch fails.
- **Richer safe diagnostics**: per attempt — HTTP status, content-type,
  body length + class (HTML/JSON/empty/text), framing, redirect path,
  cookie names, login variant + result code. Never body snippets,
  passwords, hashes, or LD/RD token values. If v1.1 still fails on his
  router, his screenshot should pinpoint why.
- **Compact UI**: base font 17→15px, login logo 118→76px, RSRP
  56→40px, tighter cards/padding/tab bar — old-app proportions.

Tests added: tolerant JSON, body classification, attempt sequence,
login plan, diagnostics redaction (Node); unframed/HTTP-1.0/gzip bodies,
redirect resolution + query stripping, header overrides (JVM, 37 tests).
Still NOT verified on his real router — only his v1.1 login test can
confirm the fix, and Huawei remains best-effort read-only.

## Next steps

1. Mojahid installs v1.1 over v1.0, connects phone to ZTE Wi-Fi and logs
   in (browser router page closed); if it fails, screenshot the
   "সমস্যার তথ্য" diagnostics (now per-attempt, password-free).
2. Test Huawei login once with correct credentials; screenshot diagnostics
   if it fails.
3. Later: create a GitHub repo for this app (needs Mojahid to create/select
   it) if in-app updates are wanted, like Telegram Drive. Not done in v1.

## v1.2 redesign (2026-12-14, Mojahid's reference screenshot)

Compact dark modern dashboard like his reference, in simple Bengali:
header (page title + honest router/online subtitle, theme + refresh),
router switcher pills (ZTE MC801A | Huawei DG8245W2; tapping the other
goes to its login — never claims both are connected), teal-green signal
card (quality label + color by quality, Cell/PCI/temperature line,
circular signal-% ring, SINR/RSRP/RSRQ chips), Download/Upload cards
with live sparklines (rolling last-40-polls history, in memory only),
2x2 quick actions, monthly data card with progress bar, bottom tabs
Home / Signal / Devices / SMS / More (selected = purple pill icon).

- **Signal % formula:** linear RSRP map, -120 dBm = 0%, -80 dBm = 100%,
  clamped (`core.js signalPercent`).
- **Signal tab:** RSRP + SINR history graph, full cell info (band, CA,
  PCI, EARFCN, cell id, temperature, WAN IP, APN, connected count).
- **Wi-Fi QR:** generated locally in-app (self-contained QR encoder in
  `core.js`, byte mode, EC level M, versions 1-9; ZXing `WIFI:` payload
  with `\ ; , : "` escaping). SSID/password prefilled from
  `queryAccessPointInfo` when the firmware provides them (password may
  be base64 there), manual entry always available. Bengali warning that
  the QR contains the Wi-Fi password. No external QR service.
- **Preset:** Auto (bearer auto + all 4G/5G bands restored), 5G-first,
  4G-only, 5G-only, band presets B3 / B1+B3 / B3+B7+B28 / n78 — every
  one confirm-first, band locks carry the strong warning, Auto is the
  easy restore. Nothing applies silently.
- **Data limit:** user-set monthly GB limit + alert % in More, stored
  locally; default no limit = usage shown with no fake limit/progress.
  Alert note + one toast per session when the threshold is reached.
- **SMS (ZTE, read-only):** `cmd=sms_data_total&page=0&data_per_page=50&
  mem_store=1&tags=10&order_by=order+by+id+desc` (public ZTE goform
  format; python-zte-mc801a lists SMS view working on MC801A). Content
  decoded from UTF-16BE hex (UCS2, Bengali included), date
  `YY,MM,DD,hh,mm,ss,+tz` formatted. Unsupported firmware (no
  `messages` array) shows "এই router-এ SMS পাওয়া যায়নি" — never fake
  messages. No SMS send/delete in v1.2.
- **More tab:** Wi-Fi settings, Network/band tools, data limit, theme,
  diagnostics, logout/switch router, About (Mujahid, v1.2).
- **Huawei:** same shell; Mobile data/Reboot/Preset/SMS disabled with
  Bengali explanation; Wi-Fi QR via manual entry still works.
- **Demo:** generic sample data + seeded sparkline/graph series, banner
  on every screen, writes disabled; reference screenshot values are
  NOT hardcoded as real data.

Tests added: signal % mapping, history cap, sparkline scaling,
data-limit progress, QR payload escaping + matrix structure, SMS UCS2
decode (ASCII + Bengali) + date + unsupported/empty shapes, Wi-Fi
password base64 parse (Node). QR encoder additionally verified with an
independent decode check (format BCH, unmask, deinterleave, RS
syndrome = 0, payload round-trip incl. Bengali SSID, v1-v9). Demo flow
exercised in a fake-DOM harness (all tabs, preset/QR modals, data
limit, router switch). Login/diagnostics/Huawei code diffed identical
to v1.1 (except version string); native Java untouched.

Still NOT verified on his real router: v1.2 UI on his phone, SMS list
on his firmware, Wi-Fi password prefill for QR, preset/band writes,
Huawei login/status. v1.1 ZTE login itself is confirmed working by
Mojahid, and that exact flow is preserved.

## v1.3 dashboard data fix (2026-12-14, Mojahid's v1.1 screenshot)

Login worked and Home showed Online / 4G LTE / robi / 3-5 bars /
mobile-data on, but RSRP, SINR, RSRQ, band, download/upload speed,
monthly/session data, WAN IP, cell/PCI and CA all showed
"পাওয়া যায়নি" — although his old app shows those values on the same
router. Root-cause hypothesis: the two big `multi_data=1` batches
(20 + 11 cmds) hit the goform backend's internal combination limits
(zaage.it MC801A write-up: "not all parameters can be queried at the
same time"); on his firmware the batch answers only the first status
fields and empties the rest (one unknown cmd can also poison a batch).

Field names were re-verified against public sources and are mostly
the standard ones: `lte_rsrp/lte_rsrq/lte_snr`, `Z5g_rsrp/Z5g_rsrq/
Z5g_SINR` (+ `Z5g_snr`), `wan_active_band` ("LTE BAND 3"),
`nr5g_action_band` ("n1"), `wan_lte_ca` (`ca_activated`/
`ca_deactivated`), `lte_ca_pcell_band/lte_ca_scell_band`, `lte_pci`
and `cell_id` (HEX strings — Miononno code `parseInt(v,16)`),
`wan_active_channel`, `wan_ipaddr`, `wan_apn`, `pm_sensor_mdm` /
`pm_modem_5g` / `wifi_chip_temp`, `realtime_rx_thrpt` /
`realtime_tx_thrpt` (bytes/s), `realtime_rx_bytes` /
`realtime_tx_bytes` (session), `monthly_rx_bytes` /
`monthly_tx_bytes`. Sources: zaage.it MC801A API write-up (sample
queries + responses), python-zte-mc801a / zteinfo field lists,
Miononno `zte.js` siginfo list.

Changes:
- Dashboard fetches in 11 SMALL related batches (2-5 cmds: status,
  signal4g, signal5g, band, speed, session, cell, wan, monthly,
  temp, misc) sequentially (`core.js fetchZteDashboard`).
- Any field empty in its batch is retried INDIVIDUALLY (single cmd,
  no `multi_data`, read-only). Fields that only work individually
  are remembered for the session; fields empty even individually
  (e.g. `Z5g_*` on 4G) are re-probed at most once a minute.
- Slow batches (cell/wan/monthly/temp/misc) cached ~15 s; polling
  4 s on Home/Signal, paused when hidden, re-entrancy guarded;
  manual refresh forces slow batches. Unreachable router aborts fast.
- Speed fallback: if `realtime_*_thrpt` is missing, Mbps is derived
  from session byte-counter deltas between polls.
- Parser: alternative key spellings for every field, units in
  numeric strings, bare band number -> "LTE BAND n", NR -> "n78",
  hex PCI/cell -> decimal, CA activated/deactivated -> Bengali,
  temperature sentinel (-40) rejected, real zero throughput shows
  0.0 (not --), missing stays "পাওয়া যায়নি".
- Safe dashboard diagnostics (More > সমস্যার তথ্য): per batch, which
  KEY NAMES came back filled vs empty (individual successes marked
  "(একা)", slow batches marked cached). Values are never included,
  so WAN IP/cell/password/tokens cannot leak into a screenshot.
  Devices/SMS also record key presence only.
- Devices: `lan_station_list` fetched single-cmd first (as in the
  zaage write-up), `multi_data` form as fallback. Wi-Fi fallback
  fields split into two 4-cmd batches with individual fallback.
  SMS was already a single cmd; key-presence diag added.
- Login flow, Huawei flow, native Java and v1.2 design unchanged
  (only version strings).

Tests added: batch size cap, simulated poisoned-batch firmware
(batch empty -> individual success -> learned individual-only,
unsupported 5G fields not re-probed every poll, slow cache),
batch-error fallback, unreachable fast-stop, parser variants
(alternative keys/units/band/CA/hex/zero), derived Mbps + counter
reset, diagnostics key-only redaction. Full suite passes.

Still NOT verified on his real router: whether small batches /
individual fetches return the missing fields on his firmware — only
his v1.3 Home screenshot can confirm; if fields are still missing,
the diagnostics screenshot will show exactly which keys his firmware
returns. Huawei/SMS/preset writes remain unconfirmed as before.

## v1.4 Devices + SMS fix and all-features expansion (2026-12-14)

Trigger: Mojahid's v1.3 screenshots — temperature/design OK, but Devices
and SMS tabs empty although messages are visible in the router's own UI.
He asked for internet research + ALL features for this model.
Login flow (v1.1), design (v1.2) and small-batch dashboard (v1.3)
unchanged.

### Devices
Read-only strategies tried in sequence until rows parse:
`lan_station_list` single (documented MC801A endpoint, zaage.it),
`lan_station_list` multi, `station_list`, `wifi_station_list`,
`wlan_station_list`, `dhcp_client_list`, `connected_device_list`.
Tolerant parser: array under many keys / top-level / string-JSON /
packed `name;mac;ip;time|...` records / object maps; hostname/ip/mac/
type field-name variants. Fallback: per-AP station counts from
`queryAccessPointInfo` + `wifi_access_sta_num` family, so counts show
even if the list itself is withheld. Diagnostics: strategy + key
names + counts only — never MAC/IP values.

### SMS
1. `sms_capacity_info` (MC801A-documented: `sms_nv_*` device store vs
   `sms_sim_*` SIM store) + `sms_unread_num` badge.
2. `sms_data_total` variants in sequence: mem_store 1/2/0 × tags 10,
   tags 12, smaller page — sources disagree which store is which, and
   his messages may sit in the store v1.3 never queried (it only tried
   mem_store=1, data_per_page=50). Tolerant parser (messages /
   sms_data_total / array / string-JSON; field variants; UTF-16BE hex
   + plain text; tag/sms_class best-effort read/sent).
3. Writes documented across ZTE goform family, all confirm-first:
   `SEND_SMS` (UTF-16BE hex body, UNICODE), `DELETE_SMS`,
   `SET_MSG_READ`. Phonebook read: `pbm_data_total` mem_store 2/1.
Diagnostics: strategy + key names + counts only, never content/numbers.

### Feature matrix
Implemented (documented read keys, small batches, fetch on More open):
- Router তথ্য: firmware/hardware/web version, build date, IMEI (in-app
  only + copy button), IMSI, MSISDN, SIM PIN/roam, operator, modem state
- Internet (WAN/APN): WAN IPv4/IPv6, PDP type, WAN mode, APN, DNS
  mode/manual DNS, roaming setting, dial mode (view-only)
- Wi-Fi: SSID/band/security/on-off/stations/channel/bandwidth/max
  stations/guest flag, rename+password (existing), Wi-Fi QR (existing)
- LAN-DHCP: LAN IP, router MAC, local domain, DHCP status (view-only)
- নিরাপত্তা: VPN status + honest note (see below)
- Data statistics: session/monthly online time, router data-limit
  state, unread SMS count, local 30-day usage history graph (phone-only)
- System: night-mode state, firmware-update state (view-only), reboot,
  cell lock `LTE_LOCK_CELL_SET` (Miononno-documented) behind typed-YES
  + double confirm + factory-reset warning
- Existing: mobile-data toggle, network mode, band lock + presets

Best-effort / unconfirmed on his firmware: SMS send/delete/mark-read,
phonebook, cell lock, Wi-Fi rename, band lock, presets, Huawei
everything (read-only status + manual Wi-Fi QR only, no writes).

Not implemented (no confidently documented command; UI says so in
Bengali and points to the router web page instead of fake buttons):
APN/DNS edit, roaming toggle, DHCP range/lease edit, port
forwarding/DMZ/UPnP/MAC-filter edit, USSD, admin-password change,
factory reset, LED/scheduled-reboot writes, antenna switch, WPS.
Rationale: a guessed write can break his only internet connection;
he has no computer to recover with.

Sources: zaage.it MC801A API write-up (endpoints/fields above),
Miononno MC801A JS hack (cell lock, DNS fields), python-zte-mc801a,
ZTE MF-series SMS goform documentation (sms_data_total/SEND_SMS/
DELETE_SMS), UFI-tools SET_MSG_READ, MC801A spec/feature lists
(SMS/phonebook/USSD/DMZ/port-forwarding/night-mode exist per firmware).

### Needs his real-device test
Devices list, SMS list/send/delete, phonebook, More info sections,
cell lock (only if he wants it). If Devices/SMS still empty:
More → সমস্যার তথ্য screenshot (now includes per-strategy key names).

## v1.5 faster speed meter + never-blank signal (2026-12-14)

Real-device evidence: Mojahid's v1.4 Home screenshot sometimes showed
"Signal জানা নেই --%", SINR/RSRP/RSRQ "পাওয়া যায়নি" and "-- Mbps"
while Online/Cell/PCI/temp/monthly data were fine, and the speed
meter reacted slowly when a download started.

- **Never blank** (`applyLastGood` in core.js): once a field
  (signal %, SINR/RSRP/RSRQ, band, speed, temp, monthly data, …) has
  been received this session, an empty poll keeps showing the last
  good value. Only if it is >30 s old does the footer add a subtle
  "কিছু তথ্য আগের (X সেকেন্ড আগের)" note. "পাওয়া যায়নি"/"--" now
  only appear for fields never received since login.
- **Signal immediate retry**: signal4g/signal5g batch fields that
  come back empty are retried individually in the SAME poll (and any
  previously-working field always is), instead of waiting for the
  60 s probe cycle. Never-worked fields (e.g. Z5g_* on 4G) keep the
  light probe cycle so polling stays gentle.
- **Fast speed poll**: a separate lightweight loop fetches ONLY
  `realtime_rx_thrpt,realtime_tx_thrpt,realtime_rx_bytes,realtime_tx_bytes`
  about every 1 s (sequential, one request at a time, failure
  backoff 1s→2s→4s→8s, paused when hidden/demo/Huawei/other tabs).
  Full dashboard stays on the 4 s small-batch poll.
- **Speed reconciliation** (`speedSample`): counter-delta over the
  exact elapsed time is preferred when fresh (dt 0.3–2.5 s) — it
  shows a download starting within 1–2 ticks even if
  `realtime_*_thrpt` is missing/stale/stuck at 0; realtime is the
  fallback (first sample, counter reset/wraparound, long gap).
  Light EMA (alpha 0.5), tiny values snap to true 0.0. Display:
  1 decimal under 10 Mbps, integer above. Sparkline updates every
  speed tick.

### Speed limit research (Mojahid asked to add one)

Verdict: **no safe, documented speed-limit (QoS / per-device rate
limit) command exists for the MC801A** — not implemented, no fake
button. What the sources actually show:

- zaage.it's MC801A API write-up (firmware-derived) documents login,
  status, Wi-Fi APs, station list, cellular info — no QoS/rate-limit
  parameter. https://zaage.it/projects/prometheus-exporter-for-zte-mc801a-hyperbox-5g/
- Miononno MC801A hack gist: band/cell lock, DNS, status — no rate
  limit. https://gist.github.com/nicjac/03ace707fbbcd9a7937b3f9880eb943a
- MC801A feature lists: blocklist, guest SSID, MAC filtering, port
  forwarding, DMZ, VPN, DHCP, APN — QoS appears only as a generic
  marketing word on reseller pages, with no setting/command behind
  it. https://www.4gltemall.com/zte-mc801a.html
- SmarTone MC801A setup tutorial: parental control limits a device's
  internet TIME, not its speed; guest Wi-Fi exists.
  https://www.techgamingreport.com/smartone-5g-broadband-is-flexible-to-use-zte-mc801a-5g-ezone-hk-technology-focus-computer-router-setup-tutorial/
- The only documented "limit" in the goform family is
  `data_volume_limit_switch/size` — a monthly DATA volume limit,
  not a speed limit.

Data limit ≠ speed limit: data limit = total GB per month (alert
only in this app, speed unchanged); speed limit = capping a
device's Mbps, which this router cannot do. The app's More tab now
has a Bengali "🚦 Speed limit" card explaining this honestly, with
alternatives: guests on Guest/2.4 GHz Wi-Fi (inherently slower),
parental time limits in the router web page, and a MikroTik hotspot
(per-user queues) for true per-user speed limits.

## v1.6 — GitHub update system
More tab "🔄 Update check করুন" + auto-check once/day on app open.
Fetches `version.json` from the public repo
`mojahidrobi21-ctrl/router-control` (the only non-router network
traffic; no user data/password sent). Newer APK is downloaded as
base64 text (`releases/RouterControl-vX.Y.apk.b64`), decoded in-app
and handed to the system installer. Download URLs are allowlisted
to that repo in both JS and native code. Signing keystore is never
in the repo.

## v1.7 — Huawei DG8245W2 full support
DG8245W2 is a DSL/VDSL + GE-WAN dual-band gateway (Huawei DSL CPE family,
V100R019); some firmwares also expose ONT/optical pages. Sources:
Huawei DG8245W2-10 support/datasheet (DSL CPE, QoS), Mobily DG8245W2 guide
(Wi-Fi 2.4G/5G basic settings, port opening), linux.it HG8010H writeup
(`/html/status/opticinfo.asp` stOpticInfo record), huawei-ont-mcp
(login token same-socket, devices/WAN read), community reset-page JS
(`set.cgi` ResetBoard + onttoken).

Implemented (read): device/firmware/hardware/serial/uptime/CPU/memory,
optical Rx/Tx/temp with Bengali health, DSL status/mode/sync/SNR/attenuation,
WAN list (name/status/IP/type/VLAN), gateway/DNS, Wi-Fi SSID/band/auth/channel,
connected devices (name/IP/MAC/type), DHCP pool/lease, LAN ports,
traffic counters -> 1s live speed. Write: Reboot (confirm-first, token form).
View-only (no verified command): Wi-Fi password change, WAN/PPPoE edit,
firewall/QoS/UPnP/MAC filter/port forwarding, DHCP edit, admin password,
config backup, factory reset — Bengali notes point to router web page.
Not present on this model: SIM/SMS, band lock/preset, mobile-data toggle.


## v1.8 — modern Home/Login, Huawei data fix, ports, Speed Test

- Home/Login match the approved demo: gradient hero card with % ring +
  info chips, 4-across quick actions, glass cards, sparkline speed
  cards, data progress; login card with router pills, IP/password
  (show/hide), big gradient Connect, Demo button, Developer: Mujahid.
  Dark/light, compact, simple Bengali.
- Huawei fix: HTML-shell/login pages are rejected (no longer break on
  first HTTP 200); fallback + menu-discovered paths are tried until
  parseable data; Eth Port Information column-table parser (port /
  Full-Half / speed / Up-Down / RX-TX bytes+packets) drives live speed
  from counter deltas; UPnP WANCommonInterfaceConfig
  GetTotalBytesReceived/Sent is the backup speed source (SSDP + SOAP,
  32-bit wrap handling, router host only); honest ring (`--%`,
  "তথ্য পাওয়া যায়নি", never fake 100%); per-page diagnostics (HTTP
  status, format, key names only — no values/serial/IP/MAC); per-page
  Referer; session expiry triggers exactly one re-login.
- Port cards: Huawei DSL + LAN1–LAN4 (green/grey, speed, duplex, 🌐
  badge on the PPPoE/WAN port); ZTE Port 1/Port 2 WAN/LAN badges from
  `opms_wan_mode`/`opms_wan_auto_mode`/`pppoe_status`/
  `dhcp_wan_status`/`wan_ipaddr`, mode Wireless/Cable/Bridge.
  Mode change is **view-only**: no documented reversible goform write
  was found, so the app shows a Bengali note to use the router website
  plus a warning — no fake write.
- Speed Test screen: Cloudflare default (`__down?bytes=`, `__up`,
  ping = median of `bytes=0` probes), server select (Cloudflare
  auto/Dhaka + LibreSpeed Bangalore/Singapore/Frankfurt probed live,
  dead hidden), demo gauge, 4–6 parallel connections, warmup
  excluded, data cap light ~30 MB / full ~100 MB with Bengali warning
  + confirm, local history (time/server/ping/down/up + graph +
  ভালো/খারাপ badge). WebView fetch streaming with native HTTP bridge
  fallback (allowlisted hosts only). Only speed-test traffic leaves
  the LAN; no router password/personal data is sent.
