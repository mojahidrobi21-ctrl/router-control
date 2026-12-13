# Router Control — iPhone version (Scriptable)

Mojahid-এর ZTE MC801A router iPhone থেকে সরাসরি চালানোর জন্য।
Android phone চালু রাখতে হবে না। কোনো server নেই — iPhone সরাসরি
router-এর সাথে কথা বলে। Password শুধু আপনার iPhone-এই থাকে,
কোথাও পাঠানো হয় না।

তৈরি: **Mujahid**

---

## প্রথমে যা লাগবে

1. iPhone-কে ZTE router-এর Wi-Fi-তে connect করুন।
2. App Store থেকে **Scriptable** app install করুন। এটা ফ্রি।
   (App Store-এ "Scriptable" লিখে search করুন।)

## Router Control যোগ করুন

3. এই file-টা iPhone-এ download করুন: **RouterControl.scriptable**
4. Download করা file-টায় চাপ দিন।
5. Share বোতামে চাপ দিন (উপরে তীর-চিহ্ন বোতাম)।
6. তালিকা থেকে **Scriptable** বেছে নিন।
   - Scriptable না দেখালে: "More" চেপে Scriptable চালু করুন,
     অথবা file-টা Files app-এ খুলে আবার share করুন।
7. Scriptable খুললে **Router Control** নামে script দেখা যাবে।

> যদি `.scriptable` file import না হয়: **RouterControl.js** file-টা
> Files app → iCloud Drive → Scriptable folder-এ রাখুন।
> তাহলেও Scriptable-এ "Router Control" দেখা যাবে।
> (দুটি file-ই একই জিনিস, শুধু যোগ করার উপায় আলাদা।)

## প্রথমবার চালানো ও login

8. Scriptable-এ **Router Control**-এ চাপ দিন।
9. iPhone জিজ্ঞেস করতে পারে: *"Scriptable" would like to find and
   connect to devices on your local network* — **Allow** চাপুন।
   এটা না চাপলে router পাওয়া যাবে না।
   - ভুলে **Don't Allow** চেপে থাকলে: iPhone **Settings →
     Privacy & Security → Local Network → Scriptable** চালু করুন।
10. Login box আসবে। Router IP দেখুন: **192.168.0.1** (ZTE-র জন্য)।
11. Router-এর password লিখুন। (Password কাউকে পাঠাবেন না, chat-এও না।)
12. **"Login (password মনে রাখুন)"** চাপুন — তাহলে পরেরবার
    password আর লিখতে হবে না। মনে রাখতে না চাইলে অন্য বোতাম চাপুন।
13. Dashboard খুলবে: signal %, SINR/RSRP/RSRQ, band, তাপমাত্রা,
    download/upload, এই মাসের data — সব দেখা যাবে।

মনে রাখুন: ZTE router-এ একসাথে **একটাই login** থাকে। Browser বা
Android app-এ router-এর page খোলা থাকলে আগে সেটা বন্ধ করুন।
iPhone দিয়ে login করলে Android app-এর login বন্ধ হয়ে যেতে পারে,
আবার Android দিয়ে login করলে iPhone-এরটা বন্ধ হবে — এটা স্বাভাবিক।

## Home screen-এ icon বানানো (app-এর মতো)

উপায় ১ — Shortcuts দিয়ে icon (সবচেয়ে app-এর মতো):

1. iPhone-এর **Shortcuts** app খুলুন।
2. উপরে **+** চাপুন।
3. **Add Action** চাপুন।
4. Search-এ **Scriptable** লিখুন।
5. **Run Script** বেছে নিন।
6. Script হিসেবে **Router Control** বেছে নিন।
7. উপরে shortcut-এর নামে চাপ দিয়ে নাম দিন: **Router Control**।
8. **Add to Home Screen** চাপুন।
9. এখন home screen-এ icon থাকবে। চাপলেই Router Control খুলবে।

উপায় ২ — Widget:

1. Home screen-এ খালি জায়গায় চেপে ধরে রাখুন।
2. **+** চাপুন, **Scriptable** খুঁজুন, widget যোগ করুন।
3. Widget-এ চেপে ধরে **Edit Widget** → Script: **Router Control**।
4. Widget-এ signal/operator/speed দেখা যাবে, চাপলে পুরো app খুলবে।

## কী কী করা যায়

- **Home:** signal % ring, SINR/RSRP/RSRQ, band, তাপমাত্রা, operator,
  download/upload, মাসের ও session data, online/offline
- **Live update (v1.2):** dashboard খোলা থাকলে প্রতি ~২ সেকেন্ডে
  download/upload speed, signal, band, তাপমাত্রা নিজে নিজে update
  হবে — Refresh চাপতে হবে না, আবার login-ও হবে না। উপরে
  **● Live** আর শেষ update-এর সময় দেখা যাবে। অন্য tab-এ গেলে
  বা app বন্ধ করলে live update বন্ধ হয়ে যাবে।
- **Mobile data চালু/বন্ধ** আর **Reboot** — প্রতিবার আগে confirm চাইবে
- **Signal:** RSRP/RSRQ/SINR, PCI, Cell ID, CA বিস্তারিত
- **Devices:** connect থাকা device-এর তালিকা
- **SMS:** router-এর SMS পড়া (পাঠানো/মুছা Android app-এ আছে)
- **Wi-Fi QR:** Wi-Fi তথ্য আর QR code (QR-এর ভিতরে Wi-Fi password
  থাকে — যাকে বিশ্বাস করেন শুধু তাকেই দেখান)
- **Preset:** Auto, শুধু 4G, শুধু 5G, Band 3 lock ইত্যাদি
  (সাবধান: ভুল band lock হলে internet বন্ধ হতে পারে; তখন
  Preset থেকে **Auto** চাপলেই ঠিক হয়ে যাবে)
- **More → সমস্যার তথ্য:** সমস্যা হলে এই page-এর screenshot পাঠান।
  এতে password বা SMS-এর লেখা থাকে না।
- **Demo:** আসল router ছাড়া design দেখতে More → Demo দেখুন।
- **Huawei DG8245W2 (v1.4 থেকে):** উপরের Huawei button চাপলেই login
  page আসবে (username সাধারণত `admin`, IP সাধারণত 192.168.1.1)।
  Fiber/DSL signal, WAN IP, connected device, Wi-Fi তথ্য/QR, live
  speed আর Reboot (confirm চাইবে) — সব iPhone থেকেই হবে। Huawei-তে
  SIM নেই বলে SMS নেই, Band lock/Preset-ও নেই। বারবার ভুল password
  দেবেন না — Huawei login বন্ধ করে দেয়।

## সমস্যা হলে

- **"Router পাওয়া যাচ্ছে না":** iPhone ZTE Wi-Fi-তে আছে কিনা দেখুন।
  Local Network permission Allow করা আছে কিনা দেখুন (উপরে ৯ নম্বর ধাপ)।
  IP ঠিক আছে কিনা দেখুন (192.168.0.1)।
- **"Login হয়নি":** password ঠিক আছে কিনা দেখুন। Browser/Android
  app-এ router page খোলা থাকলে বন্ধ করে আবার চেষ্টা করুন।
  বারবার ভুল password দেবেন না — router কিছুক্ষণ login বন্ধ রাখতে পারে।
- **Speed update হচ্ছে না:** উপরে **● Live** লেখা আর সময় বদলাচ্ছে
  কিনা দেখুন। "Live বন্ধ" লিখলে Wi-Fi দেখে Refresh চাপুন।
  সরাসরি live না হলে page প্রতি ~৮ সেকেন্ডে নিজে নতুন করে আসবে —
  সেটাও ঠিক আছে, speed তবু update হবে।
- **Devices/SMS খালি:** Refresh চাপুন। তবু খালি থাকলে
  More → সমস্যার তথ্য-এর screenshot পাঠান।
- **Password ভুলে গেছেন / বদলাতে চান:** More → আবার login / IP বদলান।
- **Password মুছতে চান:** More → Logout (password মুছুন)।

## নিরাপত্তা

- Password শুধু এই script-এর ভিতরে লিখবেন। Chat-এ কাউকে পাঠাবেন না।
- "মনে রাখুন" বেছে নিলে password iPhone-এর **Keychain**-এ থাকে
  (iPhone-এর নিজের নিরাপদ জায়গা)। না চাইলে কোথাও রাখা হয় না।
- Script শুধু আপনার লেখা router IP-তেই যোগাযোগ করে। বাইরের
  কোনো server-এ কিছু পাঠায় না।

## v1.3 — GitHub update system
দিনে একবার নিজে নিজে `mojahidrobi21-ctrl/router-control` repo-র
`version.json` check হয় (offline হলে চুপচাপ বাদ)। নতুন version
থাকলে Bengali Alert আসবে; "Update করুন" চাপলে নতুন script download
হয়ে আগেরটা `Router Control-backup` নামে backup রেখে নিজে বদলে
যাবে, তারপর app আবার চালাতে হবে। কোনো password/router তথ্য
GitHub-এ পাঠানো হয় না।

## v1.4 — Huawei DG8245W2 support
Android v1.7-এর Huawei endpoint/parser দিয়েই iPhone-এ Huawei login,
Fiber (optical Rx/Tx) / DSL health, WAN, Devices, Wi-Fi, More তথ্য,
live speed (counter delta, প্রতি ~২ সেকেন্ড) আর confirm-first Reboot
যোগ হয়েছে। Login একবারই চেষ্টা হয় (lock এড়াতে); session না আটকালে
app সৎভাবে জানিয়ে diagnostics screenshot চাইবে।

## v1.5 — Android v1.8-এর সাথে মিলিয়ে (modern design + Huawei fix + Speed Test)
- **নতুন Home + Login design:** gradient hero card, signal % ring, chips,
  ৪টা রঙিন quick-action tile, glass card। Login screen-এ ZTE/Huawei pill,
  বড় **Connect করুন** button আর Developer: Mujahid। উপরের safe-area
  (Dynamic Island / Scriptable button-এর জায়গা) আগের মতোই রাখা হয়েছে।
- **Huawei তথ্য ঠিক করা:** HTML shell/login page আর data বলে ধরা হবে না —
  আসল data না পাওয়া পর্যন্ত বাকি page চেষ্টা চলবে, router-এর menu থেকে
  আসল page link খুঁজে নেওয়া হবে। WAN IP, connected device, Wi-Fi তথ্য
  আসল page থেকে আসবে। Live speed Eth Port counter থেকে (প্রতি ~২ সেকেন্ড)।
  Fiber/DSL signal না পেলে ring-এ সৎভাবে **--%** দেখাবে, ভুয়া 100% নয়।
  Session শেষ হলে একবারই আবার login চেষ্টা হবে; login button চাপলে
  একবারই চেষ্টা (lock এড়াতে)। সমস্যার তথ্যে প্রতি page-এর
  status/format/key-এর নাম থাকবে (value/password নয়)।
  **UPnP backup iPhone-এ সম্ভব না:** Scriptable-এ SSDP/UDP নেই, তাই
  Eth Port counter-ই live speed-এর প্রধান উৎস।
- **Port অবস্থা:** Huawei-তে DSL + LAN1–LAN4 (connected/খালি, speed,
  duplex, 🌐 Internet (PPPoE) badge); ZTE-তে Port 1/Port 2 WAN/LAN badge
  আর এখন কোন mode (Wireless/Cable/Bridge) তা দেখা যাবে। Mode বদলানো
  app থেকে যাবে না (নিরাপদ command যাচাই করা যায়নি) — router-এর
  website থেকে সাবধানে বদলাতে হবে, app-এ সতর্কবার্তা দেওয়া আছে।
- **🚀 Speed Test (নতুন tab):** Cloudflare (Auto/Dhaka) default, সাথে
  LibreSpeed Bangalore/Singapore/Frankfurt — বন্ধ server নিজে নিজে বাদ
  যাবে। Gauge, Ping (median), Download/Upload, হালকা (~30 MB) / পুরো
  (~100 MB) test — শুরু করার আগে data খরচের সতর্কবার্তা দিয়ে জিজ্ঞেস
  করবে। আগের test-এর হিসাব (সময়/server/ping/download/upload, graph,
  ভালো ছিল/খারাপ ছিল badge) iPhone-এই থাকবে। শুধু speed-test-এর
  data বাইরে যাবে; router password বা ব্যক্তিগত তথ্য কখনো পাঠানো হয় না।
