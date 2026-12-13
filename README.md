# Router Control

**Developer: Mujahid**

ZTE MC801A ও Huawei DG8245W2 router control করার app — Android APK + iPhone (Scriptable) version।
A router-control app for the ZTE MC801A and Huawei DG8245W2 — Android APK + iPhone (Scriptable) version.

## Update system / আপডেট ব্যবস্থা

- Android v1.6+ ও iOS v1.3+ থেকে app নিজেই এই repo-র `version.json` check করে।
  নতুন version থাকলে app-এর ভিতরেই download/install করা যায়।
- Android APK এখানে `releases/RouterControl-v1.6.apk.b64` (base64 text) হিসেবে থাকে;
  app download করে decode করে install করে। (Repo-তে binary push করা যায় না বলে এই ব্যবস্থা।)
- iOS script `releases/RouterControl.js` থেকে নিজে update হয়, আগেরটা backup থাকে।
- Update check শুধু এই GitHub repo-তে যায়। কোনো password, router-এর তথ্য বা ব্যক্তিগত
  data পাঠানো হয় না। Router password শুধু phone-এর ভিতরেই থাকে।
- Update checks only contact this GitHub repo. No password, router info or
  personal data is ever sent. The router password stays on the phone only.

## বর্তমান version / Current versions

- Android: **v1.8** (versionCode 9) — `releases/RouterControl-v1.8.apk.b64`
- iOS: **v1.4** (Scriptable) — `releases/RouterControl.js` / `releases/RouterControl.scriptable`

## গঠন / Layout

- `version.json` — update তথ্য (app এটা পড়ে)
- `android/` — Android app-এর source (signing keystore repo-তে নেই, কখনো থাকবেও না)
- `ios/` — iPhone Scriptable script-এর source
- `releases/` — প্রকাশিত APK (base64) ও iOS script

## নতুন update প্রকাশ / Publishing a new update

1. Version বাড়িয়ে Android APK / iOS script build করুন (একই signing key)।
2. নতুন APK base64 করে `releases/`-এ রাখুন, iOS script `releases/RouterControl.js` বদলান।
3. `version.json`-এ version/notes বদলান।
4. Push করুন — phone-গুলো দিনে একবার check করে নিজেই update-এর খবর পাবে।
