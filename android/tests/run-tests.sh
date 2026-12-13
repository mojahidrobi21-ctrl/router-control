#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
JAVA_HOME="${JAVA_HOME:-$HOME/workspace/android-tools/jdk-17.0.21.1+2}"
export PATH="$JAVA_HOME/bin:$PATH"
node tests/core.test.js
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
javac -encoding UTF-8 -d "$WORK" \
  android/src/com/mojahid/routercontrol/RouterHttp.java \
  android/src/com/mojahid/routercontrol/Crypto.java \
  android/src/com/mojahid/routercontrol/UpnpClient.java \
  android/src/com/mojahid/routercontrol/SpeedHttp.java \
  tests/TestMain.java
java -cp "$WORK" TestMain
