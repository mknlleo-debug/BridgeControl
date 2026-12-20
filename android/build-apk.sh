#!/bin/sh
# Build Bridge Control 1.75.6 without Gradle: aapt2 + javac + d8 + zipalign + apksigner.
# Set KEYSTORE=/path/to/your.keystore (and STORE_PASS/KEY_PASS/KEY_ALIAS)
# to sign as an in-place update. Without it, a throwaway debug key is created
# in /tmp; that APK will NOT install over a differently signed copy.
set -eu

APP_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT_DIR=$(CDPATH= cd -- "$APP_DIR/../.." && pwd)
OUT=${BUILD_OUT:-/tmp/bridgecontrol-174-build}
APK_OUT=${APK_OUT:-"$ROOT_DIR/phone-app/BridgeControl-1.75.6-universal.apk"}
JAVA_HOME=${JAVA_HOME:-"$HOME/tools/jdk17"}
ANDROID_HOME=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-"$HOME/Android/Sdk"}}
export JAVA_HOME ANDROID_HOME
export PATH="$JAVA_HOME/bin:$PATH"
AAPT2="$ANDROID_HOME/build-tools/34.0.0/aapt2"
D8_JAR="$ANDROID_HOME/build-tools/34.0.0/lib/d8.jar"
ANDROID_JAR="$ANDROID_HOME/platforms/android-34/android.jar"

for tool in "$JAVA_HOME/bin/java" "$JAVA_HOME/bin/javac" "$AAPT2" "$D8_JAR" "$ANDROID_JAR"; do
  if [ ! -e "$tool" ]; then echo "Missing build tool: $tool" >&2; exit 1; fi
done

rm -rf "$OUT"
mkdir -p "$OUT/compiled" "$OUT/gen" "$OUT/classes" "$OUT/dex" "$(dirname "$APK_OUT")"

echo "== 1. compile resources =="
"$AAPT2" compile --dir "$APP_DIR/res" -o "$OUT/compiled.zip"

echo "== 2. link resources =="
"$AAPT2" link -o "$OUT/app-unsigned.apk" \
  -I "$ANDROID_JAR" \
  --manifest "$APP_DIR/AndroidManifest.xml" \
  -R "$OUT/compiled.zip" \
  --auto-add-overlay \
  --java "$OUT/gen"

echo "== 3. compile Java =="
find "$APP_DIR/src" "$OUT/gen" -name '*.java' > "$OUT/sources.txt"
"$JAVA_HOME/bin/javac" -encoding UTF-8 -source 17 -target 17 -nowarn \
  -cp "$ANDROID_JAR" -d "$OUT/classes" @"$OUT/sources.txt"

echo "== 4. dex =="
rm -rf "$OUT/classes/META-INF"
(cd "$OUT/classes" && "$JAVA_HOME/bin/jar" --create --file "$OUT/classes.jar" -C . .)
java -Xmx2048m -cp "$D8_JAR" com.android.tools.r8.D8 --release \
  --output "$OUT/dex" --lib "$ANDROID_JAR" "$OUT/classes.jar"

echo "== 5. add dex =="
python3 - "$OUT/app-unsigned.apk" "$OUT/dex/classes.dex" <<'PY'
import sys, zipfile
apk, dex = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(apk, "a", zipfile.ZIP_DEFLATED) as z:
    z.write(dex, "classes.dex")
PY

echo "== 6. align + sign =="
"$ANDROID_HOME/build-tools/34.0.0/zipalign" -f 4 \
  "$OUT/app-unsigned.apk" "$OUT/app-aligned.apk"
KEYSTORE=${KEYSTORE:-/tmp/bridgecontrol-debug.keystore}
STORE_PASS=${STORE_PASS:-${KEYSTORE_PASS:-android}}
KEY_PASS=${KEY_PASS:-android}
KEY_ALIAS=${KEY_ALIAS:-androiddebugkey}
if [ ! -f "$KEYSTORE" ]; then
  echo "No KEYSTORE supplied: creating throwaway debug key at $KEYSTORE"
  echo "WARNING: this signature will not update a differently signed install."
  keytool -genkeypair -keystore "$KEYSTORE" -storepass "$STORE_PASS" \
    -keypass "$KEY_PASS" -alias "$KEY_ALIAS" -keyalg RSA -keysize 2048 \
    -validity 10000 -dname "CN=Bridge Control" -noprompt
fi
"$ANDROID_HOME/build-tools/34.0.0/apksigner" sign --ks "$KEYSTORE" \
  --ks-pass "pass:$STORE_PASS" --key-pass "pass:$KEY_PASS" \
  --ks-key-alias "$KEY_ALIAS" --out "$APK_OUT" "$OUT/app-aligned.apk"

echo "== 7. verify =="
"$ANDROID_HOME/build-tools/34.0.0/apksigner" verify --print-certs "$APK_OUT"
"$AAPT2" dump badging "$APK_OUT" | head -8
ls -lh "$APK_OUT"
echo "DONE: $APK_OUT"
