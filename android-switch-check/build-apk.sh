#!/bin/bash
# Builds the test app without Gradle: aapt2, javac, d8, zipalign, apksigner,
# all from the Android SDK on the runner. OkHttp and its dependencies come
# from Maven Central, checked against SHA-256 sums written here.
#
# Usage: build-apk.sh <this directory> <dev CA pem> <work dir> <out apk>
set -euo pipefail
HERE=$(cd "$1" && pwd)
CA=$2
mkdir -p "$3"
W=$(cd "$3" && pwd)
APK=$4
BT="$ANDROID_HOME/build-tools/36.0.0"
AJ="$ANDROID_HOME/platforms/android-36/android.jar"

mkdir -p "$W/jars"
okhttp=1
while read -r sum path; do
  f="$W/jars/$(basename "$path")"
  # Maven Central answers 429 to GitHub's runners at busy times. Then the
  # app is built without OkHttp, and says so in its OkHttp row.
  if ! curl -fsSL --retry 4 --retry-delay 15 --retry-all-errors -o "$f" "https://repo1.maven.org/maven2/$path"; then
    okhttp=0
    break
  fi
  echo "$sum  $f" | sha256sum -c - || exit 1
done <<'SUMS'
b1050081b14bb7a3a7e55a4d3ef01b5dcfabc453b4573a4fc019767191d5f4e0 com/squareup/okhttp3/okhttp/4.12.0/okhttp-4.12.0.jar
67543f0736fc422ae927ed0e504b98bc5e269fda0d3500579337cb713da28412 com/squareup/okio/okio-jvm/3.6.0/okio-jvm-3.6.0.jar
042a1cd1ac976cdcfe5eb63f1d8e0b0b892c9248e15a69c8cfba495d546ea52a org/jetbrains/kotlin/kotlin-stdlib/1.8.21/kotlin-stdlib-1.8.21.jar
33d148db0e11debd0d90677d28242bced907f9c77730000fd597867089039d86 org/jetbrains/kotlin/kotlin-stdlib-jdk7/1.8.21/kotlin-stdlib-jdk7-1.8.21.jar
3db752a30074f06ee6c57984aa6f27da44f4d2bbc7f5442651f6988f1cb2b7d7 org/jetbrains/kotlin/kotlin-stdlib-jdk8/1.8.21/kotlin-stdlib-jdk8-1.8.21.jar
SUMS
if [ $okhttp -eq 1 ]; then
  echo "OkHttp: built in"
  SRCS=$(find "$HERE/app/src" "$HERE/app/okhttp" -name '*.java')
  JARS=$(ls "$W"/jars/*.jar)
else
  echo "OkHttp: NOT built in (Maven Central refused the download)"
  rm -f "$W"/jars/*.jar
  SRCS=$(find "$HERE/app/src" -name '*.java')
  JARS=""
fi
CP=$(echo $JARS | tr ' ' ':')

rm -rf "$W/res" "$W/classes" "$W/dex"
mkdir -p "$W/res/raw" "$W/classes" "$W/dex"
cp -r "$HERE/app/res/xml" "$W/res/"
cp "$CA" "$W/res/raw/devca.pem"
"$BT/aapt2" compile --dir "$W/res" -o "$W/res.zip"
"$BT/aapt2" link -o "$W/base.apk" -I "$AJ" --manifest "$HERE/app/AndroidManifest.xml" \
  --min-sdk-version 24 --target-sdk-version 36 --version-code 1 --version-name 1.0 \
  --debug-mode "$W/res.zip"

javac -nowarn -source 8 -target 8 -bootclasspath "$AJ" -classpath "${CP:-.}" -d "$W/classes" $SRCS
(cd "$W/classes" && jar cf "$W/app.jar" .)
"$BT/d8" --release --min-api 24 --lib "$AJ" --output "$W/dex" "$W/app.jar" $JARS
(cd "$W/dex" && zip -q "$W/base.apk" classes*.dex)
"$BT/zipalign" -p -f 4 "$W/base.apk" "$W/aligned.apk"
rm -f "$W/debug.ks"
keytool -genkeypair -keystore "$W/debug.ks" -storepass android -keypass android -alias k \
  -keyalg RSA -keysize 2048 -validity 30 -dname CN=switchcheck >/dev/null 2>&1
"$BT/apksigner" sign --ks "$W/debug.ks" --ks-pass pass:android --key-pass pass:android \
  --out "$APK" "$W/aligned.apk"
# The headless probe, for app_process.
rm -rf "$W/probe-classes" "$W/probe-dex"
mkdir -p "$W/probe-classes" "$W/probe-dex"
javac -nowarn -source 8 -target 8 -bootclasspath "$AJ" -d "$W/probe-classes" "$HERE/app/probe/Probe.java"
(cd "$W/probe-classes" && jar cf "$W/probe-classes.jar" .)
"$BT/d8" --release --min-api 24 --lib "$AJ" --output "$W/probe-dex" "$W/probe-classes.jar"
PROBE="$(dirname "$APK")/probe.jar"
rm -f "$PROBE"
(cd "$W/probe-dex" && zip -q "$PROBE" classes.dex)
ls -l "$APK" "$PROBE" "$W"/dex
