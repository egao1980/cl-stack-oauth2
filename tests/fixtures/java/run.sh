#!/usr/bin/env bash
# Nimbus JOSE+JWT reference for JWKS key selection and ID-token signatures.
#   tests/fixtures/java/run.sh > tests/fixtures/jwks-nimbus.json
# Needs JDK 17+. The Nimbus jar comes from Maven Central, pinned by sha256,
# cached in tests/fixtures/java/lib (git-ignored).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
lib="$here/lib"
version=10.6
sha=7ef3b0dd4a27407639d469cd75e7770463b4ee36e2c13535465da175d3b8f964
jar="$lib/nimbus-jose-jwt-$version.jar"
mkdir -p "$lib"
if [ ! -f "$jar" ]; then
  curl -fsSL -o "$jar.tmp" \
    "https://repo1.maven.org/maven2/com/nimbusds/nimbus-jose-jwt/$version/nimbus-jose-jwt-$version.jar"
  mv "$jar.tmp" "$jar"
fi
got="$( (sha256sum "$jar" 2>/dev/null || shasum -a 256 "$jar") | cut -c1-64)"
if [ "$got" != "$sha" ]; then
  echo "sha256 mismatch for $jar: $got" >&2; rm -f "$jar"; exit 1
fi
exec java -cp "$jar" "$here/JwksGold.java" "$@"
