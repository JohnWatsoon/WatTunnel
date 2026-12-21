#!/bin/sh
# Reproducible WatTunnel Phase 3 build:
#   - dist/wattund-linux-{amd64,arm64}      (lightweight tunnel engine + multi-tunnel daemon)
#   - dist/wattun-linux-{amd64,arm64}       (CLI/TUI manager + web panel)
#   - dist/wattun-wprobe-linux-{amd64,arm64} (ICMP path prober)
#   - dist/install.sh                        (no bash wattun-manager shipped in Phase 3)
# Usage: build.sh [amd64|arm64|windows ...]   (default: amd64 arm64)
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
cd "$HERE"
GO=${GO:-$(command -v go || true)}
[ -n "$GO" ] || { echo "BUILD_FAIL no-go (install Go 1.26+)"; exit 1; }
VER=$(sed -n 's/^const Version = "\([0-9A-Za-z.+-]*\)".*/\1/p' wat/version.go)
[ -n "$VER" ] || { echo "BUILD_FAIL version (wat/version.go)"; exit 1; }
ARCHES=${*:-"amd64 arm64"}
export CGO_ENABLED=0
mkdir -p dist
rm -f dist/wattun-* dist/wattund-* dist/install.sh dist/SHA256SUMS dist/SHA256SUMS.sig

FONT=cmd/wattun/panel/web/fonts/Satoshi-Variable.woff2
FONT_SHA=e739aff9b4d02c264341d6d4872edcda28e79373aeda936f659566a1cd3eb47f
fsum() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
if [ ! -f "$FONT" ] || [ "$(fsum "$FONT")" != "$FONT_SHA" ]; then
  ft=$(mktemp -d)
  if curl -fsSL --max-time 60 -o "$ft/s.zip" https://api.fontshare.com/v2/fonts/download/satoshi &&
    unzip -q -o -j "$ft/s.zip" "Satoshi_Complete/Fonts/WEB/fonts/Satoshi-Variable.woff2" -d "$ft" &&
    [ "$(fsum "$ft/Satoshi-Variable.woff2")" = "$FONT_SHA" ]; then
    mkdir -p "${FONT%/*}" && mv "$ft/Satoshi-Variable.woff2" "$FONT"
  else
    rm -f "$FONT"
    echo "warning: Satoshi font not fetched or changed upstream; the panel uses system fonts" >&2
  fi
  rm -rf "$ft"
fi

build_bin() {
  pkg=$1; os=$2; arch=$3; out=$4; label=$5
  GOOS=$os GOARCH=$arch "$GO" build -trimpath -ldflags "-s -w -buildid=" -o "$out" "$pkg" || { echo "BUILD_FAIL build $label $arch"; exit 1; }
  sum=$(fsum "$out")
  printf '%s  %s\n' "$sum" "${out##*/}" > "$out.sha256"
  echo "$label $VER $os/$arch $sum"
}

for a in $ARCHES; do
  case "$a" in
    amd64|arm64)
      build_bin ./cmd/wattund linux "$a" "dist/wattund-linux-$a" wattund
      build_bin ./cmd/wattun linux "$a" "dist/wattun-linux-$a" wattun
      build_bin ./cmd/wprobe linux "$a" "dist/wattun-wprobe-linux-$a" wprobe
      ;;
    windows)
      build_bin ./cmd/wattund windows amd64 "dist/wattund-windows-amd64.exe" wattund
      build_bin ./cmd/wattun windows amd64 "dist/wattun-windows-amd64.exe" wattun
      build_bin ./cmd/wprobe windows amd64 "dist/wattun-wprobe-windows-amd64.exe" wprobe
      ;;
    *) echo "BUILD_FAIL arch $a"; exit 1 ;;
  esac
done

cp install.sh dist/install.sh
if command -v sha256sum >/dev/null 2>&1; then
  (cd dist && sha256sum wattund-* wattun-* install.sh | grep -v '\.sha256$' > SHA256SUMS)
elif command -v shasum >/dev/null 2>&1; then
  (cd dist && shasum -a 256 wattund-* wattun-* install.sh | grep -v '\.sha256$' > SHA256SUMS)
fi
if [ -f dist/SHA256SUMS ] && [ -n "${WAT_SIGN_KEY:-}" ]; then
  key=$WAT_SIGN_KEY
  if [ ! -f "$key" ]; then
    key=$(mktemp)
    trap 'rm -f "$key"' EXIT
    chmod 600 "$key"
    printf '%s\n' "$WAT_SIGN_KEY" > "$key"
  fi
  openssl dgst -sha256 -sign "$key" -out dist/SHA256SUMS.sig dist/SHA256SUMS || { echo "BUILD_FAIL sign"; exit 1; }
  echo "SHA256SUMS signed"
fi
echo "BUILD_OK $VER"
