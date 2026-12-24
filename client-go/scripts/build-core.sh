#!/usr/bin/env bash
# 复制 libcertumcore.so 到 Go 包并更新 nsgo-natives.yaml 的 SHA-256
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
case "$(uname -m)" in
  x86_64|amd64) arch=x64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) echo "unsupported arch: $(uname -m)" >&2; exit 1 ;;
esac
src="${1:-$root/../build-capi/libcertumcore.so}"
[ -f "$src" ] || src="$root/../build-capi/Release/libcertumcore.so"
dest="$root/corelib/lib/linux-$arch/libcertumcore.so"
mkdir -p "$(dirname "$dest")"
cp "$src" "$dest"
sha="$(sha256sum "$dest" | cut -d' ' -f1)"
manifest="$root/corelib/nsgo-natives.yaml"
tmp="$manifest.tmp1"
awk -v t="linux_$arch" '
  $0 == "  " t ":" { skip=1; next }
  $0 == "  " t ": []" { next }
  skip && /^    / { next }
  { skip=0; print }
' "$manifest" > "$tmp"
awk -v t="linux_$arch" -v a="$arch" -v sha="$sha" '
  $0 == "libraries:" {
    print
    print "  " t ":"
    print "    - name: libcertumcore.so"
    print "      path: lib/linux-" a "/libcertumcore.so"
    print "      sha256: \"" sha "\""
    print "      licenses: [licenses/LICENSE]"
    next
  }
  { print }
' "$tmp" > "$manifest"
rm -f "$tmp"
echo "libcertumcore.so -> $dest (sha256 $sha)"
