#!/bin/sh
# Builds the portable Ghostline on a Mac, for Apple and Intel processors, and
# tries it out. Run it in the Ghostline folder:
#
#   sh tools/build-mac.sh
set -eu
cd "$(dirname "$0")/.."

[ "$(uname)" = Darwin ] || { echo "This script is for a Mac."; exit 1; }

if ! xcode-select -p >/dev/null 2>&1; then
  echo "Apple's command line tools are missing. A window will open to install them."
  echo "Run this script again when that is done."
  xcode-select --install
  exit 1
fi

[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
if ! command -v rustup >/dev/null; then
  echo "Rust is missing. Install it with this command, then run this script again:"
  echo "  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"
  exit 1
fi

# Node.js runs the packaging script. If it is missing or old, use a copy that
# stays inside the target folder.
if ! node -e 'process.exit(process.versions.node.split(".")[0] >= 22 ? 0 : 1)' 2>/dev/null; then
  version=v24.18.0
  case "$(uname -m)" in arm64) name=node-$version-darwin-arm64 ;; *) name=node-$version-darwin-x64 ;; esac
  mkdir -p target
  if [ ! -x "target/$name/bin/node" ]; then
    echo "getting Node.js $version"
    (
      cd target
      curl -fsSO "https://nodejs.org/dist/$version/$name.tar.gz"
      curl -fsS "https://nodejs.org/dist/$version/SHASUMS256.txt" | grep " $name.tar.gz\$" | shasum -a 256 -c -
      tar xzf "$name.tar.gz"
    )
  fi
  PATH="$PWD/target/$name/bin:$PATH"
fi

echo "== tests"
cargo test --workspace --locked

echo "== portable version for this Mac"
node tools/portable.mjs
if [ -e dist/Ghostline/data ]; then
  echo "dist/Ghostline has data in it already, so it is not started"
else
  node tools/smoke.mjs
fi

echo "== message over the real Tor network"
GHOSTLINE_TOR="$PWD/dist/Ghostline/tor/tor" cargo test -p gl-cli --locked -- --ignored --nocapture

echo "== versions to pass on"
node tools/portable.mjs --apple-silicon
node tools/portable.mjs --intel
for kind in apple-silicon intel; do
  if [ -e "dist/mac-$kind/Ghostline/data" ]; then
    echo "dist/mac-$kind has data in it, so it is not packed"
  else
    tar -C "dist/mac-$kind" -czf "dist/Ghostline-mac-$kind.tar.gz" Ghostline
  fi
done
ls -lh dist/*.tar.gz
echo "Done. To start it: open dist/Ghostline/Ghostline.app"
