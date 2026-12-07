#!/usr/bin/env bash
# Builds the browser SDK: the WebAssembly module, its JavaScript bindings and
# the TypeScript client, then copies them into the demo site.
#
# Needs a Rust toolchain with the wasm32-unknown-unknown target and
# wasm-bindgen-cli at the same version as the wasm-bindgen crate:
#
#   rustup target add wasm32-unknown-unknown
#   cargo install wasm-bindgen-cli --version <version> --locked --root target/tools
#
# Set CARGO and RUSTC to use a different toolchain for the WebAssembly build.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

cargo_bin="${CARGO:-cargo}"
bindgen="${WASM_BINDGEN:-$root/target/tools/bin/wasm-bindgen}"
want="$(grep -A1 'name = "wasm-bindgen"$' Cargo.lock | sed -n 's/version = "\(.*\)"/\1/p')"

if [[ ! -x "$bindgen" ]]; then
  echo "wasm-bindgen not found at $bindgen" >&2
  echo "install it with: cargo install wasm-bindgen-cli --version $want --locked --root target/tools" >&2
  exit 1
fi

"$cargo_bin" build -p knossos-wasm --profile wasm-release --target wasm32-unknown-unknown

pkg="packages/client"
rm -rf "$pkg/src/wasm" "$pkg/dist"
"$bindgen" --target web --out-dir "$pkg/src/wasm" \
  target/wasm32-unknown-unknown/wasm-release/knossos_wasm.wasm

(cd "$pkg" && { [[ -d node_modules ]] || npm install --no-audit --no-fund; } && npx tsc -p .)
mkdir -p "$pkg/dist/wasm"
cp "$pkg"/src/wasm/knossos_wasm.js "$pkg"/src/wasm/knossos_wasm.d.ts \
  "$pkg"/src/wasm/knossos_wasm_bg.wasm "$pkg/dist/wasm/"

vendor="examples/demo/static/vendor"
rm -rf "$vendor"
mkdir -p "$vendor"
cp -R "$pkg/dist/." "$vendor/"

size="$(gzip -9c "$vendor/wasm/knossos_wasm_bg.wasm" | wc -c | tr -d ' ')"
echo "built $vendor (wasm module $size bytes gzipped)"
