#!/bin/sh
# Builds with nothing to fetch from elsewhere: --no-web-resources-cdn is of the renderer alone, and
# text is otherwise drawn in a Roboto from fonts.gstatic.com.
set -e
cd "$(dirname "$0")"
sdk=$(dirname "$(dirname "$(readlink -f "$(command -v flutter)")")")
mkdir -p fonts
cp "$sdk"/bin/cache/artifacts/material_fonts/Roboto-Regular.ttf "$sdk"/bin/cache/artifacts/material_fonts/Roboto-Bold.ttf fonts/
flutter --suppress-analytics build web --release --no-web-resources-cdn --no-wasm-dry-run "$@"
