#!/bin/bash
set -euo pipefail

cd "$(dirname "$0")/.."
export MACOSX_DEPLOYMENT_TARGET=13.0
cargo build --locked --release --package xloge-app --target-dir target

out="target${CARGO_BUILD_TARGET:+/$CARGO_BUILD_TARGET}/release"
build=$(mktemp -d "$out/xloge-package.XXXXXXXX")
trap 'rm -rf "$build"' EXIT
contents="$build/xloge.app/Contents"
icons="$build/AppIcon.iconset"
mkdir -p "$contents/MacOS" "$contents/Resources" "$icons"
install -m 755 "$out/xloge-app" "$contents/MacOS/xloge"
cp app/Info.plist "$contents/Info.plist"
plutil -lint "$contents/Info.plist"

for size in 16 32 128 256 512; do
    sips -z "$size" "$size" app/AppIcon.png --out "$icons/icon_${size}x${size}.png" >/dev/null
    double=$((size * 2))
    sips -z "$double" "$double" app/AppIcon.png --out "$icons/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil --convert icns "$icons" --output "$contents/Resources/AppIcon.icns"
codesign --force --sign "${XLOGE_SIGN_IDENTITY:--}" "$build/xloge.app"
codesign --verify --strict --verbose "$build/xloge.app"
ditto -c -k --keepParent "$build/xloge.app" "$build/xloge-macos.zip"
if [[ -e "$out/xloge.app" ]]; then
    mv "$out/xloge.app" "$build/previous.app"
fi
mv "$build/xloge.app" "$out/xloge.app"
mv "$build/xloge-macos.zip" "$out/xloge-macos.zip"
echo "Built $out/xloge.app and $out/xloge-macos.zip"
