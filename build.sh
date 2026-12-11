#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
kit="$PWD/.build"
display_name=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleDisplayName' Packaging/Info.plist)
release="$PWD/dist/$display_name-macOS.zip"
architectures=("$(uname -m)")
version=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' Packaging/Info.plist)
case "${1:-}" in
    --universal) architectures=(arm64 x86_64); release="$PWD/dist/Yundu-$version-macOS-universal.zip" ;;
    '') ;;
    *) echo 'Usage: ./build.sh [--universal]' >&2; exit 2 ;;
esac
mkdir -p "$PWD/dist" "$kit/staging.noindex"
stage=$(mktemp -d "$kit/staging.noindex/package.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
app="$stage/$display_name.app"
package="$kit/ProxyBridge-4.1.3.pkg"
digest=e962f9288a186a0a0e2862d19d4ae39a21913e0ea99853017ecfd7ef43b320ac
mkdir -p "$stage/AppIcon.iconset" "$app/Contents/"{MacOS,Resources,Helpers}
if [[ ! -f "$package" ]]; then
    /usr/bin/curl -qfL --proto '=https' --connect-timeout 10 --max-time 90 'https://github.com/InterceptSuite/ProxyBridge/releases/download/v4.1.3_Macos/ProxyBridge-v4.1.3-Universal-Installer.pkg' -o "$package.part"
    mv "$package.part" "$package"
fi
actual=$(/usr/bin/shasum -a 256 "$package" | /usr/bin/awk '{print $1}')
[[ "$actual" == "$digest" ]] || { echo '官方网络组件的校验值不匹配。' >&2; exit 1; }
/usr/sbin/pkgutil --check-signature "$package" > "$kit/engine-signature.txt"
/usr/bin/grep -Fq 'L4HJT32Z59' "$kit/engine-signature.txt"
cp "$package" "$app/Contents/Resources/ProxyBridge-4.1.3.pkg"
cp Packaging/ProxyBridge-LICENSE.txt "$app/Contents/Resources/ProxyBridge-LICENSE.txt"
cp Packaging/Info.plist "$app/Contents/Info.plist"
swift_binaries=()
wire_binaries=()
for arch in "${architectures[@]}"; do
    case "$arch" in arm64) goarch=arm64 ;; x86_64) goarch=amd64 ;; *) exit 2 ;; esac
    (cd Wire && CGO_ENABLED=0 GOOS=darwin GOARCH="$goarch" go build -buildvcs=false -trimpath -ldflags='-s -w' -o "$stage/wire-$arch" .)
    /usr/bin/xcrun swiftc -swift-version 5 -target "$arch-apple-macos13.0" -file-prefix-map "$PWD"=. -parse-as-library -O Sources/*.swift -o "$stage/launcher-$arch"
    swift_binaries+=("$stage/launcher-$arch")
    wire_binaries+=("$stage/wire-$arch")
done
/usr/bin/lipo -create "${swift_binaries[@]}" -output "$app/Contents/MacOS/ProxyLaunchpad"
/usr/bin/lipo -create "${wire_binaries[@]}" -output "$app/Contents/Helpers/LaunchpadWire"
cp "$app/Contents/Helpers/LaunchpadWire" "$app/Contents/Helpers/LaunchpadProbe"
cp "$app/Contents/Helpers/LaunchpadWire" "$app/Contents/Helpers/LaunchpadGeminiProbe"
/usr/bin/codesign -f -s - -i local.proxylaunchpad.wire "$app/Contents/Helpers/LaunchpadWire"
/usr/bin/codesign -f -s - -i local.proxylaunchpad.probe "$app/Contents/Helpers/LaunchpadProbe"
/usr/bin/codesign -f -s - -i local.proxylaunchpad.gemini-probe "$app/Contents/Helpers/LaunchpadGeminiProbe"
/usr/bin/xcrun swift Packaging/Icon.swift "$stage/AppIcon.iconset"
/usr/bin/iconutil -c icns "$stage/AppIcon.iconset" -o "$app/Contents/Resources/AppIcon.icns"
/usr/bin/codesign -f -s - "$app"
/usr/bin/codesign --verify --deep --strict "$app"
/usr/bin/plutil -lint "$app/Contents/Info.plist"
/usr/bin/ditto -c -k --norsrc --noextattr --noacl --keepParent "$app" "$stage/release.zip"
mv -f "$stage/release.zip" "$release"
if [[ "${1:-}" == --universal ]]; then
    (cd dist && shasum -a 256 "${release##*/}") > "$stage/SHA256SUMS.txt"
    mv "$stage/SHA256SUMS.txt" dist/SHA256SUMS.txt
fi
echo "$release"
