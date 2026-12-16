#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
version=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' Packaging/Info.plist)
archive="$PWD/dist/Yundu-$version-macOS-universal.zip"
(cd dist && shasum -a 256 -c SHA256SUMS.txt)
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
/usr/bin/ditto -x -k "$archive" "$stage"
app="$stage/云渡.app"
/usr/bin/codesign --verify --deep --strict "$app"
cmp Packaging/Info.plist "$app/Contents/Info.plist"
cmp Packaging/ProxyBridge-LICENSE.txt "$app/Contents/Resources/ProxyBridge-LICENSE.txt"
for binary in "$app/Contents/MacOS/ProxyLaunchpad" "$app/Contents/Helpers/"*; do
    /usr/bin/lipo "$binary" -verify_arch arm64 x86_64
done
python3 - "$app/Contents" <<'PY'
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

contents = Path(sys.argv[1])
expected = {
    'Info.plist', '_CodeSignature/CodeResources', 'MacOS/ProxyLaunchpad',
    'Helpers/LaunchpadWire', 'Helpers/LaunchpadProbe', 'Helpers/LaunchpadGeminiProbe',
    'Resources/AppIcon.icns', 'Resources/ProxyBridge-LICENSE.txt', 'Resources/ProxyBridge-4.1.3.pkg',
}
files = {path.relative_to(contents).as_posix() for path in contents.parent.parent.rglob('*') if path.is_file()}
if files != expected:
    sys.exit('Unexpected app bundle contents')
vendor = 'Resources/ProxyBridge-4.1.3.pkg'
if hashlib.sha256((contents / vendor).read_bytes()).hexdigest() != 'e962f9288a186a0a0e2862d19d4ae39a21913e0ea99853017ecfd7ef43b320ac':
    sys.exit('Unexpected third-party package')
patterns = [rb'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----', rb'gh[pousr]_[A-Za-z0-9]{36,}',
            rb'github_pat_[A-Za-z0-9_]{40,}', rb'(?:AKIA|ASIA)[A-Z0-9]{16}', rb'sk-(?:proj-|ant-)?[A-Za-z0-9_-]{32,}',
            rb'/Users/[^/\x00\n ]+/(?:docker|Desktop|Documents|Library|work|projects)/']
settings = Path.home() / 'Library/Application Support/local.proxylaunchpad.mac/Providers.json'
private = set()
ports = set()
if settings.is_file():
    config = json.loads(settings.read_text())
    private.update(config['reservedIDs'])
    for provider in config['providers']:
        private.update(provider['client'].values())
        private.update(provider['profile']['supportFolders'])
        private.update(provider['client']['id'].split('.')[1:-1])
        private.add(provider['client']['name'].removesuffix('VPN').strip())
        ports.update(str(port).encode() for port in (provider.get('http'), provider.get('socks'), provider['profile']['pac']) if port)
markers = {text.casefold().encode() for text in private if len(text) >= 4}
markers.update(marker.replace(b'-', b'') for marker in list(markers))

def check(name, data):
    if any(re.search(pattern, data) for pattern in patterns):
        sys.exit('Privacy check requires review in ' + name)
    folded = data.lower()
    if any(marker in folded for marker in markers) or any(port in data and re.search(rb'(?<!\d)' + port + rb'(?!\d)', data) for port in ports):
        sys.exit('Local client data detected in ' + name)

for name in expected - {vendor}:
    check(name, (contents / name).read_bytes())
for name in subprocess.check_output(['git', 'ls-files', '-z']).decode().split('\0'):
    if not name:
        continue
    if Path(name).name == 'Providers.json' or name.startswith('docs/screenshots/'):
        sys.exit('Local file included in the public tree')
    check(name, subprocess.check_output(['git', 'show', ':' + name]))
print('Universal executables, package contents and privacy patterns verified.')
PY
