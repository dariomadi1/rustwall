#!/bin/bash
# Build rustwall.app: release binary + app icon + bundle + ad-hoc signature.
# Personal use only — no Developer ID or notarization required.
set -euo pipefail
cd "$(dirname "$0")/.."

cargo build --release --offline -p rw-ui -p rw-cli

APP="dist/rustwall.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp target/release/rustwall-ui "$APP/Contents/MacOS/rustwall-ui"
cp target/release/rustwall "$APP/Contents/MacOS/rustwall"
cp rules.example.json "$APP/Contents/Resources/rules.example.json" 2>/dev/null || true

# App icon: assets/AppIcon.iconset -> AppIcon.icns (iconutil ships with macOS).
if command -v iconutil >/dev/null 2>&1 && [ -d assets/AppIcon.iconset ]; then
    iconutil -c icns assets/AppIcon.iconset -o "$APP/Contents/Resources/AppIcon.icns" || \
        echo "warning: iconutil failed; the app will use the generic icon"
fi

cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key>
    <string>rustwall</string>
    <key>CFBundleDisplayName</key>
    <string>rustwall</string>
    <key>CFBundleIdentifier</key>
    <string>com.rustwall.ui</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleExecutable</key>
    <string>rustwall-ui</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>0.1.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSMinimumSystemVersion</key>
    <string>11.0</string>
    <key>LSUIElement</key>
    <false/>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSRequiresAquaSystemAppearance</key>
    <false/>
</dict>
</plist>
PLIST

# Ad-hoc signature is enough to run locally.
codesign --force --sign - --identifier com.rustwall.ui "$APP" >/dev/null 2>&1 || \
    echo "warning: ad-hoc signing failed; the app may still run unsigned"

echo "built $APP"
codesign -dv "$APP" 2>&1 | sed -n '1,4p' || true
echo
echo "run with:  open $APP"
echo "rules:     the daemon's rules file when it is installed and writable,"
echo "           otherwise ~/.rustwall/rules.json"
