#!/usr/bin/env bash
# Build and package Bouncer Desktop for one OS into dist/.
#
#   deploy/scripts/package-desktop.sh linux   VERSION   # .tar.gz, .deb, .AppImage (needs WebKitGTK 4.1 dev packages)
#   deploy/scripts/package-desktop.sh macos   VERSION   # universal .app in a .dmg (run on macOS)
#   deploy/scripts/package-desktop.sh windows VERSION   # .exe (cross-compiles; WebView2 runtime needed at run time)
#
# Builds are unsigned. macOS users open the app with right-click > Open the
# first time; Windows SmartScreen asks once.
set -euo pipefail

os=${1:?usage: package-desktop.sh linux|macos|windows VERSION}
version=${2:-0.0.0-dev}
version=${version#v}
root=$(cd "$(dirname "$0")/../.." && pwd)
dist=$root/dist
pkg=./cmd/bouncer-desktop
ldflags="-s -w"
mkdir -p "$dist"
cd "$root"

case $os in
linux)
  arch=$(go env GOARCH)
  work=$(mktemp -d)
  CGO_ENABLED=1 go build -trimpath -tags desktop,production,webkit2_41 -ldflags "$ldflags" -o "$work/bouncer-desktop" $pkg
  tar -C "$work" -czf "$dist/bouncer-desktop_${version}_linux_${arch}.tar.gz" bouncer-desktop

  deb=$work/deb
  mkdir -p "$deb/DEBIAN" "$deb/usr/bin" "$deb/usr/share/applications"
  install -m 0755 "$work/bouncer-desktop" "$deb/usr/bin/bouncer-desktop"
  cat > "$deb/usr/share/applications/bouncer-desktop.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Bouncer Desktop
Comment=Credential gateway for coding agents, containers and VMs
Exec=bouncer-desktop
Icon=bouncer-desktop
Categories=Development;Security;
EOF
  cat > "$deb/DEBIAN/control" <<EOF
Package: bouncer-desktop
Version: $version
Section: utils
Priority: optional
Architecture: $(dpkg --print-architecture 2>/dev/null || echo "$arch")
Depends: libgtk-3-0t64 | libgtk-3-0, libwebkit2gtk-4.1-0
Recommends: gnome-keyring | kwalletmanager
Maintainer: Bouncer contributors <noreply@users.noreply.github.com>
Description: Bouncer Desktop
 Keeps real API keys out of coding agents, containers and VMs: a local or
 remote credential gateway with a native window, tray and alarms.
EOF
  dpkg-deb --root-owner-group --build "$deb" "$dist/bouncer-desktop_${version}_${arch}.deb" >/dev/null

  # AppImage of the binary alone: it uses the system's GTK and WebKitGTK 4.1.
  app=$work/AppDir
  mkdir -p "$app/usr/bin"
  install -m 0755 "$work/bouncer-desktop" "$app/usr/bin/bouncer-desktop"
  cp "$deb/usr/share/applications/bouncer-desktop.desktop" "$app/"
  go run "$root/deploy/scripts/appicon.go" "$app/bouncer-desktop.png"
  printf '#!/bin/sh\nexec "$(dirname "$(readlink -f "$0")")/usr/bin/bouncer-desktop" "$@"\n' > "$app/AppRun"
  chmod +x "$app/AppRun"
  tool=${APPIMAGETOOL:-$work/appimagetool}
  if [ ! -x "$tool" ]; then
    curl -fsSL -o "$tool" "https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-$(uname -m).AppImage"
    chmod +x "$tool"
  fi
  ARCH=$(uname -m) "$tool" --appimage-extract-and-run --no-appstream "$app" "$dist/bouncer-desktop_${version}_linux_$(uname -m).AppImage" >/dev/null
  rm -rf "$work"
  ;;
macos)
  work=$(mktemp -d)
  # Wails' dialogs use UTType; the Wails CLI adds this framework the same way.
  export CGO_LDFLAGS="${CGO_LDFLAGS:-} -framework UniformTypeIdentifiers" MACOSX_DEPLOYMENT_TARGET=13.0
  for a in arm64 amd64; do
    CGO_ENABLED=1 GOARCH=$a go build -trimpath -tags desktop,production -ldflags "$ldflags" -o "$work/bd-$a" $pkg
  done
  bundle="$work/Bouncer Desktop.app"
  mkdir -p "$bundle/Contents/MacOS" "$bundle/Contents/Resources"
  lipo -create -output "$bundle/Contents/MacOS/bouncer-desktop" "$work/bd-arm64" "$work/bd-amd64"
  cat > "$bundle/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>Bouncer Desktop</string>
  <key>CFBundleDisplayName</key><string>Bouncer Desktop</string>
  <key>CFBundleIdentifier</key><string>io.github.thelaggingway.bouncer-desktop</string>
  <key>CFBundleExecutable</key><string>bouncer-desktop</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$version</string>
  <key>CFBundleVersion</key><string>$version</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict></plist>
EOF
  staging=$work/dmg
  mkdir -p "$staging"
  cp -R "$bundle" "$staging/"
  ln -s /Applications "$staging/Applications"
  hdiutil create -quiet -volname "Bouncer Desktop" -srcfolder "$staging" -ov -format UDZO "$dist/bouncer-desktop_${version}_macos_universal.dmg"
  rm -rf "$work"
  ;;
windows)
  GOOS=windows GOARCH=amd64 go build -trimpath -tags desktop,production -ldflags "$ldflags -H windowsgui" \
    -o "$dist/bouncer-desktop_${version}_windows_amd64.exe" $pkg
  ;;
*)
  echo "unknown OS $os" >&2
  exit 2
  ;;
esac
ls -la "$dist"
