#!/usr/bin/env bash
# Opens the iPhone app on a simulator before a build is uploaded: a compile cannot show that an app stops at launch.
#   1. opened by its icon, it is still running after 20 seconds;
#   2. opened by a recto:// link while closed, it runs;
#   3. sent the same link while running, it still runs.
# Runs on a Mac with Xcode and one iPhone simulator. It signs nothing and touches no phone. iOS asks "Open in Recto?"
# for each link: press Open in the Simulator window. A picture of each step is left in ~/recto-launch-check.
# Exit: 0 all three ran, 1 one did not, 2 it could not be tried.
set -u
APP=app.recto.phone
OUT="$HOME/recto-launch-check"
LINK='recto://pair?code=ABCD1234&bootstrap_bootloader=https%3A%2F%2Fvault.example.com&bootstrap_pair_code=314159'
cd "$(dirname "$0")/../phone/Recto/Recto" || exit 2
mkdir -p "$OUT"

SIM="${SIM:-$(xcrun simctl list devices available | grep iPhone | tail -1 | grep -oE '[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}')}"
[ -n "$SIM" ] || { echo "No iPhone simulator on this Mac."; exit 2; }
echo "Simulator: $(xcrun simctl list devices available | grep "$SIM")"
echo "Commit:    $(git log -1 --oneline)"

dotnet build Recto.csproj -f net10.0-ios -c Release -r iossimulator-arm64 --nologo || { echo "The build failed."; exit 2; }
xcrun simctl boot "$SIM" 2>/dev/null
xcrun simctl bootstatus "$SIM" -b >/dev/null || exit 2
open -a Simulator
xcrun simctl terminate "$SIM" "$APP" 2>/dev/null
xcrun simctl uninstall "$SIM" "$APP" 2>/dev/null
xcrun simctl install "$SIM" bin/Release/net10.0-ios/iossimulator-arm64/Recto.app || exit 2

failed=0
# launchctl's first column is the process id, or "-" once it has stopped
check() {
    if xcrun simctl spawn "$SIM" launchctl list | grep "UIKitApplication:$APP" | grep -qE '^[0-9]+'; then echo "OK    $1"
    else echo "STOPPED  $1"; failed=1; fi
    xcrun simctl io "$SIM" screenshot "$OUT/$2.png" >/dev/null 2>&1
}

xcrun simctl launch --stdout="$OUT/app.txt" --stderr="$OUT/app.txt" "$SIM" "$APP" >/dev/null
sleep 20
check "opened by its icon" 1-icon

xcrun simctl terminate "$SIM" "$APP" 2>/dev/null
sleep 2
echo "Press Open in the Simulator window (20 seconds)."
xcrun simctl openurl "$SIM" "$LINK"
sleep 20
check "opened by a link while closed" 2-link-closed

echo "Press Open again if it asks (15 seconds)."
xcrun simctl openurl "$SIM" "$LINK"
sleep 15
check "sent a link while running" 3-link-running

grep -m1 -A4 "marshalled from a managed exception" "$OUT/app.txt" 2>/dev/null
[ "$failed" = 0 ] && echo "RECTO OPENS. Pictures: $OUT" || echo "RECTO STOPPED. Do not upload. Pictures and its words: $OUT"
exit "$failed"
