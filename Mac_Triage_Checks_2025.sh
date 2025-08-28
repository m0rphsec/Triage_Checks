#!/bin/bash
###############################################################################
# macOS Compromise Artifact Collection
# Saves each command’s output to its own log file on the Desktop.
# Usage: sudo ./collect_macos_artifacts.sh
###############################################################################

set -u
set -o pipefail

#––– Require root ––––––––––––––––––––––––––––––––––––––––––––––––––––––––––––
if [[ $EUID -ne 0 ]]; then
  echo "Run this script with sudo or as root." >&2
  exit 1
fi

#––– Output directory on Desktop –––––––––––––––––––––––––––––––––––––––––––––
OUTDIR="$HOME/Desktop/log_collection_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTDIR" || { echo "Could not create $OUTDIR" >&2; exit 2; }

#––– Evidence-gathering commands –––––––––––––––––––––––––––––––––––––––––––––
read -r -d '' COMMAND_LIST <<'EOF'
csrutil status
spctl --status
defaults read /System/Library/CoreServices/XProtect.bundle/Contents/Info.plist Version && defaults read /System/Library/CoreServices/MRT.app/Contents/Info.plist CFBundleShortVersionString
softwareupdate --history | grep -i security
ps aux
launchctl list
systemextensionsctl list
kextstat | grep -v com.apple
osascript -e 'tell application "System Events" to get the name of every login item'
find ~/Library/LaunchAgents -name '*.plist' -maxdepth 1
find /Library/LaunchAgents -name '*.plist' -maxdepth 1
find /Library/LaunchDaemons -name '*.plist' -maxdepth 1
crontab -l
ls /etc/cron.* /etc/crontab
at -l
defaults read com.apple.loginwindow LoginHook 2>/dev/null && defaults read com.apple.loginwindow LogoutHook 2>/dev/null
lsof -i -P -n
netstat -anv | grep LISTEN
/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate
pfctl -sr
cat /etc/hosts
/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport --preferred
defaults read ~/Library/Safari/Extensions/Extensions.plist
ls ~/Library/Application\ Support/Google/Chrome/Default/Extensions
ls ~/Library/Application\ Support/Firefox/Profiles/*.default-release/extensions
log show --predicate 'process == "MRT"' --last 14d
log show --predicate 'eventMessage contains "code signature invalid"' --last 3d
sqlite3 ~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2 'SELECT datetime(LSQuarantineTimeStamp + 978307200, "unixepoch"), LSQuarantineAgentName, LSQuarantineDataURLString FROM LSQuarantineEvent ORDER BY LSQuarantineTimeStamp DESC LIMIT 50;'
sqlite3 ~/Library/Application\ Support/com.apple.TCC/TCC.db 'SELECT service, client, auth_value FROM access'
profiles -P
profiles status -type enrollment
fdesetup status
system_profiler SPiBridgeDataType | grep -E 'Secure Boot|External Boot'
system_profiler SPHardwareDataType | grep 'System Firmware Version'
find ~/ -maxdepth 2 -type f -name '.*' -size +10k -mtime -30
find /usr/local/bin -type f -perm +111 -mtime -30
brew list --formula && brew list --cask
find /Applications -maxdepth 1 -type d -name '*.app' -exec sh -c 'codesign -dv --verbose=4 "$1" 2>&1 | grep -q "Authority=" || echo "$1"' _ {} \;
systemextensionsctl list | grep -i endpointsecurity
defaults read /Library/Preferences/com.apple.SoftwareUpdate.plist
cat ~/.zsh_history
dscl . -read /Groups/admin GroupMembership
find / -perm -4000 -o -perm -2000 -type f -mtime -30 2>/dev/null
cat ~/.ssh/authorized_keys
log show --predicate 'eventMessage CONTAINS "Failed" && category == "auth"' --last 7d
scutil --proxy
security find-certificate -a -p /System/Library/Keychains/SystemRootCertificates.keychain | openssl x509 -noout -subject | grep -v 'Apple'
log show --predicate 'eventMessage CONTAINS ".dmg"' --last 7d
find /tmp -type f -perm +111 -mtime -3
docker ps -a || podman ps -a
ls ~/Library/QuickLook /Library/QuickLook
EOF

IFS=$'\n' read -rd '' -a COMMANDS <<<"$COMMAND_LIST"

#––– Execute each command ––––––––––––––––––––––––––––––––––––––––––––––––––––
for idx in "${!COMMANDS[@]}"; do
  num=$(printf "%02d" "$((idx + 1))")
  cmd="${COMMANDS[$idx]}"
  logfile="$OUTDIR/${num}.log"

  echo "[$num] $cmd"
  bash -c "$cmd" >"$logfile" 2>&1 || echo "Command exited with status $? – continuing." >>"$logfile"
done

echo "✔ Logs saved in $OUTDIR"
