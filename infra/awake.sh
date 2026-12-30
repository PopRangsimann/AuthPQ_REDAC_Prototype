#!/bin/sh
# Run a command and keep this computer from sleeping until it ends: caffeinate on a Mac, a
# Windows power request in WSL, nothing elsewhere. Usage: sh infra/awake.sh <command> ...
# Closing a laptop's lid still sleeps it. In WSL also keep one Ubuntu window open: Windows
# stops the distribution, and the command with it, once no window uses it.
set -eu
if command -v caffeinate >/dev/null 2>&1; then
  exec caffeinate -i "$@"
fi
if grep -qi microsoft /proc/version 2>/dev/null; then
  PS=$(command -v powershell.exe || echo /mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe)
  me=$$ # the command keeps this process id (exec below)
  # The request (ES_CONTINUOUS | ES_SYSTEM_REQUIRED = 0x80000001) holds while PowerShell waits
  # for its input to end, which happens within a minute of the command's end.
  # Encoded, since quotes do not survive the way from a Linux shell to a Windows program.
  CODE=$(iconv -f UTF-8 -t UTF-16LE <<'EOF' | base64 | tr -d '\r\n'
$ProgressPreference = 'SilentlyContinue'
$t = Add-Type -Namespace W -Name P -PassThru -MemberDefinition '[DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint f);'
if ($t::SetThreadExecutionState(2147483649) -eq 0) { 'awake: Windows refused; turn sleep off in its settings' } else { 'awake: Windows will not sleep until the command ends' }
[void][Console]::In.ReadToEnd()
EOF
  )
  (while kill -0 "$me" 2>/dev/null; do sleep 60; done) | "$PS" -NoProfile -EncodedCommand "$CODE" &
fi
exec "$@"
