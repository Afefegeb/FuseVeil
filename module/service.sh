#!/system/bin/sh
PATH=/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:/system/bin:/vendor/bin:$PATH
MODDIR=${0%/*}
SYNC="$MODDIR/scripts/sync.sh"
BOOT_SH="$MODDIR/scripts/kshunt_boot.sh"

[ -f "$MODDIR/disable" ] && exit 0

BOOTED=0
if [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ]; then
  BOOTED=1
fi

# On explicit hot-reload or post-boot hot-install, unload only the fuseveil leaf
# so kshunt.ko and any sibling modules (e.g. fgetpriority) stay uninterrupted.
if [ "$1" = "--no-bg" ] || [ "$1" = "--reload" ] || [ "$BOOTED" = "1" ]; then
  if lsmod 2>/dev/null | grep -qw fuseveil; then
    rmmod fuseveil 2>/dev/null
  fi
fi

if [ -r "$BOOT_SH" ]; then
  . "$BOOT_SH"
  kshunt_load_module "$MODDIR" "fuseveil"
fi

if [ -x "$SYNC" ]; then
  if [ "$1" = "--no-bg" ] || [ "$1" = "--reload" ] || [ "$BOOTED" = "1" ]; then
    sh "$SYNC" apply >/dev/null 2>&1
    sh "$SYNC" watch-iso </dev/null >/dev/null 2>&1 9>&- &
  else
    sh "$SYNC" apply >/dev/null 2>&1
    (
      _wait=0
      while [ "$(getprop sys.boot_completed 2>/dev/null)" != "1" ] && [ "$_wait" -lt 120 ]; do
        sleep 2
        _wait=$((_wait + 2))
      done
      sleep 3
      sh "$SYNC" apply >/dev/null 2>&1
      sh "$SYNC" watch-iso </dev/null >/dev/null 2>&1 9>&- &
    ) </dev/null >/dev/null 2>&1 9>&- &
  fi
fi
