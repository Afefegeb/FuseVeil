#!/system/bin/sh
PATH=/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:/system/bin:/vendor/bin:$PATH
MODDIR=${0%/*}
KO="$MODDIR/ko/fuseveil.ko"
MARKER="/dev/.fv_pfd_loaded"
GUARD_DIR="/data/adb/fuseveil"
GUARD_FILE="$GUARD_DIR/.boot_guard"

[ -f "$MODDIR/disable" ] && exit 0
[ -f "$KO" ] || exit 0
lsmod 2>/dev/null | grep -qw fuseveil && exit 0

# Anti-bootloop fuse: if the previous boot did not survive until boot_completed,
# auto-disable the module instead of retrying insmod in an infinite loop.
mkdir -p "$GUARD_DIR" 2>/dev/null
if [ -f "$GUARD_FILE" ]; then
  rm -f "$GUARD_FILE" 2>/dev/null
  touch "$MODDIR/disable" 2>/dev/null
  sync
  exit 0
fi
date +%s > "$GUARD_FILE" 2>/dev/null || touch "$GUARD_FILE" 2>/dev/null
sync

kptr_set=$(cat /proc/sys/kernel/kptr_restrict 2>/dev/null)
echo 1 > /proc/sys/kernel/kptr_restrict 2>/dev/null
addr=$(grep -m1 " [tT] kallsyms_lookup_name$" /proc/kallsyms 2>/dev/null | awk '{print "0x"$1}')
[ -n "$kptr_set" ] && echo "$kptr_set" > /proc/sys/kernel/kptr_restrict 2>/dev/null

case "$addr" in
  ""|0x|0x0|0x00000000|0x0000000000000000) addr="" ;;
esac

LOADED=0
if [ -n "$addr" ]; then
  if insmod "$KO" kallsyms_lookup_name_fn="$addr" 2>/dev/null || ksud insmod "$KO" kallsyms_lookup_name_fn="$addr" 2>/dev/null; then
    LOADED=1
  fi
else
  if insmod "$KO" 2>/dev/null || ksud insmod "$KO" 2>/dev/null; then
    LOADED=1
  fi
fi

if [ "$LOADED" = "1" ]; then
  grep '^versionCode=' "$MODDIR/module.prop" 2>/dev/null > "$MARKER"
fi
