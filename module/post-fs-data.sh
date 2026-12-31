#!/system/bin/sh
PATH=/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:/system/bin:/vendor/bin:$PATH
MODDIR=${0%/*}
KO="$MODDIR/ko/fuseveil.ko"
MARKER="/dev/.fv_pfd_loaded"

[ -f "$KO" ] || exit 0
lsmod 2>/dev/null | grep -qw fuseveil && exit 0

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
