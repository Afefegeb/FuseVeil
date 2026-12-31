#!/system/bin/sh
PATH=/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:/system/bin:/vendor/bin:$PATH
MODDIR=${0%/*}
KO="$MODDIR/ko/fuseveil.ko"
SYNC="$MODDIR/scripts/sync.sh"
MARKER="/dev/.fv_pfd_loaded"
CUR_VC=$(grep '^versionCode=' "$MODDIR/module.prop" 2>/dev/null)

FORCE_RELOAD=0
if [ "$1" = "--no-bg" ] || [ "$1" = "--reload" ]; then
  FORCE_RELOAD=1
fi

NEED_LOAD=1
if lsmod 2>/dev/null | grep -qw fuseveil; then
  if [ "$FORCE_RELOAD" = "0" ] && [ -f "$MARKER" ] && [ "$(cat "$MARKER" 2>/dev/null)" = "$CUR_VC" ]; then
    rm -f "$MARKER" 2>/dev/null
    NEED_LOAD=0
  else
    rm -f "$MARKER" 2>/dev/null
    rmmod fuseveil 2>/dev/null
  fi
elif [ ! -f "$KO" ]; then
  NEED_LOAD=0
fi

if [ "$NEED_LOAD" = "1" ]; then
  kptr_set=$(cat /proc/sys/kernel/kptr_restrict 2>/dev/null)
  echo 1 > /proc/sys/kernel/kptr_restrict 2>/dev/null
  addr=$(grep -m1 " [tT] kallsyms_lookup_name$" /proc/kallsyms 2>/dev/null | awk '{print "0x"$1}')
  [ -n "$kptr_set" ] && echo "$kptr_set" > /proc/sys/kernel/kptr_restrict 2>/dev/null

  case "$addr" in
    ""|0x|0x0|0x00000000|0x0000000000000000) addr="" ;;
  esac
  if [ -n "$addr" ]; then
    insmod "$KO" kallsyms_lookup_name_fn="$addr" 2>/dev/null || ksud insmod "$KO" kallsyms_lookup_name_fn="$addr" 2>/dev/null
  else
    insmod "$KO" 2>/dev/null || ksud insmod "$KO" 2>/dev/null
  fi
fi

if [ -x "$SYNC" ]; then
  if [ "$1" = "--no-bg" ] || [ "$1" = "--reload" ] || [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ]; then
    sh "$SYNC" apply >/dev/null 2>&1
  else
    sh "$SYNC" apply >/dev/null 2>&1
    (
      _wait=0
      while [ "$(getprop sys.boot_completed 2>/dev/null)" != "1" ] && [ "$_wait" -lt 120 ]; do
        sleep 2
        _wait=$((_wait + 2))
      done
      sleep 2
      sh "$SYNC" apply >/dev/null 2>&1
    ) &
  fi
fi
