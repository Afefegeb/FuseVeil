#!/system/bin/sh
PATH=/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:/system/bin:/vendor/bin:$PATH

if [ -r /data/adb/fuseveil/.iso_watch.pid ]; then
  _wpid="$(cat /data/adb/fuseveil/.iso_watch.pid 2>/dev/null | tr -dc '0-9')"
  [ -n "$_wpid" ] && kill "$_wpid" 2>/dev/null
fi

if lsmod 2>/dev/null | grep -qw fuseveil; then
  rmmod fuseveil 2>/dev/null
fi
rm -f /dev/.fv_pfd_loaded 2>/dev/null
rm -rf /data/adb/fuseveil 2>/dev/null
